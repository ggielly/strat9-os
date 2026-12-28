/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! Lucarne: a full-screen CDE-style desktop on a single Vasistas surface.
//!
//! The per-session pixel quota is 8 MiB; a 1600x600 XRGB surface is 3.84 MB,
//! so two ping-pong buffers take 7.68 MB and a second surface would not fit.
//! Windows are therefore painted in-process into the desktop surface
//! (`desktop.rs`), not as compositor surfaces. This file is the event loop:
//! it decodes Vasistas input, mutates the desktop, repaints the released
//! buffer, and commits it with tight damage.
//!
//! Terminal text still lives in a single `TerminalCore` grid owned by the
//! terminal window. Blink damage is one translated cell rect; structural
//! changes commit the union of the old and new window rects (or a full frame
//! when the panel/backdrop must change).

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![feature(alloc_error_handler)]

extern crate alloc;

use core::{alloc::Layout, cell::UnsafeCell, mem::MaybeUninit, panic::PanicInfo};

use input_protocol::{
    INPUT_EVENT_FOCUS_GAINED, INPUT_EVENT_FOCUS_LOST, INPUT_EVENT_TEXT, INPUT_TEXT_LEN,
};
use strat9_syscall::{call, data::TimeSpec, CLOCK_MONOTONIC};
use terminal_core::TerminalCore;
use vasistas_client::{Buffer, Client, Event};
use vasistas_protocol::{
    Rect, CURSOR_SHAPE_DEFAULT, INPUT_EVENT_KEY, INPUT_EVENT_POINTER_AXIS,
    LUCARNE_CLIENT_NAME,
    INPUT_EVENT_POINTER_BUTTON, INPUT_EVENT_POINTER_MOTION, INPUT_FLAG_ABSOLUTE,
};

mod apps;
mod desktop;
mod login;
mod prefs;
mod renderer;
// VFS wrappers and the local shell are shared with lucarne-core.
use lucarne_core::shell::Shell;
pub use lucarne_core::vfs;

use desktop::{Canvas, Damage, Desktop, WinKind, COLS, DEFAULT_BG, DEFAULT_FG, ROWS};
use login::{Login, LoginTarget};
use renderer::{CELL_H, CELL_W};

/// Surface title, used as the window-manager title of the full-screen surface.
const TITLE: &str = "lucarne desktop";

/// Terminal banner written after a clear on every desktop launch.
const TERM_BANNER: &[u8] = b"\n\
    \x1b[1;36m========================================\x1b[0m\n\
    \x1b[1;36m  lucarne desktop\x1b[0m\n\
    \x1b[1;36m========================================\x1b[0m\n\
    \x1b[90mType 'help' for commands.\x1b[0m\n\n";

/// Active full-screen UI: startup login screen or the desktop.
enum Screen {
    Login(Login),
    Desktop(Desktop),
}

/// Desired pointer shape for the current screen and pointer position.
fn desired_cursor(screen: &Screen, pointer: (i32, i32)) -> u32 {
    match screen {
        Screen::Login(_) => CURSOR_SHAPE_DEFAULT,
        Screen::Desktop(desktop) => desktop.cursor_shape(pointer.0, pointer.1),
    }
}

/// Send a fire-and-forget `SET_CURSOR_SHAPE` only when the shape changed.
fn sync_cursor(client: &mut Client, screen: &Screen, pointer: (i32, i32), current: &mut u32) {
    let shape = desired_cursor(screen, pointer);
    if shape != *current {
        let _ = client.set_cursor_shape(shape);
        *current = shape;
    }
}

/// One full blink period (cursor on + off) spans two recv timeouts.
const CURSOR_BLINK_MS: u64 = 500;
/// recv wait per loop iteration: half a blink period.
const BLINK_TICK_NS: u64 = CURSOR_BLINK_MS / 2 * 1_000_000;
/// Connect timeout per attempt.
const CONNECT_TIMEOUT_NS: u64 = 100_000_000;
/// Delay between connect attempts.
const CONNECT_RETRY_MS: u64 = 50;

/// TEXT bytes buffered across one batch's records (16 records x 16 bytes).
const PENDING_MAX: usize = 16 * INPUT_TEXT_LEN;

const MAX_SURFACE_DIM: u32 = 4096;
const MIN_W: u32 = 640;
const MIN_H: u32 = 360;

alloc_freelist::define_freelist_brk_allocator!(
    pub struct BumpAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 16 * 1024 * 1024;
);

#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[cfg(not(test))]
#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[lucarne] OOM\n");
    loop {
        let _ = call::sched_yield();
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("lucarne", info);
}

/// `TerminalCore` embeds the visible grid and a 1000-line scrollback ring
/// (~3.3 MiB). The kernel user stack is 64 KiB, so it must live in `.bss`:
/// a stack local makes `_start`'s prologue probe megabytes below the stack
/// and fault before the first pixel is drawn.
struct StaticCell<T>(UnsafeCell<T>);

// SAFETY: `lucarne` is single-threaded; this cell is only touched by `_start`.
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    const fn new(value: T) -> Self {
        Self(UnsafeCell::new(value))
    }

    fn as_ptr(&self) -> *mut T {
        self.0.get()
    }
}

static TERM: StaticCell<MaybeUninit<TerminalCore>> = StaticCell::new(MaybeUninit::uninit());

/// The two ping-pong buffers plus the commit bookkeeping the server tracks.
struct Stage {
    /// Buffer currently committed (the server's image).
    front: Buffer,
    /// Draw target: the buffer the server released.
    back: Buffer,
    /// Last known serial, acknowledged by every commit.
    serial: u64,
    /// Monotonic commit id.
    commit_id: u64,
    /// True once a commit failed: the presented image may lag the desktop.
    stale: bool,
}

impl Stage {
    /// Commit `back` (`full` damage or `damage` rects), then swap when the
    /// server releases the old image. Returns false on rejection.
    fn present(&mut self, client: &mut Client, surface: u64, damage: &[Rect], full: bool) -> bool {
        self.commit_id += 1;
        let buffer = self.back.id;
        match client.commit(surface, buffer, damage, full, self.serial, self.commit_id) {
            Some(result) => {
                if let Some(frame) = result.frame {
                    self.serial = frame.serial;
                }
                if result.released.is_some() {
                    core::mem::swap(&mut self.front, &mut self.back);
                }
                self.stale = false;
                true
            }
            None => {
                self.stale = true;
                false
            }
        }
    }
}

/// Paint one ping-pong buffer with the active screen.
fn paint_buffer(
    buffer: &mut Buffer,
    screen: &Screen,
    term: &TerminalCore,
    cursor_on: bool,
    clock: Option<&str>,
) {
    let stride = buffer.stride as usize;
    let width = buffer.width;
    let height = buffer.height;
    // SAFETY: `buffer` is one of the live ping-pong buffers owned by the
    // client; it is destroyed only when the client closes.
    let pixels = unsafe { buffer.pixels_mut() };
    let mut canvas = Canvas::new(pixels, stride, width, height);
    match screen {
        Screen::Login(login) => login::paint_login(login, &mut canvas, clock),
        Screen::Desktop(desktop) => {
            desktop::paint_frame(desktop, &mut canvas, term, cursor_on, clock)
        }
    }
}

/// Paint both ping-pong buffers so a later partial commit never copies stale
/// pixels from the other slot.
fn paint_both(
    front: &mut Buffer,
    back: &mut Buffer,
    screen: &Screen,
    term: &TerminalCore,
    cursor_on: bool,
    clock: Option<&str>,
) {
    paint_buffer(front, screen, term, cursor_on, clock);
    paint_buffer(back, screen, term, cursor_on, clock);
}

/// Paint the whole active screen into the stage's back buffer.
fn repaint(
    stage: &mut Stage,
    screen: &Screen,
    term: &TerminalCore,
    cursor_on: bool,
    clock: Option<&str>,
) {
    paint_buffer(&mut stage.back, screen, term, cursor_on, clock);
}

/// Clear the terminal grid, write the fresh banner, then reset the shell and
/// print its prompt.
fn reset_terminal(term: &mut TerminalCore, shell: &mut Shell) {
    term.process_bytes(b"\x1b[2J\x1b[H");
    term.process_bytes(TERM_BANNER);
    shell.reset();
    shell.print_prompt(term);
}

/// True when the active screen is a desktop with the terminal focused.
fn desktop_terminal_focused(screen: &Screen) -> bool {
    match screen {
        Screen::Desktop(desktop) => desktop.terminal_focused(),
        Screen::Login(_) => false,
    }
}

/// Build the desktop selected on the login screen. Desktop interfaces open the
/// default startup windows; application interfaces open only that app,
/// maximized.
fn desktop_for_target(target: LoginTarget, screen_w: u32, screen_h: u32) -> Desktop {
    match target {
        LoginTarget::Desktop(theme) => {
            let mut desktop = Desktop::new_with_theme(screen_w, screen_h, theme);
            desktop.open(WinKind::Files);
            desktop.open(WinKind::Notepad);
            desktop.open(WinKind::Terminal);
            desktop
        }
        LoginTarget::App(kind) => {
            let mut desktop = Desktop::new(screen_w, screen_h);
            desktop.launch_interface(kind);
            desktop
        }
    }
}

/// Format CLOCK_REALTIME into `out` (24h `HH:MM` or 12h `H:MM AM`/`H:MM PM`),
/// recomputing only when the second or the 12h/24h mode changes.
/// Returns false when the clock cannot be read (the panel then shows none).
fn update_clock(
    out: &mut [u8; 8],
    len: &mut usize,
    last_sec: &mut i64,
    last_mode: &mut bool,
    use_24h: bool,
) -> bool {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(0, &mut ts).is_err() {
        return false;
    }
    if ts.tv_sec == *last_sec && use_24h == *last_mode {
        return true;
    }
    *last_sec = ts.tv_sec;
    *last_mode = use_24h;
    let day = ts.tv_sec.rem_euclid(86_400) as u32;
    *len = lucarne_core::time::format_clock(day, use_24h, out);
    true
}

/// 12h/24h preference for the active screen: login uses 24h by default.
fn clock_use_24h(screen: &Screen) -> bool {
    match screen {
        Screen::Desktop(desktop) => desktop.clock_24h(),
        Screen::Login(_) => true,
    }
}

fn clock_str<'a>(ok: bool, buf: &'a [u8; 8], len: usize) -> Option<&'a str> {
    if ok {
        core::str::from_utf8(&buf[..len.min(buf.len())]).ok()
    } else {
        None
    }
}

fn refresh_clock(
    screen: &Screen,
    buf: &mut [u8; 8],
    len: &mut usize,
    sec: &mut i64,
    mode: &mut bool,
) -> bool {
    update_clock(buf, len, sec, mode, clock_use_24h(screen))
}

/// Current monotonic time in nanoseconds, or 0 when unreadable.
fn now_monotonic_ns() -> u64 {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(CLOCK_MONOTONIC, &mut ts).is_err() {
        return 0;
    }
    if ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.clamp(0, 999_999_999) as u64)
}

/// Damage rect of the terminal cursor cell, in surface coordinates.
fn cursor_rect(term: &TerminalCore, origin: (u32, u32)) -> Rect {
    Rect {
        x: (origin.0 as usize + term.cursor_col * CELL_W) as i32,
        y: (origin.1 as usize + term.cursor_row * CELL_H) as i32,
        w: CELL_W as u32,
        h: CELL_H as u32,
    }
}

struct SurfacePair {
    surface: u64,
    width: u32,
    height: u32,
    front: Buffer,
    back: Buffer,
}

fn build_surface_pair(client: &mut Client, out_w: u32, out_h: u32) -> Option<SurfacePair> {
    let (mut width, mut height) = surface_size(out_w, out_h);
    let mut surface = create_surface(client, width, height)?;
    logf(format_args!("[lucarne] surface id {} created\n", surface));
    let mut pair = alloc_pair(client, surface, width, height);
    if pair.is_none() {
        logf(format_args!(
            "[lucarne] alloc_buffer failed at {}x{}, retrying at half output\n",
            width, height
        ));
        let half_w = (out_w / 2).clamp(MIN_W, MAX_SURFACE_DIM);
        let half_h = (out_h / 2).clamp(MIN_H, MAX_SURFACE_DIM);
        if half_w < width && half_h < height {
            client.destroy_surface(surface);
            surface = create_surface(client, half_w, half_h)?;
            logf(format_args!(
                "[lucarne] surface id {} recreated at {}x{}\n",
                surface, half_w, half_h
            ));
            width = half_w;
            height = half_h;
            pair = alloc_pair(client, surface, width, height);
        }
    }
    let (front, back) = pair?;
    Some(SurfacePair {
        surface,
        width,
        height,
        front,
        back,
    })
}

#[allow(clippy::too_many_arguments)]
fn sync_output_geometry(
    client: &mut Client,
    surface: &mut u64,
    stage: &mut Stage,
    surf_w: &mut u32,
    surf_h: &mut u32,
    applied_output: &mut (u32, u32),
    screen: &mut Screen,
    term: &TerminalCore,
    clock: Option<&str>,
    cursor_on: bool,
    pointer: &mut (i32, i32),
) -> bool {
    let Some(output) = client.output() else {
        return false;
    };
    if output.width == 0 || output.height == 0 {
        return false;
    }
    let output_size = (output.width, output.height);
    if output_size == *applied_output {
        return false;
    }
    let (new_w, new_h) = surface_size(output.width, output.height);
    if new_w == *surf_w && new_h == *surf_h {
        *applied_output = output_size;
        return false;
    }
    logf(format_args!(
        "[lucarne] output changed to {}x{}, rebuilding surface\n",
        output.width, output.height
    ));
    let old_surface = *surface;
    let mut destroyed = false;
    for _ in 0..100 {
        if client.destroy_surface(old_surface) {
            destroyed = true;
            break;
        }
        sleep_ms(10);
    }
    if !destroyed {
        log(b"[lucarne] old surface destroy failed on output change\n");
        return false;
    }
    let Some(built) = build_surface_pair(client, output.width, output.height) else {
        fatal(b"[lucarne] rebuild surface pair failed, giving up\n");
    };
    let SurfacePair {
        surface: new_surface,
        width,
        height,
        front,
        back,
    } = built;
    *surface = new_surface;
    *surf_w = width;
    *surf_h = height;
    match screen {
        Screen::Login(login) => login.resize(width, height),
        Screen::Desktop(desktop) => {
            let _ = desktop.resize(width, height);
        }
    }
    pointer.0 = pointer.0.clamp(0, width.saturating_sub(1) as i32);
    pointer.1 = pointer.1.clamp(0, height.saturating_sub(1) as i32);
    let mut serial = 0u64;
    if let Some((geometry_serial, _, _, _, _)) = client.set_geometry(new_surface, 0, 0, width, height) {
        serial = geometry_serial;
    } else {
        log(b"[lucarne] set_geometry failed after output change\n");
    }
    let (mut front, mut back) = (front, back);
    paint_both(&mut front, &mut back, screen, term, cursor_on, clock);
    let mut commit_id = 1u64;
    match client.commit(new_surface, front.id, &[], true, serial, commit_id) {
        Some(result) => {
            if let Some(frame) = result.frame {
                serial = frame.serial;
            }
        }
        None => {
            log(b"[lucarne] first commit after output change rejected\n");
            commit_id = 2;
            match client.commit(new_surface, front.id, &[], true, serial, commit_id) {
                Some(result) => {
                    if let Some(frame) = result.frame {
                        serial = frame.serial;
                    }
                }
                None => log(b"[lucarne] second commit after output change rejected\n"),
            }
        }
    }
    *stage = Stage {
        front,
        back,
        serial,
        commit_id,
        stale: false,
    };
    *applied_output = output_size;
    logf(format_args!(
        "[lucarne] surface rebuilt at {}x{}\n",
        width, height
    ));
    true
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    log(b"[lucarne] waiting for /srv/vasistas\n");
    let mut client = loop {
        match Client::connect_named(b"/srv/vasistas", LUCARNE_CLIENT_NAME, CONNECT_TIMEOUT_NS) {
            Some(client) => break client,
            None => sleep_ms(CONNECT_RETRY_MS),
        }
    };
    log(b"[lucarne] connected\n");

    // `connect` already waited one grace window for `OUTPUT_INFO`; poll a
    // little longer in case the server announced late, and keep the SDK's
    // side effects (`recv` records the output and materialises mappings).
    let mut waiting_logged = false;
    for _ in 0..100 {
        if client.output().is_some() {
            break;
        }
        if !waiting_logged {
            log(b"[lucarne] waiting for output\n");
            waiting_logged = true;
        }
        if let Some(Event::CloseRequest { .. }) = client.recv(20_000_000) {
            log(b"[lucarne] close requested\n");
            client.close();
            call::exit(0);
        }
    }
    let Some(output) = client.output() else {
        fatal(b"[lucarne] no output after 2s, giving up\n");
    };
    if output.width == 0 || output.height == 0 {
        fatal(b"[lucarne] empty output\n");
    }
    let out_w = output.width;
    let out_h = output.height;
    logf(format_args!(
        "[lucarne] output {}x{} stride {}\n",
        out_w,
        out_h,
        out_w * 4
    ));
    let Some(built) = build_surface_pair(&mut client, out_w, out_h) else {
        log(b"[lucarne] no buffer at any size, giving up\n");
        call::exit(1);
    };
    let mut surface = built.surface;
    let mut surf_w = built.width;
    let mut surf_h = built.height;
    let (mut front, mut back) = (built.front, built.back);
    logf(format_args!(
        "[lucarne] surface {}x{} (output {}x{})\n",
        surf_w, surf_h, out_w, out_h
    ));
    logf(format_args!(
        "[lucarne] buffer {} {} bytes\n",
        front.id,
        front.stride as u64 * front.height as u64
    ));
    logf(format_args!(
        "[lucarne] buffer {} {} bytes\n",
        back.id,
        back.stride as u64 * back.height as u64
    ));
    logf(format_args!(
        "[lucarne] total pixels {} bytes (quota 8388608)\n",
        2 * surf_w as u64 * surf_h as u64 * 4
    ));

    // SAFETY: single-threaded process; `TERM` is initialised exactly once,
    // here, before `term` is used, and never aliased elsewhere.
    let term: &mut TerminalCore = unsafe {
        let slot = TERM.as_ptr() as *mut TerminalCore;
        TerminalCore::init_in_place(slot, COLS, ROWS, DEFAULT_FG, DEFAULT_BG);
        &mut *slot
    };
    let mut shell = Shell::new();
    reset_terminal(term, &mut shell);

    let mut screen = Screen::Login(Login::new(surf_w, surf_h));

    let mut clock_buf = [b' '; 8];
    let mut clock_len = 0usize;
    let mut clock_sec = i64::MIN;
    let mut clock_mode_24h = true;
    let mut clock_ok = update_clock(
        &mut clock_buf,
        &mut clock_len,
        &mut clock_sec,
        &mut clock_mode_24h,
        true,
    );
    let initial_clock = clock_str(clock_ok, &clock_buf, clock_len);

    // Place the full-screen surface at the origin and acknowledge the
    // configure serial it returns on the first commit.
    let mut serial = 0u64;
    if let Some((geometry_serial, _, _, _, _)) = client.set_geometry(surface, 0, 0, surf_w, surf_h)
    {
        serial = geometry_serial;
        log(b"[lucarne] surface placed\n");
    } else {
        log(b"[lucarne] set_geometry failed\n");
    }

    // Paint both ping-pong buffers so a later partial (blink) commit never
    // copies an unpainted slot.
    paint_both(&mut front, &mut back, &screen, term, true, initial_clock);

    // First frame: full damage, acknowledging the geometry serial.
    let mut commit_id = 1u64;
    match client.commit(surface, front.id, &[], true, serial, commit_id) {
        Some(result) => {
            if let Some(frame) = result.frame {
                serial = frame.serial;
            }
        }
        None => {
            log(b"[lucarne] first commit rejected\n");
            commit_id = 2;
            match client.commit(surface, front.id, &[], true, serial, commit_id) {
                Some(result) => {
                    if let Some(frame) = result.frame {
                        serial = frame.serial;
                    }
                }
                None => fatal(b"[lucarne] commit refused twice, giving up\n"),
            }
        }
    }
    log(b"[lucarne] login up\n");

    let mut stage = Stage {
        front,
        back,
        serial,
        commit_id,
        stale: false,
    };
    let mut applied_output = (out_w, out_h);
    let mut surface_focused = true;
    let mut cursor_visible = true;
    let mut cursor_shape = CURSOR_SHAPE_DEFAULT;
    let mut pointer = (0i32, 0i32);
    let mut pending = [0u8; PENDING_MAX];
    let mut pending_len = 0usize;

    loop {
        let prev_clock = clock_buf;
        let prev_clock_len = clock_len;
        let prev_clock_ok = clock_ok;
        let use_24h = clock_use_24h(&screen);
        clock_ok = update_clock(
            &mut clock_buf,
            &mut clock_len,
            &mut clock_sec,
            &mut clock_mode_24h,
            use_24h,
        );
        let clock_changed = prev_clock_ok != clock_ok
            || (clock_ok && (clock_buf != prev_clock || clock_len != prev_clock_len));
        let clock = clock_str(clock_ok, &clock_buf, clock_len);
        let pending_request = match &mut screen {
            Screen::Desktop(desktop) => desktop.take_output_request(),
            Screen::Login(_) => None,
        };
        if let Some((width, height)) = pending_request {
            let result = client.set_output_mode(width, height);
            let applied = result.is_ok();
            if let Screen::Desktop(desktop) = &mut screen {
                let _ = desktop.output_mode_result(width, height, result);
            }
            let cursor_on = cursor_visible && surface_focused && desktop_terminal_focused(&screen);
            let resized = sync_output_geometry(
                &mut client,
                &mut surface,
                &mut stage,
                &mut surf_w,
                &mut surf_h,
                &mut applied_output,
                &mut screen,
                term,
                clock,
                cursor_on,
                &mut pointer,
            );
            if !resized {
                repaint(&mut stage, &screen, term, cursor_on, clock);
                stage.present(&mut client, surface, &[], true);
            }
            sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
            if applied {
                logf(format_args!("[lucarne] resolution {}x{} applied\n", width, height));
            } else {
                logf(format_args!("[lucarne] resolution {}x{} failed\n", width, height));
            }
            continue;
        }
        let cursor_on = cursor_visible && surface_focused && desktop_terminal_focused(&screen);
        if sync_output_geometry(
            &mut client,
            &mut surface,
            &mut stage,
            &mut surf_w,
            &mut surf_h,
            &mut applied_output,
            &mut screen,
            term,
            clock,
            cursor_on,
            &mut pointer,
        ) {
            sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
            continue;
        }
        match client.recv(BLINK_TICK_NS) {
            Some(event) => match event {
                Event::InputBatch { batch, .. } => {
                    let mut dmg = Damage::new(surf_w, surf_h);
                    let mut login_full = false;
                    for record in batch.records() {
                        match record.event_type {
                            INPUT_EVENT_TEXT => {
                                if let Screen::Desktop(_) = screen {
                                    let len = (record.value.max(0) as usize).min(INPUT_TEXT_LEN);
                                    for &byte in &record.text[..len] {
                                        if pending_len < PENDING_MAX {
                                            pending[pending_len] = byte;
                                            pending_len += 1;
                                        }
                                    }
                                }
                            }
                            INPUT_EVENT_FOCUS_GAINED | INPUT_EVENT_FOCUS_LOST => {
                                surface_focused = record.event_type == INPUT_EVENT_FOCUS_GAINED;
                                if let Screen::Desktop(desktop) = &screen {
                                    if desktop.terminal_focused() {
                                        if let Some(origin) = desktop.terminal_origin() {
                                            dmg.add(cursor_rect(term, origin));
                                        }
                                    }
                                }
                            }
                            INPUT_EVENT_POINTER_MOTION => {
                                if record.flags & INPUT_FLAG_ABSOLUTE != 0 {
                                    pointer = (record.value, record.code as i32);
                                } else {
                                    // Relative motion: `code` is a signed dy in
                                    // a u16 field, so widen through i16.
                                    pointer.0 = pointer.0.saturating_add(record.value);
                                    pointer.1 =
                                        pointer.1.saturating_add(i32::from(record.code as i16));
                                }
                                match &mut screen {
                                    Screen::Login(login) => {
                                        if login.pointer_motion(pointer.0, pointer.1) {
                                            login_full = true;
                                        }
                                    }
                                    Screen::Desktop(desktop) => {
                                        dmg.merge(desktop.pointer_motion(pointer.0, pointer.1));
                                    }
                                }
                            }
                            INPUT_EVENT_POINTER_AXIS => match &mut screen {
                                Screen::Login(login) => {
                                    if login.pointer_axis(pointer.0, pointer.1, record.value) {
                                        login_full = true;
                                    }
                                }
                                Screen::Desktop(desktop) => {
                                    dmg.merge(desktop.pointer_axis(
                                        pointer.0,
                                        pointer.1,
                                        record.value,
                                    ));
                                }
                            },
                            INPUT_EVENT_POINTER_BUTTON => match &mut screen {
                                Screen::Login(login) => {
                                    if record.value != 0
                                        && login.pointer_press(
                                            pointer.0,
                                            pointer.1,
                                            record.code as u8,
                                            record.timestamp_ns,
                                        )
                                    {
                                        login_full = true;
                                    }
                                }
                                Screen::Desktop(desktop) => {
                                    if record.value != 0 {
                                        dmg.merge(desktop.pointer_press(
                                            pointer.0,
                                            pointer.1,
                                            record.code as u8,
                                            record.timestamp_ns,
                                        ));
                                    } else {
                                        dmg.merge(desktop.pointer_release());
                                    }
                                }
                            },
                            INPUT_EVENT_KEY => match &mut screen {
                                Screen::Login(login) => {
                                    if login.key_event(record.code, record.value != 0) {
                                        login_full = true;
                                    }
                                }
                                Screen::Desktop(desktop) => {
                                    dmg.merge(desktop.key_event(record.code, record.value != 0));
                                }
                            },
                            _ => {}
                        }
                    }

                    if pending_len > 0 {
                        if let Screen::Desktop(desktop) = &mut screen {
                            if desktop.terminal_focused() {
                                let dirty = shell.handle_bytes(term, &pending[..pending_len]);
                                if dirty {
                                    // Typing may scroll or erase anywhere in the
                                    // grid and `process_bytes` reports no per-cell
                                    // diff, so commit the whole surface: the
                                    // back buffer already holds a complete image.
                                    dmg.set_full();
                                }
                            } else if let Ok(text) = core::str::from_utf8(&pending[..pending_len]) {
                                dmg.merge(desktop.text_input(text));
                            }
                        }
                        pending_len = 0;
                    }
                    if login_full {
                        dmg.set_full();
                    }

                    let mut launch = None;
                    if let Screen::Login(login) = &mut screen {
                        launch = login.take_launch();
                    }
                    if let Some(target) = launch {
                        reset_terminal(term, &mut shell);
                        screen = Screen::Desktop(desktop_for_target(target, surf_w, surf_h));
                        clock_ok = refresh_clock(
                            &screen,
                            &mut clock_buf,
                            &mut clock_len,
                            &mut clock_sec,
                            &mut clock_mode_24h,
                        );
                        let clock = clock_str(clock_ok, &clock_buf, clock_len);
                        paint_both(
                            &mut stage.front,
                            &mut stage.back,
                            &screen,
                            term,
                            true,
                            clock,
                        );
                        stage.present(&mut client, surface, &[], true);
                        sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
                        log(b"[lucarne] desktop up\n");
                        continue;
                    }

                    let mut logged_out = false;
                    if let Screen::Desktop(desktop) = &mut screen {
                        logged_out = desktop.take_logout();
                    }
                    if logged_out {
                        reset_terminal(term, &mut shell);
                        screen = Screen::Login(Login::new(surf_w, surf_h));
                        clock_ok = refresh_clock(
                            &screen,
                            &mut clock_buf,
                            &mut clock_len,
                            &mut clock_sec,
                            &mut clock_mode_24h,
                        );
                        let clock = clock_str(clock_ok, &clock_buf, clock_len);
                        paint_both(
                            &mut stage.front,
                            &mut stage.back,
                            &screen,
                            term,
                            true,
                            clock,
                        );
                        stage.present(&mut client, surface, &[], true);
                        sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
                        log(b"[lucarne] logged out\n");
                        continue;
                    }

                    sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);

                    clock_ok = refresh_clock(
                        &screen,
                        &mut clock_buf,
                        &mut clock_len,
                        &mut clock_sec,
                        &mut clock_mode_24h,
                    );
                    let clock = clock_str(clock_ok, &clock_buf, clock_len);
                    if dmg.any {
                        let cursor_on =
                            cursor_visible && surface_focused && desktop_terminal_focused(&screen);
                        repaint(&mut stage, &screen, term, cursor_on, clock);
                        if dmg.full {
                            stage.present(&mut client, surface, &[], true);
                        } else {
                            stage.present(&mut client, surface, &dmg.rects[..dmg.count], false);
                        }
                    }
                }
                Event::Configure {
                    serial: configure_serial,
                    ..
                } => {
                    // The surface is the whole output: a configure is not a
                    // resize request, but its serial still has to be acked.
                    log(b"[lucarne] configure acknowledged\n");
                    stage.serial = configure_serial;
                    stage.stale = true;
                }
                Event::Geometry {
                    serial: geometry_serial,
                    ..
                } => {
                    stage.serial = geometry_serial;
                    stage.stale = true;
                }
                Event::CloseRequest { .. } => {
                    log(b"[lucarne] close requested\n");
                    client.close();
                    call::exit(0);
                }
                Event::OutputInfo { .. } => {
                    let cursor_on =
                        cursor_visible && surface_focused && desktop_terminal_focused(&screen);
                    if sync_output_geometry(
                        &mut client,
                        &mut surface,
                        &mut stage,
                        &mut surf_w,
                        &mut surf_h,
                        &mut applied_output,
                        &mut screen,
                        term,
                        clock,
                        cursor_on,
                        &mut pointer,
                    ) {
                        sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
                    }
                }
                Event::Error { .. } => {
                    log(b"[lucarne] server error event\n");
                }
                _ => {}
            },
            None => {
                // recv timeout: tick the desktop (toast expiry, focused-app
                // tick), then handle resync, clock change or cursor blink.
                let tick_damage = match &mut screen {
                    Screen::Desktop(desktop) => desktop.tick(now_monotonic_ns()),
                    Screen::Login(_) => Damage::new(surf_w, surf_h),
                };
                sync_cursor(&mut client, &screen, pointer, &mut cursor_shape);
                if stage.stale || clock_changed {
                    let cursor_on =
                        cursor_visible && surface_focused && desktop_terminal_focused(&screen);
                    repaint(&mut stage, &screen, term, cursor_on, clock);
                    stage.present(&mut client, surface, &[], true);
                    continue;
                }
                if tick_damage.any {
                    let cursor_on =
                        cursor_visible && surface_focused && desktop_terminal_focused(&screen);
                    repaint(&mut stage, &screen, term, cursor_on, clock);
                    if tick_damage.full {
                        stage.present(&mut client, surface, &[], true);
                    } else {
                        stage.present(
                            &mut client,
                            surface,
                            &tick_damage.rects[..tick_damage.count],
                            false,
                        );
                    }
                    continue;
                }
                let (popup, focused, origin) = match &screen {
                    Screen::Desktop(desktop) => (
                        desktop.popup_open(),
                        desktop.terminal_focused(),
                        desktop.terminal_origin(),
                    ),
                    Screen::Login(_) => continue,
                };
                if popup || !(surface_focused && focused) {
                    continue;
                }
                let Some(origin) = origin else {
                    continue;
                };
                cursor_visible = !cursor_visible;
                {
                    let stride = stage.back.stride as usize;
                    let width = stage.back.width;
                    let height = stage.back.height;
                    // SAFETY: `stage.back` mapping is live until `client.close`.
                    let pixels = unsafe { stage.back.pixels_mut() };
                    let mut canvas = Canvas::new(pixels, stride, width, height);
                    renderer::render_cell(
                        &mut canvas,
                        term,
                        term.cursor_row,
                        term.cursor_col,
                        cursor_visible,
                        origin,
                    );
                }
                let damage = [cursor_rect(term, origin)];
                stage.present(&mut client, surface, &damage, false);
            }
        }
    }
}

/// Full output as the surface size, clamped to [`MAX_SURFACE_DIM`].
///
/// The server's per-session quota is two output frames (`stride * height * 2`,
/// see `vasistas/src/main.rs` `main_loop`), so a full-screen surface and its
/// ping-pong pair always fit; no local byte budget is needed. `MAX_SURFACE_DIM`
/// is the only local clamp, for outputs larger than the protocol/backend cap.
fn surface_size(out_w: u32, out_h: u32) -> (u32, u32) {
    (out_w.min(MAX_SURFACE_DIM), out_h.min(MAX_SURFACE_DIM))
}

/// Allocate the two ping-pong buffers at `w`x`h` (stride `w * 4`).
fn alloc_pair(client: &mut Client, surface: u64, w: u32, h: u32) -> Option<(Buffer, Buffer)> {
    let front = alloc_buffer(client, surface, w, h, w * 4)?;
    let back = alloc_buffer(client, surface, w, h, w * 4)?;
    Some((front, back))
}

fn create_surface(client: &mut Client, width: u32, height: u32) -> Option<u64> {
    for _ in 0..100 {
        if let Some(surface) = client.create_surface(width, height, TITLE.as_bytes()) {
            return Some(surface);
        }
        sleep_ms(10);
    }
    None
}

fn alloc_buffer(
    client: &mut Client,
    surface: u64,
    width: u32,
    height: u32,
    stride: u32,
) -> Option<Buffer> {
    for _ in 0..100 {
        if let Some(buffer) = client.alloc_buffer(surface, width, height, stride) {
            return Some(buffer);
        }
        sleep_ms(10);
    }
    None
}

fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let mut rem = TimeSpec::zero();
    let _ = call::nanosleep(&req, &mut rem);
}

fn fatal(message: &[u8]) -> ! {
    log(message);
    call::exit(1)
}

/// Lucarne log lines: xterm 108 #87AF87, dark pastel green-grey.
const LOG_COLOR: &[u8] = b"\x1b[38;5;108m";
const LOG_RESET: &[u8] = b"\x1b[0m";

fn log(text: &[u8]) {
    let _ = call::write(2, LOG_COLOR);
    let _ = call::write(2, text);
    let _ = call::write(2, LOG_RESET);
}

fn logf(args: core::fmt::Arguments) {
    let text = alloc::format!("{}", args);
    log(text.as_bytes());
}
