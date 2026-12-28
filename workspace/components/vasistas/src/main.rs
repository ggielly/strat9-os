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

//! Native display server for strat9-os (jalon 4 of `docs/GUI_AUDIT_2026-11.md`).
//!
//! Binds `/srv/vasistas`, owns the screen exclusively (K5) and serves the
//! `vasistas-core` state machine: clients send `HELLO` on the server port and
//! receive every reply on the event port named in `HELLO.path` (A.1).
//!
//! This binary is the only module that knows `/dev/vasistas` and `DMG2`:
//!
//! - `allocate` maps an anonymous page-aligned region, exports it with
//!   `mem_region_export` and grants it to the client's `HELLO` pid.
//! - `composite` repaints each dirty screen rect in three steps. First the
//!   whole rect is filled with [`BACKGROUND_COLOR`], so a region no layer
//!   covers never keeps the previous frame's pixels. Then every intersecting
//!   row is copied from each layer's own mapping into the mapped framebuffer at
//!   the same screen offset, bottom layer first (bounded reads, checked
//!   offsets, no long-lived `&[u8]` over the mapping). Finally the software
//!   cursor is repainted over the framebuffer when the rect covered it, and one
//!   `DMG2` record per rect reports the damage for display 0.
//!
//! Assumptions of this slice: XRGB8888 native screen. `vasistas-core` places
//! each session in a fixed tile of the screen (4 columns x 2 rows) and hands
//! the backend screen-space rects already clipped to the output; `composite`
//! paints them bottom layer first. The backbuffer is one screen-sized
//! anonymous mapping.
//!
//! ## Resize
//!
//! Protocol v1 has no `CONFIGURE` *request*: `CONFIGURE` is a server event and
//! the only producer would be a backend-driven resize. The server therefore
//! never invents one; a client resizes by creating a new surface, as
//! `vasistas-demo` does. The core exposes `set_configure` for a future
//! backend-driven path.
//!
//! ## Volontairement hors périmètre
//!
//! - `CONFIGURE` n'est **pas déclenchable** : v1 n'a aucune requête de resize,
//!   donc le serveur n'émet jamais cet événement (le client recrée une
//!   surface).
//! - `CLOSE_REQUEST` n'est **pas émis** : il n'existe aucun chemin d'arrêt du
//!   serveur (pas de signal de shutdown dans cette tranche), donc aucun
//!   `CLOSE_REQUEST { reason = SHUTDOWN }` ne peut être produit. Le client
//!   traite `CLOSE_REQUEST` s'il en reçoit un (avenir).
//!
//! Fixed capacities, no global allocator, no panic on wire input.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

mod cursor_assets;

use core::{fmt::Write as _, panic::PanicInfo, slice};

use cursor_assets::{CURSOR_COUNT, CURSOR_HOTSPOTS, CURSOR_SHAPES};

use input_client::{Client as InputClient, Poll};
use input_protocol::{
    NormalizedEvent, INPUT_EVENT_KEY, INPUT_EVENT_POINTER_AXIS, INPUT_EVENT_POINTER_BUTTON,
    INPUT_EVENT_POINTER_MOTION, INPUT_EVENT_TEXT,
};
use strat9_syscall::{
    call,
    data::{
        IpcMessage, TimeSpec, WaitSource, WAIT_EVENT_HANGUP, WAIT_EVENT_READABLE,
        WAIT_SOURCE_HANDLE,
    },
    error::Error,
    number, syscall6,
};
use vasistas_backend::{encode, DamageSet, Region as OcclusionRegion};
use vasistas_core::{
    Backend, Layer, OutputModeError, PeerId, RegionHandle, Server, SessionId, SurfaceId, Transport,
};
use vasistas_protocol::{
    is_valid_event_path, Body, Header, InputBatch, InputRecord, Opcode, Rect, ERROR_BAD_FLAGS,
    ERROR_BAD_FORMAT, ERROR_BAD_LENGTH, ERROR_BAD_OBJECT, ERROR_BAD_STATE, ERROR_UNSUPPORTED, HEADER_LEN, INPUT_EVENT_FOCUS_GAINED, INPUT_EVENT_FOCUS_LOST,
    INPUT_FLAG_ABSOLUTE, MAX_MESSAGE_BYTES, MAX_RECTS,
};

/// Server namespace path (A.1).
const SERVER_PATH: &[u8] = b"/srv/vasistas";
/// Concurrent clients accepted by the adapter's transport table.
const MAX_PEERS: usize = 8;
/// Live pixel regions (A.6: 8 sessions x 16 buffers).
const MAX_REGIONS: usize = 128;
/// Page size for page-aligned region lengths.
const PAGE_SIZE: usize = 4096;
/// Receive budget per loop iteration (A.7: bounded work per turn).
const RECV_BUDGET: usize = 16;
/// Idle wait, in nanoseconds: the frame deadline when no event arrives. A
/// commit wakes the server port immediately, so this only paces housekeeping
/// (peer-queue flush, retired-region cleanup) at ~60 Hz instead of spinning.
const IDLE_NS: u64 = 16_000_000;
/// Log the counters every this many idle/served iterations (16 ms idle sleep:
/// about 60 s). A shorter period floods the serial line for no new evidence.
const LOG_EVERY: u64 = 3_750;
/// Consecutive ready-but-unserved turns before the loop backs off.
const STALL_LIMIT: u32 = 4;
/// Back-off sleep once [`STALL_LIMIT`] is reached, in nanoseconds.
const STALL_SLEEP_NS: u64 = 1_000_000;
/// Queued replies per peer before the newest is dropped (Jalon 5).
const PEER_QUEUE_FRAMES: usize = 8;
/// Protocol faults a peer may accumulate before it is disconnected (P0-1).
const FAULT_LIMIT: u32 = 8;
/// Protocol faults allowed inside [`FAULT_WINDOW_NS`] before disconnecting.
const FAULT_WINDOW_LIMIT: u32 = 4;
/// Sliding window for the burst fault limit (P0-1), in nanoseconds.
const FAULT_WINDOW_NS: u64 = 1_000_000_000;
/// Largest complete wire message, equal to `IpcMessage::PAYLOAD_CAPACITY`.
const MAX_MESSAGE: usize = 1008;
/// Software cursor side, in pixels. The click point of each shape is given by
/// [`CURSOR_HOTSPOTS`], not by the table's top-left corner.
const CURSOR_SIZE: u32 = 16;
/// One 16x16 XRGB8888 save-under buffer (the only copy kept to restore the
/// pixels hidden by the software cursor).
const CURSOR_SAVE_BYTES: usize = (CURSOR_SIZE * CURSOR_SIZE * 4) as usize;
/// Maximum damage rectangles coalesced into one `DMG2` message. Matches the
/// protocol commit cap, well below the kernel's 1024-rect limit.
const MAX_DAMAGE_RECTS: usize = MAX_RECTS;
/// Fallback background painted under every damaged rect before the layers.
///
/// The compositor owns no theme: a desktop client (Lucarne) paints its own
/// backdrop over this. This is only what a rect looks like when no layer
/// covers it, which must not be "whatever was there last frame".
pub(crate) const BACKGROUND_COLOR: u32 = 0x0020_2020; // XRGB8888, neutral dark grey
/// Occlusion-region capacity per damage rect. Overflow degrades to a superset
/// (overdraw, never a hole), so a small value is safe.
const REGION_CAPACITY: usize = 32;
/// A.3.1 object id of the single output. A.3.1 reserves object 0 for
/// connection-scoped messages, so the only output is numbered 1.
const DISPLAY_OUTPUT_ID: u64 = 1;
/// RAM kept free for the rest of the system when sizing the pixel budget.
const SYSTEM_RESERVE_BYTES: u64 = 64 * 1024 * 1024;
/// RAM kept free for the rescue console when sizing the pixel budget.
const RESCUE_RESERVE_BYTES: u64 = 32 * 1024 * 1024;
/// Smallest pixel budget offered to the core (A.6).
const MIN_GLOBAL_BUDGET_BYTES: u64 = 8 * 1024 * 1024;

const PROT_NONE: usize = 0;
const PROT_READ_WRITE: usize = 3;
const MAP_SHARED: usize = 1;
const MAP_PRIVATE: usize = 2;
const MAP_ANONYMOUS: usize = 0x20;

/// A pixel region exported to one client.
#[derive(Clone, Copy)]
struct Region {
    addr: usize,
    len: usize,
    export: usize,
    width: u32,
    height: u32,
    stride: u32,
}

/// The screen this server owns (`fb` is a mapped user address).
struct Screen {
    fb: usize,
    width: u32,
    height: u32,
    stride: u32,
    damage_fd: usize,
    display_fd: usize,
}

/// `vasistas_core::Backend` over `/dev/vasistas` and `DMG2`.
struct DisplayBackend {
    screen: Screen,
    regions: [Option<Region>; MAX_REGIONS],
    /// Pointer hotspot, in screen space. Starts at the screen centre.
    cursor_x: u32,
    cursor_y: u32,
    /// Selected A.3.1 cursor shape (`0..CURSOR_COUNT`).
    cursor_shape: u32,
    /// Set once the cursor has been painted over the framebuffer.
    cursor_drawn: bool,
    /// Pixels hidden by the software cursor, restored before any composite or
    /// cursor move. Replaces the old full-screen backbuffer.
    cursor_save: [u8; CURSOR_SAVE_BYTES],
    /// Set while `cursor_save` holds the pixels under the painted cursor.
    cursor_saved: bool,
    /// Accepted cursor moves since boot (bounded motion logging).
    motion_count: u32,
    /// Composites since boot (one-shot startup logging).
    composite_count: u32,
}

impl DisplayBackend {
    const fn new(screen: Screen) -> Self {
        Self {
            cursor_x: screen.width / 2,
            cursor_y: screen.height / 2,
            cursor_shape: 0,
            screen,
            regions: [None; MAX_REGIONS],
            cursor_drawn: false,
            cursor_save: [0; CURSOR_SAVE_BYTES],
            cursor_saved: false,
            motion_count: 0,
            composite_count: 0,
        }
    }

    fn region(&self, handle: RegionHandle) -> Option<&Region> {
        self.regions
            .iter()
            .flatten()
            .find(|region| region.export as u64 == handle.raw())
    }

    fn cursor_pos(&self) -> (u32, u32) {
        (self.cursor_x, self.cursor_y)
    }

    /// Top-left corner at which the current shape is painted, derived from the
    /// logical pointer position by subtracting the shape hotspot.
    ///
    /// The subtraction happens in `i32` so a hotspot can push the shape past
    /// the top/left edge without underflow; the result is then clamped to the
    /// screen and only then cast to `u32`.
    fn cursor_origin(&self) -> (u32, u32) {
        let (hotspot_x, hotspot_y) =
            CURSOR_HOTSPOTS[self.cursor_shape.min(CURSOR_COUNT as u32 - 1) as usize];
        let x = self.cursor_x as i32 - hotspot_x;
        let y = self.cursor_y as i32 - hotspot_y;
        let x = x.max(0) as u32;
        let y = y.max(0) as u32;
        (
            x.min(self.screen.width.saturating_sub(1)),
            y.min(self.screen.height.saturating_sub(1)),
        )
    }

    /// Visible part of the cursor shape, clipped to the screen.
    ///
    /// Invariant (a): the returned rect is exactly the visible part of the
    /// shape, i.e. the intersection of `[origin, origin + 16)` with the screen.
    /// Every caller (save-under, paint, `DMG2`) uses this one rect, so the
    /// pixels written, the pixels saved and the pixels reported coincide.
    fn cursor_rect(&self) -> Option<Rect> {
        let (x, y) = self.cursor_origin();
        if x >= self.screen.width || y >= self.screen.height {
            return None;
        }
        let width = (x + CURSOR_SIZE).min(self.screen.width) - x;
        let height = (y + CURSOR_SIZE).min(self.screen.height) - y;
        Some(Rect {
            x: x as i32,
            y: y as i32,
            w: width,
            h: height,
        })
    }

    /// Save the framebuffer pixels under `rect` (the cursor rectangle) so the
    /// cursor can be erased later without keeping a full-screen backbuffer.
    ///
    /// Invariant (b): `rect` is exactly [`Self::cursor_rect`], the visible part
    /// of the shape, so every painted pixel is saved and no stray pixel is.
    fn save_cursor(&mut self, rect: Rect) {
        let stride = self.screen.stride as usize;
        let row_bytes = rect.w as usize * 4;
        let fb_len = (self.screen.stride as u64) * (self.screen.height as u64);
        let mut offset = 0usize;
        let mut ok = true;
        for row in rect.y as usize..(rect.y as u32 + rect.h) as usize {
            let Some(src) = row
                .checked_mul(stride)
                .and_then(|row_off| row_off.checked_add(rect.x as usize * 4))
            else {
                ok = false;
                break;
            };
            let Some(src_end) = src.checked_add(row_bytes) else {
                ok = false;
                break;
            };
            let Some(save_end) = offset.checked_add(row_bytes) else {
                ok = false;
                break;
            };
            if src_end as u64 > fb_len || save_end > self.cursor_save.len() {
                ok = false;
                break;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(
                    (self.screen.fb as *const u8).add(src),
                    self.cursor_save.as_mut_ptr().add(offset),
                    row_bytes,
                );
            }
            offset = save_end;
        }
        self.cursor_saved = ok;
    }

    /// Restore the pixels hidden by the painted cursor, if any.
    ///
    /// Invariant (c): restores exactly [`Self::cursor_rect`] and only when the
    /// save-under is valid (`cursor_saved`), mirroring [`Self::save_cursor`].
    /// Leaves the framebuffer cursor-free and the cursor marked as not drawn.
    fn restore_cursor(&mut self) {
        if !self.cursor_saved {
            self.cursor_drawn = false;
            return;
        }
        if let Some(rect) = self.cursor_rect() {
            let stride = self.screen.stride as usize;
            let row_bytes = rect.w as usize * 4;
            let fb_len = (self.screen.stride as u64) * (self.screen.height as u64);
            let mut offset = 0usize;
            for row in rect.y as usize..(rect.y as u32 + rect.h) as usize {
                let Some(dst) = row
                    .checked_mul(stride)
                    .and_then(|row_off| row_off.checked_add(rect.x as usize * 4))
                else {
                    break;
                };
                let Some(dst_end) = dst.checked_add(row_bytes) else {
                    break;
                };
                let Some(save_end) = offset.checked_add(row_bytes) else {
                    break;
                };
                if dst_end as u64 > fb_len || save_end > self.cursor_save.len() {
                    break;
                }
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.cursor_save.as_ptr().add(offset),
                        (self.screen.fb as *mut u8).add(dst),
                        row_bytes,
                    );
                }
                offset = save_end;
            }
        }
        self.cursor_saved = false;
        self.cursor_drawn = false;
    }

    /// Paint the selected cursor shape over the framebuffer, clipped to `rect`.
    ///
    /// Invariant (d): writes only [`Self::cursor_rect`]; the origin comes from
    /// [`Self::cursor_origin`] and the loops are bounded by that same rect, so
    /// no pixel outside the saved area is touched.
    fn paint_cursor(&mut self, rect: Rect) {
        debug_assert_eq!(self.cursor_rect(), Some(rect));
        let stride = self.screen.stride as usize;
        let (x, y) = self.cursor_origin();
        let shape = &CURSOR_SHAPES[self.cursor_shape.min(CURSOR_COUNT as u32 - 1) as usize];
        for row in rect.y..(rect.y as u32 + rect.h) as i32 {
            let shape = &shape[(row as u32 - y) as usize];
            for col in rect.x..(rect.x as u32 + rect.w) as i32 {
                let style = shape[(col as u32 - x) as usize];
                if style == 0 {
                    continue;
                }
                let color = if style == 1 {
                    0x0000_0000u32
                } else {
                    0x00FF_FFFFu32
                };
                let offset = row as usize * stride + col as usize * 4;
                unsafe {
                    core::ptr::write_unaligned((self.screen.fb as *mut u32).add(offset / 4), color);
                }
            }
        }
    }

    /// Save-under then draw the cursor at its current position.
    fn paint_cursor_now(&mut self) {
        let Some(rect) = self.cursor_rect() else {
            return;
        };
        self.save_cursor(rect);
        self.paint_cursor(rect);
        self.cursor_drawn = true;
    }

    /// Clamp `(x, y)` to the screen, restore the old cursor, paint the new one
    /// and damage the affected rectangles. Returns the clamped position.
    fn move_cursor(&mut self, x: i32, y: i32) -> (u32, u32) {
        let max_x = self.screen.width.saturating_sub(1).min(i32::MAX as u32) as i32;
        let max_y = self.screen.height.saturating_sub(1).min(i32::MAX as u32) as i32;
        let x = x.clamp(0, max_x) as u32;
        let y = y.clamp(0, max_y) as u32;
        if x == self.cursor_x && y == self.cursor_y && self.cursor_drawn {
            return (x, y);
        }
        let old = if self.cursor_drawn {
            self.cursor_rect()
        } else {
            None
        };
        self.restore_cursor();
        self.cursor_x = x;
        self.cursor_y = y;
        let new = self.cursor_rect();
        self.paint_cursor_now();
        let mut damage = DamageSet::<MAX_DAMAGE_RECTS>::empty();
        if let Some(rect) = old {
            damage.include(rect);
        }
        if let Some(rect) = new {
            damage.include(rect);
        }
        self.send_damage_set(&damage);
        let count = self.motion_count.wrapping_add(1);
        self.motion_count = count;
        if count <= 3 {
            log(&format_args!("vasistas: motion #{} ({},{})", count, x, y));
        }
        if count == 1 {
            if let Some(rect) = new {
                log(&format_args!(
                    "vasistas: cursor rect ({},{},{},{})",
                    rect.x, rect.y, rect.w, rect.h
                ));
            }
        }
        (x, y)
    }

    /// Send one `DMG2` message for a coalesced damage set.
    fn send_damage_set(&mut self, damage: &DamageSet<MAX_DAMAGE_RECTS>) {
        if damage.is_empty() {
            return;
        }
        let mut rects = [Rect::default(); MAX_DAMAGE_RECTS];
        let mut count = 0usize;
        for rect in damage.iter() {
            rects[count] = rect;
            count += 1;
        }
        let mut message = [0u8; 8 + MAX_DAMAGE_RECTS * 8];
        match encode(0, &rects[..count], &mut message) {
            Ok(len) => {
                // The mapped framebuffer may be write-combining: a 16x16 cursor
                // write can sit in the WC buffer (a full-screen fill does not), so
                // fence the stores before the panel copy reads them.
                wc_fence();
                let written = call::write(self.screen.damage_fd, &message[..len]);
                // One-shot proof for a cursor-sized set: the damage message must
                // leave the server and the syscall must accept it.
                if rects[0].w <= 64 && rects[0].h <= 64 {
                    use core::sync::atomic::{AtomicBool, Ordering};
                    static SMALL_SEND_LOGGED: AtomicBool = AtomicBool::new(true);
                    if SMALL_SEND_LOGGED.swap(false, Ordering::Relaxed) {
                        match written {
                            Ok(n) => log(&format_args!(
                                "vasistas: dmg small n={} first=({},{},{},{}) len={} write={}",
                                count, rects[0].x, rects[0].y, rects[0].w, rects[0].h, len, n
                            )),
                            Err(error) => log(&format_args!(
                                "vasistas: dmg small n={} first=({},{},{},{}) len={} write=ERR {}",
                                count,
                                rects[0].x,
                                rects[0].y,
                                rects[0].w,
                                rects[0].h,
                                len,
                                error.name()
                            )),
                        }
                    }
                }
            }
            Err(_) => {
                use core::sync::atomic::{AtomicBool, Ordering};
                static ENCODE_FAIL_LOGGED: AtomicBool = AtomicBool::new(true);
                if count == 0 || (rects[0].w <= 64 && rects[0].h <= 64) {
                    if ENCODE_FAIL_LOGGED.swap(false, Ordering::Relaxed) {
                        log(&format_args!(
                            "vasistas: dmg encode FAILED n={} first=({},{},{},{})",
                            count, rects[0].x, rects[0].y, rects[0].w, rects[0].h
                        ));
                    }
                }
            }
        }
    }

    fn send_damage(&mut self, rects: &[Rect]) {
        let mut damage = DamageSet::<MAX_DAMAGE_RECTS>::empty();
        for rect in rects {
            if rect.w == 0 || rect.h == 0 || rect.x < 0 || rect.y < 0 {
                continue;
            }
            damage.include(*rect);
        }
        self.send_damage_set(&damage);
    }

    /// Fill the whole framebuffer with [`BACKGROUND_COLOR`], paint the cursor
    /// and present both as one `DMG2` set.
    ///
    /// The kernel's `/dev/vasistas/clear` clears the kernel surface but never
    /// updates the scanout plane, so without this the boot console pixels stay
    /// visible outside every damaged rect. Called once before the loop, it
    /// makes frame 0 already clean: backdrop and arrow at the screen centre.
    fn clear_screen(&mut self) {
        let screen = Rect {
            x: 0,
            y: 0,
            w: self.screen.width,
            h: self.screen.height,
        };
        let stride = self.screen.stride as usize;
        let fb_len = (self.screen.stride as u64) * (self.screen.height as u64);
        self.fill_screen_rect(screen, stride, fb_len);
        self.paint_cursor_now();
        let mut damage = DamageSet::<MAX_DAMAGE_RECTS>::empty();
        damage.include(screen);
        if let Some(cursor) = self.cursor_rect() {
            damage.include(cursor);
        }
        self.send_damage_set(&damage);
        log(&format_args!(
            "vasistas: cursor at ({},{}) shape {} saved={} drawn={}",
            self.cursor_x, self.cursor_y, self.cursor_shape, self.cursor_saved, self.cursor_drawn
        ));
    }

    /// Remap the display framebuffer after a kernel mode change.
    ///
    /// The new surface is mapped through the existing display fd before the old
    /// mapping is dropped, so a failed mmap leaves the current screen usable.
    fn remap_screen(&mut self, width: u32, height: u32, stride: u32) -> bool {
        if width == self.screen.width
            && height == self.screen.height
            && stride == self.screen.stride
        {
            return false;
        }
        if width == 0
            || height == 0
            || width > u16::MAX as u32
            || height > u16::MAX as u32
            || stride % 4 != 0
            || (stride as u64) < (width as u64) * 4
        {
            log(&format_args!(
                "vasistas: remap rejected invalid geometry {}x{} stride={}",
                width, height, stride
            ));
            return false;
        }
        let Some(new_size) = (stride as usize)
            .checked_mul(height as usize)
            .filter(|size| *size != 0)
        else {
            log_text(b"vasistas: remap rejected invalid size");
            return false;
        };
        // SAFETY: `display_fd` is the open `/dev/vasistas/0.0` handle owned by
        // this process; the kernel maps the current screen frames for `new_size`.
        let new_fb = match unsafe {
            syscall6(
                number::SYS_MMAP,
                0,
                new_size,
                PROT_READ_WRITE,
                MAP_SHARED,
                self.screen.display_fd,
                0,
            )
        } {
            Ok(addr) if addr != 0 => addr,
            _ => {
                log(&format_args!(
                    "vasistas: remap mmap failed ({} bytes), keeping old screen",
                    new_size
                ));
                return false;
            }
        };
        let old_size = (self.screen.stride as usize).saturating_mul(self.screen.height as usize);
        // SAFETY: the old framebuffer mapping was created by `open_screen` with
        // `MAP_SHARED` at `self.screen.fb`; its length is old stride * height.
        let _ = unsafe { call::funmap(self.screen.fb, old_size) };
        self.screen.fb = new_fb;
        self.screen.width = width;
        self.screen.height = height;
        self.screen.stride = stride;
        self.cursor_x = self.cursor_x.min(width - 1);
        self.cursor_y = self.cursor_y.min(height - 1);
        self.cursor_saved = false;
        self.cursor_drawn = false;
        self.clear_screen();
        log(&format_args!(
            "vasistas: remapped screen {}x{} stride={}",
            width, height, stride
        ));
        true
    }

    /// Fill one validated screen rect with [`BACKGROUND_COLOR`].
    ///
    /// Same bounds discipline as [`Self::copy_visible`]: every row is offset
    /// in u64 and checked against `fb_len` before any pointer arithmetic, and a
    /// row that fails the check is skipped rather than failing the frame. The
    /// framebuffer may not be aligned for wider stores, so each pixel is a
    /// plain 32-bit unaligned write: the cursor save-under still has to read
    /// the result back.
    fn fill_screen_rect(&mut self, rect: Rect, stride: usize, fb_len: u64) {
        let row_bytes = rect.w as u64 * 4;
        for row in rect.y as u64..rect.y as u64 + rect.h as u64 {
            let dest_end = row
                .checked_mul(stride as u64)
                .and_then(|offset| offset.checked_add(rect.x as u64 * 4))
                .and_then(|offset| offset.checked_add(row_bytes));
            let Some(dest_end) = dest_end else {
                continue;
            };
            if dest_end > fb_len {
                continue;
            }
            let dest_start = (dest_end - row_bytes) as usize;
            for col in 0..rect.w as usize {
                let offset = dest_start + col * 4;
                // SAFETY: the row was bounds-checked against the mapped
                // framebuffer (`fb_len`), and this server is single-threaded.
                unsafe {
                    core::ptr::write_unaligned(
                        (self.screen.fb as *mut u8).add(offset) as *mut u32,
                        BACKGROUND_COLOR,
                    );
                }
            }
        }
    }

    /// Copy the visible pieces of one layer into the mapped framebuffer.
    ///
    /// Only one destination copy is made: the old private backbuffer is gone,
    /// replaced by the 16x16 cursor save-under.
    fn copy_visible(
        &mut self,
        layer: Layer,
        region: Region,
        visible: &OcclusionRegion<REGION_CAPACITY>,
        stride: usize,
        fb_len: u64,
    ) {
        // Bounded view over the layer's own mapping: the server owns the
        // mapping, so no `SharedPixels` wrapper is needed, and the view never
        // outlives this layer's copy.
        // SAFETY: `allocate` mapped `region.len` bytes (>= `source_len`) at
        // `region.addr` and the entry is still live in the regions table.
        let Some(source_len) = (region.stride as usize).checked_mul(region.height as usize) else {
            return;
        };
        if source_len > region.len {
            return;
        }
        let source = unsafe { slice::from_raw_parts(region.addr as *const u8, source_len) };
        let source_stride = region.stride as u64;

        for hit in visible.iter() {
            let row_bytes = hit.w as usize * 4;
            let source_x = (hit.x as i64 - layer.x as i64) * 4;
            if source_x < 0 {
                continue;
            }
            let source_x = source_x as u64;
            let dest_x = hit.x as u64 * 4;
            for row in hit.y as u64..hit.y as u64 + hit.h as u64 {
                let source_end = (row - layer.y as u64)
                    .checked_mul(source_stride)
                    .and_then(|offset| offset.checked_add(source_x))
                    .and_then(|offset| offset.checked_add(row_bytes as u64));
                let dest_end = row
                    .checked_mul(stride as u64)
                    .and_then(|offset| offset.checked_add(dest_x))
                    .and_then(|offset| offset.checked_add(row_bytes as u64));
                let (source_end, dest_end) = match (source_end, dest_end) {
                    // Unreachable for a validated rect over a live region;
                    // skip the row instead of failing the frame.
                    (Some(source_end), Some(dest_end)) => (source_end, dest_end),
                    _ => continue,
                };
                if source_end > source.len() as u64 || dest_end > fb_len {
                    continue;
                }
                let source_start = (source_end - row_bytes as u64) as usize;
                let dest_start = (dest_end - row_bytes as u64) as usize;
                let Some(src) = source.get(source_start..source_start + row_bytes) else {
                    continue;
                };
                // SAFETY: the destination row was bounds-checked against the
                // mapped framebuffer (`fb_len`), it does not alias the source
                // mapping, and this server is single-threaded.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src.as_ptr(),
                        (self.screen.fb as *mut u8).add(dest_start),
                        row_bytes,
                    );
                }
            }
        }
    }
}

impl Backend for DisplayBackend {
    type Error = ();

    fn allocate(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        _format: u32,
    ) -> Result<RegionHandle, Self::Error> {
        if width == 0 || height == 0 || stride < width.saturating_mul(4) {
            return Err(());
        }
        let len = (stride as usize).checked_mul(height as usize).ok_or(())?;
        let len = len.checked_add(PAGE_SIZE - 1).ok_or(())? & !(PAGE_SIZE - 1);
        // Guard page before the buffer. The kernel's `reserve_region` merges a
        // new anonymous VMA into a preceding one with identical attributes, so
        // a buffer mapped right after the private backbuffer (or the previous
        // buffer) is folded into that VMA; `mem_region_export(addr)` then fails
        // EINVAL because there is no VMA that starts at `addr`. A one-page
        // PROT_NONE mapping in between gives the buffer a neighbour with
        // different attributes, keeping its own VMA and exportable base.
        let guard = match unsafe {
            syscall6(
                number::SYS_MMAP,
                0,
                PAGE_SIZE,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                0,
                0,
            )
        } {
            Ok(addr) if addr != 0 => Some(addr),
            _ => None,
        };
        let addr = unsafe {
            syscall6(
                number::SYS_MMAP,
                0,
                len,
                PROT_READ_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                0,
                0,
            )
        }
        .map_err(|_| {
            if let Some(guard) = guard {
                let _ = unsafe { call::funmap(guard, PAGE_SIZE) };
            }
            log_text(b"vasistas: buffer mmap failed");
            ()
        })?;
        if let Some(guard) = guard {
            let _ = unsafe { call::funmap(guard, PAGE_SIZE) };
        }
        if addr == 0 {
            log_text(b"vasistas: buffer mmap null");
            return Err(());
        }
        // The export walk requires every page to have an effective mapping:
        // anonymous mmap is lazy, so fault/zero the whole region first.
        // SAFETY: fresh RW anonymous mapping of `len` bytes owned here.
        unsafe {
            core::ptr::write_bytes(addr as *mut u8, 0, len);
        }
        let export = match call::mem_region_export(addr) {
            Ok(export) => export,
            Err(error) => {
                let _ = call::write(2, b"vasistas: export failed: ");
                let _ = call::write(2, error.name().as_bytes());
                let _ = call::write(2, b"\n");
                let _ = unsafe { call::funmap(addr, len) };
                return Err(());
            }
        };
        let slot = match self.regions.iter().position(|slot| slot.is_none()) {
            Some(slot) => slot,
            None => {
                let _ = call::handle_close(export);
                let _ = unsafe { call::funmap(addr, len) };
                return Err(());
            }
        };
        self.regions[slot] = Some(Region {
            addr,
            len,
            export,
            width,
            height,
            stride,
        });
        Ok(RegionHandle::new(export as u64))
    }

    fn free(&mut self, handle: RegionHandle) {
        let Some(slot) = self
            .regions
            .iter()
            .position(|slot| matches!(slot, Some(region) if region.export as u64 == handle.raw()))
        else {
            return;
        };
        if let Some(region) = self.regions[slot].take() {
            let _ = call::handle_close(region.export);
            let _ = unsafe { call::funmap(region.addr, region.len) };
        }
    }

    fn composite(&mut self, bottom_to_top: &[Layer], rects: &[Rect]) -> Result<(), Self::Error> {
        let stride = self.screen.stride as usize;
        let fb_len = (self.screen.stride as u64) * (self.screen.height as u64);
        let cursor_was_drawn = self.cursor_drawn;
        // Work on a cursor-free framebuffer: the pixels copied under the
        // cursor are the real content, and the save-under stays valid.
        self.restore_cursor();

        let mut damage = DamageSet::<MAX_DAMAGE_RECTS>::empty();
        let cursor = if cursor_was_drawn {
            self.cursor_rect()
        } else {
            None
        };

        for rect in rects {
            // Guard: the core clips every rect to the output, so anything
            // empty or out of bounds is skipped silently, never failed.
            if rect.w == 0
                || rect.h == 0
                || rect.x < 0
                || rect.y < 0
                || rect.x as u64 + rect.w as u64 > self.screen.width as u64
                || rect.y as u64 + rect.h as u64 > self.screen.height as u64
            {
                continue;
            }
            self.fill_screen_rect(*rect, stride, fb_len);
            let screen_rect = *rect;
            damage.include(screen_rect);

            // Occlusion culling (Photon's region model): paint top-to-bottom
            // and shrink `visited` by each layer, so a covered window is not
            // copied at all. Pixels already covered never reach the blit.
            let mut visited = OcclusionRegion::<REGION_CAPACITY>::from_rect(screen_rect);
            for layer in bottom_to_top.iter().rev() {
                if visited.is_empty() {
                    break;
                }
                // A handle missing from the regions table is skipped
                // silently: a log per frame would flood the serial line.
                let Some(region) = self.region(layer.region) else {
                    continue;
                };
                let region = *region;
                let layer_rect = Rect {
                    x: layer.x as i32,
                    y: layer.y as i32,
                    w: region.width,
                    h: region.height,
                };
                let visible = visited.intersect_rect(layer_rect);
                if !visible.is_empty() {
                    self.copy_visible(*layer, region, &visible, stride, fb_len);
                }
                visited.subtract(layer_rect);
            }
        }

        // Put the cursor back on top. `paint_cursor_now` writes it into the
        // framebuffer on every composite, so its rect must always be
        // re-presented too: today only a rect that happened to overlap the
        // cursor was re-damaged, which let the arrow disappear between frames.
        if cursor_was_drawn {
            self.paint_cursor_now();
            if let Some(cursor) = cursor {
                damage.include(cursor);
            }
        }
        self.send_damage_set(&damage);
        self.composite_count = self.composite_count.wrapping_add(1);
        if self.composite_count == 1 {
            log(&format_args!(
                "vasistas: first composite rects={} cursor_was_drawn={}",
                rects.len(),
                cursor_was_drawn
            ));
        }
        Ok(())
    }

    fn set_cursor_shape(&mut self, shape: u32) {
        // The protocol decoder only accepts the defined shapes; clamp anyway
        // so a future caller can never index `CURSOR_SHAPES` out of bounds.
        let shape = shape.min(CURSOR_COUNT as u32 - 1);
        if shape == self.cursor_shape {
            return;
        }
        let was_drawn = self.cursor_drawn;
        // Hotspots differ per shape, so restoring the old shape and painting
        // the new one can touch two different rects; damage both.
        let old = if was_drawn { self.cursor_rect() } else { None };
        self.restore_cursor();
        let was_shape = self.cursor_shape;
        self.cursor_shape = shape;
        log(&format_args!(
            "vasistas: cursor shape {} (was {}, drawn={})",
            shape, was_shape, was_drawn
        ));
        if !was_drawn {
            return;
        }
        let Some(rect) = self.cursor_rect() else {
            return;
        };
        self.paint_cursor_now();
        let mut rects = [Rect::default(); 2];
        let mut count = 0;
        if let Some(old) = old {
            rects[count] = old;
            count += 1;
        }
        rects[count] = rect;
        count += 1;
        self.send_damage(&rects[..count]);
    }
    fn set_output_mode(&mut self, width: u32, height: u32) -> Result<(), OutputModeError> {
        let modes_fd = match call::open("/dev/vasistas/modes", 0) {
            Ok(fd) => fd,
            Err(error) => {
                log(&format_args!(
                    "vasistas: open modes failed: {}",
                    error.name()
                ));
                return Err(OutputModeError::Internal);
            }
        };
        let mut modes = [0u8; 256];
        let count = match call::read(modes_fd, &mut modes) {
            Ok(count) => count,
            Err(error) => {
                let _ = call::close(modes_fd);
                log(&format_args!(
                    "vasistas: read modes failed: {}",
                    error.name()
                ));
                return Err(OutputModeError::Internal);
            }
        };
        let _ = call::close(modes_fd);
        if !supported_modes_contains(&modes[..count.min(modes.len())], width, height) {
            log(&format_args!(
                "vasistas: output mode {}x{} not in supported list",
                width, height
            ));
            return Err(OutputModeError::Unsupported);
        }
        let mut line = Line {
            buffer: [0; 192],
            len: 0,
        };
        let _ = line.write_fmt(format_args!("{}x{}", width, height));
        let mode_fd = match call::open("/dev/vasistas/mode", 2) {
            Ok(fd) => fd,
            Err(error) => {
                log(&format_args!(
                    "vasistas: open mode failed: {}",
                    error.name()
                ));
                return Err(OutputModeError::Internal);
            }
        };
        let result = call::write(mode_fd, &line.buffer[..line.len]);
        let _ = call::close(mode_fd);
        match result {
            Ok(count) if count == line.len => {
                log(&format_args!(
                    "vasistas: output mode set to {}x{}",
                    width, height
                ));
                Ok(())
            }
            Ok(_) => {
                log_text(b"vasistas: output mode short write");
                Err(OutputModeError::Invalid)
            }
            Err(Error::NotSupported) => {
                log_text(b"vasistas: output mode unsupported by adapter");
                Err(OutputModeError::Unsupported)
            }
            Err(Error::InvalidArgument) => {
                log_text(b"vasistas: output mode rejected as invalid");
                Err(OutputModeError::Invalid)
            }
            Err(error) => {
                log(&format_args!(
                    "vasistas: output mode write failed: {}",
                    error.name()
                ));
                Err(OutputModeError::Internal)
            }
        }
    }
}

/// True when a wire `ERROR` is a countable protocol fault (P0-1).
///
/// Decode failures and invalid-state rejections are faults;
/// `ERROR_NO_CREDIT` (flow control), `ERROR_QUOTA` (bounded quota pressure,
/// e.g. while rebuilding a surface after a mode switch) and `ERROR_INTERNAL`
/// (a server bug) are not disconnect-worthy.
fn is_protocol_fault(code: u32) -> bool {
    matches!(
        code,
        ERROR_BAD_FLAGS
            | ERROR_BAD_LENGTH
            | ERROR_BAD_OBJECT
            | ERROR_BAD_STATE
            | ERROR_BAD_FORMAT
            | ERROR_UNSUPPORTED
    )
}

/// Monotonic clock in nanoseconds for the fault window (P0-1); 0 on failure,
/// which only means the window never expires early.
fn monotonic_ns() -> u64 {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(0, &mut ts).is_ok() {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

/// One client's event port and its bounded reply queue.
///
/// `send` never blocks: frames that do not fit go to the queue and are
/// retried by [`PeerTransport::flush`] once per main-loop iteration. When the
/// queue is full the newest frame is dropped, so a slow client cannot stall
/// the server or grow memory (Jalon 5).
struct PeerTransport {
    port: usize,
    /// Set when the port can no longer be written: the peer is gone.
    dead: bool,
    /// Ring of queued complete messages; `qlen` valid frames from `qhead`.
    queue: [[u8; MAX_MESSAGE]; PEER_QUEUE_FRAMES],
    qlen: usize,
    qhead: usize,
    /// Frames dropped since the peer connected (diagnostic only).
    dropped: u32,
    /// True when the current message produced a countable protocol fault.
    turn_faulted: bool,
    /// Consecutive countable faults; reset by a clean message (P0-1).
    faults: u32,
    /// Countable faults inside the current [`FAULT_WINDOW_NS`] window.
    window_faults: u32,
    /// Monotonic timestamp (ns) at which the current fault window opened.
    window_start_ns: u64,
}

impl PeerTransport {
    fn new(port: usize) -> Self {
        Self {
            port,
            dead: false,
            queue: [[0; MAX_MESSAGE]; PEER_QUEUE_FRAMES],
            qlen: 0,
            qhead: 0,
            dropped: 0,
            turn_faulted: false,
            faults: 0,
            window_faults: 0,
            window_start_ns: 0,
        }
    }

    /// Start counting faults for one received message (P0-1).
    fn begin_turn(&mut self) {
        self.turn_faulted = false;
    }

    /// Mark the current message as a protocol fault (P0-1).
    fn fault(&mut self) {
        self.turn_faulted = true;
    }

    /// Close the current message and return true when the peer is over its
    /// fault budget and must be disconnected.
    ///
    /// State machine: a message that produced no countable fault resets the
    /// consecutive counter, so only a peer that keeps misbehaving builds up
    /// faults. `window_faults` counts faults in the last second and expires
    /// with wall time, catching a burst of four even if clean messages are
    /// interleaved. Disconnect on 8 consecutive faults or 4 faults within
    /// [`FAULT_WINDOW_NS`].
    fn end_turn(&mut self) -> bool {
        if !self.turn_faulted {
            self.faults = 0;
            return false;
        }
        let now = monotonic_ns();
        if self.window_faults == 0 || now.saturating_sub(self.window_start_ns) >= FAULT_WINDOW_NS {
            self.window_start_ns = now;
            self.window_faults = 0;
        }
        self.window_faults = self.window_faults.saturating_add(1);
        self.faults = self.faults.saturating_add(1);
        self.faults >= FAULT_LIMIT || self.window_faults >= FAULT_WINDOW_LIMIT
    }

    fn close(&mut self) {
        let _ = call::handle_close(self.port);
        self.port = 0;
    }

    /// Try to hand every queued frame to the port, never blocking.
    ///
    /// Stops at the first transiently full port (the rest stays queued) and
    /// marks the peer dead on any other error.
    fn flush(&mut self) {
        if self.dead {
            return;
        }
        while self.qlen > 0 {
            let mut msg = IpcMessage::new(0);
            {
                let frame = &self.queue[self.qhead];
                let len = u32::from_le_bytes([frame[12], frame[13], frame[14], frame[15]]) as usize;
                if len < HEADER_LEN || len > MAX_MESSAGE {
                    // Only `send` writes the queue, so this cannot happen;
                    // drop the frame instead of wedging the queue.
                    self.qhead = (self.qhead + 1) % PEER_QUEUE_FRAMES;
                    self.qlen -= 1;
                    continue;
                }
                msg.payload[..len].copy_from_slice(&frame[..len]);
            }
            match call::ipc_try_send(self.port, &msg) {
                Ok(_) => {
                    self.qhead = (self.qhead + 1) % PEER_QUEUE_FRAMES;
                    self.qlen -= 1;
                }
                Err(Error::Again | Error::Interrupted) => return,
                // BadHandle, closed port, ...: the peer can never answer.
                Err(_) => {
                    self.dead = true;
                    return;
                }
            }
        }
    }
}

impl Transport for PeerTransport {
    fn send(&mut self, message: &[u8]) {
        if self.dead || message.len() > MAX_MESSAGE {
            return;
        }
        if let Ok((header, body)) = Header::decode_message(message) {
            if header.opcode == Opcode::ERROR.value() {
                if let Ok(Body::Error { code, .. }) =
                    Body::decode(header.opcode, header.object_id, body)
                {
                    if is_protocol_fault(code) {
                        self.turn_faulted = true;
                    }
                    let _ = call::write(2, b"vasistas: wire ERROR code=");
                    let mut line = Line {
                        buffer: [0; 192],
                        len: 0,
                    };
                    let _ = line.write_fmt(format_args!("{}\n", code));
                    let _ = call::write(2, &line.buffer[..line.len]);
                }
            }
        }
        if self.qlen == PEER_QUEUE_FRAMES {
            // Queue full: drop the newest frame and keep draining the rest.
            if self.dropped == 0 {
                log_text(b"vasistas: peer queue full, dropping event");
            }
            self.dropped = self.dropped.saturating_add(1);
        } else {
            let tail = (self.qhead + self.qlen) % PEER_QUEUE_FRAMES;
            self.queue[tail][..message.len()].copy_from_slice(message);
            self.qlen += 1;
        }
        self.flush();
    }

    fn transfer_region(&mut self, server_region: u64) -> Option<u64> {
        // Grant to the owner of this peer's event port: the kernel resolves
        // the target, so `HELLO.pid` is never used and cannot be redirected to
        // a reused PID. Read/write only: no execute, no re-grant, no revoke.
        let rights = number::CAP_RIGHT_READ | number::CAP_RIGHT_WRITE;
        match call::handle_grant_to(server_region as usize, self.port, rights) {
            Ok(handle) => Some(handle as u64),
            Err(error) => {
                let _ = call::write(2, b"vasistas: grant failed: ");
                let _ = call::write(2, error.name().as_bytes());
                let _ = call::write(2, b"\n");
                None
            }
        }
    }
}

/// Shared static without `static mut` (whose references are UB-prone and
/// deny-by-default in edition 2024). The server process is single-threaded,
/// so the `Sync` impl is sound: only one execution context ever exists.
struct StaticCell<T>(core::cell::UnsafeCell<T>);

// SAFETY: `vasistas` is strictly single-threaded (no thread_create call, no
// interrupt handlers in userspace); the cell is only ever accessed from the
// one thread that runs `main_loop`.
unsafe impl<T> Sync for StaticCell<T> {}

impl<T> StaticCell<T> {
    const fn new(value: T) -> Self {
        Self(core::cell::UnsafeCell::new(value))
    }

    /// Raw pointer to the cell contents; the caller owns the aliasing rules.
    fn as_ptr(&self) -> *mut T {
        self.0.get()
    }
}

/// The core state machine (~54 KiB) lives in `.bss`: the user stack is 64 KiB.
/// Built in place through [`Server::init_at`] so no whole-state temporary is
/// pushed on the stack.
static SERVER: StaticCell<core::mem::MaybeUninit<Server<DisplayBackend>>> =
    StaticCell::new(core::mem::MaybeUninit::uninit());

/// Peer table, in `.bss` beside [`SERVER`]: each transport owns a 64 KiB reply
/// queue and the user stack is 64 KiB, so it cannot be a local.
static PEERS: StaticCell<[Option<(PeerId, PeerTransport)>; MAX_PEERS]> =
    StaticCell::new([const { None }; MAX_PEERS]);

fn trim_ascii(mut line: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = line {
        if first.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = line {
        if last.is_ascii_whitespace() {
            line = rest;
        } else {
            break;
        }
    }
    line
}

fn parse_mode_dimensions(line: &[u8]) -> Option<(u32, u32)> {
    let text = core::str::from_utf8(line).ok()?;
    let (width, height) = text.split_once('x').or_else(|| text.split_once('X'))?;
    if width.is_empty()
        || height.is_empty()
        || !width.bytes().all(|byte| byte.is_ascii_digit())
        || !height.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    Some((width.parse().ok()?, height.parse().ok()?))
}

fn supported_modes_contains(data: &[u8], width: u32, height: u32) -> bool {
    for line in data.split(|&byte| byte == b'\n') {
        let line = trim_ascii(line);
        if line.starts_with(b"current=") {
            continue;
        }
        if parse_mode_dimensions(line) == Some((width, height)) {
            return true;
        }
    }
    false
}

fn main_loop(server_port: usize, display: Screen) -> ! {
    let mut output_width = display.width;
    let mut output_height = display.height;
    let mut output_stride = display.stride;
    let backend = DisplayBackend::new(display);
    // SAFETY: single-threaded process, initialised once before the loop and
    // never aliased: `server` below is the only reference. `init_at` fills the
    // static in place.
    let server = unsafe { Server::init_at(&mut *SERVER.as_ptr(), backend) };
    // SAFETY: same single-threaded contract as `SERVER`; `peers` is the only
    // reference to the static and lives for the whole loop.
    let peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS] = unsafe { &mut *PEERS.as_ptr() };
    install_global_budget(server);
    // A.6: a ping-pong pair at output size must fit, so a full-screen client
    // is not capped below two buffers by the fixed 8 MiB floor.
    let output_pixels = (output_stride as usize).saturating_mul(output_height as usize);
    server
        .core_mut()
        .set_pixel_quota(output_pixels.saturating_mul(2));
    // The core clamps geometry and clips damage to the output: give it the
    // real screen size, not the tile-grid default.
    server
        .core_mut()
        .set_output_size(output_width, output_height);
    // The kernel's `/dev/vasistas/clear` clears the kernel surface but never
    // updates the scanout plane: without an explicit full-screen fill the boot
    // console stays visible outside every damaged rect. Paint the whole output
    // once, cursor included, so frame 0 is already clean.
    server.core_mut().backend_mut().clear_screen();
    let mut iterations: u64 = 0;
    // Set after a SET_OUTPUT_MODE request so the pending kernel mode change is remapped immediately.
    let mut output_change_pending = false;
    let mut focused: Option<(SessionId, SurfaceId)> = None;
    // P1-7: implicit server-side pointer capture: the surface that took the
    // primary press keeps receiving motion and the release until the button
    // comes back up. No protocol change, no client cooperation.
    let mut capture: Option<(SessionId, SurfaceId)> = None;
    // Vasistas is the active display server: it subscribes and takes input
    // focus as soon as it is bound. console-admin is the rescue path when
    // Vasistas is absent, so a missing input service is not fatal here.
    let mut input = match InputClient::open(1) {
        Some(client) => {
            if !client.request_focus() {
                log_text(b"vasistas: input focus request failed");
            }
            log_text(b"vasistas: input subscribed");
            Some(client)
        }
        None => {
            log_text(b"vasistas: input unavailable, display only");
            None
        }
    };
    let mut focus_epoch = input.as_ref().map_or(0, |client| client.focus_epoch());
    log_text(b"vasistas: loop");
    // Consecutive wakeups that reported a ready source but served nothing.
    let mut stalled: u32 = 0;
    let mut stall_logged = false;
    let mut last_stats = (usize::MAX, usize::MAX, usize::MAX, usize::MAX);
    let mut last_stats_iter: u64 = 0;

    loop {
        // Block on every source at once: the server port, each peer's event
        // port (hangup only) and inputd. No userspace liveness poll: a dead
        // client's port turns into WAIT_EVENT_HANGUP and the peer is dropped
        // below. IDLE_NS is the composition deadline.
        //
        // Peer event ports are never read by this server: they are the
        // clients' inbound queues, and the server only writes replies into
        // them. Asking for WAIT_EVENT_READABLE on them made the wait return
        // as soon as a reply (WELCOME, ACK, INPUT_BATCH...) was queued, i.e.
        // on the server's own writes, so the loop spun at ~500k turns/s and
        // starved every other task. Only a hangup is meaningful here.
        let mut sources = [WaitSource::default(); MAX_PEERS + 2];
        let mut map = [usize::MAX; MAX_PEERS + 2];
        let mut count = 1usize;
        sources[0] = WaitSource {
            kind: WAIT_SOURCE_HANDLE,
            events: WAIT_EVENT_READABLE,
            id: server_port as u64,
            revents: 0,
        };
        for (slot, entry) in peers.iter().enumerate() {
            let Some((_, transport)) = entry else {
                continue;
            };
            sources[count] = WaitSource {
                kind: WAIT_SOURCE_HANDLE,
                events: WAIT_EVENT_HANGUP,
                id: transport.port as u64,
                revents: 0,
            };
            map[count] = slot;
            count += 1;
        }
        let input_slot = input.as_ref().map(|client| {
            sources[count] = WaitSource {
                kind: WAIT_SOURCE_HANDLE,
                events: WAIT_EVENT_READABLE | WAIT_EVENT_HANGUP,
                id: client.port_handle() as u64,
                revents: 0,
            };
            count += 1;
            count - 1
        });
        let mut input_failed = false;
        let mut served_hangup = false;
        let wait = call::handle_wait_many(&mut sources[..count], IDLE_NS);
        if let Ok(ready) = wait {
            if sources[ready].revents & WAIT_EVENT_HANGUP as u64 != 0 {
                served_hangup = true;
                if Some(ready) == input_slot {
                    input_failed = true;
                } else if let Some(index) =
                    map.get(ready).copied().filter(|slot| *slot != usize::MAX)
                {
                    if let Some((peer, _)) = peers[index].as_ref() {
                        log(&format_args!("vasistas: peer gone"));
                        let peer = *peer;
                        let peer_session = server.session_of(peer);
                        let _ = server.disconnect(peer);
                        forget_focus(&mut focused, peer_session);
                        // The capture, if any, died with that peer's surfaces.
                        forget_focus(&mut capture, peer_session);
                        if let Some((_, mut transport)) = peers[index].take() {
                            transport.close();
                        }
                        let stats = server.core().stats();
                        log(&format_args!(
                            "vasistas: peer gone disconnect: sessions={} surfaces={} buffers={} used_bytes={}",
                            stats.sessions, stats.surfaces, stats.buffers, stats.used_bytes
                        ));
                    }
                }
            }
        }
        let mut drained = 0usize;
        for _ in 0..RECV_BUDGET {
            let mut msg = IpcMessage::new(0);
            match call::ipc_try_recv(server_port, &mut msg) {
                // SYS_IPC_TRY_RECV always returns 0: the payload is the
                // fixed-size IpcMessage, its own header gives the length.
                Ok(_) => drained += 1,
                Err(Error::Again | Error::Interrupted) => break,
                Err(_) => break,
            }
            let peer = PeerId::new(msg.sender);
            let mut slot = peer_slot(peers, peer);
            let Some((opcode, len)) = frame_shape(&msg.payload) else {
                log_text(b"vasistas: bad frame");
                // P0-1: a malformed/oversized frame from a known peer is a
                // protocol fault; the "bad frame" log stays rate-free because
                // the fault budget disconnects the sender after 8.
                if let Some(index) = slot {
                    let transport = &mut peers[index].as_mut().expect("slot known").1;
                    transport.begin_turn();
                    transport.fault();
                    if transport.end_turn() {
                        log_text(b"vasistas: peer fault limit, disconnecting");
                        drop_peer(server, peers, &mut focused, &mut capture, index, false);
                    }
                }
                continue;
            };
            let mut new_peer = false;

            if slot.is_none() {
                if opcode != Opcode::HELLO.value() {
                    // A.1: only HELLO may open a session. Ignore silently: a
                    // log line here would let one peer flood the serial line.
                    continue;
                }
                let Some(client_port) = connect_event_port(&msg.payload[HEADER_LEN..len]) else {
                    log_text(b"vasistas: HELLO event port connect failed");
                    continue;
                };
                log_text(b"vasistas: HELLO accepted");
                slot = peers.iter().position(|entry| entry.is_none());
                let Some(slot) = slot else {
                    // No adapter slot: let the core answer `ERROR QUOTA` on
                    // the event port instead of dropping the HELLO silently.
                    let mut refused = PeerTransport::new(client_port);
                    let _ = server.handle(peer, &msg.payload[..len], &mut refused);
                    refused.close();
                    continue;
                };
                peers[slot] = Some((peer, PeerTransport::new(client_port)));
                new_peer = true;
            }
            let slot = slot.expect("slot set above");
            let transport = &mut peers[slot].as_mut().expect("slot filled").1;
            // P0-1: one message = one turn; `send` marks countable `ERROR`
            // replies as faults and `end_turn` applies the disconnect budget.
            transport.begin_turn();
            let _ = server.handle(peer, &msg.payload[..len], transport);
            // A.3.1 `OUTPUT_INFO`: the adapter knows the output geometry and
            // the peer slot was just created, so announce it exactly once per
            // successful `HELLO` (object_id is the output, never 0 per A.3.1).
            if new_peer && server.session_of(peer).is_some() {
                let _ = send_event(
                    transport,
                    Opcode::OUTPUT_INFO,
                    DISPLAY_OUTPUT_ID,
                    &Body::OutputInfo {
                        width: output_width,
                        height: output_height,
                        stride: output_stride,
                        format: vasistas_protocol::FORMAT_XRGB8888,
                        scale: 1,
                    },
                );
            }
            let dead = transport.dead;
            let over_budget = transport.end_turn();
            let peer_session = server.session_of(peer);
            if over_budget {
                log_text(b"vasistas: peer fault limit, disconnecting");
                drop_peer(server, peers, &mut focused, &mut capture, slot, false);
                continue;
            }
            if dead || peer_session.is_none() {
                drop_peer(server, peers, &mut focused, &mut capture, slot, dead);
            }
            // A first accepted commit takes input focus while nobody holds it.
            if focused.is_none() && opcode == Opcode::COMMIT.value() {
                if let Some(session) = peer_session {
                    let surface = SurfaceId::from_raw(frame_object(&msg.payload[..len]));
                    if matches!(
                        server.core().surface(session, surface),
                        Ok(surface) if surface.current.is_some()
                    ) {
                        focused = Some((session, surface));
                        send_focus(
                            server,
                            peers,
                            (session, surface),
                            INPUT_EVENT_FOCUS_GAINED,
                            focus_epoch,
                        );
                    }
                }
            }
            if opcode == Opcode::SET_OUTPUT_MODE.value() {
                output_change_pending = true;
                break;
            }
        }

        // Jalon 5: drain every peer's reply queue once per turn, including
        // peers that sent nothing, so a transiently full port does not strand
        // its queued frames. A port that fails here is dropped like a dead
        // reply path.
        for index in 0..MAX_PEERS {
            let Some(transport) = peers[index].as_mut().map(|(_, transport)| transport) else {
                continue;
            };
            transport.flush();
            if !transport.dead {
                continue;
            }
            drop_peer(server, peers, &mut focused, &mut capture, index, true);
        }

        // Poll the kernel for a mode change every ~16 turns. The kernel's
        // display poll task already switched the scanout; remap our view and
        // tell every peer the new output geometry.
        if output_change_pending || iterations % 16 == 0 {
            output_change_pending = false;
            if let Some((width, height, bpp, stride, red, green, blue, _, _)) =
                read_screen_info()
            {
                if (width != output_width || height != output_height || stride != output_stride)
                    && bpp == 32
                    && (red, green, blue) == (16, 8, 0)
                {
                    if server
                        .core_mut()
                        .backend_mut()
                        .remap_screen(width, height, stride)
                    {
                        output_width = width;
                        output_height = height;
                        output_stride = stride;
                        server.core_mut().resize_output(width, height);
                        let pixels = (stride as usize).saturating_mul(height as usize);
                        server.core_mut().set_pixel_quota(pixels.saturating_mul(2));
                        for entry in peers.iter_mut() {
                            let Some((_, transport)) = entry else {
                                continue;
                            };
                            if transport.dead {
                                continue;
                            }
                            let _ = send_event(
                                transport,
                                Opcode::OUTPUT_INFO,
                                DISPLAY_OUTPUT_ID,
                                &Body::OutputInfo {
                                    width,
                                    height,
                                    stride,
                                    format: vasistas_protocol::FORMAT_XRGB8888,
                                    scale: 1,
                                },
                            );
                        }
                        log(&format_args!(
                            "vasistas: output resized to {}x{} stride={}",
                            width, height, stride
                        ));
                    }
                }
            }
        }

        // Geometry changes (move/minimize/restore/maximize/raise/lower) mark
        // screen rects dirty; repaint them once per turn, bottom layer first.
        let (dirty, dirty_len) = server.core_mut().take_screen_dirty();
        if dirty_len > 0 {
            let (layers, layers_len) = server.core_mut().layers_bottom_to_top();
            // Layers and rects were copied out, so the backend borrow cannot
            // alias the core state they were built from.
            let _ = server
                .core_mut()
                .backend_mut()
                .composite(&layers[..layers_len], &dirty[..dirty_len]);
        }

        // A focused surface hidden by MINIMIZE can no longer take input:
        // report FOCUS_LOST once and forget the focus.
        if let Some((session, surface)) = focused {
            match server.core().surface(session, surface) {
                Ok(record) if record.hidden => {
                    send_focus(
                        server,
                        peers,
                        (session, surface),
                        INPUT_EVENT_FOCUS_LOST,
                        focus_epoch,
                    );
                    focused = None;
                    log(&format_args!("vasistas: focus lost: surface hidden"));
                }
                Ok(record) if record.destroyed => {
                    focused = None;
                    log(&format_args!("vasistas: focus cleared: surface destroyed"));
                }
                Err(_) => {
                    focused = None;
                    log(&format_args!("vasistas: focus cleared: surface removed"));
                }
                Ok(_) => {}
            }
        }

        // P1-7: an implicit capture dies with its surface. MINIMIZE hides it
        // and DESTROY frees it; re-validating once per turn means a release
        // that can never arrive cannot pin motion to a dead target. This also
        // covers a surface destroyed by a peer message handled above.
        if let Some((session, surface)) = capture {
            if !matches!(
                server.core().surface(session, surface),
                Ok(record) if !record.hidden && !record.destroyed
            ) {
                capture = None;
            }
        }

        // The client mapping dies with its process; freed once per iteration
        // (including after a dead-peer disconnect, which retires regions) so
        // an idle server never keeps them alive.
        while let Some(region) = server.take_retired() {
            server.free_retired(region);
        }

        // Consecutive POINTER_MOTION records in this iteration are coalesced
        // into one pending group so a burst costs a single move_cursor/DMG2.
        // Declared per iteration; flushed before non-motion records and at
        // the end of the input phase.
        let mut pending_motion: Option<PendingMotion> = None;
        // Input (A.5): at most `RECV_BUDGET` pending batches per turn.
        let mut input_events = 0usize;
        if let Some(client) = input.as_mut() {
            for _ in 0..RECV_BUDGET {
                match client.poll() {
                    Poll::Empty => break,
                    Poll::Error => {
                        flush_motion(
                            server,
                            peers,
                            &mut focused,
                            &mut capture,
                            focus_epoch,
                            &mut pending_motion,
                        );
                        input_events += 1;
                        // Malformed payload or failed port: the adapter drops
                        // the input client (the port is lost), so report
                        // SERVICE_CHANGED and release display focus. A batch
                        // dropped by a full peer queue never reaches here and
                        // never invents a reset.
                        send_input_reset(
                            server,
                            peers,
                            &focused,
                            focus_epoch,
                            vasistas_protocol::INPUT_RESET_SERVICE_CHANGED,
                        );
                        focused = None;
                        // The input port is gone: no release can ever arrive,
                        // so an active capture must not outlive it.
                        capture = None;
                        input_failed = true;
                        break;
                    }
                    Poll::Reset {
                        focus_epoch: epoch,
                        reason,
                    } => {
                        flush_motion(
                            server,
                            peers,
                            &mut focused,
                            &mut capture,
                            focus_epoch,
                            &mut pending_motion,
                        );
                        input_events += 1;
                        // Keep focus, adopt the new epoch the input server
                        // expects and forward the reset reason.
                        focus_epoch = epoch;
                        send_input_reset(
                            server,
                            peers,
                            &focused,
                            focus_epoch,
                            reset_reason(reason),
                        );
                    }
                    Poll::Batch(batch) => {
                        input_events += 1;
                        for record in batch.records() {
                            queue_input(
                                server,
                                peers,
                                &mut focused,
                                &mut capture,
                                focus_epoch,
                                &mut pending_motion,
                                record,
                            );
                        }
                    }
                }
            }
            flush_motion(
                server,
                peers,
                &mut focused,
                &mut capture,
                focus_epoch,
                &mut pending_motion,
            );
        }
        if input_failed {
            log_text(b"vasistas: input port error, display only");
            input = None;
        }

        // Spin guard: a ready wait that served nothing means the readiness
        // was stale or a source cannot be drained here (kernel glitch or a
        // source this loop does not own). Never let that starve the machine:
        // after a few turns back off with a bounded sleep.
        if wait.is_ok() && drained == 0 && input_events == 0 && !served_hangup {
            stalled += 1;
            if stalled >= STALL_LIMIT {
                stalled = 0;
                if !stall_logged {
                    log_text(b"vasistas: wait ready without progress, throttling");
                    stall_logged = true;
                }
                let request = TimeSpec {
                    tv_sec: 0,
                    tv_nsec: STALL_SLEEP_NS as i64,
                };
                let _ = call::nanosleep(&request, &mut TimeSpec::zero());
            }
        } else {
            stalled = 0;
        }

        iterations = iterations.wrapping_add(1);
        // Counters are diagnostic: report a change immediately, otherwise at
        // most once per idle period. Logging every fixed number of turns
        // turns a busy loop into a serial flood.
        let stats = server.core().stats();
        let snapshot = (
            stats.sessions,
            stats.surfaces,
            stats.buffers,
            stats.used_bytes,
        );
        if snapshot != last_stats || iterations.wrapping_sub(last_stats_iter) >= LOG_EVERY {
            log(&format_args!(
                "vasistas: sessions={} surfaces={} buffers={} used_bytes={}",
                stats.sessions, stats.surfaces, stats.buffers, stats.used_bytes
            ));
            last_stats = snapshot;
            last_stats_iter = iterations;
        }
    }
}

/// Opcode and declared frame length of an IPC payload, or `None` when the
/// frame is not a complete `S9DP` message that fits the payload.
fn frame_shape(payload: &[u8]) -> Option<(u16, usize)> {
    if payload.len() < HEADER_LEN {
        return None;
    }
    if u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]])
        != vasistas_protocol::MAGIC
    {
        return None;
    }
    let len = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]) as usize;
    if len < HEADER_LEN || len > MAX_MESSAGE || len > payload.len() {
        return None;
    }
    let opcode = u16::from_le_bytes([payload[8], payload[9]]);
    Some((opcode, len))
}

fn peer_slot(peers: &[Option<(PeerId, PeerTransport)>; MAX_PEERS], peer: PeerId) -> Option<usize> {
    peers
        .iter()
        .position(|entry| matches!(entry, Some((known, _)) if *known == peer))
}

/// `object_id` of a complete frame whose total length is `len`.
fn frame_object(payload: &[u8]) -> u64 {
    if payload.len() < 24 {
        return 0;
    }
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&payload[16..24]);
    u64::from_le_bytes(bytes)
}

/// Drop `slot` when it names `session` (its peer went away).
///
/// Used for both `focused` and the P1-7 `capture`: same `(session, surface)`
/// shape, same invalidation rule.
fn forget_focus(focused: &mut Option<(SessionId, SurfaceId)>, session: Option<SessionId>) {
    if let (Some((focus, _)), Some(session)) = (*focused, session) {
        if focus == session {
            *focused = None;
        }
    }
}

/// Close a peer's session and its transport, then log the counters once.
///
/// `dead` only distinguishes a failed transport from a peer that left cleanly
/// in the log; the session is closed either way.
fn drop_peer(
    server: &mut Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    focused: &mut Option<(SessionId, SurfaceId)>,
    capture: &mut Option<(SessionId, SurfaceId)>,
    index: usize,
    dead: bool,
) {
    let Some(peer) = peers[index].as_ref().map(|(peer, _)| *peer) else {
        return;
    };
    let peer_session = server.session_of(peer);
    if peer_session.is_some() {
        let _ = server.disconnect(peer);
    }
    forget_focus(focused, peer_session);
    // P1-7: a capture naming a surface of this session is stale; dropping it
    // here keeps the next motion from being routed to a vanished peer.
    forget_focus(capture, peer_session);
    let stats = server.core().stats();
    log(&format_args!(
        "vasistas: drop peer dead={} session={} sessions={} surfaces={} buffers={} used_bytes={}",
        dead,
        server.session_of(peer).is_some(),
        stats.sessions,
        stats.surfaces,
        stats.buffers,
        stats.used_bytes
    ));
    if let Some((_, mut transport)) = peers[index].take() {
        transport.close();
    }
}

/// Peer slot serving `session`, if any.
fn peer_index(
    server: &Server<DisplayBackend>,
    peers: &[Option<(PeerId, PeerTransport)>; MAX_PEERS],
    session: SessionId,
) -> Option<usize> {
    (0..MAX_PEERS).find(|&index| {
        peers[index]
            .as_ref()
            .and_then(|(peer, _)| server.session_of(*peer))
            == Some(session)
    })
}

/// Encode one spontaneous event and hand it to a peer transport.
///
/// Returns `false` when the body cannot be encoded, so the caller can ignore a
/// diagnostic failure. `request_id` is always `0` (A.3.1 events).
fn send_event(transport: &mut PeerTransport, opcode: Opcode, object: u64, body: &Body<'_>) -> bool {
    let mut message = [0u8; MAX_MESSAGE_BYTES as usize];
    let Ok(body_len) = body.encode(&mut message[HEADER_LEN..]) else {
        return false;
    };
    let total = HEADER_LEN + body_len;
    let header = Header {
        opcode: opcode.value(),
        flags: 0,
        message_bytes: total as u32,
        object_id: object,
        request_id: 0,
    };
    if header.encode(&mut message).is_err() {
        return false;
    }
    transport.send(&message[..total]);
    true
}

/// Encode one `INPUT_BATCH` for `object` and hand it to peer `index`.
fn send_batch(
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    index: usize,
    object: u64,
    batch: &InputBatch,
) {
    let Some((_, transport)) = peers[index].as_mut() else {
        return;
    };
    let _ = send_event(
        transport,
        Opcode::INPUT_BATCH,
        object,
        &Body::InputBatch(*batch),
    );
}

/// A.3.1 `INPUT_RESET`: tell the focused surface's client to resynchronise.
///
/// `focus_epoch` is the epoch the client must adopt; `reason` is one of the
/// protocol `INPUT_RESET_*` constants. A dropped input batch never invents a
/// reset: only an explicit input reset or the loss of the input port does.
fn send_input_reset(
    server: &Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    focused: &Option<(SessionId, SurfaceId)>,
    focus_epoch: u32,
    reason: u32,
) {
    let Some((session, surface)) = *focused else {
        return;
    };
    if server.core().surface(session, surface).is_err() {
        return;
    }
    let Some(index) = peer_index(server, peers, session) else {
        return;
    };
    let Some((_, transport)) = peers[index].as_mut() else {
        return;
    };
    let _ = send_event(
        transport,
        Opcode::INPUT_RESET,
        surface.raw(),
        &Body::InputReset {
            focus_epoch,
            reason,
        },
    );
}

/// Map an input-protocol `RESET_REASON_*` to the display `INPUT_RESET` reason.
///
/// Both protocols assign `1` to RESYNC and `2` to SERVICE_CHANGED; unknown
/// values fall back to RESYNC, which is the safe "resynchronise" signal.
fn reset_reason(reason: u32) -> u32 {
    match reason {
        input_protocol::RESET_REASON_SERVICE_CHANGED => {
            vasistas_protocol::INPUT_RESET_SERVICE_CHANGED
        }
        _ => vasistas_protocol::INPUT_RESET_RESYNC,
    }
}

/// Forward one record to `surface`'s session, when both still exist.
fn send_input(
    server: &Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    session: SessionId,
    surface: SurfaceId,
    record: InputRecord,
    focus_epoch: u32,
) {
    if server.core().surface(session, surface).is_err() {
        return;
    }
    let Some(index) = peer_index(server, peers, session) else {
        return;
    };
    let mut batch = InputBatch::default();
    batch.focus_epoch = focus_epoch;
    batch.count = 1;
    batch.records[0] = record;
    send_batch(peers, index, surface.raw(), &batch);
}

/// Send one synthetic focus record (`FOCUS_GAINED`/`FOCUS_LOST`).
fn send_focus(
    server: &Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    target: (SessionId, SurfaceId),
    event_type: u16,
    focus_epoch: u32,
) {
    let mut record = InputRecord::default();
    record.event_type = event_type;
    send_input(server, peers, target.0, target.1, record, focus_epoch);
}

/// Coalesced pointer-motion run pending within one main-loop iteration.
/// Relative deltas accumulate in `dx`/`dy`; absolute motion keeps the last
/// record (last position wins).
struct PendingMotion {
    event: NormalizedEvent,
    text: [u8; input_protocol::INPUT_TEXT_LEN],
    absolute: bool,
    dx: i32,
    dy: i32,
}

/// Emit the pending motion group as a single `handle_input` call (one
/// `move_cursor`/DMG2). Relative deltas are clamped to the i16 wire range,
/// `code` carrying dy as a signed i16.
fn flush_motion(
    server: &mut Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    focused: &mut Option<(SessionId, SurfaceId)>,
    capture: &mut Option<(SessionId, SurfaceId)>,
    focus_epoch: u32,
    pending: &mut Option<PendingMotion>,
) {
    let Some(mut motion) = pending.take() else {
        return;
    };
    if !motion.absolute {
        let dx = motion.dx.clamp(i16::MIN as i32, i16::MAX as i32);
        let dy = motion.dy.clamp(i16::MIN as i32, i16::MAX as i32);
        motion.event.value = dx;
        motion.event.code = dy as i16 as u16;
    }
    handle_input(
        server,
        peers,
        focused,
        capture,
        focus_epoch,
        &motion.event,
        motion.text,
    );
}

/// Route one input record: same-kind consecutive motion coalesces; mixed
/// absolute/relative motion flushes the pending group first to preserve
/// exact ordering; any non-motion event flushes pending motion first.
fn queue_input(
    server: &mut Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    focused: &mut Option<(SessionId, SurfaceId)>,
    capture: &mut Option<(SessionId, SurfaceId)>,
    focus_epoch: u32,
    pending: &mut Option<PendingMotion>,
    record: &input_protocol::InputRecord,
) {
    if record.event.event_type == INPUT_EVENT_POINTER_MOTION {
        let absolute = record.event.flags & INPUT_FLAG_ABSOLUTE != 0;
        let mixed = match pending.as_ref() {
            Some(current) => current.absolute != absolute,
            None => false,
        };
        if mixed {
            flush_motion(
                server,
                peers,
                focused,
                capture,
                focus_epoch,
                pending,
            );
        }
        if absolute {
            // Last absolute position wins; keep its metadata.
            *pending = Some(PendingMotion {
                event: record.event,
                text: record.text,
                absolute: true,
                dx: 0,
                dy: 0,
            });
        } else if let Some(motion) = pending.as_mut() {
            motion.dx = motion.dx.saturating_add(record.event.value);
            motion.dy = motion
                .dy
                .saturating_add(i32::from(record.event.code as i16));
            // Latest metadata wins; the delta lives in dx/dy until flush.
            motion.event = record.event;
            motion.text = record.text;
        } else {
            *pending = Some(PendingMotion {
                event: record.event,
                text: record.text,
                absolute: false,
                dx: record.event.value,
                dy: i32::from(record.event.code as i16),
            });
        }
        return;
    }
    flush_motion(
        server,
        peers,
        focused,
        capture,
        focus_epoch,
        pending,
    );
    handle_input(
        server,
        peers,
        focused,
        capture,
        focus_epoch,
        &record.event,
        record.text,
    );
}

/// One input record: cursor, focus and forwarding.
fn handle_input(
    server: &mut Server<DisplayBackend>,
    peers: &mut [Option<(PeerId, PeerTransport)>; MAX_PEERS],
    focused: &mut Option<(SessionId, SurfaceId)>,
    capture: &mut Option<(SessionId, SurfaceId)>,
    focus_epoch: u32,
    event: &NormalizedEvent,
    text: [u8; input_protocol::INPUT_TEXT_LEN],
) {
    let record = InputRecord {
        timestamp_ns: event.timestamp_ns,
        sequence: event.sequence,
        device_id: event.device_id,
        event_type: event.event_type,
        code: event.code,
        value: event.value,
        flags: event.flags,
        text,
    };

    match event.event_type {
        INPUT_EVENT_POINTER_MOTION => {
            let (x, y) = if event.flags & INPUT_FLAG_ABSOLUTE != 0 {
                (event.value, event.code as i32)
            } else {
                let (cursor_x, cursor_y) = server.backend().cursor_pos();
                (
                    (cursor_x as i32).saturating_add(event.value),
                    // `code` carries dy as a *signed* i16 in a u16 field:
                    // widening it straight to i32 turns -1 into 65535 and pins
                    // the pointer to the bottom edge.
                    (cursor_y as i32).saturating_add(i32::from(event.code as i16)),
                )
            };
            let (x, y) = server.backend_mut().move_cursor(x, y);
            // P1-7 implicit capture: while a primary button is held, motion
            // keeps flowing to the surface that took the press even once the
            // pointer has left it. Coordinates are surface-local and saturate
            // at the surface edge (a drag cannot report past the boundary).
            if let Some((session, surface)) = *capture {
                let live = matches!(
                    server.core().surface(session, surface),
                    Ok(record) if !record.hidden && !record.destroyed
                );
                if live {
                    if let (Ok(origin), Ok(shape)) = (
                        server.core().surface_origin(session, surface),
                        server.core().surface(session, surface),
                    ) {
                        let local_x = (i64::from(x) - i64::from(origin.0))
                            .clamp(0, i64::from(shape.width.saturating_sub(1)));
                        let local_y = (i64::from(y) - i64::from(origin.1))
                            .clamp(0, i64::from(shape.height.saturating_sub(1)));
                        let mut record = record;
                        record.flags = INPUT_FLAG_ABSOLUTE;
                        record.value = local_x as i32;
                        record.code = local_y as u16;
                        send_input(server, peers, session, surface, record, focus_epoch);
                    }
                    return;
                }
                // Stale target (destroyed, hidden or its peer gone): drop the
                // capture and fall back to ordinary picking below.
                *capture = None;
            }
            let Some((session, surface)) = server.core().surface_at(x, y) else {
                return;
            };
            let Ok(origin) = server.core().surface_origin(session, surface) else {
                return;
            };
            let Ok(shape) = server.core().surface(session, surface) else {
                return;
            };
            let (local_x, local_y) = (x - origin.0, y - origin.1);
            if local_x >= shape.width || local_y >= shape.height {
                return;
            }
            let mut record = record;
            record.flags = INPUT_FLAG_ABSOLUTE;
            record.value = local_x as i32;
            record.code = local_y as u16;
            send_input(server, peers, session, surface, record, focus_epoch);
        }
        INPUT_EVENT_POINTER_BUTTON => {
            let (x, y) = server.backend().cursor_pos();
            let primary = event.code == 0;
            // A primary release always ends the implicit capture, and it goes
            // to the surface that took the press: forwarding it to whatever is
            // under the pointer would hand a half-drag to another client.
            if primary && event.value == 0 {
                if let Some(captured) = capture.take() {
                    send_input(server, peers, captured.0, captured.1, record, focus_epoch);
                    return;
                }
            }
            if let Some(target) = server.core().surface_at(x, y) {
                // INVARIANT: a client always learns the press position before
                // the press. Clients track the pointer from MOTION only, so a
                // click after a focus change (or before any motion reached this
                // surface) would otherwise land at a stale position (M-3).
                if let (Ok(origin), Ok(shape)) = (
                    server.core().surface_origin(target.0, target.1),
                    server.core().surface(target.0, target.1),
                ) {
                    let (local_x, local_y) = (x.wrapping_sub(origin.0), y.wrapping_sub(origin.1));
                    if local_x < shape.width && local_y < shape.height && local_y <= u16::MAX as u32
                    {
                        let mut motion = record;
                        motion.event_type = INPUT_EVENT_POINTER_MOTION;
                        motion.flags = INPUT_FLAG_ABSOLUTE;
                        motion.value = local_x as i32;
                        motion.code = local_y as u16;
                        send_input(server, peers, target.0, target.1, motion, focus_epoch);
                    }
                }
                if *focused != Some(target) {
                    if let Some(old) = *focused {
                        send_focus(server, peers, old, INPUT_EVENT_FOCUS_LOST, focus_epoch);
                    }
                    send_focus(server, peers, target, INPUT_EVENT_FOCUS_GAINED, focus_epoch);
                    *focused = Some(target);
                }
                send_input(server, peers, target.0, target.1, record, focus_epoch);
                // P1-7: the surface that accepted a primary press grabs the
                // pointer until the matching release.
                if primary && event.value != 0 {
                    *capture = Some(target);
                }
            }
        }
        INPUT_EVENT_KEY | INPUT_EVENT_TEXT => {
            if let Some((session, surface)) = *focused {
                send_input(server, peers, session, surface, record, focus_epoch);
            }
        }
        INPUT_EVENT_POINTER_AXIS => {
            let (x, y) = server.backend().cursor_pos();
            if let Some((session, surface)) = server.core().surface_at(x, y) {
                send_input(server, peers, session, surface, record, focus_epoch);
            }
        }
        _ => {}
    }
}

/// Decode `HELLO.path` and connect to the client's event port.
fn connect_event_port(body: &[u8]) -> Option<usize> {
    match Body::decode(Opcode::HELLO.value(), 0, body).ok()? {
        Body::Hello { path, .. } if is_valid_event_path(path) => call::ipc_connect(path).ok(),
        _ => None,
    }
}

/// Read the screen geometry and presentation capabilities from
/// `/dev/vasistas/info`.
fn read_screen_info() -> Option<(u32, u32, u8, u32, u8, u8, u8, bool, bool)> {
    let fd = call::open("/dev/vasistas/info", 0).ok()?;
    let mut buffer = [0u8; 256];
    let count = match call::read(fd, &mut buffer) {
        Ok(count) => count,
        Err(_) => {
            let _ = call::close(fd);
            return None;
        }
    };
    let _ = call::close(fd);
    let text = core::str::from_utf8(&buffer[..count]).ok()?;
    let mut width = 800u32;
    let mut height = 600u32;
    let mut bpp = 32u8;
    let mut stride = 0u32;
    let mut red_shift = 16u8;
    let mut green_shift = 8u8;
    let mut blue_shift = 0u8;
    let mut flip_supported = false;
    let mut dmg3_supported = false;
    for field in text.split_whitespace() {
        if let Some(value) = field.strip_prefix("width=") {
            width = value.parse().unwrap_or(width);
        } else if let Some(value) = field.strip_prefix("height=") {
            height = value.parse().unwrap_or(height);
        } else if let Some(value) = field.strip_prefix("bpp=") {
            bpp = value.parse().unwrap_or(bpp);
        } else if let Some(value) = field.strip_prefix("stride=") {
            stride = value.parse().unwrap_or(stride);
        } else if let Some(value) = field.strip_prefix("red_shift=") {
            red_shift = value.parse().unwrap_or(red_shift);
        } else if let Some(value) = field.strip_prefix("green_shift=") {
            green_shift = value.parse().unwrap_or(green_shift);
        } else if let Some(value) = field.strip_prefix("blue_shift=") {
            blue_shift = value.parse().unwrap_or(blue_shift);
        } else if let Some(value) = field.strip_prefix("flip=") {
            flip_supported = value == "1";
        } else if let Some(value) = field.strip_prefix("dmg3=") {
            dmg3_supported = value == "1";
        }
    }
    if stride == 0 {
        stride = width.saturating_mul(bpp as u32 / 8);
    }
    Some((
        width,
        height,
        bpp,
        stride,
        red_shift,
        green_shift,
        blue_shift,
        flip_supported,
        dmg3_supported,
    ))
}

/// Bytes of RAM the kernel reports as available, or `None` when
/// `/proc/meminfo` cannot be read or parsed.
fn mem_available_bytes() -> Option<u64> {
    let fd = call::open("/proc/meminfo", 0).ok()?;
    let mut buffer = [0u8; 512];
    let count = call::read(fd, &mut buffer);
    let _ = call::close(fd);
    let count = count.ok()?.min(buffer.len());
    let text = core::str::from_utf8(&buffer[..count]).ok()?;
    let mut free = None;
    let mut available = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("MemAvailable:") {
            available = available.or_else(|| kilobytes(value));
        } else if let Some(value) = line.strip_prefix("MemFree:") {
            free = free.or_else(|| kilobytes(value));
        }
    }
    available.or(free)
}

/// Bytes of a `/proc/meminfo` value (`"      12345 kB"`).
fn kilobytes(value: &str) -> Option<u64> {
    let kb: u64 = value.split_whitespace().next()?.parse().ok()?;
    Some(kb.saturating_mul(1024))
}

/// Size and install the A.6 global pixel budget from `/proc/meminfo`.
///
/// Keeps a system reserve, the private backbuffer and a rescue reserve out of
/// the budget, and never goes below [`MIN_GLOBAL_BUDGET_BYTES`]. Unavailable
/// or unparsable meminfo leaves the budget disabled (`0`).
fn install_global_budget(server: &mut Server<DisplayBackend>) {
    let Some(available) = mem_available_bytes() else {
        log_text(b"vasistas: global budget disabled (meminfo unavailable)");
        return;
    };
    let budget = available
        .saturating_sub(SYSTEM_RESERVE_BYTES)
        .saturating_sub(RESCUE_RESERVE_BYTES)
        .max(MIN_GLOBAL_BUDGET_BYTES);
    server.set_global_budget(budget as usize);
    log(&format_args!(
        "vasistas: global budget {} bytes (meminfo {})",
        budget, available
    ));
}

/// Take exclusive ownership of the screen (K5) and map it `MAP_SHARED`.
fn open_screen() -> Screen {
    let (
        width,
        height,
        bpp,
        stride,
        red_shift,
        green_shift,
        blue_shift,
        flip_supported,
        dmg3_supported,
    ) = read_screen_info().unwrap_or((800, 600, 32, 800 * 4, 16, 8, 0, false, false));
    if bpp != 32 || (red_shift, green_shift, blue_shift) != (16, 8, 0) {
        log(&format_args!(
            "vasistas: unsupported screen bpp={} shifts={}/{}/{}",
            bpp, red_shift, green_shift, blue_shift
        ));
        halt();
    }
    // DMG2 rects are u16 and every pixel loop derives i32/u32 indices from the
    // screen dimensions; reject truncated/overflowing or misaligned geometry
    // before any cursor or framebuffer copy runs.
    if width == 0
        || height == 0
        || width > u16::MAX as u32
        || height > u16::MAX as u32
        || stride % 4 != 0
        || (stride as u64) < (width as u64) * 4
    {
        log(&format_args!(
            "vasistas: invalid screen geometry {}x{} stride={}",
            width, height, stride
        ));
        halt();
    }
    let size = (stride as usize)
        .checked_mul(height as usize)
        .filter(|size| *size != 0)
        .unwrap_or(0);
    if size == 0 {
        log_text(b"vasistas: invalid screen geometry");
        halt();
    }
    log(&format_args!(
        "vasistas: screen {}x{} bpp={} stride={}",
        width, height, bpp, stride
    ));
    log(&format_args!(
        "vasistas: dmg2 dmg3={} flip={}",
        dmg3_supported as u8, flip_supported as u8
    ));

    let display_fd = open_exclusive();
    // K5: only the owner may clear.
    match call::open("/dev/vasistas/clear", 2) {
        Ok(fd) => {
            let _ = call::write(fd, b"clear");
            let _ = call::close(fd);
        }
        Err(_) => log_text(b"vasistas: clear failed"),
    }
    let damage_fd = match call::open("/dev/vasistas/damage", 2) {
        Ok(fd) => fd,
        Err(_) => {
            log_text(b"vasistas: FATAL: /dev/vasistas/damage unavailable");
            halt();
        }
    };
    let fb = match unsafe {
        syscall6(
            number::SYS_MMAP,
            0,
            size,
            PROT_READ_WRITE,
            MAP_SHARED,
            display_fd,
            0,
        )
    } {
        Ok(addr) if addr != 0 => addr,
        _ => {
            log_text(b"vasistas: FATAL: framebuffer mmap failed");
            halt();
        }
    };
    log(&format_args!(
        "vasistas: framebuffer mapped ({} bytes)",
        size
    ));
    Screen {
        fb,
        width,
        height,
        stride,
        damage_fd,
        display_fd,
    }
}

/// Open `/dev/vasistas/0.0` for writing, retrying while another owner (or the
/// boot console) still holds it.
fn open_exclusive() -> usize {
    let request = TimeSpec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    let mut remaining = TimeSpec::zero();
    let mut logged = false;
    loop {
        match call::open("/dev/vasistas/0.0", 2) {
            Ok(fd) => {
                log_text(b"vasistas: screen owned (K5)");
                return fd;
            }
            Err(Error::Busy) => {
                if !logged {
                    log_text(b"vasistas: /dev/vasistas/0.0 busy, waiting");
                    logged = true;
                }
                let _ = call::nanosleep(&request, &mut remaining);
            }
            Err(_) => {
                log_text(b"vasistas: FATAL: cannot open /dev/vasistas/0.0");
                halt();
            }
        }
    }
}

fn halt() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Fixed-size, allocation-free log line builder.
struct Line {
    buffer: [u8; 192],
    len: usize,
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        let bytes = text.as_bytes();
        let room = self.buffer.len() - self.len;
        let count = room.min(bytes.len());
        self.buffer[self.len..self.len + count].copy_from_slice(&bytes[..count]);
        self.len += count;
        Ok(())
    }
}

/// Vasistas log lines: xterm 67 #5F87AF, dark pastel blue-grey.
const LOG_COLOR: &[u8] = b"\x1b[38;5;67m";
const LOG_RESET: &[u8] = b"\x1b[0m";

fn log_text(text: &[u8]) {
    let _ = call::write(2, LOG_COLOR);
    let _ = call::write(2, text);
    let _ = call::write(2, LOG_RESET);
    let _ = call::write(2, b"\n");
}

/// Fence write-combining store buffers (mirrors the kernel's `fastfb::fence`):
/// without it a small cursor blit can stay pending when the panel copy reads.
#[inline]
fn wc_fence() {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
}

fn log(args: &core::fmt::Arguments<'_>) {
    let mut line = Line {
        buffer: [0; 192],
        len: 0,
    };
    let _ = line.write_fmt(*args);
    let _ = call::write(2, LOG_COLOR);
    let _ = call::write(2, &line.buffer[..line.len]);
    let _ = call::write(2, LOG_RESET);
    let _ = call::write(2, b"\n");
}

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    log_text(b"vasistas: vasistas v0.1.0");
    log(&format_args!(
        "vasistas: pid={}",
        call::getpid().unwrap_or(0)
    ));
    let screen = open_screen();
    let server_port = match call::ipc_create_port(0) {
        Ok(port) => port,
        Err(_) => {
            log_text(b"vasistas: FATAL: ipc_create_port failed");
            halt();
        }
    };
    if call::ipc_bind_port(server_port, SERVER_PATH).is_err() {
        log_text(b"vasistas: FATAL: cannot bind /srv/vasistas");
        halt();
    }
    log_text(b"vasistas: bound /srv/vasistas");
    main_loop(server_port, screen)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("vasistas", info)
}
