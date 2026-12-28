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

//! Chevron shell - Minimal interactive kernel shell
//!
//! Provides a simple interactive command-line interface for kernel management.
//! Prompt: >>>

// TODO UTF8
//- clavier/layout renvoie des codepoints Unicode (pas seulement u8), puis conversion UTF‑8 pour l’édition.
//- plus tard seulement, gestion graphemes/combinaisons complexes.

pub mod commands;
#[cfg(target_arch = "x86_64")]
mod mouse;
pub mod output;
#[cfg(target_arch = "x86_64")]
pub use mouse::mouse_task_main;
pub mod parser;
pub(crate) mod pure;
pub mod scripting;
#[cfg(target_arch = "x86_64")]
pub mod vga_input;

use commands::CommandRegistry;
use output::{print_char, print_prompt, print_text};
use parser::{Pipeline, Redirect, Word};
use scripting::ScriptConstruct;

use crate::{shell_print, shell_println, sync::FixedQueue, vfs};
use strat9_abi::flag::OpenFlags;

/// Shell error types
#[derive(Debug)]
pub enum ShellError {
    /// Unknown command
    UnknownCommand,
    /// Invalid arguments
    InvalidArguments,
    /// Command execution failed
    ExecutionFailed,
}

use crate::arch::keyboard::{KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_RIGHT, KEY_UP};
use alloc::string::{String, ToString};
use core::sync::atomic::{AtomicBool, Ordering};

const SHELL_HISTORY_CAPACITY: usize = 50;
/// Upper bound on script constructs executed per input line. Nested loops
/// would otherwise multiply their per-loop caps into unbounded CPU time.
const MAX_SCRIPT_STEPS: usize = 100_000;
/// Upper bound for shell reads of files into memory (grep, stdin redirects).
pub(crate) const MAX_SHELL_READ_BYTES: usize = 16 * 1024 * 1024;

/// Global flag set by Ctrl+C. Long-running commands should poll this
/// via [`is_interrupted`] and abort early when it returns `true`.
///
/// # Cooperative cancellation contract
///
/// Any command that loops, polls, or performs a multi-step sequence
/// MUST call [`is_interrupted()`] at least once per iteration and
/// return promptly when it signals `true`.  This ensures the user
/// can always break out with Ctrl+C.
///
/// Commands that already check keyboard input directly (e.g. `top`,
/// `silo attach`) are exempt as long as they recognize Ctrl+C (`0x03`).
pub static SHELL_INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Returns `true` if Ctrl+C was pressed, and clears the flag.
///
/// Commands that loop (e.g. `watch`, `ping`, `gfx test3d`) should call this each
/// iteration to support cancellation.
pub fn is_interrupted() -> bool {
    SHELL_INTERRUPTED.swap(false, Ordering::Relaxed)
}

/// Execute one shell line without prompt/history handling.
///
/// This helper is used by commands such as `watch` to run another
/// command through the same parser/executor pipeline.
pub fn run_line(line: &str) {
    let registry = CommandRegistry::new();
    execute_line(line, &registry);
}

/// Returns whether continuation byte.
#[inline]
fn is_continuation_byte(b: u8) -> bool {
    (b & 0b1100_0000) == 0b1000_0000
}

/// Performs the prev char boundary operation.
fn prev_char_boundary(input: &[u8], mut idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    idx -= 1;
    while idx > 0 && is_continuation_byte(input[idx]) {
        idx -= 1;
    }
    idx
}

/// Performs the next char boundary operation.
fn next_char_boundary(input: &[u8], mut idx: usize) -> usize {
    if idx >= input.len() {
        return input.len();
    }
    idx += 1;
    while idx < input.len() && is_continuation_byte(input[idx]) {
        idx += 1;
    }
    idx
}

/// Performs the char count operation.
fn char_count(input: &[u8]) -> usize {
    core::str::from_utf8(input)
        .map(|s| s.chars().count())
        .unwrap_or(input.len())
}

/// Performs the print bytes operation.
fn print_bytes(input: &[u8]) {
    if let Ok(s) = core::str::from_utf8(input) {
        print_text(s);
    } else {
        let mut tmp = String::with_capacity(input.len());
        for &b in input {
            tmp.push(if b.is_ascii() { b as char } else { '?' });
        }
        print_text(&tmp);
    }
}

/// Performs the move cursor left chars operation.
fn move_cursor_left_chars(n: usize) {
    if n == 0 {
        return;
    }
    let mut tmp = String::with_capacity(n);
    for _ in 0..n {
        tmp.push('\x08');
    }
    print_text(&tmp);
}

/// Performs the clear visible line operation.
fn clear_visible_line(line: &[u8]) {
    let n = char_count(line);
    if n == 0 {
        return;
    }
    let mut tmp = String::with_capacity(n.saturating_mul(3));
    for _ in 0..n {
        tmp.push('\x08');
    }
    for _ in 0..n {
        tmp.push(' ');
    }
    for _ in 0..n {
        tmp.push('\x08');
    }
    print_text(&tmp);
}

/// Redraw the current shell input line after the prompt
fn redraw_line(input: &[u8], cursor_pos: usize) {
    let mut tmp = String::new();
    if let Ok(s) = core::str::from_utf8(input) {
        tmp.push_str(s);
    } else {
        tmp.reserve(input.len());
        for &b in input {
            tmp.push(if b.is_ascii() { b as char } else { '?' });
        }
    }
    tmp.push(' ');
    tmp.push('\x08');

    let back_moves = if cursor_pos <= input.len() {
        if let (Ok(full), Ok(prefix)) = (
            core::str::from_utf8(input),
            core::str::from_utf8(&input[..cursor_pos]),
        ) {
            full.chars().count().saturating_sub(prefix.chars().count())
        } else {
            input.len().saturating_sub(cursor_pos)
        }
    } else {
        0
    };
    tmp.reserve(back_moves);
    for _ in 0..back_moves {
        tmp.push('\x08');
    }
    print_text(&tmp);
}

/// Performs the redraw full line operation.
fn redraw_full_line(input: &[u8], cursor_pos: usize) {
    let n = char_count(input);
    let back_moves = if cursor_pos <= input.len() {
        if let Ok(sfx) = core::str::from_utf8(&input[cursor_pos..]) {
            sfx.chars().count()
        } else {
            input.len().saturating_sub(cursor_pos)
        }
    } else {
        0
    };

    let mut tmp = String::with_capacity(
        n.saturating_mul(2)
            .saturating_add(input.len())
            .saturating_add(back_moves),
    );
    for _ in 0..n {
        tmp.push('\x08');
    }
    for _ in 0..n {
        tmp.push(' ');
    }
    for _ in 0..n {
        tmp.push('\x08');
    }
    if let Ok(s) = core::str::from_utf8(input) {
        tmp.push_str(s);
    } else {
        for &b in input {
            tmp.push(if b.is_ascii() { b as char } else { '?' });
        }
    }
    for _ in 0..back_moves {
        tmp.push('\x08');
    }
    print_text(&tmp);
}

/// Performs the insert bytes at cursor operation.
fn insert_bytes_at_cursor(
    input_buf: &mut [u8],
    input_len: &mut usize,
    cursor_pos: &mut usize,
    bytes: &[u8],
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    if *input_len + bytes.len() > input_buf.len() {
        return false;
    }
    let old_cursor = *cursor_pos;
    if old_cursor < *input_len {
        for i in (old_cursor..*input_len).rev() {
            input_buf[i + bytes.len()] = input_buf[i];
        }
    }
    input_buf[old_cursor..old_cursor + bytes.len()].copy_from_slice(bytes);
    *input_len += bytes.len();
    *cursor_pos += bytes.len();
    redraw_line(&input_buf[old_cursor..*input_len], bytes.len());
    true
}

/// Performs the delete prev char at cursor operation.
fn delete_prev_char_at_cursor(
    input_buf: &mut [u8],
    input_len: &mut usize,
    cursor_pos: &mut usize,
) -> bool {
    if *cursor_pos == 0 {
        return false;
    }

    let prev = prev_char_boundary(&input_buf[..*input_len], *cursor_pos);
    let removed = *cursor_pos - prev;
    for i in *cursor_pos..*input_len {
        input_buf[i - removed] = input_buf[i];
    }
    *input_len -= removed;
    *cursor_pos = prev;

    // Backspace behavior: visual cursor moves left by one character first.
    move_cursor_left_chars(1);
    redraw_line(&input_buf[*cursor_pos..*input_len], 0);
    true
}

/// Performs the delete next char at cursor operation.
fn delete_next_char_at_cursor(
    input_buf: &mut [u8],
    input_len: &mut usize,
    cursor_pos: &mut usize,
) -> bool {
    if *cursor_pos >= *input_len {
        return false;
    }

    let next = next_char_boundary(&input_buf[..*input_len], *cursor_pos);
    let removed = next - *cursor_pos;
    for i in next..*input_len {
        input_buf[i - removed] = input_buf[i];
    }
    *input_len -= removed;

    // Delete behavior: cursor stays at the same logical position.
    redraw_line(&input_buf[*cursor_pos..*input_len], 0);
    true
}

/// Main shell loop
///
/// This function never returns. It continuously reads keyboard input,
/// parses commands, and executes them.
pub extern "C" fn shell_main() -> ! {
    // E9 'Q' (0x51) = first instruction, before any lock/serial. Confirms we reached shell.
    crate::arch::serial::putc(0x51);
    // 'S' = shell entered (avoids FORCE_LOCK contention with timer)
    crate::arch::serial::putc(0x53);
    let registry = CommandRegistry::new();
    commands::util::init_shell_env();
    let mut input_buf = [0u8; 256];
    let mut input_len = 0;
    let mut cursor_pos = 0;
    // 'L' = init complete, entering main loop
    crate::arch::serial::putc(0x4C);

    // Command history
    let mut history: FixedQueue<String, SHELL_HISTORY_CAPACITY> = FixedQueue::new();
    let mut history_idx: isize = -1;
    let mut current_input_saved = String::new();
    let mut utf8_pending = [0u8; 4];
    let mut utf8_pending_len = 0usize;
    let mut in_escape_seq = false;

    // Display welcome message using ASCII for robust terminal rendering.
    shell_println!("");
    shell_println!("+--------------------------------------------------------------+");
    shell_println!("|         Strat9-OS chevron shell v0.1.0                       |");
    shell_println!("|         Type 'help' for available commands                   |");
    shell_println!("+--------------------------------------------------------------+");
    shell_println!("");

    print_prompt();

    let mut last_blink_tick = 0;
    let mut cursor_visible = false;

    loop {
        // A userspace console (`console-admin` / `vasistas`) owns the screen and
        // the `/dev/input/kbd` ring while present. Stay dormant but alive: keep
        // the partly typed line, poll nothing, so keystrokes reach the desktop.
        if !crate::vasistas_state::kernel_fb_allowed() {
            // A 10 ms sleep is enough to notice the display server exiting without
            // spinning: `yield_task` would re-run this loop at full speed.
            crate::process::sleep_current_task_ticks(crate::arch::timer::TIMER_HZ / 100);
            continue;
        }

        // Handle cursor blinking (graphics only)
        let ticks = crate::process::scheduler::ticks();

        let blink_ticks = crate::arch::timer::TIMER_HZ / 2; // 500 ms
        if ticks / blink_ticks != last_blink_tick {
            last_blink_tick = ticks / blink_ticks;
            cursor_visible = !cursor_visible;

            if crate::arch::vga::is_available() {
                if cursor_visible {
                    let color = crate::arch::vga::RgbColor::new(0x4F, 0xB3, 0xB3); // Cyan
                    crate::arch::vga::draw_text_cursor(color);
                } else {
                    crate::arch::vga::hide_text_cursor();
                }
            }
        }

        // Poll USB HID and drain events into unified keyboard/mouse buffers.
        if crate::hardware::usb::hid::is_available() {
            crate::hardware::usb::hid::poll_all();
        }

        if let Some(ch) = crate::arch::keyboard::read_char() {
            #[cfg(target_arch = "x86_64")]
            if crate::debug_cfg::E9_TRACE {
                unsafe {
                    core::arch::asm!("out 0xe9, al", in("al") b'R', options(nomem, nostack));
                    core::arch::asm!("out 0xe9, al", in("al") ch, options(nomem, nostack));
                    core::arch::asm!("out 0xe9, al", in("al") b'\n', options(nomem, nostack));
                }
            }
            // Any keypress returns the view to live output.
            if crate::arch::vga::is_available() {
                crate::arch::vga::scroll_to_live();
            }

            // Hide cursor before any action
            if crate::arch::vga::is_available() {
                crate::arch::vga::hide_text_cursor();
            }

            match ch {
                b'\r' | b'\n' => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    shell_println!();

                    if input_len > 0 {
                        let line = core::str::from_utf8(&input_buf[..input_len]).unwrap_or("");

                        if !line.is_empty() {
                            if history.is_empty()
                                || history.back().map(|s: &String| s.as_str()) != Some(line)
                            {
                                if history.is_full() {
                                    let _ = history.pop_front();
                                }
                                let _ = history.push_back(line.to_string());
                            }
                        }

                        execute_line(line, &registry);
                        input_len = 0;
                        cursor_pos = 0;
                        history_idx = -1;
                    }

                    print_prompt();
                }
                b'\x08' | b'\x7f' => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    let _ =
                        delete_prev_char_at_cursor(&mut input_buf, &mut input_len, &mut cursor_pos);
                }
                b'\x03' => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    shell_println!("^C");
                    input_len = 0;
                    cursor_pos = 0;
                    history_idx = -1;
                    SHELL_INTERRUPTED.store(false, Ordering::Relaxed);
                    print_prompt();
                }
                b'\t' => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    tab_complete(&mut input_buf, &mut input_len, &mut cursor_pos, &registry);
                }
                b'\x04' => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    let _ =
                        delete_next_char_at_cursor(&mut input_buf, &mut input_len, &mut cursor_pos);
                }
                KEY_LEFT => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    if cursor_pos > 0 {
                        cursor_pos = prev_char_boundary(&input_buf[..input_len], cursor_pos);
                        print_char('\x08');
                    }
                }
                KEY_RIGHT => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    if cursor_pos < input_len {
                        let next = next_char_boundary(&input_buf[..input_len], cursor_pos);
                        print_bytes(&input_buf[cursor_pos..next]);
                        cursor_pos = next;
                    }
                }
                KEY_HOME => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    while cursor_pos > 0 {
                        cursor_pos = prev_char_boundary(&input_buf[..input_len], cursor_pos);
                        print_char('\x08');
                    }
                }
                KEY_END => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    while cursor_pos < input_len {
                        let next = next_char_boundary(&input_buf[..input_len], cursor_pos);
                        print_bytes(&input_buf[cursor_pos..next]);
                        cursor_pos = next;
                    }
                }
                KEY_UP => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    if !history.is_empty() && history_idx < (history.len() as isize - 1) {
                        if history_idx == -1 {
                            current_input_saved = core::str::from_utf8(&input_buf[..input_len])
                                .unwrap_or("")
                                .to_string();
                        }

                        while cursor_pos < input_len {
                            let next = next_char_boundary(&input_buf[..input_len], cursor_pos);
                            print_bytes(&input_buf[cursor_pos..next]);
                            cursor_pos = next;
                        }
                        clear_visible_line(&input_buf[..input_len]);

                        history_idx += 1;
                        let idx = history.len() - 1 - history_idx as usize;
                        if let Some(hist_str) = history.get(idx) {
                            let bytes = hist_str.as_bytes();
                            let copy_len = bytes.len().min(input_buf.len());
                            input_buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
                            input_len = copy_len;
                            cursor_pos = input_len;

                            redraw_full_line(&input_buf[..input_len], cursor_pos);
                        }
                    }
                }
                KEY_DOWN => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                    if history_idx >= 0 {
                        while cursor_pos < input_len {
                            let next = next_char_boundary(&input_buf[..input_len], cursor_pos);
                            print_bytes(&input_buf[cursor_pos..next]);
                            cursor_pos = next;
                        }
                        clear_visible_line(&input_buf[..input_len]);

                        history_idx -= 1;
                        if history_idx == -1 {
                            let bytes = current_input_saved.as_bytes();
                            let copy_len = bytes.len().min(input_buf.len());
                            input_buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
                            input_len = copy_len;
                        } else {
                            let idx = history.len() - 1 - history_idx as usize;
                            if let Some(hist_str) = history.get(idx) {
                                let bytes = hist_str.as_bytes();
                                let copy_len = bytes.len().min(input_buf.len());
                                input_buf[..copy_len].copy_from_slice(&bytes[..copy_len]);
                                input_len = copy_len;
                            }
                        }
                        cursor_pos = input_len;

                        redraw_full_line(&input_buf[..input_len], cursor_pos);
                    }
                }
                b'\x1b' => {
                    utf8_pending_len = 0;
                    in_escape_seq = true;
                }
                _ if in_escape_seq => {
                    if (0x40..=0x7E).contains(&ch) {
                        in_escape_seq = false;
                    } else if ch == b'[' || ch == b';' || ch == b'?' || ch.is_ascii_digit() {
                        // stay in escape sequence
                    } else {
                        in_escape_seq = false;
                    }
                }
                _ if ch >= 0x20 => {
                    in_escape_seq = false;
                    if ch < 0x80 {
                        utf8_pending_len = 0;
                        if insert_bytes_at_cursor(
                            &mut input_buf,
                            &mut input_len,
                            &mut cursor_pos,
                            core::slice::from_ref(&ch),
                        ) {
                            history_idx = -1;
                        }
                    } else {
                        if utf8_pending_len >= utf8_pending.len() {
                            utf8_pending_len = 0;
                        }
                        utf8_pending[utf8_pending_len] = ch;
                        utf8_pending_len += 1;
                        match core::str::from_utf8(&utf8_pending[..utf8_pending_len]) {
                            Ok(s) => {
                                if insert_bytes_at_cursor(
                                    &mut input_buf,
                                    &mut input_len,
                                    &mut cursor_pos,
                                    s.as_bytes(),
                                ) {
                                    history_idx = -1;
                                }
                                utf8_pending_len = 0;
                            }
                            Err(err) => {
                                if err.error_len().is_some() {
                                    utf8_pending_len = 0;
                                }
                            }
                        }
                    }
                }
                _ => {
                    in_escape_seq = false;
                    utf8_pending_len = 0;
                }
            }
            // Reset blink state on input
            last_blink_tick = ticks / (crate::arch::timer::TIMER_HZ / 2);
            cursor_visible = true;
        }
        crate::process::yield_task();
    }
}

/// Resolve a lexer word using shell variables and environment.
fn resolve_word(word: &Word) -> String {
    word.resolve(scripting::resolve_var)
}

/// Read a file descriptor up to `max` bytes, failing instead of exhausting heap.
pub(crate) fn read_fd_limited(fd: u32, max: usize) -> Result<alloc::vec::Vec<u8>, ()> {
    let mut out = alloc::vec::Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match vfs::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let n = n.min(buf.len());
                if out.len().saturating_add(n) > max {
                    return Err(());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => return Err(()),
        }
    }
    Ok(out)
}

/// Execute a command line, handling scripting, pipes and redirections.
fn execute_line(line: &str, registry: &CommandRegistry) {
    match scripting::parse_script(line) {
        Ok(constructs) => {
            let mut budget = MAX_SCRIPT_STEPS;
            for construct in &constructs {
                if !execute_construct(construct, registry, &mut budget) {
                    break;
                }
            }
        }
        Err(error) => {
            scripting::set_last_exit(2);
            shell_println!("shell: parse error: {:?}", error);
        }
    }
}

/// Reports a command error and sets the shell exit status.
pub(crate) fn report_command_error(err: ShellError, command: &str) {
    match err {
        ShellError::UnknownCommand => {
            scripting::set_last_exit(127);
            shell_println!("Error: unknown command '{}'", command);
        }
        ShellError::InvalidArguments => {
            scripting::set_last_exit(2);
            shell_println!("Error: invalid arguments for '{}'", command);
        }
        ShellError::ExecutionFailed => {
            scripting::set_last_exit(1);
            shell_println!("Error: '{}' execution failed", command);
        }
    }
}

fn execute_construct(
    construct: &ScriptConstruct,
    registry: &CommandRegistry,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        scripting::set_last_exit(1);
        shell_println!("shell: script step limit exceeded");
        return false;
    }
    *budget -= 1;
    match construct {
        ScriptConstruct::Simple(pipeline) => execute_pipeline(pipeline, registry),
        ScriptConstruct::SetVar { key, val } => {
            scripting::set_var(key, &resolve_word(val));
            scripting::set_last_exit(0);
        }
        ScriptConstruct::UnsetVar(key) => {
            scripting::unset_var(key);
            scripting::set_last_exit(0);
        }
        ScriptConstruct::ForLoop { var, items, body } => {
            for item in items {
                scripting::set_var(var, &resolve_word(item));
                for cmd in body {
                    if !execute_construct(cmd, registry, budget) {
                        return false;
                    }
                }
            }
        }
        ScriptConstruct::WhileLoop { cond, body } => {
            let mut iters = 0u32;
            loop {
                if iters > 10000 || is_interrupted() {
                    break;
                }
                for cmd in cond {
                    if !execute_construct(cmd, registry, budget) {
                        return false;
                    }
                }
                if scripting::last_exit() != 0 {
                    break;
                }
                for cmd in body {
                    if !execute_construct(cmd, registry, budget) {
                        return false;
                    }
                }
                iters += 1;
            }
        }
        ScriptConstruct::IfElse {
            cond,
            then_body,
            else_body,
        } => {
            for cmd in cond {
                if !execute_construct(cmd, registry, budget) {
                    return false;
                }
            }
            let branch = if scripting::last_exit() == 0 {
                then_body
            } else {
                else_body
            };
            for cmd in branch {
                if !execute_construct(cmd, registry, budget) {
                    return false;
                }
            }
        }
    }
    true
}

/// Execute a single parsed pipeline (no scripting).
fn execute_pipeline(pipeline: &Pipeline, registry: &CommandRegistry) {
    // Ensure stale pipe input from a previous command cannot leak.
    output::clear_pipe_input();

    let stage_count = pipeline.stages.len();
    let mut pipe_data: Option<alloc::vec::Vec<u8>> = None;

    for (i, stage) in pipeline.stages.iter().enumerate() {
        let is_last = i == stage_count - 1;
        let needs_capture = !is_last || stage.stdout_redirect.is_some();
        let command = stage.command.resolve(scripting::resolve_var);

        if let Some(ref stdin) = stage.stdin_redirect {
            let path = stdin.resolve(scripting::resolve_var);
            match vfs::open(&path, vfs::OpenFlags::READ) {
                Ok(fd) => {
                    let data = match read_fd_limited(fd, MAX_SHELL_READ_BYTES) {
                        Ok(data) => data,
                        Err(_) => {
                            let _ = vfs::close(fd);
                            shell_println!("shell: cannot read '{}' (or file too large)", path);
                            scripting::set_last_exit(1);
                            return;
                        }
                    };
                    let _ = vfs::close(fd);
                    output::set_pipe_input(data);
                }
                Err(e) => {
                    shell_println!("shell: cannot open '{}': {:?}", path, e);
                    scripting::set_last_exit(1);
                    return;
                }
            }
        } else if let Some(data) = pipe_data.take() {
            output::set_pipe_input(data);
        }

        if needs_capture {
            output::start_capture();
        }

        let result = registry.execute(&command);

        let captured = if needs_capture {
            output::take_capture()
        } else {
            alloc::vec::Vec::new()
        };
        let truncated = needs_capture && output::capture_truncated();

        if let Err(err) = result {
            report_command_error(err, &command.name);
            return;
        }
        if truncated {
            shell_println!(
                "shell: command output truncated at {} bytes",
                output::MAX_CAPTURE_BYTES
            );
            scripting::set_last_exit(1);
        } else {
            scripting::set_last_exit(0);
        }

        // A stage may ignore stdin pipe input; clear any leftovers before next stage.
        output::clear_pipe_input();

        if let Some(ref redirect) = stage.stdout_redirect {
            let (append, path) = match redirect {
                Redirect::Truncate(word) => (false, word.resolve(scripting::resolve_var)),
                Redirect::Append(word) => (true, word.resolve(scripting::resolve_var)),
            };
            if !apply_redirect(append, &path, &captured) {
                scripting::set_last_exit(1);
            }
        }

        if !is_last {
            pipe_data = Some(captured);
        }
    }
}

/// Tab completion for command names and VFS paths.
///
/// If the cursor is on the first token, completes against registered commands.
/// Otherwise completes against VFS directory entries.
fn tab_complete(
    input_buf: &mut [u8],
    input_len: &mut usize,
    cursor_pos: &mut usize,
    registry: &CommandRegistry,
) {
    let text = match core::str::from_utf8(&input_buf[..*input_len]) {
        Ok(s) if s.is_char_boundary(*cursor_pos) => s,
        _ => return,
    };

    let before_cursor = &text[..*cursor_pos];
    let has_space = before_cursor.contains(' ');

    if !has_space {
        let prefix = before_cursor;
        let names = registry.command_names();
        let matches: alloc::vec::Vec<&str> = names
            .iter()
            .copied()
            .filter(|n| n.starts_with(prefix))
            .collect();

        if matches.len() == 1 {
            complete_replace_word(input_buf, input_len, cursor_pos, 0, matches[0], true);
        } else if matches.len() > 1 {
            let common = pure::longest_common_prefix(&matches);
            if common.len() > prefix.len() {
                complete_replace_word(input_buf, input_len, cursor_pos, 0, &common, false);
            } else {
                shell_println!();
                for m in &matches {
                    shell_print!("{}  ", m);
                }
                shell_println!();
                output::print_prompt();
                print_bytes(&input_buf[..*input_len]);
                let back = char_count(&input_buf[*cursor_pos..*input_len]);
                move_cursor_left_chars(back);
            }
        }
    } else {
        let last_space = before_cursor.rfind(' ').unwrap_or(0);
        let partial = &before_cursor[last_space + 1..];
        let (display_dir, open_dir, file_prefix) = if let Some(slash_pos) = partial.rfind('/') {
            let dir = &partial[..=slash_pos];
            (
                dir,
                commands::vfs::resolve_shell_path(dir),
                &partial[slash_pos + 1..],
            )
        } else {
            ("", commands::vfs::resolve_shell_path(""), partial)
        };

        if let Ok(fd) = vfs::open(&open_dir, OpenFlags::READ | OpenFlags::DIRECTORY) {
            let entries = vfs::getdents(fd).unwrap_or_default();
            let _ = vfs::close(fd);

            let matches: alloc::vec::Vec<alloc::string::String> = entries
                .iter()
                .filter(|e| e.name != "." && e.name != ".." && e.name.starts_with(file_prefix))
                .map(|e| {
                    let mut s = alloc::string::String::from(display_dir);
                    s.push_str(&e.name);
                    if e.file_type == strat9_abi::data::DT_DIR {
                        s.push('/');
                    }
                    s
                })
                .collect();

            if matches.len() == 1 {
                let add_space = !matches[0].ends_with('/');
                complete_replace_word(
                    input_buf,
                    input_len,
                    cursor_pos,
                    last_space + 1,
                    &matches[0],
                    add_space,
                );
            } else if matches.len() > 1 {
                let refs: alloc::vec::Vec<&str> = matches.iter().map(|s| s.as_str()).collect();
                let common = pure::longest_common_prefix(&refs);
                if common.len() > partial.len() {
                    complete_replace_word(
                        input_buf,
                        input_len,
                        cursor_pos,
                        last_space + 1,
                        &common,
                        false,
                    );
                } else {
                    shell_println!();
                    for m in &matches {
                        let name = m.rsplit('/').next().unwrap_or(m);
                        shell_print!("{}  ", name);
                    }
                    shell_println!();
                    output::print_prompt();
                    print_bytes(&input_buf[..*input_len]);
                    let back = char_count(&input_buf[*cursor_pos..*input_len]);
                    move_cursor_left_chars(back);
                }
            }
        }
    }
}

/// Replace the word starting at `word_start` (byte offset) with `replacement`.
fn complete_replace_word(
    buf: &mut [u8],
    len: &mut usize,
    cursor: &mut usize,
    word_start: usize,
    replacement: &str,
    add_trailing_space: bool,
) {
    if *cursor > *len || *len > buf.len() || word_start > *len {
        return;
    }
    let mut new_line = alloc::string::String::new();
    if let Ok(prefix) = core::str::from_utf8(&buf[..word_start]) {
        new_line.push_str(prefix);
    }
    new_line.push_str(replacement);
    if add_trailing_space {
        new_line.push(' ');
    }
    let new_cursor = new_line.len();
    if let Ok(suffix) = core::str::from_utf8(&buf[*cursor..*len]) {
        new_line.push_str(suffix);
    }

    let bytes = new_line.as_bytes();
    if bytes.len() > buf.len() {
        return;
    }

    let old_visible = char_count(&buf[..*len]);
    move_cursor_left_chars(char_count(&buf[..*cursor]));

    buf[..bytes.len()].copy_from_slice(bytes);
    *len = bytes.len();
    *cursor = new_cursor;

    for _ in 0..old_visible {
        print_char(' ');
    }
    move_cursor_left_chars(old_visible);
    print_bytes(&buf[..*len]);
    let back = char_count(&buf[*cursor..*len]);
    move_cursor_left_chars(back);
}

/// Write captured output to a file (truncate or append).
fn apply_redirect(append: bool, path: &str, data: &[u8]) -> bool {
    let flags = if append {
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::APPEND
    } else {
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE
    };
    match vfs::open(path, flags) {
        Ok(fd) => {
            let mut ok = true;
            let mut written = 0usize;
            while written < data.len() {
                match vfs::write(fd, &data[written..]) {
                    Ok(0) => {
                        ok = false;
                        break;
                    }
                    Ok(n) => written += n.min(data.len() - written),
                    Err(e) => {
                        shell_println!("shell: cannot write '{}': {:?}", path, e);
                        ok = false;
                        break;
                    }
                }
            }
            let _ = vfs::close(fd);
            ok
        }
        Err(e) => {
            shell_println!("shell: cannot write '{}': {:?}", path, e);
            false
        }
    }
}
