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

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
#![allow(dead_code)]

#[cfg(not(test))]
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};
use input_client::{Client, Poll};
use input_protocol::{INPUT_EVENT_TEXT, INPUT_TEXT_LEN, MAX_INPUT_RECORDS};
use strat9_syscall::{call, data::TimeSpec, number};

// ---------------------------------------------------------------------------
// I/O helpers
// ---------------------------------------------------------------------------

/// Writes str.
fn write_str(msg: &str) {
    let _ = call::write(1, msg.as_bytes());
}

/// Writes u64.
fn write_u64(mut value: u64) {
    let mut buf = [0u8; 21];
    if value == 0 {
        write_str("0");
        return;
    }
    let mut i = buf.len();
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    let s = unsafe { core::str::from_utf8_unchecked(&buf[i..]) };
    write_str(s);
}

#[allow(dead_code)]
/// Writes hex.
fn write_hex(mut value: u64) {
    let mut buf = [0u8; 16];
    for i in (0..16).rev() {
        let nibble = (value & 0xF) as u8;
        buf[i] = if nibble < 10 {
            b'0' + nibble
        } else {
            b'a' + (nibble - 10)
        };
        value >>= 4;
    }
    write_str("0x");
    let s = unsafe { core::str::from_utf8_unchecked(&buf) };
    write_str(s);
}

// ---------------------------------------------------------------------------
// Line buffer (fixed size, no heap)
// ---------------------------------------------------------------------------

const LINE_BUF_SIZE: usize = 256;

struct LineBuf {
    buf: [u8; LINE_BUF_SIZE],
    len: usize,
    overflow: bool,
}

impl LineBuf {
    /// Creates a new instance.
    const fn new() -> Self {
        LineBuf {
            buf: [0u8; LINE_BUF_SIZE],
            len: 0,
            overflow: false,
        }
    }

    /// Implements clear.
    fn clear(&mut self) {
        self.len = 0;
        self.overflow = false;
    }

    /// Implements push.
    fn push(&mut self, b: u8) -> bool {
        if self.len < LINE_BUF_SIZE {
            self.buf[self.len] = b;
            self.len += 1;
            true
        } else {
            self.overflow = true;
            false
        }
    }

    /// Removes one byte, or one whole UTF-8 sequence for a multi-byte char.
    fn pop_char(&mut self) -> bool {
        if self.len == 0 {
            return false;
        }
        self.len -= 1;
        while self.len > 0 && (self.buf[self.len] & 0xC0) == 0x80 {
            self.len -= 1;
        }
        true
    }

    /// Returns this value as str, or an empty string if the bytes are not
    /// valid UTF-8 (a partial multi-byte sequence must not reach `dispatch`).
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

// ---------------------------------------------------------------------------
// Read one line from inputd with echo
// ---------------------------------------------------------------------------

/// Total bytes one `InputBatch` can carry in TEXT records.
const INPUT_PENDING_MAX: usize = MAX_INPUT_RECORDS * INPUT_TEXT_LEN;
/// Attempts to reach `inputd` before giving up this round (~1 s at 20 ms).
const INPUT_OPEN_ATTEMPTS: u32 = 50;

/// Persistent input subscription + undelivered bytes between lines.
struct LineReader {
    client: Option<Client>,
    pending: [u8; INPUT_PENDING_MAX],
    pending_len: usize,
    pending_pos: usize,
}

impl LineReader {
    const fn new() -> Self {
        LineReader {
            client: None,
            pending: [0u8; INPUT_PENDING_MAX],
            pending_len: 0,
            pending_pos: 0,
        }
    }
}

/// Sleeps for `milliseconds` without requiring an allocator.
fn sleep_ms(milliseconds: u64) {
    let request = TimeSpec {
        tv_sec: (milliseconds / 1000) as i64,
        tv_nsec: ((milliseconds % 1000) * 1_000_000) as i64,
    };
    let mut remaining = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if call::nanosleep(&request, &mut remaining).is_err() {
        let _ = call::sched_yield();
    }
}

/// Subscribes to `inputd` with a bounded retry.
///
/// Returns `None` when the server stays absent so the caller can retry later
/// instead of wedging the whole shell. On success the rescue console takes
/// input focus once, so it becomes usable as soon as `inputd` is ready.
fn open_input() -> Option<Client> {
    let mut logged = false;
    for _ in 0..INPUT_OPEN_ATTEMPTS {
        if let Some(client) = Client::open(1) {
            let _ = client.request_focus();
            return Some(client);
        }
        if !logged {
            write_str("[console-admin] waiting for inputd (/srv/input)...\n");
            logged = true;
        }
        sleep_ms(20);
    }
    None
}

/// Reads line.
fn read_line(reader: &mut LineReader, line: &mut LineBuf) {
    line.clear();
    if reader.client.is_none() {
        reader.client = open_input();
    }
    if reader.client.is_none() {
        write_str("[console-admin] inputd unavailable; retry the command later\n");
        return;
    }

    loop {
        // Apply buffered text bytes first so no byte is lost mid-line.
        while reader.pending_pos < reader.pending_len {
            let b = reader.pending[reader.pending_pos];
            reader.pending_pos += 1;
            match b {
                b'\n' | b'\r' => {
                    write_str("\n");
                    if line.overflow {
                        write_str("[console-admin] line too long, ignored\n");
                        line.clear();
                    }
                    return;
                }
                0x7F | 0x08 => {
                    if line.pop_char() {
                        write_str("\x08 \x08");
                    }
                }
                0x20..=0xFF if line.push(b) => {
                    // Accept UTF-8 continuation/lead bytes too: inputd emits
                    // complete TEXT records (AltGr, dead keys); `as_str`
                    // rejects an incomplete line before dispatch.
                    let _ = call::write(1, &[b]);
                }
                _ => {}
            }
        }
        reader.pending_len = 0;
        reader.pending_pos = 0;

        let Some(client) = reader.client.as_mut() else {
            return;
        };
        match client.poll() {
            Poll::Batch(batch) => {
                for record in batch.records() {
                    if record.event.event_type != INPUT_EVENT_TEXT {
                        continue;
                    }
                    let len = (record.event.value.max(0) as usize).min(INPUT_TEXT_LEN);
                    for &byte in &record.text[..len] {
                        if reader.pending_len < INPUT_PENDING_MAX {
                            reader.pending[reader.pending_len] = byte;
                            reader.pending_len += 1;
                        }
                    }
                }
            }
            // Resynchronise: nothing to replay for a line editor.
            Poll::Reset { .. } => {}
            Poll::Empty => {
                // Idle at the prompt: sleep briefly instead of burning CPU.
                sleep_ms(5);
            }
            Poll::Error => {
                // Drop the dead subscription; the next line re-opens it.
                if let Some(dead) = reader.client.take() {
                    dead.close();
                }
                write_str("[console-admin] lost inputd; retry the command later\n");
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Command parsing helpers
// ---------------------------------------------------------------------------

/// Implements trim.
fn trim(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut start = 0;
    while start < bytes.len() && bytes[start] == b' ' {
        start += 1;
    }
    let mut end = bytes.len();
    while end > start && bytes[end - 1] == b' ' {
        end -= 1;
    }
    unsafe { core::str::from_utf8_unchecked(&bytes[start..end]) }
}

/// Implements split first word.
fn split_first_word(s: &str) -> (&str, &str) {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] != b' ' {
        i += 1;
    }
    let cmd = unsafe { core::str::from_utf8_unchecked(&bytes[..i]) };
    let mut rest_start = i;
    while rest_start < bytes.len() && bytes[rest_start] == b' ' {
        rest_start += 1;
    }
    let rest = unsafe { core::str::from_utf8_unchecked(&bytes[rest_start..]) };
    (cmd, rest)
}

/// Parses usize.
fn parse_usize(s: &str) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let bytes = s.as_bytes();
    let mut value: usize = 0;
    for &b in bytes {
        if !(b'0'..=b'9').contains(&b) {
            return None;
        }
        value = value.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(value)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[repr(C)]
struct SiloConfig {
    mem_min: u64,
    mem_max: u64,
    cpu_shares: u32,
    cpu_quota_us: u64,
    cpu_period_us: u64,
    cpu_affinity_mask: u64,
    max_tasks: u32,
    io_bw_read: u64,
    io_bw_write: u64,
    caps_ptr: u64,
    caps_len: u64,
    flags: u64,
    sid: u32,
    mode: u16,
    family: u8,
    cpu_features_required: u64,
    cpu_features_allowed: u64,
    xcr0_mask: u64,
    graphics_max_sessions: u16,
    graphics_session_ttl_sec: u32,
    graphics_reserved: u16,
    dma_max_domains: u32,
    dma_max_bytes: u64,
    dma_iova_base: u64,
    dma_iova_limit: u64,
    dma_fault_policy: u8,
    dma_reserved: [u8; 7],
}

impl SiloConfig {
    /// Implements user default.
    const fn user_default(sid: u32) -> Self {
        Self {
            mem_min: 0,
            mem_max: 0,
            cpu_shares: 0,
            cpu_quota_us: 0,
            cpu_period_us: 0,
            cpu_affinity_mask: 0,
            max_tasks: 0,
            io_bw_read: 0,
            io_bw_write: 0,
            caps_ptr: 0,
            caps_len: 0,
            flags: 0,
            sid,
            mode: 0o000,
            family: 5,
            cpu_features_required: 0,
            cpu_features_allowed: u64::MAX,
            xcr0_mask: 0,
            graphics_max_sessions: 0,
            graphics_session_ttl_sec: 0,
            graphics_reserved: 0,
            dma_max_domains: 0,
            dma_max_bytes: 0,
            dma_iova_base: 0,
            dma_iova_limit: 0,
            dma_fault_policy: 0,
            dma_reserved: [0; 7],
        }
    }
}

static NEXT_SID: AtomicU32 = AtomicU32::new(1000);

/// Implements cmd help.
fn cmd_help() {
    write_str("Available commands:\n");
    write_str("  help              - Show this help\n");
    write_str("  silos             - List known silos\n");
    write_str("  silo-create       - Create a new silo\n");
    write_str("  silo-load <path>  - Load ELF from initfs into a module\n");
    write_str("  silo-attach <silo> <mod> - Attach a module to a silo\n");
    write_str("  silo-start <id>   - Start a silo\n");
    write_str("  silo-stop <id>    - Stop a silo\n");
    write_str("  silo-kill <id>    - Force-kill a silo\n");
    write_str("  mod-load <path>   - Load a module from initfs path\n");
    write_str("  pid               - Show current PID\n");
    write_str("  exit              - Exit console-admin\n");
}

/// Implements cmd pid.
fn cmd_pid() {
    match call::getpid() {
        Ok(pid) => {
            write_str("PID: ");
            write_u64(pid as u64);
            write_str("\n");
        }
        Err(e) => {
            write_str("getpid failed: ");
            write_str(e.name());
            write_str("\n");
        }
    }
}

/// Implements cmd silo create.
fn cmd_silo_create() {
    for _ in 0..32 {
        let sid = NEXT_SID.fetch_add(1, Ordering::Relaxed);
        let cfg = SiloConfig::user_default(sid);
        match call::silo_create((&cfg as *const SiloConfig) as usize) {
            Ok(handle) => {
                write_str("Silo created, handle=");
                write_u64(handle as u64);
                write_str(" sid=");
                write_u64(sid as u64);
                write_str("\n");
                return;
            }
            Err(strat9_syscall::error::Error::AlreadyExists) => continue,
            Err(e) => {
                write_str("silo_create failed: ");
                write_str(e.name());
                write_str("\n");
                return;
            }
        }
    }
    write_str("silo_create failed: no free SID range\n");
}

/// Implements cmd silo start.
fn cmd_silo_start(args: &str) {
    let id_str = trim(args);
    match parse_usize(id_str) {
        Some(id) => match call::silo_start(id) {
            Ok(_) => {
                write_str("Silo ");
                write_u64(id as u64);
                write_str(" started.\n");
            }
            Err(e) => {
                write_str("silo_start failed: ");
                write_str(e.name());
                write_str("\n");
            }
        },
        None => write_str("Usage: silo-start <handle>\n"),
    }
}

/// Implements cmd silo stop.
fn cmd_silo_stop(args: &str) {
    let id_str = trim(args);
    match parse_usize(id_str) {
        Some(id) => match call::silo_stop(id) {
            Ok(_) => {
                write_str("Silo ");
                write_u64(id as u64);
                write_str(" stopped.\n");
            }
            Err(e) => {
                write_str("silo_stop failed: ");
                write_str(e.name());
                write_str("\n");
            }
        },
        None => write_str("Usage: silo-stop <handle>\n"),
    }
}

/// Implements cmd silo kill.
fn cmd_silo_kill(args: &str) {
    let id_str = trim(args);
    match parse_usize(id_str) {
        Some(id) => match call::silo_kill(id) {
            Ok(_) => {
                write_str("Silo ");
                write_u64(id as u64);
                write_str(" killed.\n");
            }
            Err(e) => {
                write_str("silo_kill failed: ");
                write_str(e.name());
                write_str("\n");
            }
        },
        None => write_str("Usage: silo-kill <handle>\n"),
    }
}

/// Load an ELF from initfs into a kernel module (blob mode).
fn cmd_mod_load(args: &str) {
    let path = trim(args);
    if path.is_empty() || !path.starts_with('/') {
        write_str("Usage: mod-load <initfs-path>\n");
        write_str("  e.g.: mod-load /initfs/strate-fs-ramfs\n");
        return;
    }

    write_str("Opening ");
    write_str(path);
    write_str("...\n");

    let fd = match call::openat(0, path, 0x1, 0) {
        Ok(fd) => fd,
        Err(e) => {
            write_str("open failed: ");
            write_str(e.name());
            write_str("\n");
            return;
        }
    };

    // Read into a static scratch buffer (128KB max).
    // Uses a raw pointer to avoid creating references to the mutable static.
    const SCRATCH_SIZE: usize = 128 * 1024;
    static mut SCRATCH: [u8; SCRATCH_SIZE] = [0u8; SCRATCH_SIZE];
    let scratch_ptr = core::ptr::addr_of_mut!(SCRATCH) as *mut u8;
    let mut total = 0usize;

    loop {
        let remaining = SCRATCH_SIZE - total;
        if remaining == 0 {
            break;
        }
        let chunk_size = if remaining > 4096 { 4096 } else { remaining };
        // SAFETY: `total + chunk_size <= SCRATCH_SIZE` and the buffer is a
        // single-threaded static, so the sub-slice is in bounds and unique.
        let chunk = unsafe { core::slice::from_raw_parts_mut(scratch_ptr.add(total), chunk_size) };
        match call::read(fd as usize, chunk) {
            Ok(0) => break,
            Ok(n) if n <= chunk_size => total += n,
            Ok(_) => {
                write_str("read failed: invalid count\n");
                let _ = call::close(fd as usize);
                return;
            }
            Err(e) => {
                write_str("read failed: ");
                write_str(e.name());
                write_str("\n");
                let _ = call::close(fd as usize);
                return;
            }
        }
    }
    // A file exactly filling the buffer must not be silently truncated.
    let mut too_large = false;
    if total == SCRATCH_SIZE {
        let mut probe = [0u8; 1];
        loop {
            match call::read(fd as usize, &mut probe) {
                Ok(0) => break,
                Ok(_) => {
                    too_large = true;
                    break;
                }
                Err(strat9_syscall::error::Error::Interrupted)
                | Err(strat9_syscall::error::Error::Again) => {
                    let _ = call::sched_yield();
                }
                Err(_) => break,
            }
        }
    }
    let _ = call::close(fd as usize);
    if too_large {
        write_str("module_load failed: file exceeds 128KB buffer\n");
        return;
    }

    write_str("Read ");
    write_u64(total as u64);
    write_str(" bytes. Loading module...\n");

    let result =
        unsafe { strat9_syscall::syscall2(number::SYS_MODULE_LOAD, scratch_ptr as usize, total) };

    match result {
        Ok(handle) => {
            write_str("Module loaded, handle=");
            write_u64(handle as u64);
            write_str("\n");
        }
        Err(e) => {
            write_str("module_load failed: ");
            write_str(e.name());
            write_str("\n");
        }
    }
}

/// Load ELF + attach to new silo in one step.
fn cmd_silo_load(args: &str) {
    let path = trim(args);
    if path.is_empty() {
        write_str("Usage: silo-load <initfs-path>\n");
        return;
    }
    // Load the module first
    cmd_mod_load(path);
    // TODO: auto-attach once we store the last module handle
    write_str("Use 'silo-create' + 'silo-attach <silo> <mod>' to wire it up.\n");
}

/// Implements cmd silo attach.
fn cmd_silo_attach(args: &str) {
    let (silo_str, rest) = split_first_word(args);
    let (mod_str, _) = split_first_word(rest);
    match (parse_usize(silo_str), parse_usize(mod_str)) {
        (Some(silo_id), Some(mod_id)) => match call::silo_attach_module(silo_id, mod_id) {
            Ok(_) => {
                write_str("Module ");
                write_u64(mod_id as u64);
                write_str(" attached to silo ");
                write_u64(silo_id as u64);
                write_str(".\n");
            }
            Err(e) => {
                write_str("silo_attach_module failed: ");
                write_str(e.name());
                write_str("\n");
            }
        },
        _ => write_str("Usage: silo-attach <silo-handle> <module-handle>\n"),
    }
}

/// Implements cmd silos.
fn cmd_silos() {
    // TODO: implement silo listing via a query syscall or /proc/silos
    write_str("Silo listing not yet implemented.\n");
    write_str("(Requires a silo_list or silo_query syscall.)\n");
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

/// Implements dispatch.
fn dispatch(line: &str) {
    let input = trim(line);
    if input.is_empty() {
        return;
    }

    let (cmd, args) = split_first_word(input);

    match cmd {
        "help" | "?" => cmd_help(),
        "pid" => cmd_pid(),
        "silos" | "silo-list" => cmd_silos(),
        "silo-create" => cmd_silo_create(),
        "silo-load" => cmd_silo_load(args),
        "silo-attach" => cmd_silo_attach(args),
        "silo-start" => cmd_silo_start(args),
        "silo-stop" => cmd_silo_stop(args),
        "silo-kill" => cmd_silo_kill(args),
        "mod-load" => cmd_mod_load(args),
        "exit" | "quit" => {
            write_str("Exiting console-admin.\n");
            call::exit(0);
        }
        _ => {
            write_str("Unknown command: ");
            write_str(cmd);
            write_str("\nType 'help' for available commands.\n");
        }
    }
}

/// Implements prompt.
fn prompt() {
    write_str("admin> ");
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("console-admin", info);
}

#[cfg(not(test))]
#[no_mangle]
/// Implements start.
pub extern "C" fn _start() -> ! {
    write_str("\n");
    write_str("============================================================\n");
    write_str("[console-admin] strat9-os: silo console admin\n");
    write_str("[console-admin] Ready (IPC mode : use chevron shell to interact).\n");
    write_str("============================================================\n");

    // Jalon 3: the rescue console now reads text events from inputd
    // (/srv/input), never /dev/input. Each line reuses the same fixed
    // buffer and dispatch table.
    let mut reader = LineReader::new();
    loop {
        prompt();
        let mut line = LineBuf::new();
        read_line(&mut reader, &mut line);
        if line.len == 0 {
            // inputd absent or the line was empty: avoid a busy prompt.
            sleep_ms(20);
            continue;
        }
        dispatch(line.as_str());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usize_rejects_negative_garbage_and_overflow() {
        assert_eq!(parse_usize("0"), Some(0));
        assert_eq!(parse_usize("4294967295"), Some(4294967295));
        assert_eq!(parse_usize(""), None);
        assert_eq!(parse_usize("-1"), None);
        assert_eq!(parse_usize("12x"), None);
        assert_eq!(parse_usize("99999999999999999999999999999999999999"), None);
    }

    #[test]
    fn trim_and_split_first_word_are_boundary_safe() {
        assert_eq!(trim("  silo-start   12  "), "silo-start   12");
        assert_eq!(
            split_first_word("mod-load /initfs/x"),
            ("mod-load", "/initfs/x")
        );
        assert_eq!(split_first_word("help"), ("help", ""));
        assert_eq!(trim(""), "");
    }

    #[test]
    fn line_buffer_tracks_overflow_and_pops_utf8_chars() {
        let mut line = LineBuf::new();
        for _ in 0..LINE_BUF_SIZE {
            assert!(line.push(b'a'));
        }
        assert!(!line.push(b'b'));
        assert!(line.overflow);
        line.clear();
        assert!(!line.overflow);
        assert_eq!(line.len, 0);
        for byte in "é".as_bytes() {
            assert!(line.push(*byte));
        }
        assert_eq!(line.len, 2);
        assert!(line.pop_char());
        assert_eq!(line.len, 0);
        assert!(!line.pop_char());
    }
}
