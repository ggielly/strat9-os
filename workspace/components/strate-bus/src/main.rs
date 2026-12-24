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
#![cfg_attr(not(test), feature(alloc_error_handler))]

extern crate alloc;

use core::{alloc::Layout, panic::PanicInfo};
use strat9_bus_drivers::{
    probe::{self, ProbeMode},
    registry,
    scheme::BusSchemeServer,
};
use strat9_syscall::call;

#[cfg(not(test))]
alloc_freelist::define_freelist_brk_allocator!(
    pub struct BumpAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 4 * 1024 * 1024;
);

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

#[cfg(not(test))]
#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[strate-bus] OOM\n");
    call::exit(12);
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("strate-bus", info);
}
/// Implements u32 to ascii.
fn u32_to_ascii(mut n: u32, buf: &mut [u8; 10]) -> &[u8] {
    if n == 0 {
        buf[9] = b'0';
        return &buf[9..10];
    }
    let mut pos = 10;
    while n > 0 && pos > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &buf[pos..10]
}

/// Log probe counts
fn log_probe_counts(passed: u32, failed: u32) {
    let mut line = [0u8; 96];
    let prefix = b"[strate-bus] MMIO self-test: passed=";
    let mid = b" failed=";
    let suffix = b"\n";
    let mut off = 0usize;

    line[off..off + prefix.len()].copy_from_slice(prefix);
    off += prefix.len();

    let mut tmp = [0u8; 10];
    let digits = u32_to_ascii(passed, &mut tmp);
    line[off..off + digits.len()].copy_from_slice(digits);
    off += digits.len();

    line[off..off + mid.len()].copy_from_slice(mid);
    off += mid.len();

    let digits = u32_to_ascii(failed, &mut tmp);
    line[off..off + digits.len()].copy_from_slice(digits);
    off += digits.len();

    line[off..off + suffix.len()].copy_from_slice(suffix);
    off += suffix.len();

    let _ = call::debug_log(&line[..off]);
}

/// Reads file.
fn read_file(path: &str) -> Option<alloc::vec::Vec<u8>> {
    const MAX_CONFIG_FILE: usize = 256 * 1024;
    let fd = call::openat(0, path, 0x1, 0).ok()?;
    let mut out = alloc::vec::Vec::new();
    let mut buf = [0u8; 256];
    loop {
        match call::read(fd as usize, &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if out.len().saturating_add(n) > MAX_CONFIG_FILE {
                    let _ = call::close(fd as usize);
                    return None;
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(_) => break,
        }
    }
    let _ = call::close(fd as usize);
    Some(out)
}

/// Parses probe mode from silo toml.
fn parse_probe_mode_from_silo_toml(text: &str) -> Option<ProbeMode> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Silo,
        Strate,
    }

    let mut section = Section::Silo;
    let mut in_bus_silo = false;
    let mut in_bus_strate = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[silos]]" {
            section = Section::Silo;
            in_bus_silo = false;
            in_bus_strate = false;
            continue;
        }
        if line == "[[silos.strates]]" {
            section = Section::Strate;
            in_bus_strate = false;
            continue;
        }

        let Some(idx) = line.find('=') else {
            continue;
        };
        let key = line[..idx].trim();
        let val = line[idx + 1..].trim().trim_matches('"');

        if section == Section::Silo {
            if key == "name" {
                in_bus_silo = val == "bus";
                in_bus_strate = false;
            }
            continue;
        }

        if !in_bus_silo {
            continue;
        }

        if key == "name" {
            in_bus_strate = val == "strate-bus";
            continue;
        }

        if in_bus_strate && key == "probe_mode" {
            return match val {
                "quick" | "QUICK" => Some(ProbeMode::Quick),
                "full" | "FULL" => Some(ProbeMode::Full),
                _ => None,
            };
        }
    }

    None
}

/// Implements load probe mode.
fn load_probe_mode() -> ProbeMode {
    let Some(data) = read_file("/initfs/silo.toml") else {
        return ProbeMode::Full;
    };
    let Ok(text) = core::str::from_utf8(&data) else {
        return ProbeMode::Full;
    };
    parse_probe_mode_from_silo_toml(text).unwrap_or(ProbeMode::Full)
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start() -> ! {
    let _ = call::debug_log(b"[strate-bus] Starting\n");

    const MAX_RETRIES: usize = 20;
    const BACKOFF_YIELDS: usize = 64;

    let port = {
        let mut p = None;
        for attempt in 0..MAX_RETRIES {
            match call::ipc_create_port(0) {
                Ok(h) => {
                    p = Some(h as u64);
                    break;
                }
                Err(_) => {
                    let _ = call::debug_log(b"[strate-bus] ipc_create_port retry\n");
                    for _ in 0..(BACKOFF_YIELDS * (attempt + 1)) {
                        let _ = call::sched_yield();
                    }
                }
            }
        }
        match p {
            Some(h) => h,
            None => {
                let _ = call::debug_log(b"[strate-bus] ipc_create_port failed after retries\n");
                call::exit(1);
            }
        }
    };

    for attempt in 0..MAX_RETRIES {
        if call::ipc_bind_port(port as usize, b"/srv/strate-bus/default").is_ok() {
            break;
        }
        if attempt + 1 == MAX_RETRIES {
            let _ = call::debug_log(b"[strate-bus] ipc_bind_port failed after retries\n");
            call::exit(2);
        }
        for _ in 0..(BACKOFF_YIELDS * (attempt + 1)) {
            let _ = call::sched_yield();
        }
    }
    if call::ipc_bind_port(port as usize, b"/bus").is_err() {
        let _ = call::debug_log(b"[strate-bus] ipc_bind_port /bus failed\n");
    }

    let probe_mode = load_probe_mode();
    match probe_mode {
        ProbeMode::Quick => {
            let _ = call::debug_log(b"[strate-bus] Probe mode: quick\n");
        }
        ProbeMode::Full => {
            let _ = call::debug_log(b"[strate-bus] Probe mode: full\n");
        }
    }
    let _ = call::debug_log(b"[strate-bus] MMIO self-test starting\n");
    let probe_result = probe::run_mmio_self_test_with_mode(probe_mode);
    if probe_result.all_passed() {
        let _ = call::debug_log(b"[strate-bus] MMIO self-test: ALL PASSED\n");
    } else {
        let _ = call::debug_log(b"[strate-bus] MMIO self-test: FAILURES DETECTED\n");
    }
    log_probe_counts(probe_result.passed, probe_result.failed);

    // Init all bus drivers and skipped if the hardware is not present
    let drivers = registry::init_all();
    {
        let msg = alloc::format!("[strate-bus] {} driver(s) registered\n", drivers.len());
        let _ = call::debug_log(msg.as_bytes());
    }

    let mut server = BusSchemeServer::new(drivers, port);
    let _ = server.refresh_pci_cache();
    server.serve();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_mode_quick_is_parsed_for_bus_strate() {
        let toml = r#"
[[silos]]
name = "bus"

[[silos.strates]]
name = "strate-bus"
probe_mode = "quick"
"#;
        assert_eq!(parse_probe_mode_from_silo_toml(toml), Some(ProbeMode::Quick));
    }

    #[test]
    fn probe_mode_ignores_other_silos_and_strates() {
        let toml = r#"
[[silos]]
name = "net"

[[silos.strates]]
name = "strate-bus"
probe_mode = "quick"

[[silos]]
name = "bus"

[[silos.strates]]
name = "other"
probe_mode = "quick"
"#;
        assert_eq!(parse_probe_mode_from_silo_toml(toml), None);
        let full = "[[silos]]\nname = \"bus\"\n[[silos.strates]]\nname = \"strate-bus\"\nprobe_mode = \"full\"\n";
        assert_eq!(parse_probe_mode_from_silo_toml(full), Some(ProbeMode::Full));
    }

    #[test]
    fn ascii_formatting_and_probe_counts_stay_in_bounds() {
        let mut buf = [0u8; 10];
        assert_eq!(u32_to_ascii(0, &mut buf), b"0");
        assert_eq!(u32_to_ascii(4_294_967_295, &mut buf), b"4294967295");
        // Must not panic even for maximum counts.
        log_probe_counts(u32::MAX, u32::MAX);
    }
}
