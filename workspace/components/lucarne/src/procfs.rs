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

//! Parsers and formatters for the kernel's `/proc` text files.
//!
//! The accepted formats mirror `workspace/kernel/src/vfs/procfs.rs` and
//! `workspace/kernel/src/vfs/meminfo.rs`.

use alloc::{format, string::String};

/// Parsed fields of `/proc/meminfo` (all values in KiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    pub total_kb: u64,
    pub free_kb: u64,
    pub available_kb: u64,
}

/// Parses `/proc/meminfo`.
///
/// Requires `MemTotal` and `MemFree`; `MemAvailable` falls back to `MemFree`
/// when the line is absent or malformed.
pub fn parse_meminfo(raw: &str) -> Option<MemInfo> {
    let mut total: Option<u64> = None;
    let mut free: Option<u64> = None;
    let mut available: Option<u64> = None;
    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<u64>().ok());
        match key.trim() {
            "MemTotal" => total = value,
            "MemFree" => free = value,
            "MemAvailable" => available = value,
            _ => {}
        }
    }
    let total_kb = total?;
    let free_kb = free?;
    Some(MemInfo {
        total_kb,
        free_kb,
        available_kb: available.unwrap_or(free_kb),
    })
}

/// Parsed fields of `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatus {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub state: String,
    pub vm_kb: Option<u64>,
}

/// Parses `/proc/<pid>/status`.
///
/// Requires `Pid`. Memory comes from `VmRSS` (or `VmSize`) when present, and
/// otherwise from the kernel's `SiloMemUsed` byte counter converted to KiB.
pub fn parse_process_status(raw: &str) -> Option<ProcStatus> {
    let mut pid: Option<u32> = None;
    let mut ppid: u32 = 0;
    let mut name = String::new();
    let mut state = String::new();
    let mut vm_rss: Option<u64> = None;
    let mut vm_size: Option<u64> = None;
    let mut silo_used: Option<u64> = None;
    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let value = rest.trim();
        match key.trim() {
            "Name" => name = String::from(value),
            "State" => state = String::from(value),
            "Pid" => {
                pid = value.split_whitespace().next().and_then(|v| v.parse().ok());
            }
            "PPid" => {
                ppid = value
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
            }
            "VmRSS" => vm_rss = parse_kb(value),
            "VmSize" => vm_size = parse_kb(value),
            "SiloMemUsed" => silo_used = value.parse::<u64>().ok(),
            _ => {}
        }
    }
    let pid = pid?;
    let vm_kb = vm_rss
        .or(vm_size)
        .or_else(|| silo_used.map(|bytes| bytes / 1024));
    Some(ProcStatus {
        pid,
        ppid,
        name,
        state,
        vm_kb,
    })
}

fn parse_kb(value: &str) -> Option<u64> {
    value.split_whitespace().next()?.parse::<u64>().ok()
}

/// Formats a byte count as `B`, `KiB`, `MiB` or `GiB`.
///
/// Byte counts are exact; larger units use one decimal place.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    let value = bytes as f64;
    if bytes < KIB {
        format!("{} B", bytes)
    } else if bytes < MIB {
        format!("{:.1} KiB", value / KIB as f64)
    } else if bytes < GIB {
        format!("{:.1} MiB", value / MIB as f64)
    } else {
        format!("{:.1} GiB", value / GIB as f64)
    }
}

/// Integer percentage of `part` in `total`, clamped to `0..=100`.
///
/// Returns `0` when `total` is zero.
pub fn percent(part: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    ((part as u128 * 100) / total as u128).min(100) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "\
MemTotal:             262144 kB
MemFree:              131072 kB
MemAvailable:         131072 kB
MemUsed:              131072 kB
Buffers:                   0 kB
Cached:                    0 kB
SwapTotal:                 0 kB
SwapFree:                  0 kB
";

    #[test]
    fn parses_kernel_meminfo() {
        let info = parse_meminfo(MEMINFO).unwrap();
        assert_eq!(
            info,
            MemInfo {
                total_kb: 262144,
                free_kb: 131072,
                available_kb: 131072,
            }
        );
    }

    #[test]
    fn meminfo_fallback_and_errors() {
        let raw = "MemTotal: 1024 kB\nMemFree: 512 kB\n";
        let info = parse_meminfo(raw).unwrap();
        assert_eq!(info.available_kb, 512);
        assert_eq!(info.total_kb, 1024);
        assert!(parse_meminfo("MemTotal: 1024 kB\n").is_none());
        assert!(parse_meminfo("").is_none());
        assert!(parse_meminfo("garbage").is_none());
    }

    const STATUS: &str = "Name:\tinit\n\
State:\tR (running)\n\
Tgid:\t1\n\
Pid:\t1\n\
PPid:\t0\n\
Pgid:\t1\n\
Sid:\t1\n\
Uid:\t0\t0\t0\t0\n\
Gid:\t0\t0\t0\t0\n\
Threads:\t1\n";

    #[test]
    fn parses_kernel_process_status() {
        let st = parse_process_status(STATUS).unwrap();
        assert_eq!(st.pid, 1);
        assert_eq!(st.ppid, 0);
        assert_eq!(st.name, "init");
        assert_eq!(st.state, "R (running)");
        assert_eq!(st.vm_kb, None);
    }

    #[test]
    fn process_status_with_silo_memory_and_vm_fields() {
        let raw = format!(
            "{STATUS}SiloId:\t42\nSiloLabel:\tlucarne\nSiloMemUsed:\t2097152\nSiloMemMin:\t0\nSiloMemMax:\tunlimited\n"
        );
        let st = parse_process_status(&raw).unwrap();
        assert_eq!(st.vm_kb, Some(2048));
        assert_eq!(st.name, "init");

        let linux_style = "Name:\tworker\nState:\tS (sleeping)\nPid:\t42\nPPid:\t1\nVmSize:\t 9000 kB\nVmRSS:\t 1234 kB\n";
        let st = parse_process_status(linux_style).unwrap();
        assert_eq!(st.pid, 42);
        assert_eq!(st.ppid, 1);
        assert_eq!(st.state, "S (sleeping)");
        assert_eq!(st.vm_kb, Some(1234));
    }

    #[test]
    fn process_status_rejects_missing_pid() {
        assert!(parse_process_status("Name:\tx\nState:\tR (running)\n").is_none());
        assert!(parse_process_status("").is_none());
    }

    #[test]
    fn formats_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.0 KiB");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_bytes(3 * 1024 * 1024 / 2), "1.5 MiB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.0 GiB");
        assert_eq!(format_bytes(11 * 1024 * 1024 * 1024 / 2), "5.5 GiB");
    }

    #[test]
    fn computes_percent() {
        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(50, 100), 50);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(2, 3), 66);
        assert_eq!(percent(200, 100), 100);
        assert_eq!(percent(u64::MAX, u64::MAX), 100);
    }
}
