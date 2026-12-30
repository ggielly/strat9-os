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

//! Utility commands: uptime, dmesg, echo, env, whoami, grep, setenv, unsetenv
mod audit;
mod errlog;
mod kstat;
mod date;
mod dmesg;
mod echo;
mod env;
mod grep;
mod ntpdate;
mod uptime;
mod watch;
mod whoami;

use crate::{
    shell::{is_interrupted, ShellError},
    shell_println, vfs,
};
use alloc::string::String;

pub use audit::cmd_audit;
pub use errlog::cmd_errlog;
pub use kstat::cmd_kstat;
pub use date::cmd_date;
pub use dmesg::cmd_dmesg;
pub use echo::cmd_echo;
pub use env::{
    cmd_env, cmd_setenv, cmd_unsetenv, init_shell_env, shell_getenv, shell_setenv, shell_unsetenv,
};
pub use grep::cmd_grep;
pub use ntpdate::cmd_ntpdate;
pub use uptime::cmd_uptime;
pub use watch::cmd_watch;
pub use whoami::cmd_whoami;

pub(super) fn cmd_uptime_impl(_args: &[String]) -> Result<(), ShellError> {
    let ticks = crate::process::scheduler::ticks();
    let hz = crate::arch::timer::TIMER_HZ;
    let total_secs = ticks / hz;
    let hours = total_secs / 3600;
    let minutes = (total_secs % 3600) / 60;
    let secs = total_secs % 60;

    let task_count = crate::process::get_all_tasks()
        .map(|t| t.len())
        .unwrap_or(0);
    let silos = crate::silo::list_silos_snapshot().len();

    shell_println!(
        "up {:02}:{:02}:{:02}  ({} ticks @ {} Hz)  {} tasks, {} silos",
        hours,
        minutes,
        secs,
        ticks,
        hz,
        task_count,
        silos
    );

    // Perf counters (TSC-based)
    let tsc_khz = crate::arch::boot_timestamp::tsc_khz();
    let stats = crate::process::scheduler::perf_counters::snapshot();
    shell_println!(
        "perf: {}",
        stats
            .iter()
            .map(|s| {
                let avg = s.avg_us(tsc_khz);
                alloc::format!("{} avg={}us ({})", s.name, avg, s.count)
            })
            .collect::<alloc::vec::Vec<_>>()
            .join("  ")
    );

    Ok(())
}

static KLOG: crate::sync::SpinLock<KernelLogBuffer> =
    crate::sync::SpinLock::new(KernelLogBuffer::new());

const KLOG_CAPACITY: usize = 256;

struct KernelLogBuffer {
    entries: [KlogEntry; KLOG_CAPACITY],
    head: usize,
    count: usize,
}

#[derive(Clone, Copy)]
struct KlogEntry {
    tick: u64,
    len: u8,
    data: [u8; 120],
}

impl KlogEntry {
    const fn empty() -> Self {
        Self {
            tick: 0,
            len: 0,
            data: [0; 120],
        }
    }
}

impl KernelLogBuffer {
    const fn new() -> Self {
        Self {
            entries: [KlogEntry::empty(); KLOG_CAPACITY],
            head: 0,
            count: 0,
        }
    }

    fn push(&mut self, msg: &str) {
        let tick = crate::process::scheduler::ticks();
        let truncated = crate::shell::pure::truncate_utf8(msg, 120);
        let bytes = truncated.as_bytes();
        let copy_len = bytes.len();
        let idx = (self.head + self.count) % KLOG_CAPACITY;
        if self.count < KLOG_CAPACITY {
            self.count += 1;
        } else {
            self.head = (self.head + 1) % KLOG_CAPACITY;
        }
        self.entries[idx].tick = tick;
        self.entries[idx].len = copy_len as u8;
        self.entries[idx].data[..copy_len].copy_from_slice(&bytes[..copy_len]);
    }

    fn iter(&self) -> impl Iterator<Item = &KlogEntry> {
        let h = self.head;
        let c = self.count;
        (0..c).map(move |i| &self.entries[(h + i) % KLOG_CAPACITY])
    }
}

pub fn klog_write(msg: &str) {
    KLOG.lock().push(msg);
}

pub(super) fn cmd_dmesg_impl(args: &[String]) -> Result<(), ShellError> {
    if args.len() > 1 {
        shell_println!("Usage: dmesg [count]");
        return Err(ShellError::InvalidArguments);
    }
    let limit: usize = match args.first() {
        None => 50,
        Some(arg) => match crate::shell::pure::parse_positive_count(arg) {
            Some(count) => count,
            None => {
                shell_println!("dmesg: invalid count '{}' (want a positive number)", arg);
                return Err(ShellError::InvalidArguments);
            }
        },
    };

    let log = KLOG.lock();
    if log.count == 0 {
        shell_println!("(kernel log empty)");
        return Ok(());
    }
    let shown = limit.min(log.count);
    let hz = crate::arch::timer::TIMER_HZ.max(1);

    for entry in log.iter().skip(log.count - shown) {
        let secs = entry.tick / hz;
        let cs = (entry.tick % hz) * 100 / hz;
        let text = core::str::from_utf8(&entry.data[..entry.len as usize]).unwrap_or("???");
        shell_println!("[{:>6}.{:02}] {}", secs, cs, text);
    }
    Ok(())
}

pub(super) fn cmd_echo_impl(args: &[String]) -> Result<(), ShellError> {
    let mut out = String::new();
    for (i, arg) in args.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(arg);
    }
    shell_println!("{}", out);
    Ok(())
}

pub(super) fn cmd_whoami_impl(_args: &[String]) -> Result<(), ShellError> {
    if let Some(label) = crate::silo::current_task_silo_label() {
        shell_println!("silo: {}", label);
    } else {
        shell_println!("silo: kernel (no silo context)");
    }

    if let Some(task) = crate::process::current_task_clone() {
        shell_println!("task: {} (pid={}, tid={})", task.name, task.pid, task.tid);
    }

    Ok(())
}

/// Search for lines matching a pattern in a file or piped input.
///
/// Usage: `grep <pattern> [path]`
///
/// When invoked as the right-hand side of a pipe (`cmd | grep pat`),
/// reads from pipe input instead of a file.
pub(super) fn cmd_grep_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: grep <pattern> [path]");
        return Err(ShellError::InvalidArguments);
    }
    let pattern = args[0].as_str();

    let (data, label) = if let Some(piped) = crate::shell::output::take_pipe_input() {
        (piped, String::from("(pipe)"))
    } else if args.len() >= 2 {
        let path = args[1].as_str();
        let fd = vfs::open(path, vfs::OpenFlags::READ).map_err(|_| {
            shell_println!("grep: cannot open '{}'", path);
            ShellError::ExecutionFailed
        })?;
        let d = match crate::shell::read_fd_limited(fd, crate::shell::MAX_SHELL_READ_BYTES) {
            Ok(d) => d,
            Err(_) => {
                let _ = vfs::close(fd);
                shell_println!("grep: cannot read '{}' (or file too large)", path);
                return Err(ShellError::ExecutionFailed);
            }
        };
        let _ = vfs::close(fd);
        (d, String::from(path))
    } else {
        shell_println!("Usage: grep <pattern> <path>");
        return Err(ShellError::InvalidArguments);
    };

    let text = String::from_utf8_lossy(&data);
    let mut found = 0u32;
    for line in text.split('\n') {
        if is_interrupted() {
            shell_println!("(grep cancelled after {} matches)", found);
            return Ok(());
        }
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(pattern) {
            shell_println!("{}", line);
            found += 1;
        }
    }
    if found == 0 {
        shell_println!("(no match in {})", label);
    }
    Ok(())
}
