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

use crate::{
    memory::{UserSliceRead, UserSliceReadWrite},
    process::{block_current_task, current_task_clone},
    syscall::error::SyscallError,
    syscall::time::current_time_ns,
};
use core::sync::atomic::Ordering;

const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const POLLNVAL: i16 = 0x0020;

const WAIT_EVENT_READABLE: u32 = 1 << 0;
const WAIT_EVENT_WRITABLE: u32 = 1 << 1;
const WAIT_EVENT_HANGUP: u32 = 1 << 2;

const POLLFD_SIZE: usize = 8; // sizeof(pollfd) = i32 + i16 + i16
const POLL_POLL_INTERVAL_NS: u64 = 10_000_000;

/// Reads pollfd.
fn read_pollfd(buf: &[u8], i: usize) -> (i32, i16) {
    let off = i * POLLFD_SIZE;
    let fd = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
    let events = i16::from_le_bytes([buf[off + 4], buf[off + 5]]);
    (fd, events)
}

/// Writes revents.
fn write_revents(buf: &mut [u8], i: usize, revents: i16) {
    let off = i * POLLFD_SIZE + 6;
    let bytes = revents.to_le_bytes();
    buf[off] = bytes[0];
    buf[off + 1] = bytes[1];
}

/// Evaluate one pollfd entry against the current file table and scheme poll.
fn poll_one(
    task: &crate::process::Task,
    fd: i32,
    events: i16,
) -> Result<i16, SyscallError> {
    if fd < 0 {
        return Ok(0);
    }
    let file = task.process.fd_table.lock().get(fd as u32);
    let file = match file {
        Ok(file) => file,
        Err(_) => return Ok(POLLNVAL),
    };

    // Translate POSIX poll bits to the kernel WAIT_EVENT bits. Both share a
    // value for READABLE (1) but differ for writable (POLLOUT=4 vs bit 1).
    let mut wait_events = 0u32;
    if events & POLLIN != 0 {
        wait_events |= WAIT_EVENT_READABLE;
    }
    if events & POLLOUT != 0 {
        wait_events |= WAIT_EVENT_WRITABLE;
    }

    match file.poll(wait_events) {
        Ok(ready) => {
            let mut revents = 0i16;
            if ready & WAIT_EVENT_READABLE as u64 != 0 {
                revents |= POLLIN;
            }
            if ready & WAIT_EVENT_WRITABLE as u64 != 0 {
                revents |= POLLOUT;
            }
            if ready & WAIT_EVENT_HANGUP as u64 != 0 {
                revents |= POLLHUP;
            }
            Ok(revents & (events | POLLHUP | POLLERR))
        }
        Err(SyscallError::NotSupported) | Err(SyscallError::NotImplemented) => {
            // Placeholder semantics used by schemes without a poll hook.
            Ok(events & (POLLIN | POLLOUT))
        }
        Err(SyscallError::Pipe) => Ok(POLLHUP),
        Err(SyscallError::BadHandle) => Ok(POLLNVAL),
        Err(_) => Ok(POLLERR),
    }
}

/// Sleep until the next poll probe deadline or signal.
fn wait_poll_tick(deadline_ns: Option<u64>) -> Result<(), SyscallError> {
    if crate::process::has_pending_signals() {
        return Err(SyscallError::Interrupted);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let now = current_time_ns();
    let wake_ns = match deadline_ns {
        Some(deadline) => {
            if now >= deadline {
                return Ok(());
            }
            core::cmp::min(deadline, now.saturating_add(POLL_POLL_INTERVAL_NS))
        }
        None => now.saturating_add(POLL_POLL_INTERVAL_NS),
    };
    task.wake_deadline_ns.store(wake_ns, Ordering::Relaxed);
    block_current_task();
    task.wake_deadline_ns.store(0, Ordering::Relaxed);
    if crate::process::has_pending_signals() {
        return Err(SyscallError::Interrupted);
    }
    Ok(())
}

/// Performs the sys poll operation.
///
/// `timeout_ms` is the POSIX signed timeout: negative waits forever, 0 polls
/// once, positive values bound the wait in milliseconds.
pub fn sys_poll(fds_ptr: u64, nfds: u64, timeout_ms: u64) -> Result<u64, SyscallError> {
    if nfds > 1024 {
        return Err(SyscallError::InvalidArgument);
    }
    let timeout_ms = timeout_ms as i64;
    let n = usize::try_from(nfds).map_err(|_| SyscallError::InvalidArgument)?;
    let byte_len = n
        .checked_mul(POLLFD_SIZE)
        .ok_or(SyscallError::InvalidArgument)?;
    if byte_len > 0 && fds_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let list = if byte_len > 0 {
        Some(UserSliceReadWrite::new(fds_ptr, byte_len)?)
    } else {
        None
    };
    let deadline_ns = if timeout_ms < 0 {
        None
    } else {
        Some(
            current_time_ns()
                .saturating_add((timeout_ms as u64).saturating_mul(1_000_000)),
        )
    };

    loop {
        let mut buf = alloc::vec![0u8; byte_len];
        if let Some(list) = &list {
            if list.copy_to(&mut buf) != byte_len {
                return Err(SyscallError::Fault);
            }
        }

        let mut ready_count = 0u64;
        for i in 0..n {
            let (fd, events) = read_pollfd(&buf, i);
            let revents = poll_one(&task, fd, events)?;
            write_revents(&mut buf, i, revents);
            if revents != 0 {
                ready_count += 1;
            }
        }

        if let Some(list) = &list {
            if list.copy_from(&buf) != byte_len {
                return Err(SyscallError::Fault);
            }
        }

        if ready_count > 0 || timeout_ms == 0 {
            return Ok(ready_count);
        }
        if let Some(deadline) = deadline_ns {
            if current_time_ns() >= deadline {
                return Ok(0);
            }
        }
        wait_poll_tick(deadline_ns)?;
    }
}

/// `SYS_PPOLL`: poll with a `Timespec` timeout pointer (0 = infinite).
pub fn sys_ppoll(fds_ptr: u64, nfds: u64, timeout_ptr: u64) -> Result<u64, SyscallError> {
    let timeout_ms = if timeout_ptr == 0 {
        u64::MAX // negative as i64: wait forever
    } else {
        let user = UserSliceRead::new(timeout_ptr, core::mem::size_of::<super::time::TimeSpec>())?;
        let ts = user
            .read_val::<super::time::TimeSpec>()
            .map_err(|_| SyscallError::Fault)?;
        if ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
            return Err(SyscallError::InvalidArgument);
        }
        let ms = (ts.tv_sec as u64)
            .saturating_mul(1000)
            .saturating_add(((ts.tv_nsec as u64) + 999_999) / 1_000_000);
        core::cmp::min(ms, i64::MAX as u64)
    };
    sys_poll(fds_ptr, nfds, timeout_ms)
}
