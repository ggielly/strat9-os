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

//! `fcntl()` syscall implementation for file descriptor control.
//!
//! Provides fcntl operations for file descriptor flags (CLOEXEC).

use crate::{process::current_task_clone, syscall::error::SyscallError, vfs::scheme::OpenFlags};

// fcntl commands
pub const F_DUPFD: u64 = 0;
pub const F_GETFD: u64 = 1;
pub const F_SETFD: u64 = 2;
pub const F_GETFL: u64 = 3;
pub const F_SETFL: u64 = 4;

// File descriptor flags
pub const FD_CLOEXEC: u64 = 1;

/// SYS_FCNTL (313): manipulate file descriptor.
///
/// Supported commands:
/// - F_DUPFD (0): Duplicate file descriptor
/// - F_GETFD (1): Get file descriptor flags
/// - F_SETFD (2): Set file descriptor flags (FD_CLOEXEC)
/// - F_GETFL (3): Get file status flags
/// - F_SETFL (4): Set file status flags (O_APPEND, O_NONBLOCK)
pub fn sys_fcntl(fd: u64, cmd: u64, arg: u64) -> Result<u64, SyscallError> {
    if fd > u32::MAX as u64 {
        return Err(SyscallError::BadHandle);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    match cmd {
        F_GETFD => {
            let cloexec = task.process.fd_table.lock().get_cloexec(fd as u32)?;
            Ok(if cloexec { FD_CLOEXEC } else { 0 })
        }
        F_SETFD => {
            let cloexec = (arg & FD_CLOEXEC) != 0;
            task.process.fd_table.lock().set_cloexec(fd as u32, cloexec)?;
            Ok(0)
        }
        F_DUPFD => {
            if arg > u32::MAX as u64 {
                return Err(SyscallError::InvalidArgument);
            }
            let new_fd = task
                .process
                .fd_table
                .lock()
                .duplicate_from(fd as u32, arg as u32)?;
            Ok(new_fd as u64)
        }
        F_GETFL => {
            let file = task.process.fd_table.lock().get(fd as u32)?;
            Ok(file.open_flags().bits() as u64)
        }
        F_SETFL => {
            // Only O_APPEND and O_NONBLOCK can be changed via F_SETFL.
            const CHANGEABLE: u32 = OpenFlags::APPEND.bits() | OpenFlags::NONBLOCK.bits();
            let new_flags = OpenFlags::from_bits_truncate((arg as u32) & CHANGEABLE);
            let file = task.process.fd_table.lock().get(fd as u32)?;
            file.set_open_flags(new_flags);
            // Propagate to schemes that interpret the flags per handle
            // (pipes use O_NONBLOCK to decide whether to block).
            file.scheme().set_flags(file.file_id(), file.open_flags())?;
            Ok(0)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}
