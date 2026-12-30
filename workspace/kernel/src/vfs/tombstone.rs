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
//! Tombstone scheme.
//!
//! When a backend is detached by force (failed unmount, unplugged backend,
//! torn-down silo) open file handles may still exist. Instead of leaving
//! dangling pointers or invalidating them (which invites use-after-free),
//! the mount can be rebound to [`TombstoneScheme`]: every operation fails
//! cleanly except [`Scheme::close`], which lets existing handles be closed
//! without touching the dead backend.

use crate::{
    syscall::error::SyscallError,
    vfs::scheme::{OpenFlags, OpenResult, Scheme},
};

/// Scheme that rejects every operation except `close`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TombstoneScheme;

impl TombstoneScheme {
    /// Creates a tombstone scheme.
    pub const fn new() -> Self {
        Self
    }
}

impl Scheme for TombstoneScheme {
    fn open(&self, _path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        Err(SyscallError::NotFound)
    }

    fn read(&self, _file_id: u64, _offset: u64, _buf: &mut [u8]) -> Result<usize, SyscallError> {
        Err(SyscallError::NotFound)
    }

    fn write(&self, _file_id: u64, _offset: u64, _buf: &[u8]) -> Result<usize, SyscallError> {
        Err(SyscallError::NotFound)
    }

    fn close(&self, _file_id: u64) -> Result<(), SyscallError> {
        Ok(())
    }

    fn sync(&self, _file_id: u64) -> Result<(), SyscallError> {
        Err(SyscallError::NotFound)
    }
}
