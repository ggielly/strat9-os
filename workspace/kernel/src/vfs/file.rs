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

//! Open file state.
//!
//! Represents an open file with its associated scheme and current offset.

use super::scheme::{DirEntry, DynScheme, FileFlags, FileStat, OpenFlags};
use crate::syscall::error::SyscallError;
use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

/// An open file handle.
pub struct OpenFile {
    /// Scheme handling this file.
    scheme: DynScheme,
    /// File ID within the scheme.
    file_id: u64,
    /// Original path (for debugging).
    path: String,
    /// Current read/write offset.
    ///
    /// Atomic rather than spin-locked: `read`/`write` may block for a long
    /// time inside the scheme (IPC call, pipe wait), and holding a spinlock
    /// across a blocking call would freeze every other thread sharing this
    /// file description.
    offset: AtomicU64,
    /// Flags from open() (mutable through fcntl F_SETFL).
    open_flags: core::sync::atomic::AtomicU32,
    /// File properties.
    file_flags: FileFlags,
    /// Cached file size (if known).
    size: Option<u64>,
}

impl OpenFile {
    /// Create a new open file.
    pub fn new(
        scheme: DynScheme,
        file_id: u64,
        path: String,
        open_flags: OpenFlags,
        file_flags: FileFlags,
        size: Option<u64>,
    ) -> Self {
        OpenFile {
            scheme,
            file_id,
            path,
            offset: AtomicU64::new(0),
            open_flags: core::sync::atomic::AtomicU32::new(open_flags.bits()),
            file_flags,
            size,
        }
    }

    /// Current open flags.
    fn current_open_flags(&self) -> OpenFlags {
        OpenFlags::from_bits_truncate(self.open_flags.load(Ordering::Relaxed))
    }

    /// Replace the open flags in place (fcntl F_SETFL).
    ///
    /// Only the flags a caller may change at runtime are accepted; the rest
    /// (access mode, CREAT, ...) are immutable after open.
    pub fn set_open_flags(&self, flags: OpenFlags) {
        const CHANGEABLE: OpenFlags = OpenFlags::APPEND.union(OpenFlags::NONBLOCK);
        let old = self.current_open_flags();
        let merged = (old & !CHANGEABLE) | (flags & CHANGEABLE);
        self.open_flags.store(merged.bits(), Ordering::Relaxed);
    }

    /// Read from the file at current offset, advancing the offset.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, SyscallError> {
        if !self.current_open_flags().contains(OpenFlags::READ) {
            return Err(SyscallError::PermissionDenied);
        }

        let offset = self.offset.load(Ordering::Relaxed);
        let bytes_read = self.scheme.read(self.file_id, offset, buf)?;
        self.offset.fetch_add(bytes_read as u64, Ordering::Relaxed);
        Ok(bytes_read)
    }

    /// Write to the file at current offset, advancing the offset.
    pub fn write(&self, buf: &[u8]) -> Result<usize, SyscallError> {
        let flags = self.current_open_flags();
        if !flags.contains(OpenFlags::WRITE) {
            return Err(SyscallError::PermissionDenied);
        }

        if flags.contains(OpenFlags::APPEND) {
            // Ask the scheme for the *current* size every time: a cached size
            // is stale after the first append and would overwrite data.
            if let Ok(sz) = self.scheme.size(self.file_id) {
                self.offset.store(sz, Ordering::Relaxed);
            } else if let Some(sz) = self.size {
                self.offset.store(sz, Ordering::Relaxed);
            }
        }

        let offset = self.offset.load(Ordering::Relaxed);
        let bytes_written = self.scheme.write(self.file_id, offset, buf)?;
        self.offset.fetch_add(bytes_written as u64, Ordering::Relaxed);
        Ok(bytes_written)
    }

    /// Read at a specific offset without changing current offset (pread).
    pub fn pread(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        if !self.current_open_flags().contains(OpenFlags::READ) {
            return Err(SyscallError::PermissionDenied);
        }
        self.scheme.read(self.file_id, offset, buf)
    }

    /// Write at a specific offset without changing current offset (pwrite).
    pub fn pwrite(&self, offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        if !self.current_open_flags().contains(OpenFlags::WRITE) {
            return Err(SyscallError::PermissionDenied);
        }
        self.scheme.write(self.file_id, offset, buf)
    }

    /// Seek to a new offset (absolute).
    pub fn seek(&self, new_offset: u64) -> Result<u64, SyscallError> {
        self.offset.store(new_offset, Ordering::Relaxed);
        Ok(new_offset)
    }

    /// POSIX lseek: whence=0 SET, 1 CUR, 2 END.
    pub fn lseek(&self, off: i64, whence: u32) -> Result<u64, SyscallError> {
        let cur = self.offset.load(Ordering::Relaxed) as i128;
        let new_pos: i128 = match whence {
            0 => off as i128,
            1 => cur + off as i128,
            2 => {
                let sz = self.size().unwrap_or(0) as i128;
                sz + off as i128
            }
            _ => return Err(SyscallError::InvalidArgument),
        };
        if new_pos < 0 || new_pos > u64::MAX as i128 {
            return Err(SyscallError::InvalidArgument);
        }
        let new_pos = new_pos as u64;
        self.offset.store(new_pos, Ordering::Relaxed);
        Ok(new_pos)
    }

    /// Get current offset.
    pub fn tell(&self) -> u64 {
        self.offset.load(Ordering::Relaxed)
    }

    /// Get file size.
    pub fn size(&self) -> Result<u64, SyscallError> {
        match self.scheme.size(self.file_id) {
            Ok(sz) => Ok(sz),
            Err(SyscallError::NotImplemented) => self.size.ok_or(SyscallError::NotImplemented),
            Err(err) => Err(err),
        }
    }

    /// Sync file to storage.
    pub fn sync(&self) -> Result<(), SyscallError> {
        self.scheme.sync(self.file_id)
    }

    /// Signal that this file descriptor is being closed.
    ///
    /// Does NOT call scheme.close() directly; the actual scheme close is deferred
    /// to the Drop impl so it fires only when the last Arc<OpenFile> is released
    /// (POSIX: scheme is closed when all dup'd/fork'd copies are gone).
    pub fn close(&self) -> Result<(), SyscallError> {
        Ok(())
    }

    /// Get file flags.
    pub fn flags(&self) -> FileFlags {
        self.file_flags
    }

    /// Get open flags.
    pub fn open_flags(&self) -> OpenFlags {
        self.current_open_flags()
    }

    /// Get path (for debugging).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Get file metadata.
    pub fn stat(&self) -> Result<FileStat, SyscallError> {
        self.scheme.stat(self.file_id)
    }

    /// List directory entries (only valid for directories).
    pub fn readdir(&self) -> Result<Vec<DirEntry>, SyscallError> {
        if !self.file_flags.contains(FileFlags::DIRECTORY) {
            return Err(SyscallError::InvalidArgument);
        }
        self.scheme.readdir(self.file_id)
    }

    /// Get internal file_id (for scheme delegation).
    pub fn file_id(&self) -> u64 {
        self.file_id
    }

    /// Get the underlying scheme.
    pub fn scheme(&self) -> &DynScheme {
        &self.scheme
    }

    /// Report poll readiness for this file (`WAIT_EVENT_*` mask).
    pub fn poll(&self, events: u32) -> Result<u64, SyscallError> {
        self.scheme.poll(self.file_id, events)
    }

    /// Wait queue woken on readiness changes for this file, if any.
    pub fn poll_waitq(&self) -> Option<&'static crate::sync::WaitQueue> {
        self.scheme.poll_waitq(self.file_id)
    }
}

impl Drop for OpenFile {
    /// Performs the drop operation.
    fn drop(&mut self) {
        // Best-effort close on drop
        let _ = self.scheme.close(self.file_id);
    }
}
