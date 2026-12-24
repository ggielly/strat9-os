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

//! Kernel pipe implementation.
//!
//! A pipe is a unidirectional byte stream between two file descriptors.
//! The read end blocks when empty; the write end returns EPIPE when
//! the read end is closed.

use crate::{
    sync::{waitqueue::WaitQueue, SpinLock},
    syscall::error::SyscallError,
};
use alloc::sync::Arc;

pub const PIPE_BUF_SIZE: usize = 64 * 1024;

/// Maximum simultaneously-open pipe pairs. Each pair reserves a 64 KiB ring,
/// so an unbounded pipe() loop would otherwise exhaust kernel memory.
pub const MAX_ACTIVE_PIPES: usize = 256;

/// Shared state for one pipe instance.
struct PipeInner {
    /// Heap-backed ring buffer. Keeping the 64 KiB buffer inline in `Pipe`
    /// forced `Arc::new(Pipe { .. })` to materialise a 64 KiB+ temporary on
    /// the caller's 64 KiB kernel stack, corrupting adjacent physical memory.
    buf: Vec<u8>,
    read_pos: usize,
    write_pos: usize,
    /// Number of bytes currently buffered.
    len: usize,
    read_closed: bool,
    write_closed: bool,
    /// Number of open file-descriptions referencing the read end.
    /// The end is marked closed only when this reaches zero.
    read_refs: usize,
    /// Number of open file-descriptions referencing the write end.
    write_refs: usize,
}

impl PipeInner {
    /// Creates a new instance.
    fn new() -> Self {
        PipeInner {
            buf: alloc::vec![0u8; PIPE_BUF_SIZE],
            read_pos: 0,
            write_pos: 0,
            len: 0,
            read_closed: false,
            write_closed: false,
            read_refs: 1,
            write_refs: 1,
        }
    }

    /// Returns whether empty.
    #[allow(dead_code)]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns whether full.
    #[allow(dead_code)]
    fn is_full(&self) -> bool {
        self.len >= PIPE_BUF_SIZE
    }

    /// Performs the available read operation.
    fn available_read(&self) -> usize {
        self.len
    }

    /// Performs the available write operation.
    fn available_write(&self) -> usize {
        PIPE_BUF_SIZE - self.len
    }
}

/// Shared pipe handle.
pub struct Pipe {
    inner: SpinLock<PipeInner>,
    /// Woken when data becomes available (or write end is closed).
    readers: WaitQueue,
    /// Woken when space becomes available (or read end is closed).
    writers: WaitQueue,
}

impl Pipe {
    /// Creates a new instance.
    pub fn new() -> Arc<Self> {
        Arc::new(Pipe {
            inner: SpinLock::new(PipeInner::new()),
            readers: WaitQueue::new(),
            writers: WaitQueue::new(),
        })
    }

    /// Read from the pipe. Returns 0 on EOF (write end closed + empty).
    /// If `non_block` is true and no data is available, returns EAGAIN.
    pub fn read(&self, buf: &mut [u8], non_block: bool) -> Result<usize, SyscallError> {
        loop {
            // Phase 1: try to consume data without blocking.
            let consumed = {
                let mut inner = self.inner.lock();
                if inner.available_read() > 0 {
                    let to_read = core::cmp::min(buf.len(), inner.available_read());
                    let pos = inner.read_pos;
                    let first = core::cmp::min(to_read, PIPE_BUF_SIZE - pos);
                    buf[..first].copy_from_slice(&inner.buf[pos..pos + first]);
                    let rest = to_read - first;
                    if rest > 0 {
                        buf[first..to_read].copy_from_slice(&inner.buf[..rest]);
                    }
                    inner.read_pos = (pos + to_read) % PIPE_BUF_SIZE;
                    inner.len -= to_read;
                    Some(to_read)
                } else if inner.write_closed {
                    return Ok(0); // EOF
                } else if non_block {
                    return Err(SyscallError::Again);
                } else {
                    None
                }
            };
            // Wake writers only after releasing the data lock: doing it while
            // holding it would invert the lock order against wait_until, whose
            // condition runs under the waitqueue lock and takes the data lock
            // (ABBA deadlock).
            if let Some(to_read) = consumed {
                self.writers.wake_one();
                crate::process::linux_socket::unix_wake_waiters();
                return Ok(to_read);
            }

            // Phase 2: wait for data or close.
            let result = self.readers.wait_until(|| {
                let inner = self.inner.lock();
                if inner.available_read() > 0 {
                    return Some(true);
                }
                if inner.write_closed {
                    return Some(false);
                }
                None
            });

            match result {
                true => continue,
                false => return Ok(0),
            }
        }
    }

    /// Write to the pipe. Returns EPIPE if read end is closed.
    /// If `non_block` is true and buffer is full, returns EAGAIN.
    pub fn write(&self, buf: &[u8], non_block: bool) -> Result<usize, SyscallError> {
        if buf.is_empty() {
            return Ok(0);
        }

        let mut total = 0;
        while total < buf.len() {
            let mut wrote = false;
            let result = self.writers.wait_until(|| {
                let mut inner = self.inner.lock();

                if inner.read_closed {
                    if total > 0 {
                        return Some(Ok(()));
                    }
                    return Some(Err(SyscallError::Pipe));
                }

                if inner.available_write() > 0 {
                    let to_write = core::cmp::min(buf.len() - total, inner.available_write());
                    let pos = inner.write_pos;
                    let first = core::cmp::min(to_write, PIPE_BUF_SIZE - pos);
                    inner.buf[pos..pos + first].copy_from_slice(&buf[total..total + first]);
                    let rest = to_write - first;
                    if rest > 0 {
                        inner.buf[..rest].copy_from_slice(&buf[total + first..total + to_write]);
                    }
                    inner.write_pos = (pos + to_write) % PIPE_BUF_SIZE;
                    inner.len += to_write;
                    total += to_write;
                    wrote = true;
                    return Some(Ok(()));
                }

                if non_block {
                    return Some(Err(SyscallError::Again));
                }

                None
            });

            // Wake readers outside the data lock (same lock-order reason).
            if wrote {
                self.readers.wake_one();
                crate::process::linux_socket::unix_wake_waiters();
            }

            match result {
                Ok(_) => {
                    if total >= buf.len() {
                        break;
                    }
                    // The peer closed after a partial write: report the
                    // bytes already accepted instead of spinning forever on
                    // the closure's immediate `Some(Ok(()))` return.
                    if !wrote {
                        return Ok(total);
                    }
                }
                // Buffer full in non-blocking mode: report what was written
                // rather than discarding a partial transfer.
                Err(SyscallError::Again) if non_block => {
                    return if total > 0 { Ok(total) } else { Err(SyscallError::Again) };
                }
                // EPIPE from a closed read end must propagate, not spin.
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    /// Decrement the read-end refcount; marks the end closed only when it
    /// reaches zero.  Returns true if the end was actually closed.
    pub fn close_read(&self) -> bool {
        let mut inner = self.inner.lock();
        if inner.read_refs == 0 {
            return false;
        }
        inner.read_refs -= 1;
        if inner.read_refs == 0 {
            inner.read_closed = true;
            drop(inner);
            self.writers.wake_all();
            crate::process::linux_socket::unix_wake_waiters();
            true
        } else {
            false
        }
    }

    /// Decrement the write-end refcount; marks the end closed only when it
    /// reaches zero.  Returns true if the end was actually closed.
    pub fn close_write(&self) -> bool {
        let mut inner = self.inner.lock();
        if inner.write_refs == 0 {
            return false;
        }
        inner.write_refs -= 1;
        if inner.write_refs == 0 {
            inner.write_closed = true;
            drop(inner);
            self.readers.wake_all();
            crate::process::linux_socket::unix_wake_waiters();
            true
        } else {
            false
        }
    }
}

// ============================================================================
// Pipe as a VFS Scheme
// ============================================================================

use super::scheme::{
    finalize_pseudo_stat, DirEntry, FileStat, OpenFlags, OpenResult, Scheme, DEV_PIPEFS,
};
use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

/// A scheme that manages kernel pipes.
///
/// Each pipe gets two file_ids: even = read end, odd = write end.
pub struct PipeScheme {
    pipes: SpinLock<BTreeMap<u64, Arc<Pipe>>>,
    /// Per-fd open flags (for O_NONBLOCK).
    flags: SpinLock<BTreeMap<u64, OpenFlags>>,
}

static NEXT_PIPE_ID: AtomicU64 = AtomicU64::new(2); // Start at 2 (even numbers)

impl PipeScheme {
    /// Creates a new instance.
    pub fn new() -> Self {
        PipeScheme {
            pipes: SpinLock::new(BTreeMap::new()),
            flags: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Create a new pipe pair. Returns (read_file_id, write_file_id).
    pub fn create_pipe(&self) -> (u64, Arc<Pipe>) {
        let base_id = NEXT_PIPE_ID.fetch_add(2, Ordering::SeqCst);
        let pipe = Pipe::new();
        self.pipes.lock().insert(base_id, pipe.clone());
        (base_id, pipe)
    }

    /// Create a new pipe pair honoring the global active-pipe cap.
    pub fn try_create_pipe(&self) -> Result<(u64, Arc<Pipe>), SyscallError> {
        let mut pipes = self.pipes.lock();
        if pipes.len() >= MAX_ACTIVE_PIPES {
            return Err(SyscallError::OutOfMemory);
        }
        let base_id = NEXT_PIPE_ID.fetch_add(2, Ordering::SeqCst);
        let pipe = Pipe::new();
        pipes.insert(base_id, pipe.clone());
        Ok((base_id, pipe))
    }

    /// Returns pipe.
    fn get_pipe(&self, file_id: u64) -> Result<Arc<Pipe>, SyscallError> {
        let base = file_id & !1; // Even = base
        self.pipes
            .lock()
            .get(&base)
            .cloned()
            .ok_or(SyscallError::BadHandle)
    }

    /// Returns whether read end.
    fn is_read_end(file_id: u64) -> bool {
        file_id & 1 == 0
    }

    /// Non-blocking read for `splice(2)` from an open pipe read end.
    pub(crate) fn splice_read(
        &self,
        file_id: u64,
        buf: &mut [u8],
        nonblock: bool,
    ) -> Result<usize, SyscallError> {
        if !Self::is_read_end(file_id) {
            return Err(SyscallError::BadHandle);
        }
        let pipe = self.get_pipe(file_id)?;
        pipe.read(buf, nonblock)
    }

    /// Non-blocking write for `splice(2)` to an open pipe write end.
    pub(crate) fn splice_write(
        &self,
        file_id: u64,
        buf: &[u8],
        nonblock: bool,
    ) -> Result<usize, SyscallError> {
        if Self::is_read_end(file_id) {
            return Err(SyscallError::BadHandle);
        }
        let pipe = self.get_pipe(file_id)?;
        pipe.write(buf, nonblock)
    }

    /// Free byte capacity of an open pipe write end.
    pub(crate) fn splice_available_write(&self, file_id: u64) -> Result<usize, SyscallError> {
        if Self::is_read_end(file_id) {
            return Err(SyscallError::BadHandle);
        }
        let pipe = self.get_pipe(file_id)?;
        let inner = pipe.inner.lock();
        if inner.read_closed {
            return Err(SyscallError::Pipe);
        }
        Ok(inner.available_write())
    }

    /// Linux `tee(2)` for two pipes: duplicate up to `len` bytes from the
    /// source pipe into the destination pipe without consuming the source.
    pub(crate) fn tee(
        &self,
        file_id_in: u64,
        file_id_out: u64,
        len: usize,
    ) -> Result<usize, SyscallError> {
        if len == 0 {
            return Ok(0);
        }
        if !Self::is_read_end(file_id_in) || Self::is_read_end(file_id_out) {
            return Err(SyscallError::InvalidArgument);
        }
        let src_base = file_id_in & !1;
        let dst_base = file_id_out & !1;
        if src_base == dst_base {
            return Err(SyscallError::InvalidArgument);
        }
        let src = self.get_pipe(file_id_in)?;
        let dst = self.get_pipe(file_id_out)?;
        let copied = if src_base < dst_base {
            let mut src_inner = src.inner.lock();
            let mut dst_inner = dst.inner.lock();
            tee_copy(&mut src_inner, &mut dst_inner, len)?
        } else {
            let mut dst_inner = dst.inner.lock();
            let mut src_inner = src.inner.lock();
            tee_copy(&mut src_inner, &mut dst_inner, len)?
        };
        if copied > 0 {
            dst.readers.wake_one();
        }
        Ok(copied)
    }
}

fn tee_copy(
    src: &mut PipeInner,
    dst: &mut PipeInner,
    len: usize,
) -> Result<usize, SyscallError> {
    if dst.read_closed {
        return Err(SyscallError::Pipe);
    }
    let available = src.available_read();
    if available == 0 {
        if src.write_closed {
            return Ok(0);
        }
        return Err(SyscallError::Again);
    }
    let count = core::cmp::min(len, core::cmp::min(available, dst.available_write()));
    if count == 0 {
        return Err(SyscallError::Again);
    }
    let mut remaining = count;
    let mut src_pos = src.read_pos;
    let mut dst_pos = dst.write_pos;
    while remaining > 0 {
        let step = remaining
            .min(PIPE_BUF_SIZE - src_pos)
            .min(PIPE_BUF_SIZE - dst_pos);
        dst.buf[dst_pos..dst_pos + step]
            .copy_from_slice(&src.buf[src_pos..src_pos + step]);
        src_pos = (src_pos + step) % PIPE_BUF_SIZE;
        dst_pos = (dst_pos + step) % PIPE_BUF_SIZE;
        remaining -= step;
    }
    dst.write_pos = dst_pos;
    dst.len += count;
    Ok(count)
}

impl Scheme for PipeScheme {
    /// Performs the open operation.
    fn open(&self, _path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        Err(SyscallError::NotSupported) // Pipes are created via sys_pipe, not open()
    }

    /// Performs the read operation.
    fn read(&self, file_id: u64, _offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        if !Self::is_read_end(file_id) {
            return Err(SyscallError::PermissionDenied);
        }
        let pipe = self.get_pipe(file_id)?;
        let non_block = self
            .flags
            .lock()
            .get(&file_id)
            .map(|f| f.contains(OpenFlags::NONBLOCK))
            .unwrap_or(false);
        pipe.read(buf, non_block)
    }

    /// Performs the write operation.
    fn write(&self, file_id: u64, _offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        if Self::is_read_end(file_id) {
            return Err(SyscallError::PermissionDenied);
        }
        let pipe = self.get_pipe(file_id)?;
        let non_block = self
            .flags
            .lock()
            .get(&file_id)
            .map(|f| f.contains(OpenFlags::NONBLOCK))
            .unwrap_or(false);
        pipe.write(buf, non_block)
    }

    /// Performs the close operation.
    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        let pipe = self.get_pipe(file_id)?;
        self.flags.lock().remove(&file_id);
        if Self::is_read_end(file_id) {
            pipe.close_read();
        } else {
            pipe.close_write();
        }

        // Remove the shared Pipe entry only when both ends are fully closed
        // (both refcounts have reached zero).
        let base = file_id & !1;
        let inner = pipe.inner.lock();
        if inner.read_closed && inner.write_closed {
            drop(inner);
            self.pipes.lock().remove(&base);
        }
        Ok(())
    }

    /// Performs the stat operation.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let pipe = self.get_pipe(file_id)?;
        let inner = pipe.inner.lock();
        Ok(finalize_pseudo_stat(
            FileStat {
                st_ino: file_id,
                st_mode: 0o010600, // S_IFIFO | rw-------
                st_nlink: 1,
                st_size: inner.len as u64,
                st_blksize: PIPE_BUF_SIZE as u64,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
            DEV_PIPEFS,
            0,
        ))
    }

    /// Performs the readdir operation.
    fn readdir(&self, _file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        Err(SyscallError::InvalidArgument)
    }

    /// Performs the size operation.
    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let pipe = self.get_pipe(file_id)?;
        let len = pipe.inner.lock().len;
        Ok(len as u64)
    }

    /// Apply fcntl F_SETFL changes (O_NONBLOCK) to this pipe end.
    fn set_flags(&self, file_id: u64, flags: OpenFlags) -> Result<(), SyscallError> {
        let _ = self.get_pipe(file_id)?;
        self.flags.lock().insert(file_id, flags);
        Ok(())
    }

    /// Report readiness: the read end is readable when non-empty or the
    /// writer is gone (EOF); the write end is writable while it has room and
    /// the reader is still open.
    fn poll(&self, file_id: u64, events: u32) -> Result<u64, SyscallError> {
        use strat9_abi::data::{
            WAIT_EVENT_HANGUP, WAIT_EVENT_READABLE, WAIT_EVENT_WRITABLE,
        };

        let pipe = self.get_pipe(file_id)?;
        let inner = pipe.inner.lock();
        let mut revents = 0u64;
        if Self::is_read_end(file_id) {
            if events & WAIT_EVENT_READABLE != 0
                && (inner.available_read() > 0 || inner.write_closed)
            {
                revents |= WAIT_EVENT_READABLE as u64;
            }
            if events & WAIT_EVENT_HANGUP != 0 && inner.write_closed {
                revents |= WAIT_EVENT_HANGUP as u64;
            }
        } else {
            if events & WAIT_EVENT_WRITABLE != 0
                && inner.available_write() > 0
                && !inner.read_closed
            {
                revents |= WAIT_EVENT_WRITABLE as u64;
            }
            if events & WAIT_EVENT_HANGUP != 0 && inner.read_closed {
                revents |= WAIT_EVENT_HANGUP as u64;
            }
        }
        Ok(revents)
    }
}
