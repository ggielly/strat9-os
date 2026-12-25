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

//! Scheme abstraction : backends for VFS operations.
//!
//! Schemes provide the actual implementation for file operations.
//! Examples: IPC-based schemes (ext4, network), kernel schemes (devfs, procfs).

use crate::{
    ipc::{message::IpcMessage, port::PortId},
    memory::{UserSliceRead, UserSliceWrite},
    sync::SpinLock,
    syscall::error::SyscallError,
    vfs::bulk::{BulkHandle, BULK_SIZE},
};
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};

pub use strat9_abi::{
    data::{
        FileStat, TimeSpec, DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, DT_UNKNOWN,
        IPC_FILE_FLAG_APPEND, IPC_FILE_FLAG_CHUNK_READ, IPC_FILE_FLAG_CHUNK_WRITE,
        IPC_FILE_FLAG_DEVICE, IPC_FILE_FLAG_DIRECTORY, IPC_FILE_FLAG_PIPE,
    },
    ipc_payload::{UTIME_NOW, UTIME_OMIT},
};
use strat9_abi::{
    ipc_codec::{get_u32, put_u16, put_u16_len_prefixed},
    ipc_payload::{
        encode_bulk_setup, encode_bulk_teardown, encode_fchmod, encode_path_pair,
        encode_stat_request, encode_utimens, CloseRequest, CreateRequest, OpenReply, OpenRequest,
        ReadReply, ReadRequest, StatReply, WriteRequest, OPCODE_CHMOD, OPCODE_CLOSE,
        OPCODE_CREATE_DIR, OPCODE_CREATE_FILE, OPCODE_LINK, OPCODE_OPEN, OPCODE_READ,
        OPCODE_READDIR, OPCODE_RENAME, OPCODE_UNLINK, OPCODE_WRITE,
    },
};

/// A single directory entry returned by readdir.
#[derive(Debug, Clone)]
pub struct DirEntry {
    pub ino: u64,
    pub file_type: u8,
    pub name: String,
}

/// Result of an open operation.
#[derive(Debug, Clone)]
pub struct OpenResult {
    /// Unique file handle (opaque to caller).
    pub file_id: u64,
    /// Size of the file (if known).
    pub size: Option<u64>,
    /// Flags describing the file (directory, device, etc.).
    pub flags: FileFlags,
}

bitflags::bitflags! {
    /// Flags describing a file's properties.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FileFlags: u32 {
        const DIRECTORY   = IPC_FILE_FLAG_DIRECTORY;
        const DEVICE      = IPC_FILE_FLAG_DEVICE;
        const PIPE        = IPC_FILE_FLAG_PIPE;
        const APPEND      = IPC_FILE_FLAG_APPEND;
        const CHUNK_READ  = IPC_FILE_FLAG_CHUNK_READ;
        const CHUNK_WRITE = IPC_FILE_FLAG_CHUNK_WRITE;
    }
}

pub use strat9_abi::flag::OpenFlags;

/// Physical frames backing a file that supports `MAP_SHARED`.
pub struct MmapFrames {
    /// Physical address of each 4 KiB page.
    pub frames: Vec<u64>,
    /// Meaningful byte length of the mapping.
    pub len: usize,
}

/// Abstraction for a filesystem/service backend.
pub trait Scheme: Send + Sync {
    /// Open a file/resource at the given path within this scheme.
    ///
    /// `path` is relative to the scheme's mount point.
    /// Returns a unique file handle + metadata.
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError>;

    /// Read bytes from an open file.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError>;

    /// Write bytes to an open file.
    fn write(&self, file_id: u64, offset: u64, buf: &[u8]) -> Result<usize, SyscallError>;

    /// Frames backing this open file for a `MAP_SHARED` mapping, if the
    /// scheme supports memory-mapped surfaces. The frames stay owned by the
    /// scheme and must outlive the user mapping.
    fn mmap_frames(&self, _file_id: u64) -> Option<MmapFrames> {
        None
    }

    /// Submit a read against a userspace buffer for async I/O.
    ///
    /// The default implementation performs the read synchronously and copies
    /// the result back into the validated userspace slice before returning a
    /// completed result.
    fn async_read(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
        _ring_id: u64,
        _user_data: u64,
    ) -> Result<AsyncSubmitResult, SyscallError> {
        // Guard against userspace-controlled sizes causing kernel OOM.
        // Schemes that need larger transfers must override async_read.
        const MAX_SYNC_FALLBACK_LEN: usize = 4 * 1024 * 1024; // 4 MiB
        if len > MAX_SYNC_FALLBACK_LEN {
            return Err(SyscallError::InvalidArgument);
        }
        let user_buf = UserSliceWrite::new(user_buf_vaddr, len)?;
        let mut kernel_buf = alloc::vec::Vec::new();
        kernel_buf
            .try_reserve_exact(len)
            .map_err(|_| SyscallError::OutOfMemory)?;
        kernel_buf.resize(len, 0);
        let n = self.read(file_id, offset, &mut kernel_buf)?;
        user_buf.copy_from(&kernel_buf[..n]);
        Ok(AsyncSubmitResult::Completed(n as i32))
    }

    /// Submit a write sourced from a userspace buffer for async I/O.
    ///
    /// The default implementation validates and copies the user buffer, then
    /// performs the write synchronously before returning a completed result.
    fn async_write(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
        _ring_id: u64,
        _user_data: u64,
    ) -> Result<AsyncSubmitResult, SyscallError> {
        // Guard against userspace-controlled sizes causing kernel OOM.
        const MAX_SYNC_FALLBACK_LEN: usize = 4 * 1024 * 1024; // 4 MiB
        if len > MAX_SYNC_FALLBACK_LEN {
            return Err(SyscallError::InvalidArgument);
        }
        let user_buf = UserSliceRead::new(user_buf_vaddr, len)?;
        let kernel_buf = user_buf.read_to_vec()?;
        let n = self.write(file_id, offset, &kernel_buf)?;
        Ok(AsyncSubmitResult::Completed(n as i32))
    }

    /// Submit a hardware-polled read against a userspace buffer.
    ///
    /// Default returns `NotImplemented` so unsupported schemes fail closed for
    /// Linux `IORING_SETUP_IOPOLL` instead of silently falling back to software.
    fn polled_read(
        &self,
        _file_id: u64,
        _offset: u64,
        _user_buf_vaddr: u64,
        _len: usize,
    ) -> Result<PolledIoOutcome, SyscallError> {
        Err(SyscallError::NotImplemented)
    }

    /// Submit a hardware-polled write sourced from a userspace buffer.
    ///
    /// Default returns `NotImplemented` so unsupported schemes fail closed for
    /// Linux `IORING_SETUP_IOPOLL` instead of silently falling back to software.
    fn polled_write(
        &self,
        _file_id: u64,
        _offset: u64,
        _user_buf_vaddr: u64,
        _len: usize,
    ) -> Result<PolledIoOutcome, SyscallError> {
        Err(SyscallError::NotImplemented)
    }

    /// Poll a previously submitted hardware-polled operation.
    ///
    /// Returns `Ok(None)` while the operation is in flight and `Ok(Some(result))`
    /// with a byte count or negative errno once it completes.
    fn poll_polled_io(&self, _token: u64) -> Result<Option<i32>, SyscallError> {
        Err(SyscallError::NotImplemented)
    }

    /// Close an open file.
    fn close(&self, file_id: u64) -> Result<(), SyscallError>;

    /// Get file size (if supported).
    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let _ = file_id;
        Err(SyscallError::NotImplemented)
    }

    /// Truncate/resize a file (if supported).
    fn truncate(&self, file_id: u64, new_size: u64) -> Result<(), SyscallError> {
        let _ = (file_id, new_size);
        Err(SyscallError::NotImplemented)
    }

    /// Truncate a file by path (avoids open/close round-trip).
    ///
    /// Default implementation returns NotImplemented, causing the caller
    /// to fall back to open+truncate+close.
    fn truncate_by_path(&self, _path: &str, _new_size: u64) -> Result<(), SyscallError> {
        Err(SyscallError::NotImplemented)
    }

    /// Sync file to storage (if applicable).
    fn sync(&self, file_id: u64) -> Result<(), SyscallError> {
        let _ = file_id;
        Ok(()) // No-op by default
    }

    /// Create a new regular file.
    fn create_file(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        let _ = (path, mode);
        Err(SyscallError::NotImplemented)
    }

    /// Create a new directory.
    fn create_directory(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        let _ = (path, mode);
        Err(SyscallError::NotImplemented)
    }

    /// Remove a file or directory.
    fn unlink(&self, path: &str) -> Result<(), SyscallError> {
        let _ = path;
        Err(SyscallError::NotImplemented)
    }

    /// Get metadata for an open file.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let _ = file_id;
        Err(SyscallError::NotImplemented)
    }

    /// Get metadata by path without opening the file.
    ///
    /// Schemes with open side effects (an exclusive device claim, for
    /// example) override this; the default preserves the historic
    /// open/stat/close sequence.
    fn stat_by_path(&self, path: &str) -> Result<FileStat, SyscallError> {
        let open_result = self.open(path, OpenFlags::READ)?;
        let result = self.stat(open_result.file_id);
        let _ = self.close(open_result.file_id);
        result
    }

    /// Read directory entries from an open directory handle.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        let _ = file_id;
        Err(SyscallError::NotImplemented)
    }

    /// Rename/move an entry within this scheme.
    fn rename(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        let _ = (old_path, new_path);
        Err(SyscallError::NotImplemented)
    }

    /// Change permission bits on a path.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), SyscallError> {
        let _ = (path, mode);
        Err(SyscallError::NotImplemented)
    }

    /// Set the access and modification times of a path.
    ///
    /// Each entry's `tv_nsec` may be [`UTIME_NOW`] ("current time") or
    /// [`UTIME_OMIT`] ("leave unchanged"). The change time is always set to
    /// the current time by the filesystem.
    fn utimens(&self, path: &str, atime: TimeSpec, mtime: TimeSpec) -> Result<(), SyscallError> {
        let _ = (path, atime, mtime);
        Err(SyscallError::NotImplemented)
    }

    /// Change permission bits on an open file handle.
    fn fchmod(&self, file_id: u64, mode: u32) -> Result<(), SyscallError> {
        let _ = (file_id, mode);
        Err(SyscallError::NotImplemented)
    }

    /// Create a hard link.
    fn link(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        let _ = (old_path, new_path);
        Err(SyscallError::NotImplemented)
    }

    /// Create a symbolic link.
    fn symlink(&self, target: &str, link_path: &str) -> Result<(), SyscallError> {
        let _ = (target, link_path);
        Err(SyscallError::NotImplemented)
    }

    /// Read the target of a symbolic link.
    fn readlink(&self, path: &str) -> Result<String, SyscallError> {
        let _ = path;
        Err(SyscallError::NotImplemented)
    }

    /// Apply changed open flags (fcntl `F_SETFL`) to an open handle.
    ///
    /// Schemes that interpret `O_NONBLOCK`/`O_APPEND` per handle (pipes, for
    /// example) override this; the default is a no-op because most schemes
    /// read the flags from the `OpenFile` they were handed.
    fn set_flags(&self, _file_id: u64, _flags: OpenFlags) -> Result<(), SyscallError> {
        Ok(())
    }

    /// Report readiness for one open file.
    ///
    /// `events` is a `WAIT_EVENT_*` mask; the returned mask uses the same bits
    /// and only sets those that are both requested and currently satisfied.
    fn poll(&self, _file_id: u64, _events: u32) -> Result<u64, SyscallError> {
        Err(SyscallError::NotImplemented)
    }

    /// Wait queue woken when this open file's readiness may have changed.
    ///
    /// Schemes without event-driven readiness return `None`; poll waiters
    /// then fall back to periodic re-probing.
    fn poll_waitq(&self, _file_id: u64) -> Option<&'static crate::sync::WaitQueue> {
        None
    }
}

/// Type-erased Scheme reference.
pub type DynScheme = Arc<dyn Scheme>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AsyncSubmitResult {
    Completed(i32),
    InFlight,
}

/// Outcome of a hardware-polled read/write submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolledIoOutcome {
    /// Completed immediately with a byte count or negative errno.
    Completed(i32),
    /// Operation is in flight; the token is passed to [`Scheme::poll_polled_io`].
    InFlight(u64),
}

pub const DEV_RAMFS: u64 = 1;
pub const DEV_SYSFS: u64 = 2;
pub const DEV_PROCFS: u64 = 3;
pub const DEV_DEVFS: u64 = 4;
pub const DEV_CONSOLE: u64 = 5;
pub const DEV_PIPEFS: u64 = 6;
pub const DEV_IPCFS: u64 = 7;
pub const DEV_NETFS: u64 = 8;
pub const DEV_CHAR_FS: u64 = 9;
pub const DEV_INPUT: u64 = 10;
pub const DEV_THREADFS: u64 = 11;
/// Base `st_dev` for userspace (IPC) schemes: `DEV_IPC_BASE + port id`.
pub const DEV_IPC_BASE: u64 = 0x100;

/// Finalize pseudo-filesystem stats with a stable device identity and
/// synthetic timestamps.
pub fn finalize_pseudo_stat(mut st: FileStat, st_dev: u64, st_rdev: u64) -> FileStat {
    let now = strat9_abi::data::TimeSpec::from_nanos(crate::syscall::time::realtime_ns());
    st.st_dev = st_dev;
    st.st_rdev = st_rdev;
    st.st_atime = now;
    st.st_mtime = now;
    st.st_ctime = now;
    st
}

// ============================================================================
// Built-in Schemes
// ============================================================================

/// IPC-based scheme: forwards operations to a userspace server via IPC.
pub struct IpcScheme {
    port_id: PortId,
    open_file_flags: SpinLock<BTreeMap<u64, FileFlags>>,
    /// Size reported by the server at open time (`None` = unknown/streaming).
    open_file_sizes: SpinLock<BTreeMap<u64, Option<u64>>>,
    /// Per-fid bulk rings mapped into the scheme server.
    bulk: SpinLock<BTreeMap<u64, Arc<BulkHandle>>>,
}

impl IpcScheme {
    /// Creates a new instance.
    pub fn new(port_id: PortId) -> Self {
        IpcScheme {
            port_id,
            open_file_flags: SpinLock::new(BTreeMap::new()),
            open_file_sizes: SpinLock::new(BTreeMap::new()),
            bulk: SpinLock::new(BTreeMap::new()),
        }
    }

    fn remember_open_flags(&self, file_id: u64, flags: FileFlags) {
        self.open_file_flags.lock().insert(file_id, flags);
    }

    fn take_open_flags(&self, file_id: u64) {
        self.open_file_flags.lock().remove(&file_id);
    }

    fn open_flags_for(&self, file_id: u64) -> FileFlags {
        self.open_file_flags
            .lock()
            .get(&file_id)
            .copied()
            .unwrap_or_else(FileFlags::empty)
    }

    /// Build an IPC message for open operation.
    fn build_open_msg(path: &str, flags: OpenFlags) -> Result<IpcMessage, SyscallError> {
        // Typed encode: bounds-checks the inline path; no hand-rolled offsets.
        OpenRequest::encode(OPCODE_OPEN, flags.bits(), path).ok_or(SyscallError::InvalidArgument)
        // path too long for inline
    }

    /// Build an IPC message for read operation.
    fn build_read_msg(file_id: u64, offset: u64, count: u32) -> IpcMessage {
        ReadRequest::encode(OPCODE_READ, file_id, offset, count)
    }

    /// Build an IPC message for write operation.
    ///
    /// Returns the message and the number of bytes actually packed, or
    /// `MessageSize` if `data` exceeds the inline capacity (the caller's
    /// chunking logic guarantees this never happens; we refuse rather
    /// than truncate or emit an empty write).
    fn build_write_msg(
        file_id: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(IpcMessage, usize), SyscallError> {
        WriteRequest::encode(OPCODE_WRITE, file_id, offset, data).ok_or(SyscallError::MessageSize)
    }

    /// Build an IPC message for close operation.
    fn build_close_msg(file_id: u64) -> IpcMessage {
        CloseRequest::encode(OPCODE_CLOSE, file_id)
    }

    /// Performs the build readdir msg operation.
    fn build_readdir_msg(file_id: u64, cursor: u16) -> IpcMessage {
        // Wire layout: [ino: u64][cursor: u16 @ 8..10].
        let mut msg = IpcMessage::new(OPCODE_READDIR);
        msg.payload[0..8].copy_from_slice(&file_id.to_le_bytes());
        msg.payload[8..10].copy_from_slice(&cursor.to_le_bytes());
        msg
    }

    /// Parses status.
    fn parse_status(reply: &IpcMessage) -> Result<(), SyscallError> {
        if reply.msg_type != IpcMessage::REPLY_MSG_TYPE {
            return Err(SyscallError::IoError);
        }

        let status = get_u32(&reply.payload, 0).ok_or(SyscallError::IoError)?;
        if status == 0 {
            return Ok(());
        }

        // Accept both forms:
        // - positive errno (2 => ENOENT)
        // - raw signed -errno encoded in u32
        let signed = status as i32;
        let code = if signed < 0 {
            signed as i64
        } else {
            -(signed as i64)
        };
        Err(SyscallError::from_code(code))
    }
}

/// Upper bound for non-streaming scheme IPC (open, close, readdir, ...).
const META_CALL_TIMEOUT_NS: u64 = 15_000_000_000;

/// Upper bound for data transfers (`read`/`write`). Much longer than the
/// metadata bound because a server may legitimately take a while (slow disk,
/// large chunked transfer), but a wedged server must not freeze its clients
/// forever either.
const IO_CALL_TIMEOUT_NS: u64 = 120_000_000_000;

impl IpcScheme {
    /// Perform a synchronous IPC call: send `msg` to the server port and block
    /// the current task until the server calls `ipc_reply`.  This mirrors
    /// `sys_ipc_call` exactly so that `sys_ipc_reply` can correctly route the
    /// reply back to us via `reply::deliver_reply`.
    ///
    /// Bounded by [`META_CALL_TIMEOUT_NS`]: open/close/readdir/create/... are
    /// never supposed to block, so a server that is dead, wedged or never
    /// recv's (e.g. it panicked after binding its mount) yields `ETIMEDOUT`
    /// instead of freezing the caller forever. Data transfers (`read`/`write`)
    /// use [`Self::call_blocking`], which has a longer bound.
    fn call(&self, msg: IpcMessage) -> Result<IpcMessage, SyscallError> {
        self.call_inner(msg, Some(META_CALL_TIMEOUT_NS))
    }

    /// Same as [`Self::call`] with the longer data-transfer bound
    /// ([`IO_CALL_TIMEOUT_NS`]).
    fn call_blocking(&self, msg: IpcMessage) -> Result<IpcMessage, SyscallError> {
        self.call_inner(msg, Some(IO_CALL_TIMEOUT_NS))
    }

    fn call_inner(
        &self,
        mut msg: IpcMessage,
        timeout_ns: Option<u64>,
    ) -> Result<IpcMessage, SyscallError> {
        let task_id = crate::process::current_task_id().ok_or(SyscallError::PermissionDenied)?;

        // Stamp our task-id so the server knows where to deliver the reply.
        msg.sender = task_id.as_u64();

        let port = crate::ipc::port::get_port(self.port_id).ok_or(SyscallError::BadHandle)?;
        let port_owner = port.owner;
        // Register the reply slot *before* the send: a server that answers
        // immediately would otherwise find no slot and the reply would be
        // rejected (see `reply::register_sync_call`).
        crate::ipc::reply::register_sync_call(task_id, port_owner)
            .map_err(|_| SyscallError::Busy)?;
        if port.send(msg).is_err() {
            crate::ipc::reply::cancel_reply(task_id);
            return Err(SyscallError::BadHandle);
        }
        // Drop the Arc before blocking so we don't hold the port alive across
        // a potentially long sleep.
        drop(port);

        match timeout_ns {
            None => Ok(crate::ipc::reply::wait_for_reply(task_id, port_owner)),
            Some(ns) => crate::ipc::reply::wait_for_reply_timeout(task_id, port_owner, ns)
                .ok_or_else(|| {
                    log::warn!(
                        "vfs: IPC scheme call to port {} (owner {:?}) timed out after {} ms",
                        self.port_id,
                        port_owner,
                        ns / 1_000_000
                    );
                    SyscallError::TimedOut
                }),
        }
    }

    /// Allocate a bulk ring, map it into the server, and announce it.
    fn setup_bulk(&self, file_id: u64) -> Option<Arc<BulkHandle>> {
        let port = crate::ipc::port::get_port(self.port_id)?;
        let owner = port.owner;
        drop(port);
        let server = crate::process::get_task_by_id(owner)?;
        let bulk = Arc::new(BulkHandle::new(&server, BULK_SIZE).ok()?);
        let msg = encode_bulk_setup(file_id, bulk.server_base(), bulk.size() as u32);
        let reply = self.call(msg).ok()?;
        Self::parse_status(&reply).ok()?;
        Some(bulk)
    }

    fn bulk_for(&self, file_id: u64) -> Option<Arc<BulkHandle>> {
        self.bulk.lock().get(&file_id).cloned()
    }

    /// Status of a reply to an optional operation: a server that does not
    /// know the opcode (legacy `EINVAL` for unknown opcodes, or `ENOSYS`)
    /// maps to `NotImplemented` so callers can fall back (e.g. `mv` across
    /// mounts becomes copy + unlink).
    fn status_or_unsupported(reply: &IpcMessage) -> Result<(), SyscallError> {
        match Self::parse_status(reply) {
            Err(SyscallError::InvalidArgument) => Err(SyscallError::NotImplemented),
            other => other,
        }
    }

    /// Shared body of RENAME / LINK.
    fn path_pair_op(&self, opcode: u32, a: &str, b: &str) -> Result<(), SyscallError> {
        let msg = encode_path_pair(opcode, a, b).ok_or(SyscallError::InvalidArgument)?;
        let reply = self.call(msg)?;
        Self::status_or_unsupported(&reply)
    }

    /// Metadata derived from the open-time reply (directory flag + size),
    /// used when the server has no `OPCODE_STAT`.
    fn synthesized_stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let flags = self
            .open_file_flags
            .lock()
            .get(&file_id)
            .copied()
            .ok_or(SyscallError::BadHandle)?;
        let size = self
            .open_file_sizes
            .lock()
            .get(&file_id)
            .copied()
            .flatten()
            .unwrap_or(0);
        let is_dir = flags.contains(FileFlags::DIRECTORY);
        let (mode, nlink, size) = if is_dir {
            (0o040755, 2, 0)
        } else {
            (0o100644, 1, size)
        };
        Ok(finalize_pseudo_stat(
            FileStat {
                st_ino: file_id,
                st_mode: mode,
                st_nlink: nlink,
                st_size: size,
                st_blksize: 4096,
                st_blocks: (size + 511) / 512,
                ..FileStat::zeroed()
            },
            DEV_IPC_BASE + self.port_id.as_u64(),
            0,
        ))
    }
}

impl Scheme for IpcScheme {
    /// Performs the open operation.
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let msg = Self::build_open_msg(path, flags)?;
        let reply = self.call(msg)?;

        // Parse reply via the typed ABI struct:
        // [status: u32][file_id: u64][size: u64][flags: u32]
        Self::parse_status(&reply)?;

        let reply = OpenReply::parse(&reply.payload).ok_or(SyscallError::IoError)?;
        let file_id = reply.file_id;
        let size = reply.size;
        let file_flags = reply.file_flags;
        let flags = FileFlags::from_bits_truncate(file_flags);
        self.remember_open_flags(file_id, flags);
        self.open_file_sizes
            .lock()
            .insert(file_id, if size == u64::MAX { None } else { Some(size) });

        // Stream handles get a bulk ring: one RPC can then move up to 32 KiB.
        if flags.contains(FileFlags::CHUNK_READ) && flags.contains(FileFlags::CHUNK_WRITE) {
            if let Some(bulk) = self.setup_bulk(file_id) {
                self.bulk.lock().insert(file_id, bulk);
            }
        }

        Ok(OpenResult {
            file_id,
            size: if size == u64::MAX { None } else { Some(size) },
            flags,
        })
    }

    /// Metadata for an open handle.
    ///
    /// Asks the server (`OPCODE_STAT`). Servers that predate the opcode
    /// answer `EINVAL`/`ENOSYS`; for those the metadata is synthesized from
    /// what the server reported at open time (directory flag and size), with
    /// neutral permissions.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let reply = self.call(encode_stat_request(file_id))?;
        match Self::parse_status(&reply) {
            Ok(()) => {
                let st = StatReply::parse(&reply.payload).ok_or(SyscallError::IoError)?;
                let ts = |s: i64, ns: u32| strat9_abi::data::TimeSpec {
                    tv_sec: s,
                    tv_nsec: ns as i64,
                };
                Ok(FileStat {
                    st_dev: DEV_IPC_BASE + self.port_id.as_u64(),
                    st_ino: st.ino,
                    st_mode: st.mode,
                    st_nlink: st.nlink,
                    st_uid: st.uid,
                    st_gid: st.gid,
                    st_rdev: 0,
                    st_size: st.size,
                    st_blksize: if st.blksize == 0 {
                        4096
                    } else {
                        st.blksize as u64
                    },
                    st_blocks: st.blocks,
                    st_atime: ts(st.atime, st.atime_nsec),
                    st_mtime: ts(st.mtime, st.mtime_nsec),
                    st_ctime: ts(st.ctime, st.ctime_nsec),
                })
            }
            Err(SyscallError::InvalidArgument) | Err(SyscallError::NotImplemented) => {
                self.synthesized_stat(file_id)
            }
            Err(e) => Err(e),
        }
    }

    /// Rename/move an entry within this scheme (`OPCODE_RENAME`).
    fn rename(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        self.path_pair_op(OPCODE_RENAME, old_path, new_path)
    }

    /// Create a hard link (`OPCODE_LINK`).
    fn link(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        self.path_pair_op(OPCODE_LINK, old_path, new_path)
    }

    /// Change permission bits by path (`OPCODE_CHMOD`).
    fn chmod(&self, path: &str, mode: u32) -> Result<(), SyscallError> {
        let msg =
            CreateRequest::encode(OPCODE_CHMOD, mode, path).ok_or(SyscallError::InvalidArgument)?;
        let reply = self.call(msg)?;
        Self::status_or_unsupported(&reply)
    }

    /// Set timestamps by path (`OPCODE_UTIMENS`).
    fn utimens(&self, path: &str, atime: TimeSpec, mtime: TimeSpec) -> Result<(), SyscallError> {
        let msg = encode_utimens(
            path,
            (atime.tv_sec, atime.tv_nsec as u32),
            (mtime.tv_sec, mtime.tv_nsec as u32),
        )
        .ok_or(SyscallError::InvalidArgument)?;
        let reply = self.call(msg)?;
        Self::status_or_unsupported(&reply)
    }

    /// Change permission bits by handle (`OPCODE_FCHMOD`).
    fn fchmod(&self, file_id: u64, mode: u32) -> Result<(), SyscallError> {
        let reply = self.call(encode_fchmod(file_id, mode))?;
        Self::status_or_unsupported(&reply)
    }

    /// Performs the read operation.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        if buf.len() > IpcMessage::READ_INLINE_CAPACITY {
            if let Some(bulk) = self.bulk_for(file_id) {
                let count = core::cmp::min(buf.len(), bulk.size()) as u32;
                let msg = Self::build_read_msg(file_id, offset, count);
                let reply = self.call_blocking(msg)?;
                Self::parse_status(&reply)?;
                let n = get_u32(&reply.payload, 4).ok_or(SyscallError::IoError)? as usize;
                let n = core::cmp::min(n, count as usize);
                if n == 0 {
                    return Ok(0);
                }
                return Ok(bulk.copy_to(&mut buf[..n]));
            }
        }

        let flags = self.open_flags_for(file_id);
        let chunked = flags.contains(FileFlags::CHUNK_READ);
        let chunk_size = if chunked {
            IpcMessage::READ_INLINE_CAPACITY
        } else {
            buf.len()
        };

        let mut total = 0usize;
        let mut current_offset = offset;
        while total < buf.len() {
            let request_len = core::cmp::min(buf.len() - total, chunk_size);
            let msg = Self::build_read_msg(file_id, current_offset, request_len as u32);
            let reply = self.call_blocking(msg)?;

            Self::parse_status(&reply)?;

            // READ reply: [status][count u32 @ 4..8][data @ 8..] (ReadReply).
            if reply.payload.len() < ReadReply::DATA_OFFSET {
                return Err(SyscallError::IoError);
            }
            let count = get_u32(&reply.payload, 4).ok_or(SyscallError::IoError)? as usize;
            let available = core::cmp::min(count, reply.payload.len() - ReadReply::DATA_OFFSET);
            let to_copy = core::cmp::min(available, request_len);
            buf[total..total + to_copy].copy_from_slice(
                &reply.payload[ReadReply::DATA_OFFSET..ReadReply::DATA_OFFSET + to_copy],
            );

            total += to_copy;
            match current_offset.checked_add(to_copy as u64) {
                Some(next) => current_offset = next,
                None => break,
            }

            if !chunked || to_copy < request_len {
                break;
            }
        }

        Ok(total)
    }

    /// Performs the write operation.
    fn write(&self, file_id: u64, offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        if buf.len() > IpcMessage::WRITE_INLINE_CAPACITY {
            if let Some(bulk) = self.bulk_for(file_id) {
                let n = core::cmp::min(buf.len(), bulk.size()).min(u16::MAX as usize);
                if bulk.copy_from(&buf[..n]) != n {
                    return Err(SyscallError::IoError);
                }
                let (mut msg, _) = WriteRequest::encode(OPCODE_WRITE, file_id, offset, &[])
                    .ok_or(SyscallError::MessageSize)?;
                // Inline data is empty; the length tells the server to read
                // the payload from the bulk ring.
                put_u16(&mut msg.payload, 16, n as u16);
                let reply = self.call_blocking(msg)?;
                Self::parse_status(&reply)?;
                let written = get_u32(&reply.payload, 4).ok_or(SyscallError::IoError)? as usize;
                return Ok(core::cmp::min(written, n));
            }
        }

        let flags = self.open_flags_for(file_id);
        let chunked = flags.contains(FileFlags::CHUNK_WRITE);
        // Non-chunked handles (control endpoints, datagrams) must fit in one IPC
        // message; chunked handles (streams, files) can split across multiple calls.
        if !chunked && buf.len() > IpcMessage::WRITE_INLINE_CAPACITY {
            return Err(SyscallError::MessageSize);
        }
        let chunk_size = if chunked {
            IpcMessage::WRITE_INLINE_CAPACITY
        } else {
            buf.len()
        };

        let mut total = 0usize;
        let mut current_offset = offset;
        while total < buf.len() {
            let request_len = core::cmp::min(buf.len() - total, chunk_size);
            let (msg, packed) =
                Self::build_write_msg(file_id, current_offset, &buf[total..total + request_len])?;
            let reply = self.call_blocking(msg)?;

            Self::parse_status(&reply)?;

            // WRITE reply: [status][written u32 @ 4..8] (WriteReply).
            let bytes_written = get_u32(&reply.payload, 4).ok_or(SyscallError::IoError)? as usize;

            let chunk_written = bytes_written.min(packed);
            total += chunk_written;
            match current_offset.checked_add(chunk_written as u64) {
                Some(next) => current_offset = next,
                None => break,
            }

            if !chunked || chunk_written < packed {
                break;
            }
        }

        Ok(total)
    }

    /// Performs the close operation.
    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        let bulk = self.bulk.lock().remove(&file_id);
        if bulk.is_some() {
            // Tell the server to stop using the ring before the mapping is
            // removed by `BulkHandle::drop`.
            let _ = self.call(encode_bulk_teardown(file_id));
        }
        let result = (|| {
            let msg = Self::build_close_msg(file_id);
            let reply = self.call(msg)?;
            Self::parse_status(&reply)
        })();
        // Always release the bookkeeping, even if the server is gone or the
        // close timed out: otherwise the maps grow without bound.
        self.take_open_flags(file_id);
        self.open_file_sizes.lock().remove(&file_id);
        result
    }

    /// Creates file.
    fn create_file(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        self.handle_create_op(OPCODE_CREATE_FILE, path, mode)
    }

    /// Creates directory.
    fn create_directory(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        self.handle_create_op(OPCODE_CREATE_DIR, path, mode)
    }

    /// Performs the unlink operation.
    fn unlink(&self, path: &str) -> Result<(), SyscallError> {
        let mut msg = IpcMessage::new(OPCODE_UNLINK);

        if path.len() > IpcMessage::UNLINK_INLINE_CAPACITY {
            return Err(SyscallError::InvalidArgument);
        }

        // Wire framing: [path_len: u16][path bytes...] (put_u16_len_prefixed).
        put_u16_len_prefixed(&mut msg.payload, 0, path.as_bytes())
            .ok_or(SyscallError::InvalidArgument)?;

        let reply = self.call(msg)?;
        Self::parse_status(&reply)?;

        Ok(())
    }

    /// Performs the readdir operation.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        const MAX_READDIR_ENTRIES: usize = 8192;
        let mut cursor: u16 = 0;
        let mut entries = Vec::new();
        let mut rounds = 0usize;

        loop {
            rounds += 1;
            if rounds > 1024 {
                // A buggy or hostile server could otherwise keep the cursor
                // protocol alive for up to 64K round trips (each with a 15 s
                // timeout).
                return Err(SyscallError::IoError);
            }
            let msg = Self::build_readdir_msg(file_id, cursor);
            let reply = self.call(msg)?;
            Self::parse_status(&reply)?;

            let next_cursor = u16::from_le_bytes([reply.payload[4], reply.payload[5]]);
            let entry_count = reply.payload[6] as usize;
            let used_bytes = reply.payload[7] as usize;
            if used_bytes > reply.payload.len() - 8 {
                return Err(SyscallError::IoError);
            }

            let mut offset = 8usize;
            for _ in 0..entry_count {
                if offset + 10 > 8 + used_bytes {
                    return Err(SyscallError::IoError);
                }

                let ino = u64::from_le_bytes([
                    reply.payload[offset],
                    reply.payload[offset + 1],
                    reply.payload[offset + 2],
                    reply.payload[offset + 3],
                    reply.payload[offset + 4],
                    reply.payload[offset + 5],
                    reply.payload[offset + 6],
                    reply.payload[offset + 7],
                ]);
                let file_type = reply.payload[offset + 8];
                let name_len = reply.payload[offset + 9] as usize;
                if offset + 10 + name_len > 8 + used_bytes {
                    return Err(SyscallError::IoError);
                }
                let name_bytes = &reply.payload[offset + 10..offset + 10 + name_len];
                let name = core::str::from_utf8(name_bytes)
                    .map_err(|_| SyscallError::IoError)?
                    .to_string();

                entries.push(DirEntry {
                    ino,
                    file_type,
                    name,
                });
                offset += 10 + name_len;
            }

            // The cursor protocol bounds the number of round-trips, but a
            // buggy or malicious server could keep us accumulating entries
            // for up to 64K iterations. Cap the total to bound kernel
            // memory under our trust boundary.
            if entries.len() > MAX_READDIR_ENTRIES {
                return Err(SyscallError::IoError);
            }

            if next_cursor == u16::MAX {
                break;
            }
            if next_cursor <= cursor {
                return Err(SyscallError::IoError);
            }
            cursor = next_cursor;
        }

        Ok(entries)
    }
}

impl IpcScheme {
    /// Handles create op.
    fn handle_create_op(
        &self,
        opcode: u32,
        path: &str,
        mode: u32,
    ) -> Result<OpenResult, SyscallError> {
        // Typed encode: [mode: u32][path_len: u16][path bytes...]
        let msg = CreateRequest::encode(opcode, mode, path).ok_or(SyscallError::InvalidArgument)?;

        let reply = self.call(msg)?;

        Self::parse_status(&reply)?;

        // Reply layout: [status: u32][file_id: u64 @ 4..12] (CreateReply).
        let file_id = {
            let payload = &reply.payload;
            if payload.len() < 12 {
                return Err(SyscallError::IoError);
            }
            u64::from_le_bytes(
                payload[4..12]
                    .try_into()
                    .map_err(|_| SyscallError::IoError)?,
            )
        };

        Ok(OpenResult {
            file_id,
            size: Some(0),
            flags: FileFlags::empty(),
        })
    }
}

/// Kernel-backed scheme: serves files from kernel memory (read-only).
///
/// SAFETY: All stored pointers are kernel-static (`'static`) and accessed
/// only through the scheme trait methods which are `&self` (shared reference).
pub struct KernelScheme {
    /// Files indexed by path => (id, base, len).
    files: SpinLock<BTreeMap<String, (u64, *const u8, usize)>>,
    /// Reverse lookup: file_id => (base, len). Avoids a second lock and a
    /// String clone on every read.
    by_id: SpinLock<BTreeMap<u64, (*const u8, usize)>>,
}

// SAFETY: KernelScheme only stores kernel-static pointers that are valid
// for the entire kernel lifetime. No mutable access through raw pointers.
unsafe impl Send for KernelScheme {}
unsafe impl Sync for KernelScheme {}

impl KernelScheme {
    /// Creates a new instance.
    pub fn new() -> Self {
        KernelScheme {
            files: SpinLock::new(BTreeMap::new()),
            by_id: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Register a static kernel file.
    pub fn register(&self, path: &str, base: *const u8, len: usize) {
        static NEXT_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        self.files
            .lock()
            .insert(String::from(path), (id, base, len));
        self.by_id.lock().insert(id, (base, len));
    }

    /// Returns (id, base, len) for a given file_id.
    fn get_by_id(&self, file_id: u64) -> Option<(u64, *const u8, usize)> {
        let (base, len) = self.by_id.lock().get(&file_id).copied()?;
        Some((file_id, base, len))
    }

    /// Returns the bytes of a registered static kernel file.
    pub fn lookup_bytes(&self, path: &str) -> Option<&'static [u8]> {
        let (_, base, len) = self.files.lock().get(path).cloned()?;
        // SAFETY: initfs files are bootloader-provided mappings kept alive for
        // the full kernel lifetime.
        Some(unsafe { core::slice::from_raw_parts(base, len) })
    }
}

impl Scheme for KernelScheme {
    /// Performs the open operation.
    fn open(&self, path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        if path.is_empty() || path == "/" {
            return Ok(OpenResult {
                file_id: 0, // Root directory ID
                size: None,
                flags: FileFlags::DIRECTORY,
            });
        }

        let files = self.files.lock();
        let (id, _, len) = files.get(path).ok_or(SyscallError::BadHandle)?;
        Ok(OpenResult {
            file_id: *id,
            size: Some(*len as u64),
            flags: FileFlags::empty(),
        })
    }

    /// Performs the read operation.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        if file_id == 0 {
            // Handle directory listing for root
            let mut list = String::new();
            let files = self.files.lock();
            for name in files.keys() {
                list.push_str(name);
                list.push('\n');
            }

            if offset >= list.len() as u64 {
                return Ok(0);
            }

            let start = offset as usize;
            let end = start.saturating_add(buf.len()).min(list.len());
            let to_copy = end - start;
            buf[..to_copy].copy_from_slice(&list.as_bytes()[start..end]);
            return Ok(to_copy);
        }

        let (_, base, len) = self.get_by_id(file_id).ok_or(SyscallError::BadHandle)?;

        if offset >= len as u64 {
            return Ok(0);
        }

        let remaining = len - offset as usize;
        let to_copy = core::cmp::min(remaining, buf.len());

        // SAFETY: file.base is a kernel-static pointer, bounds checked above
        unsafe {
            let src = base.add(offset as usize);
            core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), to_copy);
        }

        Ok(to_copy)
    }

    /// Performs the write operation.
    fn write(&self, _file_id: u64, _offset: u64, _buf: &[u8]) -> Result<usize, SyscallError> {
        Err(SyscallError::PermissionDenied) // Read-only
    }

    /// Performs the close operation.
    fn close(&self, _file_id: u64) -> Result<(), SyscallError> {
        Ok(()) // No-op for kernel files
    }

    /// Performs the size operation.
    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let (_, _, len) = self.get_by_id(file_id).ok_or(SyscallError::BadHandle)?;
        Ok(len as u64)
    }

    /// Performs the stat operation.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        if file_id == 0 {
            return Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: 0,
                    st_mode: 0o040555,
                    st_nlink: 2,
                    st_size: 0,
                    st_blksize: 512,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_SYSFS,
                0,
            ));
        }
        let (_, _, len) = self.get_by_id(file_id).ok_or(SyscallError::BadHandle)?;
        Ok(finalize_pseudo_stat(
            FileStat {
                st_ino: file_id,
                st_mode: 0o100444,
                st_nlink: 1,
                st_size: len as u64,
                st_blksize: 512,
                st_blocks: ((len as u64) + 511) / 512,
                ..FileStat::zeroed()
            },
            DEV_SYSFS,
            0,
        ))
    }

    /// Performs the readdir operation.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        if file_id != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        let files = self.files.lock();
        let mut entries = Vec::new();
        for (name, (id, _, _)) in files.iter() {
            entries.push(DirEntry {
                ino: *id,
                file_type: DT_REG,
                name: name.clone(),
            });
        }
        Ok(entries)
    }
}
