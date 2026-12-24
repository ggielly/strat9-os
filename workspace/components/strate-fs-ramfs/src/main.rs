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

//! RAM Filesystem Strate Server
//!
//! Receives IPC messages from the kernel VFS and executes operations
//! on the RamFileSystem.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::{collections::BTreeMap, format, string::String};
use core::{alloc::Layout, panic::PanicInfo};
use linked_list_allocator::LockedHeap;
use strat9_syscall::{
    error::{EBADF, EINVAL, ENOSYS},
    OpenFlags, *,
};
use strate_fs_abstraction::{FsError, RenameFlags, VfsFileSystem, VfsFileType, VfsTimestamp};
use strate_fs_ramfs::{split_path, RamFileSystem};

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

const HEAP_SIZE: usize = 2 * 1024 * 1024; // 2 MiB
static mut HEAP: [u8; HEAP_SIZE] = [0u8; HEAP_SIZE];

#[alloc_error_handler]
/// Implements oom.
fn oom(_: Layout) -> ! {
    call::exit(12)
}

/// Implements exit.
fn exit(code: usize) -> ! {
    call::exit(code)
}

// --- IPC Protocol ---
const OPCODE_OPEN: u32 = 0x01;
const OPCODE_READ: u32 = 0x02;
const OPCODE_WRITE: u32 = 0x03;
const OPCODE_CLOSE: u32 = 0x04;
const OPCODE_CREATE_FILE: u32 = 0x05;
const OPCODE_CREATE_DIR: u32 = 0x06;
const OPCODE_UNLINK: u32 = 0x07;
const OPCODE_READDIR: u32 = 0x08;
const OPCODE_BOOTSTRAP: u32 = 0x10;
const REPLY_MSG_TYPE: u32 = 0x80;
const STATUS_OK: u32 = 0;
const MAX_OPEN_PATH: usize = IpcMessage::OPEN_INLINE_CAPACITY;
const MAX_CREATE_PATH: usize = IpcMessage::OPEN_INLINE_CAPACITY;
const MAX_UNLINK_PATH: usize = IpcMessage::UNLINK_INLINE_CAPACITY;
const MAX_READ_DATA: usize = IpcMessage::READ_INLINE_CAPACITY;
const MAX_WRITE_DATA: usize = IpcMessage::WRITE_INLINE_CAPACITY;

use strat9_syscall::data::{
    parse_fchmod, parse_path_pair, parse_stat_request, parse_utimens, CreateRequest, IpcMessage,
    StatReply, IPC_FILE_FLAG_CHUNK_READ, IPC_FILE_FLAG_CHUNK_WRITE, IPC_FILE_FLAG_DIRECTORY,
    OPCODE_CHMOD, OPCODE_FCHMOD, OPCODE_RENAME, OPCODE_STAT, OPCODE_UTIMENS, UTIME_NOW, UTIME_OMIT,
};

/// Wall-clock source (`CLOCK_REALTIME`) for inode timestamps.
fn real_clock() -> VfsTimestamp {
    let mut ts = strat9_syscall::data::TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match call::clock_gettime(0, &mut ts) {
        Ok(_) => VfsTimestamp::new(ts.tv_sec, ts.tv_nsec.clamp(0, 999_999_999) as u32),
        Err(_) => VfsTimestamp::new(0, 0),
    }
}

struct StrateRamServer {
    fs: RamFileSystem,
    alias_label: Option<String>,
    /// True once the kernel's one-time `OPCODE_BOOTSTRAP` has been honoured.
    /// The alias binding is a bootstrapping step; accepting it from any
    /// process at any time would let a sender squat or rebind the logical
    /// mount point.
    bootstrap_done: bool,
    /// Open sessions: `(sender, ino)` -> open count.
    ///
    /// The file id handed to clients is the raw inode number, which is
    /// trivially guessable. Without this session table, any process could
    /// read or write any file opened by another process by issuing
    /// operations on its inode number. Read/write must find a matching
    /// session; close drops one reference.
    open_sessions: BTreeMap<(u64, u64), u32>,
}

impl StrateRamServer {
    /// Creates a new instance.
    fn new() -> Self {
        Self {
            fs: RamFileSystem::with_clock(real_clock),
            alias_label: None,
            bootstrap_done: false,
            open_sessions: BTreeMap::new(),
        }
    }

    /// Implements sanitize label.
    fn sanitize_label(raw: &str) -> String {
        let mut out = String::new();
        for b in raw.bytes().take(31) {
            let ok = (b as char).is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
            out.push(if ok { b as char } else { '_' });
        }
        if out.is_empty() {
            String::from("default")
        } else {
            out
        }
    }

    /// Parses bootstrap label.
    fn parse_bootstrap_label(payload: &[u8]) -> String {
        let len = payload.first().copied().unwrap_or(0) as usize;
        if len == 0 {
            return String::from("default");
        }
        let end = 1usize.saturating_add(len);
        let Some(bytes) = payload.get(1..end) else {
            return String::from("default");
        };
        match core::str::from_utf8(bytes) {
            Ok(s) => Self::sanitize_label(s),
            Err(_) => String::from("default"),
        }
    }

    /// Implements bind srv alias.
    ///
    /// Returns `true` if the requested label is (or already was) bound.
    fn bind_srv_alias(&mut self, port: u64, label: &str) -> bool {
        if self.alias_label.as_deref() == Some(label) {
            return true;
        }
        let path = format!("/srv/strate-fs-ramfs/{}", label);
        if call::ipc_bind_port(port as usize, path.as_bytes()).is_ok() {
            self.alias_label = Some(String::from(label));
            true
        } else {
            false
        }
    }

    /// Implements ok reply.
    fn ok_reply(sender: u64) -> IpcMessage {
        let mut reply = IpcMessage::new(REPLY_MSG_TYPE);
        reply.sender = sender;
        reply.payload[0..4].copy_from_slice(&STATUS_OK.to_le_bytes());
        reply
    }

    /// Implements err reply.
    fn err_reply(sender: u64, status: u32) -> IpcMessage {
        let mut reply = IpcMessage::new(REPLY_MSG_TYPE);
        reply.sender = sender;
        reply.payload[0..4].copy_from_slice(&status.to_le_bytes());
        reply
    }

    /// Reads u16.
    fn read_u16(payload: &[u8], start: usize) -> core::result::Result<u16, u32> {
        let end = start.checked_add(2).ok_or(EINVAL as u32)?;
        let bytes = payload.get(start..end).ok_or(EINVAL as u32)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    /// Reads u32.
    fn read_u32(payload: &[u8], start: usize) -> core::result::Result<u32, u32> {
        let end = start.checked_add(4).ok_or(EINVAL as u32)?;
        let bytes = payload.get(start..end).ok_or(EINVAL as u32)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    /// Reads u64.
    fn read_u64(payload: &[u8], start: usize) -> core::result::Result<u64, u32> {
        let end = start.checked_add(8).ok_or(EINVAL as u32)?;
        let bytes = payload.get(start..end).ok_or(EINVAL as u32)?;
        Ok(u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    /// Implements fs status.
    fn fs_status(err: FsError) -> u32 {
        let code: strat9_syscall::error::Error = err.into();
        code.to_errno() as u32
    }

    fn parse_path<'a>(
        payload: &'a [u8],
        len_offset: usize,
        data_offset: usize,
        max_len: usize,
    ) -> core::result::Result<&'a str, u32> {
        let path_len = Self::read_u16(payload, len_offset)? as usize;
        if path_len > max_len {
            return Err(EINVAL as u32);
        }
        let end = data_offset.checked_add(path_len).ok_or(EINVAL as u32)?;
        let path_bytes = payload.get(data_offset..end).ok_or(EINVAL as u32)?;
        core::str::from_utf8(path_bytes).map_err(|_| EINVAL as u32)
    }

    /// Implements dirent type.
    fn dirent_type(file_type: VfsFileType) -> u8 {
        match file_type {
            VfsFileType::RegularFile => 8, // DT_REG
            VfsFileType::Directory => 4,   // DT_DIR
            VfsFileType::Symlink => 10,    // DT_LNK
            _ => 0,                        // DT_UNKNOWN
        }
    }

    fn split_nonempty_leaf<'a>(path: &'a str) -> core::result::Result<(&'a str, &'a str), u32> {
        if path.is_empty() || path == "/" {
            return Err(EINVAL as u32);
        }
        let (parent_path, name) = split_path(path);
        if name.is_empty() {
            return Err(EINVAL as u32);
        }
        Ok((parent_path, name))
    }

    /// Implements handle open.
    fn handle_open(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let raw_flags = match Self::read_u32(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let open_flags = OpenFlags::from_bits_truncate(raw_flags);
        let path = match Self::parse_path(payload, 4, 6, MAX_OPEN_PATH) {
            Ok(path) => path,
            Err(code) => return Self::err_reply(sender, code),
        };

        let ino = match self.fs.resolve_path_internal(path) {
            Ok(ino) => {
                if open_flags.contains(OpenFlags::CREATE) && open_flags.contains(OpenFlags::EXCL) {
                    return Self::err_reply(sender, EEXIST as u32);
                }
                ino
            }
            Err(FsError::NotFound) if open_flags.contains(OpenFlags::CREATE) => {
                if open_flags.contains(OpenFlags::DIRECTORY) {
                    return Self::err_reply(sender, EINVAL as u32);
                }
                let (parent_path, name) = match Self::split_nonempty_leaf(path) {
                    Ok(v) => v,
                    Err(code) => return Self::err_reply(sender, code),
                };
                let parent_ino = match self.fs.resolve_path_internal(parent_path) {
                    Ok(v) => v,
                    Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
                };
                match self.fs.create_file(parent_ino, name, 0o644) {
                    Ok(info) => info.ino,
                    Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
                }
            }
            Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
        };

        let mut info = match self.fs.stat(ino) {
            Ok(info) => info,
            Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
        };

        if open_flags.contains(OpenFlags::DIRECTORY) && !info.is_dir() {
            return Self::err_reply(sender, Self::fs_status(FsError::NotADirectory));
        }
        if info.is_dir()
            && (open_flags.contains(OpenFlags::WRITE)
                || open_flags.contains(OpenFlags::TRUNCATE)
                || open_flags.contains(OpenFlags::APPEND))
        {
            return Self::err_reply(sender, Self::fs_status(FsError::IsADirectory));
        }

        if open_flags.contains(OpenFlags::TRUNCATE) && !info.is_dir() {
            if !open_flags.contains(OpenFlags::WRITE) {
                return Self::err_reply(sender, Self::fs_status(FsError::PermissionDenied));
            }
            if let Err(err) = self.fs.set_size(info.ino, 0) {
                return Self::err_reply(sender, Self::fs_status(err));
            }
            info = match self.fs.stat(info.ino) {
                Ok(i) => i,
                Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
            };
        }

        if let Err(err) = self.fs.register_open(info.ino) {
            return Self::err_reply(sender, Self::fs_status(err));
        }

        // Record the (sender, ino) session so only this sender may operate
        // on the returned id.
        let session = self.open_sessions.entry((sender, info.ino)).or_insert(0);
        if *session == u32::MAX {
            let _ = self.fs.unregister_open(info.ino);
            return Self::err_reply(sender, EINVAL as u32);
        }
        *session += 1;

        let mut reply = Self::ok_reply(sender);
        reply.payload[4..12].copy_from_slice(&info.ino.to_le_bytes());
        reply.payload[12..20].copy_from_slice(&info.size.to_le_bytes());
        let f_flags: u32 = if info.is_dir() {
            IPC_FILE_FLAG_DIRECTORY
        } else {
            IPC_FILE_FLAG_CHUNK_READ | IPC_FILE_FLAG_CHUNK_WRITE
        };
        reply.payload[20..24].copy_from_slice(&f_flags.to_le_bytes());
        reply
    }

    /// Implements handle read.
    fn handle_read(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        // Session check: the id is a guessable inode number.
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        let offset = match Self::read_u64(payload, 8) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let requested = match Self::read_u32(payload, 16) {
            Ok(v) => v as usize,
            Err(code) => return Self::err_reply(sender, code),
        };

        let mut reply = Self::ok_reply(sender);
        let mut buf = [0u8; MAX_READ_DATA];
        let to_read = requested.min(MAX_READ_DATA);
        match self.fs.read(ino, offset, &mut buf[..to_read]) {
            Ok(n) => {
                reply.payload[4..8].copy_from_slice(&(n as u32).to_le_bytes());
                reply.payload[8..8 + n].copy_from_slice(&buf[..n]);
            }
            Err(err) => {
                return Self::err_reply(sender, Self::fs_status(err));
            }
        }
        reply
    }

    /// Implements handle create.
    fn handle_create(&mut self, sender: u64, payload: &[u8], is_dir: bool) -> IpcMessage {
        let mode = match Self::read_u32(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let path = match Self::parse_path(payload, 4, 6, MAX_CREATE_PATH) {
            Ok(path) => path,
            Err(code) => return Self::err_reply(sender, code),
        };

        let (parent_path, name) = match Self::split_nonempty_leaf(path) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let result = match self.fs.resolve_path_internal(parent_path) {
            Ok(parent_ino) => {
                if is_dir {
                    self.fs.create_directory(parent_ino, name, mode)
                } else {
                    self.fs.create_file(parent_ino, name, mode)
                }
            }
            Err(err) => Err(err),
        };

        match result {
            Ok(info) => {
                let mut reply = Self::ok_reply(sender);
                reply.payload[4..12].copy_from_slice(&info.ino.to_le_bytes());
                reply
            }
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// Implements handle write.
    fn handle_write(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        // Session check: the id is a guessable inode number.
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        let offset = match Self::read_u64(payload, 8) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let len = match Self::read_u16(payload, 16) {
            Ok(v) => v as usize,
            Err(code) => return Self::err_reply(sender, code),
        };
        if len > MAX_WRITE_DATA {
            return Self::err_reply(sender, EINVAL as u32);
        }
        let end = 18 + len;
        let data = match payload.get(18..end) {
            Some(slice) => slice,
            None => return Self::err_reply(sender, EINVAL as u32),
        };

        let mut reply = Self::ok_reply(sender);
        match self.fs.write(ino, offset, data) {
            Ok(n) => {
                reply.payload[4..8].copy_from_slice(&(n as u32).to_le_bytes());
            }
            Err(err) => {
                return Self::err_reply(sender, Self::fs_status(err));
            }
        }
        reply
    }

    /// Implements handle close.
    fn handle_close(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };

        // Authorization: only a sender with an open session may close. The
        // id is a guessable inode number, so without this any process could
        // drop the internal open-count of a file it never opened.
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }

        // Unregister the internal refcount first; only on success do we drop
        // the server-side session reference. This keeps `open_sessions` and
        // RamFileSystem's internal counter from diverging: if the fs refuses
        // the close (e.g. InodeNotFound), the session is retained so the
        // mismatch stays observable and retryable.
        match self.fs.unregister_open(ino) {
            Ok(()) => {
                if let Some(count) = self.open_sessions.get_mut(&(sender, ino)) {
                    *count -= 1;
                    if *count == 0 {
                        self.open_sessions.remove(&(sender, ino));
                    }
                }
                Self::ok_reply(sender)
            }
            Err(FsError::InodeNotFound) => Self::err_reply(sender, EBADF as u32),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// Implements handle unlink.
    fn handle_unlink(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let path = match Self::parse_path(payload, 0, 2, MAX_UNLINK_PATH) {
            Ok(path) => path,
            Err(code) => return Self::err_reply(sender, code),
        };
        let (parent_path, name) = match Self::split_nonempty_leaf(path) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let res = match self.fs.resolve_path_internal(parent_path) {
            Ok(parent_ino) => match self.fs.lookup(parent_ino, name) {
                Ok(info) => self.fs.unlink(parent_ino, name, info.ino),
                Err(err) => Err(err),
            },
            Err(err) => Err(err),
        };

        match res {
            Ok(_) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// `OPCODE_STAT`: metadata of an inode the sender has open.
    fn handle_stat(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some(ino) = parse_stat_request(payload) else {
            return Self::err_reply(sender, EINVAL as u32);
        };
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        match self.fs.stat(ino) {
            Ok(info) => {
                let mut reply = Self::ok_reply(sender);
                StatReply {
                    status: 0,
                    mode: info.mode,
                    nlink: info.nlink,
                    uid: info.uid,
                    gid: info.gid,
                    blksize: 4096,
                    ino: info.ino,
                    size: info.size,
                    blocks: info.blocks,
                    atime: info.atime.secs,
                    mtime: info.mtime.secs,
                    ctime: info.ctime.secs,
                    atime_nsec: info.atime.nsecs,
                    mtime_nsec: info.mtime.nsecs,
                    ctime_nsec: info.ctime.nsecs,
                }
                .encode_into(&mut reply.payload);
                reply
            }
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// `OPCODE_RENAME`: move/rename within this filesystem, replacing an
    /// existing non-directory target like POSIX `rename(2)`.
    fn handle_rename(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some((old, new)) = parse_path_pair(payload) else {
            return Self::err_reply(sender, EINVAL as u32);
        };
        let (old_parent, old_name) = match Self::split_nonempty_leaf(old) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let (new_parent, new_name) = match Self::split_nonempty_leaf(new) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let res = (|| {
            let op = self.fs.resolve_path_internal(old_parent)?;
            let np = self.fs.resolve_path_internal(new_parent)?;
            self.fs.rename(
                op,
                old_name,
                np,
                new_name,
                RenameFlags {
                    replace_if_exists: true,
                    ..RenameFlags::default()
                },
            )
        })();
        match res {
            Ok(()) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// `OPCODE_CHMOD`: change permission bits by path.
    fn handle_chmod(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some((mode, path)) = CreateRequest::parse(payload) else {
            return Self::err_reply(sender, EINVAL as u32);
        };
        let res = self
            .fs
            .resolve_path_internal(path)
            .and_then(|ino| self.fs.set_mode(ino, mode));
        match res {
            Ok(()) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// `OPCODE_UTIMENS`: set atime/mtime by path (`UTIME_NOW` / `UTIME_OMIT`
    /// honoured). The change time is stamped by the filesystem.
    fn handle_utimens(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some((path, atime, mtime)) = parse_utimens(payload) else {
            return Self::err_reply(sender, EINVAL as u32);
        };
        let resolve = |(sec, nsec): (i64, u32)| -> core::result::Result<Option<VfsTimestamp>, u32> {
            match nsec {
                UTIME_OMIT => Ok(None),
                UTIME_NOW => Ok(Some(real_clock())),
                n if n < 1_000_000_000 => Ok(Some(VfsTimestamp::new(sec, n))),
                _ => Err(EINVAL as u32),
            }
        };
        let (a, m) = match (resolve(atime), resolve(mtime)) {
            (Ok(a), Ok(m)) => (a, m),
            (Err(code), _) | (_, Err(code)) => return Self::err_reply(sender, code),
        };
        let res = self
            .fs
            .resolve_path_internal(path)
            .and_then(|ino| self.fs.set_times(ino, a, m));
        match res {
            Ok(()) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// `OPCODE_FCHMOD`: change permission bits of an inode the sender has open.
    fn handle_fchmod(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let Some((ino, mode)) = parse_fchmod(payload) else {
            return Self::err_reply(sender, EINVAL as u32);
        };
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        match self.fs.set_mode(ino, mode) {
            Ok(()) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::fs_status(err)),
        }
    }

    /// Implements handle readdir.
    fn handle_readdir(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        // Session check: the id is a guessable inode number. Only a sender
        // that opened the directory may list it; without this, any process
        // could enumerate any directory by guessing an ino.
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        let cursor = match Self::read_u16(payload, 8) {
            Ok(v) => v as usize,
            Err(code) => return Self::err_reply(sender, code),
        };

        let entries = match self.fs.readdir(ino) {
            Ok(entries) => entries,
            Err(err) => return Self::err_reply(sender, Self::fs_status(err)),
        };
        if cursor > entries.len() {
            return Self::err_reply(sender, EINVAL as u32);
        }

        // reply payload layout:
        // [0..4] status
        // [4..6] next_cursor (u16, u16::MAX=end)
        // [6]    entry_count
        // [7]    payload_bytes_used in entries area
        // [8..]  repeated [ino:u64][type:u8][name_len:u8][name bytes]
        let mut reply = Self::ok_reply(sender);
        let mut write_pos = 8usize;
        let mut index = cursor;
        let mut count: u8 = 0;

        while index < entries.len() {
            let entry = &entries[index];
            let name_bytes = entry.name.as_bytes();
            if name_bytes.len() > u8::MAX as usize {
                return Self::err_reply(sender, EINVAL as u32);
            }

            let needed = 8 + 1 + 1 + name_bytes.len();
            if count == u8::MAX
                || needed > reply.payload.len().saturating_sub(write_pos)
                || write_pos.saturating_add(needed) > 8 + u8::MAX as usize
            {
                break;
            }

            reply.payload[write_pos..write_pos + 8].copy_from_slice(&entry.ino.to_le_bytes());
            reply.payload[write_pos + 8] = Self::dirent_type(entry.file_type);
            reply.payload[write_pos + 9] = name_bytes.len() as u8;
            reply.payload[write_pos + 10..write_pos + 10 + name_bytes.len()]
                .copy_from_slice(name_bytes);

            write_pos += needed;
            index += 1;
            count = count.saturating_add(1);
        }

        let next_cursor = if index >= entries.len() {
            u16::MAX
        } else if index > u16::MAX as usize {
            return Self::err_reply(sender, EINVAL as u32);
        } else {
            index as u16
        };
        reply.payload[4..6].copy_from_slice(&next_cursor.to_le_bytes());
        reply.payload[6] = count;
        // Safe as u8: the entries area is capped by the payload capacity
        // (240 bytes, IPC_PAYLOAD_CAPACITY), so write_pos - 8 <= 232 < 256.
        reply.payload[7] = (write_pos - 8) as u8;
        reply
    }

    /// Implements serve.
    fn serve(&mut self, port: u64) -> ! {
        loop {
            let mut msg = IpcMessage::new(0);
            if call::ipc_recv(port as usize, &mut msg).is_err() {
                let _ = call::sched_yield();
                continue;
            }
            let reply = match msg.msg_type {
                OPCODE_BOOTSTRAP => {
                    // One-time bootstrap step driven by the kernel at mount
                    // time. Refuse any later attempt to rebind the alias.
                    if self.bootstrap_done {
                        Self::err_reply(msg.sender, EBADF as u32)
                    } else {
                        let label = Self::parse_bootstrap_label(&msg.payload);
                        if self.bind_srv_alias(port, &label) {
                            self.bootstrap_done = true;
                            Self::ok_reply(msg.sender)
                        } else {
                            Self::err_reply(msg.sender, EINVAL as u32)
                        }
                    }
                }
                OPCODE_OPEN => self.handle_open(msg.sender, &msg.payload),
                OPCODE_READ => self.handle_read(msg.sender, &msg.payload),
                OPCODE_WRITE => self.handle_write(msg.sender, &msg.payload),
                OPCODE_CLOSE => self.handle_close(msg.sender, &msg.payload),
                OPCODE_UNLINK => self.handle_unlink(msg.sender, &msg.payload),
                OPCODE_CREATE_FILE => self.handle_create(msg.sender, &msg.payload, false),
                OPCODE_CREATE_DIR => self.handle_create(msg.sender, &msg.payload, true),
                OPCODE_READDIR => self.handle_readdir(msg.sender, &msg.payload),
                OPCODE_STAT => self.handle_stat(msg.sender, &msg.payload),
                OPCODE_RENAME => self.handle_rename(msg.sender, &msg.payload),
                OPCODE_CHMOD => self.handle_chmod(msg.sender, &msg.payload),
                OPCODE_FCHMOD => self.handle_fchmod(msg.sender, &msg.payload),
                OPCODE_UTIMENS => self.handle_utimens(msg.sender, &msg.payload),
                // OPCODE_LINK: RamFS inodes carry no link count, so hard links
                // are not supported (ENOSYS lets the kernel report it).
                _ => Self::err_reply(msg.sender, ENOSYS as u32),
            };
            let _ = call::ipc_reply(&reply);
        }
    }
}

#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start() -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(core::ptr::addr_of_mut!(HEAP).cast::<u8>(), HEAP_SIZE);
    }

    let port = match call::ipc_create_port(0) {
        Ok(p) => p as u64,
        Err(_) => exit(1),
    };

    let _ = call::ipc_bind_port(port as usize, b"/ram");
    let mut server = StrateRamServer::new();
    let _ = server.bind_srv_alias(port, "default");

    server.serve(port)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    strat9_syscall::call::handle_panic("fs-ramfs", info)
}
