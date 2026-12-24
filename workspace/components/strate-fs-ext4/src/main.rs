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

//! EXT4 Filesystem Strate (userspace)
//!
//! IPC-based filesystem strate that mounts an EXT4 volume and serves
//! file operations via the kernel VFS.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

mod syscalls;

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};
use core::{alloc::Layout, panic::PanicInfo};
use fs_ext4::{BlockDevice, Errno, Ext4, Ext4Error, InodeFileType};
use spin::Mutex;
use strat9_syscall::{
    OpenFlags,
    data::{
        IPC_FILE_FLAG_CHUNK_READ, IPC_FILE_FLAG_CHUNK_WRITE, IPC_FILE_FLAG_DIRECTORY, IpcMessage,
    },
    error::{EBADF, EEXIST, EINVAL, ENOSYS, EPERM},
};
use syscalls::*;

// ---------------------------------------------------------------------------
// Minimal bump allocator (temporary until userspace heap is wired).
// ---------------------------------------------------------------------------

alloc_freelist::define_freelist_allocator!(pub struct BumpAllocator; heap_size = 4 * 1024 * 1024;);

#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    debug_log("[fs-ext4] OOM\n");
    exit(12);
}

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
const INITIAL_BIND_PATH: &[u8] = b"/srv/strate-fs-ext4/default";

const MAX_OPEN_PATH: usize = IpcMessage::OPEN_INLINE_CAPACITY;
const MAX_WRITE_DATA: usize = IpcMessage::WRITE_INLINE_CAPACITY;
const MAX_READ_DATA: usize = IpcMessage::READ_INLINE_CAPACITY;

/// EXT4 root directory inode.
const EXT4_ROOT_INODE: u32 = 2;

struct BootstrapInfo {
    handle: u64,
    label: String,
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
        Ok(s) => sanitize_label(s),
        Err(_) => String::from("default"),
    }
}

/// Implements bind srv alias.
fn bind_srv_alias(port_handle: u64, label: &str) {
    let path = format!("/srv/strate-fs-ext4/{}", label);
    match call::ipc_bind_port(port_handle as usize, path.as_bytes()) {
        Ok(_) => {
            let msg = format!("[fs-ext4] Port alias bound to {}\n", path);
            debug_log(&msg);
        }
        Err(e) => {
            let msg = format!(
                "[fs-ext4] Failed to bind port alias {}: {}\n",
                path,
                e.name()
            );
            debug_log(&msg);
        }
    }
}

/// Binds the filesystem scheme at an extra VFS mount point.
fn bind_alias(port_handle: u64, path: &str) {
    match call::ipc_bind_port(port_handle as usize, path.as_bytes()) {
        Ok(_) => {
            let msg = format!("[fs-ext4] Filesystem mounted at {}\n", path);
            debug_log(&msg);
        }
        Err(e) => {
            let msg = format!("[fs-ext4] Failed to mount {}: {}\n", path, e.name());
            debug_log(&msg);
        }
    }
}

/// Open file session for one `(sender, inode)` pair.
struct OpenSession {
    refs: u32,
    append: bool,
}

/// EXT4 Strate state
struct Ext4Strate {
    fs: Ext4,
    open_sessions: BTreeMap<(u64, u64), OpenSession>,
}

impl Ext4Strate {
    /// Creates a new instance.
    fn new(fs: Ext4) -> Self {
        Ext4Strate {
            fs,
            open_sessions: BTreeMap::new(),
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

    fn parse_path(
        payload: &[u8],
        len_offset: usize,
        data_offset: usize,
        max_len: usize,
    ) -> core::result::Result<&str, u32> {
        let path_len = Self::read_u16(payload, len_offset)? as usize;
        if path_len > max_len {
            return Err(EINVAL as u32);
        }
        let end = data_offset.checked_add(path_len).ok_or(EINVAL as u32)?;
        let path_bytes = payload.get(data_offset..end).ok_or(EINVAL as u32)?;
        core::str::from_utf8(path_bytes).map_err(|_| EINVAL as u32)
    }

    /// Converts an EXT4 error into an errno-compatible status code.
    fn ext4_status(err: Ext4Error) -> u32 {
        err.error() as i32 as u32
    }

    /// Normalizes a VFS path to an absolute EXT4 path.
    fn abs_path(path: &str) -> String {
        if path.starts_with('/') {
            String::from(path)
        } else {
            format!("/{}", path)
        }
    }

    /// True for the filesystem root.
    fn is_root(path: &str) -> bool {
        path.is_empty() || path == "/"
    }

    /// Splits `/a/b/c` into `("/a/b", "c")`.
    fn split_parent(path: &str) -> (&str, &str) {
        let trimmed = path.trim_end_matches('/');
        match trimmed.rfind('/') {
            Some(0) | None => ("/", trimmed.rsplit('/').next().unwrap_or(trimmed)),
            Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        }
    }

    /// Inode metadata needed by the OPEN reply: `(size, is_dir)`.
    fn inode_info(fs: &Ext4, ino: u64) -> (u64, bool) {
        let inode_ref = fs.get_inode_ref(ino as u32);
        (inode_ref.inode.size(), inode_ref.inode.is_dir())
    }

    /// Maps Strat9 open flags to an ext4_rs access-mode string.
    ///
    /// Creation and truncation are handled explicitly: `ext4_file_open`
    /// creates new entries as directories (its `filetype` is hard-coded to
    /// `S_IFDIR`) and never truncates, so it is only used on existing paths.
    fn access_mode(flags: OpenFlags) -> &'static str {
        if flags.contains(OpenFlags::WRITE) {
            "r+"
        } else {
            "r"
        }
    }

    /// Creates a regular file at an absolute path.
    fn create_file(&mut self, path: &str, mode: u32) -> core::result::Result<u32, u32> {
        let (parent_path, name) = Self::split_parent(path);
        if name.is_empty() {
            return Err(EINVAL as u32);
        }
        let parent_ino = if Self::is_root(parent_path) {
            EXT4_ROOT_INODE
        } else {
            self.fs
                .ext4_dir_open(parent_path)
                .map_err(Self::ext4_status)?
        };
        let file_mode = InodeFileType::S_IFREG.bits() | (mode as u16 & 0o7777);
        self.fs
            .create(parent_ino, name, file_mode)
            .map(|inode_ref| inode_ref.inode_num)
            .map_err(Self::ext4_status)
    }

    /// Maps an EXT4 directory entry type to a `DT_*` value.
    fn dirent_type(ext4_type: u8) -> u8 {
        match ext4_type {
            1 => 8,  // regular file
            2 => 4,  // directory
            3 => 2,  // char device
            4 => 6,  // block device
            5 => 1,  // fifo
            6 => 12, // socket
            7 => 10, // symlink
            _ => 0,  // unknown
        }
    }

    /// Implements handle open.
    fn handle_open(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let raw_flags = match Self::read_u32(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let flags = OpenFlags::from_bits_truncate(raw_flags);
        let path = match Self::parse_path(payload, 4, 6, MAX_OPEN_PATH) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let path = Self::abs_path(path);

        let ino = if flags.contains(OpenFlags::DIRECTORY) {
            if Self::is_root(&path) {
                EXT4_ROOT_INODE as u64
            } else {
                match self.fs.ext4_dir_open(&path) {
                    Ok(ino) => ino as u64,
                    Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
                }
            }
        } else {
            if flags.contains(OpenFlags::CREATE) && flags.contains(OpenFlags::EXCL) {
                match self.fs.ext4_file_open(&path, "r") {
                    Ok(_) => return Self::err_reply(sender, EEXIST as u32),
                    Err(err) if err.error() == Errno::ENOENT => {}
                    Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
                }
            }
            match self.fs.ext4_file_open(&path, Self::access_mode(flags)) {
                Ok(ino) => ino as u64,
                Err(err) if flags.contains(OpenFlags::CREATE) && err.error() == Errno::ENOENT => {
                    match self.create_file(&path, 0o644) {
                        Ok(ino) => ino as u64,
                        Err(code) => return Self::err_reply(sender, code),
                    }
                }
                Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
            }
        };

        let (_, is_dir) = Self::inode_info(&self.fs, ino);
        if flags.contains(OpenFlags::TRUNCATE) && !is_dir {
            if !flags.contains(OpenFlags::WRITE) {
                return Self::err_reply(sender, EPERM as u32);
            }
            let mut inode_ref = self.fs.get_inode_ref(ino as u32);
            if let Err(err) = self.fs.truncate_inode(&mut inode_ref, 0) {
                return Self::err_reply(sender, Self::ext4_status(err));
            }
        }
        let (size, is_dir) = Self::inode_info(&self.fs, ino);

        let session = self
            .open_sessions
            .entry((sender, ino))
            .or_insert(OpenSession {
                refs: 0,
                append: flags.contains(OpenFlags::APPEND),
            });
        session.refs = match session.refs.checked_add(1) {
            Some(refs) => refs,
            None => return Self::err_reply(sender, EINVAL as u32),
        };

        let mut reply = Self::ok_reply(sender);
        reply.payload[4..12].copy_from_slice(&ino.to_le_bytes());
        reply.payload[12..20].copy_from_slice(&size.to_le_bytes());
        let file_flags = if is_dir {
            IPC_FILE_FLAG_DIRECTORY
        } else {
            IPC_FILE_FLAG_CHUNK_READ | IPC_FILE_FLAG_CHUNK_WRITE
        };
        reply.payload[20..24].copy_from_slice(&file_flags.to_le_bytes());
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

        let to_read = requested.min(MAX_READ_DATA);
        let offset = match i64::try_from(offset) {
            Ok(offset) => offset,
            Err(_) => return Self::err_reply(sender, EINVAL as u32),
        };
        let mut reply = Self::ok_reply(sender);
        match self.fs.ext4_file_read(ino, to_read as u32, offset) {
            Ok(data) => {
                let n = data.len().min(to_read);
                reply.payload[4..8].copy_from_slice(&(n as u32).to_le_bytes());
                reply.payload[8..8 + n].copy_from_slice(&data[..n]);
            }
            Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
        }
        reply
    }

    /// Implements handle write.
    fn handle_write(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let append = match self.open_sessions.get(&(sender, ino)) {
            Some(session) => session.append,
            None => return Self::err_reply(sender, EBADF as u32),
        };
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

        let write_offset = if append {
            self.fs.get_inode_ref(ino as u32).inode.size()
        } else {
            offset
        };
        let write_offset = match i64::try_from(write_offset) {
            Ok(offset) => offset,
            Err(_) => return Self::err_reply(sender, EINVAL as u32),
        };

        let mut reply = Self::ok_reply(sender);
        match self.fs.ext4_file_write(ino, write_offset, data) {
            Ok(n) => reply.payload[4..8].copy_from_slice(&(n as u32).to_le_bytes()),
            Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
        }
        reply
    }

    /// Implements handle close.
    fn handle_close(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };

        match self.open_sessions.get_mut(&(sender, ino)) {
            Some(session) => {
                session.refs -= 1;
                if session.refs == 0 {
                    self.open_sessions.remove(&(sender, ino));
                }
            }
            None => return Self::err_reply(sender, EBADF as u32),
        }
        Self::ok_reply(sender)
    }

    /// Implements handle create.
    fn handle_create(&mut self, sender: u64, payload: &[u8], is_dir: bool) -> IpcMessage {
        let mode = match Self::read_u32(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let path = match Self::parse_path(payload, 4, 6, MAX_OPEN_PATH) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let path = Self::abs_path(path);

        let result: core::result::Result<u64, u32> = if is_dir {
            if Self::is_root(&path) {
                Err(EINVAL as u32)
            } else {
                match self.fs.ext4_dir_mk(&path) {
                    Ok(ino) => Ok(ino as u64),
                    Err(err) => Err(Self::ext4_status(err)),
                }
            }
        } else {
            match self.fs.ext4_file_open(&path, "r") {
                Ok(_) => Err(EEXIST as u32),
                Err(err) if err.error() == Errno::ENOENT => {
                    self.create_file(&path, mode).map(|ino| ino as u64)
                }
                Err(err) => Err(Self::ext4_status(err)),
            }
        };

        match result {
            Ok(ino) => {
                let mut reply = Self::ok_reply(sender);
                reply.payload[4..12].copy_from_slice(&ino.to_le_bytes());
                reply
            }
            Err(code) => Self::err_reply(sender, code),
        }
    }

    /// Implements handle unlink.
    fn handle_unlink(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let path = match Self::parse_path(payload, 0, 2, IpcMessage::UNLINK_INLINE_CAPACITY) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        let path = Self::abs_path(path);
        if Self::is_root(&path) {
            return Self::err_reply(sender, EPERM as u32);
        }

        let ino = match self.fs.ext4_file_open(&path, "r") {
            Ok(ino) => ino,
            Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
        };
        let is_dir = self.fs.get_inode_ref(ino).inode.is_dir();
        let result = if is_dir {
            let (parent_path, name) = Self::split_parent(&path);
            let parent_ino = if Self::is_root(parent_path) {
                EXT4_ROOT_INODE
            } else {
                match self.fs.ext4_dir_open(parent_path) {
                    Ok(ino) => ino,
                    Err(err) => return Self::err_reply(sender, Self::ext4_status(err)),
                }
            };
            self.fs.dir_remove(parent_ino, name)
        } else {
            self.fs.file_remove(&path)
        };

        match result {
            Ok(_) => Self::ok_reply(sender),
            Err(err) => Self::err_reply(sender, Self::ext4_status(err)),
        }
    }

    /// Implements handle readdir.
    fn handle_readdir(&mut self, sender: u64, payload: &[u8]) -> IpcMessage {
        let ino = match Self::read_u64(payload, 0) {
            Ok(v) => v,
            Err(code) => return Self::err_reply(sender, code),
        };
        if !self.open_sessions.contains_key(&(sender, ino)) {
            return Self::err_reply(sender, EBADF as u32);
        }
        let cursor = match Self::read_u16(payload, 8) {
            Ok(v) => v as usize,
            Err(code) => return Self::err_reply(sender, code),
        };

        let entries: Vec<_> = self
            .fs
            .ext4_dir_get_entries(ino as u32)
            .into_iter()
            .filter(|entry| !entry.unused())
            .collect();
        if cursor > entries.len() {
            return Self::err_reply(sender, EINVAL as u32);
        }

        // reply payload layout:
        // [0..4] status
        // [4..6] next_cursor (u16, u16::MAX=end)
        // [6] entry_count
        // [7] payload_bytes_used in entries area
        // [8..] repeated [ino:u64][type:u8][name_len:u8][name bytes]
        let mut reply = Self::ok_reply(sender);
        let mut write_pos = 8usize;
        let mut index = cursor;
        let mut count: u8 = 0;

        while index < entries.len() {
            let entry = &entries[index];
            let name_len = entry.get_name_len();
            if name_len > entry.name.len() || name_len > u8::MAX as usize {
                return Self::err_reply(sender, EINVAL as u32);
            }
            let name_bytes = &entry.name[..name_len];

            let needed = 8 + 1 + 1 + name_bytes.len();
            if count == u8::MAX
                || needed > reply.payload.len().saturating_sub(write_pos)
                || write_pos.saturating_add(needed) > 8 + u8::MAX as usize
            {
                break;
            }

            reply.payload[write_pos..write_pos + 8]
                .copy_from_slice(&(entry.inode as u64).to_le_bytes());
            reply.payload[write_pos + 8] = Self::dirent_type(entry.get_de_type());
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
        reply.payload[7] = (write_pos - 8) as u8;
        reply
    }

    /// Main strate loop
    fn serve(&mut self, port_handle: u64) -> ! {
        loop {
            let mut msg = IpcMessage::new(0);
            if call::ipc_recv(port_handle as usize, &mut msg).is_err() {
                let _ = call::sched_yield();
                continue;
            }

            let reply = match msg.msg_type {
                // Bootstrap is consumed before `serve()` starts; a later
                // message must not rebind the port alias.
                OPCODE_BOOTSTRAP => Self::err_reply(msg.sender, EBADF as u32),
                OPCODE_OPEN => self.handle_open(msg.sender, &msg.payload),
                OPCODE_READ => self.handle_read(msg.sender, &msg.payload),
                OPCODE_WRITE => self.handle_write(msg.sender, &msg.payload),
                OPCODE_CLOSE => self.handle_close(msg.sender, &msg.payload),
                OPCODE_CREATE_FILE => self.handle_create(msg.sender, &msg.payload, false),
                OPCODE_CREATE_DIR => self.handle_create(msg.sender, &msg.payload, true),
                OPCODE_UNLINK => self.handle_unlink(msg.sender, &msg.payload),
                OPCODE_READDIR => self.handle_readdir(msg.sender, &msg.payload),
                _ => Self::err_reply(msg.sender, ENOSYS as u32),
            };
            let _ = call::ipc_reply(&reply);
        }
    }
}

// ---------------------------------------------------------------------------
// Volume-backed block device (uses SYS_VOLUME_* syscalls)
// ---------------------------------------------------------------------------

const SECTOR_SIZE: usize = 512;
const BLOCK_SIZE: usize = 4096;

/// Number of 4 KiB blocks kept in the read cache (512 KiB).
const CACHE_BLOCKS: usize = 128;

/// Simple LRU cache of 4 KiB blocks.
///
/// Writes go straight to the volume and invalidate overlapping entries, so
/// the cache never holds data that is newer than the disk.
struct BlockCache {
    entries: BTreeMap<u64, (Vec<u8>, u64)>,
    tick: u64,
}

impl BlockCache {
    /// Creates a new instance.
    fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            tick: 0,
        }
    }

    /// Returns a cached block and refreshes its recency.
    fn get(&mut self, block: u64) -> Option<Vec<u8>> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        let entry = self.entries.get_mut(&block)?;
        entry.1 = tick;
        Some(entry.0.clone())
    }

    /// Inserts a block, evicting the least recently used entry when full.
    fn insert(&mut self, block: u64, data: Vec<u8>) {
        self.tick = self.tick.wrapping_add(1);
        if self.entries.len() >= CACHE_BLOCKS && !self.entries.contains_key(&block) {
            if let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(key, _)| *key)
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(block, (data, self.tick));
    }

    /// Drops every block in `[first, end)`.
    fn invalidate(&mut self, first: u64, end: u64) {
        self.entries
            .retain(|block, _| *block < first || *block >= end);
    }
}

struct VolumeBlockDevice {
    handle: u64,
    sector_count: u64,
    cache: Mutex<BlockCache>,
}

impl VolumeBlockDevice {
    /// Creates a new instance.
    fn new(handle: u64) -> Result<Self> {
        let sector_count = volume_info(handle)?;
        Ok(Self {
            handle,
            sector_count,
            cache: Mutex::new(BlockCache::new()),
        })
    }

    /// Device size in bytes.
    fn size_bytes(&self) -> usize {
        (self.sector_count as usize).saturating_mul(SECTOR_SIZE)
    }

    /// Device size in bytes (u64 form for superblock validation).
    fn size_bytes_u64(&self) -> u64 {
        self.sector_count
            .checked_mul(SECTOR_SIZE as u64)
            .unwrap_or(u64::MAX)
    }

    /// Drops cached blocks overlapping a written range.
    fn invalidate_cache(&self, offset: usize, len: usize) {
        if len == 0 {
            return;
        }
        let first = (offset / BLOCK_SIZE) as u64;
        let end = offset
            .checked_add(len.saturating_sub(1))
            .map(|last| (last / BLOCK_SIZE) as u64 + 1)
            .unwrap_or(u64::MAX);
        self.cache.lock().invalidate(first, end);
    }
}

/// Implements log sys err.
fn log_sys_err(prefix: &str, err: Error) {
    let msg = format!("[fs-ext4] {}: {} ({})\n", prefix, err.name(), err);
    debug_log(&msg);
}

/// Implements validate volume handle.
fn validate_volume_handle(handle: u64) -> Result<u64> {
    let msg = format!("[fs-ext4] Probing volume handle={}\n", handle);
    debug_log(&msg);
    let sectors = volume_info(handle)?;
    if sectors == 0 {
        return Err(Error::InvalidArgument);
    }
    let msg = format!(
        "[fs-ext4] Volume info OK: handle={} sectors={}\n",
        handle, sectors
    );
    debug_log(&msg);
    let mut probe = [0u8; SECTOR_SIZE];
    let read = volume_read(handle, 0, &mut probe, 1)?;
    if read != 1 {
        return Err(Error::IoError);
    }
    let msg = format!("[fs-ext4] Sector-0 probe OK: handle={}\n", handle);
    debug_log(&msg);
    Ok(sectors)
}

/// Implements discover volume handle local.
fn discover_volume_handle_local() -> Option<u64> {
    // Pragmatic fallback: probe low capability ids for a usable Volume handle.
    // In current boot flow, init often receives the first inserted capability.
    for h in 0u64..256u64 {
        if let Ok(sectors) = validate_volume_handle(h) {
            let msg = format!(
                "[fs-ext4] Discovered local volume handle={} sectors={}\n",
                h, sectors
            );
            debug_log(&msg);
            return Some(h);
        }
    }
    None
}

impl BlockDevice for VolumeBlockDevice {
    /// Reads one 4 KiB block at `offset`, zero-padded past the device end.
    fn read_offset(&self, offset: usize) -> Vec<u8> {
        let mut out = vec![0u8; BLOCK_SIZE];
        let dev_size = self.size_bytes();
        if offset >= dev_size {
            return out;
        }

        let aligned = offset.is_multiple_of(BLOCK_SIZE);
        let block = (offset / BLOCK_SIZE) as u64;
        if aligned {
            if let Some(data) = self.cache.lock().get(block) {
                return data;
            }
        }

        let first_sector = offset / SECTOR_SIZE;
        let in_sector = offset % SECTOR_SIZE;
        let end = offset.saturating_add(BLOCK_SIZE).min(dev_size);
        let last_sector = end.div_ceil(SECTOR_SIZE);
        let sector_count = last_sector - first_sector;

        let mut bounce = vec![0u8; sector_count * SECTOR_SIZE];
        match volume_read(
            self.handle,
            first_sector as u64,
            &mut bounce,
            sector_count as u64,
        ) {
            Ok(n) if n == sector_count => {}
            Ok(_) => {
                log_sys_err("volume read short", Error::IoError);
                return out;
            }
            Err(err) => {
                log_sys_err("volume read failed", err);
                return out;
            }
        }

        let avail = bounce.len().saturating_sub(in_sector).min(BLOCK_SIZE);
        out[..avail].copy_from_slice(&bounce[in_sector..in_sector + avail]);
        if aligned {
            self.cache.lock().insert(block, out.clone());
        }
        out
    }

    /// Writes `data` at `offset`, read-modify-writing partial sectors.
    fn write_offset(&self, offset: usize, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let dev_size = self.size_bytes();
        if offset >= dev_size {
            return;
        }
        let len = data.len().min(dev_size - offset);
        let first_sector = offset / SECTOR_SIZE;
        let in_sector = offset % SECTOR_SIZE;
        let last_sector = (offset + len).div_ceil(SECTOR_SIZE);
        let sector_count = last_sector - first_sector;

        if in_sector == 0 && len.is_multiple_of(SECTOR_SIZE) {
            match volume_write(
                self.handle,
                first_sector as u64,
                &data[..len],
                sector_count as u64,
            ) {
                Ok(n) if n == sector_count => {}
                Ok(_) => log_sys_err("volume write short", Error::IoError),
                Err(err) => log_sys_err("volume write failed", err),
            }
            self.invalidate_cache(offset, len);
            return;
        }

        // Partial sector: read-modify-write the covering sector range.
        let mut bounce = vec![0u8; sector_count * SECTOR_SIZE];
        match volume_read(
            self.handle,
            first_sector as u64,
            &mut bounce,
            sector_count as u64,
        ) {
            Ok(n) if n == sector_count => {}
            Ok(_) => {
                log_sys_err("volume read-modify-write short", Error::IoError);
                return;
            }
            Err(err) => {
                log_sys_err("volume read-modify-write failed", err);
                return;
            }
        }
        bounce[in_sector..in_sector + len].copy_from_slice(&data[..len]);
        match volume_write(
            self.handle,
            first_sector as u64,
            &bounce,
            sector_count as u64,
        ) {
            Ok(n) if n == sector_count => {}
            Ok(_) => log_sys_err("volume write short", Error::IoError),
            Err(err) => log_sys_err("volume write failed", err),
        }
        self.invalidate_cache(offset, len);
    }
}

/// Implements wait for bootstrap.
fn wait_for_bootstrap(port_handle: u64) -> BootstrapInfo {
    debug_log("[fs-ext4] Waiting for volume bootstrap...\n");
    loop {
        let mut msg = IpcMessage::new(0);
        if call::ipc_recv(port_handle as usize, &mut msg).is_err() {
            let _ = call::sched_yield();
            continue;
        }

        if msg.msg_type == OPCODE_BOOTSTRAP && msg.flags != 0 {
            let reply = Ext4Strate::ok_reply(msg.sender);
            let _ = call::ipc_reply(&reply);
            return BootstrapInfo {
                handle: msg.flags as u64,
                label: parse_bootstrap_label(&msg.payload),
            };
        }

        let reply = Ext4Strate::err_reply(msg.sender, ENOSYS as u32);
        let _ = call::ipc_reply(&reply);
    }
}

/// Attempts to wait for bootstrap.
fn try_wait_for_bootstrap(port_handle: u64, attempts: usize) -> Option<BootstrapInfo> {
    for _ in 0..attempts {
        let mut msg = IpcMessage::new(0);
        match call::ipc_try_recv(port_handle as usize, &mut msg) {
            Ok(_) => {
                if msg.msg_type == OPCODE_BOOTSTRAP && msg.flags != 0 {
                    let reply = Ext4Strate::ok_reply(msg.sender);
                    let _ = call::ipc_reply(&reply);
                    return Some(BootstrapInfo {
                        handle: msg.flags as u64,
                        label: parse_bootstrap_label(&msg.payload),
                    });
                }
                let reply = Ext4Strate::err_reply(msg.sender, ENOSYS as u32);
                let _ = call::ipc_reply(&reply);
            }
            Err(Error::Again) => {}
            Err(err) => {
                log_sys_err("try_recv bootstrap failed", err);
            }
        }
        let _ = call::sched_yield();
    }
    None
}

#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start(bootstrap_handle: u64) -> ! {
    debug_log("[fs-ext4] Starting EXT4 filesystem strate\n");

    let port_handle = match call::ipc_create_port(0) {
        Ok(h) => h as u64,
        Err(_) => {
            debug_log("[fs-ext4] Failed to create IPC port\n");
            exit(1);
        }
    };

    debug_log("[fs-ext4] IPC port created\n");

    if call::ipc_bind_port(port_handle as usize, INITIAL_BIND_PATH).is_err() {
        debug_log("[fs-ext4] Failed to bind initial port alias\n");
        exit(2);
    }

    debug_log("[fs-ext4] Port bound to /srv/strate-fs-ext4/default\n");

    let mut volume_handle = bootstrap_handle;
    let mut bootstrap_label = String::from("default");
    if volume_handle == 0 {
        debug_log("[fs-ext4] Waiting for early bootstrap message...\n");
        if let Some(info) = try_wait_for_bootstrap(port_handle, 2048) {
            let msg = format!(
                "[fs-ext4] Received bootstrap handle: {} label: {}\n",
                info.handle, info.label
            );
            debug_log(&msg);
            volume_handle = info.handle;
            bootstrap_label = info.label;
        } else if let Some(h) = discover_volume_handle_local() {
            debug_log("[fs-ext4] Bootstrap message timeout, using local discovery fallback\n");
            volume_handle = h;
        } else {
            debug_log("[fs-ext4] Bootstrap message timeout, switching to blocking wait\n");
            let info = wait_for_bootstrap(port_handle);
            volume_handle = info.handle;
            bootstrap_label = info.label;
        }
    }
    {
        let msg = format!(
            "[fs-ext4] Volume handle ready: {} label: {}\n",
            volume_handle, bootstrap_label
        );
        debug_log(&msg);
    }
    bind_srv_alias(port_handle, &bootstrap_label);

    // Mount EXT4 with retry/backoff instead of hard exit.
    let mut attempts: u64 = 0;
    loop {
        attempts = attempts.wrapping_add(1);
        if attempts <= 4 || attempts.is_multiple_of(16) {
            let msg = format!(
                "[fs-ext4] Mount loop attempt={} handle={} label={}\n",
                attempts, volume_handle, bootstrap_label
            );
            debug_log(&msg);
        }
        match validate_volume_handle(volume_handle) {
            Ok(sectors) => {
                let msg = format!(
                    "[fs-ext4] volume probe OK: handle={} sectors={} (attempt={})\n",
                    volume_handle, sectors, attempts
                );
                debug_log(&msg);
            }
            Err(err) => {
                log_sys_err("volume probe failed", err);
                // If we started without bootstrap capability, wait for a fresh handle periodically.
                if bootstrap_handle == 0 && attempts.is_multiple_of(8) {
                    debug_log("[fs-ext4] Waiting for refreshed bootstrap handle...\n");
                    let info = wait_for_bootstrap(port_handle);
                    volume_handle = info.handle;
                    bootstrap_label = info.label;
                    let msg = format!(
                        "[fs-ext4] Refreshed volume handle: {} label: {}\n",
                        volume_handle, bootstrap_label
                    );
                    debug_log(&msg);
                }
                for _ in 0..2048 {
                    let _ = call::sched_yield();
                }
                continue;
            }
        }

        let device = match VolumeBlockDevice::new(volume_handle) {
            Ok(dev) => alloc::sync::Arc::new(dev),
            Err(e) => {
                let msg = format!(
                    "[fs-ext4] Failed to init volume device (attempt={}): {}\n",
                    attempts,
                    e.name()
                );
                debug_log(&msg);
                for _ in 0..2048 {
                    let _ = call::sched_yield();
                }
                continue;
            }
        };

        let msg = format!(
            "[fs-ext4] Block device ready: handle={} (attempt={})\n",
            volume_handle, attempts
        );
        debug_log(&msg);

        let sb_block = device.read_offset(fs_ext4::SUPERBLOCK_OFFSET);
        if let Err(reason) = fs_ext4::validate_superblock(
            &sb_block[..fs_ext4::SUPERBLOCK_LEN],
            device.size_bytes_u64(),
        ) {
            let msg = format!("[fs-ext4] Invalid EXT4 superblock: {}\n", reason);
            debug_log(&msg);
            for _ in 0..2048 {
                let _ = call::sched_yield();
            }
            continue;
        }

        let fs = Ext4::open(device);
        let msg = format!(
            "[fs-ext4] EXT4 mounted: block_size={} blocks={}\n",
            fs.super_block.block_size(),
            fs.super_block.blocks_count()
        );
        debug_log(&msg);
        bind_alias(port_handle, "/persist");
        debug_log("[fs-ext4] Strate ready, waiting for requests...\n");

        // Create strate and start serving
        let mut strate = Ext4Strate::new(fs);
        strate.serve(port_handle);
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    strat9_syscall::call::handle_panic("fs-ext4", info)
}
