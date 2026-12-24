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

//! In-kernel RAM filesystem : mounts on `/` to provide a writable root.
//!
//! ## Design
//!
//! A single `SpinLock<RamState>` protects all state.  The lock is held only
//! for the duration of each scheme call (no blocking I/O inside), so lock
//! contention is negligible.
//!
//! Inodes are stored in a flat `BTreeMap<u64, RamInode>` keyed by inode number.
//! Directories hold a `BTreeMap<String, u64>` of `(name => ino)` children.
//! Files hold their content in a heap-allocated `Vec<u8>`.
//!
//! Inode 1 is always the root directory (`/`).
//!
//! ## Path convention
//!
//! `path` arguments arrive **relative to the mount point** (i.e. the leading
//! `/` has already been stripped by the mount table resolver).  An empty
//! string therefore means the root directory.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    process::current_task_clone,
    sync::SpinLock,
    syscall::error::SyscallError,
    vfs::scheme::{
        DirEntry, FileFlags, FileStat, OpenFlags, OpenResult, Scheme, DEV_RAMFS, DT_DIR, DT_LNK,
        DT_REG,
    },
};

// ========== Inode numbering ==========

const INO_ROOT: u64 = 1;
const INO_FIRST: u64 = 2;

/// Hard cap for a single RAM file. `write`/`truncate` lengths come from
/// userspace (lseek + write), so without a cap a task could exhaust the
/// kernel heap. 1 GiB is far above any legitimate in-memory use.
const MAX_FILE_SIZE: u64 = 1 << 30;

/// Total bytes of file/symlink payload allowed across the whole ramfs.
/// Bounds aggregate memory use (many files or many `/tmp` files) instead of
/// only checking each file independently.
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

/// Hard cap on inode count (metadata memory bound against empty-file floods).
const MAX_INODES: usize = 8192;

// ========== Inode types ==============================

enum RamKind {
    File { data: Vec<u8> },
    Dir { children: BTreeMap<String, u64> },
    Symlink { target: String },
}

struct RamInode {
    #[allow(dead_code)]
    ino: u64,
    kind: RamKind,
    /// Unix permission bits including file-type high bits (e.g. `0o100_644`).
    mode: u32,
    uid: u32,
    gid: u32,
    atime_ns: u64,
    mtime_ns: u64,
    ctime_ns: u64,
    rdev: u64,
}

impl RamInode {
    /// Returns whether dir.
    fn is_dir(&self) -> bool {
        matches!(self.kind, RamKind::Dir { .. })
    }

    /// Performs the byte size operation.
    fn byte_size(&self) -> u64 {
        match &self.kind {
            RamKind::File { data } => data.len() as u64,
            RamKind::Dir { .. } => 0,
            RamKind::Symlink { target } => target.len() as u64,
        }
    }
}

// ========== Filesystem state ==========

struct RamState {
    inodes: BTreeMap<u64, RamInode>,
    /// Accounted file data and symlink target bytes.
    data_bytes: u64,
}

impl RamState {
    /// Payload bytes counted against `MAX_TOTAL_BYTES`.
    fn accounted_bytes(inode: &RamInode) -> u64 {
        match &inode.kind {
            RamKind::File { data } => data.len() as u64,
            RamKind::Symlink { target } => target.len() as u64,
            RamKind::Dir { .. } => 0,
        }
    }

    /// Reserve `bytes` of the global payload budget.
    fn charge(&mut self, bytes: u64) -> Result<(), SyscallError> {
        if bytes == 0 {
            return Ok(());
        }
        let next = self
            .data_bytes
            .checked_add(bytes)
            .ok_or(SyscallError::OutOfMemory)?;
        if next > MAX_TOTAL_BYTES {
            return Err(SyscallError::OutOfMemory);
        }
        self.data_bytes = next;
        Ok(())
    }

    /// Return `bytes` to the global payload budget.
    fn release(&mut self, bytes: u64) {
        self.data_bytes = self.data_bytes.saturating_sub(bytes);
    }

    /// Reject metadata growth past the inode cap.
    fn ensure_inode_capacity(&self, adding: usize) -> Result<(), SyscallError> {
        if self.inodes.len().saturating_add(adding) > MAX_INODES {
            return Err(SyscallError::OutOfMemory);
        }
        Ok(())
    }

    /// Remove an inode from the table and release its accounted bytes.
    fn remove_inode(&mut self, ino: u64) -> Option<RamInode> {
        let removed = self.inodes.remove(&ino)?;
        let bytes = Self::accounted_bytes(&removed);
        self.release(bytes);
        Some(removed)
    }
    /// Performs the now ns operation.
    fn now_ns() -> u64 {
        crate::syscall::time::realtime_ns()
    }

    /// Performs the current ids operation.
    fn current_ids() -> (u32, u32) {
        if let Some(task) = current_task_clone() {
            (
                task.uid.load(Ordering::Relaxed),
                task.gid.load(Ordering::Relaxed),
            )
        } else {
            (0, 0)
        }
    }

    /// Umask of the calling task (0 in kernel context).
    fn current_umask() -> u32 {
        current_task_clone()
            .map(|task| task.process.umask.load(Ordering::Relaxed))
            .unwrap_or(0)
            & 0o777
    }

    /// Access bits (4=r, 2=w, 1=x) an open must hold for `flags`.
    fn required_access(flags: OpenFlags) -> u32 {
        let mut want = 0;
        if flags.contains(OpenFlags::READ) {
            want |= 4;
        }
        if flags.contains(OpenFlags::WRITE)
            || flags.contains(OpenFlags::APPEND)
            || flags.contains(OpenFlags::TRUNCATE)
        {
            want |= 2;
        }
        want
    }

    /// POSIX permission check: `want` is a mask of 4 (r), 2 (w), 1 (x).
    ///
    /// Root bypasses the check, as in Unix. This is the only place that
    /// decides whether a task may use an inode.
    fn check_access(inode: &RamInode, want: u32) -> bool {
        let (uid, gid) = Self::current_ids();
        Self::check_access_as(inode, want, uid, gid)
    }

    /// `check_access` with explicit caller credentials.
    fn check_access_as(inode: &RamInode, want: u32, uid: u32, gid: u32) -> bool {
        if want == 0 {
            return true;
        }
        if uid == 0 {
            return true;
        }
        let shift = if uid == inode.uid {
            6
        } else if gid == inode.gid {
            3
        } else {
            0
        };
        (inode.mode >> shift) & want == want
    }

    /// Ensure `want` on `ino`, or fail with EACCES/ENOENT.
    fn require(&self, ino: u64, want: u32) -> Result<(), SyscallError> {
        let inode = self.inodes.get(&ino).ok_or(SyscallError::NotFound)?;
        if Self::check_access(inode, want) {
            Ok(())
        } else {
            Err(SyscallError::PermissionDenied)
        }
    }

    /// True when the caller owns `inode` (or is root).
    fn owns(inode: &RamInode) -> bool {
        let (uid, _) = Self::current_ids();
        uid == 0 || uid == inode.uid
    }

    /// Sticky-bit rule for removing/renaming inside `parent`.
    fn sticky_allows(parent: &RamInode, target: &RamInode) -> bool {
        if parent.mode & 0o1000 == 0 {
            return true;
        }
        let (uid, _) = Self::current_ids();
        uid == 0 || uid == parent.uid || uid == target.uid
    }

    /// Creates a new instance.
    fn new() -> Self {
        let mut inodes = BTreeMap::new();
        let now = Self::now_ns();
        inodes.insert(
            INO_ROOT,
            RamInode {
                ino: INO_ROOT,
                kind: RamKind::Dir {
                    children: BTreeMap::new(),
                },
                mode: 0o040_755, // drwxr-xr-x
                uid: 0,
                gid: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
        );
        RamState {
            inodes,
            data_bytes: 0,
        }
    }

    /// Resolve a relative path to its inode number.
    ///
    /// An empty (or all-slash) `path` resolves to the root directory.
    fn lookup(&self, path: &str) -> Option<u64> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            return Some(INO_ROOT);
        }
        let mut cur = INO_ROOT;
        let (uid, gid) = Self::current_ids();
        for part in path.split('/') {
            if part.is_empty() {
                continue;
            }
            let inode = self.inodes.get(&cur)?;
            match &inode.kind {
                RamKind::Dir { children } => {
                    // Search permission is required on every directory
                    // component, not only on the final inode.
                    if !Self::check_access_as(inode, 1, uid, gid) {
                        return None;
                    }
                    cur = *children.get(part)?;
                }
                _ => return None,
            }
        }
        Some(cur)
    }

    /// Return `(parent_ino, final_component)` for a path.
    ///
    /// Returns `NotFound` if the parent does not exist and `NotADirectory`
    /// if the final parent component is not a directory.
    fn lookup_parent<'a>(&self, path: &'a str) -> Result<(u64, &'a str), SyscallError> {
        let path = path.trim_matches('/');
        let (parent_path, name) = match path.rfind('/') {
            Some(pos) => (&path[..pos], &path[pos + 1..]),
            None => ("", path),
        };
        let parent_ino = self.lookup(parent_path).ok_or(SyscallError::NotFound)?;
        let parent = self
            .inodes
            .get(&parent_ino)
            .ok_or(SyscallError::NotFound)?;
        if !parent.is_dir() {
            return Err(SyscallError::NotADirectory);
        }
        Ok((parent_ino, name))
    }

    /// Returns whether any name ref is available.
    fn has_any_name_ref(&self, ino: u64) -> bool {
        self.inodes.values().any(|inode| {
            if let RamKind::Dir { children } = &inode.kind {
                children.values().any(|&child| child == ino)
            } else {
                false
            }
        })
    }

    /// Build the `FileStat` of an inode (no permission check).
    fn stat_inode(&self, ino: u64) -> Result<FileStat, SyscallError> {
        let inode = self.inodes.get(&ino).ok_or(SyscallError::BadHandle)?;
        let (st_mode, st_size, st_nlink) = match &inode.kind {
            RamKind::Dir { children } => (inode.mode, 0u64, 2 + children.len() as u32),
            RamKind::File { data } => (inode.mode, data.len() as u64, self.link_count(ino)),
            RamKind::Symlink { target } => (inode.mode, target.len() as u64, self.link_count(ino)),
        };
        Ok(FileStat {
            st_dev: DEV_RAMFS,
            st_ino: ino,
            st_mode,
            st_nlink,
            st_uid: inode.uid,
            st_gid: inode.gid,
            st_rdev: inode.rdev,
            st_size,
            st_blksize: 4096,
            st_blocks: (st_size + 511) / 512,
            st_atime: strat9_abi::data::TimeSpec::from_nanos(inode.atime_ns),
            st_mtime: strat9_abi::data::TimeSpec::from_nanos(inode.mtime_ns),
            st_ctime: strat9_abi::data::TimeSpec::from_nanos(inode.ctime_ns),
            ..FileStat::zeroed()
        })
    }

    /// Performs the link count operation.
    fn link_count(&self, ino: u64) -> u32 {
        let mut count = 0u32;
        for inode in self.inodes.values() {
            if let RamKind::Dir { children } = &inode.kind {
                for &child in children.values() {
                    if child == ino {
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        count
    }

    /// Performs the dir contains ino operation.
    fn dir_contains_ino(&self, ancestor_ino: u64, candidate_ino: u64) -> bool {
        if ancestor_ino == candidate_ino {
            return true;
        }
        let mut stack = Vec::new();
        stack.push(ancestor_ino);
        while let Some(cur) = stack.pop() {
            let Some(inode) = self.inodes.get(&cur) else {
                continue;
            };
            let RamKind::Dir { children } = &inode.kind else {
                continue;
            };
            for &child in children.values() {
                if child == candidate_ino {
                    return true;
                }
                if self
                    .inodes
                    .get(&child)
                    .map(|n| matches!(n.kind, RamKind::Dir { .. }))
                    .unwrap_or(false)
                {
                    stack.push(child);
                }
            }
        }
        false
    }
}

// ========== RamfsScheme ==============================

/// Kernel-resident RAM filesystem implementing the `Scheme` trait.
pub struct RamfsScheme {
    state: SpinLock<RamState>,
    next_ino: AtomicU64,
}

impl RamfsScheme {
    /// Creates a new instance.
    pub fn new() -> Self {
        RamfsScheme {
            state: SpinLock::new(RamState::new()),
            next_ino: AtomicU64::new(INO_FIRST),
        }
    }

    /// Allocates ino.
    fn alloc_ino(&self) -> u64 {
        self.next_ino.fetch_add(1, Ordering::Relaxed)
    }

    /// Ensure that `path` (relative to mount root) exists as a directory.
    ///
    /// Silently succeeds if the directory already exists.
    pub fn ensure_dir(&self, path: &str) {
        let _ = self.create_directory(path.trim_matches('/'), 0o755);
    }

    /// Same as [`ensure_dir`](Self::ensure_dir) with an explicit mode.
    pub fn ensure_dir_mode(&self, path: &str, mode: u32) {
        let _ = self.create_directory(path.trim_matches('/'), mode);
    }

    /// Insert a read-only file into the root.
    ///
    /// Convenience helper used during `vfs::init()` to pre-populate files.
    pub fn insert_file(&self, name: &str, content: &[u8]) {
        let ino = self.alloc_ino();
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let content_len = content.len() as u64;
        st.inodes.insert(
            ino,
            RamInode {
                ino,
                kind: RamKind::File {
                    data: content.to_vec(),
                },
                mode: 0o100_444, // -r--r--r--
                uid: 0,
                gid: 0,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
        );
        st.data_bytes = st.data_bytes.saturating_add(content_len);
        if let Some(root) = st.inodes.get_mut(&INO_ROOT) {
            if let RamKind::Dir { ref mut children } = root.kind {
                children.insert(String::from(name), ino);
                root.mtime_ns = now;
                root.ctime_ns = now;
            }
        }
    }
}

impl Scheme for RamfsScheme {
    //  open ========================================

    /// Performs the open operation.
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let path = path.trim_matches('/');

        if flags.contains(OpenFlags::CREATE) {
            let mut st = self.state.lock();
            let now = RamState::now_ns();

            if let Some(ino) = st.lookup(path) {
                // Entry already exists : succeed (POSIX O_CREAT without O_EXCL).
                if flags.contains(OpenFlags::EXCL) {
                    return Err(SyscallError::AlreadyExists);
                }
                let is_dir = st.inodes.get(&ino).map(|i| i.is_dir()).unwrap_or(false);
                let want = RamState::required_access(flags) | if is_dir { 1 } else { 0 };
                st.require(ino, want)?;
                if flags.contains(OpenFlags::DIRECTORY) && !is_dir {
                    return Err(SyscallError::NotADirectory);
                }
                if is_dir && (want & 2) != 0 {
                    return Err(SyscallError::IsADirectory);
                }
                if is_dir {
                    return Ok(OpenResult {
                        file_id: ino,
                        size: Some(0),
                        flags: FileFlags::DIRECTORY,
                    });
                }
                let truncated = if flags.contains(OpenFlags::TRUNCATE) {
                    let inode = st.inodes.get_mut(&ino).ok_or(SyscallError::IoError)?;
                    let old = match &mut inode.kind {
                        RamKind::File { data } => {
                            let old = data.len() as u64;
                            data.clear();
                            old
                        }
                        _ => return Err(SyscallError::NotADirectory),
                    };
                    inode.mtime_ns = now;
                    inode.ctime_ns = now;
                    old
                } else {
                    0
                };
                if truncated > 0 {
                    st.release(truncated);
                }
                let size = st
                    .inodes
                    .get(&ino)
                    .map(RamInode::byte_size)
                    .unwrap_or(0);
                return Ok(OpenResult {
                    file_id: ino,
                    size: Some(size),
                    flags: FileFlags::empty(),
                });
            }

            // Create the new file.
            let (parent_ino, name) = st.lookup_parent(path)?;
            if name.is_empty() {
                return Err(SyscallError::InvalidArgument);
            }
            st.require(parent_ino, 3)?; // w+x on the parent directory
            st.ensure_inode_capacity(1)?;
            let new_ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
            let (uid, gid) = RamState::current_ids();
            st.inodes.insert(
                new_ino,
                RamInode {
                    ino: new_ino,
                    kind: RamKind::File { data: Vec::new() },
                    mode: 0o100_644 & !RamState::current_umask(),
                    uid,
                    gid,
                    atime_ns: now,
                    mtime_ns: now,
                    ctime_ns: now,
                    rdev: 0,
                },
            );
            if let Some(parent) = st.inodes.get_mut(&parent_ino) {
                if let RamKind::Dir { ref mut children } = parent.kind {
                    children.insert(String::from(name), new_ino);
                    parent.mtime_ns = now;
                    parent.ctime_ns = now;
                }
            }
            return Ok(OpenResult {
                file_id: new_ino,
                size: Some(0),
                flags: FileFlags::empty(),
            });
        }

        // Normal open (no O_CREAT).
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        // No atime update here: `stat`/`ls -l` open the path too, and merely
        // looking at a file must not change its access time.
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;
        let is_dir = st.inodes.get(&ino).map(|i| i.is_dir()).unwrap_or(false);
        let want = RamState::required_access(flags) | if is_dir { 1 } else { 0 };
        st.require(ino, want)?;
        if flags.contains(OpenFlags::DIRECTORY) && !is_dir {
            return Err(SyscallError::NotADirectory);
        }
        if is_dir && (want & 2) != 0 {
            return Err(SyscallError::IsADirectory);
        }
        if is_dir {
            return Ok(OpenResult {
                file_id: ino,
                size: Some(0),
                flags: FileFlags::DIRECTORY,
            });
        }
        if flags.contains(OpenFlags::TRUNCATE) {
            let old = {
                let inode = st.inodes.get_mut(&ino).ok_or(SyscallError::IoError)?;
                let old = match &mut inode.kind {
                    RamKind::File { data } => {
                        let old = data.len() as u64;
                        data.clear();
                        old
                    }
                    _ => return Err(SyscallError::NotADirectory),
                };
                inode.mtime_ns = now;
                inode.ctime_ns = now;
                old
            };
            if old > 0 {
                st.release(old);
            }
        }
        let size = st
            .inodes
            .get(&ino)
            .map(RamInode::byte_size)
            .unwrap_or(0);
        Ok(OpenResult {
            file_id: ino,
            size: Some(size),
            flags: FileFlags::empty(),
        })
    }

    //  read ========================================

    /// Performs the read operation.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let inode = st.inodes.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
        match &inode.kind {
            RamKind::File { data } => {
                let Ok(start) = usize::try_from(offset) else {
                    inode.atime_ns = now;
                    return Ok(0);
                };
                if start >= data.len() {
                    inode.atime_ns = now;
                    return Ok(0);
                }
                let n = (data.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&data[start..start + n]);
                inode.atime_ns = now;
                Ok(n)
            }
            RamKind::Dir { .. } | RamKind::Symlink { .. } => Err(SyscallError::InvalidArgument),
        }
    }

    //  write ========================================

    /// Performs the write operation.
    fn write(&self, file_id: u64, offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        let mut st = self.state.lock();
        let now = RamState::now_ns();

        let start = usize::try_from(offset).map_err(|_| SyscallError::InvalidArgument)?;
        let end = start
            .checked_add(buf.len())
            .ok_or(SyscallError::InvalidArgument)?;
        if end as u64 > MAX_FILE_SIZE {
            return Err(SyscallError::OutOfMemory);
        }

        let growth = {
            let inode = st.inodes.get(&file_id).ok_or(SyscallError::BadHandle)?;
            match &inode.kind {
                RamKind::File { data } => {
                    let growth = end.saturating_sub(data.len()) as u64;
                    if growth > 0 {
                        let next = st
                            .data_bytes
                            .checked_add(growth)
                            .ok_or(SyscallError::OutOfMemory)?;
                        if next > MAX_TOTAL_BYTES {
                            return Err(SyscallError::OutOfMemory);
                        }
                    }
                    growth
                }
                _ => return Err(SyscallError::InvalidArgument),
            }
        };

        let mut reserve_failed = false;
        {
            let inode = st.inodes.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
            match &mut inode.kind {
                RamKind::File { ref mut data } => {
                    if end > data.len() {
                        if data.try_reserve(end - data.len()).is_err() {
                            reserve_failed = true;
                        } else {
                            data.resize(end, 0);
                        }
                    }
                    if !reserve_failed {
                        data[start..end].copy_from_slice(buf);
                        inode.mtime_ns = now;
                        inode.ctime_ns = now;
                    }
                }
                _ => return Err(SyscallError::InvalidArgument),
            }
        }
        if reserve_failed {
            return Err(SyscallError::OutOfMemory);
        }
        st.data_bytes = st.data_bytes.saturating_add(growth);
        Ok(buf.len())
    }

    //  close ========================================

    /// Performs the close operation.
    fn close(&self, _file_id: u64) -> Result<(), SyscallError> {
        Ok(()) // stateless : nothing to clean up
    }

    //  size ========================================

    /// Performs the size operation.
    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let st = self.state.lock();
        let inode = st.inodes.get(&file_id).ok_or(SyscallError::BadHandle)?;
        Ok(inode.byte_size())
    }

    //  truncate ==============================

    /// Performs the truncate operation.
    fn truncate(&self, file_id: u64, new_size: u64) -> Result<(), SyscallError> {
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        if new_size > MAX_FILE_SIZE {
            return Err(SyscallError::OutOfMemory);
        }
        let new_size = usize::try_from(new_size).map_err(|_| SyscallError::OutOfMemory)?;
        let old_len = match &st.inodes.get(&file_id).ok_or(SyscallError::BadHandle)?.kind {
            RamKind::File { data } => data.len(),
            RamKind::Dir { .. } | RamKind::Symlink { .. } => {
                return Err(SyscallError::InvalidArgument)
            }
        };

        if new_size > old_len {
            let growth = (new_size - old_len) as u64;
            let next = st
                .data_bytes
                .checked_add(growth)
                .ok_or(SyscallError::OutOfMemory)?;
            if next > MAX_TOTAL_BYTES {
                return Err(SyscallError::OutOfMemory);
            }
            let mut reserve_failed = false;
            {
                let inode = st.inodes.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
                if let RamKind::File { ref mut data } = inode.kind {
                    if data.try_reserve(new_size - old_len).is_err() {
                        reserve_failed = true;
                    } else {
                        data.resize(new_size, 0);
                        inode.mtime_ns = now;
                        inode.ctime_ns = now;
                    }
                }
            }
            if reserve_failed {
                return Err(SyscallError::OutOfMemory);
            }
            st.data_bytes = next;
        } else {
            let freed = (old_len - new_size) as u64;
            {
                let inode = st.inodes.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
                if let RamKind::File { ref mut data } = inode.kind {
                    data.resize(new_size, 0);
                    inode.mtime_ns = now;
                    inode.ctime_ns = now;
                }
            }
            if freed > 0 {
                st.release(freed);
            }
        }
        Ok(())
    }

    //  create_file ====================

    /// Creates file.
    fn create_file(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        let path = path.trim_matches('/');
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let (uid, gid) = RamState::current_ids();

        if st.lookup(path).is_some() {
            return Err(SyscallError::AlreadyExists);
        }

        let (parent_ino, name) = st.lookup_parent(path)?;
        if name.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }
        st.require(parent_ino, 3)?; // w+x on the parent directory
        st.ensure_inode_capacity(1)?;

        let new_ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        // Ensure the mode has the regular-file type bits set.
        let file_mode = (mode & 0o7777) | 0o100_000;
        st.inodes.insert(
            new_ino,
            RamInode {
                ino: new_ino,
                kind: RamKind::File { data: Vec::new() },
                mode: file_mode,
                uid,
                gid,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.insert(String::from(name), new_ino);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }

        Ok(OpenResult {
            file_id: new_ino,
            size: Some(0),
            flags: FileFlags::empty(),
        })
    }

    //  create_directory ==========================================================================================================================================================================

    /// Creates directory.
    fn create_directory(&self, path: &str, mode: u32) -> Result<OpenResult, SyscallError> {
        let path = path.trim_matches('/');
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let (uid, gid) = RamState::current_ids();

        // Existing directories report EEXIST (init helpers ignore the error
        // via `ensure_dir`).
        if let Some(ino) = st.lookup(path) {
            let inode = st.inodes.get(&ino).ok_or(SyscallError::IoError)?;
            if inode.is_dir() {
                return Err(SyscallError::AlreadyExists);
            }
            return Err(SyscallError::AlreadyExists);
        }

        let (parent_ino, name) = st.lookup_parent(path)?;
        if name.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }
        st.require(parent_ino, 3)?; // w+x on the parent directory
        st.ensure_inode_capacity(1)?;

        let new_ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        let dir_mode = (mode & 0o7777) | 0o040_000;
        st.inodes.insert(
            new_ino,
            RamInode {
                ino: new_ino,
                kind: RamKind::Dir {
                    children: BTreeMap::new(),
                },
                mode: dir_mode,
                uid,
                gid,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.insert(String::from(name), new_ino);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }

        Ok(OpenResult {
            file_id: new_ino,
            size: Some(0),
            flags: FileFlags::DIRECTORY,
        })
    }

    //  unlink ==============================

    /// Performs the unlink operation.
    fn unlink(&self, path: &str) -> Result<(), SyscallError> {
        let path = path.trim_matches('/');
        if path.is_empty() {
            return Err(SyscallError::PermissionDenied); // cannot remove root
        }

        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;

        // Refuse to remove a non-empty directory.
        if let Some(inode) = st.inodes.get(&ino) {
            if let RamKind::Dir { children } = &inode.kind {
                if !children.is_empty() {
                    return Err(SyscallError::NotEmpty);
                }
            }
        }

        let (parent_ino, name) = st.lookup_parent(path)?;
        {
            let parent = st.inodes.get(&parent_ino).ok_or(SyscallError::NotFound)?;
            let target = st.inodes.get(&ino).ok_or(SyscallError::NotFound)?;
            if !RamState::check_access(parent, 3) || !RamState::sticky_allows(parent, target) {
                return Err(SyscallError::PermissionDenied);
            }
        }
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.remove(name);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }
        if st
            .inodes
            .get(&ino)
            .map(|inode| inode.is_dir())
            .unwrap_or(false)
            || !st.has_any_name_ref(ino)
        {
            st.remove_inode(ino);
        }

        Ok(())
    }

    //  stat ========================================

    /// Performs the stat operation.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        self.state.lock().stat_inode(file_id)
    }

    /// Stat a path without requiring read permission on it (POSIX: stat
    /// needs search permission on the parents, not read on the file).
    fn stat_by_path(&self, path: &str) -> Result<FileStat, SyscallError> {
        let path = path.trim_matches('/');
        let st = self.state.lock();
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;
        st.stat_inode(ino)
    }

    //  readdir ==============================

    /// Performs the readdir operation.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let children_snapshot: Vec<(String, u64)> = {
            let inode = st.inodes.get(&file_id).ok_or(SyscallError::BadHandle)?;
            match &inode.kind {
                RamKind::Dir { children } => children
                    .iter()
                    .map(|(name, &child_ino)| (name.clone(), child_ino))
                    .collect(),
                RamKind::File { .. } | RamKind::Symlink { .. } => {
                    return Err(SyscallError::InvalidArgument)
                }
            }
        };

        let mut entries = Vec::with_capacity(children_snapshot.len());
        for (name, child_ino) in children_snapshot {
            let file_type = match st.inodes.get(&child_ino).map(|c| &c.kind) {
                Some(RamKind::Dir { .. }) => DT_DIR,
                Some(RamKind::Symlink { .. }) => DT_LNK,
                _ => DT_REG,
            };
            entries.push(DirEntry {
                ino: child_ino,
                file_type,
                name,
            });
        }

        if let Some(inode) = st.inodes.get_mut(&file_id) {
            inode.atime_ns = now;
        }
        Ok(entries)
    }

    //  rename ==============================

    /// Performs the rename operation.
    fn rename(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        let old_path = old_path.trim_matches('/');
        let new_path = new_path.trim_matches('/');
        if old_path.is_empty() || new_path.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }

        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(old_path).ok_or(SyscallError::NotFound)?;

        let (old_parent, old_name) = st.lookup_parent(old_path)?;
        let old_name = String::from(old_name);

        let (new_parent, new_name) = st.lookup_parent(new_path)?;
        let new_name = String::from(new_name);
        if st
            .inodes
            .get(&ino)
            .map(|n| n.is_dir() && st.dir_contains_ino(ino, new_parent))
            .unwrap_or(false)
        {
            return Err(SyscallError::InvalidArgument);
        }
        let existing = st.lookup(new_path);

        {
            let old_dir = st.inodes.get(&old_parent).ok_or(SyscallError::NotFound)?;
            let new_dir = st.inodes.get(&new_parent).ok_or(SyscallError::NotFound)?;
            let moved = st.inodes.get(&ino).ok_or(SyscallError::NotFound)?;
            if !RamState::check_access(old_dir, 3)
                || !RamState::check_access(new_dir, 3)
                || !RamState::sticky_allows(old_dir, moved)
            {
                return Err(SyscallError::PermissionDenied);
            }
            if let Some(target) = existing.and_then(|e| st.inodes.get(&e)) {
                if !RamState::sticky_allows(new_dir, target) {
                    return Err(SyscallError::PermissionDenied);
                }
            }
        }

        if let Some(existing) = existing {
            if existing == ino {
                return Ok(());
            }
            let src_is_dir = st.inodes.get(&ino).map(|n| n.is_dir()).unwrap_or(false);
            let dst_is_dir = st
                .inodes
                .get(&existing)
                .map(|n| n.is_dir())
                .unwrap_or(false);
            if src_is_dir != dst_is_dir {
                return Err(if dst_is_dir {
                    SyscallError::IsADirectory
                } else {
                    SyscallError::NotADirectory
                });
            }
            if let Some(inode) = st.inodes.get(&existing) {
                if let RamKind::Dir { children } = &inode.kind {
                    if !children.is_empty() {
                        return Err(SyscallError::NotSupported);
                    }
                }
            }
        }

        if let Some(parent) = st.inodes.get_mut(&old_parent) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.remove(&old_name);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }
        if let Some(parent) = st.inodes.get_mut(&new_parent) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.insert(new_name, ino);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }
        if let Some(inode) = st.inodes.get_mut(&ino) {
            inode.ctime_ns = now;
        }
        if let Some(existing) = existing {
            if !st.has_any_name_ref(existing) {
                st.remove_inode(existing);
            }
        }
        Ok(())
    }

    //  chmod ==============================

    /// Performs the chmod operation.
    fn chmod(&self, path: &str, mode: u32) -> Result<(), SyscallError> {
        let path = path.trim_matches('/');
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;
        {
            let inode = st.inodes.get(&ino).ok_or(SyscallError::NotFound)?;
            if !RamState::owns(inode) {
                return Err(SyscallError::PermissionDenied);
            }
        }
        let inode = st.inodes.get_mut(&ino).ok_or(SyscallError::NotFound)?;
        let type_bits = inode.mode & 0o170_000;
        inode.mode = type_bits | (mode & 0o7777);
        inode.ctime_ns = now;
        Ok(())
    }

    //  utimens =============================

    /// Sets atime/mtime (`UTIME_NOW` / `UTIME_OMIT` honoured); ctime = now.
    fn utimens(
        &self,
        path: &str,
        atime: strat9_abi::data::TimeSpec,
        mtime: strat9_abi::data::TimeSpec,
    ) -> Result<(), SyscallError> {
        use strat9_abi::ipc_payload::{UTIME_NOW, UTIME_OMIT};
        let path = path.trim_matches('/');
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;
        {
            let inode = st.inodes.get(&ino).ok_or(SyscallError::NotFound)?;
            if !RamState::owns(inode) {
                return Err(SyscallError::PermissionDenied);
            }
        }
        let inode = st.inodes.get_mut(&ino).ok_or(SyscallError::NotFound)?;
        let resolve = |t: strat9_abi::data::TimeSpec, current: u64| -> u64 {
            match t.tv_nsec {
                n if n == UTIME_NOW as i64 => now,
                n if n == UTIME_OMIT as i64 => current,
                n => (t.tv_sec.max(0) as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(n.max(0) as u64),
            }
        };
        inode.atime_ns = resolve(atime, inode.atime_ns);
        inode.mtime_ns = resolve(mtime, inode.mtime_ns);
        inode.ctime_ns = now;
        Ok(())
    }

    //  fchmod ==============================

    /// Performs the fchmod operation.
    fn fchmod(&self, file_id: u64, mode: u32) -> Result<(), SyscallError> {
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let inode = st.inodes.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
        if !RamState::owns(inode) {
            return Err(SyscallError::PermissionDenied);
        }
        let type_bits = inode.mode & 0o170_000;
        inode.mode = type_bits | (mode & 0o7777);
        inode.ctime_ns = now;
        Ok(())
    }

    //  link ========================================

    /// Performs the link operation.
    fn link(&self, old_path: &str, new_path: &str) -> Result<(), SyscallError> {
        let old_path = old_path.trim_matches('/');
        let new_path = new_path.trim_matches('/');

        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(old_path).ok_or(SyscallError::NotFound)?;

        if st.inodes.get(&ino).map(|i| i.is_dir()).unwrap_or(false) {
            return Err(SyscallError::PermissionDenied);
        }
        if st.lookup(new_path).is_some() {
            return Err(SyscallError::AlreadyExists);
        }

        let (parent_ino, name) = st.lookup_parent(new_path)?;
        st.require(parent_ino, 3)?;
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.insert(String::from(name), ino);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }
        if let Some(inode) = st.inodes.get_mut(&ino) {
            inode.ctime_ns = now;
        }
        Ok(())
    }

    //  symlink ==============================

    /// Performs the symlink operation.
    fn symlink(&self, target: &str, link_path: &str) -> Result<(), SyscallError> {
        let link_path = link_path.trim_matches('/');
        if link_path.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }

        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let (uid, gid) = RamState::current_ids();
        if st.lookup(link_path).is_some() {
            return Err(SyscallError::AlreadyExists);
        }

        let (parent_ino, name) = st.lookup_parent(link_path)?;
        st.require(parent_ino, 3)?;
        st.ensure_inode_capacity(1)?;
        st.charge(target.len() as u64)?;
        let new_ino = self.next_ino.fetch_add(1, Ordering::Relaxed);
        st.inodes.insert(
            new_ino,
            RamInode {
                ino: new_ino,
                kind: RamKind::Symlink {
                    target: String::from(target),
                },
                mode: 0o120_777,
                uid,
                gid,
                atime_ns: now,
                mtime_ns: now,
                ctime_ns: now,
                rdev: 0,
            },
        );
        if let Some(parent) = st.inodes.get_mut(&parent_ino) {
            if let RamKind::Dir { ref mut children } = parent.kind {
                children.insert(String::from(name), new_ino);
                parent.mtime_ns = now;
                parent.ctime_ns = now;
            }
        }
        Ok(())
    }

    //  readlink ====================

    /// Performs the readlink operation.
    fn readlink(&self, path: &str) -> Result<String, SyscallError> {
        let path = path.trim_matches('/');
        let mut st = self.state.lock();
        let now = RamState::now_ns();
        let ino = st.lookup(path).ok_or(SyscallError::NotFound)?;
        let inode = st.inodes.get_mut(&ino).ok_or(SyscallError::NotFound)?;
        match &inode.kind {
            RamKind::Symlink { target } => {
                inode.atime_ns = now;
                Ok(target.clone())
            }
            _ => Err(SyscallError::InvalidArgument),
        }
    }
}
