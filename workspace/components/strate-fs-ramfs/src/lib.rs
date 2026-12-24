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

//! RAM Filesystem implementation for Strat9-OS
//!
//! Stores all file data and directory structure in memory.
//! Compliant with VfsFileSystem trait from strate-fs-abstraction.

#![no_std]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use spin::{Mutex, RwLock};
use strate_fs_abstraction::{
    FsCapabilities, FsError, FsResult, RenameFlags, VfsDirEntry, VfsFileInfo, VfsFileSystem,
    VfsFileType, VfsTimestamp, VfsVolumeInfo,
};

/// Maximum size of a single regular file, in bytes.
///
/// `write` and `set_size` refuse to grow a file past this bound *before*
/// touching the allocator. Without it, an untrusted client could send a
/// `WRITE` with an arbitrary offset, forcing `Vec::resize` to attempt a
/// multi-gigabyte allocation that trips the allocator's OOM handler and
/// kills the whole Silo (heap is only 2 MiB).
pub const MAX_FILE_SIZE: usize = 1024 * 1024; // 1 MiB per file

/// Maximum total bytes of file data across the whole filesystem.
///
/// The server heap is a small pool shared by every client of the Silo. This
/// global budget stops a single client from creating/writing files until the
/// allocator aborts (`exit(12)`). Headroom is reserved for directory
/// metadata, inodes and the session table.
pub const MAX_TOTAL_DATA: u64 = 1536 * 1024; // 1.5 MiB total

/// Maximum number of inodes (files, directories, ...) in one RamFS.
///
/// Keeps metadata (`BTreeMap` nodes, inode structs, open sessions) bounded in
/// the small Silo heap even if a client creates only empty files.
pub const MAX_INODES: usize = 4096;

/// Maximum number of nodes visited by a single tree walk
/// (`directory_contains_inode`, `collect_detached_subtree`). Bounds the work
/// performed per call and makes the walks cycle-proof.
pub const MAX_TRAVERSAL_NODES: usize = 65536;

/// Internal node type for RamFS
enum RamNode {
    File {
        data: Vec<u8>,
        mode: u32,
    },
    Directory {
        entries: BTreeMap<String, u64>, // Maps name to Inode ID
        mode: u32,
    },
}

/// POSIX timestamps of one inode.
#[derive(Clone, Copy)]
struct InodeTimes {
    atime: VfsTimestamp,
    mtime: VfsTimestamp,
    ctime: VfsTimestamp,
    /// Birth time (never changes after creation).
    crtime: VfsTimestamp,
}

struct RamInode {
    node: Mutex<RamNode>,
    open_count: AtomicU32,
    /// Lock order: always `node` first, then `times` (never the reverse).
    times: Mutex<InodeTimes>,
}

impl RamInode {
    /// Creates a new instance; all four timestamps start at `now`.
    fn new(node: RamNode, now: VfsTimestamp) -> Self {
        Self {
            node: Mutex::new(node),
            open_count: AtomicU32::new(0),
            times: Mutex::new(InodeTimes {
                atime: now,
                mtime: now,
                ctime: now,
                crtime: now,
            }),
        }
    }

    /// Stamp the selected timestamps with `now`.
    fn touch(&self, now: VfsTimestamp, atime: bool, mtime: bool, ctime: bool) {
        let mut t = self.times.lock();
        if atime {
            t.atime = now;
        }
        if mtime {
            t.mtime = now;
        }
        if ctime {
            t.ctime = now;
        }
    }
}

/// Source of wall-clock time for inode timestamps.
pub type ClockFn = fn() -> VfsTimestamp;

/// Clock used until the host installs a real one: everything is stamped 0.
fn zero_clock() -> VfsTimestamp {
    VfsTimestamp::new(0, 0)
}

pub struct RamFileSystem {
    inodes: RwLock<BTreeMap<u64, Arc<RamInode>>>,
    next_inode: AtomicU64,
    capabilities: FsCapabilities,
    /// Bytes of file data currently stored across all inodes (budget guard
    /// against exhausting the shared server heap).
    total_data_bytes: AtomicU64,
    /// Wall-clock source for atime/mtime/ctime/birth time.
    clock: ClockFn,
}

impl RamFileSystem {
    /// Creates a new instance with no clock (all timestamps are 0).
    pub fn new() -> Self {
        Self::with_clock(zero_clock)
    }

    /// Creates a filesystem whose inode timestamps come from `clock`.
    pub fn with_clock(clock: ClockFn) -> Self {
        let root = Arc::new(RamInode::new(
            RamNode::Directory {
                entries: BTreeMap::new(),
                mode: 0o040755,
            },
            clock(),
        ));
        let mut inodes = BTreeMap::new();
        inodes.insert(2, root); // Standard root inode is 2

        Self {
            inodes: RwLock::new(inodes),
            next_inode: AtomicU64::new(10), // Start user inodes at 10
            capabilities: FsCapabilities::writable_linux(),
            total_data_bytes: AtomicU64::new(0),
            clock,
        }
    }

    /// Current time according to the installed clock.
    fn now(&self) -> VfsTimestamp {
        (self.clock)()
    }

    /// Reserve `bytes` of the global data budget atomically, so concurrent
    /// writes to different files cannot jointly exceed `MAX_TOTAL_DATA`.
    fn try_charge_data(&self, bytes: u64) -> bool {
        if bytes == 0 {
            return true;
        }
        let mut used = self.total_data_bytes.load(Ordering::Acquire);
        loop {
            let next = match used.checked_add(bytes) {
                Some(next) if next <= MAX_TOTAL_DATA => next,
                _ => return false,
            };
            match self.total_data_bytes.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => used = actual,
            }
        }
    }

    /// Return `bytes` to the global data budget.
    fn release_data(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let mut used = self.total_data_bytes.load(Ordering::Acquire);
        loop {
            let next = used.saturating_sub(bytes);
            match self.total_data_bytes.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => used = actual,
            }
        }
    }

    /// Validates a directory entry name.
    ///
    /// Rejects empty names, `.` and `..` (which must stay virtual), and any
    /// name containing a path separator or NUL so that no entry can shadow
    /// POSIX path semantics.
    fn validate_name(name: &str) -> FsResult<()> {
        if name.is_empty() || name == "." || name == ".." || name.len() > 255 {
            return Err(FsError::InvalidArgument);
        }
        if name.bytes().any(|b| b == b'/' || b == b'\0') {
            return Err(FsError::InvalidArgument);
        }
        Ok(())
    }

    /// Returns node.
    fn get_node(&self, ino: u64) -> FsResult<Arc<RamInode>> {
        self.inodes
            .read()
            .get(&ino)
            .cloned()
            .ok_or(FsError::InodeNotFound)
    }

    /// Implements allocate inode.
    ///
    /// Never reuses inode 0 (reserved) or 2 (root), and never overwrites an
    /// id that is still present in the map, even if `next_inode` ever wraps.
    /// The loop is bounded in practice: with a 2 MiB heap the map can never
    /// hold 2^64 entries.
    fn allocate_inode(&self, node: RamNode) -> FsResult<u64> {
        let inode = Arc::new(RamInode::new(node, self.now()));
        loop {
            let id = self.next_inode.fetch_add(1, Ordering::SeqCst);
            if id == 0 || id == 2 {
                continue;
            }
            let mut map = self.inodes.write();
            if map.len() >= MAX_INODES {
                return Err(FsError::NoSpace);
            }
            if map.contains_key(&id) {
                continue;
            }
            map.insert(id, inode);
            return Ok(id);
        }
    }

    /// Implements lookup child inode.
    fn lookup_child_inode(&self, parent_ino: u64, name: &str) -> FsResult<u64> {
        let parent = self.get_node(parent_ino)?;
        let guard = parent.node.lock();
        match &*guard {
            RamNode::Directory { entries, .. } => {
                entries.get(name).copied().ok_or(FsError::NotFound)
            }
            _ => Err(FsError::NotADirectory),
        }
    }

    /// Internal helper to resolve path to inode (used by IPC server)
    pub fn resolve_path_internal(&self, path: &str) -> FsResult<u64> {
        let mut current_ino = self.root_inode();
        for part in path.split('/').filter(|s| !s.is_empty()) {
            current_ino = self.lookup_child_inode(current_ino, part)?;
        }
        Ok(current_ino)
    }

    /// Converts this value to file mode.
    fn to_file_mode(mode: u32) -> u32 {
        0o100000 | (mode & 0o7777)
    }

    /// Converts this value to dir mode.
    fn to_dir_mode(mode: u32) -> u32 {
        0o040000 | (mode & 0o7777)
    }

    /// Implements register open.
    ///
    /// The inode-map read lock is held across the 0->1 CAS so a concurrent
    /// GC (which removes inodes under the write lock only when the open
    /// counter is 0) cannot collect this inode between our lookup and our
    /// increment: the GC's write lock excludes us until the CAS lands, and
    /// its re-check then sees a non-zero counter.
    pub fn register_open(&self, ino: u64) -> FsResult<()> {
        let guard = self.inodes.read();
        let inode = guard.get(&ino).cloned().ok_or(FsError::InodeNotFound)?;
        let mut current = inode.open_count.load(Ordering::Acquire);
        loop {
            if current == u32::MAX {
                return Err(FsError::TooManyOpenFiles);
            }
            match inode.open_count.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => current = actual,
            }
        }
    }

    /// Implements unregister open.
    pub fn unregister_open(&self, ino: u64) -> FsResult<()> {
        let inode = self.get_node(ino)?;
        let mut current = inode.open_count.load(Ordering::Acquire);
        let removed_last = loop {
            if current == 0 {
                return Err(FsError::InodeNotFound);
            }
            let next = current - 1;
            match inode.open_count.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break next == 0,
                Err(actual) => current = actual,
            }
        };

        if removed_last {
            self.collect_if_detached(ino)?;
        }
        Ok(())
    }

    /// Returns whether open.
    fn is_open(&self, ino: u64) -> bool {
        self.get_node(ino)
            .map(|inode| inode.open_count.load(Ordering::Acquire) > 0)
            .unwrap_or(false)
    }

    /// Implements directory contains inode.
    ///
    /// Iterative walk with a visited set and a node budget: it can never loop
    /// forever even if the tree is ever corrupted into containing a cycle,
    /// and it bounds the work per call.
    fn directory_contains_inode(&self, root_dir_ino: u64, target_ino: u64) -> FsResult<bool> {
        if root_dir_ino == target_ino {
            return Ok(true);
        }

        let mut stack = Vec::new();
        stack.push(root_dir_ino);
        let mut visited = BTreeSet::new();
        let mut nodes_seen = 0usize;

        while let Some(current) = stack.pop() {
            if !visited.insert(current) {
                continue; // cycle guard
            }
            nodes_seen += 1;
            if nodes_seen > MAX_TRAVERSAL_NODES {
                return Err(FsError::ArithmeticOverflow);
            }

            let node = match self.get_node(current) {
                Ok(node) => node,
                Err(_) => continue, // node vanished mid-walk
            };
            let guard = node.node.lock();
            if let RamNode::Directory { entries, .. } = &*guard {
                for &child in entries.values() {
                    if child == target_ino {
                        return Ok(true);
                    }
                    stack.push(child);
                }
            }
        }

        Ok(false)
    }

    /// Implements collect if detached.
    fn collect_if_detached(&self, ino: u64) -> FsResult<()> {
        if ino == self.root_inode() || self.is_open(ino) {
            return Ok(());
        }
        if self.directory_contains_inode(self.root_inode(), ino)? {
            return Ok(());
        }
        self.collect_detached_subtree(ino)
    }

    /// Implements collect detached subtree.
    ///
    /// Iterative (explicit stack) with a visited set and a node budget, so a
    /// legitimately deep tree cannot overflow the stack and a corrupted tree
    /// cannot loop. An inode is only removed under the map's write lock and
    /// only when its open counter is still 0, so a concurrent `register_open`
    /// cannot observe an inode that was just collected. File data freed here
    /// is returned to the global data budget.
    fn collect_detached_subtree(&self, root: u64) -> FsResult<()> {
        let mut stack = Vec::new();
        stack.push(root);
        let mut visited = BTreeSet::new();
        let mut nodes_seen = 0usize;
        let mut freed = 0u64;

        while let Some(ino) = stack.pop() {
            if ino == self.root_inode() {
                continue;
            }
            if !visited.insert(ino) {
                continue; // cycle guard
            }
            nodes_seen += 1;
            if nodes_seen > MAX_TRAVERSAL_NODES {
                // Refuse unbounded work in a single call. The subtree is left
                // in place rather than partially freed; a later pass retries.
                return Err(FsError::ArithmeticOverflow);
            }

            let node = match self.get_node(ino) {
                Ok(node) => node,
                Err(_) => continue, // already collected
            };
            // Anything still open must survive.
            if node.open_count.load(Ordering::Acquire) > 0 {
                continue;
            }

            let mut children = Vec::new();
            let mut data_bytes = 0usize;
            {
                let guard = node.node.lock();
                match &*guard {
                    RamNode::Directory { entries, .. } => {
                        for &child in entries.values() {
                            children.push(child);
                        }
                    }
                    RamNode::File { data, .. } => data_bytes = data.len(),
                }
            }
            for child in children {
                stack.push(child);
            }

            // Re-check the open counter under the write lock before removing.
            let mut map = self.inodes.write();
            if node.open_count.load(Ordering::Acquire) == 0 {
                map.remove(&ino);
                freed += data_bytes as u64;
            }
        }

        if freed > 0 {
            self.release_data(freed);
        }
        Ok(())
    }
}

impl VfsFileSystem for RamFileSystem {
    /// Implements fs type.
    fn fs_type(&self) -> &'static str {
        "ramfs"
    }

    /// Implements capabilities.
    fn capabilities(&self) -> &FsCapabilities {
        &self.capabilities
    }

    /// Implements root inode.
    fn root_inode(&self) -> u64 {
        2
    }

    /// Returns volume info.
    fn get_volume_info(&self) -> FsResult<VfsVolumeInfo> {
        Ok(VfsVolumeInfo {
            fs_type: String::from("ramfs"),
            block_size: 4096,
            ..VfsVolumeInfo::default()
        })
    }

    /// Implements stat.
    fn stat(&self, ino: u64) -> FsResult<VfsFileInfo> {
        let node = self.get_node(ino)?;
        let guard = node.node.lock();
        let mut info = VfsFileInfo::default();
        info.ino = ino;
        match &*guard {
            RamNode::File { data, mode } => {
                info.size = data.len() as u64;
                info.blocks = (info.size + 511) / 512;
                info.file_type = VfsFileType::RegularFile;
                info.mode = *mode;
                info.nlink = 1;
            }
            RamNode::Directory { mode, .. } => {
                info.size = 0;
                info.file_type = VfsFileType::Directory;
                info.mode = *mode;
                info.nlink = 2;
            }
        }
        let t = *node.times.lock();
        info.atime = t.atime;
        info.mtime = t.mtime;
        info.ctime = t.ctime;
        info.crtime = Some(t.crtime);
        Ok(info)
    }

    /// Implements lookup.
    fn lookup(&self, parent_ino: u64, name: &str) -> FsResult<VfsFileInfo> {
        let ino = self.lookup_child_inode(parent_ino, name)?;
        self.stat(ino)
    }

    /// Implements resolve path.
    fn resolve_path(&self, path: &str) -> FsResult<u64> {
        self.resolve_path_internal(path)
    }

    /// Implements read.
    fn read(&self, ino: u64, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let node = self.get_node(ino)?;
        let guard = node.node.lock();
        match &*guard {
            RamNode::File { data, .. } => {
                let start = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
                if offset >= data.len() as u64 {
                    return Ok(0);
                }
                let end = start
                    .checked_add(buf.len())
                    .ok_or(FsError::FileTooLarge)?
                    .min(data.len());
                let count = end - start;
                buf[..count].copy_from_slice(&data[start..end]);
                node.touch(self.now(), true, false, false);
                Ok(count)
            }
            _ => Err(FsError::IsADirectory),
        }
    }

    /// Implements write.
    fn write(&self, ino: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let node = self.get_node(ino)?;
        let mut guard = node.node.lock();
        match &mut *guard {
            RamNode::File {
                data: file_data, ..
            } => {
                let start = usize::try_from(offset).map_err(|_| FsError::InvalidArgument)?;
                let end = start.checked_add(data.len()).ok_or(FsError::FileTooLarge)?;
                // Cap the file size *before* any resize: on a 64-bit target
                // `usize::try_from(offset)` never fails, so an arbitrary
                // offset must not be able to force a giant allocation that
                // aborts the whole Silo.
                if end > MAX_FILE_SIZE {
                    return Err(FsError::FileTooLarge);
                }
                if end > file_data.len() {
                    let growth = end - file_data.len();
                    let growth_bytes = growth as u64;
                    if !self.try_charge_data(growth_bytes) {
                        return Err(FsError::NoSpace);
                    }
                    // `try_reserve` turns allocator failure into a logical
                    // error instead of hitting the OOM handler (exit).
                    if file_data.try_reserve(growth).is_err() {
                        self.release_data(growth_bytes);
                        return Err(FsError::NoSpace);
                    }
                    file_data.resize(end, 0);
                }
                file_data[start..end].copy_from_slice(data);
                node.touch(self.now(), false, true, true);
                Ok(data.len())
            }
            _ => Err(FsError::IsADirectory),
        }
    }

    /// Implements readdir.
    fn readdir(&self, ino: u64) -> FsResult<Vec<VfsDirEntry>> {
        let node = self.get_node(ino)?;
        let guard = node.node.lock();
        match &*guard {
            RamNode::Directory { entries, .. } => {
                let children: Vec<(String, u64)> = entries
                    .iter()
                    .map(|(name, &ino)| (name.clone(), ino))
                    .collect();
                drop(guard);

                let mut result = Vec::new();
                for (name, child_ino) in children {
                    let child_node = self.get_node(child_ino)?;
                    let child_guard = child_node.node.lock();
                    let file_type = match &*child_guard {
                        RamNode::File { .. } => VfsFileType::RegularFile,
                        RamNode::Directory { .. } => VfsFileType::Directory,
                    };
                    result.push(VfsDirEntry {
                        name,
                        ino: child_ino,
                        file_type,
                        offset: 0,
                    });
                }
                node.touch(self.now(), true, false, false);
                Ok(result)
            }
            _ => Err(FsError::NotADirectory),
        }
    }

    /// Implements create file.
    fn create_file(&self, parent_ino: u64, name: &str, mode: u32) -> FsResult<VfsFileInfo> {
        Self::validate_name(name)?;
        let parent = self.get_node(parent_ino)?;
        {
            let guard = parent.node.lock();
            match &*guard {
                RamNode::Directory { entries, .. } => {
                    if entries.contains_key(name) {
                        return Err(FsError::AlreadyExists);
                    }
                }
                _ => return Err(FsError::NotADirectory),
            }
        }

        let new_ino = self.allocate_inode(RamNode::File {
            data: Vec::new(),
            mode: Self::to_file_mode(mode),
        })?;

        let mut guard = parent.node.lock();
        match &mut *guard {
            RamNode::Directory { entries, .. } => {
                if entries.contains_key(name) {
                    self.inodes.write().remove(&new_ino);
                    return Err(FsError::AlreadyExists);
                }
                entries.insert(name.to_string(), new_ino);
                drop(guard);
                parent.touch(self.now(), false, true, true);
                self.stat(new_ino)
            }
            _ => {
                self.inodes.write().remove(&new_ino);
                Err(FsError::NotADirectory)
            }
        }
    }

    /// Implements create directory.
    fn create_directory(&self, parent_ino: u64, name: &str, mode: u32) -> FsResult<VfsFileInfo> {
        Self::validate_name(name)?;
        let parent = self.get_node(parent_ino)?;
        {
            let guard = parent.node.lock();
            match &*guard {
                RamNode::Directory { entries, .. } => {
                    if entries.contains_key(name) {
                        return Err(FsError::AlreadyExists);
                    }
                }
                _ => return Err(FsError::NotADirectory),
            }
        }

        let new_ino = self.allocate_inode(RamNode::Directory {
            entries: BTreeMap::new(),
            mode: Self::to_dir_mode(mode),
        })?;

        let mut guard = parent.node.lock();
        match &mut *guard {
            RamNode::Directory { entries, .. } => {
                if entries.contains_key(name) {
                    self.inodes.write().remove(&new_ino);
                    return Err(FsError::AlreadyExists);
                }
                entries.insert(name.to_string(), new_ino);
                drop(guard);
                parent.touch(self.now(), false, true, true);
                self.stat(new_ino)
            }
            _ => {
                self.inodes.write().remove(&new_ino);
                Err(FsError::NotADirectory)
            }
        }
    }

    /// Implements unlink.
    fn unlink(&self, parent_ino: u64, name: &str, target_ino: u64) -> FsResult<()> {
        let parent = self.get_node(parent_ino)?;
        let child_ino = {
            let guard = parent.node.lock();
            match &*guard {
                RamNode::Directory { entries, .. } => {
                    *entries.get(name).ok_or(FsError::NotFound)?
                }
                _ => return Err(FsError::NotADirectory),
            }
        };

        if child_ino != target_ino {
            return Err(FsError::InvalidArgument);
        }

        let child = self.get_node(child_ino)?;

        // Hold the child's lock while removing from the parent, so the
        // "directory is empty" check and the removal are atomic w.r.t. a
        // concurrent create_file in the same directory. Lock order is always
        // parent -> child; nothing takes child then parent, so no deadlock.
        {
            let mut guard = parent.node.lock();
            let mut child_guard = child.node.lock();
            match &mut *guard {
                RamNode::Directory { entries, .. } => {
                    let current = *entries.get(name).ok_or(FsError::NotFound)?;
                    if current != child_ino {
                        return Err(FsError::InvalidArgument);
                    }
                    if let RamNode::Directory {
                        entries: child_entries,
                        ..
                    } = &mut *child_guard
                    {
                        if !child_entries.is_empty() {
                            return Err(FsError::NotEmpty);
                        }
                    }
                    entries.remove(name);
                }
                _ => return Err(FsError::NotADirectory),
            }
        }
        parent.touch(self.now(), false, true, true);
        self.collect_if_detached(child_ino)?;
        Ok(())
    }

    /// Implements rename.
    fn rename(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        flags: RenameFlags,
    ) -> FsResult<()> {
        if old_parent == new_parent && old_name == new_name {
            return Ok(());
        }
        if flags.exchange {
            return Err(FsError::NotSupported);
        }
        if flags.no_replace && flags.replace_if_exists {
            return Err(FsError::InvalidArgument);
        }
        Self::validate_name(new_name)?;

        let old_parent_node = self.get_node(old_parent)?;
        let moved_ino = {
            let guard = old_parent_node.node.lock();
            match &*guard {
                RamNode::Directory { entries, .. } => {
                    *entries.get(old_name).ok_or(FsError::NotFound)?
                }
                _ => return Err(FsError::NotADirectory),
            }
        };

        let moved_is_dir = {
            let moved_node = self.get_node(moved_ino)?;
            let moved_guard = moved_node.node.lock();
            matches!(&*moved_guard, RamNode::Directory { .. })
        };
        if moved_is_dir && self.directory_contains_inode(moved_ino, new_parent)? {
            return Err(FsError::InvalidArgument);
        }

        let new_parent_node = self.get_node(new_parent)?;
        let mut new_guard = new_parent_node.node.lock();
        let replaced_ino = match &mut *new_guard {
            RamNode::Directory { entries, .. } => {
                if let Some(&existing) = entries.get(new_name) {
                    if flags.no_replace {
                        return Err(FsError::AlreadyExists);
                    }
                    if !flags.replace_if_exists && existing != moved_ino {
                        return Err(FsError::AlreadyExists);
                    }
                    Some(existing)
                } else {
                    None
                }
            }
            _ => return Err(FsError::NotADirectory),
        };
        drop(new_guard);

        if let Some(existing_ino) = replaced_ino {
            let existing_node = self.get_node(existing_ino)?;
            let existing_guard = existing_node.node.lock();
            let dst_is_dir = matches!(&*existing_guard, RamNode::Directory { .. });
            if moved_is_dir != dst_is_dir {
                return Err(if dst_is_dir {
                    FsError::IsADirectory
                } else {
                    FsError::NotADirectory
                });
            }
            if let RamNode::Directory {
                entries: child_entries,
                ..
            } = &*existing_guard
            {
                if !child_entries.is_empty() {
                    return Err(FsError::NotEmpty);
                }
            }
        }

        // Re-check the anti-cycle condition immediately before mutating the
        // old entry so a failed check cannot remove the source first. The
        // moved node lock is dropped before directory_contains_inode (which
        // locks nodes itself) to avoid self-deadlocking on a directory.
        if moved_is_dir && self.directory_contains_inode(moved_ino, new_parent)? {
            return Err(FsError::InvalidArgument);
        }

        {
            let mut guard = old_parent_node.node.lock();
            match &mut *guard {
                RamNode::Directory { entries, .. } => {
                    let current = *entries.get(old_name).ok_or(FsError::NotFound)?;
                    if current != moved_ino {
                        return Err(FsError::InvalidArgument);
                    }
                    entries.remove(old_name);
                }
                _ => return Err(FsError::NotADirectory),
            }
        }

        let mut guard = new_parent_node.node.lock();
        match &mut *guard {
            RamNode::Directory { entries, .. } => {
                let mut replaced_for_gc: Option<u64> = None;
                if let Some(existing_ino) = entries.insert(new_name.to_string(), moved_ino) {
                    if existing_ino != moved_ino {
                        replaced_for_gc = Some(existing_ino);
                    }
                }
                drop(guard);
                let now = self.now();
                old_parent_node.touch(now, false, true, true);
                new_parent_node.touch(now, false, true, true);
                if let Ok(moved) = self.get_node(moved_ino) {
                    moved.touch(now, false, false, true);
                }
                if let Some(existing_ino) = replaced_for_gc {
                    self.collect_if_detached(existing_ino)?;
                }
                Ok(())
            }
            _ => Err(FsError::NotADirectory),
        }
    }

    /// Sets size.
    fn set_size(&self, ino: u64, size: u64) -> FsResult<()> {
        let node = self.get_node(ino)?;
        let mut guard = node.node.lock();
        match &mut *guard {
            RamNode::File { data, .. } => {
                if size > MAX_FILE_SIZE as u64 {
                    return Err(FsError::FileTooLarge);
                }
                let new_size = usize::try_from(size).map_err(|_| FsError::FileTooLarge)?;
                let old_len = data.len();
                if new_size > old_len {
                    let growth = new_size - old_len;
                    let growth_bytes = growth as u64;
                    if !self.try_charge_data(growth_bytes) {
                        return Err(FsError::NoSpace);
                    }
                    if data.try_reserve(growth).is_err() {
                        self.release_data(growth_bytes);
                        return Err(FsError::NoSpace);
                    }
                    data.resize(new_size, 0);
                } else {
                    // Shrinking returns bytes to the shared budget.
                    data.resize(new_size, 0);
                    let freed = (old_len - new_size) as u64;
                    self.release_data(freed);
                }
                node.touch(self.now(), false, true, true);
                Ok(())
            }
            _ => Err(FsError::IsADirectory),
        }
    }

    /// Sets times.
    fn set_times(
        &self,
        ino: u64,
        atime: Option<VfsTimestamp>,
        mtime: Option<VfsTimestamp>,
    ) -> FsResult<()> {
        let node = self.get_node(ino)?;
        let now = self.now();
        let mut t = node.times.lock();
        if let Some(a) = atime {
            t.atime = a;
        }
        if let Some(m) = mtime {
            t.mtime = m;
        }
        // Changing timestamps is itself an inode change.
        t.ctime = now;
        Ok(())
    }

    /// Changes the permission bits, preserving the file-type bits.
    fn set_mode(&self, ino: u64, mode: u32) -> FsResult<()> {
        let node = self.get_node(ino)?;
        let mut guard = node.node.lock();
        let slot = match &mut *guard {
            RamNode::File { mode, .. } => mode,
            RamNode::Directory { mode, .. } => mode,
        };
        *slot = (*slot & !0o7777) | (mode & 0o7777);
        node.touch(self.now(), false, false, true);
        Ok(())
    }

    /// Implements readlink.
    fn readlink(&self, _ino: u64) -> FsResult<String> {
        Err(FsError::NotSupported)
    }

    /// Implements invalidate inode.
    fn invalidate_inode(&self, _ino: u64) {}
    /// Implements invalidate all caches.
    fn invalidate_all_caches(&self) {}
}

/// Implements split path.
pub fn split_path(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('/');
    if let Some(idx) = path.rfind('/') {
        if idx == 0 {
            ("/", &path[1..])
        } else {
            (&path[..idx], &path[idx + 1..])
        }
    } else {
        ("/", path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs_with_file() -> (RamFileSystem, u64) {
        let fs = RamFileSystem::new();
        let root = fs.root_inode();
        let info = fs.create_file(root, "a.txt", 0o644).unwrap();
        (fs, info.ino)
    }

    #[test]
    fn stat_reports_links_and_blocks() {
        let (fs, ino) = fs_with_file();
        fs.write(ino, 0, &[7u8; 700]).unwrap();
        let st = fs.stat(ino).unwrap();
        assert_eq!(st.size, 700);
        assert_eq!(st.blocks, 2);
        assert_eq!(st.nlink, 1);
        assert_eq!(fs.stat(fs.root_inode()).unwrap().nlink, 2);
    }

    #[test]
    fn set_mode_keeps_file_type_bits() {
        let (fs, ino) = fs_with_file();
        fs.set_mode(ino, 0o600).unwrap();
        assert_eq!(fs.stat(ino).unwrap().mode, 0o100600);
        // Type bits in the request are ignored.
        fs.set_mode(ino, 0o040755).unwrap();
        assert_eq!(fs.stat(ino).unwrap().mode, 0o100755);
        let root = fs.root_inode();
        fs.set_mode(root, 0o700).unwrap();
        assert_eq!(fs.stat(root).unwrap().mode, 0o040700);
        assert!(fs.set_mode(9999, 0o600).is_err());
    }

    #[test]
    fn rename_moves_entry() {
        let (fs, ino) = fs_with_file();
        let root = fs.root_inode();
        fs.rename(
            root,
            "a.txt",
            root,
            "b.txt",
            RenameFlags {
                replace_if_exists: true,
                ..RenameFlags::default()
            },
        )
        .unwrap();
        assert!(fs.lookup(root, "a.txt").is_err());
        assert_eq!(fs.lookup(root, "b.txt").unwrap().ino, ino);
    }

    // --- timestamps ---------------------------------------------------------

    use core::sync::atomic::AtomicI64;

    static TICK: AtomicI64 = AtomicI64::new(1_000);

    /// Strictly increasing fake clock (each call returns a later second).
    fn fake_clock() -> VfsTimestamp {
        VfsTimestamp::new(TICK.fetch_add(1, Ordering::SeqCst), 0)
    }

    fn timed_fs() -> (RamFileSystem, u64) {
        let fs = RamFileSystem::with_clock(fake_clock);
        let root = fs.root_inode();
        let ino = fs.create_file(root, "f", 0o644).unwrap().ino;
        (fs, ino)
    }

    #[test]
    fn create_stamps_all_times_and_dirties_parent() {
        let fs = RamFileSystem::with_clock(fake_clock);
        let root = fs.root_inode();
        let before = fs.stat(root).unwrap();
        let st = fs.create_file(root, "f", 0o644).unwrap();
        assert!(st.atime.secs > 0);
        assert_eq!(st.atime, st.mtime);
        assert_eq!(st.mtime, st.ctime);
        assert_eq!(st.crtime, Some(st.ctime));
        let after = fs.stat(root).unwrap();
        assert!(after.mtime.secs > before.mtime.secs, "parent mtime");
        assert!(after.ctime.secs > before.ctime.secs, "parent ctime");
    }

    #[test]
    fn write_updates_mtime_ctime_read_updates_atime() {
        let (fs, ino) = timed_fs();
        let s0 = fs.stat(ino).unwrap();
        fs.write(ino, 0, b"hello").unwrap();
        let s1 = fs.stat(ino).unwrap();
        assert!(s1.mtime.secs > s0.mtime.secs);
        assert!(s1.ctime.secs > s0.ctime.secs);
        assert_eq!(s1.atime, s0.atime, "write must not touch atime");
        assert_eq!(s1.crtime, s0.crtime, "birth time never changes");

        let mut buf = [0u8; 5];
        fs.read(ino, 0, &mut buf).unwrap();
        let s2 = fs.stat(ino).unwrap();
        assert!(s2.atime.secs > s1.atime.secs);
        assert_eq!(s2.mtime, s1.mtime, "read must not touch mtime");
    }

    #[test]
    fn truncate_and_chmod_update_times() {
        let (fs, ino) = timed_fs();
        let s0 = fs.stat(ino).unwrap();
        fs.set_size(ino, 10).unwrap();
        let s1 = fs.stat(ino).unwrap();
        assert!(s1.mtime.secs > s0.mtime.secs && s1.ctime.secs > s0.ctime.secs);
        fs.set_mode(ino, 0o600).unwrap();
        let s2 = fs.stat(ino).unwrap();
        assert!(s2.ctime.secs > s1.ctime.secs);
        assert_eq!(s2.mtime, s1.mtime, "chmod changes ctime only");
    }

    #[test]
    fn set_times_applies_values_and_bumps_ctime() {
        let (fs, ino) = timed_fs();
        let s0 = fs.stat(ino).unwrap();
        fs.set_times(
            ino,
            Some(VfsTimestamp::new(5, 0)),
            Some(VfsTimestamp::new(7, 0)),
        )
        .unwrap();
        let s1 = fs.stat(ino).unwrap();
        assert_eq!((s1.atime.secs, s1.mtime.secs), (5, 7));
        assert!(s1.ctime.secs > s0.ctime.secs);
        // `None` keeps the current value.
        fs.set_times(ino, None, Some(VfsTimestamp::new(9, 0)))
            .unwrap();
        let s2 = fs.stat(ino).unwrap();
        assert_eq!((s2.atime.secs, s2.mtime.secs), (5, 9));
    }

    #[test]
    fn rename_and_unlink_dirty_the_parents() {
        let fs = RamFileSystem::with_clock(fake_clock);
        let root = fs.root_inode();
        let d = fs.create_directory(root, "d", 0o755).unwrap().ino;
        let f = fs.create_file(root, "f", 0o644).unwrap().ino;
        let (r0, d0) = (fs.stat(root).unwrap(), fs.stat(d).unwrap());
        let f0 = fs.stat(f).unwrap();
        fs.rename(root, "f", d, "g", RenameFlags::default())
            .unwrap();
        let (r1, d1, f1) = (
            fs.stat(root).unwrap(),
            fs.stat(d).unwrap(),
            fs.stat(f).unwrap(),
        );
        assert!(r1.mtime.secs > r0.mtime.secs, "old parent");
        assert!(d1.mtime.secs > d0.mtime.secs, "new parent");
        assert!(f1.ctime.secs > f0.ctime.secs, "moved inode ctime");
        assert_eq!(f1.mtime, f0.mtime, "rename keeps the file mtime");

        fs.unlink(d, "g", f).unwrap();
        assert!(
            fs.stat(d).unwrap().mtime.secs > d1.mtime.secs,
            "unlink dirties parent"
        );
    }

    #[test]
    fn default_clock_is_zero() {
        let fs = RamFileSystem::new();
        let st = fs.stat(fs.root_inode()).unwrap();
        assert_eq!(st.mtime.secs, 0);
    }

    #[test]
    fn rename_directory_succeeds_and_rejects_cycles() {
        let fs = RamFileSystem::new();
        let root = fs.root_inode();
        let a = fs.create_directory(root, "a", 0o755).unwrap().ino;
        let b = fs.create_directory(a, "b", 0o755).unwrap().ino;
        fs.rename(
            root,
            "a",
            root,
            "a2",
            RenameFlags {
                replace_if_exists: true,
                ..RenameFlags::default()
            },
        )
        .expect("renaming a directory must not self-deadlock");
        assert!(fs.lookup(root, "a").is_err());
        assert_eq!(fs.lookup(root, "a2").unwrap().ino, a);
        assert_eq!(
            fs.rename(
                root,
                "a2",
                b,
                "inside",
                RenameFlags {
                    replace_if_exists: true,
                    ..RenameFlags::default()
                }
            ),
            Err(FsError::InvalidArgument)
        );
        assert_eq!(fs.lookup(root, "a2").unwrap().ino, a);
    }

    #[test]
    fn rename_rejects_type_mismatches_without_losing_source() {
        let fs = RamFileSystem::new();
        let root = fs.root_inode();
        let dir = fs.create_directory(root, "d", 0o755).unwrap().ino;
        let file = fs.create_file(root, "f", 0o644).unwrap().ino;
        assert_eq!(
            fs.rename(
                root,
                "f",
                root,
                "d",
                RenameFlags {
                    replace_if_exists: true,
                    ..RenameFlags::default()
                }
            ),
            Err(FsError::IsADirectory)
        );
        assert_eq!(
            fs.rename(
                root,
                "d",
                root,
                "f",
                RenameFlags {
                    replace_if_exists: true,
                    ..RenameFlags::default()
                }
            ),
            Err(FsError::NotADirectory)
        );
        assert_eq!(fs.lookup(root, "f").unwrap().ino, file);
        assert_eq!(fs.lookup(root, "d").unwrap().ino, dir);
    }

    #[test]
    fn total_data_budget_is_enforced_and_released() {
        let fs = RamFileSystem::new();
        let root = fs.root_inode();
        let f1 = fs.create_file(root, "f1", 0o644).unwrap().ino;
        let f2 = fs.create_file(root, "f2", 0o644).unwrap().ino;
        fs.set_size(f1, MAX_FILE_SIZE as u64).unwrap();
        assert_eq!(
            fs.set_size(f2, MAX_FILE_SIZE as u64),
            Err(FsError::NoSpace)
        );
        fs.set_size(f1, 0).unwrap();
        fs.set_size(f2, MAX_FILE_SIZE as u64).unwrap();
    }

    #[test]
    fn names_are_length_bounded() {
        let fs = RamFileSystem::new();
        let root = fs.root_inode();
        let long = "a".repeat(256);
        assert!(matches!(
            fs.create_file(root, &long, 0o644),
            Err(FsError::InvalidArgument)
        ));
        assert!(fs.create_file(root, &"a".repeat(255), 0o644).is_ok());
    }
}
