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

use super::scheme::{
    finalize_pseudo_stat, DirEntry, FileFlags, FileStat, OpenFlags, OpenResult, Scheme, DEV_IPCFS,
    DT_DIR, DT_REG,
};
use crate::{
    ipc::{
        semaphore::{self, SemId},
        shared_ring::{self, RingId},
        MultiHandleResource,
    },
    memory::address_space::{VmaFlags, VmaPageSize, VmaType},
    process::{current_task_clone, get_task_by_pid, Pid},
    sync::SpinLock,
    syscall::error::SyscallError,
};
use alloc::{collections::BTreeMap, string::ToString, vec, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

#[derive(Clone, Copy)]
enum HandleKind {
    Root,
    ShmDir,
    SemDir,
    Ring(RingId),
    Sem(SemId),
}

struct HandleState {
    kind: HandleKind,
    last_map: Option<(Pid, u64, u64)>,
}

pub struct IpcControlScheme {
    next_file_id: AtomicU64,
    handles: SpinLock<BTreeMap<u64, HandleState>>,
}

impl IpcControlScheme {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            next_file_id: AtomicU64::new(1),
            handles: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Allocates handle.
    fn alloc_handle(&self, kind: HandleKind) -> u64 {
        let id = self.next_file_id.fetch_add(1, Ordering::Relaxed);
        self.handles.lock().insert(
            id,
            HandleState {
                kind,
                last_map: None,
            },
        );
        id
    }

    /// Parses u64.
    fn parse_u64(path: &str) -> Result<u64, SyscallError> {
        path.parse::<u64>()
            .map_err(|_| SyscallError::InvalidArgument)
    }

    /// Reads static.
    fn read_static(offset: u64, out: &mut [u8], s: &str) -> usize {
        let bytes = s.as_bytes();
        let Ok(start) = usize::try_from(offset) else {
            return 0;
        };
        if start >= bytes.len() {
            return 0;
        }
        let n = core::cmp::min(out.len(), bytes.len() - start);
        out[..n].copy_from_slice(&bytes[start..start + n]);
        n
    }

    /// Handles mut.
    fn handle_mut<R>(
        &self,
        file_id: u64,
        f: impl FnOnce(&mut HandleState) -> Result<R, SyscallError>,
    ) -> Result<R, SyscallError> {
        let mut h = self.handles.lock();
        let state = h.get_mut(&file_id).ok_or(SyscallError::BadHandle)?;
        f(state)
    }
}

impl Scheme for IpcControlScheme {
    /// Performs the open operation.
    fn open(&self, path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let p = path.trim_matches('/');
        let kind = if p.is_empty() {
            HandleKind::Root
        } else if p == "shm" {
            HandleKind::ShmDir
        } else if p == "sem" {
            HandleKind::SemDir
        } else if let Some(rest) = p.strip_prefix("shm/new/") {
            crate::silo::require_silo_admin()?;
            let size = usize::try_from(Self::parse_u64(rest)?)
                .map_err(|_| SyscallError::InvalidArgument)?;
            let id = shared_ring::create_ring(size).map_err(|e| match e {
                shared_ring::RingError::InvalidSize => SyscallError::InvalidArgument,
                shared_ring::RingError::Alloc => SyscallError::OutOfMemory,
                shared_ring::RingError::NotFound => SyscallError::NotFound,
            })?;
            HandleKind::Ring(id)
        } else if let Some(rest) = p.strip_prefix("sem/new/") {
            crate::silo::require_silo_admin()?;
            let initial = Self::parse_u64(rest)?;
            let initial = u32::try_from(initial).map_err(|_| SyscallError::InvalidArgument)?;
            let id = semaphore::create_semaphore(initial).map_err(|e| match e {
                semaphore::SemaphoreError::InvalidValue => SyscallError::InvalidArgument,
                semaphore::SemaphoreError::WouldBlock => SyscallError::Again,
                semaphore::SemaphoreError::TimedOut => SyscallError::TimedOut,
                semaphore::SemaphoreError::Destroyed => SyscallError::Pipe,
                semaphore::SemaphoreError::NotFound => SyscallError::NotFound,
                semaphore::SemaphoreError::Interrupted => SyscallError::Interrupted,
            })?;
            HandleKind::Sem(id)
        } else if let Some(rest) = p.strip_prefix("shm/") {
            // /ipc is a privileged control view: opening an existing ring by
            // raw id must not bypass the capability checks of SYS_IPC_RING_MAP.
            crate::silo::require_silo_admin()?;
            let id = RingId::from_u64(Self::parse_u64(rest)?);
            let _ = shared_ring::get_ring(id).ok_or(SyscallError::NotFound)?;
            HandleKind::Ring(id)
        } else if let Some(rest) = p.strip_prefix("sem/") {
            // Same rule for semaphores: path opens must not bypass capability
            // checks enforced by the semaphore syscalls.
            crate::silo::require_silo_admin()?;
            let id = SemId::from_u64(Self::parse_u64(rest)?);
            let _ = semaphore::get_semaphore(id).ok_or(SyscallError::NotFound)?;
            HandleKind::Sem(id)
        } else {
            return Err(SyscallError::NotFound);
        };

        let (flags, size) = match kind {
            HandleKind::Root | HandleKind::ShmDir | HandleKind::SemDir => {
                (FileFlags::DIRECTORY, None)
            }
            HandleKind::Ring(id) => {
                let ring = shared_ring::get_ring(id).ok_or(SyscallError::NotFound)?;
                (FileFlags::empty(), Some(ring.size() as u64))
            }
            HandleKind::Sem(_) => (FileFlags::empty(), Some(0)),
        };
        let file_id = self.alloc_handle(kind);
        Ok(OpenResult {
            file_id,
            size,
            flags,
        })
    }

    /// Performs the read operation.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        self.handle_mut(file_id, |state| match state.kind {
            HandleKind::Root => Ok(Self::read_static(offset, buf, "shm\nsem\n")),
            HandleKind::ShmDir => Ok(Self::read_static(offset, buf, "new/<bytes>\n<ring_id>\n")),
            HandleKind::SemDir => Ok(Self::read_static(offset, buf, "new/<initial>\n<sem_id>\n")),
            HandleKind::Ring(id) => {
                let ring = shared_ring::get_ring(id).ok_or(SyscallError::NotFound)?;
                let mut line = alloc::format!(
                    "ring={} size={} pages={}",
                    id.as_u64(),
                    ring.size(),
                    ring.page_count()
                );
                if let Some((_, addr, size)) = state.last_map {
                    line.push_str(&alloc::format!(" mapped={:#x} mapped_size={}", addr, size));
                }
                line.push('\n');
                Ok(Self::read_static(offset, buf, &line))
            }
            HandleKind::Sem(id) => {
                let sem = semaphore::get_semaphore(id).ok_or(SyscallError::NotFound)?;
                let line = alloc::format!("sem={} count={}\n", id.as_u64(), sem.count());
                Ok(Self::read_static(offset, buf, &line))
            }
        })
    }

    /// Performs the write operation.
    fn write(&self, file_id: u64, _offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        let cmd = core::str::from_utf8(buf)
            .map_err(|_| SyscallError::InvalidArgument)?
            .trim();

        // Snapshot the handle kind and release the registry lock before any
        // operation that may block (`sem.wait`) or take address-space locks.
        let kind = {
            let handles = self.handles.lock();
            handles.get(&file_id).ok_or(SyscallError::BadHandle)?.kind
        };

        match kind {
            HandleKind::Sem(id) => {
                let sem = semaphore::get_semaphore(id).ok_or(SyscallError::NotFound)?;
                match cmd {
                    "post" => sem.post().map_err(|_| SyscallError::Pipe)?,
                    "wait" => sem.wait().map_err(|e| match e {
                        semaphore::SemaphoreError::WouldBlock => SyscallError::Again,
                        semaphore::SemaphoreError::TimedOut => SyscallError::TimedOut,
                        semaphore::SemaphoreError::Destroyed => SyscallError::Pipe,
                        semaphore::SemaphoreError::InvalidValue => SyscallError::InvalidArgument,
                        semaphore::SemaphoreError::NotFound => SyscallError::NotFound,
                        semaphore::SemaphoreError::Interrupted => SyscallError::Interrupted,
                    })?,
                    "trywait" => sem.try_wait().map_err(|e| match e {
                        semaphore::SemaphoreError::WouldBlock => SyscallError::Again,
                        semaphore::SemaphoreError::TimedOut => SyscallError::TimedOut,
                        semaphore::SemaphoreError::Destroyed => SyscallError::Pipe,
                        semaphore::SemaphoreError::InvalidValue => SyscallError::InvalidArgument,
                        semaphore::SemaphoreError::NotFound => SyscallError::NotFound,
                        semaphore::SemaphoreError::Interrupted => SyscallError::Interrupted,
                    })?,
                    _ => return Err(SyscallError::InvalidArgument),
                }
                Ok(buf.len())
            }
            HandleKind::Ring(id) => {
                if cmd != "map" {
                    return Err(SyscallError::InvalidArgument);
                }
                let ring = shared_ring::get_ring(id).ok_or(SyscallError::NotFound)?;
                let frame_phys_addrs = ring.frame_phys_addrs();
                let mapping_cap_ids = ring.mapping_cap_ids().to_vec();
                let page_count = ring.page_count();
                let map_size = page_count
                    .checked_mul(4096)
                    .ok_or(SyscallError::InvalidArgument)? as u64;

                let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
                let addr_space = task.process.address_space_arc();

                let base = addr_space
                    .find_free_vma_range(crate::kaslr::mmap_base(), page_count, VmaPageSize::Small)
                    .ok_or(SyscallError::OutOfMemory)?;
                addr_space
                    .map_shared_frames_with_cap_ids(
                        base,
                        &frame_phys_addrs,
                        Some(&mapping_cap_ids),
                        VmaFlags {
                            readable: true,
                            writable: true,
                            executable: false,
                            user_accessible: true,
                        },
                        VmaType::Anonymous,
                    )
                    .map_err(|_| SyscallError::OutOfMemory)?;

                // Install the new mapping and take the old one under a short
                // registry lock; unmap the old mapping outside the lock.
                let (valid, old_map) = {
                    let mut handles = self.handles.lock();
                    let valid = matches!(
                        handles.get(&file_id).map(|state| state.kind),
                        Some(HandleKind::Ring(rid)) if rid == id
                    );
                    let old_map = if valid {
                        handles
                            .get_mut(&file_id)
                            .and_then(|state| state.last_map.replace((task.pid, base, map_size)))
                    } else {
                        None
                    };
                    (valid, old_map)
                };
                if !valid {
                    let _ = addr_space.unmap_range(base, map_size);
                    return Err(SyscallError::BadHandle);
                }
                if let Some((old_pid, old_base, old_size)) = old_map {
                    if let Some(old_task) = get_task_by_pid(old_pid) {
                        let old_as = old_task.process.address_space_arc();
                        let _ = old_as.unmap_range(old_base, old_size);
                    }
                }
                Ok(buf.len())
            }
            HandleKind::Root | HandleKind::ShmDir | HandleKind::SemDir => {
                Err(SyscallError::InvalidArgument)
            }
        }
    }

    /// Performs the close operation.
    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        let state = self
            .handles
            .lock()
            .remove(&file_id)
            .ok_or(SyscallError::BadHandle)?;

        // Unmap shared memory that was mapped into the caller's address space.
        if let Some((pid, base, size)) = state.last_map {
            if let Some(task) = get_task_by_pid(pid) {
                let addr_space = task.process.address_space_arc();
                let _ = addr_space.unmap_range(base, size);
            }
        }
        Ok(())
    }

    /// Performs the unlink operation.
    fn unlink(&self, path: &str) -> Result<(), SyscallError> {
        crate::silo::require_silo_admin()?;
        let p = path.trim_matches('/');
        if let Some(rest) = p.strip_prefix("shm/") {
            let id = RingId::from_u64(Self::parse_u64(rest)?);
            MultiHandleResource::SharedRing(id)
                .destroy()
                .map_err(|_| SyscallError::NotFound)?;
            return Ok(());
        }
        if let Some(rest) = p.strip_prefix("sem/") {
            let id = SemId::from_u64(Self::parse_u64(rest)?);
            MultiHandleResource::Semaphore(id)
                .destroy()
                .map_err(|_| SyscallError::NotFound)?;
            return Ok(());
        }
        Err(SyscallError::InvalidArgument)
    }

    /// Performs the stat operation.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        self.handle_mut(file_id, |state| {
            let (mode, size) = match state.kind {
                HandleKind::Root | HandleKind::ShmDir | HandleKind::SemDir => (0o040755, 0),
                HandleKind::Ring(id) => {
                    let ring = shared_ring::get_ring(id).ok_or(SyscallError::NotFound)?;
                    (0o100660, ring.size() as u64)
                }
                HandleKind::Sem(_) => (0o100660, 0),
            };
            Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: file_id,
                    st_mode: mode,
                    st_nlink: 1,
                    st_size: size,
                    st_blksize: 4096,
                    st_blocks: (size + 511) / 512,
                    ..FileStat::zeroed()
                },
                DEV_IPCFS,
                0,
            ))
        })
    }

    /// Performs the readdir operation.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        self.handle_mut(file_id, |state| match state.kind {
            HandleKind::Root => Ok(vec![
                DirEntry {
                    ino: 1,
                    file_type: DT_DIR,
                    name: "shm".to_string(),
                },
                DirEntry {
                    ino: 2,
                    file_type: DT_DIR,
                    name: "sem".to_string(),
                },
            ]),
            HandleKind::ShmDir => Ok(vec![DirEntry {
                ino: 3,
                file_type: DT_REG,
                name: "new".to_string(),
            }]),
            HandleKind::SemDir => Ok(vec![DirEntry {
                ino: 4,
                file_type: DT_REG,
                name: "new".to_string(),
            }]),
            HandleKind::Ring(_) | HandleKind::Sem(_) => Err(SyscallError::InvalidArgument),
        })
    }
}
