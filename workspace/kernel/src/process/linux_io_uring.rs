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
//! Per-process state for Linux `io_uring` rings.
//!
//! Each ring owns three contiguous physical allocations laid out for the
//! Linux x86_64 ring ABI: an SQ ring page set (head/tail/mask/entries/flags/
//! dropped/array), a CQ ring page set (head/tail/mask/entries/overflow/cqes)
//! and a separate SQE array page set. Userspace maps them with
//! `mmap(fd, ..., offset = IORING_OFF_*)`; the kernel accesses the same frames
//! through the direct map.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    memory::{self, phys_to_virt, PhysFrame},
    sync::SpinLock,
    syscall::error::SyscallError,
};

/// Linux `mmap` offsets for io_uring ring regions.
pub const IORING_OFF_SQ_RING: u64 = 0x0000_0000;
pub const IORING_OFF_CQ_RING: u64 = 0x0800_0000;
pub const IORING_OFF_SQES: u64 = 0x1000_0000;

/// Field offsets inside the userspace-visible SQ ring mapping.
pub const SQ_HEAD_OFF: u64 = 0;
pub const SQ_TAIL_OFF: u64 = 4;
pub const SQ_MASK_OFF: u64 = 8;
pub const SQ_ENTRIES_OFF: u64 = 12;
pub const SQ_FLAGS_OFF: u64 = 16;
pub const SQ_DROPPED_OFF: u64 = 20;
pub const SQ_ARRAY_OFF: u64 = 64;

/// Field offsets inside the userspace-visible CQ ring mapping.
pub const CQ_HEAD_OFF: u64 = 0;
pub const CQ_TAIL_OFF: u64 = 4;
pub const CQ_MASK_OFF: u64 = 8;
pub const CQ_ENTRIES_OFF: u64 = 12;
pub const CQ_OVERFLOW_OFF: u64 = 16;
pub const CQ_CQES_OFF: u64 = 64;

/// Maximum entries accepted by this compact implementation.
pub const MAX_IO_URING_ENTRIES: u32 = 256;

static NEXT_RING_ID: AtomicU64 = AtomicU64::new(1);

/// A single Linux io_uring instance.
pub struct LinuxIoUring {
    pub id: u64,
    pub owner_pid: u32,
    pub entries: u32,
    pub cq_entries: u32,
    pub sq_frame: PhysFrame,
    pub sq_order: u8,
    pub cq_frame: PhysFrame,
    pub cq_order: u8,
    pub sqes_frame: PhysFrame,
    pub sqes_order: u8,
    pub registered_buffers: SpinLock<Vec<(u64, u64)>>,
    pub registered_files: SpinLock<Vec<i32>>,
    /// Mapping cap ids handed to mapped ring pages; their ownership refs
    /// keep the frames alive and release them on unmap/revoke.
    mapping_caps: SpinLock<Vec<crate::capability::CapId>>,
    /// Pending `IORING_OP_TIMEOUT` entries as `(user_data, deadline_ns)`.
    pending_timeouts: SpinLock<Vec<(u64, u64)>>,
}

fn write_u32(base: u64, off: u64, value: u32) {
    unsafe {
        core::ptr::write_volatile((base + off) as *mut u32, value);
    }
}

fn alloc_contiguous(pages: usize) -> Result<(PhysFrame, u8), SyscallError> {
    let pages = pages.max(1);
    let order = pages.next_power_of_two().trailing_zeros() as u8;
    let frame = crate::sync::with_irqs_disabled(|t| memory::allocate_phys_contiguous(t, order))
        .map_err(|_| SyscallError::OutOfMemory)?;
    let base = phys_to_virt(frame.start_address.as_u64());
    let bytes = (4096usize) << order;
    unsafe {
        core::ptr::write_bytes(base as *mut u8, 0, bytes);
    }
    Ok((frame, order))
}

fn pages_for(bytes: usize) -> usize {
    ((bytes + 4095) / 4096).max(1)
}

impl LinuxIoUring {
    /// Allocate and initialize a ring with at least `requested` SQ entries.
    pub fn create(owner_pid: u32, requested: u32) -> Result<Arc<Self>, SyscallError> {
        if requested == 0 || requested > MAX_IO_URING_ENTRIES {
            return Err(SyscallError::InvalidArgument);
        }
        let entries = requested.next_power_of_two().max(2);
        let cq_entries = entries.saturating_mul(2);
        let sq_pages = pages_for(64 + entries as usize * 4);
        let cq_pages = pages_for(64 + cq_entries as usize * 16);
        let sqes_pages = pages_for(entries as usize * 64);

        let (sq_frame, sq_order) = alloc_contiguous(sq_pages)?;
        let (cq_frame, cq_order) = match alloc_contiguous(cq_pages) {
            Ok(v) => v,
            Err(e) => {
                crate::sync::with_irqs_disabled(|t| {
                    memory::free_phys_contiguous(t, sq_frame, sq_order);
                });
                return Err(e);
            }
        };
        let (sqes_frame, sqes_order) = match alloc_contiguous(sqes_pages) {
            Ok(v) => v,
            Err(e) => {
                crate::sync::with_irqs_disabled(|t| {
                    memory::free_phys_contiguous(t, sq_frame, sq_order);
                    memory::free_phys_contiguous(t, cq_frame, cq_order);
                });
                return Err(e);
            }
        };

        let sq = phys_to_virt(sq_frame.start_address.as_u64());
        write_u32(sq, SQ_MASK_OFF, entries - 1);
        write_u32(sq, SQ_ENTRIES_OFF, entries);
        write_u32(sq, SQ_HEAD_OFF, 0);
        write_u32(sq, SQ_TAIL_OFF, 0);
        write_u32(sq, SQ_FLAGS_OFF, 0);
        write_u32(sq, SQ_DROPPED_OFF, 0);

        let cq = phys_to_virt(cq_frame.start_address.as_u64());
        write_u32(cq, CQ_MASK_OFF, cq_entries - 1);
        write_u32(cq, CQ_ENTRIES_OFF, cq_entries);
        write_u32(cq, CQ_HEAD_OFF, 0);
        write_u32(cq, CQ_TAIL_OFF, 0);
        write_u32(cq, CQ_OVERFLOW_OFF, 0);

        Ok(Arc::new(Self {
            id: NEXT_RING_ID.fetch_add(1, Ordering::Relaxed),
            owner_pid,
            entries,
            cq_entries,
            sq_frame,
            sq_order,
            cq_frame,
            cq_order,
            sqes_frame,
            sqes_order,
            registered_buffers: SpinLock::new(Vec::new()),
            registered_files: SpinLock::new(Vec::new()),
            mapping_caps: SpinLock::new(Vec::new()),
            pending_timeouts: SpinLock::new(Vec::new()),
        }))
    }

    pub fn sq_virt(&self) -> u64 {
        phys_to_virt(self.sq_frame.start_address.as_u64())
    }

    pub fn cq_virt(&self) -> u64 {
        phys_to_virt(self.cq_frame.start_address.as_u64())
    }

    pub fn sqes_virt(&self) -> u64 {
        phys_to_virt(self.sqes_frame.start_address.as_u64())
    }

    /// Return physical page addresses and fresh mapping capability ids for
    /// one of the Linux ring mappings. Call [`Self::note_mapping`] once the
    /// address-space mapping has succeeded.
    pub fn frames_for_mmap(
        &self,
        offset: u64,
        len: u64,
    ) -> Result<(Vec<u64>, Vec<crate::capability::CapId>), SyscallError> {
        let (frame, order) = match offset {
            IORING_OFF_SQ_RING => (self.sq_frame, self.sq_order),
            IORING_OFF_CQ_RING => (self.cq_frame, self.cq_order),
            IORING_OFF_SQES => (self.sqes_frame, self.sqes_order),
            _ => return Err(SyscallError::InvalidArgument),
        };
        if len == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        let requested_pages =
            usize::try_from((len + 4095) / 4096).map_err(|_| SyscallError::InvalidArgument)?;
        let available_pages = 1usize << order;
        if requested_pages == 0 || requested_pages > available_pages {
            return Err(SyscallError::InvalidArgument);
        }
        let base = frame.start_address.as_u64();
        let mut frames = Vec::with_capacity(requested_pages);
        let mut caps = Vec::with_capacity(requested_pages);
        for i in 0..requested_pages {
            frames.push(base + i as u64 * 4096);
            caps.push(crate::memory::allocate_mapping_cap_id());
        }
        Ok((frames, caps))
    }

    pub fn note_mapping(&self, caps: Vec<crate::capability::CapId>) {
        self.mapping_caps.lock().extend(caps);
    }

    pub fn add_timeout(&self, user_data: u64, deadline_ns: u64) {
        self.pending_timeouts.lock().push((user_data, deadline_ns));
    }

    /// Remove and return user_data of expired timeouts.
    pub fn take_expired_timeouts(&self, now_ns: u64) -> Vec<u64> {
        let mut pending = self.pending_timeouts.lock();
        let mut expired = Vec::new();
        let mut keep = Vec::new();
        for (user_data, deadline) in pending.drain(..) {
            if deadline <= now_ns {
                expired.push(user_data);
            } else {
                keep.push((user_data, deadline));
            }
        }
        *pending = keep;
        expired
    }

    pub fn next_timeout_deadline(&self) -> Option<u64> {
        self.pending_timeouts
            .lock()
            .iter()
            .map(|(_, deadline)| *deadline)
            .min()
    }
}

impl Drop for LinuxIoUring {
    fn drop(&mut self) {
        let caps = core::mem::take(&mut *self.mapping_caps.lock());
        if caps.is_empty() {
            // Never mapped: the ring owns the contiguous blocks directly.
            crate::sync::with_irqs_disabled(|t| {
                memory::free_phys_contiguous(t, self.sqes_frame, self.sqes_order);
                memory::free_phys_contiguous(t, self.cq_frame, self.cq_order);
                memory::free_phys_contiguous(t, self.sq_frame, self.sq_order);
            });
        } else {
            // Mapping ownership refs own the blocks; revoking unmaps and
            // releases them exactly once (or the last user munmap did).
            for cap_id in caps {
                let _ = memory::revoke_mapping_cap_id(cap_id);
            }
        }
    }
}

/// Per-process io_uring fd -> ring mapping.
#[derive(Clone, Default)]
pub struct LinuxIoUringTable {
    entries: BTreeMap<u32, Arc<LinuxIoUring>>,
}

impl LinuxIoUringTable {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, fd: u32, ring: Arc<LinuxIoUring>) {
        self.entries.insert(fd, ring);
    }

    pub fn get(&self, fd: u32) -> Option<Arc<LinuxIoUring>> {
        self.entries.get(&fd).cloned()
    }

    pub fn remove(&mut self, fd: u32) -> Option<Arc<LinuxIoUring>> {
        self.entries.remove(&fd)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
