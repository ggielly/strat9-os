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
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use strat9_abi::linux::io_uring as uring;

use crate::{
    memory::{self, phys_to_virt, PhysFrame},
    sync::{SpinLock, WaitQueue},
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
static ACTIVE_RINGS: AtomicU32 = AtomicU32::new(0);
static ACTIVE_SQPOLL_RINGS: AtomicU32 = AtomicU32::new(0);

/// A linked timeout armed on a pending request.
#[derive(Clone, Copy, Debug)]
pub struct LinkTimeout {
    pub user_data: u64,
    pub deadline_ns: u64,
}

/// A submission parked in the ring's async worker queue.
#[derive(Clone)]
pub struct PendingOp {
    pub sqe: crate::async_io::ops::AsyncSqe,
    /// Deadline for `IORING_OP_TIMEOUT` requests.
    pub deadline_ns: Option<u64>,
    /// Optional `IORING_OP_LINK_TIMEOUT` attached to this request.
    pub link_timeout: Option<LinkTimeout>,
    /// AHCI port token for an in-flight hardware-polled IOPOLL operation.
    pub polled_port: Option<u8>,
    /// Scheme owning an in-flight hardware-polled operation.
    pub polled_scheme: Option<crate::vfs::scheme::DynScheme>,
}

/// True while any ring exists (used by deferred-work tick scheduling).
pub fn has_active_rings() -> bool {
    ACTIVE_RINGS.load(Ordering::Relaxed) > 0
}

/// True while any SQPOLL ring exists (diagnostics/selftest helper).
pub fn has_sqpoll_rings() -> bool {
    ACTIVE_SQPOLL_RINGS.load(Ordering::Relaxed) > 0
}

/// Wake/stop control shared between an SQPOLL ring and its dedicated kthread.
pub struct SqpollControl {
    stop: AtomicBool,
    wake: WaitQueue,
    wake_seq: AtomicU64,
    thread_tid: AtomicU64,
}

impl SqpollControl {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            stop: AtomicBool::new(false),
            wake: WaitQueue::new(),
            wake_seq: AtomicU64::new(0),
            thread_tid: AtomicU64::new(0),
        })
    }

    pub fn should_stop(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub fn wake_seq(&self) -> u64 {
        self.wake_seq.load(Ordering::Acquire)
    }

    pub fn thread_tid(&self) -> u64 {
        self.thread_tid.load(Ordering::Relaxed)
    }

    pub fn set_thread_tid(&self, tid: u64) {
        self.thread_tid.store(tid, Ordering::Relaxed);
    }

    /// Wake the polling thread (SQ_WAKEUP or ring teardown).
    pub fn kick(&self) {
        self.wake_seq.fetch_add(1, Ordering::Release);
        let _ = self.wake.wake_all();
    }

    pub fn request_stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.kick();
    }

    /// Block until `kick()` or stop; returns immediately when the sequence
    /// already advanced past `seen_seq`.
    pub fn wait_for_wake(&self, seen_seq: u64) {
        if self.should_stop() || self.wake_seq() != seen_seq {
            return;
        }
        let _ = self.wake.wait_until_deadline(None, || {
            if self.should_stop() || self.wake_seq() != seen_seq {
                Some(())
            } else {
                None
            }
        });
    }
}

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
    pub setup_flags: u32,
    pub sq_thread_cpu: u32,
    pub sq_thread_idle: u32,
    pub registered_buffers: SpinLock<Vec<(u64, u64)>>,
    pub registered_files: SpinLock<Vec<i32>>,
    /// Mapping cap ids handed to mapped ring pages; their ownership refs
    /// keep the frames alive and release them on unmap/revoke.
    mapping_caps: SpinLock<Vec<crate::capability::CapId>>,
    /// Pending async requests (including timeouts, link chains and hardware
    /// IOPOLL ops in flight).
    pub pending_ops: SpinLock<Vec<PendingOp>>,
    /// IOPOLL completions held until `io_uring_enter(GETEVENTS)` (NOP and
    /// other software-emulated opcodes; AHCI O_DIRECT READ/WRITE complete via
    /// hardware polling in `retry_pending`).
    pub deferred_cqes: SpinLock<Vec<(u64, i32, u32)>>,
    /// Dedicated SQPOLL kthread control (None for non-SQPOLL rings).
    pub sqpoll_control: Option<Arc<SqpollControl>>,
    /// Last SQ activity timestamp for SQPOLL idle handling.
    last_sq_activity_ns: AtomicU64,
    /// Set while `io_uring_enter` is running for this ring so the deferred
    /// worker does not mutate CQ state concurrently with the syscall's local
    /// CQ writer (the syscall retries pending ops itself while waiting).
    enter_active: AtomicBool,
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
    pub fn create(
        owner_pid: u32,
        requested: u32,
        setup_flags: u32,
        sq_thread_cpu: u32,
        sq_thread_idle: u32,
    ) -> Result<Arc<Self>, SyscallError> {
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

        let ring = Arc::new(Self {
            id: NEXT_RING_ID.fetch_add(1, Ordering::Relaxed),
            owner_pid,
            entries,
            cq_entries,
            setup_flags,
            sq_thread_cpu,
            sq_thread_idle,
            sq_frame,
            sq_order,
            cq_frame,
            cq_order,
            sqes_frame,
            sqes_order,
            registered_buffers: SpinLock::new(Vec::new()),
            registered_files: SpinLock::new(Vec::new()),
            mapping_caps: SpinLock::new(Vec::new()),
            pending_ops: SpinLock::new(Vec::new()),
            deferred_cqes: SpinLock::new(Vec::new()),
            sqpoll_control: if setup_flags & uring::IORING_SETUP_SQPOLL != 0 {
                Some(SqpollControl::new())
            } else {
                None
            },
            last_sq_activity_ns: AtomicU64::new(
                crate::syscall::time::current_time_ns(),
            ),
            enter_active: AtomicBool::new(false),
        });
        ACTIVE_RINGS.fetch_add(1, Ordering::Relaxed);
        if setup_flags & uring::IORING_SETUP_SQPOLL != 0 {
            ACTIVE_SQPOLL_RINGS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(ring)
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

    pub fn is_sqpoll(&self) -> bool {
        self.setup_flags & uring::IORING_SETUP_SQPOLL != 0
    }

    pub fn sqpoll_control(&self) -> Option<Arc<SqpollControl>> {
        self.sqpoll_control.clone()
    }

    pub fn is_iopoll(&self) -> bool {
        self.setup_flags & uring::IORING_SETUP_IOPOLL != 0
    }

    pub fn mark_sq_activity(&self, now_ns: u64) {
        self.last_sq_activity_ns.store(now_ns, Ordering::Relaxed);
    }

    pub fn last_sq_activity(&self) -> u64 {
        self.last_sq_activity_ns.load(Ordering::Relaxed)
    }

    /// Arm a fresh SQPOLL idle window at the end of setup: clear a
    /// potentially already-raised `NEED_WAKEUP` flag and wake the kthread.
    pub fn arm_sqpoll_activity(&self) {
        if let Some(control) = &self.sqpoll_control {
            let sq_virt = self.sq_virt();
            let flags_ptr = (sq_virt + SQ_FLAGS_OFF) as *mut u32;
            let flags = unsafe { core::ptr::read_volatile(flags_ptr) };
            if flags & uring::IORING_SQ_NEED_WAKEUP != 0 {
                unsafe {
                    core::ptr::write_volatile(
                        flags_ptr,
                        flags & !uring::IORING_SQ_NEED_WAKEUP,
                    );
                }
            }
            self.mark_sq_activity(crate::syscall::time::current_time_ns());
            control.kick();
        }
    }

    /// Earliest deadline among pending timeouts and linked timeouts.
    pub fn next_deadline(&self) -> Option<u64> {
        let mut min: Option<u64> = None;
        for op in self.pending_ops.lock().iter() {
            if let Some(deadline) = op.deadline_ns {
                min = Some(min.map_or(deadline, |current| current.min(deadline)));
            }
            if let Some(link) = op.link_timeout {
                min = Some(min.map_or(link.deadline_ns, |current| current.min(link.deadline_ns)));
            }
        }
        min
    }

    pub fn has_pending_ops(&self) -> bool {
        !self.pending_ops.lock().is_empty()
    }

    pub fn is_enter_active(&self) -> bool {
        self.enter_active.load(Ordering::Acquire)
    }

    pub fn set_enter_active(&self, active: bool) {
        self.enter_active.store(active, Ordering::Release);
    }
}

impl Drop for LinuxIoUring {
    fn drop(&mut self) {
        ACTIVE_RINGS.fetch_sub(1, Ordering::Relaxed);
        if self.is_sqpoll() {
            ACTIVE_SQPOLL_RINGS.fetch_sub(1, Ordering::Relaxed);
        }
        if let Some(control) = &self.sqpoll_control {
            control.request_stop();
        }
        // Reap any hardware-polled operation still in flight so closing the
        // ring does not leak its AHCI port lock or DMA buffer.
        let pending = core::mem::take(&mut *self.pending_ops.lock());
        for op in pending {
            let (Some(port), Some(scheme)) = (op.polled_port, op.polled_scheme.as_ref()) else {
                continue;
            };
            let deadline = crate::sync::waitqueue::scheduler_clock_ns()
                .saturating_add(5_000_000_000);
            loop {
                match scheme.poll_polled_io(port as u64) {
                    Ok(Some(_)) | Err(_) => break,
                    Ok(None) => {
                        if crate::sync::waitqueue::scheduler_clock_ns() >= deadline {
                            log::warn!(
                                "[io_uring {}] polled op on port {} still in flight at drop",
                                self.id,
                                port
                            );
                            break;
                        }
                        crate::process::yield_task();
                    }
                }
            }
        }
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

    pub fn snapshot(&self) -> Vec<Arc<LinuxIoUring>> {
        self.entries.values().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
