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

//! Shared-memory network queue.
//!
//! A `NetQueue` owns one `NET_QUEUE_SIZE` region allocated from the shared
//! ring allocator.  The region is mapped into the networking strate with
//! `SYS_NET_QUEUE_MAP`, so both sides address the same descriptor rings and
//! frame pools.  The kernel keeps a page table (`vas`/`phys`) because the
//! pages are not guaranteed to be physically contiguous.
//!
//! The queue is the data plane primitive: once mapped, RX and TX are driven
//! by the descriptor rings and the `kick`/IRQ notifications, without a
//! syscall per packet.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, AtomicU8, Ordering};

use crate::{
    ipc::shared_ring::{self, RingId, SharedRing},
    sync::{SpinLock, WaitQueue},
};
use strat9_abi::net::{
    features, link_flags, NetFrameDesc, NetQueueHeader, NET_FRAME_SIZE, NET_QUEUE_SIZE,
};

/// Per-queue event counter and wait queue.
///
/// The counter is monotonic and lives outside the shared region: the device
/// only needs to call `notify()` (from IRQ or poll context), and the consumer
/// waits on it.  A consumer remembers the last sequence it observed so a
/// wakeup that races with the check is never lost.
pub struct QueueEvent {
    seq: AtomicU64,
    waiters: WaitQueue,
}

impl QueueEvent {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            waiters: WaitQueue::new(),
        }
    }

    #[inline]
    pub fn notify(&self) {
        self.seq.fetch_add(1, Ordering::Release);
        self.waiters.wake_all();
    }

    #[inline]
    pub fn sequence(&self) -> u64 {
        self.seq.load(Ordering::Acquire)
    }

    /// Block until the sequence differs from `seen`, then update `seen`.
    #[inline]
    pub fn wait(&self, seen: &mut u64) {
        self.waiters.wait_until(|| {
            let current = self.seq.load(Ordering::Acquire);
            if current != *seen {
                *seen = current;
                Some(())
            } else {
                None
            }
        });
    }

    /// Non-blocking variant.
    #[inline]
    pub fn poll(&self, seen: &mut u64) -> bool {
        let current = self.seq.load(Ordering::Acquire);
        if current != *seen {
            *seen = current;
            true
        } else {
            false
        }
    }
}

impl Default for QueueEvent {
    fn default() -> Self {
        Self::new()
    }
}

/// One shared RX/TX queue pair for a network device.
pub struct NetQueue {
    pub qid: u16,
    pub dev_id: u64,
    pub ring_id: RingId,
    ring: Arc<SharedRing>,
    /// Kernel virtual address of each page, in mapping order.
    vas: Vec<u64>,
    /// Physical address of each page, in mapping order.
    phys: Vec<u64>,
    header: *mut NetQueueHeader,
    pub event: Arc<QueueEvent>,
    /// IRQ vector bound to this queue (0xFF = polling).
    pub irq: AtomicU8,
    /// IPC port bound to this queue (0 = none).
    pub port: AtomicU64,
    /// Feature mask negotiated with the device.
    pub features: AtomicU64,
    /// Serialises queue teardown against the IRQ handler.
    pub alive: AtomicU8,
    /// True once the region has been mapped into a userspace strate.
    mapped: core::sync::atomic::AtomicBool,
    /// User virtual base of the mapping, 0 when unmapped.
    mapped_base: AtomicU64,
    /// Task that owns the mapping, 0 when unmapped.
    mapped_owner: AtomicU64,
    /// Descriptor popped by a consumer whose buffer was too small.  It must
    /// be returned before the next descriptor to preserve ordering.
    pending_rx: SpinLock<Option<NetFrameDesc>>,
}

// SAFETY: all shared accesses go through atomics in the header, or through
// the single-producer/single-consumer descriptor rings.  `vas`/`phys` are
// immutable after construction.  `header` points into a shared region whose
// lifetime is tied to `ring` (held by this struct).
unsafe impl Send for NetQueue {}
unsafe impl Sync for NetQueue {}

impl NetQueue {
    /// Allocate and initialise a queue region.
    pub fn new(
        dev_id: u64,
        qid: u16,
        feature_mask: u64,
        mtu: u32,
        epoch: u32,
    ) -> Result<Arc<Self>, &'static str> {
        let ring_id = shared_ring::create_ring(NET_QUEUE_SIZE)
            .map_err(|_| "failed to allocate network queue region")?;
        let ring = shared_ring::get_ring(ring_id).ok_or("network queue region disappeared")?;

        let phys = ring.frame_phys_addrs();
        if phys.is_empty() {
            let _ = shared_ring::destroy_ring(ring_id);
            return Err("empty network queue region");
        }
        let vas = phys
            .iter()
            .map(|pa| crate::memory::phys_to_virt(*pa) as u64)
            .collect::<Vec<_>>();

        let header = vas[0] as *mut NetQueueHeader;
        // SAFETY: `vas[0]` points to the first page of a region of
        // `NET_QUEUE_SIZE` bytes, which is at least `size_of::<NetQueueHeader>()`
        // and 8-byte aligned (page aligned).
        unsafe {
            NetQueueHeader::init(header, qid, feature_mask, mtu, epoch);
        }

        Ok(Arc::new(Self {
            qid,
            dev_id,
            ring_id,
            ring,
            vas,
            phys,
            header,
            event: Arc::new(QueueEvent::new()),
            irq: AtomicU8::new(0xFF),
            port: AtomicU64::new(0),
            features: AtomicU64::new(feature_mask),
            alive: AtomicU8::new(1),
            mapped: core::sync::atomic::AtomicBool::new(false),
            mapped_base: AtomicU64::new(0),
            mapped_owner: AtomicU64::new(0),
            pending_rx: SpinLock::new(None),
        }))
    }

    #[inline]
    pub fn header(&self) -> &NetQueueHeader {
        // SAFETY: `header` is valid for the lifetime of `self` (backed by
        // `ring`, which is held by `self`).
        unsafe { &*self.header }
    }

    #[inline]
    pub fn header_mut_ptr(&self) -> *mut NetQueueHeader {
        self.header
    }

    #[inline]
    pub fn region(&self) -> &Arc<SharedRing> {
        &self.ring
    }

    /// Reserve the single userspace mapping for `owner`.  Returns `false` if
    /// another live task owns it.  A mapping left behind by a dead task is
    /// reclaimed (hot-restart).
    pub fn try_map(&self, owner: u64) -> bool {
        if self
            .mapped
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.mapped_owner.store(owner, Ordering::Release);
            return true;
        }

        let previous = self.mapped_owner.load(Ordering::Acquire);
        if previous != 0
            && previous != owner
            && crate::process::get_task_by_id(crate::process::TaskId::from_u64(previous)).is_none()
        {
            // The previous owner died without unmapping; its address space
            // is gone, so only the bookkeeping needs to be reset.
            self.mapped_owner.store(owner, Ordering::Release);
            return true;
        }
        false
    }

    /// Release the mapping reservation after a failed map.
    pub fn unmap_reservation(&self) {
        self.mapped_base.store(0, Ordering::Release);
        self.mapped_owner.store(0, Ordering::Release);
        self.mapped.store(false, Ordering::Release);
    }

    /// Record the user base of a successful mapping.
    pub fn set_mapped_base(&self, base: u64) {
        self.mapped_base.store(base, Ordering::Release);
    }

    /// Take the user base of the mapping (0 if none).
    pub fn take_mapped_base(&self) -> u64 {
        self.mapped_base.swap(0, Ordering::AcqRel)
    }

    #[inline]
    pub fn phys_pages(&self) -> &[u64] {
        &self.phys
    }

    #[inline]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) != 0
    }

    /// Mark the queue dead and wake any waiter.  The region is released when
    /// the last `Arc<NetQueue>` is dropped.
    pub fn shutdown(&self) {
        self.alive.store(0, Ordering::Release);
        self.event.notify();
    }

    /// Translate a byte offset in the region to its kernel VA.
    #[inline]
    fn ptr_at(&self, offset: usize) -> Option<*mut u8> {
        if offset >= NET_QUEUE_SIZE {
            return None;
        }
        let page = offset / 4096;
        let delta = offset % 4096;
        // SAFETY: `delta < 4096`, so the result stays inside the page whose
        // base address was recorded in `vas` for this region.
        self.vas
            .get(page)
            .map(|base| unsafe { (*base as *mut u8).add(delta) })
    }

    /// Physical address of a byte offset in the region.
    #[inline]
    pub fn phys_at(&self, offset: usize) -> Option<u64> {
        if offset >= NET_QUEUE_SIZE {
            return None;
        }
        let page = offset / 4096;
        let delta = offset % 4096;
        self.phys.get(page).map(|base| *base + delta as u64)
    }

    /// Physical address of an RX slot (for programming DMA).
    #[inline]
    pub fn rx_slot_phys(&self, slot: u32) -> Option<u64> {
        if slot as usize >= strat9_abi::net::NET_POOL_SLOTS {
            return None;
        }
        let off = strat9_abi::net::NET_RX_POOL_OFF + slot as usize * NET_FRAME_SIZE;
        self.phys_at(off)
    }

    /// Physical address of a TX slot.
    #[inline]
    pub fn tx_slot_phys(&self, slot: u32) -> Option<u64> {
        if slot as usize >= strat9_abi::net::NET_POOL_SLOTS {
            return None;
        }
        let off = strat9_abi::net::NET_TX_POOL_OFF + slot as usize * NET_FRAME_SIZE;
        self.phys_at(off)
    }

    /// Kernel VA of an RX slot.
    #[inline]
    pub fn rx_slot_ptr(&self, slot: u32) -> Option<*mut u8> {
        if slot as usize >= strat9_abi::net::NET_POOL_SLOTS {
            return None;
        }
        let off = strat9_abi::net::NET_RX_POOL_OFF + slot as usize * NET_FRAME_SIZE;
        self.ptr_at(off)
    }

    /// Kernel VA of a TX slot.
    #[inline]
    pub fn tx_slot_ptr(&self, slot: u32) -> Option<*mut u8> {
        if slot as usize >= strat9_abi::net::NET_POOL_SLOTS {
            return None;
        }
        let off = strat9_abi::net::NET_TX_POOL_OFF + slot as usize * NET_FRAME_SIZE;
        self.ptr_at(off)
    }

    /// Copy a frame into an RX slot and publish it.
    ///
    /// Called from the IRQ/poll path.  Returns `false` if the ring or the
    /// slot pool is full.
    pub fn push_rx(&self, frame: &[u8]) -> bool {
        if frame.len() > NET_FRAME_SIZE {
            self.header().rx_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let Some(slot) = self.header().alloc_rx_slot() else {
            self.header().rx_dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let Some(dst) = self.rx_slot_ptr(slot) else {
            self.header().free_rx_slot(slot);
            return false;
        };
        // SAFETY: `dst` points to a `NET_FRAME_SIZE` slot owned by us.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, frame.len());
        }
        let desc = NetFrameDesc {
            slot,
            len: frame.len() as u16,
            flags: strat9_abi::net::fd_flags::SOP | strat9_abi::net::fd_flags::EOP,
            vlan: 0,
            rss: 0,
            reserved: 0,
        };
        // SAFETY: single RX producer (IRQ/poll path serialised by the caller).
        if unsafe { self.header().rx_push(desc) } {
            self.header().rx_packets.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.header().free_rx_slot(slot);
            self.header().rx_dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Pop one RX descriptor (stack side).  A descriptor previously returned
    /// with `putback_rx` is served first to preserve ordering.
    pub fn pop_rx(&self) -> Option<NetFrameDesc> {
        if let Some(desc) = self.pending_rx.lock().take() {
            return Some(desc);
        }
        // SAFETY: single RX consumer.
        unsafe { self.header().rx_pop() }
    }

    /// Put back an RX descriptor whose consumer buffer was too small.
    pub fn putback_rx(&self, desc: NetFrameDesc) {
        *self.pending_rx.lock() = Some(desc);
    }

    /// Release an RX slot after the stack copied its payload.
    pub fn release_rx(&self, slot: u32) {
        if (slot as usize) < strat9_abi::net::NET_POOL_SLOTS {
            self.header().free_rx_slot(slot);
        }
    }

    /// Allocate a TX slot and return its kernel VA.
    pub fn alloc_tx(&self) -> Option<(u32, *mut u8)> {
        let slot = self.header().alloc_tx_slot()?;
        match self.tx_slot_ptr(slot) {
            Some(ptr) => Some((slot, ptr)),
            None => {
                self.header().free_tx_slot(slot);
                None
            }
        }
    }

    /// Publish a TX descriptor after the stack filled the slot.
    pub fn push_tx(&self, desc: NetFrameDesc) -> bool {
        if desc.slot as usize >= strat9_abi::net::NET_POOL_SLOTS
            || desc.len as usize > NET_FRAME_SIZE
        {
            return false;
        }
        // SAFETY: single TX producer.
        if unsafe { self.header().tx_push(desc) } {
            true
        } else {
            self.header().free_tx_slot(desc.slot);
            self.header().tx_dropped.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Pop one TX descriptor (kernel/device side).
    pub fn pop_tx(&self) -> Option<NetFrameDesc> {
        // SAFETY: single TX consumer.
        unsafe { self.header().tx_pop() }
    }

    /// Release a transmitted TX slot.
    pub fn release_tx(&self, slot: u32) {
        if (slot as usize) < strat9_abi::net::NET_POOL_SLOTS {
            self.header().free_tx_slot(slot);
        }
    }

    /// Update the shared link state.
    pub fn set_link(&self, up: bool, speed_mbps: u32) {
        let mut flags = 0;
        if up {
            flags |= link_flags::UP | link_flags::CARRIER | link_flags::FULL_DUPLEX;
        }
        self.header().link.store(flags, Ordering::Release);
        self.header()
            .speed_mbps
            .store(speed_mbps, Ordering::Relaxed);
    }

    /// Current feature mask.
    #[inline]
    pub fn feature_mask(&self) -> u64 {
        self.features.load(Ordering::Acquire)
    }

    /// Negotiate features and MTU after the driver has probed the device.
    pub fn configure(&self, mask: u64, mtu: u32) {
        self.set_features(mask);
        self.header().mtu.store(mtu, Ordering::Release);
    }

    /// Enable features after negotiation.
    #[inline]
    pub fn set_features(&self, mask: u64) {
        self.features.store(mask & features::ALL, Ordering::Release);
        self.header()
            .features
            .store(mask & features::ALL, Ordering::Release);
    }
}

impl Drop for NetQueue {
    fn drop(&mut self) {
        self.alive.store(0, Ordering::Release);
        // Wake waiters before revoking mappings, then release the pages.
        self.event.notify();
        let _ = shared_ring::destroy_ring(self.ring_id);
    }
}

/// A set of queues for one device.
pub struct NetQueues {
    pub queues: Vec<Arc<NetQueue>>,
}

impl NetQueues {
    pub fn new() -> Self {
        Self { queues: Vec::new() }
    }

    pub fn push(&mut self, queue: Arc<NetQueue>) {
        self.queues.push(queue);
    }

    pub fn get(&self, qid: u16) -> Option<&Arc<NetQueue>> {
        self.queues.iter().find(|q| q.qid == qid)
    }

    pub fn len(&self) -> usize {
        self.queues.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queues.is_empty()
    }
}

impl Default for NetQueues {
    fn default() -> Self {
        Self::new()
    }
}

/// Global serialisation for queue creation/teardown.
pub static QUEUE_LOCK: SpinLock<()> = SpinLock::new(());
