// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#![no_std]

use core::sync::atomic::{fence, Ordering};

pub trait RxDescriptor: Copy {
    /// Sets buffer addr.
    fn set_buffer_addr(&mut self, phys: u64);
    /// Returns whether done.
    fn is_done(&self) -> bool;
    /// Performs the packet length operation.
    fn packet_length(&self) -> u16;
    /// Performs the clear status operation.
    fn clear_status(&mut self);
}

pub trait TxDescriptor: Copy {
    /// Sets buffer.
    fn set_buffer(&mut self, phys: u64, len: u16);
    /// Sets eop ifcs rs.
    fn set_eop_ifcs_rs(&mut self);
    /// Returns whether done.
    fn is_done(&self) -> bool;
    /// Performs the clear operation.
    fn clear(&mut self);
}

/// Error returned by [`TxRing::submit`] when no descriptor is free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRingFull;

pub struct RxRing<D: RxDescriptor> {
    descs: *mut D,
    count: usize,
    tail: usize,
}

// SAFETY: RxRing only contains a raw pointer to a descriptor ring and plain
// indices. Sending it to another thread is safe as long as external code
// upholds exclusive mutation/aliasing rules for the underlying ring memory.
unsafe impl<D: RxDescriptor> Send for RxRing<D> {}

impl<D: RxDescriptor> RxRing<D> {
    /// # Safety
    /// `descs` must point to `count` valid, zero-initialised descriptors.
    ///
    /// # Panics
    /// Panics if `count == 0`: a zero-sized ring underflows `count - 1` and
    /// divides by zero in [`Self::poll`].
    pub unsafe fn new(descs: *mut D, count: usize) -> Self {
        assert!(count > 0, "RxRing: descriptor count must be non-zero");
        Self {
            descs,
            count,
            tail: count - 1,
        }
    }

    /// Performs the count operation.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Performs the tail operation.
    pub fn tail(&self) -> usize {
        self.tail
    }

    /// Volatile-loads descriptor `idx` into a local copy.
    ///
    /// The device may update the descriptor asynchronously, so ordinary loads
    /// could be cached or hoisted out of the polling loop. The acquire fence
    /// after the load pairs with the device's write-back of the DD bit:
    /// payload reads that follow observe everything the device wrote before
    /// marking the descriptor done.
    pub fn load(&self, idx: usize) -> D {
        // SAFETY: `idx % count` is in bounds and `descs` points to `count`
        // valid descriptors. The copy is read with volatile loads so the
        // compiler cannot cache it across polls.
        let desc = unsafe { core::ptr::read_volatile(self.descs.add(idx % self.count)) };
        fence(Ordering::Acquire);
        desc
    }

    /// Volatile-stores `desc` into slot `idx`.
    ///
    /// The release fence orders previously written buffer addresses before
    /// the descriptor store, so the device never observes a descriptor that
    /// points at stale data.
    pub fn store(&mut self, idx: usize, desc: D) {
        fence(Ordering::Release);
        // SAFETY: `idx % count` is in bounds and `descs` points to `count`
        // valid descriptors.
        unsafe { core::ptr::write_volatile(self.descs.add(idx % self.count), desc) };
    }

    /// Check the next descriptor; returns `(index, packet_length)` if ready.
    pub fn poll(&self) -> Option<(usize, u16)> {
        let next = (self.tail + 1) % self.count;
        // First read only observes ownership. Once DD is set the device has
        // released the descriptor, so the second read is stable.
        if !self.load(next).is_done() {
            return None;
        }
        let desc = self.load(next);
        Some((next, desc.packet_length()))
    }

    /// Advance tail after consuming a packet. Returns new tail.
    pub fn advance(&mut self) -> usize {
        self.tail = (self.tail + 1) % self.count;
        self.tail
    }

    /// Set up one RX descriptor with a pre-allocated buffer.
    pub fn setup_desc(&mut self, idx: usize, buf_phys: u64) {
        let mut d = self.load(idx);
        d.clear_status();
        d.set_buffer_addr(buf_phys);
        self.store(idx, d);
    }

    /// Resets the software tail to match the hardware after a controller
    /// reset (RDH = 0, RDT = count - 1).
    pub fn reset(&mut self) {
        self.tail = self.count - 1;
    }
}

pub struct TxRing<D: TxDescriptor> {
    descs: *mut D,
    count: usize,
    /// Oldest submitted descriptor not yet reclaimed.
    head: usize,
    /// Next free descriptor.
    tail: usize,
}

// SAFETY: TxRing stores a raw descriptor pointer and indices only. Transfer
// across threads is sound when callers synchronize ownership of descriptor memory.
unsafe impl<D: TxDescriptor> Send for TxRing<D> {}

impl<D: TxDescriptor> TxRing<D> {
    /// # Safety
    /// `descs` must point to `count` valid, zero-initialised descriptors.
    ///
    /// # Panics
    /// Panics if `count == 0`: a zero-sized ring underflows the wrap
    /// arithmetic used by [`Self::is_full`] and [`Self::pending`].
    pub unsafe fn new(descs: *mut D, count: usize) -> Self {
        assert!(count > 0, "TxRing: descriptor count must be non-zero");
        Self {
            descs,
            count,
            head: 0,
            tail: 0,
        }
    }

    /// Performs the count operation.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Performs the tail operation.
    pub fn tail(&self) -> usize {
        self.tail
    }

    /// Oldest descriptor still owned by a submitted packet.
    pub fn head(&self) -> usize {
        self.head
    }

    /// Number of descriptors submitted but not yet reclaimed.
    pub fn pending(&self) -> usize {
        (self.tail + self.count - self.head) % self.count
    }

    /// A ring is full when the next tail slot has not been reclaimed yet.
    ///
    /// One slot is kept free so that TDT never equals TDH while the ring is
    /// non-empty: the hardware treats equality as "ring empty".
    pub fn is_full(&self) -> bool {
        (self.tail + 1) % self.count == self.head
    }

    /// Volatile-loads descriptor `idx` into a local copy.
    ///
    /// See [`RxRing::load`] for the ordering rationale.
    pub fn load(&self, idx: usize) -> D {
        // SAFETY: `idx % count` is in bounds and `descs` points to `count`
        // valid descriptors.
        let desc = unsafe { core::ptr::read_volatile(self.descs.add(idx % self.count)) };
        fence(Ordering::Acquire);
        desc
    }

    /// Volatile-stores `desc` into slot `idx`.
    ///
    /// See [`RxRing::store`] for the ordering rationale.
    pub fn store(&mut self, idx: usize, desc: D) {
        fence(Ordering::Release);
        // SAFETY: `idx % count` is in bounds and `descs` points to `count`
        // valid descriptors.
        unsafe { core::ptr::write_volatile(self.descs.add(idx % self.count), desc) };
    }

    /// Prepare and submit a packet at the current tail slot.
    ///
    /// Returns the descriptor index used, or [`TxRingFull`] when the device
    /// has not reclaimed the oldest descriptor yet.
    pub fn submit(&mut self, phys: u64, len: u16) -> Result<usize, TxRingFull> {
        if self.is_full() {
            return Err(TxRingFull);
        }
        let idx = self.tail;
        let mut d = self.load(idx);
        d.clear();
        d.set_buffer(phys, len);
        d.set_eop_ifcs_rs();
        self.store(idx, d);
        self.tail = (idx + 1) % self.count;
        Ok(idx)
    }

    /// Index of the most recently submitted descriptor, if any is pending.
    pub fn last_submitted(&self) -> Option<usize> {
        if self.head == self.tail {
            None
        } else {
            Some((self.tail + self.count - 1) % self.count)
        }
    }

    /// Reclaims the oldest completed descriptor, if any.
    ///
    /// Stops at the first descriptor the device has not written back, so the
    /// cost is O(1) per packet instead of a full ring scan. The returned copy
    /// is the descriptor as completed by the device; the slot itself is
    /// cleared and returned to the free pool.
    pub fn reclaim(&mut self) -> Option<(usize, D)> {
        if self.head == self.tail {
            return None;
        }
        let idx = self.head;
        let desc = self.load(idx);
        if !desc.is_done() {
            return None;
        }
        let mut cleared = desc;
        cleared.clear();
        self.store(idx, cleared);
        self.head = (idx + 1) % self.count;
        Some((idx, desc))
    }

    /// Returns whether the descriptor at `idx` was completed by the device.
    pub fn is_done(&self, idx: usize) -> bool {
        self.load(idx).is_done()
    }

    /// Resets software head/tail to match the hardware after a controller
    /// reset (TDH = TDT = 0).
    pub fn reset(&mut self) {
        self.head = 0;
        self.tail = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Default)]
    struct FakeRx {
        status: u8,
        length: u16,
        addr: u64,
    }

    impl RxDescriptor for FakeRx {
        fn set_buffer_addr(&mut self, phys: u64) {
            self.addr = phys;
        }
        fn is_done(&self) -> bool {
            self.status & 1 != 0
        }
        fn packet_length(&self) -> u16 {
            self.length
        }
        fn clear_status(&mut self) {
            self.status = 0;
            self.length = 0;
        }
    }

    #[derive(Clone, Copy, Default)]
    struct FakeTx {
        status: u8,
        addr: u64,
        length: u16,
        cmd: u8,
    }

    impl TxDescriptor for FakeTx {
        fn set_buffer(&mut self, phys: u64, len: u16) {
            self.addr = phys;
            self.length = len;
        }
        fn set_eop_ifcs_rs(&mut self) {
            self.cmd = 0b1011;
        }
        fn is_done(&self) -> bool {
            self.status & 1 != 0
        }
        fn clear(&mut self) {
            *self = Self::default();
        }
    }

    #[test]
    #[allow(unused_assignments)]
    fn rx_ring_poll_wraps_and_reports_length() {
        let mut mem = [FakeRx::default(); 4];
        let mut ring = unsafe { RxRing::new(mem.as_mut_ptr(), 4) };
        assert_eq!(ring.tail(), 3);

        mem[0].status = 1;
        mem[0].length = 100;
        assert_eq!(ring.poll(), Some((0, 100)));
        assert_eq!(ring.advance(), 0);

        mem[1].status = 1;
        mem[1].length = 200;
        assert_eq!(ring.poll(), Some((1, 200)));
        assert_eq!(ring.advance(), 1);

        // Ring wraps back to slot 2.
        mem[2].status = 1;
        mem[2].length = 300;
        assert_eq!(ring.poll(), Some((2, 300)));
        assert_eq!(ring.advance(), 2);
        assert!(ring.poll().is_none());
    }

    #[test]
    #[allow(unused_assignments)]
    fn rx_ring_accessors_use_volatile_roundtrip() {
        let mut mem = [FakeRx::default(); 2];
        let mut ring = unsafe { RxRing::new(mem.as_mut_ptr(), 2) };

        ring.setup_desc(1, 0xDEAD_0000);
        assert_eq!(mem[1].addr, 0xDEAD_0000);
        assert_eq!(mem[1].status, 0);

        mem[0].status = 1;
        mem[0].length = 42;
        let copy = ring.load(0);
        assert!(copy.is_done());
        assert_eq!(copy.packet_length(), 42);
    }

    #[test]
    #[should_panic(expected = "non-zero")]
    fn rx_ring_rejects_zero_count() {
        let mut mem = [FakeRx::default(); 1];
        let _ = unsafe { RxRing::new(mem.as_mut_ptr(), 0) };
    }

    #[test]
    #[should_panic(expected = "non-zero")]
    fn tx_ring_rejects_zero_count() {
        let mut mem = [FakeTx::default(); 1];
        let _ = unsafe { TxRing::new(mem.as_mut_ptr(), 0) };
    }

    #[test]
    fn tx_submit_fills_ring_and_rejects_overflow() {
        let mut mem = [FakeTx::default(); 4];
        let mut ring = unsafe { TxRing::new(mem.as_mut_ptr(), 4) };

        assert_eq!(ring.submit(0x1000, 64), Ok(0));
        assert_eq!(ring.submit(0x2000, 64), Ok(1));
        assert_eq!(ring.submit(0x3000, 64), Ok(2));
        assert_eq!(ring.pending(), 3);
        assert!(ring.is_full());
        assert_eq!(ring.submit(0x4000, 64), Err(TxRingFull));

        assert_eq!(mem[0].addr, 0x1000);
        assert_eq!(mem[2].cmd, 0b1011);
    }

    #[test]
    #[allow(unused_assignments)]
    fn tx_reclaim_stops_at_first_incomplete_descriptor() {
        let mut mem = [FakeTx::default(); 4];
        let mut ring = unsafe { TxRing::new(mem.as_mut_ptr(), 4) };
        for i in 0..3 {
            ring.submit(0x1000 * (i + 1) as u64, 64).unwrap();
        }

        // Only the oldest descriptor has been completed.
        mem[0].status = 1;
        let (idx, desc) = ring.reclaim().expect("descriptor 0 completed");
        assert_eq!(idx, 0);
        assert!(desc.is_done());
        assert_eq!(ring.head(), 1);
        assert!(ring.reclaim().is_none());

        mem[1].status = 1;
        assert_eq!(ring.reclaim().map(|(i, _)| i), Some(1));
        assert_eq!(ring.pending(), 1);
        assert!(ring.reclaim().is_none());
    }

    #[test]
    #[allow(unused_assignments)]
    fn tx_last_submitted_tracks_newest_pending() {
        let mut mem = [FakeTx::default(); 4];
        let mut ring = unsafe { TxRing::new(mem.as_mut_ptr(), 4) };
        assert_eq!(ring.last_submitted(), None);

        ring.submit(0x1000, 64).unwrap();
        assert_eq!(ring.last_submitted(), Some(0));
        ring.submit(0x2000, 64).unwrap();
        assert_eq!(ring.last_submitted(), Some(1));

        mem[0].status = 1;
        ring.reclaim().unwrap();
        assert_eq!(ring.last_submitted(), Some(1));

        mem[1].status = 1;
        ring.reclaim().unwrap();
        assert_eq!(ring.last_submitted(), None);
    }

    #[test]
    fn tx_reset_clears_head_and_tail() {
        let mut mem = [FakeTx::default(); 4];
        let mut ring = unsafe { TxRing::new(mem.as_mut_ptr(), 4) };
        ring.submit(0x1000, 64).unwrap();
        ring.reset();
        assert_eq!(ring.head(), 0);
        assert_eq!(ring.tail(), 0);
        assert_eq!(ring.pending(), 0);
    }
}
