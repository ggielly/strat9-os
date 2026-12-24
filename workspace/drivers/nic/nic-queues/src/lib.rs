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

use core::{
    marker::PhantomData,
    ops::{Deref, DerefMut},
};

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

/// Mutable view into one descriptor slot.
///
/// Device-writable descriptors live in DMA memory: ordinary references would
/// let LLVM cache fields across polling or assume no aliasing with the device.
/// The guard reads the descriptor with `read_volatile`, lets the caller modify
/// the copy, and writes it back with `write_volatile` on drop.
pub struct DmaDescMut<'a, D: Copy> {
    ptr: *mut D,
    value: D,
    _marker: PhantomData<&'a mut D>,
}

impl<D: Copy> Deref for DmaDescMut<'_, D> {
    type Target = D;

    fn deref(&self) -> &D {
        &self.value
    }
}

impl<D: Copy> DerefMut for DmaDescMut<'_, D> {
    fn deref_mut(&mut self) -> &mut D {
        &mut self.value
    }
}

impl<D: Copy> Drop for DmaDescMut<'_, D> {
    fn drop(&mut self) {
        // SAFETY: the pointer was derived from a valid, aligned descriptor
        // slot in the owning ring and is used with volatile semantics.
        unsafe { self.ptr.write_volatile(self.value) }
    }
}

pub struct RxRing<D: RxDescriptor> {
    descs: *mut D,
    count: usize,
    tail: usize,
}

// SAFETY: RxRing only contains a raw pointer to a descriptor ring and plain
// indices. Sending it to another thread is safe as long as external code
// upholds exclusive mutation/aliasing rules for the underlying ring memory.
unsafe impl<D: RxDescriptor + Send> Send for RxRing<D> {}

impl<D: RxDescriptor> RxRing<D> {
    /// # Safety
    /// `descs` must point to `count` valid, zero-initialised descriptors and
    /// be aligned for `D`. A `count` of zero creates an inert empty ring whose
    /// descriptor accessors must not be called.
    pub unsafe fn new(descs: *mut D, count: usize) -> Self {
        Self {
            descs,
            count,
            tail: count.saturating_sub(1),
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

    fn slot(&self, idx: usize) -> usize {
        assert!(self.count != 0, "descriptor access on empty ring");
        idx % self.count
    }

    /// Volatile-reads descriptor `idx` into a local copy.
    pub fn load(&self, idx: usize) -> D {
        let slot = self.slot(idx);
        // SAFETY: `slot < count` and `descs` points to valid aligned ring
        // memory; `read_volatile` prevents caching device-written fields.
        unsafe { self.descs.add(slot).read_volatile() }
    }

    /// Performs the desc operation (volatile copy).
    pub fn desc(&self, idx: usize) -> D {
        self.load(idx)
    }

    /// Performs the desc mut operation through a write-back guard.
    pub fn desc_mut(&mut self, idx: usize) -> DmaDescMut<'_, D> {
        let slot = self.slot(idx);
        // SAFETY: `slot < count`; the returned guard has exclusive access to
        // this ring slot through the borrow of `self`.
        let ptr = unsafe { self.descs.add(slot) };
        let value = unsafe { ptr.read_volatile() };
        DmaDescMut {
            ptr,
            value,
            _marker: PhantomData,
        }
    }

    /// Check the next descriptor; returns `(index, packet_length)` if ready.
    pub fn poll(&self) -> Option<(usize, u16)> {
        if self.count == 0 {
            return None;
        }
        let next = (self.tail + 1) % self.count;
        let desc = self.load(next);
        if desc.is_done() {
            Some((next, desc.packet_length()))
        } else {
            None
        }
    }

    /// Advance tail after consuming a packet. Returns new tail.
    pub fn advance(&mut self) -> usize {
        if self.count == 0 {
            return 0;
        }
        self.tail = (self.tail + 1) % self.count;
        self.tail
    }

    /// Set up one RX descriptor with a pre-allocated buffer.
    pub fn setup_desc(&mut self, idx: usize, buf_phys: u64) {
        if self.count == 0 {
            return;
        }
        let mut d = self.desc_mut(idx);
        d.clear_status();
        d.set_buffer_addr(buf_phys);
    }

    /// Clear all descriptor statuses and rewind the tail to the pre-ring
    /// position. Callers must re-arm buffer addresses afterwards.
    pub fn reset(&mut self) {
        if self.count == 0 {
            self.tail = 0;
            return;
        }
        for idx in 0..self.count {
            let mut d = self.desc_mut(idx);
            d.clear_status();
        }
        self.tail = self.count - 1;
    }
}

pub struct TxRing<D: TxDescriptor> {
    descs: *mut D,
    count: usize,
    tail: usize,
}

// SAFETY: TxRing stores a raw descriptor pointer and indices only. Transfer
// across threads is sound when callers synchronize ownership of descriptor memory.
unsafe impl<D: TxDescriptor + Send> Send for TxRing<D> {}

impl<D: TxDescriptor> TxRing<D> {
    /// # Safety
    /// `descs` must point to `count` valid, zero-initialised descriptors and
    /// be aligned for `D`. A `count` of zero creates an inert empty ring whose
    /// descriptor accessors must not be called.
    pub unsafe fn new(descs: *mut D, count: usize) -> Self {
        Self {
            descs,
            count,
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

    fn slot(&self, idx: usize) -> usize {
        assert!(self.count != 0, "descriptor access on empty ring");
        idx % self.count
    }

    /// Volatile-reads descriptor `idx` into a local copy.
    pub fn load(&self, idx: usize) -> D {
        let slot = self.slot(idx);
        // SAFETY: `slot < count` and `descs` points to valid aligned ring
        // memory; `read_volatile` prevents caching device-written fields.
        unsafe { self.descs.add(slot).read_volatile() }
    }

    /// Performs the desc operation (volatile copy).
    pub fn desc(&self, idx: usize) -> D {
        self.load(idx)
    }

    /// Performs the desc mut operation through a write-back guard.
    pub fn desc_mut(&mut self, idx: usize) -> DmaDescMut<'_, D> {
        let slot = self.slot(idx);
        // SAFETY: `slot < count`; the returned guard has exclusive access to
        // this ring slot through the borrow of `self`.
        let ptr = unsafe { self.descs.add(slot) };
        let value = unsafe { ptr.read_volatile() };
        DmaDescMut {
            ptr,
            value,
            _marker: PhantomData,
        }
    }

    /// Prepare and submit a packet at the current tail slot.
    /// Returns the descriptor index used.
    pub fn submit(&mut self, phys: u64, len: u16) -> usize {
        if self.count == 0 {
            return 0;
        }
        let idx = self.tail;
        {
            let mut d = self.desc_mut(idx);
            d.clear();
            d.set_buffer(phys, len);
            d.set_eop_ifcs_rs();
        }
        self.tail = (idx + 1) % self.count;
        idx
    }

    /// Returns whether done.
    pub fn is_done(&self, idx: usize) -> bool {
        if self.count == 0 {
            return false;
        }
        self.load(idx).is_done()
    }

    /// Clear all descriptors and rewind the tail to slot 0.
    pub fn reset(&mut self) {
        if self.count == 0 {
            self.tail = 0;
            return;
        }
        for idx in 0..self.count {
            let mut d = self.desc_mut(idx);
            d.clear();
        }
        self.tail = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, Default)]
    struct TestRx {
        addr: u64,
        status: u8,
        len: u16,
    }
    const TEST_DD: u8 = 1;

    impl RxDescriptor for TestRx {
        fn set_buffer_addr(&mut self, phys: u64) {
            self.addr = phys;
        }
        fn is_done(&self) -> bool {
            self.status & TEST_DD != 0
        }
        fn packet_length(&self) -> u16 {
            self.len
        }
        fn clear_status(&mut self) {
            self.status = 0;
            self.len = 0;
        }
    }

    #[derive(Clone, Copy, Default)]
    struct TestTx {
        addr: u64,
        len: u16,
        cmd: u8,
        status: u8,
    }
    const TEST_TX_DD: u8 = 1;

    impl TxDescriptor for TestTx {
        fn set_buffer(&mut self, phys: u64, len: u16) {
            self.addr = phys;
            self.len = len;
        }
        fn set_eop_ifcs_rs(&mut self) {
            self.cmd = 0x2A;
        }
        fn is_done(&self) -> bool {
            self.status & TEST_TX_DD != 0
        }
        fn clear(&mut self) {
            *self = Self::default();
        }
    }

    #[test]
    fn guard_writes_through_to_descriptor_memory() {
        let mut mem = [TestRx::default(); 2];
        let mut ring = unsafe { RxRing::new(mem.as_mut_ptr(), 2) };
        ring.setup_desc(1, 0x1234_5678);
        assert_eq!(mem[1].addr, 0x1234_5678);
        assert_eq!(ring.load(1).addr, 0x1234_5678);

        mem[0].status = TEST_DD;
        mem[0].len = 0x400;
        assert_eq!(ring.poll(), Some((0, 0x400)));
    }

    #[test]
    fn tx_submit_and_reset_use_volatile_guard() {
        let mut mem = [TestTx::default(); 4];
        let mut ring = unsafe { TxRing::new(mem.as_mut_ptr(), 4) };
        let idx = ring.submit(0xDEAD_BEEF, 1514);
        assert_eq!(idx, 0);
        assert_eq!(ring.tail(), 1);
        assert_eq!(mem[0].addr, 0xDEAD_BEEF);
        assert_eq!(mem[0].len, 1514);
        assert_eq!(mem[0].cmd, 0x2A);
        assert!(!ring.is_done(0));
        mem[0].status = TEST_TX_DD;
        assert!(ring.is_done(0));

        ring.reset();
        assert_eq!(ring.tail(), 0);
        assert_eq!(mem[0].addr, 0);
        assert_eq!(mem[0].cmd, 0);
    }

    #[test]
    fn rx_reset_clears_status_and_rewinds_tail() {
        let mut mem = [TestRx::default(); 4];
        mem[1].status = TEST_DD;
        let mut ring = unsafe { RxRing::new(mem.as_mut_ptr(), 4) };
        ring.advance();
        assert_eq!(ring.tail(), 0);
        ring.reset();
        assert_eq!(ring.tail(), 3);
        assert!(ring.poll().is_none());
        assert!(mem.iter().all(|d| d.status == 0 && d.len == 0));
    }

    #[test]
    fn zero_count_ring_is_inert() {
        let mut rx_mem = [TestRx::default(); 1];
        let mut rx = unsafe { RxRing::new(rx_mem.as_mut_ptr(), 0) };
        assert_eq!(rx.tail(), 0);
        assert!(rx.poll().is_none());
        assert_eq!(rx.advance(), 0);
        rx.setup_desc(0, 0x1000);
        rx.reset();
        assert_eq!(rx.count(), 0);

        let mut tx_mem = [TestTx::default(); 1];
        let mut tx = unsafe { TxRing::new(tx_mem.as_mut_ptr(), 0) };
        assert_eq!(tx.submit(0x1000, 64), 0);
        assert!(!tx.is_done(0));
        tx.reset();
        assert_eq!(tx.tail(), 0);
    }
}
