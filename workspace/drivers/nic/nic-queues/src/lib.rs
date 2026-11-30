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
    pub unsafe fn new(descs: *mut D, count: usize) -> Self {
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

    /// Performs the desc operation.
    pub fn desc(&self, idx: usize) -> &D {
        // SAFETY: `idx % count` is in bounds and `descs` points to `count` valid descriptors.
        unsafe { &*self.descs.add(idx % self.count) }
    }

    /// Performs the desc mut operation.
    pub fn desc_mut(&mut self, idx: usize) -> &mut D {
        // SAFETY: `new` guarantees `descs` points to `count` valid descriptors.
        // Indexing is wrapped modulo `count`, so pointer arithmetic stays in ring bounds.
        unsafe { &mut *self.descs.add(idx % self.count) }
    }

    /// Check the next descriptor; returns `(index, packet_length)` if ready.
    pub fn poll(&self) -> Option<(usize, u16)> {
        let next = (self.tail + 1) % self.count;
        // SAFETY: `next < count` and `descs` points to `count` valid descriptors.
        // Immutable access does not violate aliasing.
        let desc = unsafe { &*self.descs.add(next) };
        if desc.is_done() {
            Some((next, desc.packet_length()))
        } else {
            None
        }
    }

    /// Advance tail after consuming a packet. Returns new tail.
    pub fn advance(&mut self) -> usize {
        self.tail = (self.tail + 1) % self.count;
        self.tail
    }

    /// Set up one RX descriptor with a pre-allocated buffer.
    pub fn setup_desc(&mut self, idx: usize, buf_phys: u64) {
        let d = self.desc_mut(idx);
        d.clear_status();
        d.set_buffer_addr(buf_phys);
    }
}

pub struct TxRing<D: TxDescriptor> {
    descs: *mut D,
    count: usize,
    tail: usize,
}

// SAFETY: TxRing stores a raw descriptor pointer and indices only. Transfer
// across threads is sound when callers synchronize ownership of descriptor memory.
unsafe impl<D: TxDescriptor> Send for TxRing<D> {}

impl<D: TxDescriptor> TxRing<D> {
    /// # Safety
    /// `descs` must point to `count` valid, zero-initialised descriptors.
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

    /// Performs the desc operation.
    pub fn desc(&self, idx: usize) -> &D {
        // SAFETY: `idx % count` is in bounds and `descs` points to `count` valid descriptors.
        unsafe { &*self.descs.add(idx % self.count) }
    }

    /// Performs the desc mut operation.
    pub fn desc_mut(&mut self, idx: usize) -> &mut D {
        // SAFETY: `idx % count` is in bounds and mutable access is gated by `&mut self`.
        unsafe { &mut *self.descs.add(idx % self.count) }
    }

    /// Prepare and submit a packet at the current tail slot.
    /// Returns the descriptor index used.
    pub fn submit(&mut self, phys: u64, len: u16) -> usize {
        let idx = self.tail;
        let d = self.desc_mut(idx);
        d.clear();
        d.set_buffer(phys, len);
        d.set_eop_ifcs_rs();
        self.tail = (idx + 1) % self.count;
        idx
    }

    /// Returns whether done.
    pub fn is_done(&self, idx: usize) -> bool {
        self.desc(idx).is_done()
    }
}
