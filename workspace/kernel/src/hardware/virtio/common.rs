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

//! Common VirtIO infrastructure
//!
//! Provides virtqueue management and device initialization logic
//! shared across all VirtIO drivers.
//!
//! Reference: VirtIO spec v1.2, Section 2 (Basic Facilities of a Virtio Device)
//! https://docs.oasis-open.org/virtio/virtio/v1.2/os/virtio-v1.2-os.html#_basic-facilities-of-a-virtio-device

use super::{vring_flags, VirtqDesc};
use crate::{
    hardware::pci_client::{Bar, PciDevice},
    memory::{self, PhysFrame},
};
use core::{
    ptr::{read_volatile, write_volatile},
    sync::atomic::{fence, AtomicU16, Ordering},
};
use endian_num::Le;

/// VirtIO device features
pub mod features {
    pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1 << 28;
    pub const VIRTIO_F_RING_EVENT_IDX: u64 = 1 << 29;
    pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;
    pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1 << 33;
    pub const VIRTIO_F_RING_PACKED: u64 = 1 << 34;
    pub const VIRTIO_F_IN_ORDER: u64 = 1 << 35;
    pub const VIRTIO_F_ORDER_PLATFORM: u64 = 1 << 36;
    pub const VIRTIO_F_SR_IOV: u64 = 1 << 37;
    pub const VIRTIO_F_NOTIFICATION_DATA: u64 = 1 << 38;
}

/// Available ring structure (device -> driver notifications)
#[repr(C)]
pub struct VirtqAvail {
    pub flags: AtomicU16,
    pub idx: AtomicU16,
    // ring follows (variable length)
    // used_event follows ring (if VIRTIO_F_RING_EVENT_IDX)
}

/// Used ring element
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct VirtqUsedElem {
    /// Index of start of used descriptor chain
    pub id: u32,
    /// Total length of the descriptor chain
    pub len: u32,
}

/// Used ring structure (driver -> device notifications)
#[repr(C)]
pub struct VirtqUsed {
    pub flags: AtomicU16,
    pub idx: AtomicU16,
    // ring follows (variable length)
    // avail_event follows ring (if VIRTIO_F_RING_EVENT_IDX)
}

/// A VirtIO virtqueue
///
/// This structure manages the split virtqueue format as described in
/// VirtIO spec section 2.6 (Split Virtqueues).
pub struct Virtqueue {
    /// Queue size (must be power of 2)
    queue_size: u16,

    /// Contiguous legacy vring allocation backing desc+avail+used
    _ring_area: PhysFrame,

    /// Physical address of descriptor table
    desc_area: u64,

    /// Physical address of available ring
    avail_area: u64,

    /// Physical address of used ring
    used_area: u64,
    /// Total size of the contiguous vring allocation.
    ring_size: usize,
    /// Device-visible address of the descriptor table (IOVA when translated).
    desc_area_dev: u64,
    /// Device-visible address of the available ring.
    avail_area_dev: u64,
    /// Device-visible address of the used ring.
    used_area_dev: u64,

    /// Virtual address of descriptor table
    desc_ptr: *mut VirtqDesc,

    /// Virtual address of available ring
    avail_ptr: *mut VirtqAvail,

    /// Virtual address of available ring entries
    avail_ring_ptr: *mut u16,

    /// Virtual address of used ring
    used_ptr: *mut VirtqUsed,

    /// Virtual address of used ring entries
    used_ring_ptr: *mut VirtqUsedElem,

    /// Head of the free-descriptor linked list (stored in desc[i].next).
    /// When queue_size ≤ INLINE_FREE_SIZE we use the inline array instead,
    /// keeping the hot path entirely in-stack / in-struct (no Vec overhead).
    first_free: u16,
    /// Number of free descriptors.
    free_count: u16,

    /// Last seen used index
    last_used_idx: u16,

    /// Next available index
    next_avail_idx: u16,
}

// Send is safe because we manage synchronization via SpinLocks in usage
unsafe impl Send for Virtqueue {}

impl Virtqueue {
    #[inline]
    fn align_up(value: usize, align: usize) -> usize {
        debug_assert!(align.is_power_of_two());
        (value + align - 1) & !(align - 1)
    }

    /// Create a new virtqueue with the specified size
    ///
    /// # Safety
    /// The caller must ensure that the allocated memory is properly mapped
    /// and accessible.
    pub unsafe fn new(queue_size: u16) -> Result<Self, &'static str> {
        if !queue_size.is_power_of_two() {
            return Err("Queue size must be power of 2");
        }

        let desc_size = queue_size as usize * core::mem::size_of::<VirtqDesc>();
        let avail_size = 6 + queue_size as usize * 2;
        let used_size = 6 + queue_size as usize * core::mem::size_of::<VirtqUsedElem>();
        // Legacy virtio layout (Section 2.5.1): the device derives ring offsets
        // from the descriptor-table PFN using PAGE_ALIGN.  The driver MUST
        // match that same alignment or device and driver will read/write
        // different memory locations.
        let avail_offset = Self::align_up(desc_size, 4096); // PAGE_ALIGN(desc_size)
        let used_offset = Self::align_up(avail_offset + avail_size, 4096); // PAGE_ALIGN(avail_end)
        let total_size = used_offset + used_size;

        // Critical: legacy QUEUE_PFN describes one contiguous vring region.
        let ring_pages = (total_size + 4095) / 4096;
        let ring_order = ring_pages.next_power_of_two().trailing_zeros() as u8;
        let ring_area = crate::sync::with_irqs_disabled(|token| {
            memory::allocate_phys_contiguous(token, ring_order)
        })
        .map_err(|_| "Failed to allocate virtqueue ring")?;
        let ring_phys = ring_area.start_address.as_u64();
        let desc_phys = ring_phys;
        let avail_phys = ring_phys + avail_offset as u64;
        let used_phys = ring_phys + used_offset as u64;

        // SAFETY: we just allocated these frames; convert phys => virt via HHDM
        // With UEFI bootloader HHDM, all physical memory is already mapped, so we can
        // directly use phys_to_virt without additional page table modifications.
        // DO NOT call ensure_identity_map here - it can corrupt active page tables!

        let desc_virt = crate::memory::phys_to_virt(desc_phys);
        let avail_virt = crate::memory::phys_to_virt(avail_phys);
        let used_virt = crate::memory::phys_to_virt(used_phys);

        let desc_ptr = desc_virt as *mut VirtqDesc;
        let avail_ptr = avail_virt as *mut VirtqAvail;
        let avail_ring_ptr = (avail_virt + 4) as *mut u16;
        let used_ptr = used_virt as *mut VirtqUsed;
        let used_ring_ptr = (used_virt + 4) as *mut VirtqUsedElem;

        // Zero out the memory
        // SAFETY: we allocated these pages and they're mapped via HHDM
        core::ptr::write_bytes(desc_ptr as *mut u8, 0, total_size);

        // Initialize free-descriptor linked list through desc[i].next.
        // Descriptor i points to i+1; the last has flags=0 and next=0.
        for i in 0..queue_size - 1 {
            let desc = &mut *desc_ptr.add(i as usize);
            desc.next = Le::<u16>::from_ne(i + 1);
        }
        // last descriptor does not chain further
        let last_desc = &mut *desc_ptr.add((queue_size - 1) as usize);
        last_desc.next = Le::<u16>::from_ne(0);
        last_desc.flags = Le::<u16>::from_ne(0);

        Ok(Self {
            queue_size,
            _ring_area: ring_area,
            desc_area: desc_phys,
            avail_area: avail_phys,
            used_area: used_phys,
            ring_size: total_size,
            desc_area_dev: desc_phys,
            avail_area_dev: avail_phys,
            used_area_dev: used_phys,
            desc_ptr,
            avail_ptr,
            avail_ring_ptr,
            used_ptr,
            used_ring_ptr,
            first_free: 0,
            free_count: queue_size,
            last_used_idx: 0,
            next_avail_idx: 0,
        })
    }

    /// Get the physical address of the descriptor table
    pub fn desc_area(&self) -> u64 {
        self.desc_area
    }

    /// Physical base of the whole contiguous vring allocation.
    pub fn ring_phys(&self) -> u64 {
        self.desc_area
    }

    /// Size of the contiguous vring allocation.
    pub fn ring_size(&self) -> usize {
        self.ring_size
    }

    /// Set the device-visible addresses after an IOMMU mapping.
    ///
    /// The three rings live in one contiguous allocation, so callers map the
    /// whole allocation and pass `physical + delta` for each part.
    pub fn set_device_addresses(&mut self, desc: u64, avail: u64, used: u64) {
        self.desc_area_dev = desc;
        self.avail_area_dev = avail;
        self.used_area_dev = used;
    }

    /// Device-visible descriptor table address.
    pub fn desc_area_dev(&self) -> u64 {
        self.desc_area_dev
    }

    /// Get the physical address of the available ring
    pub fn avail_area(&self) -> u64 {
        self.avail_area
    }

    /// Get the physical address of the used ring
    pub fn used_area(&self) -> u64 {
        self.used_area
    }

    /// Get the queue size (number of descriptors)
    pub fn queue_size(&self) -> usize {
        self.queue_size as usize
    }

    /// Allocate a descriptor from the free list.
    ///
    /// Returns the head descriptor index, or `None` if none are free.
    pub fn alloc_descriptor(&mut self) -> Option<u16> {
        if self.free_count == 0 || self.queue_size == 0 {
            return None;
        }
        let idx = self.first_free;
        if idx >= self.queue_size {
            // Free-list corruption: fail closed instead of indexing past the
            // descriptor table.
            self.free_count = 0;
            log::error!("virtio: free list head {} out of range {}", idx, self.queue_size);
            return None;
        }
        // SAFETY: idx is a valid descriptor index.
        let next = unsafe { core::ptr::read_volatile(&(*self.desc_ptr.add(idx as usize)).next) }
            .to_ne();
        if next >= self.queue_size && self.free_count > 1 {
            self.free_count = 0;
            log::error!("virtio: corrupted free-list next {} (size {})", next, self.queue_size);
            return None;
        }
        self.first_free = next;
        self.free_count -= 1;
        Some(idx)
    }

    /// Free a descriptor chain back into the free list.
    ///
    /// Walks the chain via NEXT flags and re-links each descriptor
    /// at the head of the free list.
    pub fn free_descriptor(&mut self, head: u16) {
        let mut current = head;
        let mut steps = 0usize;

        // Bound the walk: device-supplied used-ring ids or a corrupted chain
        // must never cause an out-of-bounds access or an infinite loop.
        while steps < self.queue_size as usize {
            steps += 1;
            if current >= self.queue_size {
                log::error!("virtio: free invalid descriptor {}", current);
                break;
            }
            if self.free_count >= self.queue_size {
                log::error!("virtio: double free detected (descriptor {})", current);
                break;
            }
            // SAFETY: current is a valid descriptor index (belongs to this queue).
            let desc = unsafe { &*self.desc_ptr.add(current as usize) };
            let flags = unsafe { core::ptr::read_volatile(&desc.flags) }.to_ne();
            let next = unsafe { core::ptr::read_volatile(&desc.next) }.to_ne();
            let has_next = flags & vring_flags::NEXT != 0;

            // Re-link this descriptor at the head of the free list.
            let desc_mut = unsafe { &mut *self.desc_ptr.add(current as usize) };
            unsafe {
                core::ptr::write_volatile(
                    &mut desc_mut.next,
                    Le::<u16>::from_ne(self.first_free),
                );
                core::ptr::write_volatile(&mut desc_mut.flags, Le::<u16>::from_ne(0));
            }
            self.first_free = current;
            self.free_count += 1;

            if !has_next {
                break;
            }
            if next >= self.queue_size || next == current {
                log::error!("virtio: invalid descriptor chain at {}", current);
                break;
            }
            current = next;
        }
    }

    /// Add a buffer to the virtqueue
    ///
    /// Returns the descriptor index (token) that can be used to track completion
    ///
    /// # Arguments
    /// * `buffers`: A list of (physical_address, length, is_write_only)
    pub fn add_buffer(&mut self, buffers: &[(u64, u32, bool)]) -> Result<u16, &'static str> {
        if buffers.is_empty() {
            return Err("Empty buffer list");
        }
        if self.queue_size == 0 || buffers.len() > self.queue_size as usize {
            return Err("Buffer list exceeds queue size");
        }

        if buffers.len() > self.free_count as usize {
            return Err("Not enough free descriptors");
        }

        // Allocate descriptor chain
        let head = self.alloc_descriptor().ok_or("No free descriptors")?;
        let mut current = head;

        for (i, &(addr, len, write)) in buffers.iter().enumerate() {
            let is_last = i == buffers.len() - 1;
            if current >= self.queue_size {
                self.free_descriptor(head);
                return Err("Invalid descriptor index");
            }

            // SAFETY: current is a valid index regulated by alloc_descriptor.
            // Descriptor fields are written with volatile stores: the device
            // reads this DMA memory concurrently.
            let desc = unsafe { &mut *self.desc_ptr.add(current as usize) };
            unsafe {
                core::ptr::write_volatile(&mut desc.addr, Le::<u64>::from_ne(addr));
                core::ptr::write_volatile(&mut desc.len, Le::<u32>::from_ne(len));
                core::ptr::write_volatile(
                    &mut desc.flags,
                    Le::<u16>::from_ne(if write { vring_flags::WRITE } else { 0 }),
                );
            }

            if !is_last {
                let next = match self.alloc_descriptor() {
                    Some(next) if next < self.queue_size => next,
                    _ => {
                        self.free_descriptor(head);
                        return Err("No free descriptors");
                    }
                };
                unsafe {
                    let flags = core::ptr::read_volatile(&desc.flags).to_ne();
                    core::ptr::write_volatile(
                        &mut desc.flags,
                        Le::<u16>::from_ne(flags | vring_flags::NEXT),
                    );
                    core::ptr::write_volatile(&mut desc.next, Le::<u16>::from_ne(next));
                }
                current = next;
            }
        }

        // Add to available ring
        // SAFETY: Atomic load
        let avail_idx = unsafe { (*self.avail_ptr).idx.load(Ordering::Acquire) };
        let ring_idx = (avail_idx as usize % self.queue_size as usize) as usize;

        // Publish all descriptor writes before exposing the head to the device.
        fence(Ordering::Release);

        // SAFETY: ring_idx is bounded by queue_size
        unsafe {
            write_volatile(self.avail_ring_ptr.add(ring_idx), head);
        }
        fence(Ordering::Release);

        // Update available index
        // SAFETY: Atomic store
        unsafe {
            (*self.avail_ptr)
                .idx
                .store(avail_idx.wrapping_add(1), Ordering::Release);
        }

        self.next_avail_idx = avail_idx.wrapping_add(1);

        Ok(head)
    }

    /// Check if there are any used buffers
    pub fn has_used(&self) -> bool {
        // SAFETY: Atomic load
        let used_idx = unsafe { (*self.used_ptr).idx.load(Ordering::Acquire) };
        self.last_used_idx != used_idx
    }

    /// Return a snapshot of `(device_used_idx, driver_last_used_idx)` for diagnostics.
    pub fn used_indices(&self) -> (u16, u16) {
        // SAFETY: Atomic load from the used ring header.
        let used_idx = unsafe { (*self.used_ptr).idx.load(Ordering::Acquire) };
        (used_idx, self.last_used_idx)
    }

    /// Peek at the next used buffer without consuming it.
    ///
    /// Returns (descriptor_index, length_written) but does NOT advance
    /// `last_used_idx` or free descriptors.  The caller must call
    /// `get_used` afterwards to actually consume the entry.
    /// Returns `None` if the used ring is empty.
    pub fn peek_used(&self) -> Option<(u16, u32)> {
        if self.queue_size == 0 {
            return None;
        }
        let used_idx = unsafe { (*self.used_ptr).idx.load(Ordering::Acquire) };
        if self.last_used_idx == used_idx {
            return None;
        }
        let ring_idx = (self.last_used_idx as usize % self.queue_size as usize) as usize;
        let elem = unsafe { read_volatile(self.used_ring_ptr.add(ring_idx)) };
        if elem.id >= self.queue_size as u32 {
            return None;
        }
        Some((elem.id as u16, elem.len))
    }

    /// Get the next used buffer
    ///
    /// Returns (descriptor_index, length_written)
    pub fn get_used(&mut self) -> Option<(u16, u32)> {
        if self.queue_size == 0 {
            return None;
        }
        // SAFETY: Atomic load
        let used_idx = unsafe { (*self.used_ptr).idx.load(Ordering::Acquire) };
        let mut scanned = 0usize;
        while self.last_used_idx != used_idx && scanned < self.queue_size as usize {
            scanned += 1;
            let ring_idx = (self.last_used_idx as usize % self.queue_size as usize) as usize;
            // SAFETY: ring_idx is bounded by queue_size.
            let elem = unsafe { read_volatile(self.used_ring_ptr.add(ring_idx)) };
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            if elem.id >= self.queue_size as u32 {
                log::error!(
                    "virtio: device returned out-of-range descriptor id {} (size {})",
                    elem.id,
                    self.queue_size
                );
                continue;
            }
            self.free_descriptor(elem.id as u16);
            return Some((elem.id as u16, elem.len));
        }
        None
    }

    /// Notify the device (should write to queue_notify register)
    ///
    /// When `VIRTIO_F_RING_EVENT_IDX` is negotiated, the device sets the
    /// `VRING_USED_F_NO_NOTIFY` flag in the used ring to suppress
    /// driver notifications.  Without event_idx we always notify.
    pub fn should_notify(&self) -> bool {
        // SAFETY: used_ptr points to the valid used ring header.
        let used_flags = unsafe { (*self.used_ptr).flags.load(Ordering::Acquire) };
        // VRING_USED_F_NO_NOTIFY = 1
        (used_flags & 1) == 0
    }
}

/// VirtIO device base
///
/// Common functionality for all VirtIO devices
pub struct VirtioDevice {
    /// PCI device
    pub pci_dev: PciDevice,

    /// I/O base address (BAR0 for legacy devices)
    pub io_base: u16,

    /// Offset of the device-specific configuration inside BAR0.
    ///
    /// Fixed at `VIRTIO_PCI_CONFIG_OFF` (0x14) by the spec, but exposed so a hypervisor
    /// quirk can be handled without moving the common-config registers.
    cfg_offset: u16,
}

impl VirtioDevice {
    /// Create a new VirtIO device from a PCI device
    ///
    /// # Safety
    /// The PCI device must be a valid VirtIO device
    pub unsafe fn new(pci_dev: PciDevice) -> Result<Self, &'static str> {
        // Read BAR0 (I/O space for legacy VirtIO devices)
        let bar0 = pci_dev.read_bar(0).ok_or("BAR0 not present")?;

        let io_base = match bar0 {
            Bar::Io { port } => port,
            _ => return Err("BAR0 is not I/O space (legacy VirtIO required)"),
        };

        // Enable I/O space and bus mastering
        pci_dev.enable_io_space();
        pci_dev.enable_bus_master();

        Ok(Self {
            pci_dev,
            io_base,
            cfg_offset: 0x14, // VIRTIO_PCI_CONFIG_OFF
        })
    }

    /// Current device-specific configuration offset inside BAR0.
    pub fn cfg_offset(&self) -> u16 {
        self.cfg_offset
    }

    /// Override the device-specific configuration offset.
    pub fn set_cfg_offset(&mut self, offset: u16) {
        self.cfg_offset = offset;
    }

    /// Read a 16-bit value from the **device-specific** configuration.
    pub fn read_cfg_u16(&self, offset: u16) -> u16 {
        self.read_reg_u16(self.cfg_offset.wrapping_add(offset))
    }

    /// Read an 8-bit value from a device register
    pub fn read_reg_u8(&self, offset: u16) -> u8 {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::inb(self.io_base.wrapping_add(offset)) }
    }

    /// Read a 16-bit value from a device register
    pub fn read_reg_u16(&self, offset: u16) -> u16 {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::inw(self.io_base.wrapping_add(offset)) }
    }

    /// Read a 32-bit value from a device register
    pub fn read_reg_u32(&self, offset: u16) -> u32 {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::inl(self.io_base.wrapping_add(offset)) }
    }

    /// Write an 8-bit value to a device register
    pub fn write_reg_u8(&self, offset: u16, value: u8) {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::outb(self.io_base.wrapping_add(offset), value) }
    }

    /// Write a 16-bit value to a device register
    pub fn write_reg_u16(&self, offset: u16, value: u16) {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::outw(self.io_base.wrapping_add(offset), value) }
    }

    /// Write a 32-bit value to a device register
    pub fn write_reg_u32(&self, offset: u16, value: u32) {
        // SAFETY: I/O port access to VirtIO device registers
        unsafe { crate::arch::io::outl(self.io_base.wrapping_add(offset), value) }
    }

    /// Read device features
    pub fn read_device_features(&self) -> u32 {
        self.read_reg_u32(0) // VIRTIO_PCI_HOST_FEATURES
    }

    /// Write guest features
    pub fn write_guest_features(&self, features: u32) {
        self.write_reg_u32(4, features); // VIRTIO_PCI_GUEST_FEATURES
    }

    /// Get device status
    pub fn get_status(&self) -> u8 {
        self.read_reg_u8(18) // VIRTIO_PCI_STATUS
    }

    /// Set device status
    pub fn set_status(&self, status: u8) {
        self.write_reg_u8(18, status); // VIRTIO_PCI_STATUS
    }

    /// Add status flags
    pub fn add_status(&self, status: u8) {
        let current = self.get_status();
        self.set_status(current | status);
    }

    /// Reset the device
    pub fn reset(&self) {
        self.set_status(0);
    }

    /// Read ISR status (clears interrupt)
    pub fn read_isr_status(&self) -> u8 {
        self.read_reg_u8(19) // VIRTIO_PCI_ISR
    }

    /// Acknowledge interrupt (write 0 to ISR)
    pub fn ack_interrupt(&self) {
        // Reading ISR already clears it, but we can also write to acknowledge
        let _ = self.read_reg_u8(19); // VIRTIO_PCI_ISR
    }

    /// Setup a virtqueue.
    ///
    /// Refuses sizes larger than the device's queue or unaligned/truncated
    /// legacy ring addresses instead of silently programming a mismatched
    /// ring layout.
    pub fn setup_queue(&self, queue_index: u16, queue: &Virtqueue) -> Result<(), &'static str> {
        // Select queue
        self.write_reg_u16(14, queue_index); // VIRTIO_PCI_QUEUE_SEL

        let max = self.read_reg_u16(12); // VIRTIO_PCI_QUEUE_NUM
        if max == 0 {
            return Err("virtio device queue unavailable");
        }
        if (queue.queue_size() as u16) > max {
            log::error!(
                "virtio: queue {} size {} > device max {}",
                queue_index,
                queue.queue_size(),
                max,
            );
            return Err("virtio queue larger than device maximum");
        }
        let base = queue.desc_area_dev();
        if base & 0xFFF != 0 {
            return Err("virtio queue address not page aligned");
        }
        let pfn = base >> 12;
        if pfn > u32::MAX as u64 {
            return Err("virtio queue address exceeds legacy PFN range");
        }

        // Set queue addresses (page-aligned physical addresses >> 12)
        let desc_pfn = pfn as u32;
        self.write_reg_u32(8, desc_pfn); // VIRTIO_PCI_QUEUE_PFN

        log::info!(
            "virtio: queue {} set up (size={}, pfn={:#x})",
            queue_index,
            queue.queue_size(),
            desc_pfn,
        );
        Ok(())
    }

    /// Read the queue size exposed by the selected legacy PCI queue.
    pub fn queue_max_size(&self, queue_index: u16) -> u16 {
        self.write_reg_u16(14, queue_index); // VIRTIO_PCI_QUEUE_SEL
        self.read_reg_u16(12) // VIRTIO_PCI_QUEUE_NUM
    }

    /// Notify a queue
    pub fn notify_queue(&self, queue_index: u16) {
        // Write as 32-bit: some QEMU/config combos ignore 16-bit writes
        // to the QueueNotify register.
        self.write_reg_u32(16, queue_index as u32); // VIRTIO_PCI_QUEUE_NOTIFY
    }
}
