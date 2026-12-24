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

//! Virtio balloon driver (virtio-mmio v2, inflate/deflate queues).
//!
//! Sends page frame numbers to the device: queue `0` inflates the balloon
//! (hands pages to the host), queue `1` deflates it (takes pages back).
use core::ptr::{addr_of, addr_of_mut, read_volatile};

use crate::virtio::{self, Bus, Transport, AVAIL_F_NO_INTERRUPT};

/// Device id of a balloon device.
pub const DEVICE_ID: u32 = 5;
/// Transport page offset from the console transport page.
pub const BASE_OFFSET_FROM_CONSOLE: u64 = 0x4000;
/// Inflate queue index.
const QUEUE_INFLATE: u32 = 0;
/// Deflate queue index.
const QUEUE_DEFLATE: u32 = 1;
/// Queue size used by this driver.
const QUEUE_SIZE: u16 = 8;
/// Maximum number of PFNs sent in one request.
pub const MAX_PFNS: usize = 16;
/// Bounded number of used-ring polls after a notify.
const USED_POLLS: u32 = 64;

/// Failure reasons of the balloon requests.
pub mod failure {
    /// The transport does not report the balloon device id.
    pub const DEVICE_ID: u8 = 1;
    /// `VIRTIO_F_VERSION_1` could not be negotiated.
    pub const FEATURES: u8 = 2;
    /// The request queue could not be programmed.
    pub const QUEUE: u8 = 3;
    /// The device rejected the `DRIVER_OK` status.
    pub const DRIVER_OK: u8 = 4;
    /// The device never completed the request.
    pub const COMPLETION: u8 = 5;
    /// The PFN list is empty or exceeds [`MAX_PFNS`].
    pub const REQUEST_SIZE: u8 = 6;
}

#[repr(C, align(16))]
struct DescriptorTable([u8; 16 * QUEUE_SIZE as usize]);
#[repr(C, align(16))]
struct AvailRing([u8; 4 + 2 * QUEUE_SIZE as usize]);
#[repr(C, align(16))]
struct UsedRing([u8; 4 + 8 * QUEUE_SIZE as usize]);

static mut DESCRIPTORS: DescriptorTable = DescriptorTable([0; 16 * QUEUE_SIZE as usize]);
static mut AVAILABLE: AvailRing = AvailRing([0; 4 + 2 * QUEUE_SIZE as usize]);
static mut USED: UsedRing = UsedRing([0; 4 + 8 * QUEUE_SIZE as usize]);
static mut PFN_BUFFER: virtio::Aligned<{ MAX_PFNS * 4 }> =
    virtio::Aligned([0; MAX_PFNS * 4]);

/// Inflates the balloon with `pfns`.
///
/// # Safety
///
/// `base` must be the guest-physical address of the balloon transport page,
/// mapped readable and writable by the active page tables.
pub unsafe fn inflate(base: u64, pfns: &[u32]) -> Result<(), u8> {
    inflate_with(Bus::at(base), pfns)
}

/// Same as [`inflate`] on an already constructed transport.
pub fn inflate_with<T: Transport>(bus: T, pfns: &[u32]) -> Result<(), u8> {
    submit(bus, QUEUE_INFLATE, pfns)
}

/// Deflates the balloon with `pfns`.
///
/// # Safety
///
/// `base` must be the guest-physical address of the balloon transport page,
/// mapped readable and writable by the active page tables.
pub unsafe fn deflate(base: u64, pfns: &[u32]) -> Result<(), u8> {
    deflate_with(Bus::at(base), pfns)
}

/// Same as [`deflate`] on an already constructed transport.
pub fn deflate_with<T: Transport>(bus: T, pfns: &[u32]) -> Result<(), u8> {
    submit(bus, QUEUE_DEFLATE, pfns)
}

fn submit<T: Transport>(bus: T, queue_index: u32, pfns: &[u32]) -> Result<(), u8> {
    if pfns.is_empty() || pfns.len() > MAX_PFNS {
        return Err(failure::REQUEST_SIZE);
    }
    if !virtio::probe(&bus, DEVICE_ID) {
        return Err(failure::DEVICE_ID);
    }
    virtio::begin(&bus);
    if !virtio::negotiate_version_1(&bus) {
        return Err(failure::FEATURES);
    }
    let desc_gpa = addr_of!(DESCRIPTORS) as u64;
    let avail_gpa = addr_of!(AVAILABLE) as u64;
    let used_gpa = addr_of!(USED) as u64;
    // SAFETY: the tables are `.bss` buffers the device model can address.
    if !unsafe { virtio::setup_queue(&bus, queue_index, QUEUE_SIZE, desc_gpa, avail_gpa, used_gpa) } {
        return Err(failure::QUEUE);
    }
    let byte_len = pfns.len() * 4;
    // SAFETY: the tables and PFN buffer are `.bss` objects of the sizes used.
    unsafe {
        core::ptr::write_bytes(
            addr_of_mut!(DESCRIPTORS).cast::<u8>(),
            0,
            16 * QUEUE_SIZE as usize,
        );
        core::ptr::write_bytes(
            addr_of_mut!(AVAILABLE).cast::<u8>(),
            0,
            4 + 2 * QUEUE_SIZE as usize,
        );
        core::ptr::write_bytes(
            addr_of_mut!(USED).cast::<u8>(),
            0,
            4 + 8 * QUEUE_SIZE as usize,
        );
        let buffer = addr_of_mut!(PFN_BUFFER).cast::<u8>();
        for (index, pfn) in pfns.iter().enumerate() {
            let bytes = pfn.to_le_bytes();
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                buffer.add(index * 4),
                4,
            );
        }
        let desc = addr_of_mut!(DESCRIPTORS).cast::<u8>();
        virtio::write_u64(desc, 0, addr_of!(PFN_BUFFER) as u64);
        virtio::write_u32(desc, 8, byte_len as u32);
        virtio::write_u16(desc, 12, 0); // device-readable
        virtio::write_u16(desc, 14, 0);
        let avail = addr_of_mut!(AVAILABLE).cast::<u8>();
        virtio::write_u16(avail, 0, AVAIL_F_NO_INTERRUPT);
        virtio::write_u16(avail, 2, 1);
        virtio::write_u16(avail, 4, 0);
    }
    if !virtio::driver_ok(&bus) {
        return Err(failure::DRIVER_OK);
    }
    virtio::notify(&bus, queue_index);
    // SAFETY: `USED` is a `.bss` object of the size read here.
    unsafe {
        let used = addr_of!(USED).cast::<u8>();
        let mut polls = 0u32;
        while polls < USED_POLLS {
            if read_volatile(used.add(2).cast::<u16>()) != 0 {
                break;
            }
            core::hint::spin_loop();
            polls += 1;
        }
        if polls == USED_POLLS {
            return Err(failure::COMPLETION);
        }
    }
    Ok(())
}
