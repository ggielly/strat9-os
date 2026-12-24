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

//! Virtio entropy driver (virtio-mmio v2, request queue).
//!
//! Publishes one device-writable buffer on queue `0`, notifies the device and
//! polls the used ring until the device reports the random bytes written.
use core::ptr::{addr_of, addr_of_mut, read_volatile};
use crate::virtio::{self, Bus, Transport, AVAIL_F_NO_INTERRUPT, DESC_F_WRITE};

/// Device id of an entropy device.
pub const DEVICE_ID: u32 = 4;
/// Transport page offset from the console transport page.
pub const BASE_OFFSET_FROM_CONSOLE: u64 = 0x3000;
/// Request queue index.
const QUEUE_REQUEST: u32 = 0;
/// Queue size used by this driver.
const QUEUE_SIZE: u16 = 8;
/// Largest request this driver publishes in one call.
pub const MAX_REQUEST: usize = 128;
/// Bounded number of used-ring polls after a notify.
const USED_POLLS: u32 = 64;

/// Failure reasons of [`fill`].
pub mod failure {
    /// The transport does not report the entropy device id.
    pub const DEVICE_ID: u8 = 1;
    /// `VIRTIO_F_VERSION_1` could not be negotiated.
    pub const FEATURES: u8 = 2;
    /// The request queue could not be programmed.
    pub const QUEUE: u8 = 3;
    /// The device rejected the `DRIVER_OK` status.
    pub const DRIVER_OK: u8 = 4;
    /// The device never completed the request.
    pub const COMPLETION: u8 = 5;
    /// The device returned fewer bytes than requested.
    pub const LENGTH: u8 = 6;
    /// Request size is zero or exceeds [`MAX_REQUEST`].
    pub const REQUEST_SIZE: u8 = 7;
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
static mut BUFFER: virtio::Aligned<MAX_REQUEST> = virtio::Aligned([0; MAX_REQUEST]);

/// Fills `out` with random bytes from the entropy device.
///
/// # Safety
///
/// `base` must be the guest-physical address of the entropy transport page,
/// mapped readable and writable by the active page tables.
pub unsafe fn fill(base: u64, out: &mut [u8]) -> Result<(), u8> {
    fill_with(Bus::at(base), out)
}

/// Same as [`fill`] on an already constructed transport.
pub fn fill_with<T: Transport>(bus: T, out: &mut [u8]) -> Result<(), u8> {
    let length = out.len();
    if length == 0 || length > MAX_REQUEST {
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
    if !unsafe { virtio::setup_queue(&bus, QUEUE_REQUEST, QUEUE_SIZE, desc_gpa, avail_gpa, used_gpa) } {
        return Err(failure::QUEUE);
    }
    // SAFETY: the three tables and the buffer are `.bss` objects of the sizes used.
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
        let desc = addr_of_mut!(DESCRIPTORS).cast::<u8>();
        virtio::write_u64(desc, 0, addr_of!(BUFFER) as u64);
        virtio::write_u32(desc, 8, length as u32);
        virtio::write_u16(desc, 12, DESC_F_WRITE);
        virtio::write_u16(desc, 14, 0);
        let avail = addr_of_mut!(AVAILABLE).cast::<u8>();
        virtio::write_u16(avail, 0, AVAIL_F_NO_INTERRUPT);
        virtio::write_u16(avail, 2, 1);
        virtio::write_u16(avail, 4, 0);
    }
    if !virtio::driver_ok(&bus) {
        return Err(failure::DRIVER_OK);
    }
    virtio::notify(&bus, QUEUE_REQUEST);
    // SAFETY: `USED` and `BUFFER` are `.bss` objects of the sizes read here.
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
        let written = read_volatile(used.add(8).cast::<u32>()) as usize;
        if written < length {
            return Err(failure::LENGTH);
        }
        core::ptr::copy_nonoverlapping(
            addr_of!(BUFFER).cast::<u8>(),
            out.as_mut_ptr(),
            length,
        );
    }
    Ok(())
}
