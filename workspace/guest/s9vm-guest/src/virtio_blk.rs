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

//! Virtio-block request driver (virtio-mmio v2, request queue).
//!
//! The driver reads the boot sector label and also supports sector writes and
//! cache flushes:
//!
//! 1. probe the transport and `device_id = 2` (block) through [`virtio`];
//! 2. run the status machine and negotiate `VIRTIO_F_VERSION_1` and
//!    `VIRTIO_BLK_F_FLUSH` when offered;
//! 3. program the request queue (`queue 0`) in `.bss` buffers;
//! 4. publish a virtio-block request chain: 16-byte header (`type`, `sector`),
//!    one optional 512-byte data descriptor and one status byte; request no
//!    interrupt, notify and poll the used ring;
//! 5. accept the request only when the status byte is `OK`.
//!
//! Interrupts stay disabled (no ISR): the driver polls the used ring.

use core::ptr::{addr_of, addr_of_mut, read_volatile};

use crate::virtio::{self, Bus, Transport, AVAIL_F_NO_INTERRUPT, DESC_F_NEXT, DESC_F_WRITE};

/// Device id of a block device.
pub const DEVICE_ID: u32 = 2;
/// Consecutive transport pages: console, block, network (engine convention).
pub const BASE_OFFSET_FROM_CONSOLE: u64 = 0x1000;
/// Request queue index.
const QUEUE_REQUEST: u32 = 0;
/// Queue size used by this driver (power of two, at most `QUEUE_NUM_MAX`).
const QUEUE_SIZE: u16 = 8;
/// Size of one virtio-block sector.
pub const SECTOR_SIZE: usize = 512;
/// Virtio-block request type `IN` (read).
const REQUEST_IN: u32 = 0;
/// Virtio-block request type `OUT` (write).
const REQUEST_OUT: u32 = 1;
/// Virtio-block request type `FLUSH`.
const REQUEST_FLUSH: u32 = 4;
/// Feature low-word bit 9: `VIRTIO_BLK_F_FLUSH`.
const FEATURE_FLUSH: u32 = 1 << 9;
/// Virtio-block request status `OK`.
const STATUS_OK: u8 = 0;
/// `S9VMDISK` label magic written by the userspace policy.
const DISK_MAGIC: [u8; 8] = *b"S9VMDISK";
/// Bounded number of used-ring polls after a notify.
const USED_POLLS: u32 = 64;

/// Failure reasons of the block requests, published on the debug port right
/// after the non-fatal `d` marker.
///
/// Without them a hardware run only shows `d` and a rebuild with prints is
/// needed to locate the failing handshake step; the values are small binary
/// codes (never an ASCII marker) so the marker stream stays unambiguous.
pub mod failure {
    /// The transport does not report the block-device id.
    pub const DEVICE_ID: u8 = 1;
    /// `VIRTIO_F_VERSION_1` could not be negotiated.
    pub const FEATURES: u8 = 2;
    /// The request queue could not be programmed.
    pub const QUEUE: u8 = 3;
    /// The device rejected the `DRIVER_OK` status.
    pub const DRIVER_OK: u8 = 4;
    /// The device never completed the request (used ring unchanged).
    pub const COMPLETION: u8 = 5;
    /// The device reported a non-zero request status.
    pub const STATUS: u8 = 6;
    /// The sector does not start with the disk label magic.
    pub const LABEL: u8 = 7;
    /// The data buffer is larger than one sector.
    pub const DATA_SIZE: u8 = 8;
}

/// Descriptor table: `QUEUE_SIZE` entries of 16 bytes.
#[repr(C, align(16))]
struct DescriptorTable([u8; 16 * QUEUE_SIZE as usize]);
/// Available ring: `flags`, `idx`, `ring[QUEUE_SIZE]`.
#[repr(C, align(16))]
struct AvailRing([u8; 4 + 2 * QUEUE_SIZE as usize]);
/// Used ring: `flags`, `idx`, `ring[QUEUE_SIZE]` of `{ id: u32, len: u32 }`.
#[repr(C, align(16))]
struct UsedRing([u8; 4 + 8 * QUEUE_SIZE as usize]);

static mut DESCRIPTORS: DescriptorTable = DescriptorTable([0; 16 * QUEUE_SIZE as usize]);
static mut AVAILABLE: AvailRing = AvailRing([0; 4 + 2 * QUEUE_SIZE as usize]);
static mut USED: UsedRing = UsedRing([0; 4 + 8 * QUEUE_SIZE as usize]);
/// Request header: `type: u32`, `reserved: u32`, `sector: u64`.
static mut HEADER: virtio::Aligned<16> = virtio::Aligned([0; 16]);
/// Data buffer of a read or write request.
static mut DATA: virtio::Aligned<SECTOR_SIZE> = virtio::Aligned([0; SECTOR_SIZE]);
/// Request status byte written back by the device.
static mut REQUEST_STATUS: virtio::Aligned<1> = virtio::Aligned([0; 1]);

/// Reads sector 0 and validates the `S9VMDISK` label.
///
/// # Safety
///
/// `base` must be the guest-physical address of the block transport page,
/// mapped readable and writable by the active guest page tables.
pub unsafe fn read_disk_label(base: u64) -> Result<(), u8> {
    read_disk_label_with(Bus::at(base))
}

/// Same as [`read_disk_label`], on an already constructed transport.
pub fn read_disk_label_with<T: Transport>(bus: T) -> Result<(), u8> {
    let mut sector = [0u8; SECTOR_SIZE];
    request_with(&bus, REQUEST_IN, 0, None, Some(&mut sector))?;
    if sector[..DISK_MAGIC.len()] != DISK_MAGIC {
        return Err(failure::LABEL);
    }
    Ok(())
}

/// Writes one sector to the block device.
///
/// # Safety
///
/// `base` must be the guest-physical address of the block transport page,
/// mapped readable and writable by the active guest page tables.
pub unsafe fn write_sector(base: u64, sector: u64, data: &[u8]) -> Result<(), u8> {
    write_sector_with(Bus::at(base), sector, data)
}

/// Same as [`write_sector`], on an already constructed transport.
pub fn write_sector_with<T: Transport>(bus: T, sector: u64, data: &[u8]) -> Result<(), u8> {
    if data.len() > SECTOR_SIZE {
        return Err(failure::DATA_SIZE);
    }
    request_with(&bus, REQUEST_OUT, sector, Some(data), None)
}

/// Flushes the block device cache.
///
/// # Safety
///
/// `base` must be the guest-physical address of the block transport page,
/// mapped readable and writable by the active guest page tables.
pub unsafe fn flush(base: u64) -> Result<(), u8> {
    flush_with(Bus::at(base))
}

/// Same as [`flush`], on an already constructed transport.
pub fn flush_with<T: Transport>(bus: T) -> Result<(), u8> {
    request_with(&bus, REQUEST_FLUSH, 0, None, None)
}

/// Executes one request through the split request queue.
fn request_with<T: Transport>(
    bus: &T,
    request_type: u32,
    sector: u64,
    input: Option<&[u8]>,
    mut output: Option<&mut [u8]>,
) -> Result<(), u8> {
    if !virtio::probe(bus, DEVICE_ID) {
        return Err(failure::DEVICE_ID);
    }
    virtio::begin(bus);
    if !virtio::negotiate(bus, FEATURE_FLUSH) {
        return Err(failure::FEATURES);
    }
    let desc_gpa = addr_of!(DESCRIPTORS) as u64;
    let avail_gpa = addr_of!(AVAILABLE) as u64;
    let used_gpa = addr_of!(USED) as u64;
    // SAFETY: the tables are page-aligned `.bss` buffers with the alignment
    // the transport requires.
    if !unsafe {
        virtio::setup_queue(
            bus,
            QUEUE_REQUEST,
            QUEUE_SIZE,
            desc_gpa,
            avail_gpa,
            used_gpa,
        )
    } {
        return Err(failure::QUEUE);
    }
    let has_data = request_type != REQUEST_FLUSH;
    // SAFETY: the tables and buffers are `.bss` objects of exactly the sizes
    // used here; the device model reads and writes them through guest physical
    // addresses (identity mapped).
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
        core::ptr::write_bytes(addr_of_mut!(HEADER).cast::<u8>(), 0, 16);
        core::ptr::write_bytes(addr_of_mut!(DATA).cast::<u8>(), 0, SECTOR_SIZE);
        *addr_of_mut!(REQUEST_STATUS).cast::<u8>() = 0xFF;

        let header = addr_of_mut!(HEADER).cast::<u8>();
        virtio::write_u32(header, 0, request_type);
        virtio::write_u32(header, 4, 0);
        virtio::write_u64(header, 8, sector);
        if let Some(input) = input {
            core::ptr::copy_nonoverlapping(
                input.as_ptr(),
                addr_of_mut!(DATA).cast::<u8>(),
                input.len().min(SECTOR_SIZE),
            );
        }

        let desc = addr_of_mut!(DESCRIPTORS).cast::<u8>();
        virtio::write_u64(desc, 0, addr_of!(HEADER) as u64);
        virtio::write_u32(desc, 8, 16);
        virtio::write_u16(desc, 12, DESC_F_NEXT);
        virtio::write_u16(desc, 14, 1);

        let status_index = if has_data {
            virtio::write_u64(desc, 16, addr_of!(DATA) as u64);
            virtio::write_u32(desc, 24, SECTOR_SIZE as u32);
            let flags = DESC_F_NEXT
                | if request_type == REQUEST_IN {
                    DESC_F_WRITE
                } else {
                    0
                };
            virtio::write_u16(desc, 28, flags);
            virtio::write_u16(desc, 30, 2);
            2usize
        } else {
            1usize
        };
        let status_offset = status_index * 16;
        virtio::write_u64(desc, status_offset, addr_of!(REQUEST_STATUS) as u64);
        virtio::write_u32(desc, status_offset + 8, 1);
        virtio::write_u16(desc, status_offset + 12, DESC_F_WRITE);
        virtio::write_u16(desc, status_offset + 14, 0);

        let avail = addr_of_mut!(AVAILABLE).cast::<u8>();
        virtio::write_u16(avail, 0, AVAIL_F_NO_INTERRUPT);
        virtio::write_u16(avail, 2, 1);
        virtio::write_u16(avail, 4, 0);
    }

    if !virtio::driver_ok(bus) {
        return Err(failure::DRIVER_OK);
    }
    virtio::notify(bus, QUEUE_REQUEST);
    // SAFETY: `USED`, `REQUEST_STATUS` and `DATA` are `.bss` objects of the
    // sizes read here.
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
        if *addr_of!(REQUEST_STATUS).cast::<u8>() != STATUS_OK {
            return Err(failure::STATUS);
        }
        if let Some(out) = output.as_deref_mut() {
            let copied = out.len().min(SECTOR_SIZE);
            core::ptr::copy_nonoverlapping(
                addr_of!(DATA).cast::<u8>(),
                out.as_mut_ptr(),
                copied,
            );
        }
    }
    Ok(())
}
