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

//! Virtio-vsock stream echo driver (virtio-mmio v2, RX/TX queues).
use core::ptr::{addr_of, addr_of_mut, read_volatile};

use crate::virtio::{self, Bus, Transport, AVAIL_F_NO_INTERRUPT, DESC_F_WRITE};

/// Device id of a vsock device.
pub const DEVICE_ID: u32 = 19;
/// Transport page offset from the console transport page.
pub const BASE_OFFSET_FROM_CONSOLE: u64 = 0x5000;
/// RX queue index (host to guest).
const QUEUE_RX: u32 = 0;
/// TX queue index (guest to host).
const QUEUE_TX: u32 = 1;
/// Queue size used by this driver.
const QUEUE_SIZE: u16 = 8;
/// Size of the `virtio_vsock_hdr` prefix.
pub const HEADER_SIZE: usize = 44;
/// Maximum payload size of one packet.
pub const MAX_PAYLOAD: usize = 1024;
/// Host CID of the service.
pub const HOST_CID: u64 = 2;
/// Guest CID advertised by the device.
pub const GUEST_CID: u64 = 3;
/// Port of the host echo service.
pub const ECHO_PORT: u32 = 1024;
/// Stream packet type.
const TYPE_STREAM: u16 = 1;
/// `RW` packet operation.
const OP_RW: u16 = 1;
/// Bounded number of used-ring polls after a notify.
const USED_POLLS: u32 = 64;

/// Failure reasons of the vsock requests.
pub mod failure {
    /// The transport does not report the vsock device id.
    pub const DEVICE_ID: u8 = 1;
    /// `VIRTIO_F_VERSION_1` could not be negotiated.
    pub const FEATURES: u8 = 2;
    /// A queue could not be programmed.
    pub const QUEUE: u8 = 3;
    /// The device rejected the `DRIVER_OK` status.
    pub const DRIVER_OK: u8 = 4;
    /// The device never completed the request.
    pub const COMPLETION: u8 = 5;
    /// The reply header was malformed or did not match the request.
    pub const REPLY: u8 = 6;
    /// The payload is larger than [`MAX_PAYLOAD`].
    pub const REQUEST_SIZE: u8 = 7;
}

#[repr(C, align(16))]
struct DescriptorTable([u8; 16 * QUEUE_SIZE as usize]);
#[repr(C, align(16))]
struct AvailRing([u8; 4 + 2 * QUEUE_SIZE as usize]);
#[repr(C, align(16))]
struct UsedRing([u8; 4 + 8 * QUEUE_SIZE as usize]);
#[repr(C, align(16))]
struct PacketBuffer([u8; HEADER_SIZE + MAX_PAYLOAD]);

static mut TX_DESC: DescriptorTable = DescriptorTable([0; 16 * QUEUE_SIZE as usize]);
static mut TX_AVAIL: AvailRing = AvailRing([0; 4 + 2 * QUEUE_SIZE as usize]);
static mut TX_USED: UsedRing = UsedRing([0; 4 + 8 * QUEUE_SIZE as usize]);
static mut TX_DATA: PacketBuffer = PacketBuffer([0; HEADER_SIZE + MAX_PAYLOAD]);
static mut RX_DESC: DescriptorTable = DescriptorTable([0; 16 * QUEUE_SIZE as usize]);
static mut RX_AVAIL: AvailRing = AvailRing([0; 4 + 2 * QUEUE_SIZE as usize]);
static mut RX_USED: UsedRing = UsedRing([0; 4 + 8 * QUEUE_SIZE as usize]);
static mut RX_DATA: PacketBuffer = PacketBuffer([0; HEADER_SIZE + MAX_PAYLOAD]);

/// Sends a stream `RW` payload to the host echo service and copies the
/// echoed payload into `reply`, returning its length.
///
/// # Safety
///
/// `base` must be the guest-physical address of the vsock transport page,
/// mapped readable and writable by the active page tables.
pub unsafe fn echo(
    base: u64,
    src_port: u32,
    payload: &[u8],
    reply: &mut [u8],
) -> Result<usize, u8> {
    echo_with(Bus::at(base), src_port, payload, reply)
}

/// Same as [`echo`] on an already constructed transport.
pub fn echo_with<T: Transport>(
    bus: T,
    src_port: u32,
    payload: &[u8],
    reply: &mut [u8],
) -> Result<usize, u8> {
    if payload.len() > MAX_PAYLOAD {
        return Err(failure::REQUEST_SIZE);
    }
    if !virtio::probe(&bus, DEVICE_ID) {
        return Err(failure::DEVICE_ID);
    }
    virtio::begin(&bus);
    if !virtio::negotiate_version_1(&bus) {
        return Err(failure::FEATURES);
    }
    let tx_desc = addr_of!(TX_DESC) as u64;
    let tx_avail = addr_of!(TX_AVAIL) as u64;
    let tx_used = addr_of!(TX_USED) as u64;
    let rx_desc = addr_of!(RX_DESC) as u64;
    let rx_avail = addr_of!(RX_AVAIL) as u64;
    let rx_used = addr_of!(RX_USED) as u64;
    // SAFETY: the queue tables are aligned `.bss` buffers.
    unsafe {
        if !virtio::setup_queue(&bus, QUEUE_TX, QUEUE_SIZE, tx_desc, tx_avail, tx_used)
            || !virtio::setup_queue(&bus, QUEUE_RX, QUEUE_SIZE, rx_desc, rx_avail, rx_used)
        {
            return Err(failure::QUEUE);
        }
        core::ptr::write_bytes(addr_of_mut!(TX_DESC).cast::<u8>(), 0, 16 * QUEUE_SIZE as usize);
        core::ptr::write_bytes(
            addr_of_mut!(TX_AVAIL).cast::<u8>(),
            0,
            4 + 2 * QUEUE_SIZE as usize,
        );
        core::ptr::write_bytes(addr_of_mut!(TX_USED).cast::<u8>(), 0, 4 + 8 * QUEUE_SIZE as usize);
        core::ptr::write_bytes(addr_of_mut!(RX_DESC).cast::<u8>(), 0, 16 * QUEUE_SIZE as usize);
        core::ptr::write_bytes(
            addr_of_mut!(RX_AVAIL).cast::<u8>(),
            0,
            4 + 2 * QUEUE_SIZE as usize,
        );
        core::ptr::write_bytes(addr_of_mut!(RX_USED).cast::<u8>(), 0, 4 + 8 * QUEUE_SIZE as usize);
        core::ptr::write_bytes(
            addr_of_mut!(TX_DATA).cast::<u8>(),
            0,
            HEADER_SIZE + MAX_PAYLOAD,
        );
        core::ptr::write_bytes(
            addr_of_mut!(RX_DATA).cast::<u8>(),
            0,
            HEADER_SIZE + MAX_PAYLOAD,
        );

        let tx = addr_of_mut!(TX_DATA).cast::<u8>();
        virtio::write_u64(tx, 0, GUEST_CID);
        virtio::write_u64(tx, 8, HOST_CID);
        virtio::write_u32(tx, 16, src_port);
        virtio::write_u32(tx, 20, ECHO_PORT);
        virtio::write_u32(tx, 24, payload.len() as u32);
        virtio::write_u16(tx, 28, TYPE_STREAM);
        virtio::write_u16(tx, 30, OP_RW);
        virtio::write_u32(tx, 32, 0);
        virtio::write_u32(tx, 36, 0);
        virtio::write_u32(tx, 40, 0);
        core::ptr::copy_nonoverlapping(
            payload.as_ptr(),
            addr_of_mut!(TX_DATA).cast::<u8>().add(HEADER_SIZE),
            payload.len(),
        );

        let desc = addr_of_mut!(TX_DESC).cast::<u8>();
        virtio::write_u64(desc, 0, addr_of!(TX_DATA) as u64);
        virtio::write_u32(desc, 8, (HEADER_SIZE + payload.len()) as u32);
        virtio::write_u16(desc, 12, 0);
        virtio::write_u16(desc, 14, 0);
        let avail = addr_of_mut!(TX_AVAIL).cast::<u8>();
        virtio::write_u16(avail, 0, AVAIL_F_NO_INTERRUPT);
        virtio::write_u16(avail, 2, 1);
        virtio::write_u16(avail, 4, 0);

        let rx_desc_ptr = addr_of_mut!(RX_DESC).cast::<u8>();
        virtio::write_u64(rx_desc_ptr, 0, addr_of!(RX_DATA) as u64);
        virtio::write_u32(rx_desc_ptr, 8, (HEADER_SIZE + MAX_PAYLOAD) as u32);
        virtio::write_u16(rx_desc_ptr, 12, DESC_F_WRITE);
        virtio::write_u16(rx_desc_ptr, 14, 0);
        let rx_avail_ptr = addr_of_mut!(RX_AVAIL).cast::<u8>();
        virtio::write_u16(rx_avail_ptr, 0, AVAIL_F_NO_INTERRUPT);
        virtio::write_u16(rx_avail_ptr, 2, 1);
        virtio::write_u16(rx_avail_ptr, 4, 0);
    }
    if !virtio::driver_ok(&bus) {
        return Err(failure::DRIVER_OK);
    }
    virtio::notify(&bus, QUEUE_TX);
    virtio::notify(&bus, QUEUE_RX);
    // SAFETY: the used rings and RX buffer are `.bss` objects of the sizes
    // read here.
    unsafe {
        if !wait_used(addr_of!(TX_USED).cast::<u8>()) || !wait_used(addr_of!(RX_USED).cast::<u8>())
        {
            return Err(failure::COMPLETION);
        }
        let rx = addr_of!(RX_DATA).cast::<u8>();
        let src_cid = read_volatile(rx.cast::<u64>());
        let dst_cid = read_volatile(rx.add(8).cast::<u64>());
        let rx_src_port = read_volatile(rx.add(16).cast::<u32>());
        let rx_dst_port = read_volatile(rx.add(20).cast::<u32>());
        let len = read_volatile(rx.add(24).cast::<u32>()) as usize;
        let packet_type = read_volatile(rx.add(28).cast::<u16>());
        let op = read_volatile(rx.add(30).cast::<u16>());
        if src_cid != HOST_CID
            || dst_cid != GUEST_CID
            || rx_src_port != ECHO_PORT
            || rx_dst_port != src_port
            || packet_type != TYPE_STREAM
            || op != OP_RW
            || len > MAX_PAYLOAD
        {
            return Err(failure::REPLY);
        }
        let copied = len.min(reply.len());
        core::ptr::copy_nonoverlapping(rx.add(HEADER_SIZE), reply.as_mut_ptr(), copied);
        Ok(copied)
    }
}

/// Polls a used ring until its index becomes non-zero.
///
/// # Safety
///
/// `used` must point to a valid used ring of at least four bytes.
unsafe fn wait_used(used: *const u8) -> bool {
    let mut polls = 0u32;
    while polls < USED_POLLS {
        if read_volatile(used.add(2).cast::<u16>()) != 0 {
            return true;
        }
        core::hint::spin_loop();
        polls += 1;
    }
    false
}
