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

//! s9vm : virtio-vsock device (pure model, MMIO transport).
//!
//! Two split queues: `0` receives packets from the host (device-writable
//! descriptors), `1` sends packets to the host (device-readable descriptors).
//! The configuration space exposes the 64-bit guest CID at offset `0x100`.
//!
//! The model implements a single stream echo service on host port 1024: a
//! well-formed `RW` stream packet sent on TX gets an echoed `RW` response
//! queued on RX with source and destination swapped.
use alloc::{collections::VecDeque, vec::Vec};

use super::virtio::{
    apply_status, decode_queue_snapshot, decode_snapshot_header, decode_transport,
    encode_queue_snapshot, encode_snapshot_header, encode_transport, has_snapshot_header, snap_u32,
    DeviceFeatures, QueueBudget, QueueMemory, QueueNotify, QueueState, SnapshotReader, SplitQueue,
    TransportState, MAX_HEADS_PER_NOTIFY, SNAPSHOT_KIND_VSOCK,
};

/// Transport signature.
pub const MAGIC: u32 = 0x7472_6976;
/// Transport version implemented here.
pub const VERSION: u32 = 2;
/// Device identifier of a vsock device.
pub const DEVICE_ID: u32 = 19;
/// Transport vendor identifier (strat9).
pub const VENDOR_ID: u32 = 0x5354;
/// Maximum queue size supported by the transport.
pub const QUEUE_NUM_MAX: u16 = 256;
/// RX queue index (host to guest).
pub const QUEUE_RX: u32 = 0;
/// TX queue index (guest to host).
pub const QUEUE_TX: u32 = 1;
/// Feature offer advertised by this device.
const FEATURE_OFFER: u64 = (feature_hi::VERSION_1 as u64) << 32;
/// Size of the `virtio_vsock_hdr` prefix.
pub const HEADER_SIZE: usize = 44;
/// Maximum payload accepted in one packet.
pub const MAX_PAYLOAD: usize = 1024;
/// Host CID used by the device.
pub const HOST_CID: u64 = 2;
/// Guest CID advertised in configuration space.
pub const GUEST_CID: u64 = 3;
/// Port of the built-in echo service.
pub const ECHO_PORT: u32 = 1024;
/// Configuration-space offset of the guest CID (little-endian `u64`).
pub const CONFIG_GUEST_CID: u32 = 0x100;
/// Stream packet type.
pub const TYPE_STREAM: u16 = 1;
/// `RW` packet operation.
pub const OP_RW: u16 = 1;
/// Maximum number of response packets queued in the RX pending queue.
pub const MAX_PENDING_RX: usize = 8;

/// Offsets of the transport registers.
pub mod reg {
    pub const MAGIC: u32 = 0x000;
    pub const VERSION: u32 = 0x004;
    pub const DEVICE_ID: u32 = 0x008;
    pub const VENDOR_ID: u32 = 0x00C;
    pub const DEVICE_FEATURES: u32 = 0x010;
    pub const DEVICE_FEATURES_SEL: u32 = 0x014;
    pub const DRIVER_FEATURES: u32 = 0x020;
    pub const DRIVER_FEATURES_SEL: u32 = 0x024;
    pub const QUEUE_SEL: u32 = 0x030;
    pub const QUEUE_NUM_MAX: u32 = 0x034;
    pub const QUEUE_NUM: u32 = 0x038;
    pub const QUEUE_READY: u32 = 0x044;
    pub const QUEUE_NOTIFY: u32 = 0x050;
    pub const INTERRUPT_STATUS: u32 = 0x060;
    pub const INTERRUPT_ACK: u32 = 0x064;
    pub const STATUS: u32 = 0x070;
    pub const QUEUE_DESC_LOW: u32 = 0x080;
    pub const QUEUE_DESC_HIGH: u32 = 0x084;
    pub const QUEUE_AVAIL_LOW: u32 = 0x090;
    pub const QUEUE_AVAIL_HIGH: u32 = 0x094;
    pub const QUEUE_USED_LOW: u32 = 0x0A0;
    pub const QUEUE_USED_HIGH: u32 = 0x0A4;
    pub const CONFIG_GENERATION: u32 = 0x0FC;
}

/// Device status bits.
pub mod status {
    pub const ACKNOWLEDGE: u32 = 1;
    pub const DRIVER: u32 = 2;
    pub const DRIVER_OK: u32 = 4;
    pub const FEATURES_OK: u32 = 8;
    pub const NEEDS_RESET: u32 = 64;
    pub const FAILED: u32 = 128;
}

/// Interrupt status bits.
pub mod interrupt {
    pub const USED_RING: u32 = 1;
    pub const CONFIG: u32 = 2;
}

/// Feature bits (high word).
pub mod feature_hi {
    pub const VERSION_1: u32 = 1;
}

/// A parsed or queued vsock packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VsockPacket {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub packet_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
    pub payload: alloc::vec::Vec<u8>,
}

impl VsockPacket {
    /// Wire length of the packet (header plus payload).
    pub fn wire_len(&self) -> usize {
        HEADER_SIZE + self.payload.len()
    }

    /// Serialises the header and payload into `out`, returning the length.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let total = self.wire_len();
        if out.len() < total || self.payload.len() > MAX_PAYLOAD {
            return None;
        }
        out[..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&(self.payload.len() as u32).to_le_bytes());
        out[28..30].copy_from_slice(&self.packet_type.to_le_bytes());
        out[30..32].copy_from_slice(&self.op.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        out[HEADER_SIZE..total].copy_from_slice(&self.payload);
        Some(total)
    }

    /// Parses a packet from a raw buffer.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_SIZE {
            return None;
        }
        let src_cid = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
        let dst_cid = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        let src_port = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
        let dst_port = u32::from_le_bytes(bytes[20..24].try_into().ok()?);
        let len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
        let packet_type = u16::from_le_bytes(bytes[28..30].try_into().ok()?);
        let op = u16::from_le_bytes(bytes[30..32].try_into().ok()?);
        let flags = u32::from_le_bytes(bytes[32..36].try_into().ok()?);
        let buf_alloc = u32::from_le_bytes(bytes[36..40].try_into().ok()?);
        let fwd_cnt = u32::from_le_bytes(bytes[40..44].try_into().ok()?);
        if len > MAX_PAYLOAD || bytes.len() < HEADER_SIZE + len {
            return None;
        }
        Some(Self {
            src_cid,
            dst_cid,
            src_port,
            dst_port,
            packet_type,
            op,
            flags,
            buf_alloc,
            fwd_cnt,
            payload: bytes[HEADER_SIZE..HEADER_SIZE + len].to_vec(),
        })
    }
}

/// virtio-vsock device.
#[derive(Debug)]
pub struct VirtioVsock {
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    config_generation: u32,
    rx: QueueState,
    tx: QueueState,
    rx_view: Option<SplitQueue>,
    tx_view: Option<SplitQueue>,
    pending_rx: VecDeque<alloc::vec::Vec<u8>>,
    requests: u32,
    responses: u32,
}

impl VirtioVsock {
    /// Creates a device with no driver attached and no pending traffic.
    pub fn new() -> Self {
        Self {
            status: 0,
            features: DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            config_generation: 0,
            rx: QueueState::default(),
            tx: QueueState::default(),
            rx_view: None,
            tx_view: None,
            pending_rx: VecDeque::new(),
            requests: 0,
            responses: 0,
        }
    }

    /// Device status register.
    pub const fn status(&self) -> u32 {
        self.status
    }

    /// Interrupt status register.
    pub const fn interrupt_status(&self) -> u32 {
        self.interrupt_status
    }

    /// True once the driver set `DRIVER_OK` on a non-failed device.
    pub const fn ready(&self) -> bool {
        self.status & status::DRIVER_OK != 0 && self.status & status::FAILED == 0
    }

    /// Number of TX packets accepted by the host service.
    pub const fn requests(&self) -> u32 {
        self.requests
    }

    /// Number of RX packets delivered to the guest.
    pub const fn responses(&self) -> u32 {
        self.responses
    }

    /// Serialises transport/queue state, counters and pending RX packets.
    ///
    /// Layout (little-endian): `S9DV` header, transport/feature block, receive
    /// and transmit `QueueState`s with split-queue cursors, request/response
    /// counters, pending packet count and length-prefixed packets.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_snapshot_header(&mut out, SNAPSHOT_KIND_VSOCK);
        encode_transport(
            &mut out,
            &TransportState {
                status: self.status,
                features: self.features,
                feature_select: self.feature_select,
                queue_select: self.queue_select,
                interrupt_status: self.interrupt_status,
                config_generation: self.config_generation,
            },
        );
        encode_queue_snapshot(&mut out, &self.rx, self.rx_view.as_ref());
        encode_queue_snapshot(&mut out, &self.tx, self.tx_view.as_ref());
        snap_u32(&mut out, self.requests);
        snap_u32(&mut out, self.responses);
        snap_u32(&mut out, self.pending_rx.len() as u32);
        for packet in &self.pending_rx {
            snap_u32(&mut out, packet.len() as u32);
            out.extend_from_slice(packet);
        }
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Also accepts the legacy untagged packet blob. Rejects malformed or
    /// truncated blobs without mutating `self`.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if has_snapshot_header(bytes) {
            let Some(restored) = decode_vsock_snapshot(bytes) else {
                return false;
            };
            *self = restored;
            return true;
        }
        let Some((requests, responses, pending_rx)) = restore_legacy_vsock(bytes) else {
            return false;
        };
        self.requests = requests;
        self.responses = responses;
        self.pending_rx = pending_rx;
        true
    }

    /// Number of RX packets waiting for guest buffers.
    pub fn pending_rx(&self) -> usize {
        self.pending_rx.len()
    }

    /// Driver feature bits requested so far.
    pub const fn driver_features(&self) -> u64 {
        self.features.driver()
    }

    /// Reads a 32-bit transport register or configuration word.
    pub fn read(&self, offset: u32) -> u32 {
        match offset {
            reg::MAGIC => MAGIC,
            reg::VERSION => VERSION,
            reg::DEVICE_ID => DEVICE_ID,
            reg::VENDOR_ID => VENDOR_ID,
            reg::DEVICE_FEATURES => self.features.read_device_word(self.feature_select),
            reg::DRIVER_FEATURES => self.features.read_driver_word(self.feature_select),
            reg::QUEUE_SEL => self.queue_select,
            reg::QUEUE_NUM_MAX => u32::from(QUEUE_NUM_MAX),
            reg::QUEUE_NUM => u32::from(self.queue_state().num),
            reg::QUEUE_READY => u32::from(self.queue_state().ready),
            reg::INTERRUPT_STATUS => self.interrupt_status,
            reg::STATUS => self.status,
            reg::QUEUE_DESC_LOW => self.queue_state().desc as u32,
            reg::QUEUE_DESC_HIGH => (self.queue_state().desc >> 32) as u32,
            reg::QUEUE_AVAIL_LOW => self.queue_state().avail as u32,
            reg::QUEUE_AVAIL_HIGH => (self.queue_state().avail >> 32) as u32,
            reg::QUEUE_USED_LOW => self.queue_state().used as u32,
            reg::QUEUE_USED_HIGH => (self.queue_state().used >> 32) as u32,
            reg::CONFIG_GENERATION => self.config_generation,
            CONFIG_GUEST_CID => GUEST_CID as u32,
            offset if offset == CONFIG_GUEST_CID + 4 => (GUEST_CID >> 32) as u32,
            _ => 0,
        }
    }

    /// Writes a 32-bit transport register.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        match offset {
            reg::DEVICE_FEATURES_SEL | reg::DRIVER_FEATURES_SEL => self.feature_select = value & 1,
            reg::DRIVER_FEATURES => self.features.write_driver_word(self.feature_select, value),
            reg::QUEUE_SEL => {
                if value <= QUEUE_TX {
                    self.queue_select = value;
                } else {
                    self.status |= status::FAILED;
                }
            }
            reg::QUEUE_NUM => {
                let num = value as u16;
                if num <= QUEUE_NUM_MAX {
                    let result = self.queue_state_mut().set_num(num);
                    if result.is_ok() {
                        self.refresh_queue();
                    } else {
                        self.status |= status::FAILED;
                    }
                } else {
                    self.status |= status::FAILED;
                }
            }
            reg::QUEUE_READY => {
                self.queue_state_mut().ready = value & 1 != 0;
                self.refresh_queue();
            }
            reg::QUEUE_DESC_LOW => {
                let q = self.queue_state_mut();
                q.desc = (q.desc & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_DESC_HIGH => {
                let q = self.queue_state_mut();
                q.desc = (q.desc & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_AVAIL_LOW => {
                let q = self.queue_state_mut();
                q.avail = (q.avail & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_AVAIL_HIGH => {
                let q = self.queue_state_mut();
                q.avail = (q.avail & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_USED_LOW => {
                let q = self.queue_state_mut();
                q.used = (q.used & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_USED_HIGH => {
                let q = self.queue_state_mut();
                q.used = (q.used & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_NOTIFY => self.notify(value, memory),
            reg::INTERRUPT_ACK => self.interrupt_status &= !value,
            reg::STATUS => self.write_status(value),
            _ => {}
        }
    }

    fn queue_state(&self) -> &QueueState {
        if self.queue_select == QUEUE_TX {
            &self.tx
        } else {
            &self.rx
        }
    }

    fn queue_state_mut(&mut self) -> &mut QueueState {
        if self.queue_select == QUEUE_TX {
            &mut self.tx
        } else {
            &mut self.rx
        }
    }

    fn refresh_queue(&mut self) {
        let split = self.queue_state().split().ok();
        if self.queue_select == QUEUE_TX {
            self.tx_view = split;
        } else {
            self.rx_view = split;
        }
    }

    fn write_status(&mut self, value: u32) {
        if value == 0 {
            let pending = core::mem::take(&mut self.pending_rx);
            let requests = self.requests;
            let responses = self.responses;
            *self = Self::new();
            self.pending_rx = pending;
            self.requests = requests;
            self.responses = responses;
            return;
        }
        self.status = apply_status(self.status, value, &mut self.features);
    }

    fn notify<M: QueueMemory + ?Sized>(&mut self, queue: u32, memory: &mut M) {
        if !self.ready() {
            return;
        }
        let Ok(notify) = QueueNotify::new(queue, 2) else {
            return;
        };
        if notify.is(QUEUE_TX) {
            self.service_tx(memory);
        }
        if notify.is(QUEUE_RX) {
            self.service_rx(memory);
        }
    }

    /// Serves published TX packets and queues echo responses.
    pub fn service_tx<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> u32 {
        if !self.ready() {
            return 0;
        }
        let Some(mut queue) = self.tx_view.take() else {
            return 0;
        };
        let mut completed = 0u32;
        let mut budget = QueueBudget::new();
        while completed < MAX_HEADS_PER_NOTIFY {
            let Ok(Some(head)) = queue.pop_available(memory) else {
                break;
            };
            let chain = match queue.chain_budgeted(memory, head, &mut budget) {
                Ok(chain) => chain,
                Err(_) => {
                    let _ = queue.push_used(memory, head, 0);
                    break;
                }
            };
            let mut bytes = [0u8; HEADER_SIZE + MAX_PAYLOAD];
            let read = match read_chain(memory, &chain, &mut bytes) {
                Some(read) => read,
                None => {
                    let _ = queue.push_used(memory, head, 0);
                    break;
                }
            };
            if let Some(packet) = VsockPacket::decode(&bytes[..read]) {
                self.requests = self.requests.wrapping_add(1);
                if let Some(response) = self.handle_packet(&packet) {
                    let mut encoded = [0u8; HEADER_SIZE + MAX_PAYLOAD];
                    if let Some(len) = response.encode(&mut encoded) {
                        if self.pending_rx.len() < MAX_PENDING_RX {
                            self.pending_rx.push_back(encoded[..len].to_vec());
                        }
                    }
                }
            }
            if queue.push_used(memory, head, read as u32).is_err() {
                break;
            }
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
            completed += 1;
        }
        self.tx_view = Some(queue);
        self.service_rx(memory);
        completed
    }

    /// Validates one TX packet and returns the response to queue on RX.
    fn handle_packet(&self, packet: &VsockPacket) -> Option<VsockPacket> {
        if packet.packet_type != TYPE_STREAM
            || packet.op != OP_RW
            || packet.dst_cid != HOST_CID
            || packet.dst_port != ECHO_PORT
            || packet.payload.len() > MAX_PAYLOAD
        {
            return None;
        }
        Some(VsockPacket {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: ECHO_PORT,
            dst_port: packet.src_port,
            packet_type: TYPE_STREAM,
            op: OP_RW,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
            payload: packet.payload.clone(),
        })
    }

    /// Delivers queued RX packets to published guest RX buffers.
    pub fn service_rx<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> u32 {
        if !self.ready() || self.pending_rx.is_empty() {
            return 0;
        }
        let Some(mut queue) = self.rx_view.take() else {
            return 0;
        };
        let mut delivered = 0u32;
        let mut budget = QueueBudget::new();
        while !self.pending_rx.is_empty() {
            let Ok(Some(head)) = queue.pop_available(memory) else {
                break;
            };
            let chain = match queue.chain_budgeted(memory, head, &mut budget) {
                Ok(chain) => chain,
                Err(_) => {
                    let _ = queue.push_used(memory, head, 0);
                    break;
                }
            };
            let packet = &self.pending_rx[0];
            let Some(written) = write_chain(memory, &chain, packet) else {
                let _ = queue.push_used(memory, head, 0);
                break;
            };
            if queue.push_used(memory, head, written).is_err() {
                break;
            }
            self.pending_rx.pop_front();
            self.responses = self.responses.wrapping_add(1);
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
            delivered += 1;
        }
        self.rx_view = Some(queue);
        delivered
    }
}

fn decode_vsock_snapshot(bytes: &[u8]) -> Option<VirtioVsock> {
    let mut reader = SnapshotReader::new(bytes);
    if !decode_snapshot_header(&mut reader, SNAPSHOT_KIND_VSOCK) {
        return None;
    }
    let transport = decode_transport(&mut reader, FEATURE_OFFER)?;
    let (rx, rx_view) = decode_queue_snapshot(&mut reader)?;
    let (tx, tx_view) = decode_queue_snapshot(&mut reader)?;
    let requests = reader.u32()?;
    let responses = reader.u32()?;
    let count = reader.u32()? as usize;
    if count > MAX_PENDING_RX {
        return None;
    }
    let mut pending_rx = VecDeque::new();
    for _ in 0..count {
        let len = reader.u32()? as usize;
        if !(HEADER_SIZE..=HEADER_SIZE + MAX_PAYLOAD).contains(&len)
            || pending_rx.try_reserve(1).is_err()
        {
            return None;
        }
        pending_rx.push_back(reader.take(len)?.to_vec());
    }
    if !reader.done() {
        return None;
    }
    Some(VirtioVsock {
        status: transport.status,
        features: transport.features,
        feature_select: transport.feature_select,
        queue_select: transport.queue_select,
        interrupt_status: transport.interrupt_status,
        config_generation: transport.config_generation,
        rx,
        tx,
        rx_view,
        tx_view,
        pending_rx,
        requests,
        responses,
    })
}

fn restore_legacy_vsock(bytes: &[u8]) -> Option<(u32, u32, VecDeque<alloc::vec::Vec<u8>>)> {
    if bytes.len() < 12 {
        return None;
    }
    let requests = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    let responses = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let count = u32::from_le_bytes(bytes[8..12].try_into().ok()?) as usize;
    if count > MAX_PENDING_RX {
        return None;
    }
    let mut cursor = 12usize;
    let mut pending = VecDeque::new();
    for _ in 0..count {
        if cursor + 4 > bytes.len() {
            return None;
        }
        let len = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().ok()?) as usize;
        cursor += 4;
        let end = cursor.checked_add(len)?;
        if len > HEADER_SIZE + MAX_PAYLOAD || end > bytes.len() {
            return None;
        }
        pending.push_back(bytes[cursor..end].to_vec());
        cursor = end;
    }
    if cursor != bytes.len() {
        return None;
    }
    Some((requests, responses, pending))
}

impl Default for VirtioVsock {
    fn default() -> Self {
        Self::new()
    }
}

/// Reads all readable bytes of a chain, truncated to `out`.
fn read_chain<M: QueueMemory + ?Sized>(
    memory: &mut M,
    chain: &[super::virtio::Descriptor],
    out: &mut [u8],
) -> Option<usize> {
    let mut copied = 0usize;
    for descriptor in chain {
        if descriptor.writable() {
            continue;
        }
        if !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len)) {
            return None;
        }
        let count = core::cmp::min(descriptor.len as usize, out.len() - copied);
        if count == 0 {
            continue;
        }
        if !memory.read_gpa(descriptor.addr, &mut out[copied..copied + count]) {
            return None;
        }
        copied += count;
        if copied == out.len() {
            break;
        }
    }
    Some(copied)
}

/// Writes `bytes` across the writable descriptors of a chain.
fn write_chain<M: QueueMemory + ?Sized>(
    memory: &mut M,
    chain: &[super::virtio::Descriptor],
    bytes: &[u8],
) -> Option<u32> {
    let mut copied = 0usize;
    let mut written = 0u32;
    for descriptor in chain {
        if copied == bytes.len() {
            break;
        }
        if !descriptor.writable() {
            continue;
        }
        if !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len)) {
            return None;
        }
        let count = core::cmp::min(descriptor.len as usize, bytes.len() - copied);
        if count == 0 {
            continue;
        }
        if !memory.write_gpa(descriptor.addr, &bytes[copied..copied + count]) {
            None?;
        }
        copied += count;
        written = written.checked_add(count as u32)?;
    }
    (copied == bytes.len()).then_some(written)
}
