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

//! s9vm : virtio-gpu 2D device model (virtio-mmio v2 transport).
//!
//! Scope: phase 4 targets Linux guests using virtio-gpu 2D; x86 16/32-bit
//! BIOS guests use the Bochs VBE model (`vbe.rs`) instead. Windows/UEFI/OVMF
//! remain out of scope.
//!
//! The model exposes the modern virtio-mmio register file for a
//! `VIRTIO_GPU` device (id 16) with the mandatory control queue (`0`) and the
//! optional cursor queue (`1`, completed without side effect). It parses the
//! 2D command set from control queue chains:
//! `GET_DISPLAY_INFO`, `RESOURCE_CREATE_2D`, `RESOURCE_UNREF`, `SET_SCANOUT`,
//! `RESOURCE_FLUSH`, `TRANSFER_TO_HOST_2D`, `RESOURCE_ATTACH_BACKING` and
//! `RESOURCE_DETACH_BACKING`.
//!
//! The model never copies framebuffer memory synchronously: backings are
//! recorded as guest-physical `(addr, len)` entries, transfers and flushes are
//! queued (bounded) and drained by the kernel with [`VirtioGpu::take_transfers`]
//! and [`VirtioGpu::take_flushes`] when it actually copies/exposes pixels.
//! All bounds are strict, all command errors become virtio-gpu error
//! responses, and nothing panics on malformed guest input.

use alloc::vec::Vec;

use super::virtio::{
    apply_status, Descriptor, DeviceFeatures, QueueBudget, QueueMemory, QueueNotify, QueueState,
    SplitQueue,
};

// ---------------------------------------------------------------------------
// Transport registers (virtio-mmio, version 2).
// ---------------------------------------------------------------------------

/// The four-byte ASCII signature of a virtio-MMIO transport.
pub const MAGIC: u32 = 0x7472_6976;
/// Transport version implemented here.
pub const VERSION: u32 = 2;
/// Device identifier of a virtio-gpu device.
pub const DEVICE_ID: u32 = 16;
/// Transport vendor identifier (strat9).
pub const VENDOR_ID: u32 = 0x5354;
/// Highest queue size advertised by the device.
pub const QUEUE_NUM_MAX: u16 = 256;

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
    /// Start of the device-specific configuration space (`events_read`).
    pub const CONFIG: u32 = 0x100;
    /// `events_clear` (write-only).
    pub const CONFIG_EVENTS_CLEAR: u32 = 0x104;
    /// Number of scanouts (`num_scanouts`).
    pub const CONFIG_NUM_SCANOUTS: u32 = 0x108;
    /// Number of capability sets (`num_capsets`).
    pub const CONFIG_NUM_CAPSETS: u32 = 0x10C;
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
    /// A queue published a used-ring entry.
    pub const USED_RING: u32 = 1;
    /// The configuration space changed.
    pub const CONFIG: u32 = 2;
}

/// Feature bits (high word).
pub mod feature_hi {
    /// Modern (version 1) virtio interface.
    pub const VERSION_1: u32 = 1;
}

/// Control queue index (driver → device commands).
pub const QUEUE_CONTROL: u32 = 0;
/// Cursor queue index (accepted and completed without side effect).
pub const QUEUE_CURSOR: u32 = 1;
/// Number of scanouts reported by the device.
pub const NUM_SCANOUTS: u32 = 1;
/// Maximum number of resources kept alive at once.
pub const MAX_RESOURCES: usize = 16;
/// Maximum number of backing entries per resource.
pub const MAX_BACKING_ENTRIES: usize = 64;
/// Maximum total size of every live resource, in bytes (4 MiB).
pub const MAX_TOTAL_RESOURCE_BYTES: u64 = 4 * 1024 * 1024;
/// Largest resource width accepted.
pub const MAX_WIDTH: u32 = 1024;
/// Largest resource height accepted.
pub const MAX_HEIGHT: u32 = 768;
/// Maximum bytes accepted from one control command chain.
pub const MAX_COMMAND_BYTES: usize = 4096;
/// Maximum pending transfer descriptors.
pub const MAX_PENDING_TRANSFERS: usize = 16;
/// Maximum pending flush rectangles.
pub const MAX_PENDING_FLUSHES: usize = 16;
/// `virtio_gpu_ctrl_hdr` size in bytes.
pub const CTRL_HDR_SIZE: usize = 24;

/// Virtio-gpu command type numbers.
pub mod cmd {
    pub const GET_DISPLAY_INFO: u32 = 0x0100;
    pub const RESOURCE_CREATE_2D: u32 = 0x0101;
    pub const RESOURCE_UNREF: u32 = 0x0102;
    pub const SET_SCANOUT: u32 = 0x0103;
    pub const RESOURCE_FLUSH: u32 = 0x0104;
    pub const TRANSFER_TO_HOST_2D: u32 = 0x0105;
    pub const RESOURCE_ATTACH_BACKING: u32 = 0x0106;
    pub const RESOURCE_DETACH_BACKING: u32 = 0x0107;
}

/// Virtio-gpu response type numbers.
pub mod resp {
    pub const OK_NODATA: u32 = 0x1100;
    pub const OK_DISPLAY_INFO: u32 = 0x1101;
    pub const ERR_UNSPEC: u32 = 0x1200;
    pub const ERR_OUT_OF_MEMORY: u32 = 0x1201;
    pub const ERR_INVALID_SCANOUT_ID: u32 = 0x1202;
    pub const ERR_INVALID_RESOURCE_ID: u32 = 0x1203;
    pub const ERR_INVALID_PIXEL_FORMAT: u32 = 0x1204;
    pub const ERR_INVALID_PARAMETER: u32 = 0x1205;
}

/// `VIRTIO_GPU_FLAG_FENCE`: request asks for a fence completion.
pub const FLAG_FENCE: u32 = 1;
/// Pixel format `B8G8R8A8_UNORM`.
pub const FORMAT_B8G8R8A8_UNORM: u32 = 1;
/// Pixel format `B8G8R8X8_UNORM` (XRGB8888).
pub const FORMAT_B8G8R8X8_UNORM: u32 = 2;

/// A rectangle in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// One guest-physical backing entry (`addr`, `len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backing {
    pub addr: u64,
    pub len: u32,
}

/// A live 2D resource and its backing list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    pub id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    /// Size in bytes required by the resource (`width * height * 4`).
    pub byte_size: u64,
    pub backings: Vec<Backing>,
}

/// A `TRANSFER_TO_HOST_2D` operation deferred to the host SYNC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Transfer {
    pub resource_id: u32,
    pub rect: Rect,
    pub offset: u64,
}

/// A `RESOURCE_FLUSH` rectangle deferred to the display update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flush {
    pub resource_id: u32,
    pub rect: Rect,
}

/// Parsed `virtio_gpu_ctrl_hdr`.
#[derive(Debug, Clone, Copy, Default)]
struct CtrlHdr {
    kind: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
}

impl CtrlHdr {
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < CTRL_HDR_SIZE {
            return None;
        }
        Some(Self {
            kind: le_u32(bytes, 0)?,
            flags: le_u32(bytes, 4)?,
            fence_id: le_u64(bytes, 8)?,
            ctx_id: le_u32(bytes, 16)?,
        })
    }
}

/// virtio-gpu device model.
#[derive(Debug)]
pub struct VirtioGpu {
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    config_generation: u32,
    events_read: u32,
    control: QueueState,
    cursor: QueueState,
    control_queue: Option<SplitQueue>,
    cursor_queue: Option<SplitQueue>,
    scanout_width: u32,
    scanout_height: u32,
    scanout_resource: Option<u32>,
    resources: Vec<Resource>,
    total_resource_bytes: u64,
    pending_transfers: Vec<Transfer>,
    pending_flushes: Vec<Flush>,
}

impl VirtioGpu {
    /// Creates a device with no driver attached and a 1024x768 scanout.
    pub fn new() -> Self {
        Self {
            status: 0,
            features: DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            config_generation: 0,
            events_read: 0,
            control: QueueState::default(),
            cursor: QueueState::default(),
            control_queue: None,
            cursor_queue: None,
            scanout_width: MAX_WIDTH,
            scanout_height: MAX_HEIGHT,
            scanout_resource: None,
            resources: Vec::new(),
            total_resource_bytes: 0,
            pending_transfers: Vec::new(),
            pending_flushes: Vec::new(),
        }
    }

    /// Current device status register.
    pub const fn status(&self) -> u32 {
        self.status
    }

    /// Raw driver feature request mask.
    pub const fn driver_features(&self) -> u64 {
        self.features.driver()
    }

    /// Features committed when `FEATURES_OK` was accepted.
    pub const fn negotiated_features(&self) -> u64 {
        self.features.negotiated()
    }

    /// Interrupt status register.
    pub const fn interrupt_status(&self) -> u32 {
        self.interrupt_status
    }

    /// True once `DRIVER_OK` was written and the device did not fail.
    pub const fn ready(&self) -> bool {
        self.status & status::DRIVER_OK != 0 && self.status & status::FAILED == 0
    }

    /// True if the control queue is programmed and ready.
    pub const fn control_ready(&self) -> bool {
        self.control_queue.is_some()
    }

    /// True if the cursor queue is programmed and ready.
    pub const fn cursor_ready(&self) -> bool {
        self.cursor_queue.is_some()
    }

    /// Scanout dimensions reported by `GET_DISPLAY_INFO`.
    pub const fn scanout_size(&self) -> (u32, u32) {
        (self.scanout_width, self.scanout_height)
    }

    /// Updates the scanout dimensions within the supported bounds.
    pub fn set_scanout_size(&mut self, width: u32, height: u32) -> bool {
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
            return false;
        }
        self.scanout_width = width;
        self.scanout_height = height;
        true
    }

    /// Resource currently bound to scanout 0, if any.
    pub const fn scanout_resource(&self) -> Option<u32> {
        self.scanout_resource
    }

    /// All live resources.
    pub fn resources(&self) -> &[Resource] {
        &self.resources
    }

    /// Looks up a live resource by id.
    pub fn resource(&self, id: u32) -> Option<&Resource> {
        self.resources.iter().find(|r| r.id == id)
    }

    /// Total byte size of every live resource.
    pub const fn resource_bytes(&self) -> u64 {
        self.total_resource_bytes
    }

    /// Pending `TRANSFER_TO_HOST_2D` operations.
    pub fn pending_transfers(&self) -> &[Transfer] {
        &self.pending_transfers
    }

    /// Pending `RESOURCE_FLUSH` rectangles.
    pub fn pending_flushes(&self) -> &[Flush] {
        &self.pending_flushes
    }

    /// Drains the pending transfer list.
    pub fn take_transfers(&mut self) -> Vec<Transfer> {
        core::mem::take(&mut self.pending_transfers)
    }

    /// Drains the pending flush list.
    pub fn take_flushes(&mut self) -> Vec<Flush> {
        core::mem::take(&mut self.pending_flushes)
    }

    /// Serialises transport state, scanout, resources/backings and pending
    /// transfers/flushes.
    ///
    /// Layout (little-endian): `status`, `feature_select`, `queue_select`,
    /// `interrupt_status`, `config_generation`, `events_read` (u32 each),
    /// feature triple (device/driver/negotiated u64), control and cursor
    /// `QueueState`s (`num` u16, `desc`/`avail`/`used` u64, `ready` u8),
    /// scanout width/height (u32), scanout-resource flag + id, total resource
    /// bytes (u64), resource count (u32) and resources (id/format/width/
    /// height u32, byte_size u64, backing count u32, entries addr u64 + len
    /// u32), pending transfer count + entries (resource_id, rect x/y/w/h,
    /// offset u64), pending flush count + entries (resource_id, rect).
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut out = Vec::new();
        snap_u32(&mut out, self.status);
        snap_u32(&mut out, self.feature_select);
        snap_u32(&mut out, self.queue_select);
        snap_u32(&mut out, self.interrupt_status);
        snap_u32(&mut out, self.config_generation);
        snap_u32(&mut out, self.events_read);
        encode_features(&mut out, &self.features);
        encode_queue(&mut out, &self.control);
        encode_queue(&mut out, &self.cursor);
        snap_u32(&mut out, self.scanout_width);
        snap_u32(&mut out, self.scanout_height);
        match self.scanout_resource {
            Some(id) => {
                out.push(1);
                snap_u32(&mut out, id);
            }
            None => {
                out.push(0);
                snap_u32(&mut out, 0);
            }
        }
        snap_u64(&mut out, self.total_resource_bytes);
        snap_u32(&mut out, self.resources.len() as u32);
        for resource in &self.resources {
            snap_u32(&mut out, resource.id);
            snap_u32(&mut out, resource.format);
            snap_u32(&mut out, resource.width);
            snap_u32(&mut out, resource.height);
            snap_u64(&mut out, resource.byte_size);
            snap_u32(&mut out, resource.backings.len() as u32);
            for backing in &resource.backings {
                snap_u64(&mut out, backing.addr);
                snap_u32(&mut out, backing.len);
            }
        }
        snap_u32(&mut out, self.pending_transfers.len() as u32);
        for transfer in &self.pending_transfers {
            snap_u32(&mut out, transfer.resource_id);
            snap_u32(&mut out, transfer.rect.x);
            snap_u32(&mut out, transfer.rect.y);
            snap_u32(&mut out, transfer.rect.w);
            snap_u32(&mut out, transfer.rect.h);
            snap_u64(&mut out, transfer.offset);
        }
        snap_u32(&mut out, self.pending_flushes.len() as u32);
        for flush in &self.pending_flushes {
            snap_u32(&mut out, flush.resource_id);
            snap_u32(&mut out, flush.rect.x);
            snap_u32(&mut out, flush.rect.y);
            snap_u32(&mut out, flush.rect.w);
            snap_u32(&mut out, flush.rect.h);
        }
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Rejects malformed/truncated blobs and any count, geometry or backing
    /// outside the module limits without mutating `self`.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let Some(restored) = decode_gpu_snapshot(bytes) else {
            return false;
        };
        *self = restored;
        true
    }

    /// Pending configuration events (read side of `events_read`).
    pub const fn events_read(&self) -> u32 {
        self.events_read
    }

    /// Raises configuration event bits and the config interrupt.
    pub fn raise_config_event(&mut self, bits: u32) {
        self.events_read |= bits;
        self.interrupt_status |= interrupt::CONFIG;
    }

    /// Clears configuration event bits.
    pub fn clear_config_events(&mut self, bits: u32) {
        self.events_read &= !bits;
    }

    /// Reads a 32-bit transport register (or config word).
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
            reg::CONFIG => self.events_read,
            reg::CONFIG_NUM_SCANOUTS => NUM_SCANOUTS,
            reg::CONFIG_NUM_CAPSETS => 0,
            _ => 0,
        }
    }

    /// Writes a 32-bit transport register.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        match offset {
            reg::DEVICE_FEATURES_SEL | reg::DRIVER_FEATURES_SEL => self.feature_select = value & 1,
            reg::DRIVER_FEATURES => {
                self.features.write_driver_word(self.feature_select, value)
            }
            reg::QUEUE_SEL => self.queue_select = value & 1,
            reg::QUEUE_NUM => {
                let num = value as u16;
                if num <= QUEUE_NUM_MAX && self.queue_state_mut().set_num(num).is_ok() {
                    self.refresh_queue();
                } else {
                    self.status |= status::FAILED;
                }
            }
            reg::QUEUE_READY => {
                self.queue_state_mut().ready = value & 1 != 0;
                self.refresh_queue();
            }
            reg::QUEUE_DESC_LOW => {
                let state = self.queue_state_mut();
                state.desc = (state.desc & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_DESC_HIGH => {
                let state = self.queue_state_mut();
                state.desc = (state.desc & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_AVAIL_LOW => {
                let state = self.queue_state_mut();
                state.avail = (state.avail & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_AVAIL_HIGH => {
                let state = self.queue_state_mut();
                state.avail = (state.avail & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_USED_LOW => {
                let state = self.queue_state_mut();
                state.used = (state.used & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_USED_HIGH => {
                let state = self.queue_state_mut();
                state.used = (state.used & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_NOTIFY => self.notify(value, memory),
            reg::INTERRUPT_ACK => self.interrupt_status &= !value,
            reg::STATUS => self.write_status(value, memory),
            reg::CONFIG_EVENTS_CLEAR => self.events_read &= !value,
            _ => {}
        }
    }

    /// Handles a device-status write.
    fn write_status<M: QueueMemory + ?Sized>(&mut self, value: u32, memory: &mut M) {
        if value == 0 {
            let width = self.scanout_width;
            let height = self.scanout_height;
            *self = Self::new();
            self.scanout_width = width;
            self.scanout_height = height;
            return;
        }
        let next = apply_status(self.status, value, &mut self.features);
        self.status = next;
        if next & status::FAILED != 0 {
            return;
        }
        if value & status::DRIVER_OK != 0 {
            self.service_control(memory);
        }
    }

    fn refresh_queue(&mut self) {
        let split = self.queue_state().split().ok();
        if self.queue_select == QUEUE_CURSOR as u32 {
            self.cursor_queue = split;
        } else {
            self.control_queue = split;
        }
    }

    const fn queue_state(&self) -> &QueueState {
        if self.queue_select == QUEUE_CURSOR as u32 {
            &self.cursor
        } else {
            &self.control
        }
    }

    fn queue_state_mut(&mut self) -> &mut QueueState {
        if self.queue_select == QUEUE_CURSOR as u32 {
            &mut self.cursor
        } else {
            &mut self.control
        }
    }

    fn notify<M: QueueMemory + ?Sized>(&mut self, queue: u32, memory: &mut M) {
        if !self.ready() {
            return;
        }
        let Ok(notify) = QueueNotify::new(queue, 2) else {
            return;
        };
        match notify.index() {
            QUEUE_CONTROL => {
                self.service_control(memory);
            }
            QUEUE_CURSOR => {
                self.service_cursor(memory);
            }
            _ => {}
        }
    }

    /// Processes available control queue chains.
    ///
    /// Returns the number of chains completed.
    pub fn service_control<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() {
            return 0;
        }
        let Some(mut queue) = self.control_queue else {
            return 0;
        };
        let mut completed = 0usize;
        let mut budget = QueueBudget::new();
        while let Ok(Some(head)) = queue.pop_available(memory) {
            let chain = match queue.chain_budgeted(memory, head, &mut budget) {
                Ok(chain) => chain,
                Err(_) => {
                    let _ = queue.push_used(memory, head, 0);
                    break;
                }
            };
            let mut length = 0usize;
            let mut valid = true;
            for descriptor in &chain {
                if descriptor.writable() {
                    continue;
                }
                if !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len)) {
                    valid = false;
                    break;
                }
                match length.checked_add(descriptor.len as usize) {
                    Some(sum) if sum <= MAX_COMMAND_BYTES => length = sum,
                    _ => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                let _ = queue.push_used(memory, head, 0);
                completed += 1;
                continue;
            }
            let mut command = Vec::new();
            if command.try_reserve(length).is_err() {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            command.resize(length, 0);
            let mut copied = 0usize;
            for descriptor in &chain {
                if descriptor.writable() || copied == length {
                    continue;
                }
                let count = core::cmp::min(descriptor.len as usize, length - copied);
                if !memory.read_gpa(descriptor.addr, &mut command[copied..copied + count]) {
                    valid = false;
                    break;
                }
                copied += count;
            }
            if !valid || copied != length {
                let _ = queue.push_used(memory, head, 0);
                completed += 1;
                continue;
            }
            let response = self.process(&command);
            let written = write_chain_response(memory, &chain, &response);
            if queue.push_used(memory, head, written).is_err() {
                break;
            }
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
            completed += 1;
        }
        self.control_queue = Some(queue);
        completed
    }

    /// Completes available cursor queue chains without side effects.
    ///
    /// Returns the number of chains completed.
    pub fn service_cursor<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() {
            return 0;
        }
        let Some(mut queue) = self.cursor_queue else {
            return 0;
        };
        let mut completed = 0usize;
        let mut budget = QueueBudget::new();
        while let Ok(Some(head)) = queue.pop_available(memory) {
            if queue.chain_budgeted(memory, head, &mut budget).is_err() {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            if queue.push_used(memory, head, 0).is_err() {
                break;
            }
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
            completed += 1;
        }
        self.cursor_queue = Some(queue);
        completed
    }

    /// Dispatches one control command and returns its response bytes.
    fn process(&mut self, command: &[u8]) -> Vec<u8> {
        let Some(header) = CtrlHdr::decode(command) else {
            return response(resp::ERR_UNSPEC, &[]);
        };
        let body = &command[CTRL_HDR_SIZE..];
        let mut extra = Vec::new();
        let code = match header.kind {
            cmd::GET_DISPLAY_INFO => {
                self.fill_display_info(&mut extra);
                resp::OK_DISPLAY_INFO
            }
            cmd::RESOURCE_CREATE_2D => self.cmd_create_2d(body),
            cmd::RESOURCE_UNREF => self.cmd_unref(body),
            cmd::SET_SCANOUT => self.cmd_set_scanout(body),
            cmd::RESOURCE_FLUSH => self.cmd_flush(body),
            cmd::TRANSFER_TO_HOST_2D => self.cmd_transfer(body),
            cmd::RESOURCE_ATTACH_BACKING => self.cmd_attach_backing(body),
            cmd::RESOURCE_DETACH_BACKING => self.cmd_detach_backing(body),
            _ => resp::ERR_UNSPEC,
        };
        let (flags, fence_id) = if header.flags & FLAG_FENCE != 0 {
            (FLAG_FENCE, header.fence_id)
        } else {
            (0, 0)
        };
        let mut out = Vec::new();
        let needed = CTRL_HDR_SIZE + extra.len();
        if out.try_reserve(needed).is_err() {
            return response(resp::ERR_UNSPEC, &[]);
        }
        out.extend_from_slice(&encode_header(code, flags, fence_id, header.ctx_id));
        out.extend_from_slice(&extra);
        out
    }

    fn fill_display_info(&self, out: &mut Vec<u8>) {
        // 16 pmodes of 24 bytes: rect (16) + enabled (4) + flags (4).
        out.resize(16 * 24, 0);
        put_u32(out, 0, 0);
        put_u32(out, 4, 0);
        put_u32(out, 8, self.scanout_width);
        put_u32(out, 12, self.scanout_height);
        put_u32(out, 16, 1); // enabled
        put_u32(out, 20, 0); // flags
    }

    fn cmd_create_2d(&mut self, body: &[u8]) -> u32 {
        let (Some(id), Some(format), Some(width), Some(height)) = (
            le_u32(body, 0),
            le_u32(body, 4),
            le_u32(body, 8),
            le_u32(body, 12),
        ) else {
            return resp::ERR_UNSPEC;
        };
        if format != FORMAT_B8G8R8A8_UNORM && format != FORMAT_B8G8R8X8_UNORM {
            return resp::ERR_INVALID_PIXEL_FORMAT;
        }
        if width == 0 || width > MAX_WIDTH || height == 0 || height > MAX_HEIGHT {
            return resp::ERR_INVALID_PARAMETER;
        }
        if self.resource(id).is_some() {
            return resp::ERR_INVALID_RESOURCE_ID;
        }
        if self.resources.len() >= MAX_RESOURCES {
            return resp::ERR_OUT_OF_MEMORY;
        }
        let byte_size = u64::from(width) * u64::from(height) * 4;
        let Some(total) = self.total_resource_bytes.checked_add(byte_size) else {
            return resp::ERR_OUT_OF_MEMORY;
        };
        if total > MAX_TOTAL_RESOURCE_BYTES {
            return resp::ERR_OUT_OF_MEMORY;
        }
        if self.resources.try_reserve(1).is_err() {
            return resp::ERR_OUT_OF_MEMORY;
        }
        self.resources.push(Resource {
            id,
            format,
            width,
            height,
            byte_size,
            backings: Vec::new(),
        });
        self.total_resource_bytes = total;
        resp::OK_NODATA
    }

    fn cmd_unref(&mut self, body: &[u8]) -> u32 {
        let Some(id) = le_u32(body, 0) else {
            return resp::ERR_UNSPEC;
        };
        let Some(index) = self.resources.iter().position(|r| r.id == id) else {
            return resp::ERR_INVALID_RESOURCE_ID;
        };
        let removed = self.resources.remove(index);
        self.total_resource_bytes = self.total_resource_bytes.saturating_sub(removed.byte_size);
        if self.scanout_resource == Some(id) {
            self.scanout_resource = None;
        }
        self.pending_transfers.retain(|t| t.resource_id != id);
        self.pending_flushes.retain(|f| f.resource_id != id);
        resp::OK_NODATA
    }

    fn cmd_set_scanout(&mut self, body: &[u8]) -> u32 {
        let (Some(scanout_id), Some(resource_id)) = (le_u32(body, 16), le_u32(body, 20)) else {
            return resp::ERR_UNSPEC;
        };
        if scanout_id != 0 {
            return resp::ERR_INVALID_SCANOUT_ID;
        }
        if resource_id != 0 && self.resource(resource_id).is_none() {
            return resp::ERR_INVALID_RESOURCE_ID;
        }
        self.scanout_resource = if resource_id == 0 {
            None
        } else {
            Some(resource_id)
        };
        resp::OK_NODATA
    }

    fn cmd_flush(&mut self, body: &[u8]) -> u32 {
        let (Some(resource_id), Some(rect)) = (le_u32(body, 0), parse_rect(body, 8)) else {
            return resp::ERR_UNSPEC;
        };
        let Some(resource) = self.resource(resource_id) else {
            return resp::ERR_INVALID_RESOURCE_ID;
        };
        if !rect_within(rect, resource.width, resource.height) {
            return resp::ERR_INVALID_PARAMETER;
        }
        if self.pending_flushes.len() >= MAX_PENDING_FLUSHES {
            return resp::ERR_UNSPEC;
        }
        if self.pending_flushes.try_reserve(1).is_err() {
            return resp::ERR_OUT_OF_MEMORY;
        }
        self.pending_flushes.push(Flush { resource_id, rect });
        resp::OK_NODATA
    }

    fn cmd_transfer(&mut self, body: &[u8]) -> u32 {
        let (Some(rect), Some(offset), Some(resource_id)) = (
            parse_rect(body, 0),
            le_u64(body, 16),
            le_u32(body, 24),
        ) else {
            return resp::ERR_UNSPEC;
        };
        let Some(resource) = self.resource(resource_id) else {
            return resp::ERR_INVALID_RESOURCE_ID;
        };
        if !rect_within(rect, resource.width, resource.height) {
            return resp::ERR_INVALID_PARAMETER;
        }
        let size = u64::from(rect.w) * u64::from(rect.h) * 4;
        let Some(end) = offset.checked_add(size) else {
            return resp::ERR_INVALID_PARAMETER;
        };
        if end > resource.byte_size {
            return resp::ERR_INVALID_PARAMETER;
        }
        if self.pending_transfers.len() >= MAX_PENDING_TRANSFERS {
            return resp::ERR_UNSPEC;
        }
        if self.pending_transfers.try_reserve(1).is_err() {
            return resp::ERR_OUT_OF_MEMORY;
        }
        self.pending_transfers.push(Transfer {
            resource_id,
            rect,
            offset,
        });
        resp::OK_NODATA
    }

    fn cmd_attach_backing(&mut self, body: &[u8]) -> u32 {
        let (Some(resource_id), Some(nr_entries)) = (le_u32(body, 0), le_u32(body, 4)) else {
            return resp::ERR_UNSPEC;
        };
        if nr_entries == 0 || nr_entries as usize > MAX_BACKING_ENTRIES {
            return resp::ERR_INVALID_PARAMETER;
        }
        let count = nr_entries as usize;
        let Some(needed) = 8usize.checked_add(count.saturating_mul(16)) else {
            return resp::ERR_UNSPEC;
        };
        if body.len() < needed {
            return resp::ERR_UNSPEC;
        }
        let Some(resource) = self.resource(resource_id) else {
            return resp::ERR_INVALID_RESOURCE_ID;
        };
        if !resource.backings.is_empty() {
            return resp::ERR_INVALID_PARAMETER;
        }
        let byte_size = resource.byte_size;
        let mut backings = Vec::new();
        if backings.try_reserve(count).is_err() {
            return resp::ERR_OUT_OF_MEMORY;
        }
        let mut total = 0u64;
        for i in 0..count {
            let base = 8 + i * 16;
            let (Some(addr), Some(len)) = (le_u64(body, base), le_u32(body, base + 8)) else {
                return resp::ERR_UNSPEC;
            };
            if len == 0 || addr.checked_add(u64::from(len)).is_none() {
                return resp::ERR_INVALID_PARAMETER;
            }
            total = total.saturating_add(u64::from(len));
            backings.push(Backing { addr, len });
        }
        if total < byte_size {
            return resp::ERR_INVALID_PARAMETER;
        }
        if let Some(resource) = self.resources.iter_mut().find(|r| r.id == resource_id) {
            resource.backings = backings;
        } else {
            return resp::ERR_INVALID_RESOURCE_ID;
        }
        resp::OK_NODATA
    }

    fn cmd_detach_backing(&mut self, body: &[u8]) -> u32 {
        let Some(resource_id) = le_u32(body, 0) else {
            return resp::ERR_UNSPEC;
        };
        let Some(resource) = self.resources.iter_mut().find(|r| r.id == resource_id) else {
            return resp::ERR_INVALID_RESOURCE_ID;
        };
        resource.backings.clear();
        resp::OK_NODATA
    }
}

impl Default for VirtioGpu {
    fn default() -> Self {
        Self::new()
    }
}

/// Writes response bytes across the writable descriptors of a chain.
fn write_chain_response<M: QueueMemory + ?Sized>(
    memory: &mut M,
    chain: &[Descriptor],
    response: &[u8],
) -> u32 {
    let mut written = 0usize;
    for descriptor in chain {
        if !descriptor.writable() || written == response.len() {
            continue;
        }
        let count = core::cmp::min(descriptor.len as usize, response.len() - written);
        if !memory.write_gpa(descriptor.addr, &response[written..written + count]) {
            break;
        }
        written += count;
    }
    written as u32
}

/// Encodes a 24-byte `virtio_gpu_ctrl_hdr`.
fn encode_header(kind: u32, flags: u32, fence_id: u64, ctx_id: u32) -> [u8; CTRL_HDR_SIZE] {
    let mut bytes = [0u8; CTRL_HDR_SIZE];
    bytes[0..4].copy_from_slice(&kind.to_le_bytes());
    bytes[4..8].copy_from_slice(&flags.to_le_bytes());
    bytes[8..16].copy_from_slice(&fence_id.to_le_bytes());
    bytes[16..20].copy_from_slice(&ctx_id.to_le_bytes());
    bytes
}

/// Builds a response with a 24-byte header and optional payload.
fn response(code: u32, extra: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let needed = CTRL_HDR_SIZE + extra.len();
    if out.try_reserve(needed).is_err() {
        return out;
    }
    out.extend_from_slice(&encode_header(code, 0, 0, 0));
    out.extend_from_slice(extra);
    out
}

fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn parse_rect(bytes: &[u8], offset: usize) -> Option<Rect> {
    Some(Rect {
        x: le_u32(bytes, offset)?,
        y: le_u32(bytes, offset.checked_add(4)?)?,
        w: le_u32(bytes, offset.checked_add(8)?)?,
        h: le_u32(bytes, offset.checked_add(12)?)?,
    })
}

fn rect_within(rect: Rect, width: u32, height: u32) -> bool {
    if rect.w == 0 || rect.h == 0 {
        return false;
    }
    let (Some(right), Some(bottom)) = (rect.x.checked_add(rect.w), rect.y.checked_add(rect.h))
    else {
        return false;
    };
    right <= width && bottom <= height
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    if let Some(slice) = bytes.get_mut(offset..offset + 4) {
        slice.copy_from_slice(&value.to_le_bytes());
    }
}

struct SnapshotReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

fn snap_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn snap_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn encode_features(out: &mut Vec<u8>, features: &DeviceFeatures) {
    snap_u64(out, features.device());
    snap_u64(out, features.driver());
    snap_u64(out, features.negotiated());
}

fn parse_features(reader: &mut SnapshotReader<'_>) -> Option<DeviceFeatures> {
    let device = reader.u64()?;
    let driver = reader.u64()?;
    let negotiated = reader.u64()?;
    if device != u64::from(feature_hi::VERSION_1) << 32 {
        return None;
    }
    if negotiated != 0 && negotiated != driver & device {
        return None;
    }
    let mut features = DeviceFeatures::new(device);
    features.write_driver_word(0, driver as u32);
    features.write_driver_word(1, (driver >> 32) as u32);
    if negotiated != 0 && features.negotiate().ok()? != negotiated {
        return None;
    }
    Some(features)
}

fn encode_queue(out: &mut Vec<u8>, state: &QueueState) {
    out.extend_from_slice(&state.num.to_le_bytes());
    snap_u64(out, state.desc);
    snap_u64(out, state.avail);
    snap_u64(out, state.used);
    out.push(u8::from(state.ready));
}

fn parse_queue(reader: &mut SnapshotReader<'_>) -> Option<QueueState> {
    let num = reader.u16()?;
    let desc = reader.u64()?;
    let avail = reader.u64()?;
    let used = reader.u64()?;
    let ready = reader.bool()?;
    if num != 0 {
        let mut probe = QueueState::default();
        probe.set_num(num).ok()?;
    }
    Some(QueueState {
        num,
        desc,
        avail,
        used,
        ready,
    })
}

fn decode_gpu_snapshot(bytes: &[u8]) -> Option<VirtioGpu> {
    let mut reader = SnapshotReader::new(bytes);
    let status = reader.u32()?;
    let feature_select = reader.u32()?;
    if feature_select > 1 {
        return None;
    }
    let queue_select = reader.u32()?;
    if queue_select > 1 {
        return None;
    }
    let interrupt_status = reader.u32()?;
    let config_generation = reader.u32()?;
    let events_read = reader.u32()?;
    let features = parse_features(&mut reader)?;
    let control = parse_queue(&mut reader)?;
    let cursor = parse_queue(&mut reader)?;
    let scanout_width = reader.u32()?;
    let scanout_height = reader.u32()?;
    if scanout_width == 0
        || scanout_width > MAX_WIDTH
        || scanout_height == 0
        || scanout_height > MAX_HEIGHT
    {
        return None;
    }
    let scanout_flag = reader.bool()?;
    let scanout_id = reader.u32()?;
    let stored_total = reader.u64()?;
    let resource_count = reader.u32()? as usize;
    if resource_count > MAX_RESOURCES {
        return None;
    }
    let mut resources = Vec::new();
    if resources.try_reserve(resource_count).is_err() {
        return None;
    }
    let mut total = 0u64;
    for _ in 0..resource_count {
        let id = reader.u32()?;
        let format = reader.u32()?;
        let width = reader.u32()?;
        let height = reader.u32()?;
        let byte_size = reader.u64()?;
        if format != FORMAT_B8G8R8A8_UNORM && format != FORMAT_B8G8R8X8_UNORM {
            return None;
        }
        if width == 0 || width > MAX_WIDTH || height == 0 || height > MAX_HEIGHT {
            return None;
        }
        if byte_size != u64::from(width) * u64::from(height) * 4 {
            return None;
        }
        if resources.iter().any(|resource: &Resource| resource.id == id) {
            return None;
        }
        let backing_count = reader.u32()? as usize;
        if backing_count > MAX_BACKING_ENTRIES {
            return None;
        }
        let mut backings = Vec::new();
        if backings.try_reserve(backing_count).is_err() {
            return None;
        }
        let mut backing_bytes = 0u64;
        for _ in 0..backing_count {
            let addr = reader.u64()?;
            let len = reader.u32()?;
            if len == 0 || addr.checked_add(u64::from(len)).is_none() {
                return None;
            }
            backing_bytes = backing_bytes.checked_add(u64::from(len))?;
            backings.push(Backing { addr, len });
        }
        if !backings.is_empty() && backing_bytes < byte_size {
            return None;
        }
        total = total.checked_add(byte_size)?;
        if total > MAX_TOTAL_RESOURCE_BYTES {
            return None;
        }
        resources.push(Resource {
            id,
            format,
            width,
            height,
            byte_size,
            backings,
        });
    }
    if total != stored_total {
        return None;
    }
    let scanout_resource = if scanout_flag {
        if !resources.iter().any(|resource| resource.id == scanout_id) {
            return None;
        }
        Some(scanout_id)
    } else {
        if scanout_id != 0 {
            return None;
        }
        None
    };
    let transfer_count = reader.u32()? as usize;
    if transfer_count > MAX_PENDING_TRANSFERS {
        return None;
    }
    let mut pending_transfers = Vec::new();
    if pending_transfers.try_reserve(transfer_count).is_err() {
        return None;
    }
    for _ in 0..transfer_count {
        let resource_id = reader.u32()?;
        let rect = Rect {
            x: reader.u32()?,
            y: reader.u32()?,
            w: reader.u32()?,
            h: reader.u32()?,
        };
        let offset = reader.u64()?;
        let resource = resources
            .iter()
            .find(|resource| resource.id == resource_id)?;
        if !rect_within(rect, resource.width, resource.height) {
            return None;
        }
        let size = u64::from(rect.w) * u64::from(rect.h) * 4;
        if offset.checked_add(size)? > resource.byte_size {
            return None;
        }
        pending_transfers.push(Transfer {
            resource_id,
            rect,
            offset,
        });
    }
    let flush_count = reader.u32()? as usize;
    if flush_count > MAX_PENDING_FLUSHES {
        return None;
    }
    let mut pending_flushes = Vec::new();
    if pending_flushes.try_reserve(flush_count).is_err() {
        return None;
    }
    for _ in 0..flush_count {
        let resource_id = reader.u32()?;
        let rect = Rect {
            x: reader.u32()?,
            y: reader.u32()?,
            w: reader.u32()?,
            h: reader.u32()?,
        };
        let resource = resources
            .iter()
            .find(|resource| resource.id == resource_id)?;
        if !rect_within(rect, resource.width, resource.height) {
            return None;
        }
        pending_flushes.push(Flush { resource_id, rect });
    }
    if !reader.done() {
        return None;
    }
    let control_queue = control.split().ok();
    let cursor_queue = cursor.split().ok();
    Some(VirtioGpu {
        status,
        features,
        feature_select,
        queue_select,
        interrupt_status,
        config_generation,
        events_read,
        control,
        cursor,
        control_queue,
        cursor_queue,
        scanout_width,
        scanout_height,
        scanout_resource,
        resources,
        total_resource_bytes: total,
        pending_transfers,
        pending_flushes,
    })
}
