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

//! s9vm : virtio split-queue core (pure).
//!
//! A virtio device exchanges buffers with its driver through a *split
//! virtqueue*: a descriptor table, an available ring (driver → device) and a
//! used ring (device → driver). The layout is transport-independent, which is
//! why this module is a pure model: it only needs guest-physical memory
//! access, and the transport layer (MMIO page or PCI BAR) is a thin register
//! file on top.
//!
//! Implemented here:
//!
//! - descriptor encoding/decoding (16 bytes: `addr`, `len`, `flags`, `next`);
//! - available-ring consumption (`idx` and `ring[]`) with wrap-around;
//! - chain walking, including one level of *indirect* descriptor tables;
//! - used-ring completion (`id` + written length), with wrap-around;
//! - modern feature negotiation ([`DeviceFeatures`]), device-status
//!   transitions ([`apply_status`]) and queue-programming validation
//!   ([`QueueState`], [`QueueNotify`]);
//! - used-ring event suppression (`VIRTQ_AVAIL_F_NO_INTERRUPT`).
//!
//! The transport layer (MMIO page or PCI BAR) remains a thin register file on
//! top of these primitives.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use super::state::{StateError, StateIo};

/// Size of one descriptor in the table.
pub const DESCRIPTOR_SIZE: u64 = 16;
/// Descriptor flag: the chain continues in `next`.
pub const DESC_F_NEXT: u16 = 1;
/// Descriptor flag: the buffer is written by the device.
pub const DESC_F_WRITE: u16 = 2;
/// Descriptor flag: `addr` points to an indirect descriptor table.
pub const DESC_F_INDIRECT: u16 = 4;
/// Highest queue size accepted by the legacy interface.
pub const MAX_QUEUE_SIZE: u16 = 32768;
/// Maximum descriptors materialized for one guest chain.
pub const MAX_CHAIN_DESCRIPTORS: usize = 256;
/// Maximum guest-buffer bytes accepted for one chain.
pub const MAX_CHAIN_BYTES: u64 = 1024 * 1024;
/// Maximum chain heads consumed by one queue notification.
pub const MAX_HEADS_PER_NOTIFY: u32 = 64;

/// Per-notification work budget shared by every chain of a queue service.
#[derive(Debug, Clone, Copy)]
pub struct QueueBudget {
    heads: u32,
    descriptors: usize,
    bytes: u64,
}

impl QueueBudget {
    /// Starts a fresh bounded notification budget.
    pub const fn new() -> Self {
        Self {
            heads: 0,
            descriptors: 0,
            bytes: 0,
        }
    }

    fn take_head(&mut self) -> Result<(), QueueError> {
        if self.heads >= MAX_HEADS_PER_NOTIFY {
            return Err(QueueError::BadChain);
        }
        self.heads += 1;
        Ok(())
    }

    fn take_descriptors(&mut self, count: usize) -> Result<(), QueueError> {
        if count > MAX_CHAIN_DESCRIPTORS.saturating_sub(self.descriptors) {
            return Err(QueueError::BadChain);
        }
        self.descriptors += count;
        Ok(())
    }

    fn take_bytes(&mut self, count: u64) -> Result<(), QueueError> {
        if count > MAX_CHAIN_BYTES.saturating_sub(self.bytes) {
            return Err(QueueError::BadChain);
        }
        self.bytes += count;
        Ok(())
    }
}

impl Default for QueueBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// Available-ring flag: the driver does not want used-ring interrupts.
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;
/// Feature bit `VIRTIO_F_VERSION_1` (modern interface), bit 32 of the
/// device/driver feature space.
pub const VIRTIO_F_VERSION_1: u32 = 1;
/// 64-bit mask of [`VIRTIO_F_VERSION_1`].
const VERSION_1_MASK: u64 = 1u64 << 32;

/// Device-status bits (virtio specification, transport independent).
pub mod status {
    /// Guest acknowledged the device.
    pub const ACKNOWLEDGE: u32 = 1;
    /// Guest knows how to drive the device.
    pub const DRIVER: u32 = 2;
    /// Guest finished driver initialization.
    pub const DRIVER_OK: u32 = 4;
    /// Guest accepted the feature set.
    pub const FEATURES_OK: u32 = 8;
    /// Device requests a reset (legacy alias of `DEVICE_NEEDS_RESET`).
    pub const NEEDS_RESET: u32 = 64;
    /// Device failed and must be reset.
    pub const FAILED: u32 = 128;
}

/// Mask of every status bit the models understand.
pub const STATUS_KNOWN: u32 = status::ACKNOWLEDGE
    | status::DRIVER
    | status::DRIVER_OK
    | status::FEATURES_OK
    | status::NEEDS_RESET
    | status::FAILED;

/// Feature-negotiation failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureError {
    /// The driver requested a bit the device does not offer.
    Unsupported,
    /// A driver that negotiated features did not accept
    /// [`VIRTIO_F_VERSION_1`].
    Version1Required,
}

/// Modern feature negotiation state: device offer, driver request and the
/// mask committed when the driver writes `FEATURES_OK`.
///
/// A driver that requests no feature bit at all is treated as a
/// pre-negotiation driver: `FEATURES_OK` is accepted with an empty negotiated
/// mask, so transports that predate feature negotiation keep working. As soon
/// as the driver requests any bit, [`Self::negotiate`] enforces the device
/// offer and [`VIRTIO_F_VERSION_1`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeviceFeatures {
    device: u64,
    driver: u64,
    negotiated: u64,
}

impl DeviceFeatures {
    /// Creates a negotiation state with the features offered by the device.
    pub const fn new(device: u64) -> Self {
        Self {
            device,
            driver: 0,
            negotiated: 0,
        }
    }

    /// Features offered by the device.
    pub const fn device(&self) -> u64 {
        self.device
    }

    /// Replaces the offered feature set and invalidates negotiation.
    pub fn set_device_offer(&mut self, device: u64) {
        self.device = device;
        self.negotiated = 0;
    }

    /// Features requested by the driver (raw mask).
    pub const fn driver(&self) -> u64 {
        self.driver
    }

    /// Features committed at `FEATURES_OK` (`driver & device`).
    pub const fn negotiated(&self) -> u64 {
        self.negotiated
    }

    /// Updates one 32-bit half of the driver feature request.
    pub fn write_driver_word(&mut self, select: u32, value: u32) {
        if select == 0 {
            self.driver = (self.driver & 0xFFFF_FFFF_0000_0000) | u64::from(value);
        } else {
            self.driver = (self.driver & 0xFFFF_FFFF) | (u64::from(value) << 32);
        }
        // A new request invalidates the previously committed mask.
        self.negotiated = 0;
    }

    /// Reads one 32-bit half of the driver feature request.
    pub fn read_driver_word(&self, select: u32) -> u32 {
        feature_word(self.driver, select)
    }

    /// Reads one 32-bit half of the device feature offer.
    pub fn read_device_word(&self, select: u32) -> u32 {
        feature_word(self.device, select)
    }

    /// Validates the driver request and commits `driver & device`.
    pub fn negotiate(&mut self) -> Result<u64, FeatureError> {
        if self.driver & !self.device != 0 {
            return Err(FeatureError::Unsupported);
        }
        if self.driver != 0 && self.driver & VERSION_1_MASK == 0 {
            return Err(FeatureError::Version1Required);
        }
        self.negotiated = self.driver & self.device;
        Ok(self.negotiated)
    }

    /// Drops the committed mask (driver cleared `FEATURES_OK`).
    pub fn clear_negotiated(&mut self) {
        self.negotiated = 0;
    }

    /// True if [`VIRTIO_F_VERSION_1`] was negotiated.
    pub const fn version_1(&self) -> bool {
        self.negotiated & VERSION_1_MASK != 0
    }

    /// Rebuilds negotiation state after validating its invariants.
    pub fn from_parts(
        device: u64,
        driver: u64,
        negotiated: u64,
    ) -> Result<Self, StateError> {
        if negotiated != 0 && (negotiated != driver & device || negotiated & VERSION_1_MASK == 0) {
            return Err(StateError::InvalidValue);
        }
        Ok(Self {
            device,
            driver,
            negotiated,
        })
    }

    pub fn write_state(&self, io: &mut StateIo<'_>) -> Result<(), StateError> {
        io.write_u64(self.device)?;
        io.write_u64(self.driver)?;
        io.write_u64(self.negotiated)
    }

    pub fn read_state(io: &mut StateIo<'_>, expected_device: u64) -> Result<Self, StateError> {
        let device = io.read_u64()?;
        let driver = io.read_u64()?;
        let negotiated = io.read_u64()?;
        if device != expected_device {
            return Err(StateError::InvalidValue);
        }
        Self::from_parts(device, driver, negotiated)
    }
}

/// Validates a saved device-status word.
pub fn validate_status(status: u32) -> Result<(), StateError> {
    if status & !STATUS_KNOWN != 0 {
        return Err(StateError::InvalidValue);
    }
    if status & status::DRIVER_OK != 0
        && status & (status::FEATURES_OK | status::FAILED) == 0
    {
        return Err(StateError::InvalidValue);
    }
    Ok(())
}

/// Validates a saved interrupt-status word.
pub fn validate_interrupt_status(status: u32) -> Result<(), StateError> {
    if status & !3 != 0 {
        return Err(StateError::InvalidValue);
    }
    Ok(())
}

/// Validates a saved feature/queue selector (0 or 1).
pub fn validate_select(select: u32) -> Result<(), StateError> {
    if select > 1 {
        return Err(StateError::InvalidValue);
    }
    Ok(())
}

/// Serialises a saved queue configuration.
pub fn write_queue_state(io: &mut StateIo<'_>, queue: &QueueState) -> Result<(), StateError> {
    io.write_u16(queue.num)?;
    io.write_u64(queue.desc)?;
    io.write_u64(queue.avail)?;
    io.write_u64(queue.used)?;
    io.write_bool(queue.ready)
}

/// Decodes and validates a saved queue configuration.
pub fn read_queue_state(io: &mut StateIo<'_>, max_num: u16) -> Result<QueueState, StateError> {
    let queue = QueueState {
        num: io.read_u16()?,
        desc: io.read_u64()?,
        avail: io.read_u64()?,
        used: io.read_u64()?,
        ready: io.read_bool()?,
    };
    if queue.num != 0
        && (queue.num > max_num || queue.num > MAX_QUEUE_SIZE || !queue.num.is_power_of_two())
    {
        return Err(StateError::InvalidValue);
    }
    if queue.ready {
        SplitQueue::new(queue.num, queue.desc, queue.avail, queue.used)
            .map_err(|_| StateError::InvalidValue)?;
    }
    Ok(queue)
}

/// Serialises an optional split-queue view.
pub fn write_split_queue(
    io: &mut StateIo<'_>,
    queue: &Option<SplitQueue>,
) -> Result<(), StateError> {
    io.write_bool(queue.is_some())?;
    if let Some(queue) = queue {
        io.write_u16(queue.size)?;
        io.write_u64(queue.desc)?;
        io.write_u64(queue.avail)?;
        io.write_u64(queue.used)?;
        io.write_u16(queue.last_avail)?;
        io.write_u16(queue.last_used)?;
    }
    Ok(())
}

/// Decodes and validates an optional split-queue view.
pub fn read_split_queue(
    io: &mut StateIo<'_>,
    max_num: u16,
) -> Result<Option<SplitQueue>, StateError> {
    if !io.read_bool()? {
        return Ok(None);
    }
    let size = io.read_u16()?;
    let desc = io.read_u64()?;
    let avail = io.read_u64()?;
    let used = io.read_u64()?;
    let last_avail = io.read_u16()?;
    let last_used = io.read_u16()?;
    if size > max_num {
        return Err(StateError::InvalidValue);
    }
    SplitQueue::from_state(size, desc, avail, used, last_avail, last_used)
        .map(Some)
        .map_err(|_| StateError::InvalidValue)
}

/// Rejects a queue view that disagrees with its programmed registers.
pub fn validate_queue_state(
    queue: &QueueState,
    view: &Option<SplitQueue>,
) -> Result<(), StateError> {
    if queue.ready != view.is_some() {
        return Err(StateError::InvalidValue);
    }
    if let Some(view) = view {
        if !view.matches_state(queue) {
            return Err(StateError::InvalidValue);
        }
    }
    Ok(())
}

/// One 32-bit half of a 64-bit feature mask.
const fn feature_word(features: u64, select: u32) -> u32 {
    if select == 0 {
        features as u32
    } else {
        (features >> 32) as u32
    }
}

/// Applies one guest write to the device-status register.
///
/// Returns the new status value. Any invalid write (unknown bit, unsupported
/// feature request, missing [`VIRTIO_F_VERSION_1`], `DRIVER_OK` without
/// `FEATURES_OK`) leaves the device in the `FAILED` state, as required by the
/// specification. `written` is the full value the driver wrote, since the
/// status register is cumulative.
pub fn apply_status(current: u32, written: u32, features: &mut DeviceFeatures) -> u32 {
    if written & !STATUS_KNOWN != 0 {
        features.clear_negotiated();
        return (current & !status::FEATURES_OK) | status::FAILED;
    }
    let mut next = written & !status::NEEDS_RESET;
    if written & status::FAILED != 0 {
        return next | status::FAILED;
    }
    if written & status::FEATURES_OK != 0 {
        if current & status::FEATURES_OK == 0 && features.negotiate().is_err() {
            features.clear_negotiated();
            return (next & !status::FEATURES_OK) | status::FAILED;
        }
        next |= status::FEATURES_OK;
    } else {
        features.clear_negotiated();
    }
    if written & status::DRIVER_OK != 0 && next & status::FEATURES_OK == 0 {
        return next | status::FAILED;
    }
    next
}

/// Queue configuration or access error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueError {
    /// The size is zero, not a power of two, or above [`MAX_QUEUE_SIZE`].
    BadSize,
    /// A table address is misaligned for its element size.
    BadAddress,
    /// The queue was used before `QUEUE_READY` was set.
    NotReady,
    /// A queue index (notification or selection) is out of range.
    BadQueue,
    /// A descriptor index is outside the table.
    BadDescriptor,
    /// A chain loops, is too long, or contains an invalid indirect table.
    BadChain,
    /// Guest memory could not be read or written.
    Memory,
}

/// Guest physical memory access for the queue.
pub trait QueueMemory {
    /// Copies `out.len()` bytes from the guest-physical address `gpa`.
    fn read_gpa(&mut self, gpa: u64, out: &mut [u8]) -> bool;
    /// Copies `bytes` to the guest-physical address `gpa`.
    fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) -> bool;

    /// Validates a guest-physical byte range without allocating.
    ///
    /// The default walks the range one page at a time and probes the first
    /// byte of each page through [`Self::read_gpa`], so a memory that rejects
    /// unmapped bytes validates the whole range instead of only its two
    /// endpoints. Implementations with a cheaper translation query (a page
    /// walk over their own tables) override it.
    fn gpa_range_valid(&mut self, gpa: u64, len: u64) -> bool {
        const PAGE_SIZE: u64 = 4096;
        if len == 0 {
            return true;
        }
        let Some(end) = gpa.checked_add(len) else {
            return false;
        };
        let mut probe = [0u8; 1];
        let mut address = gpa;
        loop {
            if !self.read_gpa(address, &mut probe) {
                return false;
            }
            let page_remaining = PAGE_SIZE - (address % PAGE_SIZE);
            if page_remaining >= end - address {
                return true;
            }
            address += page_remaining;
        }
    }

    /// Reads a little-endian 16-bit value.
    fn read_u16(&mut self, gpa: u64) -> Option<u16> {
        let mut bytes = [0u8; 2];
        if self.read_gpa(gpa, &mut bytes) {
            Some(u16::from_le_bytes(bytes))
        } else {
            None
        }
    }

    /// Writes a little-endian 16-bit value.
    fn write_u16(&mut self, gpa: u64, value: u16) -> bool {
        self.write_gpa(gpa, &value.to_le_bytes())
    }

    /// Reads a little-endian 32-bit value.
    fn read_u32(&mut self, gpa: u64) -> Option<u32> {
        let mut bytes = [0u8; 4];
        if self.read_gpa(gpa, &mut bytes) {
            Some(u32::from_le_bytes(bytes))
        } else {
            None
        }
    }

    /// Writes a little-endian 32-bit value.
    fn write_u32(&mut self, gpa: u64, value: u32) -> bool {
        self.write_gpa(gpa, &value.to_le_bytes())
    }
}

/// One split-queue descriptor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Descriptor {
    /// Guest-physical address of the buffer (or of an indirect table).
    pub addr: u64,
    /// Buffer length in bytes.
    pub len: u32,
    /// [`DESC_F_NEXT`], [`DESC_F_WRITE`], [`DESC_F_INDIRECT`].
    pub flags: u16,
    /// Index of the next descriptor when [`DESC_F_NEXT`] is set.
    pub next: u16,
}

impl Descriptor {
    /// Decodes a descriptor from its 16-byte representation.
    pub fn decode(bytes: &[u8; 16]) -> Self {
        Self {
            addr: u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]),
            len: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
            flags: u16::from_le_bytes([bytes[12], bytes[13]]),
            next: u16::from_le_bytes([bytes[14], bytes[15]]),
        }
    }

    /// Encodes the descriptor into its 16-byte representation.
    pub fn encode(self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.addr.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.len.to_le_bytes());
        bytes[12..14].copy_from_slice(&self.flags.to_le_bytes());
        bytes[14..].copy_from_slice(&self.next.to_le_bytes());
        bytes
    }

    /// True if the device writes this buffer (it is read-only for the driver).
    pub const fn writable(self) -> bool {
        self.flags & DESC_F_WRITE != 0
    }

    /// True if the chain continues in [`Self::next`].
    pub const fn has_next(self) -> bool {
        self.flags & DESC_F_NEXT != 0
    }

    /// True if [`Self::addr`] points to an indirect descriptor table.
    pub const fn indirect(self) -> bool {
        self.flags & DESC_F_INDIRECT != 0
    }
}

/// One split virtqueue.
///
/// All addresses are guest-physical; `avail` points to the available-ring
/// header and `used` to the used-ring header (the `ring[]` arrays follow their
/// headers, as defined by the virtio specification).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitQueue {
    size: u16,
    desc: u64,
    avail: u64,
    used: u64,
    last_avail: u16,
    last_used: u16,
}

impl SplitQueue {
    /// Creates a queue from the three table addresses programmed by the
    /// driver.
    pub fn new(size: u16, desc: u64, avail: u64, used: u64) -> Result<Self, QueueError> {
        if size == 0 || size > MAX_QUEUE_SIZE || !size.is_power_of_two() {
            return Err(QueueError::BadSize);
        }
        if desc % DESCRIPTOR_SIZE != 0 || avail % 2 != 0 || used % 4 != 0 {
            return Err(QueueError::BadAddress);
        }
        let count = u64::from(size);
        if desc.checked_add(count * DESCRIPTOR_SIZE).is_none()
            || avail.checked_add(4 + count * 2).is_none()
            || used.checked_add(4 + count * 8).is_none()
        {
            return Err(QueueError::BadAddress);
        }
        Ok(Self {
            size,
            desc,
            avail,
            used,
            last_avail: 0,
            last_used: 0,
        })
    }

    /// Rebuilds a saved queue and checks that the three rings do not overlap.
    pub fn from_state(
        size: u16,
        desc: u64,
        avail: u64,
        used: u64,
        last_avail: u16,
        last_used: u16,
    ) -> Result<Self, QueueError> {
        let mut queue = Self::new(size, desc, avail, used)?;
        let count = u64::from(size);
        let desc_end = desc + count * DESCRIPTOR_SIZE;
        let avail_end = avail + 4 + count * 2;
        let used_end = used + 4 + count * 8;
        if desc < avail_end && avail < desc_end
            || desc < used_end && used < desc_end
            || avail < used_end && used < avail_end
        {
            return Err(QueueError::BadAddress);
        }
        queue.last_avail = last_avail;
        queue.last_used = last_used;
        Ok(queue)
    }

    /// Queue size (number of descriptors).
    pub const fn size(self) -> u16 {
        self.size
    }

    /// Last available-ring index consumed by the device.
    pub const fn last_avail(self) -> u16 {
        self.last_avail
    }

    /// Last used-ring index published by the device.
    pub const fn last_used(self) -> u16 {
        self.last_used
    }

    /// True if this queue view matches the programmed queue registers.
    pub const fn matches_state(self, queue: &QueueState) -> bool {
        self.size == queue.num
            && self.desc == queue.desc
            && self.avail == queue.avail
            && self.used == queue.used
    }

    /// Driver/device ring cursors `(last_avail, last_used)`.
    pub const fn cursors(&self) -> (u16, u16) {
        (self.last_avail, self.last_used)
    }

    /// Restores the ring cursors captured by [`Self::cursors`].
    ///
    /// Returns `false` (leaving the cursors untouched) when `last_used` is
    /// ahead of `last_avail` by more than the queue size, which cannot happen
    /// for a real split queue.
    pub fn set_cursors(&mut self, last_avail: u16, last_used: u16) -> bool {
        if last_avail.wrapping_sub(last_used) > self.size {
            return false;
        }
        self.last_avail = last_avail;
        self.last_used = last_used;
        true
    }

    /// Guest-physical address of descriptor `index`.
    pub fn descriptor_gpa(self, index: u16) -> Option<u64> {
        if index >= self.size {
            return None;
        }
        self.desc.checked_add(u64::from(index) * DESCRIPTOR_SIZE)
    }

    /// Reads one descriptor.
    pub fn read_descriptor<M: QueueMemory + ?Sized>(
        self,
        memory: &mut M,
        index: u16,
    ) -> Result<Descriptor, QueueError> {
        let gpa = self
            .descriptor_gpa(index)
            .ok_or(QueueError::BadDescriptor)?;
        let mut bytes = [0u8; 16];
        if !memory.read_gpa(gpa, &mut bytes) {
            return Err(QueueError::Memory);
        }
        Ok(Descriptor::decode(&bytes))
    }

    /// Pops the next available chain head, or `None` when the driver has not
    /// published anything new. The available index is advanced only when a
    /// descriptor is actually returned.
    pub fn pop_available<M: QueueMemory + ?Sized>(
        &mut self,
        memory: &mut M,
    ) -> Result<Option<u16>, QueueError> {
        let produced = memory
            .read_u16(self.avail.checked_add(2).ok_or(QueueError::BadAddress)?)
            .ok_or(QueueError::Memory)?;
        // The driver publishes the ring entry before advancing its index.
        fence(Ordering::Acquire);
        if produced == self.last_avail {
            return Ok(None);
        }
        let slot = u64::from(self.last_avail % self.size);
        let ring_entry = self
            .avail
            .checked_add(4 + slot * 2)
            .ok_or(QueueError::BadAddress)?;
        let head = memory.read_u16(ring_entry).ok_or(QueueError::Memory)?;
        if head >= self.size {
            return Err(QueueError::BadDescriptor);
        }
        self.last_avail = self.last_avail.wrapping_add(1);
        Ok(Some(head))
    }

    /// Walks the chain starting at `head` with a fresh per-chain budget.
    ///
    /// One level of indirect descriptors is supported: their table is expanded
    /// in place and the outer `NEXT` flag then continues the chain.
    pub fn chain<M: QueueMemory + ?Sized>(
        self,
        memory: &mut M,
        head: u16,
    ) -> Result<Vec<Descriptor>, QueueError> {
        self.chain_budgeted(memory, head, &mut QueueBudget::new())
    }

    /// Walks one chain while charging a queue-wide notification budget.
    pub fn chain_budgeted<M: QueueMemory + ?Sized>(
        self,
        memory: &mut M,
        head: u16,
        budget: &mut QueueBudget,
    ) -> Result<Vec<Descriptor>, QueueError> {
        budget.take_head()?;
        let mut chain = Vec::new();
        let mut index = head;
        let mut hops = 0u32;
        // A well-formed chain cannot be longer than the descriptor table.
        let limit = u32::from(self.size) + 1;
        loop {
            if index >= self.size {
                return Err(QueueError::BadDescriptor);
            }
            hops += 1;
            if hops > limit {
                return Err(QueueError::BadChain);
            }
            let descriptor = self.read_descriptor(memory, index)?;
            if descriptor.indirect() {
                self.expand_indirect(memory, descriptor, &mut chain, budget)?;
            } else {
                Self::push_descriptor(memory, descriptor, &mut chain, budget)?;
            }
            if !descriptor.has_next() {
                return Ok(chain);
            }
            index = descriptor.next;
        }
    }

    /// Validates and appends one descriptor without trusting its length.
    fn push_descriptor<M: QueueMemory + ?Sized>(
        memory: &mut M,
        descriptor: Descriptor,
        chain: &mut Vec<Descriptor>,
        budget: &mut QueueBudget,
    ) -> Result<(), QueueError> {
        budget.take_descriptors(1)?;
        budget.take_bytes(u64::from(descriptor.len))?;
        if !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len)) {
            return Err(QueueError::Memory);
        }
        chain.try_reserve(1).map_err(|_| QueueError::Memory)?;
        chain.push(descriptor);
        Ok(())
    }

    /// Expands an indirect descriptor table into `chain`.
    fn expand_indirect<M: QueueMemory + ?Sized>(
        self,
        memory: &mut M,
        indirect: Descriptor,
        chain: &mut Vec<Descriptor>,
        budget: &mut QueueBudget,
    ) -> Result<(), QueueError> {
        if indirect.len == 0 || indirect.len % DESCRIPTOR_SIZE as u32 != 0 {
            return Err(QueueError::BadChain);
        }
        let count = indirect.len / DESCRIPTOR_SIZE as u32;
        if count > u32::from(self.size) || count as usize > MAX_CHAIN_DESCRIPTORS {
            return Err(QueueError::BadChain);
        }
        // Validate the complete table before reading or allocating from it.
        if !memory.gpa_range_valid(indirect.addr, u64::from(indirect.len)) {
            return Err(QueueError::Memory);
        }
        let mut index = 0u32;
        let mut hops = 0u32;
        loop {
            if index >= count {
                return Ok(());
            }
            hops += 1;
            if hops > count {
                return Err(QueueError::BadChain);
            }
            let gpa = indirect
                .addr
                .checked_add(u64::from(index) * DESCRIPTOR_SIZE)
                .ok_or(QueueError::BadChain)?;
            let mut bytes = [0u8; 16];
            if !memory.read_gpa(gpa, &mut bytes) {
                return Err(QueueError::Memory);
            }
            let descriptor = Descriptor::decode(&bytes);
            if descriptor.indirect() {
                return Err(QueueError::BadChain);
            }
            Self::push_descriptor(memory, descriptor, chain, budget)?;
            if !descriptor.has_next() {
                return Ok(());
            }
            index = u32::from(descriptor.next);
        }
    }

    /// Publishes a completed chain in the used ring.
    ///
    /// `written` is the number of bytes the device wrote into the chain, which
    /// the driver reads after the used-ring entry becomes visible.
    pub fn push_used<M: QueueMemory + ?Sized>(
        &mut self,
        memory: &mut M,
        head: u16,
        written: u32,
    ) -> Result<(), QueueError> {
        if head >= self.size {
            return Err(QueueError::BadDescriptor);
        }
        let slot = u64::from(self.last_used % self.size);
        let entry = self
            .used
            .checked_add(4 + slot * 8)
            .ok_or(QueueError::BadAddress)?;
        let index_address = self.used.checked_add(2).ok_or(QueueError::BadAddress)?;
        if !memory.gpa_range_valid(entry, 8) || !memory.gpa_range_valid(index_address, 2) {
            return Err(QueueError::Memory);
        }
        let mut entry_bytes = [0u8; 8];
        entry_bytes[..4].copy_from_slice(&u32::from(head).to_le_bytes());
        entry_bytes[4..].copy_from_slice(&written.to_le_bytes());
        if !memory.write_gpa(entry, &entry_bytes) {
            return Err(QueueError::Memory);
        }
        // Publish the used index only after the complete entry is visible.
        fence(Ordering::Release);
        let next = self.last_used.wrapping_add(1);
        if !memory.write_u16(index_address, next) {
            return Err(QueueError::Memory);
        }
        self.last_used = next;
        Ok(())
    }
}

/// Queue-programming state as written by the driver through the transport.
///
/// This mirrors the four queue registers (`QUEUE_NUM`, descriptor/available/
/// used addresses and `QUEUE_READY`) and validates them before a
/// [`SplitQueue`] view is built. It is shared by every virtio model so that
/// size, power-of-two and alignment rules are enforced at one place.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueState {
    /// Number of descriptors written to `QUEUE_NUM`.
    pub num: u16,
    /// Descriptor-table base (guest-physical).
    pub desc: u64,
    /// Available-ring base (guest-physical).
    pub avail: u64,
    /// Used-ring base (guest-physical).
    pub used: u64,
    /// `QUEUE_READY` was set by the driver.
    pub ready: bool,
}

impl QueueState {
    /// True once the driver marked the queue ready.
    pub const fn is_ready(&self) -> bool {
        self.ready
    }

    /// Records a new queue size.
    ///
    /// Rejects zero, non-power-of-two and sizes above [`MAX_QUEUE_SIZE`], and
    /// clears `ready` because the queue must be re-programmed.
    pub fn set_num(&mut self, num: u16) -> Result<(), QueueError> {
        if num == 0 || num > MAX_QUEUE_SIZE || !num.is_power_of_two() {
            return Err(QueueError::BadSize);
        }
        self.num = num;
        self.ready = false;
        Ok(())
    }

    /// Validates size and table alignments without requiring `ready`.
    pub fn validate(&self) -> Result<(), QueueError> {
        SplitQueue::new(self.num, self.desc, self.avail, self.used).map(|_| ())
    }

    /// Builds the [`SplitQueue`] view once the driver marked the queue ready.
    pub fn split(&self) -> Result<SplitQueue, QueueError> {
        if !self.ready {
            return Err(QueueError::NotReady);
        }
        SplitQueue::new(self.num, self.desc, self.avail, self.used)
    }
}

/// Validated value written to `QUEUE_NOTIFY`.
///
/// Every model accepts a bounded set of queues; constructing this value is the
/// single place where an out-of-range notification is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueNotify {
    index: u32,
}

impl QueueNotify {
    /// Validates `index` against the number of queues implemented by a device.
    pub fn new(index: u32, queue_count: u32) -> Result<Self, QueueError> {
        if index >= queue_count {
            return Err(QueueError::BadQueue);
        }
        Ok(Self { index })
    }

    /// Queue index to service.
    pub const fn index(self) -> u32 {
        self.index
    }

    /// True if this notification targets `queue`.
    pub const fn is(self, queue: u32) -> bool {
        self.index == queue
    }
}

impl SplitQueue {
    /// Reads the available-ring flags word.
    pub fn avail_flags<M: QueueMemory + ?Sized>(&self, memory: &mut M) -> Result<u16, QueueError> {
        memory.read_u16(self.avail).ok_or(QueueError::Memory)
    }

    /// True when the driver set [`VIRTQ_AVAIL_F_NO_INTERRUPT`], i.e. it does
    /// not want a used-ring interrupt for the buffers it has published.
    pub fn no_interrupt_requested<M: QueueMemory + ?Sized>(
        &self,
        memory: &mut M,
    ) -> Result<bool, QueueError> {
        Ok(self.avail_flags(memory)? & VIRTQ_AVAIL_F_NO_INTERRUPT != 0)
    }
}

/// Snapshot helper: little-endian 32-bit field.
pub(crate) fn snap_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Snapshot helper: little-endian 64-bit field.
pub(crate) fn snap_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Device snapshot header magic.
pub(crate) const SNAPSHOT_MAGIC: &[u8; 4] = b"S9DV";
/// Device snapshot format version.
const SNAPSHOT_VERSION: u8 = 1;
/// Snapshot kind tags, one per virtio device blob.
pub(crate) const SNAPSHOT_KIND_CONSOLE: u8 = 1;
pub(crate) const SNAPSHOT_KIND_BLK: u8 = 2;
pub(crate) const SNAPSHOT_KIND_NET: u8 = 3;
pub(crate) const SNAPSHOT_KIND_RNG: u8 = 4;
pub(crate) const SNAPSHOT_KIND_BALLOON: u8 = 5;
pub(crate) const SNAPSHOT_KIND_VSOCK: u8 = 6;
pub(crate) const SNAPSHOT_KIND_GPU: u8 = 7;
pub(crate) const SNAPSHOT_KIND_INPUT: u8 = 8;

/// True when a device slice carries the tagged snapshot header.
pub(crate) fn has_snapshot_header(bytes: &[u8]) -> bool {
    bytes.starts_with(SNAPSHOT_MAGIC)
}

/// Starts a device snapshot blob with magic, kind and version.
pub(crate) fn encode_snapshot_header(out: &mut Vec<u8>, kind: u8) {
    out.extend_from_slice(SNAPSHOT_MAGIC);
    out.push(kind);
    out.push(SNAPSHOT_VERSION);
}

/// Bounded little-endian reader for device snapshot blobs.
pub(crate) struct SnapshotReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    pub(crate) fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    pub(crate) fn bool(&mut self) -> Option<bool> {
        match self.u8()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub(crate) fn done(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

/// Checks and consumes a device snapshot header.
pub(crate) fn decode_snapshot_header(reader: &mut SnapshotReader<'_>, kind: u8) -> bool {
    if reader.take(4) != Some(SNAPSHOT_MAGIC.as_slice()) {
        return false;
    }
    reader.u8() == Some(kind) && reader.u8() == Some(SNAPSHOT_VERSION)
}

/// Transport/feature state common to every virtio device snapshot.
pub(crate) struct TransportState {
    pub status: u32,
    pub features: DeviceFeatures,
    pub feature_select: u32,
    pub queue_select: u32,
    pub interrupt_status: u32,
    pub config_generation: u32,
}

/// Writes the transport/feature block shared by all device blobs.
pub(crate) fn encode_transport(out: &mut Vec<u8>, transport: &TransportState) {
    snap_u32(out, transport.status);
    snap_u32(out, transport.feature_select);
    snap_u32(out, transport.queue_select);
    snap_u32(out, transport.interrupt_status);
    snap_u32(out, transport.config_generation);
    snap_u64(out, transport.features.device());
    snap_u64(out, transport.features.driver());
    snap_u64(out, transport.features.negotiated());
}

/// Decodes and validates the transport/feature block.
///
/// Rejects unknown status/interrupt bits, out-of-range selectors and feature
/// states that do not match `expected_offer`.
pub(crate) fn decode_transport(
    reader: &mut SnapshotReader<'_>,
    expected_offer: u64,
) -> Option<TransportState> {
    let status = reader.u32()?;
    validate_status(status).ok()?;
    let feature_select = reader.u32()?;
    if feature_select > 1 {
        return None;
    }
    let queue_select = reader.u32()?;
    if queue_select > 1 {
        return None;
    }
    let interrupt_status = reader.u32()?;
    if interrupt_status & !3 != 0 {
        return None;
    }
    let config_generation = reader.u32()?;
    let device = reader.u64()?;
    let driver = reader.u64()?;
    let negotiated = reader.u64()?;
    if device != expected_offer {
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
    Some(TransportState {
        status,
        features,
        feature_select,
        queue_select,
        interrupt_status,
        config_generation,
    })
}

/// Writes one queue state plus the split-queue cursors of its live view.
pub(crate) fn encode_queue_snapshot(
    out: &mut Vec<u8>,
    state: &QueueState,
    view: Option<&SplitQueue>,
) {
    out.extend_from_slice(&state.num.to_le_bytes());
    snap_u64(out, state.desc);
    snap_u64(out, state.avail);
    snap_u64(out, state.used);
    out.push(u8::from(state.ready));
    let (last_avail, last_used) = view.map(SplitQueue::cursors).unwrap_or((0, 0));
    out.extend_from_slice(&last_avail.to_le_bytes());
    out.extend_from_slice(&last_used.to_le_bytes());
}

/// Decodes and validates one queue state and rebuilds its split-queue view.
pub(crate) fn decode_queue_snapshot(
    reader: &mut SnapshotReader<'_>,
) -> Option<(QueueState, Option<SplitQueue>)> {
    let num = reader.u16()?;
    let desc = reader.u64()?;
    let avail = reader.u64()?;
    let used = reader.u64()?;
    let ready = reader.bool()?;
    let last_avail = reader.u16()?;
    let last_used = reader.u16()?;
    let state = QueueState {
        num,
        desc,
        avail,
        used,
        ready,
    };
    let view = if ready {
        state.validate().ok()?;
        let mut queue = state.split().ok()?;
        if !queue.set_cursors(last_avail, last_used) {
            return None;
        }
        Some(queue)
    } else {
        if num != 0 {
            let mut probe = QueueState::default();
            probe.set_num(num).ok()?;
        }
        if last_avail != 0 || last_used != 0 {
            return None;
        }
        None
    };
    Some((state, view))
}

