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

//! s9vm : virtio balloon device (pure model, MMIO transport).
//!
//! Two split queues: `0` inflates the balloon (the guest hands page frame
//! numbers to the device), `1` deflates it (the guest takes pages back). The
//! configuration space exposes the current number of ballooned pages as a
//! 32-bit little-endian value at offset `0x100`.
//!
//! The model keeps the set of ballooned PFNs so repeated inflate/deflate
//! requests are idempotent and can be inspected by the kernel/tests through
//! [`VirtioBalloon::is_ballooned`] and [`VirtioBalloon::ballooned_pages`].
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::state::{read_section, write_section, StateError, StateIo};
use super::virtio::{
    apply_status, read_queue_state, read_split_queue, validate_interrupt_status, validate_queue_state,
    validate_select,
    validate_status, write_queue_state, write_split_queue, DeviceFeatures, QueueBudget,
    QueueMemory, QueueNotify, QueueState, SplitQueue, MAX_HEADS_PER_NOTIFY,
};

/// Transport signature.
pub const MAGIC: u32 = 0x7472_6976;
/// Transport version implemented here.
pub const VERSION: u32 = 2;
/// Device identifier of a balloon device.
pub const DEVICE_ID: u32 = 5;
/// Transport vendor identifier (strat9).
pub const VENDOR_ID: u32 = 0x5354;
/// Maximum queue size supported by the transport.
pub const QUEUE_NUM_MAX: u16 = 256;
/// Inflate queue index.
pub const QUEUE_INFLATE: u32 = 0;
/// Deflate queue index.
pub const QUEUE_DEFLATE: u32 = 1;
/// Configuration-space offset of `num_pages`.
pub const CONFIG_NUM_PAGES: u32 = 0x100;
/// Maximum number of PFNs accepted in the balloon set.
pub const MAX_BALLOONED_PFNS: usize = 65_536;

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

/// virtio balloon device.
#[derive(Debug)]
pub struct VirtioBalloon {
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    config_generation: u32,
    inflate: QueueState,
    deflate: QueueState,
    inflate_view: Option<SplitQueue>,
    deflate_view: Option<SplitQueue>,
    ballooned: BTreeSet<u32>,
    completed: u32,
}

impl VirtioBalloon {
    /// Creates a device with no driver attached and an empty balloon.
    pub fn new() -> Self {
        Self {
            status: 0,
            features: DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            config_generation: 0,
            inflate: QueueState::default(),
            deflate: QueueState::default(),
            inflate_view: None,
            deflate_view: None,
            ballooned: BTreeSet::new(),
            completed: 0,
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

    /// Number of pages currently held by the balloon.
    pub fn ballooned_pages(&self) -> u32 {
        self.ballooned.len() as u32
    }

    /// Ballooned page frame numbers in ascending order (snapshot/migration).
    pub fn ballooned_pfns(&self) -> alloc::vec::Vec<u32> {
        self.ballooned.iter().copied().collect()
    }

    /// Serialises the complete transport and balloon state.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut io = StateIo::writer(128 + self.ballooned.len() * 4);
        let encoded = (|| -> Result<(), StateError> {
            write_section(&mut io, DEVICE_ID)?;
            io.write_u32(self.status)?;
            self.features.write_state(&mut io)?;
            io.write_u32(self.feature_select)?;
            io.write_u32(self.queue_select)?;
            io.write_u32(self.interrupt_status)?;
            io.write_u32(self.config_generation)?;
            write_queue_state(&mut io, &self.inflate)?;
            write_queue_state(&mut io, &self.deflate)?;
            write_split_queue(&mut io, &self.inflate_view)?;
            write_split_queue(&mut io, &self.deflate_view)?;
            io.write_u32(self.completed)?;
            if self.ballooned.len() > MAX_BALLOONED_PFNS {
                return Err(StateError::LimitExceeded);
            }
            io.write_u32(self.ballooned.len() as u32)?;
            for pfn in &self.ballooned {
                io.write_u32(*pfn)?;
            }
            Ok(())
        })();
        if encoded.is_err() {
            return Vec::new();
        }
        io.finish()
    }

    /// Restores the complete state produced by [`Self::snapshot_state`].
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let mut io = StateIo::reader(bytes);
        let parsed = (|| -> Result<_, StateError> {
            read_section(&mut io, DEVICE_ID)?;
            let status = io.read_u32()?;
            validate_status(status)?;
            let expected = u64::from(feature_hi::VERSION_1) << 32;
            let features = DeviceFeatures::read_state(&mut io, expected)?;
            let feature_select = io.read_u32()?;
            validate_select(feature_select)?;
            let queue_select = io.read_u32()?;
            validate_select(queue_select)?;
            let interrupt_status = io.read_u32()?;
            validate_interrupt_status(interrupt_status)?;
            let config_generation = io.read_u32()?;
            let inflate = read_queue_state(&mut io, QUEUE_NUM_MAX)?;
            let deflate = read_queue_state(&mut io, QUEUE_NUM_MAX)?;
            let inflate_view = read_split_queue(&mut io, QUEUE_NUM_MAX)?;
            let deflate_view = read_split_queue(&mut io, QUEUE_NUM_MAX)?;
            validate_queue_state(&inflate, &inflate_view)?;
            validate_queue_state(&deflate, &deflate_view)?;
            let completed = io.read_u32()?;
            let count = io.read_u32()? as usize;
            if count > MAX_BALLOONED_PFNS {
                return Err(StateError::LimitExceeded);
            }
            let mut ballooned = BTreeSet::new();
            let mut previous = None;
            for _ in 0..count {
                let pfn = io.read_u32()?;
                if previous.is_some_and(|value| value >= pfn) {
                    return Err(StateError::InvalidValue);
                }
                previous = Some(pfn);
                ballooned.insert(pfn);
            }
            io.ensure_end()?;
            Ok((
                status,
                features,
                feature_select,
                queue_select,
                interrupt_status,
                config_generation,
                inflate,
                deflate,
                inflate_view,
                deflate_view,
                completed,
                ballooned,
            ))
        })();
        let Ok((
            status,
            features,
            feature_select,
            queue_select,
            interrupt_status,
            config_generation,
            inflate,
            deflate,
            inflate_view,
            deflate_view,
            completed,
            ballooned,
        )) = parsed
        else {
            return false;
        };
        self.status = status;
        self.features = features;
        self.feature_select = feature_select;
        self.queue_select = queue_select;
        self.interrupt_status = interrupt_status;
        self.config_generation = config_generation;
        self.inflate = inflate;
        self.deflate = deflate;
        self.inflate_view = inflate_view;
        self.deflate_view = deflate_view;
        self.completed = completed;
        self.ballooned = ballooned;
        true
    }

    /// True if `pfn` is currently held by the balloon.
    pub fn is_ballooned(&self, pfn: u32) -> bool {
        self.ballooned.contains(&pfn)
    }

    /// Number of completed inflate/deflate requests (diagnostics).
    pub const fn completed(&self) -> u32 {
        self.completed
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
            CONFIG_NUM_PAGES => self.ballooned_pages(),
            _ => 0,
        }
    }

    /// Writes a 32-bit transport register.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        match offset {
            reg::DEVICE_FEATURES_SEL | reg::DRIVER_FEATURES_SEL => self.feature_select = value & 1,
            reg::DRIVER_FEATURES => self.features.write_driver_word(self.feature_select, value),
            reg::QUEUE_SEL => {
                if value <= QUEUE_DEFLATE {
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
        if self.queue_select == QUEUE_DEFLATE {
            &self.deflate
        } else {
            &self.inflate
        }
    }

    fn queue_state_mut(&mut self) -> &mut QueueState {
        if self.queue_select == QUEUE_DEFLATE {
            &mut self.deflate
        } else {
            &mut self.inflate
        }
    }

    fn refresh_queue(&mut self) {
        let split = self.queue_state().split().ok();
        if self.queue_select == QUEUE_DEFLATE {
            self.deflate_view = split;
        } else {
            self.inflate_view = split;
        }
    }

    fn write_status(&mut self, value: u32) {
        if value == 0 {
            let ballooned = core::mem::take(&mut self.ballooned);
            let completed = self.completed;
            *self = Self::new();
            self.ballooned = ballooned;
            self.completed = completed;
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
        if notify.is(QUEUE_INFLATE) {
            self.service_queue(true, memory);
        } else if notify.is(QUEUE_DEFLATE) {
            self.service_queue(false, memory);
        }
    }

    /// Serves published inflate (`inflate = true`) or deflate requests.
    pub fn service_queue<M: QueueMemory + ?Sized>(&mut self, inflate: bool, memory: &mut M) -> u32 {
        if !self.ready() {
            return 0;
        }
        let mut queue = if inflate {
            self.inflate_view.take()
        } else {
            self.deflate_view.take()
        };
        let Some(mut queue) = queue.take() else {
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
            let written = self.execute(memory, &chain, inflate);
            if queue.push_used(memory, head, written).is_err() {
                break;
            }
            self.completed = self.completed.wrapping_add(1);
            completed += 1;
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
        }
        if inflate {
            self.inflate_view = Some(queue);
        } else {
            self.deflate_view = Some(queue);
        }
        completed
    }

    fn execute<M: QueueMemory + ?Sized>(
        &mut self,
        memory: &mut M,
        chain: &[super::virtio::Descriptor],
        inflate: bool,
    ) -> u32 {
        let mut total = 0u32;
        let mut changed = false;
        for descriptor in chain {
            if descriptor.writable()
                || descriptor.len % 4 != 0
                || !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len))
            {
                return 0;
            }
            let mut offset = 0u32;
            while offset < descriptor.len {
                let Some(address) = descriptor.addr.checked_add(u64::from(offset)) else {
                    return 0;
                };
                let mut bytes = [0u8; 4];
                if !memory.read_gpa(address, &mut bytes) {
                    return 0;
                }
                let pfn = u32::from_le_bytes(bytes);
                if inflate {
                    if self.ballooned.len() >= MAX_BALLOONED_PFNS && !self.ballooned.contains(&pfn)
                    {
                        break;
                    }
                    if self.ballooned.insert(pfn) {
                        changed = true;
                    }
                } else if self.ballooned.remove(&pfn) {
                    changed = true;
                }
                offset += 4;
                total = total.saturating_add(4);
            }
        }
        if changed {
            self.config_generation = self.config_generation.wrapping_add(1);
            self.interrupt_status |= interrupt::CONFIG;
        }
        total
    }
}

impl Default for VirtioBalloon {
    fn default() -> Self {
        Self::new()
    }
}
