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

//! s9vm : virtio entropy device (pure model, MMIO transport).
//!
//! A single request queue (queue `0`): the driver publishes a chain of
//! device-writable buffers, notifies the queue, and the device fills the
//! buffers with pseudo-random bytes before returning the chain in the used
//! ring with the number of bytes written.
//!
//! The model is pure and allocation-free while serving a request: it keeps a
//! small xorshift state in the device. The kernel mixes host entropy into the
//! state when it creates a world so every world starts from a different seed.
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
/// Device identifier of an entropy device.
pub const DEVICE_ID: u32 = 4;
/// Transport vendor identifier (strat9).
pub const VENDOR_ID: u32 = 0x5354;
/// Maximum queue size supported by the transport.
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

/// Request queue index.
pub const QUEUE_REQUEST: u32 = 0;

/// virtio entropy device.
#[derive(Debug)]
pub struct VirtioRng {
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    config_generation: u32,
    queue: QueueState,
    queue_view: Option<SplitQueue>,
    state: u64,
    completed: u32,
    bytes_generated: u64,
}

impl VirtioRng {
    /// Creates a device with a fixed non-zero PRNG seed.
    pub fn new() -> Self {
        Self {
            status: 0,
            features: DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            config_generation: 0,
            queue: QueueState::default(),
            queue_view: None,
            state: 0x9E37_79B9_7F4A_7C15,
            completed: 0,
            bytes_generated: 0,
        }
    }

    /// Mixes a host-provided seed into the generator state.
    pub fn mix_seed(&mut self, seed: u64) {
        self.state ^= seed;
        if self.state == 0 {
            self.state = 0x9E37_79B9_7F4A_7C15;
        }
    }

    /// Serialises the complete transport and generator state.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut io = StateIo::writer(128);
        let encoded = (|| -> Result<(), StateError> {
            write_section(&mut io, DEVICE_ID)?;
            io.write_u32(self.status)?;
            self.features.write_state(&mut io)?;
            io.write_u32(self.feature_select)?;
            io.write_u32(self.queue_select)?;
            io.write_u32(self.interrupt_status)?;
            io.write_u32(self.config_generation)?;
            write_queue_state(&mut io, &self.queue)?;
            write_split_queue(&mut io, &self.queue_view)?;
            io.write_u64(self.state)?;
            io.write_u32(self.completed)?;
            io.write_u64(self.bytes_generated)?;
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
            let queue = read_queue_state(&mut io, QUEUE_NUM_MAX)?;
            let queue_view = read_split_queue(&mut io, QUEUE_NUM_MAX)?;
            validate_queue_state(&queue, &queue_view)?;
            let state = io.read_u64()?;
            if state == 0 {
                return Err(StateError::InvalidValue);
            }
            let completed = io.read_u32()?;
            let bytes_generated = io.read_u64()?;
            io.ensure_end()?;
            Ok((
                status,
                features,
                feature_select,
                queue_select,
                interrupt_status,
                config_generation,
                queue,
                queue_view,
                state,
                completed,
                bytes_generated,
            ))
        })();
        let Ok((
            status,
            features,
            feature_select,
            queue_select,
            interrupt_status,
            config_generation,
            queue,
            queue_view,
            state,
            completed,
            bytes_generated,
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
        self.queue = queue;
        self.queue_view = queue_view;
        self.state = state;
        self.completed = completed;
        self.bytes_generated = bytes_generated;
        true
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

    /// True if the request queue is programmed and enabled.
    pub const fn queue_ready(&self) -> bool {
        self.queue_view.is_some()
    }

    /// Number of completed requests (diagnostics).
    pub const fn completed(&self) -> u32 {
        self.completed
    }

    /// Total number of random bytes written to guests.
    pub const fn bytes_generated(&self) -> u64 {
        self.bytes_generated
    }

    /// Driver feature bits requested so far.
    pub const fn driver_features(&self) -> u64 {
        self.features.driver()
    }

    /// Reads a 32-bit transport register.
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
            reg::QUEUE_NUM => u32::from(self.queue.num),
            reg::QUEUE_READY => u32::from(self.queue.ready),
            reg::INTERRUPT_STATUS => self.interrupt_status,
            reg::STATUS => self.status,
            reg::QUEUE_DESC_LOW => self.queue.desc as u32,
            reg::QUEUE_DESC_HIGH => (self.queue.desc >> 32) as u32,
            reg::QUEUE_AVAIL_LOW => self.queue.avail as u32,
            reg::QUEUE_AVAIL_HIGH => (self.queue.avail >> 32) as u32,
            reg::QUEUE_USED_LOW => self.queue.used as u32,
            reg::QUEUE_USED_HIGH => (self.queue.used >> 32) as u32,
            reg::CONFIG_GENERATION => self.config_generation,
            _ => 0,
        }
    }

    /// Writes a 32-bit transport register.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        match offset {
            reg::DEVICE_FEATURES_SEL | reg::DRIVER_FEATURES_SEL => self.feature_select = value & 1,
            reg::DRIVER_FEATURES => self.features.write_driver_word(self.feature_select, value),
            reg::QUEUE_SEL => self.queue_select = value & 1,
            reg::QUEUE_NUM => {
                let num = value as u16;
                if num <= QUEUE_NUM_MAX && self.queue.set_num(num).is_ok() {
                    self.refresh_queue();
                } else {
                    self.status |= status::FAILED;
                }
            }
            reg::QUEUE_READY => {
                self.queue.ready = value & 1 != 0;
                self.refresh_queue();
            }
            reg::QUEUE_DESC_LOW => {
                self.queue.desc = (self.queue.desc & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_DESC_HIGH => {
                self.queue.desc = (self.queue.desc & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_AVAIL_LOW => {
                self.queue.avail = (self.queue.avail & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_AVAIL_HIGH => {
                self.queue.avail = (self.queue.avail & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_USED_LOW => {
                self.queue.used = (self.queue.used & !0xFFFF_FFFF) | u64::from(value);
            }
            reg::QUEUE_USED_HIGH => {
                self.queue.used = (self.queue.used & 0xFFFF_FFFF) | (u64::from(value) << 32);
            }
            reg::QUEUE_NOTIFY => self.notify(value, memory),
            reg::INTERRUPT_ACK => self.interrupt_status &= !value,
            reg::STATUS => self.write_status(value),
            _ => {}
        }
    }

    fn write_status(&mut self, value: u32) {
        if value == 0 {
            let state = self.state;
            self.status = 0;
            self.features = DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32);
            self.feature_select = 0;
            self.queue_select = 0;
            self.interrupt_status = 0;
            self.config_generation = 0;
            self.queue = QueueState::default();
            self.queue_view = None;
            self.state = state;
            return;
        }
        self.status = apply_status(self.status, value, &mut self.features);
    }

    fn refresh_queue(&mut self) {
        self.queue_view = self.queue.split().ok();
    }

    fn notify<M: QueueMemory + ?Sized>(&mut self, queue: u32, memory: &mut M) {
        if !self.ready() {
            return;
        }
        let Ok(notify) = QueueNotify::new(queue, 1) else {
            return;
        };
        if notify.is(QUEUE_REQUEST) {
            self.service_requests(memory);
        }
    }

    /// Fills the published buffers with generated bytes.
    ///
    /// Returns the number of requests completed.
    pub fn service_requests<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> u32 {
        if !self.ready() {
            return 0;
        }
        let Some(mut queue) = self.queue_view else {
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
            let written = self.execute(memory, &chain);
            if queue.push_used(memory, head, written).is_err() {
                break;
            }
            self.completed = self.completed.wrapping_add(1);
            completed += 1;
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
        }
        self.queue_view = Some(queue);
        completed
    }

    fn execute<M: QueueMemory + ?Sized>(
        &mut self,
        memory: &mut M,
        chain: &[super::virtio::Descriptor],
    ) -> u32 {
        let mut total = 0u32;
        for descriptor in chain {
            if !descriptor.writable()
                || !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len))
            {
                return 0;
            }
            let Some(next_total) = total.checked_add(descriptor.len) else {
                return 0;
            };
            let mut offset = 0usize;
            let length = descriptor.len as usize;
            let mut chunk = [0u8; 64];
            while offset < length {
                let count = core::cmp::min(length - offset, chunk.len());
                for byte in &mut chunk[..count] {
                    *byte = self.next_byte();
                }
                let Some(address) = descriptor.addr.checked_add(offset as u64) else {
                    return 0;
                };
                if !memory.write_gpa(address, &chunk[..count]) {
                    return 0;
                }
                offset += count;
            }
            total = next_total;
        }
        self.bytes_generated = self.bytes_generated.saturating_add(u64::from(total));
        total
    }

    fn next_byte(&mut self) -> u8 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        (x >> 24) as u8
    }
}

impl Default for VirtioRng {
    fn default() -> Self {
        Self::new()
    }
}
