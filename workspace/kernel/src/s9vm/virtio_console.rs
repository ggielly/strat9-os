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

//! s9vm : virtio console device (pure model, MMIO transport).
//!
//! The device exposes the modern virtio-mmio register file (version 2) for a
//! console: two split queues (`0` = receive, `1` = transmit), a small config
//! space (`cols`, `rows`), feature negotiation and device status. Output bytes
//! are collected in [`VirtioConsole::output`] and drained by the kernel (they
//! are written to the kernel log); input bytes are pushed by the kernel with
//! [`VirtioConsole::push_input`] and delivered to the driver's receive
//! buffers.
//!
//! Everything here is transport-agnostic and host-tested: the only external
//! dependency is [`QueueMemory`], the guest-physical accessor of the queue
//! core.

use alloc::{collections::VecDeque, vec::Vec};

use super::state::{read_section, write_section, StateError, StateIo};
use super::virtio::{
    apply_status, read_queue_state, read_split_queue, validate_interrupt_status, validate_queue_state,
    validate_select,
    validate_status, write_queue_state, write_split_queue, DeviceFeatures, QueueBudget,
    QueueMemory, QueueNotify, QueueState, SplitQueue,
};

// ---------------------------------------------------------------------------
// Transport registers (virtio-mmio, version 2).
// ---------------------------------------------------------------------------

/// The four-byte ASCII signature of a virtio-MMIO transport.
pub const MAGIC: u32 = 0x7472_6976;
/// Transport version implemented here.
pub const VERSION: u32 = 2;
/// Device identifier of a console.
pub const DEVICE_ID: u32 = 3;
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
    /// Start of the device-specific configuration space.
    pub const CONFIG: u32 = 0x100;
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

/// Feature bits (low word).
pub mod feature_lo {
    /// The device reports `cols`/`rows` in its config space.
    pub const CONSOLE_SIZE: u32 = 1;
}

/// Feature bits (high word).
pub mod feature_hi {
    /// Modern (version 1) virtio interface.
    pub const VERSION_1: u32 = 1;
}

/// Receive queue index.
pub const QUEUE_RX: u32 = 0;
/// Transmit queue index.
pub const QUEUE_TX: u32 = 1;
/// Console width reported in the config space.
pub const COLS: u16 = 80;
/// Console height reported in the config space.
pub const ROWS: u16 = 25;
/// Maximum number of bytes processed by one queue notification.
pub const BUDGET: usize = 4096;
/// Maximum number of input bytes buffered for the driver.
pub const INPUT_CAPACITY: usize = 64 * 1024;
/// Maximum number of output bytes buffered for the kernel.
pub const OUTPUT_CAPACITY: usize = 64 * 1024;

/// virtio console device.
#[derive(Debug)]
pub struct VirtioConsole {
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    config_generation: u32,
    rx: QueueState,
    tx: QueueState,
    rx_queue: Option<SplitQueue>,
    tx_queue: Option<SplitQueue>,
    input: VecDeque<u8>,
    output: Vec<u8>,
}

impl VirtioConsole {
    /// Creates a device with no driver attached.
    pub fn new() -> Self {
        Self {
            status: 0,
            features: DeviceFeatures::new(
                u64::from(feature_lo::CONSOLE_SIZE) | (u64::from(feature_hi::VERSION_1) << 32),
            ),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            config_generation: 0,
            rx: QueueState::default(),
            tx: QueueState::default(),
            rx_queue: None,
            tx_queue: None,
            input: VecDeque::new(),
            output: Vec::new(),
        }
    }

    /// Device status register.
    pub const fn status(&self) -> u32 {
        self.status
    }

    /// Driver feature bits requested so far (raw mask).
    pub const fn driver_features(&self) -> u64 {
        self.features.driver()
    }

    /// Feature mask committed when the driver accepted `FEATURES_OK`.
    pub const fn negotiated_features(&self) -> u64 {
        self.features.negotiated()
    }

    /// True once `FEATURES_OK` was accepted and the device is not failed.
    pub const fn features_ok(&self) -> bool {
        self.status & status::FEATURES_OK != 0 && self.status & status::FAILED == 0
    }

    /// True if `VIRTIO_CONSOLE_F_SIZE` was negotiated, i.e. the driver may
    /// read `cols`/`rows` from the config space.
    pub const fn console_size_negotiated(&self) -> bool {
        self.features.negotiated() & (feature_lo::CONSOLE_SIZE as u64) != 0
    }

    /// Console width exposed in the config space.
    pub const fn cols(&self) -> u16 {
        COLS
    }

    /// Console height exposed in the config space.
    pub const fn rows(&self) -> u16 {
        ROWS
    }

    /// Interrupt status register.
    pub const fn interrupt_status(&self) -> u32 {
        self.interrupt_status
    }

    /// True once the driver set `DRIVER_OK` on a non-failed device.
    pub const fn ready(&self) -> bool {
        self.status & status::DRIVER_OK != 0 && self.status & status::FAILED == 0
    }

    /// Bytes produced by the transmit queue and not yet drained.
    pub fn output(&self) -> &[u8] {
        &self.output
    }

    /// Takes the pending output bytes.
    pub fn drain_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.output)
    }

    /// Queues input bytes for the receive queue.
    pub fn push_input(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.input.len() >= INPUT_CAPACITY || self.input.try_reserve(1).is_err() {
                break;
            }
            self.input.push_back(*byte);
        }
        // Input arrival is not a configuration change. USED_RING is raised
        // only after a receive buffer is actually completed.
    }

    /// Serialises the complete transport and buffers for snapshot/migration.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut io = StateIo::writer(128 + self.output.len() + self.input.len());
        let encoded = (|| -> Result<(), StateError> {
            write_section(&mut io, DEVICE_ID)?;
            io.write_u32(self.status)?;
            self.features.write_state(&mut io)?;
            io.write_u32(self.feature_select)?;
            io.write_u32(self.queue_select)?;
            io.write_u32(self.interrupt_status)?;
            io.write_u32(self.config_generation)?;
            write_queue_state(&mut io, &self.rx)?;
            write_queue_state(&mut io, &self.tx)?;
            write_split_queue(&mut io, &self.rx_queue)?;
            write_split_queue(&mut io, &self.tx_queue)?;
            io.write_blob(&self.output, OUTPUT_CAPACITY)?;
            let (first, second) = self.input.as_slices();
            let input_len = first.len() + second.len();
            if input_len > INPUT_CAPACITY {
                return Err(StateError::LimitExceeded);
            }
            io.write_u32(input_len as u32)?;
            io.write_blob(first, INPUT_CAPACITY)?;
            io.write_blob(second, INPUT_CAPACITY)?;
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
            let expected = u64::from(feature_lo::CONSOLE_SIZE)
                | (u64::from(feature_hi::VERSION_1) << 32);
            let features = DeviceFeatures::read_state(&mut io, expected)?;
            let feature_select = io.read_u32()?;
            validate_select(feature_select)?;
            let queue_select = io.read_u32()?;
            validate_select(queue_select)?;
            let interrupt_status = io.read_u32()?;
            validate_interrupt_status(interrupt_status)?;
            let config_generation = io.read_u32()?;
            let rx = read_queue_state(&mut io, QUEUE_NUM_MAX)?;
            let tx = read_queue_state(&mut io, QUEUE_NUM_MAX)?;
            let rx_queue = read_split_queue(&mut io, QUEUE_NUM_MAX)?;
            let tx_queue = read_split_queue(&mut io, QUEUE_NUM_MAX)?;
            validate_queue_state(&rx, &rx_queue)?;
            validate_queue_state(&tx, &tx_queue)?;
            let output = io.read_blob(OUTPUT_CAPACITY)?.to_vec();
            let total = io.read_u32()? as usize;
            let first = io.read_blob(INPUT_CAPACITY)?;
            let second = io.read_blob(INPUT_CAPACITY)?;
            if first.len().checked_add(second.len()) != Some(total) || total > INPUT_CAPACITY {
                return Err(StateError::InvalidValue);
            }
            io.ensure_end()?;
            Ok((
                status,
                features,
                feature_select,
                queue_select,
                interrupt_status,
                config_generation,
                rx,
                tx,
                rx_queue,
                tx_queue,
                output,
                first,
                second,
            ))
        })();
        let Ok((
            status,
            features,
            feature_select,
            queue_select,
            interrupt_status,
            config_generation,
            rx,
            tx,
            rx_queue,
            tx_queue,
            output,
            first,
            second,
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
        self.rx = rx;
        self.tx = tx;
        self.rx_queue = rx_queue;
        self.tx_queue = tx_queue;
        self.output = output;
        self.input.clear();
        self.input.extend(first.iter().copied());
        self.input.extend(second.iter().copied());
        true
    }

    /// Number of input bytes waiting for the driver.
    pub fn pending_input(&self) -> usize {
        self.input.len()
    }

    /// True if the receive queue is programmed and enabled.
    pub const fn rx_ready(&self) -> bool {
        self.rx_queue.is_some()
    }

    /// True if the transmit queue is programmed and enabled.
    pub const fn tx_ready(&self) -> bool {
        self.tx_queue.is_some()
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
            // Config space: `cols` then `rows`, 16 bits each.
            reg::CONFIG => u32::from(COLS) | (u32::from(ROWS) << 16),
            _ => 0,
        }
    }

    /// Writes a 32-bit transport register.
    ///
    /// Writes that need queue processing (`QUEUE_NOTIFY`, `STATUS`) go through
    /// `memory`, the guest-physical accessor of the queue core.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        match offset {
            reg::DEVICE_FEATURES_SEL | reg::DRIVER_FEATURES_SEL => self.feature_select = value & 1,
            reg::DRIVER_FEATURES => self.features.write_driver_word(self.feature_select, value),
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
            _ => {}
        }
    }

    /// Handles a device-status write.
    fn write_status<M: QueueMemory + ?Sized>(&mut self, value: u32, memory: &mut M) {
        if value == 0 {
            // Device reset: the driver must reprogram the queues. Bytes the
            // guest already transmitted are kept on the host side (the kernel
            // has not read them yet) and so is the input the kernel queued
            // before the reset: they belong to the host, not to the transport.
            let input = core::mem::take(&mut self.input);
            let output = core::mem::take(&mut self.output);
            *self = Self::new();
            self.input = input;
            self.output = output;
            return;
        }
        let next = apply_status(self.status, value, &mut self.features);
        self.status = next;
        if next & status::FAILED != 0 {
            return;
        }
        if value & status::DRIVER_OK != 0 {
            // Deliver input the kernel queued before the driver was ready.
            self.service_rx(memory);
        }
    }

    /// Rebuilds the split-queue views after a queue register changed.
    fn refresh_queue(&mut self) {
        let split = self.queue_state().split().ok();
        if self.queue_select == QUEUE_TX {
            self.tx_queue = split;
        } else {
            self.rx_queue = split;
        }
    }

    /// State of the queue selected by `QUEUE_SEL`.
    const fn queue_state(&self) -> &QueueState {
        if self.queue_select == QUEUE_TX {
            &self.tx
        } else {
            &self.rx
        }
    }

    /// Mutable state of the queue selected by `QUEUE_SEL`.
    fn queue_state_mut(&mut self) -> &mut QueueState {
        if self.queue_select == QUEUE_TX {
            &mut self.tx
        } else {
            &mut self.rx
        }
    }

    /// Processes a `QUEUE_NOTIFY` write.
    fn notify<M: QueueMemory + ?Sized>(&mut self, queue: u32, memory: &mut M) {
        if !self.ready() {
            return;
        }
        let Ok(notify) = QueueNotify::new(queue, 2) else {
            return;
        };
        match notify.index() {
            QUEUE_RX => {
                self.service_rx(memory);
            }
            QUEUE_TX => {
                self.service_tx(memory);
            }
            _ => {}
        }
    }

    /// Moves pending input bytes into the driver's receive buffers.
    ///
    /// Returns the number of bytes handed to the driver.
    pub fn service_rx<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() || self.input.is_empty() {
            return 0;
        }
        let Some(mut queue) = self.rx_queue else {
            return 0;
        };
        let mut total = 0usize;
        let mut budget = QueueBudget::new();
        while !self.input.is_empty() && total < BUDGET {
            let Ok(Some(head)) = queue.pop_available(memory) else {
                break;
            };
            let chain = match queue.chain_budgeted(memory, head, &mut budget) {
                Ok(chain) => chain,
                Err(_) => {
                    // The head left the available ring when it was popped: it
                    // must come back through the used ring, even malformed,
                    // or the driver waits for a completion that never comes.
                    let _ = queue.push_used(memory, head, 0);
                    break;
                }
            };
            let mut capacity = 0usize;
            let mut valid = true;
            for descriptor in &chain {
                if !descriptor.writable() {
                    continue;
                }
                if !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len)) {
                    valid = false;
                    break;
                }
                let Some(sum) = capacity.checked_add(descriptor.len as usize) else {
                    valid = false;
                    break;
                };
                capacity = sum;
            }
            if !valid {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            if capacity == 0 {
                if queue.push_used(memory, head, 0).is_err() {
                    break;
                }
                if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                    self.interrupt_status |= interrupt::USED_RING;
                }
                continue;
            }
            let count = core::cmp::min(capacity, self.input.len()).min(BUDGET - total);
            let mut buffer = Vec::new();
            if buffer.try_reserve(count).is_err() {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            buffer.extend(self.input.iter().take(count).copied());
            let mut written = 0u32;
            let mut copied = 0usize;
            for descriptor in &chain {
                if copied == count {
                    break;
                }
                if !descriptor.writable() {
                    continue;
                }
                let chunk = core::cmp::min(descriptor.len as usize, count - copied);
                if !memory.write_gpa(descriptor.addr, &buffer[copied..copied + chunk]) {
                    valid = false;
                    break;
                }
                copied += chunk;
                let Some(value) = written.checked_add(chunk as u32) else {
                    valid = false;
                    break;
                };
                written = value;
            }
            if !valid || copied != count {
                // Report the bytes that did land so the descriptor returns to
                // the driver instead of being lost between the two rings.
                let _ = queue.push_used(memory, head, written);
                break;
            }
            if queue.push_used(memory, head, written).is_err() {
                break;
            }
            self.input.drain(..count);
            total += count;
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
        }
        self.rx_queue = Some(queue);
        total
    }

    /// Collects the bytes the driver wrote into the transmit queue.
    ///
    /// Returns the number of bytes appended to [`Self::output`].
    pub fn service_tx<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() || self.output.len() >= OUTPUT_CAPACITY {
            return 0;
        }
        let Some(mut queue) = self.tx_queue else {
            return 0;
        };
        let mut total = 0usize;
        let mut budget = QueueBudget::new();
        while total < BUDGET && self.output.len() < OUTPUT_CAPACITY {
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
            let mut length = 0usize;
            let mut valid = true;
            for descriptor in &chain {
                if descriptor.writable()
                    || !memory.gpa_range_valid(descriptor.addr, u64::from(descriptor.len))
                {
                    valid = false;
                    break;
                }
                let Some(sum) = length.checked_add(descriptor.len as usize) else {
                    valid = false;
                    break;
                };
                length = sum;
            }
            if !valid
                || length > BUDGET - total
                || length > OUTPUT_CAPACITY - self.output.len()
                || self.output.try_reserve(length).is_err()
            {
                // The head was already popped: return it through the used
                // ring instead of losing it.
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            let mut buffer = Vec::new();
            if buffer.try_reserve(length).is_err() {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            buffer.resize(length, 0);
            let mut copied = 0usize;
            for descriptor in &chain {
                if copied == length {
                    break;
                }
                let count = core::cmp::min(descriptor.len as usize, length - copied);
                if !memory.read_gpa(descriptor.addr, &mut buffer[copied..copied + count]) {
                    valid = false;
                    break;
                }
                copied += count;
            }
            if !valid || copied != length {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            if queue.push_used(memory, head, length as u32).is_err() {
                break;
            }
            self.output.extend_from_slice(&buffer);
            total += length;
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
        }
        self.tx_queue = Some(queue);
        total
    }
}

impl Default for VirtioConsole {
    fn default() -> Self {
        Self::new()
    }
}
