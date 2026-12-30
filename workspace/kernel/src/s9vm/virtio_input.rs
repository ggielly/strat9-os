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

//! s9vm : virtio-input device model (virtio-mmio v2 transport).
//!
//! Scope: phase 4 targets Linux guests using virtio-input for keyboard, mouse
//! and absolute pointer (tablet). x86 16/32-bit BIOS guests use the PS/2
//! models (`keyboard.rs`, `mouse.rs`); Windows/UEFI/OVMF remain out of scope.
//!
//! Three constructors build the standard device personalities:
//! [`VirtioInput::new_keyboard`], [`VirtioInput::new_mouse`] and
//! [`VirtioInput::new_tablet`]. Each exposes the virtio-input configuration
//! space (name, ids, properties, `EV_BITS` per event type and `ABS_INFO` for
//! the tablet axes) and two split queues: `eventq` (0), whose device-writable
//! buffers receive 8-byte `virtio_input_event` records, and `statusq` (1),
//! whose buffers are completed empty.
//!
//! Host events are queued with [`VirtioInput::push_event`] in a bounded
//! queue (oldest event dropped when full) and delivered to the driver's
//! buffers on `QUEUE_NOTIFY` for queue 0.

use alloc::{collections::VecDeque, vec::Vec};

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
/// Device identifier of a virtio-input device.
pub const DEVICE_ID: u32 = 18;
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
    /// Start of the device-specific configuration space (136 bytes).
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

/// Feature bits (high word).
pub mod feature_hi {
    /// Modern (version 1) virtio interface.
    pub const VERSION_1: u32 = 1;
}

/// Event queue index (device → driver input events).
pub const QUEUE_EVENT: u32 = 0;
/// Status queue index (completed empty in this model).
pub const QUEUE_STATUS: u32 = 1;

/// virtio-input configuration space size in bytes.
pub const CONFIG_SIZE: u32 = 136;
/// Offset of the configuration data union inside the config space.
pub const CONFIG_DATA_OFFSET: u32 = 8;
/// Size of the configuration data union (bitmaps/strings).
pub const CONFIG_BITMAP_BYTES: usize = 128;
/// Capacity of the pending event queue.
pub const EVENT_CAPACITY: usize = 64;
/// Maximum events delivered by one queue notification.
pub const MAX_EVENTS_PER_NOTIFY: usize = 64;

/// `virtio_input_config.select` values.
pub mod cfg {
    pub const UNSET: u8 = 0x00;
    pub const ID_NAME: u8 = 0x01;
    pub const ID_SERIAL: u8 = 0x02;
    pub const ID_DEVIDS: u8 = 0x03;
    pub const PROP_BITS: u8 = 0x10;
    pub const EV_BITS: u8 = 0x11;
    pub const ABS_INFO: u8 = 0x12;
}

/// Input property bits (`PROP_BITS`).
pub mod prop {
    /// Device is a pointer.
    pub const POINTER: u8 = 0;
    /// Device is a direct (absolute) pointer.
    pub const DIRECT: u8 = 1;
}

/// Linux input bus identifiers.
pub mod bus {
    pub const USB: u16 = 0x03;
    pub const VIRTUAL: u16 = 0x06;
    pub const I8042: u16 = 0x11;
}

/// Event type codes (Linux input ABI).
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;

/// Relative axes.
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const REL_WHEEL: u16 = 8;

/// Absolute axes.
pub const ABS_X: u16 = 0;
pub const ABS_Y: u16 = 1;
/// Maximum absolute coordinate reported in `ABS_INFO`.
pub const ABS_MAX: u32 = 32767;

/// Mouse/tablet button codes.
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_TOUCH: u16 = 0x14a;

/// Linux `KEY_*` codes commonly used by console guests.
pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_KPASTERISK: u16 = 55;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_NUMLOCK: u16 = 69;
pub const KEY_SCROLLLOCK: u16 = 70;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_COMPOSE: u16 = 127;

/// Linux input device identifiers (`ID_DEVIDS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

/// One 8-byte `virtio_input_event` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VirtioInputEvent {
    /// Event type (`EV_KEY`, `EV_ABS`, ...); the ABI calls it `type`.
    pub kind: u16,
    /// Event code (key/button/axis number).
    pub code: u16,
    /// Event value (two's-complement 32-bit).
    pub value: u32,
}

impl VirtioInputEvent {
    /// Encodes the event into its 8-byte little-endian wire form.
    pub fn encode(self) -> [u8; 8] {
        let mut bytes = [0u8; 8];
        bytes[0..2].copy_from_slice(&self.kind.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.code.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.value.to_le_bytes());
        bytes
    }

    /// Decodes an 8-byte little-endian wire event.
    pub fn decode(bytes: [u8; 8]) -> Self {
        Self {
            kind: u16::from_le_bytes([bytes[0], bytes[1]]),
            code: u16::from_le_bytes([bytes[2], bytes[3]]),
            value: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

/// virtio-input device model.
#[derive(Debug)]
pub struct VirtioInput {
    name: &'static str,
    serial: &'static str,
    ids: InputId,
    prop_bits: u8,
    key_bits: [u8; CONFIG_BITMAP_BYTES],
    rel_bits: [u8; CONFIG_BITMAP_BYTES],
    abs_bits: [u8; CONFIG_BITMAP_BYTES],
    select: u8,
    subsel: u8,
    status: u32,
    features: DeviceFeatures,
    feature_select: u32,
    queue_select: u32,
    interrupt_status: u32,
    eventq: QueueState,
    statusq: QueueState,
    event_queue: Option<SplitQueue>,
    status_queue: Option<SplitQueue>,
    events: VecDeque<VirtioInputEvent>,
    dropped_events: u64,
    delivered_events: u64,
}

const KEYBOARD_KEYS: &[u16] = &[
    KEY_ESC, KEY_1, KEY_2, KEY_3, KEY_4, KEY_5, KEY_6, KEY_7, KEY_8, KEY_9, KEY_0, KEY_MINUS,
    KEY_EQUAL, KEY_BACKSPACE, KEY_TAB, KEY_Q, KEY_W, KEY_E, KEY_R, KEY_T, KEY_Y, KEY_U, KEY_I,
    KEY_O, KEY_P, KEY_LEFTBRACE, KEY_RIGHTBRACE, KEY_ENTER, KEY_LEFTCTRL, KEY_A, KEY_S, KEY_D,
    KEY_F, KEY_G, KEY_H, KEY_J, KEY_K, KEY_L, KEY_SEMICOLON, KEY_APOSTROPHE, KEY_GRAVE,
    KEY_LEFTSHIFT, KEY_BACKSLASH, KEY_Z, KEY_X, KEY_C, KEY_V, KEY_B, KEY_N, KEY_M, KEY_COMMA,
    KEY_DOT, KEY_SLASH, KEY_RIGHTSHIFT, KEY_KPASTERISK, KEY_LEFTALT, KEY_SPACE, KEY_CAPSLOCK,
    KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5, KEY_F6, KEY_F7, KEY_F8, KEY_F9, KEY_F10, KEY_NUMLOCK,
    KEY_SCROLLLOCK, KEY_F11, KEY_F12, KEY_RIGHTCTRL, KEY_RIGHTALT, KEY_HOME, KEY_UP, KEY_PAGEUP,
    KEY_LEFT, KEY_RIGHT, KEY_END, KEY_DOWN, KEY_PAGEDOWN, KEY_INSERT, KEY_DELETE, KEY_LEFTMETA,
    KEY_RIGHTMETA, KEY_COMPOSE,
];

const MOUSE_KEYS: &[u16] = &[BTN_LEFT, BTN_RIGHT, BTN_MIDDLE];
const TABLET_KEYS: &[u16] = &[BTN_LEFT, BTN_TOUCH];
const MOUSE_REL: &[u16] = &[REL_X, REL_Y, REL_WHEEL];
const TABLET_ABS: &[u16] = &[ABS_X, ABS_Y];

impl VirtioInput {
    fn build(
        name: &'static str,
        serial: &'static str,
        ids: InputId,
        prop_bits: u8,
        keys: &[u16],
        rel: &[u16],
        abs: &[u16],
    ) -> Self {
        let mut key_bits = [0u8; CONFIG_BITMAP_BYTES];
        let mut rel_bits = [0u8; CONFIG_BITMAP_BYTES];
        let mut abs_bits = [0u8; CONFIG_BITMAP_BYTES];
        set_bits(&mut key_bits, keys);
        set_bits(&mut rel_bits, rel);
        set_bits(&mut abs_bits, abs);
        Self {
            name,
            serial,
            ids,
            prop_bits,
            key_bits,
            rel_bits,
            abs_bits,
            select: 0,
            subsel: 0,
            status: 0,
            features: DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32),
            feature_select: 0,
            queue_select: 0,
            interrupt_status: 0,
            eventq: QueueState::default(),
            statusq: QueueState::default(),
            event_queue: None,
            status_queue: None,
            events: VecDeque::new(),
            dropped_events: 0,
            delivered_events: 0,
        }
    }

    /// Creates a keyboard personality (`EV_KEY` with the console key set).
    pub fn new_keyboard() -> Self {
        Self::build(
            "s9vm keyboard",
            "",
            InputId {
                bustype: bus::I8042,
                vendor: VENDOR_ID as u16,
                product: 0x0001,
                version: 1,
            },
            0,
            KEYBOARD_KEYS,
            &[],
            &[],
        )
    }

    /// Creates a relative mouse personality (`EV_KEY` buttons, `EV_REL` axes).
    pub fn new_mouse() -> Self {
        Self::build(
            "s9vm mouse",
            "",
            InputId {
                bustype: bus::VIRTUAL,
                vendor: VENDOR_ID as u16,
                product: 0x0003,
                version: 1,
            },
            1 << prop::POINTER,
            MOUSE_KEYS,
            MOUSE_REL,
            &[],
        )
    }

    /// Creates an absolute pointer (tablet) personality with `INPUT_PROP_DIRECT`.
    pub fn new_tablet() -> Self {
        Self::build(
            "s9vm tablet",
            "",
            InputId {
                bustype: bus::VIRTUAL,
                vendor: VENDOR_ID as u16,
                product: 0x0002,
                version: 1,
            },
            1 << prop::DIRECT,
            TABLET_KEYS,
            &[],
            TABLET_ABS,
        )
    }

    /// Device name reported through `ID_NAME`.
    pub const fn name(&self) -> &'static str {
        self.name
    }

    /// Device identifiers reported through `ID_DEVIDS`.
    pub const fn input_id(&self) -> InputId {
        self.ids
    }

    /// Input property bitmap byte.
    pub const fn prop_bits(&self) -> u8 {
        self.prop_bits
    }

    /// Device status register.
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

    /// True if the event queue is programmed and ready.
    pub const fn event_queue_ready(&self) -> bool {
        self.event_queue.is_some()
    }

    /// True if the status queue is programmed and ready.
    pub const fn status_queue_ready(&self) -> bool {
        self.status_queue.is_some()
    }

    /// Number of events waiting for the driver.
    pub fn pending_events(&self) -> usize {
        self.events.len()
    }

    /// Total events dropped because the queue was full.
    pub const fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Total events handed to the driver.
    pub const fn delivered_events(&self) -> u64 {
        self.delivered_events
    }

    /// Queues one input event; drops the oldest event when full.
    pub fn push_event(&mut self, kind: u16, code: u16, value: i32) {
        self.push_raw(VirtioInputEvent {
            kind,
            code,
            value: value as u32,
        });
    }

    /// Queues one pre-built input event; drops the oldest event when full.
    pub fn push_raw(&mut self, event: VirtioInputEvent) {
        if self.events.len() >= EVENT_CAPACITY {
            self.events.pop_front();
            self.dropped_events = self.dropped_events.wrapping_add(1);
        }
        self.events.push_back(event);
    }

    /// Builds the 128-byte configuration data union and its `size` field.
    fn config_data(&self) -> ([u8; CONFIG_BITMAP_BYTES], u8) {
        let mut data = [0u8; CONFIG_BITMAP_BYTES];
        let mut size = 0u8;
        match self.select {
            cfg::ID_NAME => {
                let bytes = self.name.as_bytes();
                let count = core::cmp::min(bytes.len(), data.len());
                data[..count].copy_from_slice(&bytes[..count]);
                size = count as u8;
            }
            cfg::ID_SERIAL => {
                let bytes = self.serial.as_bytes();
                let count = core::cmp::min(bytes.len(), data.len());
                data[..count].copy_from_slice(&bytes[..count]);
                size = count as u8;
            }
            cfg::ID_DEVIDS => {
                let values = [
                    self.ids.bustype,
                    self.ids.vendor,
                    self.ids.product,
                    self.ids.version,
                ];
                for (i, value) in values.iter().enumerate() {
                    data[i * 2..i * 2 + 2].copy_from_slice(&value.to_le_bytes());
                }
                size = 8;
            }
            cfg::PROP_BITS => {
                data[0] = self.prop_bits;
                size = 1;
            }
            cfg::EV_BITS => match self.subsel as u16 {
                EV_KEY if any_bits(&self.key_bits) => {
                    data = self.key_bits;
                    size = CONFIG_BITMAP_BYTES as u8;
                }
                EV_REL if any_bits(&self.rel_bits) => {
                    data = self.rel_bits;
                    size = CONFIG_BITMAP_BYTES as u8;
                }
                EV_ABS if any_bits(&self.abs_bits) => {
                    data = self.abs_bits;
                    size = CONFIG_BITMAP_BYTES as u8;
                }
                _ => {}
            },
            cfg::ABS_INFO => {
                let axis = self.subsel as u16;
                if (axis == ABS_X || axis == ABS_Y) && bit_is_set(&self.abs_bits, axis) {
                    data[0..4].copy_from_slice(&0u32.to_le_bytes());
                    data[4..8].copy_from_slice(&ABS_MAX.to_le_bytes());
                    // fuzz, flat and resolution stay zero.
                    size = 20;
                }
            }
            _ => {}
        }
        (data, size)
    }

    /// Reads one byte of the virtio-input configuration space.
    pub fn config_byte(&self, index: u32) -> u8 {
        if index >= CONFIG_SIZE {
            return 0;
        }
        match index {
            0 => self.select,
            1 => self.subsel,
            2 => self.config_data().1,
            3..=7 => 0,
            _ => {
                let data = self.config_data().0;
                data[(index - CONFIG_DATA_OFFSET) as usize]
            }
        }
    }

    /// Reads a 32-bit little-endian word from the configuration space.
    fn config_word(&self, offset: u32) -> Option<u32> {
        if offset < reg::CONFIG || offset >= reg::CONFIG + CONFIG_SIZE {
            return None;
        }
        let base = offset - reg::CONFIG;
        let mut bytes = [0u8; 4];
        for (i, byte) in bytes.iter_mut().enumerate() {
            *byte = self.config_byte(base + i as u32);
        }
        Some(u32::from_le_bytes(bytes))
    }

    /// Reads a 32-bit transport register (or config word).
    pub fn read(&self, offset: u32) -> u32 {
        if let Some(word) = self.config_word(offset) {
            return word;
        }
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
            reg::CONFIG_GENERATION => 0,
            _ => 0,
        }
    }

    /// Writes a transport register or a byte of the config selectors.
    ///
    /// Writes at [`reg::CONFIG`] set `select`, and writes at
    /// [`reg::CONFIG`] + 1 set `subsel`; the low 8 bits are used.
    pub fn write<M: QueueMemory + ?Sized>(&mut self, offset: u32, value: u32, memory: &mut M) {
        if offset == reg::CONFIG {
            self.select = (value & 0xFF) as u8;
            return;
        }
        if offset == reg::CONFIG + 1 {
            self.subsel = (value & 0xFF) as u8;
            return;
        }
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
            _ => {}
        }
    }

    fn write_status<M: QueueMemory + ?Sized>(&mut self, value: u32, memory: &mut M) {
        if value == 0 {
            // Reset transport state while keeping host-queued events and
            // the immutable device personality.
            self.status = 0;
            self.features = DeviceFeatures::new(u64::from(feature_hi::VERSION_1) << 32);
            self.feature_select = 0;
            self.queue_select = 0;
            self.interrupt_status = 0;
            self.eventq = QueueState::default();
            self.statusq = QueueState::default();
            self.event_queue = None;
            self.status_queue = None;
            self.select = 0;
            self.subsel = 0;
            return;
        }
        let next = apply_status(self.status, value, &mut self.features);
        self.status = next;
        if next & status::FAILED != 0 {
            return;
        }
        if value & status::DRIVER_OK != 0 {
            self.service_events(memory);
        }
    }

    fn refresh_queue(&mut self) {
        let split = self.queue_state().split().ok();
        if self.queue_select == QUEUE_STATUS as u32 {
            self.status_queue = split;
        } else {
            self.event_queue = split;
        }
    }

    const fn queue_state(&self) -> &QueueState {
        if self.queue_select == QUEUE_STATUS as u32 {
            &self.statusq
        } else {
            &self.eventq
        }
    }

    fn queue_state_mut(&mut self) -> &mut QueueState {
        if self.queue_select == QUEUE_STATUS as u32 {
            &mut self.statusq
        } else {
            &mut self.eventq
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
            QUEUE_EVENT => {
                self.service_events(memory);
            }
            QUEUE_STATUS => {
                self.service_status(memory);
            }
            _ => {}
        }
    }

    /// Delivers pending events to the driver's event queue buffers.
    ///
    /// Returns the number of events delivered.
    pub fn service_events<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() || self.events.is_empty() {
            return 0;
        }
        let Some(mut queue) = self.event_queue else {
            return 0;
        };
        let mut delivered = 0usize;
        let mut budget = QueueBudget::new();
        while !self.events.is_empty() && delivered < MAX_EVENTS_PER_NOTIFY {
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
                match capacity.checked_add(descriptor.len as usize) {
                    Some(sum) => capacity = sum,
                    None => {
                        valid = false;
                        break;
                    }
                }
            }
            if !valid {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            let slots = capacity / 8;
            if slots == 0 {
                if queue.push_used(memory, head, 0).is_err() {
                    break;
                }
                if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                    self.interrupt_status |= interrupt::USED_RING;
                }
                continue;
            }
            let fit = core::cmp::min(
                slots,
                core::cmp::min(self.events.len(), MAX_EVENTS_PER_NOTIFY - delivered),
            );
            let mut payload = Vec::new();
            if payload.try_reserve(fit * 8).is_err() {
                let _ = queue.push_used(memory, head, 0);
                break;
            }
            for event in self.events.iter().take(fit) {
                payload.extend_from_slice(&event.encode());
            }
            let written = write_chain_flat(memory, &chain, &payload);
            let count = core::cmp::min(written / 8, fit);
            for _ in 0..count {
                self.events.pop_front();
            }
            delivered += count;
            self.delivered_events = self.delivered_events.wrapping_add(count as u64);
            if queue.push_used(memory, head, written as u32).is_err() {
                break;
            }
            if !queue.no_interrupt_requested(memory).unwrap_or(false) {
                self.interrupt_status |= interrupt::USED_RING;
            }
        }
        self.event_queue = Some(queue);
        delivered
    }

    /// Completes the driver's status queue buffers empty.
    ///
    /// Returns the number of buffers completed.
    pub fn service_status<M: QueueMemory + ?Sized>(&mut self, memory: &mut M) -> usize {
        if !self.ready() {
            return 0;
        }
        let Some(mut queue) = self.status_queue else {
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
        self.status_queue = Some(queue);
        completed
    }

    /// Serialises the device configuration, transport/queue state and pending
    /// events.
    ///
    /// Layout (little-endian): name and serial length-prefixed bytes, ids
    /// (four u16), prop_bits, the three 128-byte event bitmaps, select and
    /// subsel, status/feature_select/queue_select/interrupt_status (u32),
    /// feature triple (u64), event/status `QueueState`s (`num` u16,
    /// `desc`/`avail`/`used` u64, `ready` u8), event count (u32) with 8-byte
    /// events, then dropped/delivered counters (u64 each).
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let name = self.name.as_bytes();
        let name_len = core::cmp::min(name.len(), 255);
        out.push(name_len as u8);
        out.extend_from_slice(&name[..name_len]);
        let serial = self.serial.as_bytes();
        let serial_len = core::cmp::min(serial.len(), 255);
        out.push(serial_len as u8);
        out.extend_from_slice(&serial[..serial_len]);
        out.extend_from_slice(&self.ids.bustype.to_le_bytes());
        out.extend_from_slice(&self.ids.vendor.to_le_bytes());
        out.extend_from_slice(&self.ids.product.to_le_bytes());
        out.extend_from_slice(&self.ids.version.to_le_bytes());
        out.push(self.prop_bits);
        out.extend_from_slice(&self.key_bits);
        out.extend_from_slice(&self.rel_bits);
        out.extend_from_slice(&self.abs_bits);
        out.push(self.select);
        out.push(self.subsel);
        snap_u32(&mut out, self.status);
        snap_u32(&mut out, self.feature_select);
        snap_u32(&mut out, self.queue_select);
        snap_u32(&mut out, self.interrupt_status);
        encode_features(&mut out, &self.features);
        encode_queue(&mut out, &self.eventq);
        encode_queue(&mut out, &self.statusq);
        snap_u32(&mut out, self.events.len() as u32);
        for event in &self.events {
            out.extend_from_slice(&event.encode());
        }
        snap_u64(&mut out, self.dropped_events);
        snap_u64(&mut out, self.delivered_events);
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Rejects malformed/truncated blobs, another personality's name/serial,
    /// and counts above [`EVENT_CAPACITY`] without mutating `self`.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let Some(restored) = decode_input_snapshot(bytes, self.name, self.serial) else {
            return false;
        };
        *self = restored;
        true
    }
}

impl Default for VirtioInput {
    fn default() -> Self {
        Self::new_keyboard()
    }
}

fn set_bits(map: &mut [u8; CONFIG_BITMAP_BYTES], bits: &[u16]) {
    for &bit in bits {
        let index = bit as usize;
        if index / 8 < map.len() {
            map[index / 8] |= 1 << (index % 8);
        }
    }
}

fn bit_is_set(map: &[u8; CONFIG_BITMAP_BYTES], bit: u16) -> bool {
    let index = bit as usize;
    index / 8 < map.len() && map[index / 8] & (1 << (index % 8)) != 0
}

fn any_bits(map: &[u8; CONFIG_BITMAP_BYTES]) -> bool {
    map.iter().any(|&byte| byte != 0)
}

fn write_chain_flat<M: QueueMemory + ?Sized>(
    memory: &mut M,
    chain: &[Descriptor],
    data: &[u8],
) -> usize {
    let mut written = 0usize;
    for descriptor in chain {
        if !descriptor.writable() || written == data.len() {
            continue;
        }
        let count = core::cmp::min(descriptor.len as usize, data.len() - written);
        if !memory.write_gpa(descriptor.addr, &data[written..written + count]) {
            break;
        }
        written += count;
    }
    written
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

fn decode_input_snapshot(
    bytes: &[u8],
    expected_name: &'static str,
    expected_serial: &'static str,
) -> Option<VirtioInput> {
    let mut reader = SnapshotReader::new(bytes);
    let name_len = usize::from(reader.u8()?);
    let name = reader.take(name_len)?;
    if name != expected_name.as_bytes() {
        return None;
    }
    let serial_len = usize::from(reader.u8()?);
    let serial = reader.take(serial_len)?;
    if serial != expected_serial.as_bytes() {
        return None;
    }
    let ids = InputId {
        bustype: reader.u16()?,
        vendor: reader.u16()?,
        product: reader.u16()?,
        version: reader.u16()?,
    };
    let prop_bits = reader.u8()?;
    let key_bits: [u8; CONFIG_BITMAP_BYTES] = reader.take(CONFIG_BITMAP_BYTES)?.try_into().ok()?;
    let rel_bits: [u8; CONFIG_BITMAP_BYTES] = reader.take(CONFIG_BITMAP_BYTES)?.try_into().ok()?;
    let abs_bits: [u8; CONFIG_BITMAP_BYTES] = reader.take(CONFIG_BITMAP_BYTES)?.try_into().ok()?;
    let select = reader.u8()?;
    let subsel = reader.u8()?;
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
    let features = parse_features(&mut reader)?;
    let eventq = parse_queue(&mut reader)?;
    let statusq = parse_queue(&mut reader)?;
    let event_count = reader.u32()? as usize;
    if event_count > EVENT_CAPACITY {
        return None;
    }
    let mut events = VecDeque::new();
    for _ in 0..event_count {
        let raw: [u8; 8] = reader.take(8)?.try_into().ok()?;
        events.push_back(VirtioInputEvent::decode(raw));
    }
    let dropped_events = reader.u64()?;
    let delivered_events = reader.u64()?;
    if !reader.done() {
        return None;
    }
    let event_queue = eventq.split().ok();
    let status_queue = statusq.split().ok();
    Some(VirtioInput {
        name: expected_name,
        serial: expected_serial,
        ids,
        prop_bits,
        key_bits,
        rel_bits,
        abs_bits,
        select,
        subsel,
        status,
        features,
        feature_select,
        queue_select,
        interrupt_status,
        eventq,
        statusq,
        event_queue,
        status_queue,
        events,
        dropped_events,
        delivered_events,
    })
}
