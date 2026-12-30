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

//! s9vm : PS/2 mouse model on the 8042 controller (ports `0x60`/`0x64`).
//!
//! Scope: phase 3 of the s9vm graphical console targets x86 16/32-bit BIOS
//! guests; Windows/UEFI/OVMF and Linux (virtio-input) are out of scope here.
//!
//! The model speaks the controller side used by BIOS and DOS mouse drivers:
//! `0xA8`/`0xD5` enable the auxiliary port, `0xAA` answers the controller
//! self-test with `0x55`, `0x20`/`0x60` read and write the configuration byte,
//! and `0xD4` routes the next data byte to the mouse. Mouse commands get the
//! standard `0xFA` acknowledge (`0xF4`/`0xF5` toggle reporting, `0xF2` returns
//! the device id, `0xFF` resets).
//!
//! Movements and buttons are injected by the host with
//! [`Ps2Mouse::push_state`], which enqueues the canonical three-byte PS/2
//! packet (`0x08 | buttons`, `dx`, `dy`) in a bounded output queue. The status
//! port reports `OUTPUT_FULL` and `AUX` while mouse data is pending, and
//! [`Ps2Mouse::irq_pending`] tells the runner to raise `IRQ12`.

use alloc::collections::VecDeque;

/// Mouse/keyboard data port.
pub const DATA_PORT: u16 = 0x60;
/// Controller status/command port.
pub const STATUS_PORT: u16 = 0x64;

/// Status bit: output buffer full.
pub const STATUS_OUTPUT_FULL: u8 = 0x01;
/// Status bit: the pending byte came from the auxiliary (mouse) port.
pub const STATUS_AUX: u8 = 0x20;
/// Status bit: system flag (POST completed); harmless constant.
const STATUS_SYSTEM: u8 = 0x04;

/// Controller command: read configuration byte.
const CTL_READ_CONFIG: u8 = 0x20;
/// Controller command: write configuration byte (next data byte).
const CTL_WRITE_CONFIG: u8 = 0x60;
/// Controller command: disable auxiliary port.
const CTL_DISABLE_AUX: u8 = 0xA7;
/// Controller command: enable auxiliary port.
const CTL_ENABLE_AUX: u8 = 0xA8;
/// Controller command: controller self-test.
const CTL_SELFTEST: u8 = 0xAA;
/// Controller command: keyboard interface test.
const CTL_KBD_TEST: u8 = 0xAB;
/// Controller command: route the next data byte to the auxiliary device.
const CTL_WRITE_AUX: u8 = 0xD4;
/// Some 8042 variants alias auxiliary enable on `0xD5`.
const CTL_ENABLE_AUX_ALT: u8 = 0xD5;

/// Mouse acknowledge byte.
pub const PS2_ACK: u8 = 0xFA;
/// Controller self-test pass byte.
pub const PS2_SELFTEST_OK: u8 = 0x55;
/// Mouse self-test pass / reset byte.
pub const PS2_RESET_OK: u8 = 0xAA;

/// Mouse command: reset and self-test.
const MOUSE_RESET: u8 = 0xFF;
/// Mouse command: enable data reporting.
const MOUSE_ENABLE_REPORTING: u8 = 0xF4;
/// Mouse command: disable data reporting.
const MOUSE_DISABLE_REPORTING: u8 = 0xF5;
/// Mouse command: get device id.
const MOUSE_GET_ID: u8 = 0xF2;
/// Mouse command: set sample rate (one argument byte).
const MOUSE_SET_SAMPLE_RATE: u8 = 0xF3;
/// Mouse command: set resolution (one argument byte).
const MOUSE_SET_RESOLUTION: u8 = 0xE8;
/// Mouse command: set scaling 1:1.
const MOUSE_SET_SCALING_1_1: u8 = 0xE6;
/// Mouse command: set scaling 2:1.
const MOUSE_SET_SCALING_2_1: u8 = 0xE7;
/// Mouse command: set defaults.
const MOUSE_SET_DEFAULTS: u8 = 0xF6;
/// Mouse command: read data (remote mode).
const MOUSE_READ_DATA: u8 = 0xEB;

/// Capacity of the host-visible output queue, in bytes.
pub const OUTPUT_CAPACITY: usize = 64;
/// Size of the fixed header of a serialised mouse state.
const SNAPSHOT_HEADER_LEN: usize = 17;

/// Decoded three-byte PS/2 mouse packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MousePacket {
    /// Button bits: bit 0 left, bit 1 right, bit 2 middle.
    pub buttons: u8,
    /// Horizontal movement (two's-complement, signed 8-bit).
    pub dx: i8,
    /// Vertical movement (two's-complement, signed 8-bit).
    pub dy: i8,
}

/// One byte in the host-visible output queue.
#[derive(Debug, Clone, Copy)]
struct OutputByte {
    byte: u8,
    aux: bool,
}

/// 8042 PS/2 mouse model.
#[derive(Debug, Default)]
pub struct Ps2Mouse {
    config: u8,
    aux_enabled: bool,
    reporting: bool,
    awaiting_config: bool,
    awaiting_aux: bool,
    aux_arg: Option<u8>,
    output: VecDeque<OutputByte>,
    aux_queued: usize,
    dropped_packets: u64,
}

impl Ps2Mouse {
    /// Creates a mouse model with default controller state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Current 8042 configuration byte.
    pub const fn config(&self) -> u8 {
        self.config
    }

    /// True once the auxiliary port was enabled (`0xA8`/`0xD5`).
    pub const fn aux_enabled(&self) -> bool {
        self.aux_enabled
    }

    /// True while the mouse reports movement packets (`0xF4`).
    pub const fn reporting(&self) -> bool {
        self.reporting
    }

    /// Number of bytes waiting in the host-visible output queue.
    pub fn pending_bytes(&self) -> usize {
        self.output.len()
    }

    /// True if at least one byte can be read from [`Self::read_data`].
    pub fn has_data(&self) -> bool {
        !self.output.is_empty()
    }

    /// True if mouse data is queued; the runner should raise `IRQ12`.
    pub fn irq_pending(&self) -> bool {
        self.aux_queued > 0
    }

    /// Number of movement packets dropped because the queue was full.
    pub const fn dropped_packets(&self) -> u64 {
        self.dropped_packets
    }

    /// Serialises the controller/mouse state and bounded output queue.
    ///
    /// Layout (17-byte header, then `output_len * 2` bytes): `config`,
    /// `aux_enabled`, `reporting`, `awaiting_config`, `awaiting_aux`,
    /// `aux_arg` presence + value, `output_len`, `aux_queued`,
    /// `dropped_packets` (u64 LE), then one `(byte, aux)` pair per queued
    /// byte.
    pub fn snapshot_state(&self) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(SNAPSHOT_HEADER_LEN + self.output.len() * 2);
        out.push(self.config);
        out.push(u8::from(self.aux_enabled));
        out.push(u8::from(self.reporting));
        out.push(u8::from(self.awaiting_config));
        out.push(u8::from(self.awaiting_aux));
        out.push(u8::from(self.aux_arg.is_some()));
        out.push(self.aux_arg.unwrap_or(0));
        out.push(self.output.len() as u8);
        out.push(self.aux_queued as u8);
        out.extend_from_slice(&self.dropped_packets.to_le_bytes());
        for entry in &self.output {
            out.push(entry.byte);
            out.push(u8::from(entry.aux));
        }
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Rejects truncated blobs, forged lengths/booleans and queues above
    /// [`OUTPUT_CAPACITY`] without mutating `self`.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() < SNAPSHOT_HEADER_LEN {
            return false;
        }
        let flags = &bytes[1..6];
        if flags.iter().any(|&flag| flag > 1) {
            return false;
        }
        let output_len = usize::from(bytes[7]);
        let aux_queued = usize::from(bytes[8]);
        if output_len > OUTPUT_CAPACITY || aux_queued > output_len {
            return false;
        }
        if bytes.len() != SNAPSHOT_HEADER_LEN + output_len * 2 {
            return false;
        }
        let mut entries = alloc::vec::Vec::with_capacity(output_len);
        let mut aux_count = 0usize;
        for index in 0..output_len {
            let byte = bytes[SNAPSHOT_HEADER_LEN + index * 2];
            let aux = bytes[SNAPSHOT_HEADER_LEN + index * 2 + 1];
            if aux > 1 {
                return false;
            }
            if aux == 1 {
                aux_count += 1;
            }
            entries.push(OutputByte {
                byte,
                aux: aux == 1,
            });
        }
        if aux_count != aux_queued {
            return false;
        }
        let dropped_packets = u64::from_le_bytes(
            bytes[9..17]
                .try_into()
                .unwrap_or([0; 8]),
        );
        self.config = bytes[0];
        self.aux_enabled = bytes[1] != 0;
        self.reporting = bytes[2] != 0;
        self.awaiting_config = bytes[3] != 0;
        self.awaiting_aux = bytes[4] != 0;
        self.aux_arg = if bytes[5] != 0 {
            Some(bytes[6])
        } else {
            None
        };
        self.output.clear();
        self.output.extend(entries);
        self.aux_queued = aux_queued;
        self.dropped_packets = dropped_packets;
        true
    }

    /// 8042 status register value.
    pub fn status(&self) -> u8 {
        let mut status = STATUS_SYSTEM;
        if let Some(front) = self.output.front() {
            status |= STATUS_OUTPUT_FULL;
            if front.aux {
                status |= STATUS_AUX;
            }
        }
        status
    }

    /// Queues one byte on the host-visible output queue.
    fn push_output(&mut self, byte: u8, aux: bool) -> bool {
        if self.output.len() >= OUTPUT_CAPACITY {
            return false;
        }
        if aux {
            self.aux_queued += 1;
        }
        self.output.push_back(OutputByte { byte, aux });
        true
    }

    /// Writes to the controller data (`0x60`) or command (`0x64`) port.
    pub fn port_out(&mut self, port: u16, value: u8) {
        match port {
            DATA_PORT => self.write_data(value),
            STATUS_PORT => self.write_command(value),
            _ => {}
        }
    }

    /// Reads the controller data (`0x60`) or status (`0x64`) port.
    pub fn port_in(&mut self, port: u16) -> u8 {
        match port {
            DATA_PORT => self.read_data().unwrap_or(0),
            STATUS_PORT => self.status(),
            _ => 0,
        }
    }

    /// Writes a command byte to the controller command port.
    pub fn write_command(&mut self, command: u8) {
        if self.awaiting_config || self.awaiting_aux {
            // A pending data byte consumes the next port write.
            return;
        }
        match command {
            CTL_READ_CONFIG => {
                let config = self.config;
                self.push_output(config, false);
            }
            CTL_WRITE_CONFIG => self.awaiting_config = true,
            CTL_ENABLE_AUX | CTL_ENABLE_AUX_ALT => self.aux_enabled = true,
            CTL_DISABLE_AUX => self.aux_enabled = false,
            CTL_SELFTEST => {
                self.push_output(PS2_SELFTEST_OK, false);
            }
            CTL_KBD_TEST => {
                self.push_output(0x00, false);
            }
            CTL_WRITE_AUX => self.awaiting_aux = true,
            _ => {}
        }
    }

    /// Writes a data byte to the controller data port.
    pub fn write_data(&mut self, value: u8) {
        if self.awaiting_config {
            self.awaiting_config = false;
            self.config = value;
            return;
        }
        if self.awaiting_aux {
            self.awaiting_aux = false;
            self.mouse_command(value);
        }
    }

    /// Handles one command byte addressed to the mouse through `0xD4`.
    fn mouse_command(&mut self, command: u8) {
        if let Some(_arg) = self.aux_arg.take() {
            self.push_output(PS2_ACK, true);
            return;
        }
        match command {
            MOUSE_RESET => {
                self.reporting = false;
                self.push_output(PS2_ACK, true);
                self.push_output(PS2_RESET_OK, true);
                self.push_output(0x00, true);
            }
            MOUSE_ENABLE_REPORTING => {
                self.reporting = true;
                self.push_output(PS2_ACK, true);
            }
            MOUSE_DISABLE_REPORTING => {
                self.reporting = false;
                self.push_output(PS2_ACK, true);
            }
            MOUSE_GET_ID => {
                self.push_output(PS2_ACK, true);
                self.push_output(0x00, true);
            }
            MOUSE_SET_SAMPLE_RATE | MOUSE_SET_RESOLUTION => {
                if self.push_output(PS2_ACK, true) {
                    self.aux_arg = Some(0);
                }
            }
            MOUSE_SET_SCALING_1_1 | MOUSE_SET_SCALING_2_1 | MOUSE_SET_DEFAULTS
            | MOUSE_READ_DATA => {
                self.push_output(PS2_ACK, true);
            }
            _ => {
                self.push_output(PS2_ACK, true);
            }
        }
    }

    /// Pops the next byte from the host-visible output queue.
    pub fn read_data(&mut self) -> Option<u8> {
        let entry = self.output.pop_front()?;
        if entry.aux {
            self.aux_queued = self.aux_queued.saturating_sub(1);
        }
        Some(entry.byte)
    }

    /// Injects a movement/button state and queues one three-byte packet.
    ///
    /// `buttons` uses bit 0 left, bit 1 right and bit 2 middle. The packet is
    /// `[0x08 | buttons, dx as u8, dy as u8]`; bits 3..7 of `buttons` are
    /// masked off. Returns `false` when the queue cannot hold a full packet
    /// (the packet is dropped and counted in [`Self::dropped_packets`]).
    pub fn push_state(&mut self, dx: i8, dy: i8, buttons: u8) -> bool {
        if self.output.len() + 3 > OUTPUT_CAPACITY {
            self.dropped_packets = self.dropped_packets.wrapping_add(1);
            return false;
        }
        let first = 0x08 | (buttons & 0x07);
        self.push_output(first, true);
        self.push_output(dx as u8, true);
        self.push_output(dy as u8, true);
        true
    }
}

/// Decodes one three-byte PS/2 mouse packet.
///
/// Returns `None` when bit 3 of the first byte is clear (not a mouse packet).
/// Overflow bits (bits 6 and 7 of the first byte) are ignored, as requested.
pub fn decode_packet(bytes: [u8; 3]) -> Option<MousePacket> {
    if bytes[0] & 0x08 == 0 {
        return None;
    }
    Some(MousePacket {
        buttons: bytes[0] & 0x07,
        dx: bytes[1] as i8,
        dy: bytes[2] as i8,
    })
}
