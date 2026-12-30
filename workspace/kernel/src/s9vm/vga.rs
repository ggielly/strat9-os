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

//! Minimal VGA register model (CRTC, sequencer, graphics, attribute, status).
//!
//! A DOS-class guest programs the VGA plane directly: after the BIOS sets the
//! mode it may reload the CRTC (ports `0x3D4`/`0x3D5`), read the status port
//! `0x3DA` to synchronise with the display, and touch the sequencer/graphics
//! registers while writing text. An unmodeled `0x3DA` is the classic hang: the
//! retrace poll never sees the bit flip and the guest spins forever.
//!
//! The model stores the register bytes and makes the status port report a
//! display-enabled/vertical-retrace pattern that alternates on every read, so
//! a retrace poll always terminates.
//!
//! It also stores the 256-entry DAC palette (6-bit RGB components) written
//! through `0x3C8`/`0x3C9` and read through `0x3C7`/`0x3C9`, so an indexed
//! 8 bpp source (VBE 8 bpp or VGA mode 13h) can be decoded to XRGB8888.
//! Planar 16-color modes, the write pipeline and REP operations are out of
//! scope for v1. The DAC palette, mask and component counter are serialised
//! in the `S9DEVS4` device snapshot; the legacy 96-byte `S9DEVS3` slice is
//! still accepted on restore with a zero palette.

/// First port of the mono CRTC block (`0x3B0..=0x3BF`).
pub const MONO_BASE: u16 = 0x3B0;
/// First port of the colour VGA block (`0x3C0..=0x3DF`).
pub const COLOUR_BASE: u16 = 0x3C0;
/// Last port of the colour VGA block.
pub const COLOUR_END: u16 = 0x3DF;
/// CRTC index port (colour).
pub const CRTC_INDEX_PORT: u16 = 0x3D4;
/// CRTC data port (colour).
pub const CRTC_DATA_PORT: u16 = 0x3D5;
/// Input status register 1 (display enable / vertical retrace).
pub const STATUS_PORT: u16 = 0x3DA;

/// Index counts of the register files.
const ATTRIBUTE_REGS: usize = 32;
const SEQUENCER_REGS: usize = 8;
const GRAPHICS_REGS: usize = 16;
const CRTC_REGS: usize = 32;
/// Number of DAC palette entries.
pub const DAC_ENTRIES: usize = 256;
/// Number of components per DAC palette entry (R, G, B).
pub const DAC_COMPONENTS: usize = 3;
/// Total byte count of the raw 6-bit RGB palette.
pub const PALETTE_BYTES: usize = DAC_ENTRIES * DAC_COMPONENTS;
/// Size of the legacy `S9DEVS3` VGA slice (registers, indices, flags only).
pub const VGA_LEGACY_SNAPSHOT_LEN: usize = 32 + 8 + 16 + 32 + 8;
/// Size of the `S9DEVS4` VGA slice (legacy prefix + mask, component, palette).
pub const VGA_SNAPSHOT_LEN: usize = VGA_LEGACY_SNAPSHOT_LEN + 2 + PALETTE_BYTES;

/// True if the port belongs to the VGA register file.
pub fn handles_port(port: u16) -> bool {
    (MONO_BASE..=0x3BF).contains(&port)
        || (COLOUR_BASE..=COLOUR_END).contains(&port)
        // Bochs VBE DISPI index/data belong to the VGA display device; the
        // emulation dispatcher routes them to the VBE model instead.
        || port == 0x1CE
        || port == 0x1CF
}

use alloc::vec::Vec;

/// Minimal VGA register state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vga {
    attribute: [u8; ATTRIBUTE_REGS],
    sequencer: [u8; SEQUENCER_REGS],
    graphics: [u8; GRAPHICS_REGS],
    crtc: [u8; CRTC_REGS],
    attribute_index: u8,
    sequencer_index: u8,
    graphics_index: u8,
    crtc_index: u8,
    /// DAC read and write indices are independent of the attribute controller.
    dac_read_index: u8,
    dac_write_index: u8,
    dac_read_active: bool,
    /// Next DAC component (0=R, 1=G, 2=B) of the current read/write sequence.
    dac_component: u8,
    /// DAC pixel mask register (`0x3C6`), reset to `0xFF`.
    dac_mask: u8,
    /// Raw 6-bit RGB palette, `R,G,B` per entry.
    palette: [u8; PALETTE_BYTES],
    /// Alternates on every status read: `false` = display enabled, `true` =
    /// vertical retrace.
    status_flip: bool,
}

impl Vga {
    /// Creates a text-mode register state.
    pub const fn new() -> Self {
        Self {
            attribute: [0; ATTRIBUTE_REGS],
            sequencer: [0; SEQUENCER_REGS],
            graphics: [0; GRAPHICS_REGS],
            crtc: [0; CRTC_REGS],
            attribute_index: 0,
            sequencer_index: 0,
            graphics_index: 0,
            crtc_index: 0,
            dac_read_index: 0,
            dac_write_index: 0,
            dac_read_active: false,
            dac_component: 0,
            dac_mask: 0xFF,
            palette: [0; PALETTE_BYTES],
            status_flip: false,
        }
    }

    /// Serialises the VGA register files, indices and DAC state.
    ///
    /// Layout: the legacy 96-byte prefix (`attribute[32]`, `sequencer[8]`,
    /// `graphics[16]`, `crtc[32]`, eight index/flag bytes), then `dac_mask`,
    /// `dac_component` and the raw 6-bit RGB `palette` (768 bytes), 866 bytes
    /// total.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VGA_SNAPSHOT_LEN);
        out.extend_from_slice(&self.attribute);
        out.extend_from_slice(&self.sequencer);
        out.extend_from_slice(&self.graphics);
        out.extend_from_slice(&self.crtc);
        out.extend_from_slice(&[
            self.attribute_index,
            self.sequencer_index,
            self.graphics_index,
            self.crtc_index,
            self.dac_read_index,
            self.dac_write_index,
            u8::from(self.dac_read_active),
            u8::from(self.status_flip),
        ]);
        out.push(self.dac_mask);
        out.push(self.dac_component);
        out.extend_from_slice(&self.palette);
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Accepts the legacy 96-byte `S9DEVS3` slice (palette reset to zero,
    /// mask `0xFF`, component 0) and the 866-byte `S9DEVS4` slice.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != VGA_LEGACY_SNAPSHOT_LEN && bytes.len() != VGA_SNAPSHOT_LEN {
            return false;
        }
        let extended = bytes.len() == VGA_SNAPSHOT_LEN;
        if extended {
            let mask = bytes[VGA_LEGACY_SNAPSHOT_LEN];
            let component = bytes[VGA_LEGACY_SNAPSHOT_LEN + 1];
            let palette = &bytes[VGA_LEGACY_SNAPSHOT_LEN + 2..];
            if usize::from(component) >= DAC_COMPONENTS
                || palette.iter().any(|&value| value > 0x3F)
            {
                return false;
            }
            self.dac_mask = mask;
            self.dac_component = component;
            self.palette.copy_from_slice(palette);
        } else {
            self.dac_mask = 0xFF;
            self.dac_component = 0;
            self.palette = [0; PALETTE_BYTES];
        }
        let mut cursor = 0usize;
        self.attribute.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;
        self.sequencer.copy_from_slice(&bytes[cursor..cursor + 8]);
        cursor += 8;
        self.graphics.copy_from_slice(&bytes[cursor..cursor + 16]);
        cursor += 16;
        self.crtc.copy_from_slice(&bytes[cursor..cursor + 32]);
        cursor += 32;
        self.attribute_index = bytes[cursor];
        self.sequencer_index = bytes[cursor + 1];
        self.graphics_index = bytes[cursor + 2];
        self.crtc_index = bytes[cursor + 3];
        self.dac_read_index = bytes[cursor + 4];
        self.dac_write_index = bytes[cursor + 5];
        self.dac_read_active = bytes[cursor + 6] != 0;
        self.status_flip = bytes[cursor + 7] != 0;
        true
    }

    /// Reads one port. `None` means "not a modelled register".
    pub fn read(&mut self, port: u16) -> Option<u8> {
        let value = match port {
            // Input status register 1: alternate a display-enabled phase and a
            // vertical-retrace phase so a polling loop always makes progress.
            0x3DA | 0x3BA => {
                self.status_flip = !self.status_flip;
                if self.status_flip {
                    0x00
                } else {
                    // Bit 3 (vertical retrace) + bit 0 (display enable).
                    0x09
                }
            }
            // Input status register 0 / miscellaneous output is write-only
            // in the model; `0x3CC` reads as zero.
            0x3C2 | 0x3CC => 0,
            // CRTC (colour and mono aliases).
            0x3D4 | 0x3B4 => self.crtc_index,
            0x3D5 | 0x3B5 => self.crtc[(self.crtc_index as usize) % CRTC_REGS],
            // Sequencer.
            0x3C4 => self.sequencer_index,
            0x3C5 => self.sequencer[(self.sequencer_index as usize) % SEQUENCER_REGS],
            // Attribute controller.
            0x3C0 | 0x3C1 => self.attribute[(self.attribute_index as usize) % ATTRIBUTE_REGS],
            // Graphics controller.
            0x3CE => self.graphics_index,
            0x3CF => self.graphics[(self.graphics_index as usize) % GRAPHICS_REGS],
            // DAC palette: mask register, independent read/write indices and
            // the sequenced 6-bit RGB components.
            0x3C6 => self.dac_mask,
            0x3C7 | 0x3C8 => self.dac_index(),
            0x3C9 => self.read_dac_component(),
            // Other registers in the two VGA windows read as zero.
            p if (MONO_BASE..=0x3BF).contains(&p) || (COLOUR_BASE..=COLOUR_END).contains(&p) => 0,
            _ => return None,
        };
        Some(value)
    }

    /// Writes one port.
    pub fn write(&mut self, port: u16, value: u8) {
        match port {
            // CRTC (colour and mono aliases).
            0x3D4 | 0x3B4 => self.crtc_index = value,
            0x3D5 | 0x3B5 => {
                self.crtc[(self.crtc_index as usize) % CRTC_REGS] = value;
            }
            // Attribute controller: the high bit selects index vs data, as on
            // the real chip.
            0x3C0 => {
                if value & 0x20 != 0 {
                    self.attribute_index = value & 0x1F;
                } else {
                    self.attribute[(self.attribute_index as usize) % ATTRIBUTE_REGS] = value;
                    self.attribute_index = (self.attribute_index.wrapping_add(1)) & 0x1F;
                }
            }
            0x3C1 => self.attribute[(self.attribute_index as usize) % ATTRIBUTE_REGS] = value,
            // Sequencer.
            0x3C4 => self.sequencer_index = value,
            0x3C5 => self.sequencer[(self.sequencer_index as usize) % SEQUENCER_REGS] = value,
            // Graphics controller.
            0x3CE => self.graphics_index = value,
            0x3CF => self.graphics[(self.graphics_index as usize) % GRAPHICS_REGS] = value,
            // Palette paths use their own indices, never the attribute index.
            0x3C6 => self.dac_mask = value,
            0x3C7 => {
                self.dac_read_index = value;
                self.dac_read_active = true;
                self.dac_component = 0;
            }
            0x3C8 => {
                self.dac_write_index = value;
                self.dac_read_active = false;
                self.dac_component = 0;
            }
            0x3C9 => self.write_dac_component(value),
            // 0x3C2 is the write-only misc output register and 0x3CC is its
            // read alias in our minimal model; both are ignored/zeroed.
            0x3C2 | 0x3CC => {}
            _ => {}
        }
    }

    /// Reads the next DAC component from the read index and advances to the
    /// next component, moving to the next palette entry after blue.
    fn read_dac_component(&mut self) -> u8 {
        let entry = self.dac_read_index as usize;
        let component = (self.dac_component as usize) % DAC_COMPONENTS;
        let value = self.palette[entry * DAC_COMPONENTS + component];
        self.dac_component = self.dac_component.wrapping_add(1);
        if self.dac_component as usize >= DAC_COMPONENTS {
            self.dac_component = 0;
            self.dac_read_index = self.dac_read_index.wrapping_add(1);
        }
        value
    }

    /// Writes the next DAC component to the write index and advances to the
    /// next component, moving to the next palette entry after blue.
    fn write_dac_component(&mut self, value: u8) {
        let entry = self.dac_write_index as usize;
        let component = (self.dac_component as usize) % DAC_COMPONENTS;
        self.palette[entry * DAC_COMPONENTS + component] = value & 0x3F;
        self.dac_component = self.dac_component.wrapping_add(1);
        if self.dac_component as usize >= DAC_COMPONENTS {
            self.dac_component = 0;
            self.dac_write_index = self.dac_write_index.wrapping_add(1);
        }
    }

    /// Current CRTC index (diagnostics).
    pub const fn crtc_index(&self) -> u8 {
        self.crtc_index
    }

    /// Current attribute index (diagnostics).
    pub const fn attribute_index(&self) -> u8 {
        self.attribute_index
    }

    /// Current DAC index (diagnostics).
    pub const fn dac_index(&self) -> u8 {
        if self.dac_read_active {
            self.dac_read_index
        } else {
            self.dac_write_index
        }
    }

    /// Sequencer register value at `index` (diagnostics and mode detection).
    pub const fn sequencer_reg(&self, index: u8) -> u8 {
        self.sequencer[(index as usize) % SEQUENCER_REGS]
    }

    /// Graphics controller register value at `index`.
    pub const fn graphics_reg(&self, index: u8) -> u8 {
        self.graphics[(index as usize) % GRAPHICS_REGS]
    }

    /// CRTC register value at `index`.
    pub const fn crtc_reg(&self, index: u8) -> u8 {
        self.crtc[(index as usize) % CRTC_REGS]
    }

    /// Attribute controller register value at `index`.
    pub const fn attribute_reg(&self, index: u8) -> u8 {
        self.attribute[(index as usize) % ATTRIBUTE_REGS]
    }

    /// Single DAC palette entry converted from 6-bit DAC values to 8-bit RGB.
    pub fn palette_entry(&self, index: u8) -> [u8; 3] {
        let base = index as usize * DAC_COMPONENTS;
        [
            dac6_to_8(self.palette[base]),
            dac6_to_8(self.palette[base + 1]),
            dac6_to_8(self.palette[base + 2]),
        ]
    }

    /// Full DAC palette converted from 6-bit DAC values to 8-bit RGB
    /// (`256 * 3` bytes, R,G,B order).
    pub fn palette_rgb(&self) -> [u8; PALETTE_BYTES] {
        let mut out = [0u8; PALETTE_BYTES];
        for (dst, raw) in out.iter_mut().zip(self.palette.iter()) {
            *dst = dac6_to_8(*raw);
        }
        out
    }

    /// True for a 16-color planar mode (graphics mode with 256-color and
    /// chain4 both off). Such modes are out of scope for v1 and must not be
    /// treated as mode 13h.
    pub fn is_planar(&self) -> bool {
        (self.sequencer[4] & 0x08) == 0
            && (self.graphics[5] & 0x40) == 0
            && (self.attribute[0x10] & 0x01) != 0
            && (self.attribute[0x10] & 0x40) == 0
    }

    /// Detects the standard VGA mode 13h: 320x200x8 linear at `0xA0000`.
    ///
    /// Uses the standard register programming (BIOS mode 13h): sequencer
    /// memory mode `0x0E` (chain4 + odd/even disable + extended memory),
    /// graphics mode `0x40` (256-color), graphics misc `0x05` (A0000 64K
    /// window + graphics), attribute mode control `0x41` (graphics + 8-bit
    /// color) and CRTC underline location `0x40` (doubleword addressing).
    /// Planar modes are rejected.
    pub fn mode_13h(&self) -> bool {
        if self.is_planar() {
            return false;
        }
        let mem_mode = self.sequencer[4];
        let gfx_mode = self.graphics[5];
        let gfx_misc = self.graphics[6];
        let attr_mode = self.attribute[0x10];
        (mem_mode & 0x0C) == 0x0C
            && (gfx_mode & 0x40) != 0
            && (gfx_misc & 0x0C) == 0x04
            && (attr_mode & 0x41) == 0x41
            && (self.crtc[0x14] & 0x40) != 0
    }
}

/// Expands one 6-bit DAC component to 8 bits by bit replication.
fn dac6_to_8(value: u8) -> u8 {
    let v = value & 0x3F;
    (v << 2) | (v >> 4)
}

impl Default for Vga {
    fn default() -> Self {
        Self::new()
    }
}
