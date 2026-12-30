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
//!
//! Planar 16-color modes are modelled as four 64 KiB planes (VRAM) plus the
//! standard VGA write pipeline (rotate, set/reset, ALU, bit mask, map mask,
//! write modes 0..3) and read modes 0/1 with four latches, following QEMU's
//! `vga_mem_readb`/`vga_mem_writeb` semantics. Chain4 (mode 13h) is the
//! linear mapping `plane = offset & 3`, `plane_offset = offset >> 2`.
//!
//! The DAC palette, mask, component counter, latches and VRAM are serialised
//! in the `S9DEVS4` device snapshot; the legacy 96-byte `S9DEVS3` slice and
//! the pre-planar 866-byte `S9DEVS4` slice are still accepted on restore
//! (palette/latches/VRAM reset accordingly).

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
/// Size of the pre-planar `S9DEVS4` VGA slice (legacy prefix + mask,
/// component, palette).
pub const VGA_SNAPSHOT_LEN: usize = VGA_LEGACY_SNAPSHOT_LEN + 2 + PALETTE_BYTES;
/// Number of display memory planes.
pub const VRAM_PLANES: usize = 4;
/// Bytes per display memory plane (64 KiB window).
pub const VRAM_PLANE_SIZE: usize = 0x10000;
/// Total display memory size: four 64 KiB planes interleaved in a `Vec<u8>`.
pub const VRAM_LEN: usize = VRAM_PLANES * VRAM_PLANE_SIZE;
/// Size of the current `S9DEVS4` VGA slice: registers, DAC state, latches and
/// the four VRAM planes.
pub const VGA_PLANAR_SNAPSHOT_LEN: usize = VGA_SNAPSHOT_LEN + 4 + VRAM_LEN;

/// True if the port belongs to the VGA register file.
pub fn handles_port(port: u16) -> bool {
    (MONO_BASE..=0x3BF).contains(&port)
        || (COLOUR_BASE..=COLOUR_END).contains(&port)
        // Bochs VBE DISPI index/data belong to the VGA display device; the
        // emulation dispatcher routes them to the VBE model instead.
        || port == 0x1CE
        || port == 0x1CF
}

use alloc::vec;
use alloc::vec::Vec;

/// Minimal VGA register state.
///
/// Not `Copy`: the four VRAM planes live on the heap (`4 * 64 KiB`) so the
/// model never bloats the `Devices`/`Machine` stack frames.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Graphics read latches (one byte per plane), loaded by planar reads.
    latches: [u8; VRAM_PLANES],
    /// Four 64 KiB planes laid out consecutively: plane `p` at
    /// `p * VRAM_PLANE_SIZE`.
    vram: Vec<u8>,
}

impl Vga {
    /// Creates a text-mode register state with zeroed VRAM.
    ///
    /// The attribute controller palette defaults to the identity map
    /// (`attribute[i] = i` for `i in 0..16`), so a 16-color pixel color maps
    /// to the same DAC entry until the guest reprograms it.
    pub fn new() -> Self {
        let mut attribute = [0u8; ATTRIBUTE_REGS];
        for (index, entry) in attribute[..16].iter_mut().enumerate() {
            *entry = index as u8;
        }
        Self {
            attribute,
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
            latches: [0; VRAM_PLANES],
            vram: vec![0u8; VRAM_LEN],
        }
    }

    /// Serialises the VGA register files, indices and DAC state.
    ///
    /// Layout: the legacy 96-byte prefix (`attribute[32]`, `sequencer[8]`,
    /// `graphics[16]`, `crtc[32]`, eight index/flag bytes), then `dac_mask`,
    /// `dac_component`, the raw 6-bit RGB `palette` (768 bytes), the four
    /// latches and the four VRAM planes (`VGA_PLANAR_SNAPSHOT_LEN` total).
    pub fn snapshot_state(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(VGA_PLANAR_SNAPSHOT_LEN);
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
        out.extend_from_slice(&self.latches);
        out.extend_from_slice(&self.vram);
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Accepts the legacy 96-byte `S9DEVS3` slice (palette reset to zero,
    /// mask `0xFF`, component 0), the pre-planar 866-byte `S9DEVS4` slice
    /// (latches and VRAM zeroed) and the current planar slice.
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        let length = bytes.len();
        if length != VGA_LEGACY_SNAPSHOT_LEN
            && length != VGA_SNAPSHOT_LEN
            && length != VGA_PLANAR_SNAPSHOT_LEN
        {
            return false;
        }
        let extended = length >= VGA_SNAPSHOT_LEN;
        if extended {
            let mask = bytes[VGA_LEGACY_SNAPSHOT_LEN];
            let component = bytes[VGA_LEGACY_SNAPSHOT_LEN + 1];
            let palette = &bytes[VGA_LEGACY_SNAPSHOT_LEN + 2..VGA_SNAPSHOT_LEN];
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
        if length == VGA_PLANAR_SNAPSHOT_LEN {
            self.latches.copy_from_slice(&bytes[VGA_SNAPSHOT_LEN..VGA_SNAPSHOT_LEN + 4]);
            self.vram
                .copy_from_slice(&bytes[VGA_SNAPSHOT_LEN + 4..VGA_PLANAR_SNAPSHOT_LEN]);
        } else {
            self.latches = [0; VRAM_PLANES];
            self.vram.fill(0);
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

    /// Total display memory size in bytes (`4 * 64 KiB`).
    pub const fn vram_len(&self) -> usize {
        VRAM_LEN
    }

    /// Reads plane `plane` (0..3) at `offset` (masked to `0xFFFF`).
    pub fn plane_byte(&self, plane: usize, offset: u32) -> u8 {
        let offset = (offset & 0xFFFF) as usize;
        self.vram[(plane & 3) * VRAM_PLANE_SIZE + offset]
    }

    /// Reads the chain4-linear byte at `offset` (masked to `0xFFFF`).
    ///
    /// Chain4 interleaving: CPU byte `i` is plane `i & 3` at plane offset
    /// `i >> 2`. In mode 13h pixel byte `i` is therefore this same
    /// `linear_byte(i)`.
    pub fn linear_byte(&self, offset: u32) -> u8 {
        let offset = (offset & 0xFFFF) as usize;
        self.plane_byte(offset & 3, (offset >> 2) as u32)
    }

    /// Writes the chain4-linear byte at `offset` (masked to `0xFFFF`).
    ///
    /// Direct write, not gated by the map mask (the mode 13h BIOS programs
    /// `sequencer[2] = 0x0F` anyway). See [`Self::linear_byte`] for layout.
    pub fn write_linear_byte(&mut self, offset: u32, value: u8) {
        let offset = (offset & 0xFFFF) as usize;
        let plane = offset & 3;
        let plane_offset = offset >> 2;
        self.vram[plane * VRAM_PLANE_SIZE + plane_offset] = value;
    }

    /// Graphics controller read latch for plane `plane` (0..3).
    pub fn latch(&self, plane: usize) -> u8 {
        self.latches[plane & 3]
    }

    /// All four graphics controller read latches.
    pub const fn latches(&self) -> [u8; 4] {
        self.latches
    }

    /// Reads one byte of VGA display memory at `offset` (masked to `0xFFFF`).
    ///
    /// Chain4 (`sequencer[4] & 0x08`): direct linear read, no latch update.
    /// Planar: loads all four latches from plane offset `offset`, then
    /// read mode 0 returns `latch[graphics[4] & 3]`; read mode 1
    /// (`graphics[5] & 0x08`) returns, for each bit, 1 when every plane
    /// selected by `graphics[7]` (color compare mask, 1 = compare) equals the
    /// matching bit of `graphics[2]` (color compare value), QEMU's formula
    /// `~((latch ^ mask16[gr2]) & mask16[gr7])`. The attribute color plane
    /// enable does not affect read mode 1 (as in QEMU).
    ///
    /// Limitations: odd/even mode, memory map modes and the CRTC
    /// doubleword/word address shifts are not modelled; offset is always
    /// taken modulo the 64 KiB window.
    pub fn mem_read(&mut self, offset: u32) -> u8 {
        let offset = (offset & 0xFFFF) as usize;
        if self.sequencer[4] & 0x08 != 0 {
            return self.linear_byte(offset as u32);
        }
        let mut latches = [0u8; VRAM_PLANES];
        for (plane, latch) in latches.iter_mut().enumerate() {
            *latch = self.vram[plane * VRAM_PLANE_SIZE + offset];
        }
        self.latches = latches;
        if self.graphics[5] & 0x08 == 0 {
            latches[(self.graphics[4] & 0x03) as usize]
        } else {
            let compare = self.graphics[2] & 0x0F;
            let care = self.graphics[7] & 0x0F;
            let mut out = 0u8;
            for bit in 0..8u8 {
                let mut mismatch = false;
                for plane in 0..4usize {
                    if care & (1 << plane) != 0
                        && ((latches[plane] >> bit) & 1) != ((compare >> plane) & 1)
                    {
                        mismatch = true;
                    }
                }
                if !mismatch {
                    out |= 1 << bit;
                }
            }
            out
        }
    }

    /// Writes one byte of VGA display memory at `offset` (masked to `0xFFFF`).
    ///
    /// Chain4: direct linear write, latches untouched. Planar: standard VGA
    /// pipeline, byte per plane, latches never modified by CPU writes:
    ///
    /// - `map_mask = sequencer[2] & 0x0F`: only planes with a set bit are
    ///   written.
    /// - `rotate = graphics[3] & 7`: CPU byte rotated right by `rotate`.
    /// - `alu = (graphics[3] >> 3) & 3`: 0 pass, 1 AND latch, 2 OR latch,
    ///   3 XOR latch.
    /// - `bit_mask = graphics[8]`: set bits take ALU data, clear bits keep
    ///   the latch.
    /// - Write mode 0: data per plane is the rotated byte, or `0xFF`/`0x00`
    ///   from set/reset (`graphics[0]` bit p) where set/reset enable
    ///   (`graphics[1]` bit p) is set; then ALU and bit mask.
    /// - Write mode 1: copies the latches into the selected planes, no ALU,
    ///   set/reset or bit mask.
    /// - Write mode 2: data per plane is `0xFF` when CPU bit p is set,
    ///   else `0x00`; then ALU and bit mask, no rotate/set/reset.
    /// - Write mode 3: `bit_mask` becomes `graphics[8] & rotated`; data per
    ///   plane comes from set/reset (`graphics[0]`) replicated, then ALU and
    ///   bit mask (QEMU semantics; ALU/set/reset are not bypassed).
    ///
    /// Limitations: odd/even gating of the map mask and the memory map
    /// modes/address shifts are not modelled.
    pub fn mem_write(&mut self, offset: u32, value: u8) {
        let offset = (offset & 0xFFFF) as usize;
        if self.sequencer[4] & 0x08 != 0 {
            self.write_linear_byte(offset as u32, value);
            return;
        }
        let map_mask = self.sequencer[2] & 0x0F;
        let write_mode = self.graphics[5] & 0x03;
        let rotate = self.graphics[3] & 0x07;
        let alu = (self.graphics[3] >> 3) & 0x03;
        let set_reset = self.graphics[0];
        let enable_set_reset = self.graphics[1];
        let bit_mask = self.graphics[8];
        let rotated = value.rotate_right(u32::from(rotate));

        if write_mode == 1 {
            for plane in 0..VRAM_PLANES {
                if map_mask & (1 << plane) != 0 {
                    self.vram[plane * VRAM_PLANE_SIZE + offset] = self.latches[plane];
                }
            }
            return;
        }

        let mut data = [0u8; VRAM_PLANES];
        let mut mask = [bit_mask; VRAM_PLANES];
        match write_mode {
            0 => {
                for plane in 0..VRAM_PLANES {
                    data[plane] = if enable_set_reset & (1 << plane) != 0 {
                        if set_reset & (1 << plane) != 0 {
                            0xFF
                        } else {
                            0x00
                        }
                    } else {
                        rotated
                    };
                }
            }
            2 => {
                for plane in 0..VRAM_PLANES {
                    data[plane] = if value & (1 << plane) != 0 {
                        0xFF
                    } else {
                        0x00
                    };
                }
            }
            _ => {
                // Write mode 3.
                let mode3_mask = bit_mask & rotated;
                for plane in 0..VRAM_PLANES {
                    data[plane] = if set_reset & (1 << plane) != 0 {
                        0xFF
                    } else {
                        0x00
                    };
                    mask[plane] = mode3_mask;
                }
            }
        }

        for plane in 0..VRAM_PLANES {
            if map_mask & (1 << plane) == 0 {
                continue;
            }
            let latch = self.latches[plane];
            let computed = match alu {
                0 => data[plane],
                1 => data[plane] & latch,
                2 => data[plane] | latch,
                _ => data[plane] ^ latch,
            };
            let result = (computed & mask[plane]) | (latch & !mask[plane]);
            self.vram[plane * VRAM_PLANE_SIZE + offset] = result;
        }
    }

    /// Attribute controller palette entry for 4-bit `color`: 6-bit DAC index
    /// (`attribute[0..16] & 0x3F`, identity by default). The color page bits
    /// from attribute registers `0x10`/`0x14` are not applied.
    pub fn attribute_color(&self, color: u8) -> u8 {
        self.attribute[(color & 0x0F) as usize] & 0x3F
    }

    /// Attribute controller color plane enable (`0x12`, low nibble).
    pub fn color_plane_enable(&self) -> u8 {
        self.attribute[0x12] & 0x0F
    }

    /// Geometry of the recognised standard planar 16-color modes, from the
    /// CRTC registers: horizontal display end (`crtc[1] + 1` characters of 8
    /// pixels) and vertical display end (`crtc[0x12]` plus overflow bits 1
    /// and 6 of `crtc[7]`, plus 1).
    ///
    /// Recognises mode 12h (640x480), mode 0Dh (320x200) and mode 0Eh
    /// (640x200); returns `None` outside a planar mode or for other CRTC
    /// geometries.
    pub fn planar_geometry(&self) -> Option<(u16, u16)> {
        if !self.is_planar() {
            return None;
        }
        let width = (u16::from(self.crtc[1]) + 1) * 8;
        let height = u16::from(self.crtc[0x12])
            | ((u16::from(self.crtc[7]) & 0x02) << 7)
            | ((u16::from(self.crtc[7]) & 0x40) << 3);
        let height = height + 1;
        match (width, height) {
            (640, 480) | (320, 200) | (640, 200) => Some((width, height)),
            _ => None,
        }
    }

    /// True for a 16-color planar mode (graphics mode with 256-color and
    /// chain4 both off). Planar modes are rendered through the attribute/DAC
    /// palettes and must not be treated as mode 13h.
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
