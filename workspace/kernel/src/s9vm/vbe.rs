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

//! s9vm : VBE Bochs DISPI interface (ports `0x01CE`/`0x01CF`) and fixed LFB.
//!
//! Scope: phase 2 of the s9vm graphical console targets x86 16/32-bit BIOS
//! guests (text mode then VBE). Windows/UEFI/OVMF and Linux are out of scope
//! here; Linux uses virtio-gpu (`virtio_gpu.rs`) in phase 4.
//!
//! A guest discovers the Bochs VBE extension by writing a register index to
//! `0x01CE` and reading its value from `0x01CF`. Index `0` returns the
//! interface ID (`0xB0C5`), the geometry registers hold the requested mode and
//! [`enable::LFB`] selects a linear framebuffer at the fixed [`LFB_BASE`]
//! address (the firmware/boot code maps that fixed window before `START`; there
//! is no movable BAR).
//!
//! This module is pure: it stores the register file, validates modes through
//! [`Vbe::config`] and never touches physical memory itself.

use alloc::vec::Vec;

/// Index register port of the Bochs DISPI interface.
pub const INDEX_PORT: u16 = 0x01CE;
/// Data register port of the Bochs DISPI interface.
pub const DATA_PORT: u16 = 0x01CF;

/// Register indices of the Bochs DISPI interface.
pub mod index {
    /// Interface ID and version (read-only).
    pub const ID: u16 = 0;
    /// Horizontal resolution in pixels.
    pub const XRES: u16 = 1;
    /// Vertical resolution in pixels.
    pub const YRES: u16 = 2;
    /// Colour depth in bits per pixel (`8`, `15`, `16`, `24`, `32`).
    pub const BPP: u16 = 3;
    /// Enable flags (`ENABLED`, `LFB`, `NOCLEARMEM`).
    pub const ENABLE: u16 = 4;
    /// Bank number for windowed access (not modelled).
    pub const BANK: u16 = 5;
    /// Virtual screen width in pixels.
    pub const VIRT_WIDTH: u16 = 6;
    /// Virtual screen height in pixels.
    pub const VIRT_HEIGHT: u16 = 7;
    /// Horizontal offset of the visible area inside the virtual screen.
    pub const X_OFFSET: u16 = 8;
    /// Vertical offset of the visible area inside the virtual screen.
    pub const Y_OFFSET: u16 = 9;
    /// Number of modelled register indices (`0..ID_COUNT`).
    pub const ID_COUNT: u16 = 10;
}

/// Interface ID reported for index [`index::ID`] (Bochs VBE 2.0, revision 5).
pub const VBE_ID: u16 = 0xB0C5;

/// Bits of the [`index::ENABLE`] register.
pub mod enable {
    /// VBE mode is enabled.
    pub const ENABLED: u16 = 0x01;
    /// Linear framebuffer is enabled.
    pub const LFB: u16 = 0x40;
    /// Do not clear the framebuffer memory when the mode is set.
    pub const NOCLEARMEM: u16 = 0x80;
    /// Mask of every enable bit modelled here.
    pub const MASK: u16 = ENABLED | LFB | NOCLEARMEM;
}

/// Largest horizontal resolution accepted by [`Vbe::config`].
pub const MAX_WIDTH: u16 = 1024;
/// Largest vertical resolution accepted by [`Vbe::config`].
pub const MAX_HEIGHT: u16 = 768;
/// Upper bound on the mapped linear framebuffer (4 MiB).
pub const MAX_LFB_BYTES: u32 = 4 * 1024 * 1024;
/// Fixed guest-physical base of the linear framebuffer.
///
/// The LFB window is mapped at this fixed address before `START`; it never
/// moves because the VBE model exposes no PCI BAR.
pub const LFB_BASE: u32 = 0xE000_0000;

/// Length in bytes of the fixed LFB mapping.
pub const fn lfb_len() -> usize {
    MAX_LFB_BYTES as usize
}

/// Pixel layout of a validated VBE mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// 8 bpp palette-indexed pixel.
    Indexed8,
    /// 15 bpp (`0RRRRRGGGGGBBBBB`).
    Rgb555,
    /// 16 bpp (`RRRRRGGGGGGBBBBB`).
    Rgb565,
    /// 24 bpp packed `RRGGBB`.
    Rgb888,
    /// 32 bpp `00RRGGBB` (`XRGB8888`).
    Xrgb8888,
}

impl PixelFormat {
    /// Bits per pixel of this layout.
    pub const fn bpp(self) -> u16 {
        match self {
            Self::Indexed8 => 8,
            Self::Rgb555 => 15,
            Self::Rgb565 => 16,
            Self::Rgb888 => 24,
            Self::Xrgb8888 => 32,
        }
    }

    /// Bytes per pixel used to compute the line stride.
    pub const fn bytes_per_pixel(self) -> u32 {
        match self {
            Self::Indexed8 => 1,
            Self::Rgb555 | Self::Rgb565 => 2,
            Self::Rgb888 => 3,
            Self::Xrgb8888 => 4,
        }
    }

    /// Selects a layout from a VBE bpp value, or `None` when unsupported.
    pub const fn from_bpp(bpp: u16) -> Option<Self> {
        match bpp {
            8 => Some(Self::Indexed8),
            15 => Some(Self::Rgb555),
            16 => Some(Self::Rgb565),
            24 => Some(Self::Rgb888),
            32 => Some(Self::Xrgb8888),
            _ => None,
        }
    }
}

/// Validated linear-framebuffer configuration produced by [`Vbe::config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LfbConfig {
    /// Guest-physical base of the linear framebuffer ([`LFB_BASE`]).
    pub base: u32,
    /// Visible width in pixels.
    pub width: u16,
    /// Visible height in pixels.
    pub height: u16,
    /// Colour depth in bits per pixel.
    pub bpp: u16,
    /// Distance in bytes between two consecutive scan lines.
    pub stride: u32,
    /// Total framebuffer length in bytes (`stride * virt_height`).
    pub len: u32,
    /// Virtual screen width in pixels (visible width when unset).
    pub virt_width: u16,
    /// Virtual screen height in pixels (visible height when unset).
    pub virt_height: u16,
    /// Pixel layout derived from `bpp`.
    pub format: PixelFormat,
}

/// Bochs DISPI register file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Vbe {
    /// Currently selected register index.
    pub index: u16,
    /// Horizontal resolution in pixels.
    pub xres: u16,
    /// Vertical resolution in pixels.
    pub yres: u16,
    /// Colour depth in bits per pixel.
    pub bpp: u16,
    /// Virtual screen width in pixels.
    pub virt_width: u16,
    /// Virtual screen height in pixels.
    pub virt_height: u16,
    /// Horizontal offset of the visible area.
    pub x_offset: u16,
    /// Vertical offset of the visible area.
    pub y_offset: u16,
    /// Enable register (`ENABLED`, `LFB`, `NOCLEARMEM`).
    pub enable: u16,
}

impl Vbe {
    /// Creates a VBE register file with every register cleared.
    pub const fn new() -> Self {
        Self {
            index: 0,
            xres: 0,
            yres: 0,
            bpp: 0,
            virt_width: 0,
            virt_height: 0,
            x_offset: 0,
            y_offset: 0,
            enable: 0,
        }
    }

    /// Writes a 16-bit value to the index (`0x01CE`) or data (`0x01CF`) port.
    ///
    /// Writing a word larger than `0xFF` to the index port is the Bochs
    /// combined form: the low byte selects the index and the high byte is
    /// written to that register. Writes to unknown registers and to the
    /// read-only ID register are ignored; geometry values are stored as
    /// written and validated on [`Self::config`].
    pub fn port_out(&mut self, port: u16, value: u16) {
        match port {
            INDEX_PORT => {
                if value > 0xFF {
                    self.index = value & 0xFF;
                    self.write_data((value >> 8) & 0xFF);
                } else {
                    self.index = value;
                }
            }
            DATA_PORT => self.write_data(value),
            _ => {}
        }
    }

    /// Reads the index (`0x01CE`) or data (`0x01CF`) port.
    ///
    /// Reads of the index port return the selected index; any other port
    /// returns zero.
    pub fn port_in(&self, port: u16) -> u16 {
        match port {
            INDEX_PORT => self.index,
            DATA_PORT => self.read_data(),
            _ => 0,
        }
    }

    /// Writes `value` to the register selected by [`Self::index`].
    fn write_data(&mut self, value: u16) {
        match self.index {
            index::XRES => self.xres = value,
            index::YRES => self.yres = value,
            index::BPP => self.bpp = value,
            index::ENABLE => self.enable = value & enable::MASK,
            index::VIRT_WIDTH => self.virt_width = value,
            index::VIRT_HEIGHT => self.virt_height = value,
            index::X_OFFSET => self.x_offset = value,
            index::Y_OFFSET => self.y_offset = value,
            // ID is read-only; BANK and unknown registers are not modelled.
            _ => {}
        }
    }

    /// Reads the register selected by [`Self::index`].
    fn read_data(&self) -> u16 {
        match self.index {
            index::ID => VBE_ID,
            index::XRES => self.xres,
            index::YRES => self.yres,
            index::BPP => self.bpp,
            index::ENABLE => self.enable,
            index::VIRT_WIDTH => self.virt_width,
            index::VIRT_HEIGHT => self.virt_height,
            index::X_OFFSET => self.x_offset,
            index::Y_OFFSET => self.y_offset,
            _ => 0,
        }
    }

    /// Serialises the complete Bochs DISPI register file.
    ///
    /// Layout: nine little-endian `u16` fields in declaration order
    /// (`index`, `xres`, `yres`, `bpp`, `virt_width`, `virt_height`,
    /// `x_offset`, `y_offset`, `enable`), 18 bytes total.
    pub fn snapshot_state(&self) -> Vec<u8> {
        let fields = [
            self.index,
            self.xres,
            self.yres,
            self.bpp,
            self.virt_width,
            self.virt_height,
            self.x_offset,
            self.y_offset,
            self.enable,
        ];
        let mut out = Vec::with_capacity(fields.len() * 2);
        for field in fields {
            out.extend_from_slice(&field.to_le_bytes());
        }
        out
    }

    /// Restores the state produced by [`Self::snapshot_state`].
    ///
    /// Rejects blobs whose length is not exactly 18 bytes or whose enable
    /// register has bits outside [`enable::MASK`].
    pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() != 18 {
            return false;
        }
        let mut fields = [0u16; 9];
        for (index, field) in fields.iter_mut().enumerate() {
            let offset = index * 2;
            *field = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        }
        if fields[8] & !enable::MASK != 0 {
            return false;
        }
        self.index = fields[0];
        self.xres = fields[1];
        self.yres = fields[2];
        self.bpp = fields[3];
        self.virt_width = fields[4];
        self.virt_height = fields[5];
        self.x_offset = fields[6];
        self.y_offset = fields[7];
        self.enable = fields[8];
        true
    }

    /// Validates the programmed mode and returns the LFB geometry.
    ///
    /// Returns `None` when the mode is disabled, the geometry is outside
    /// `1..=MAX_WIDTH` x `1..=MAX_HEIGHT`, the bpp is unsupported, the
    /// virtual screen is smaller than the visible area or the visible area
    /// falls outside it, or the resulting framebuffer exceeds
    /// [`MAX_LFB_BYTES`]. Unset (`0`) virtual dimensions default to the
    /// visible dimensions.
    pub fn config(&self) -> Option<LfbConfig> {
        if self.enable & enable::ENABLED == 0 {
            return None;
        }
        if self.xres == 0
            || self.yres == 0
            || self.xres > MAX_WIDTH
            || self.yres > MAX_HEIGHT
        {
            return None;
        }
        let format = PixelFormat::from_bpp(self.bpp)?;
        let virt_width = if self.virt_width == 0 {
            self.xres
        } else {
            self.virt_width
        };
        let virt_height = if self.virt_height == 0 {
            self.yres
        } else {
            self.virt_height
        };
        if virt_width < self.xres
            || virt_height < self.yres
            || virt_width > MAX_WIDTH
            || virt_height > MAX_HEIGHT
        {
            return None;
        }
        let right = self.x_offset.checked_add(self.xres)?;
        let bottom = self.y_offset.checked_add(self.yres)?;
        if right > virt_width || bottom > virt_height {
            return None;
        }
        let stride = u32::from(virt_width).checked_mul(format.bytes_per_pixel())?;
        let len = stride.checked_mul(u32::from(virt_height))?;
        if len > MAX_LFB_BYTES {
            return None;
        }
        Some(LfbConfig {
            base: LFB_BASE,
            width: self.xres,
            height: self.yres,
            bpp: self.bpp,
            stride,
            len,
            virt_width,
            virt_height,
            format,
        })
    }
}
