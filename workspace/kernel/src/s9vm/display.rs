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

//! s9vm : pure display model for the guest console.
//!
//! The model is host-testable: it knows nothing about the guest, the kernel
//! locks or the VGA hardware. The kernel feeds it guest text cells and a
//! cursor; it keeps a shadow copy, computes dirty rectangles and publishes a
//! [`VmmDisplayInfo`] snapshot.
//!
//! Scope (v1): x86 16/32-bit BIOS guests. Text mode VGA (80x25), VBE
//! linear-framebuffer pixels (including indexed 8 bpp decoded through the VGA
//! DAC palette), VGA mode 13h (320x200x8 linear) and planar 16-color VGA
//! modes (planar helpers below) are implemented; the kernel services the
//! `A0000-AFFFF` aperture and `REP` string accesses through the VGA model.
//! Windows/UEFI/OVMF guests are out of scope for v1; Linux
//! virtio-gpu/virtio-input is phase 4.
//! The boot/firmware side (phase 0) lives on a separate branch and maps the
//! fixed LFB window at `vbe::LFB_BASE` before `START`.
//!
//! Pixels are change-tracked with bounded 64x64 tile hashes instead of
//! storing a full framebuffer in the kernel: at most 16x12 = 192 tiles for
//! 1024x768, so the kernel only keeps `[u64; 192]` (a `Vec<u64>` capped at
//! [`MAX_PIXEL_TILES`]).
//!
//! Input mapping helpers ([`scancode_to_linux_key`], [`pointer_button_bits`],
//! [`pointer_to_absolute_axis`] and the pressed-key set helpers) live here so
//! they stay pure and host-testable.
//!
//! Absolute pointers use the virtio-input tablet for Linux guests (phase 4).

use alloc::{vec, vec::Vec};
use strat9_abi::vmm::{
    VmmDisplayInfo, VmmDisplayRect, VMM_DISPLAY_ABI_VERSION, VMM_DISPLAY_FLAG_CURSOR,
    VMM_DISPLAY_FLAG_FULL, VMM_DISPLAY_FORMAT_TEXT_CELLS, VMM_DISPLAY_FORMAT_XRGB8888,
    VMM_DISPLAY_MAX_RECTS, VMM_DISPLAY_MODE_OFF, VMM_DISPLAY_MODE_PIXELS,
    VMM_DISPLAY_MODE_TEXT,
};

/// Maximum pixel width accepted by [`DisplayModel::sync_pixels`].
pub const MAX_PIXEL_WIDTH: u32 = 1024;
/// Maximum pixel height accepted by [`DisplayModel::sync_pixels`].
pub const MAX_PIXEL_HEIGHT: u32 = 768;
/// Side length of one dirty-tracking pixel tile.
pub const PIXEL_TILE: u32 = 64;
/// Maximum number of tiles for a 1024x768 screen (16x12).
pub const MAX_PIXEL_TILES: usize = 192;
/// FNV-1a 64-bit offset basis used for tile hashes.
pub const HASH_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime used for tile hashes.
pub const HASH_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Hashes `bytes` into `hash` with FNV-1a (64-bit, word-wise).
pub fn hash_bytes(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut index = 0usize;
    while index + 8 <= bytes.len() {
        let word = u64::from_le_bytes([
            bytes[index],
            bytes[index + 1],
            bytes[index + 2],
            bytes[index + 3],
            bytes[index + 4],
            bytes[index + 5],
            bytes[index + 6],
            bytes[index + 7],
        ]);
        hash = (hash ^ word).wrapping_mul(HASH_PRIME);
        index += 8;
    }
    while index < bytes.len() {
        hash = (hash ^ bytes[index] as u64).wrapping_mul(HASH_PRIME);
        index += 1;
    }
    hash
}

/// Outcome of one [`DisplayModel::sync_text`] call.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplaySync {
    /// Sequence after the sync (unchanged when nothing moved).
    pub seq: u32,
    /// True when cells or cursor changed.
    pub changed: bool,
    /// True when the caller must repaint the whole display.
    pub full: bool,
    /// Dirty rectangles produced by this sync (empty when unchanged).
    pub rects: Vec<VmmDisplayRect>,
}

/// Shadow model of one world's display.
///
/// Text mode stores one `u16` per cell (low byte = character, high byte =
/// attribute), matching the VGA text plane format. The same structure carries
/// `mode`, `format` and `stride` so a later pixel backend can reuse the ABI
/// without changing [`DisplayModel::info`].
pub struct DisplayModel {
    cols: u32,
    rows: u32,
    /// Text-mode geometry remembered across pixel-mode switches.
    text_cols: u32,
    text_rows: u32,
    mode: u32,
    format: u32,
    stride: u32,
    /// Shadow copy of the cell grid (`cols * rows` cells).
    shadow: Vec<u16>,
    /// Previous tile hashes in pixel mode (`tiles_x * tiles_y` entries).
    pixel_tiles: Vec<u64>,
    seq: u32,
    cursor_x: u16,
    cursor_y: u16,
    cursor_visible: bool,
    initialized: bool,
    pending: Vec<VmmDisplayRect>,
    full_pending: bool,
}

impl DisplayModel {
    /// Creates a text-mode model of `cols × rows` cells.
    ///
    /// The default VGA grid is 80×25; 80×50 is selected by passing `rows = 50`.
    pub fn new_text(cols: u32, rows: u32) -> Self {
        Self {
            cols,
            rows,
            text_cols: cols,
            text_rows: rows,
            mode: VMM_DISPLAY_MODE_TEXT,
            format: VMM_DISPLAY_FORMAT_TEXT_CELLS,
            stride: cols.saturating_mul(2),
            shadow: Vec::new(),
            pixel_tiles: Vec::new(),
            seq: 0,
            cursor_x: 0,
            cursor_y: 0,
            cursor_visible: false,
            initialized: false,
            pending: Vec::new(),
            full_pending: false,
        }
    }

    /// Current sequence number.
    pub fn seq(&self) -> u32 {
        self.seq
    }

    /// Marks the display unavailable (framebuffer not mapped, or an
    /// unsupported pixel format): mode OFF, no pending update. A later
    /// successful sync starts over with a full repaint.
    pub fn set_off(&mut self) {
        let was_active = self.mode != VMM_DISPLAY_MODE_OFF;
        self.mode = VMM_DISPLAY_MODE_OFF;
        self.stride = 0;
        self.shadow.clear();
        self.pixel_tiles.clear();
        self.initialized = false;
        self.pending.clear();
        self.full_pending = false;
        self.cursor_visible = false;
        if was_active {
            self.seq = self.seq.wrapping_add(1);
        }
    }

    /// Current display mode (`VMM_DISPLAY_MODE_*`).
    pub fn mode(&self) -> u32 {
        self.mode
    }

    /// Current pixel format (`VMM_DISPLAY_FORMAT_*`).
    pub fn format(&self) -> u32 {
        self.format
    }

    /// Display width in cells (text) or pixels (pixels).
    pub fn width(&self) -> u32 {
        self.cols
    }

    /// Display height in cells (text) or pixels (pixels).
    pub fn height(&self) -> u32 {
        self.rows
    }

    /// Public row stride in bytes.
    pub fn stride(&self) -> u32 {
        self.stride
    }

    /// Synchronizes the model with the guest text grid and cursor.
    ///
    /// The first sync always reports a full update. Later syncs compare
    /// against the shadow and emit dirty cell rectangles (runs merged
    /// vertically when they align), capped at [`VMM_DISPLAY_MAX_RECTS`]; an
    /// overflow degrades to one full-screen rectangle plus
    /// [`VMM_DISPLAY_FLAG_FULL`]. `seq` advances only when cells or cursor
    /// changed.
    pub fn sync_text(
        &mut self,
        cells: &[u16],
        cursor_x: u16,
        cursor_y: u16,
        cursor_visible: bool,
    ) -> DisplaySync {
        if self.mode != VMM_DISPLAY_MODE_TEXT {
            // Text <-> pixels transition: restore the text grid geometry,
            // reset shadow state and force a full repaint on the new mode.
            self.cols = self.text_cols;
            self.rows = self.text_rows;
            self.shadow.clear();
            self.pixel_tiles.clear();
            self.initialized = false;
            self.pending.clear();
            self.full_pending = false;
            self.cursor_visible = false;
            self.cursor_x = 0;
            self.cursor_y = 0;
        }
        let total = (self.cols as usize).saturating_mul(self.rows as usize);
        let mut rects: Vec<VmmDisplayRect> = Vec::new();
        let mut overflow = false;
        let mut changed;
        let full_rect = VmmDisplayRect {
            x: 0,
            y: 0,
            width: self.cols,
            height: self.rows,
        };

        self.mode = VMM_DISPLAY_MODE_TEXT;
        self.format = VMM_DISPLAY_FORMAT_TEXT_CELLS;
        self.stride = self.cols.saturating_mul(2);

        if !self.initialized {
            self.shadow.clear();
            self.shadow.reserve(total);
            for index in 0..total {
                self.shadow.push(cells.get(index).copied().unwrap_or(0));
            }
            self.initialized = true;
            changed = true;
            overflow = true;
        } else {
            for y in 0..self.rows {
                let row = (y as usize).saturating_mul(self.cols as usize);
                let mut run_start: Option<u32> = None;
                for x in 0..=self.cols {
                    let differs = if x < self.cols {
                        let index = row + x as usize;
                        let new_cell = cells.get(index).copied().unwrap_or(0);
                        if new_cell != self.shadow[index] {
                            self.shadow[index] = new_cell;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if differs {
                        if run_start.is_none() {
                            run_start = Some(x);
                        }
                    } else if let Some(start) = run_start.take() {
                        push_rect(
                            &mut rects,
                            &mut overflow,
                            VmmDisplayRect {
                                x: start,
                                y,
                                width: x - start,
                                height: 1,
                            },
                        );
                    }
                }
            }
            changed = !rects.is_empty() || overflow;
        }

        let old_cursor = (self.cursor_x, self.cursor_y, self.cursor_visible);
        let new_cursor = (cursor_x, cursor_y, cursor_visible);
        if old_cursor != new_cursor && self.initialized {
            let cursor_changed = old_cursor != new_cursor;
            if cursor_changed {
                // Cursor cells are dirty too so a cell renderer can erase and
                // draw the cursor without a full update.
                let (old_x, old_y, old_visible) = old_cursor;
                if old_visible && old_x < self.cols as u16 && old_y < self.rows as u16 {
                    push_rect(
                        &mut rects,
                        &mut overflow,
                        VmmDisplayRect {
                            x: old_x as u32,
                            y: old_y as u32,
                            width: 1,
                            height: 1,
                        },
                    );
                }
                if cursor_visible && cursor_x < self.cols as u16 && cursor_y < self.rows as u16 {
                    push_rect(
                        &mut rects,
                        &mut overflow,
                        VmmDisplayRect {
                            x: cursor_x as u32,
                            y: cursor_y as u32,
                            width: 1,
                            height: 1,
                        },
                    );
                }
            }
            self.cursor_x = cursor_x;
            self.cursor_y = cursor_y;
            self.cursor_visible = cursor_visible;
            changed = true;
        } else {
            self.cursor_x = cursor_x;
            self.cursor_y = cursor_y;
            self.cursor_visible = cursor_visible;
        }

        if !changed {
            return DisplaySync {
                seq: self.seq,
                changed: false,
                full: false,
                rects: Vec::new(),
            };
        }

        if overflow {
            rects.clear();
            rects.push(full_rect);
        }
        self.seq = self.seq.wrapping_add(1);
        self.full_pending = overflow;
        self.pending = rects.clone();
        DisplaySync {
            seq: self.seq,
            changed: true,
            full: overflow,
            rects,
        }
    }

    /// Synchronizes the pixel model from guest framebuffer tile hashes.
    ///
    /// `tile_hashes` holds one hash per 64x64 tile in row-major order
    /// (`tiles_x * tiles_y`, at most [`MAX_PIXEL_TILES`]). Invalid geometry or
    /// a mismatched hash count leaves the model untouched and reports no
    /// change. The first sync, a geometry change, a text->pixels transition or
    /// a full-screen change reports one full-screen rectangle with
    /// [`VMM_DISPLAY_FLAG_FULL`]; otherwise dirty tiles become pixel
    /// rectangles, merged vertically when aligned (at most
    /// [`VMM_DISPLAY_MAX_RECTS`], overflow degrades to full-screen).
    ///
    /// `stride` is the public XRGB8888 row stride and must equal `width * 4`.
    pub fn sync_pixels(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        tile_hashes: &[u64],
    ) -> DisplaySync {
        if width == 0
            || height == 0
            || width > MAX_PIXEL_WIDTH
            || height > MAX_PIXEL_HEIGHT
        {
            return self.unchanged();
        }
        if stride != width.saturating_mul(4) {
            return self.unchanged();
        }
        let tiles_x = div_ceil_pixel(width);
        let tiles_y = div_ceil_pixel(height);
        let expected = (tiles_x as usize).saturating_mul(tiles_y as usize);
        if expected == 0 || expected > MAX_PIXEL_TILES || tile_hashes.len() != expected {
            return self.unchanged();
        }
        let full_rect = VmmDisplayRect {
            x: 0,
            y: 0,
            width,
            height,
        };
        let config_changed = self.mode != VMM_DISPLAY_MODE_PIXELS
            || self.cols != width
            || self.rows != height
            || self.stride != stride
            || self.pixel_tiles.len() != expected
            || !self.initialized;
        if config_changed {
            self.cols = width;
            self.rows = height;
            self.mode = VMM_DISPLAY_MODE_PIXELS;
            self.format = VMM_DISPLAY_FORMAT_XRGB8888;
            self.stride = stride;
            self.shadow.clear();
            self.pixel_tiles.clear();
            self.pixel_tiles.extend_from_slice(tile_hashes);
            self.initialized = true;
            self.cursor_x = 0;
            self.cursor_y = 0;
            self.cursor_visible = false;
            self.seq = self.seq.wrapping_add(1);
            self.full_pending = true;
            self.pending = vec![full_rect];
            return DisplaySync {
                seq: self.seq,
                changed: true,
                full: true,
                rects: vec![full_rect],
            };
        }

        let mut rects: Vec<VmmDisplayRect> = Vec::new();
        let mut overflow = false;
        let mut dirty_tiles = 0usize;
        for ty in 0..tiles_y {
            for tx in 0..tiles_x {
                let index = (ty as usize) * (tiles_x as usize) + tx as usize;
                if tile_hashes[index] == self.pixel_tiles[index] {
                    continue;
                }
                self.pixel_tiles[index] = tile_hashes[index];
                dirty_tiles += 1;
                let x = tx.saturating_mul(PIXEL_TILE);
                let y = ty.saturating_mul(PIXEL_TILE);
                push_rect(
                    &mut rects,
                    &mut overflow,
                    VmmDisplayRect {
                        x,
                        y,
                        width: core::cmp::min(PIXEL_TILE, width - x),
                        height: core::cmp::min(PIXEL_TILE, height - y),
                    },
                );
            }
        }
        if dirty_tiles == 0 && !overflow {
            return self.unchanged();
        }
        let full = overflow || dirty_tiles == expected;
        if full {
            rects.clear();
            rects.push(full_rect);
        }
        self.seq = self.seq.wrapping_add(1);
        self.full_pending = full;
        self.pending = rects.clone();
        DisplaySync {
            seq: self.seq,
            changed: true,
            full,
            rects,
        }
    }

    fn unchanged(&self) -> DisplaySync {
        DisplaySync {
            seq: self.seq,
            changed: false,
            full: false,
            rects: Vec::new(),
        }
    }

    /// Builds the ABI snapshot, including pending dirty rectangles.
    ///
    /// Consume the pending update with [`DisplayModel::take_update`] once the
    /// snapshot has been reported, so the next snapshot only reports newer
    /// changes.
    pub fn info(&self) -> VmmDisplayInfo {
        let mut rects = [VmmDisplayRect::default(); VMM_DISPLAY_MAX_RECTS];
        let count = self.pending.len().min(VMM_DISPLAY_MAX_RECTS);
        for (dst, src) in rects.iter_mut().zip(self.pending.iter().take(count)) {
            *dst = *src;
        }
        let mut flags = 0;
        if self.cursor_visible {
            flags |= VMM_DISPLAY_FLAG_CURSOR;
        }
        if self.full_pending {
            flags |= VMM_DISPLAY_FLAG_FULL;
        }
        VmmDisplayInfo {
            abi_version: VMM_DISPLAY_ABI_VERSION,
            mode: self.mode,
            format: self.format,
            flags,
            seq: self.seq,
            width: self.cols,
            height: self.rows,
            stride: self.stride,
            cursor_x: self.cursor_x as u32,
            cursor_y: self.cursor_y as u32,
            rect_count: count as u32,
            rects,
        }
    }

    /// Drains the pending dirty rectangles and clears the full flag.
    pub fn take_update(&mut self) -> Vec<VmmDisplayRect> {
        self.full_pending = false;
        let mut rects = vec![];
        core::mem::swap(&mut rects, &mut self.pending);
        rects
    }

    /// Reads a bounded rectangle of cells (row-major, `width * height`
    /// entries). Returns `None` when the rectangle is empty or out of the
    /// grid, or before the first sync.
    pub fn read_cells(&self, x: u32, y: u32, width: u32, height: u32) -> Option<Vec<u16>> {
        if width == 0 || height == 0 {
            return None;
        }
        let right = x.checked_add(width)?;
        let bottom = y.checked_add(height)?;
        if right > self.cols || bottom > self.rows {
            return None;
        }
        if self.shadow.len() != (self.cols as usize).saturating_mul(self.rows as usize) {
            return None;
        }
        let mut out = Vec::with_capacity((width as usize).saturating_mul(height as usize));
        for row in y..bottom {
            let start = (row as usize).saturating_mul(self.cols as usize) + x as usize;
            let end = start + width as usize;
            out.extend_from_slice(&self.shadow[start..end]);
        }
        Some(out)
    }
}

/// Copies up to `out.len()` bytes from the little-endian `u16` cell payload
/// starting at byte `offset` (which may fall mid-cell).
///
/// Returns the number of bytes copied, or `None` when `offset` is at or past
/// the payload end.
pub fn copy_cells_bytes(cells: &[u16], offset: usize, out: &mut [u8]) -> Option<usize> {
    let total = cells.len().checked_mul(2)?;
    if offset >= total {
        return None;
    }
    let count = core::cmp::min(out.len(), total - offset);
    for (index, byte) in out.iter_mut().take(count).enumerate() {
        let byte_index = offset + index;
        let cell = cells[byte_index / 2];
        *byte = if byte_index % 2 == 0 {
            (cell & 0xFF) as u8
        } else {
            (cell >> 8) as u8
        };
    }
    Some(count)
}

/// Copies up to `out.len()` bytes from the little-endian `u32` XRGB8888
/// pixel payload starting at byte `offset` (which may fall mid-pixel).
///
/// Returns the number of bytes copied, or `None` when `offset` is at or past
/// the payload end.
pub fn copy_pixel_bytes(pixels: &[u32], offset: usize, out: &mut [u8]) -> Option<usize> {
    let total = pixels.len().checked_mul(4)?;
    if offset >= total {
        return None;
    }
    let count = core::cmp::min(out.len(), total - offset);
    for (index, byte) in out.iter_mut().take(count).enumerate() {
        let byte_index = offset + index;
        let pixel = pixels[byte_index / 4];
        *byte = match byte_index % 4 {
            0 => (pixel & 0xFF) as u8,
            1 => ((pixel >> 8) & 0xFF) as u8,
            2 => ((pixel >> 16) & 0xFF) as u8,
            _ => 0,
        };
    }
    Some(count)
}

/// Decodes one palette index to `0x00RRGGBB` XRGB8888 using an R,G,B palette
/// of 256 entries (`768` bytes, already 8-bit expanded).
pub fn decode_indexed_pixel(index: u8, palette: &[u8; 768]) -> u32 {
    let base = index as usize * 3;
    (u32::from(palette[base]) << 16)
        | (u32::from(palette[base + 1]) << 8)
        | u32::from(palette[base + 2])
}

/// Byte offset inside one VGA plane for planar pixel `(x, y)` at `width`.
pub const fn planar_byte_index(width: u16, x: u32, y: u32) -> usize {
    (y * ((width as u32 + 7) / 8) + (x >> 3)) as usize
}

/// Bit mask inside a VGA plane byte for horizontal pixel `x` (MSB leftmost).
pub const fn planar_bit(x: u32) -> u8 {
    1 << (7 - (x & 7))
}

/// Builds the 4-bit planar color index from the four plane bytes at one byte
/// offset, honouring the attribute controller color-plane enable mask.
pub fn planar_color_index(plane_bytes: [u8; 4], bit: u8, color_plane_enable: u8) -> u8 {
    let mut index = 0u8;
    for plane in 0..4usize {
        if color_plane_enable & (1 << plane) != 0 && plane_bytes[plane] & bit != 0 {
            index |= 1 << plane;
        }
    }
    index
}

/// Converts a planar 16-color pixel through the attribute palette (full 8-bit
/// DAC index, including color-page bits) and DAC palette to `0x00RRGGBB`
/// XRGB8888.
pub fn planar_pixel_xrgb(
    plane_bytes: [u8; 4],
    bit: u8,
    color_plane_enable: u8,
    attribute_palette: &[u8; 16],
    palette: &[u8; 768],
) -> u32 {
    let index = planar_color_index(plane_bytes, bit, color_plane_enable);
    let dac_index = attribute_palette[usize::from(index & 0x0F)];
    decode_indexed_pixel(dac_index, palette)
}

/// Decodes one source pixel to `0x00RRGGBB` XRGB8888, using `palette` for the
/// palette-indexed 8 bpp layout.
pub fn decode_source_pixel_with_palette(
    src: &[u8],
    bpp: u16,
    palette: &[u8; 768],
) -> Option<u32> {
    if bpp == 8 {
        let index = *src.first()?;
        return Some(decode_indexed_pixel(index, palette));
    }
    decode_source_pixel(src, bpp)
}

/// Decodes one source pixel (little-endian bytes, `bpp` bits per pixel) to
/// `0x00RRGGBB` XRGB8888.
///
/// Supports the direct-colour VBE layouts (32/24/16/15 bpp) used by
/// `vbe::PixelFormat`; palette-indexed 8 bpp needs
/// [`decode_source_pixel_with_palette`]. Returns `None` for an unsupported
/// depth.
pub fn decode_source_pixel(src: &[u8], bpp: u16) -> Option<u32> {
    match bpp {
        32 => {
            if src.len() < 4 {
                return None;
            }
            let value = u32::from_le_bytes([src[0], src[1], src[2], src[3]]);
            Some(value & 0x00FF_FFFF)
        }
        24 => {
            if src.len() < 3 {
                return None;
            }
            Some(
                (u32::from(src[2]) << 16)
                    | (u32::from(src[1]) << 8)
                    | u32::from(src[0]),
            )
        }
        16 => {
            if src.len() < 2 {
                return None;
            }
            let value = u16::from_le_bytes([src[0], src[1]]);
            let r5 = u32::from((value >> 11) & 0x1F);
            let g6 = u32::from((value >> 5) & 0x3F);
            let b5 = u32::from(value & 0x1F);
            let r = (r5 << 3) | (r5 >> 2);
            let g = (g6 << 2) | (g6 >> 4);
            let b = (b5 << 3) | (b5 >> 2);
            Some((r << 16) | (g << 8) | b)
        }
        15 => {
            if src.len() < 2 {
                return None;
            }
            let value = u16::from_le_bytes([src[0], src[1]]);
            let r5 = u32::from((value >> 10) & 0x1F);
            let g5 = u32::from((value >> 5) & 0x1F);
            let b5 = u32::from(value & 0x1F);
            let r = (r5 << 3) | (r5 >> 2);
            let g = (g5 << 3) | (g5 >> 2);
            let b = (b5 << 3) | (b5 >> 2);
            Some((r << 16) | (g << 8) | b)
        }
        _ => None,
    }
}

/// Maps a PS/2 set-1 scancode (make code; an optional `0xE0` high prefix is
/// ignored) to a Linux `KEY_*` code used by virtio-input.
///
/// Covers letters A-Z, digits 0-9, Enter, Esc, Backspace, Tab, Space,
/// Shift/Ctrl/Alt, arrows, F1-F12 and the common punctuation keys.
pub fn scancode_to_linux_key(code: u16) -> Option<u16> {
    let scan = (code & 0xFF) as u8;
    let key = match scan {
        0x01 => 1,   // KEY_ESC
        0x02 => 2,   // KEY_1
        0x03 => 3,   // KEY_2
        0x04 => 4,   // KEY_3
        0x05 => 5,   // KEY_4
        0x06 => 6,   // KEY_5
        0x07 => 7,   // KEY_6
        0x08 => 8,   // KEY_7
        0x09 => 9,   // KEY_8
        0x0A => 10,  // KEY_9
        0x0B => 11,  // KEY_0
        0x0C => 12,  // KEY_MINUS
        0x0D => 13,  // KEY_EQUAL
        0x0E => 14,  // KEY_BACKSPACE
        0x0F => 15,  // KEY_TAB
        0x10 => 16,  // KEY_Q
        0x11 => 17,  // KEY_W
        0x12 => 18,  // KEY_E
        0x13 => 19,  // KEY_R
        0x14 => 20,  // KEY_T
        0x15 => 21,  // KEY_Y
        0x16 => 22,  // KEY_U
        0x17 => 23,  // KEY_I
        0x18 => 24,  // KEY_O
        0x19 => 25,  // KEY_P
        0x1A => 26,  // KEY_LEFTBRACE
        0x1B => 27,  // KEY_RIGHTBRACE
        0x1C | 0x60 => 28, // KEY_ENTER
        0x1D => 29,  // KEY_LEFTCTRL
        0x1E => 30,  // KEY_A
        0x1F => 31,  // KEY_S
        0x20 => 32,  // KEY_D
        0x21 => 33,  // KEY_F
        0x22 => 34,  // KEY_G
        0x23 => 35,  // KEY_H
        0x24 => 36,  // KEY_J
        0x25 => 37,  // KEY_K
        0x26 => 38,  // KEY_L
        0x27 => 39,  // KEY_SEMICOLON
        0x28 => 40,  // KEY_APOSTROPHE
        0x29 => 41,  // KEY_GRAVE
        0x2A => 42,  // KEY_LEFTSHIFT
        0x2B => 43,  // KEY_BACKSLASH
        0x2C => 44,  // KEY_Z
        0x2D => 45,  // KEY_X
        0x2E => 46,  // KEY_C
        0x2F => 47,  // KEY_V
        0x30 => 48,  // KEY_B
        0x31 => 49,  // KEY_N
        0x32 => 50,  // KEY_M
        0x33 => 51,  // KEY_COMMA
        0x34 => 52,  // KEY_DOT
        0x35 => 53,  // KEY_SLASH
        0x36 => 54,  // KEY_RIGHTSHIFT
        0x37 => 55,  // KEY_KPASTERISK
        0x38 => 56,  // KEY_LEFTALT
        0x39 => 57,  // KEY_SPACE
        0x3A => 58,  // KEY_CAPSLOCK
        0x3B => 59,  // KEY_F1
        0x3C => 60,  // KEY_F2
        0x3D => 61,  // KEY_F3
        0x3E => 62,  // KEY_F4
        0x3F => 63,  // KEY_F5
        0x40 => 64,  // KEY_F6
        0x41 => 65,  // KEY_F7
        0x42 => 66,  // KEY_F8
        0x43 => 67,  // KEY_F9
        0x44 => 68,  // KEY_F10
        0x45 => 69,  // KEY_NUMLOCK
        0x46 => 70,  // KEY_SCROLLLOCK
        0x47 => 102, // KEY_HOME
        0x48 => 103, // KEY_UP
        0x49 => 104, // KEY_PAGEUP
        0x4B => 105, // KEY_LEFT
        0x4D => 106, // KEY_RIGHT
        0x4F => 107, // KEY_END
        0x50 => 108, // KEY_DOWN
        0x51 => 109, // KEY_PAGEDOWN
        0x52 => 110, // KEY_INSERT
        0x53 => 111, // KEY_DELETE
        0x57 => 87,  // KEY_F11
        0x58 => 88,  // KEY_F12
        _ => return None,
    };
    Some(key)
}

/// Extracts the PS/2 button mask from display pointer `flags`:
/// event bits 1/2/3 (left/right/middle) become bits 0/1/2.
pub fn pointer_button_bits(flags: u8) -> u8 {
    (flags >> 1) & 0x07
}

/// Maps an absolute coordinate (0..=65535 convention, clamped) to the
/// virtio-input tablet range 0..=32767.
pub fn pointer_to_absolute_axis(value: i32) -> u16 {
    if value <= 0 {
        return 0;
    }
    if value >= 65535 {
        return 32767;
    }
    ((value as u32) * 32767 / 65535) as u16
}

/// Records a pressed key code, bounded to `max` distinct entries.
///
/// Returns `true` when the code was newly inserted.
pub fn pressed_insert(pressed: &mut Vec<u16>, code: u16, max: usize) -> bool {
    if pressed.contains(&code) {
        return false;
    }
    if pressed.len() >= max {
        return false;
    }
    pressed.push(code);
    true
}

/// Removes a released key code from the pressed set.
pub fn pressed_remove(pressed: &mut Vec<u16>, code: u16) {
    if let Some(index) = pressed.iter().position(|queued| *queued == code) {
        pressed.remove(index);
    }
}

/// Drains the pressed set, returning the codes to release.
pub fn pressed_release_all(pressed: &mut Vec<u16>) -> Vec<u16> {
    core::mem::take(pressed)
}

fn div_ceil_pixel(value: u32) -> u32 {
    (value + PIXEL_TILE - 1) / PIXEL_TILE
}

/// Inserts a dirty rectangle, merging it vertically with an aligned previous
/// row rectangle. Sets `overflow` (and clears the list) past the ABI cap.
fn push_rect(rects: &mut Vec<VmmDisplayRect>, overflow: &mut bool, rect: VmmDisplayRect) {
    if *overflow {
        return;
    }
    for existing in rects.iter_mut() {
        if existing.x == rect.x
            && existing.width == rect.width
            && existing.y.saturating_add(existing.height) == rect.y
        {
            existing.height = existing.height.saturating_add(rect.height);
            return;
        }
    }
    if rects.len() >= VMM_DISPLAY_MAX_RECTS {
        *overflow = true;
        rects.clear();
        return;
    }
    rects.push(rect);
}
