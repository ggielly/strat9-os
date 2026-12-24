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

use super::{
    api::current_ui_scale,
    cursor::{CursorManager, CURSOR_H, CURSOR_PIXELS, CURSOR_W, TEXT_CURSOR_MAX_DIM},
    font::{parse_psf, parse_psf2_unicode_map, FontInfo, FONT_PSF},
    scrollback::{SbCell, ScrollbackBuffer},
    types::*,
};
use crate::framebuffer::{CanvasBuffer, DirtyRectSet, MAX_DIRTY_RECTS};
use alloc::vec::Vec;
use ansi_sgr::SgrState;
use core::{
    fmt,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};

pub(crate) static PRESENTED_FRAMES: AtomicU64 = AtomicU64::new(0);
pub(crate) static DOUBLE_BUFFER_MODE: AtomicBool = AtomicBool::new(false);
pub(crate) static VGA_PRESENT_REGION_COUNT: AtomicU64 = AtomicU64::new(0);
pub(crate) static VGA_PRESENT_PIXEL_COUNT: AtomicU64 = AtomicU64::new(0);

/// Core framebuffer terminal writer: owns the VGA text-mode state machine,
/// glyph cache, scrollback ring-buffer, hardware/software cursors, and
/// pixel-level rendering helpers.
const SCROLLBAR_W: usize = 12;

use crate::framebuffer::RgbColor;

#[derive(Clone, Copy)]
pub(crate) struct ClipRect {
    x: usize,
    y: usize,
    w: usize,
    h: usize,
}

/// Persistent ANSI parser state.
///
/// `write_bytes` is called once per formatting fragment, so an escape
/// sequence can be split across calls (`vga_print!("\x1b[{}m", 31)` feeds
/// `"\x1b["`, `"31"`, `"m"`). The state must therefore live in the writer,
/// not in a local of `write_bytes`.
#[derive(Clone, Copy)]
enum AnsiState {
    /// Plain text.
    Ground,
    /// Saw `ESC`.
    Esc,
    /// Inside `ESC [ ...`.
    Csi {
        params: [u8; 16],
        len: usize,
        valid: bool,
    },
    /// Inside `ESC ] ...` (OSC), terminated by BEL or `ESC \`.
    Osc,
    /// Saw `ESC` inside OSC.
    OscEsc,
}

// Mouse cursor (X arrow, 12×16) ==================================================================================================================================

// Selection clipboard ==========================================================================================================================================================================
const CLIPBOARD_CAP: usize = 8192;
static CLIPBOARD: spin::Mutex<([u8; CLIPBOARD_CAP], usize)> =
    spin::Mutex::new(([0u8; CLIPBOARD_CAP], 0));

/// Store the selection text in the single kernel clipboard.
///
/// `try_lock` semantics: a contended clipboard drops the copy instead of
/// stalling the console. Truncation can cut a UTF-8 character at the cap.
pub(crate) fn clipboard_store(bytes: &[u8]) {
    let Some(mut clip) = CLIPBOARD.try_lock() else {
        return;
    };
    let n = bytes.len().min(CLIPBOARD_CAP);
    clip.0[..n].copy_from_slice(&bytes[..n]);
    clip.1 = n;
}

/// Copy the clipboard into `buf`, returning the number of bytes written.
pub(crate) fn clipboard_load(buf: &mut [u8]) -> usize {
    let Some(clip) = CLIPBOARD.try_lock() else {
        return 0;
    };
    let n = clip.1.min(buf.len());
    buf[..n].copy_from_slice(&clip.0[..n]);
    n
}

pub struct VgaWriter {
    pub(crate) enabled: bool,
    /// Shared double-buffered framebuffer canvas (None before init).
    pub(crate) canvas: Option<CanvasBuffer>,
    /// Pixel format (pack_rgb/unpack_color helpers).
    pub(crate) fmt: PixelFormat,

    pub(crate) cols: usize,
    pub(crate) rows: usize,
    pub(crate) col: usize,
    pub(crate) row: usize,

    pub(crate) fg: u32,
    pub(crate) bg: u32,
    /// Foreground override set by an ANSI SGR sequence, `None` when unset.
    sgr_fg: Option<u32>,
    /// Background override set by an ANSI SGR sequence, `None` when unset.
    sgr_bg: Option<u32>,
    /// Resolved SGR state behind the packed overrides above.
    sgr: SgrState,
    /// Persistent ANSI parser state across `write_bytes` fragments.
    ansi: AnsiState,

    pub(crate) font: &'static [u8],
    pub(crate) font_info: FontInfo,
    pub(crate) glyph_mask_cache: Vec<u8>,
    pub(crate) unicode_map: Vec<(u32, usize)>,
    pub(crate) status_bar_height: usize,
    /// Reserved boot HUD band height (progress label + bar). Zero once boot ends.
    pub(crate) hud_height: usize,
    pub(crate) clip: ClipRect,

    /// Scrollback ring-buffer.
    pub(crate) sb: ScrollbackBuffer,
    pub(crate) scroll_offset: usize,
    /// Absolute line target for the eased wheel scroll (`None` when idle).
    pub(crate) scroll_anim_target: Option<usize>,
    /// Last scrollbar geometry `(total, scroll_offset, view_rows)`.
    /// `usize::MAX` forces the next draw to repaint the whole strip.
    sb_cache: (usize, usize, usize),

    // Live text damage is stored as cells, not repeatedly rasterized pixels.
    // Rows form a ring: scrolling only rotates the head and clears one row.
    console_cells: Vec<SbCell>,
    console_dirty_cells: Vec<bool>,
    console_row_head: usize,
    console_pending_scroll: usize,
    console_pending: bool,

    /// Mouse + text cursor manager.
    pub(crate) cursor: CursorManager,

    // Text selection
    pub(crate) sel_active: bool,
    pub(crate) sel_start_row: usize,
    pub(crate) sel_start_col: usize,
    pub(crate) sel_end_row: usize,
    pub(crate) sel_end_col: usize,
    pub(crate) prepared_row_cells: Vec<(usize, u32, u32)>,

    /// When true, `end_viewport_render()` defers present : only marks dirty.
    /// The display server (or explicit `flush_display()`) triggers the actual present.
    pub(crate) console_defer_present: bool,
}

unsafe impl Send for VgaWriter {}

// ANSI SGR foreground/background support ==========================================================================================================================
//
// Userspace loggers emit `ESC [ ... m`. The colour subset is parsed by the
// shared `ansi_sgr` crate; this writer only keeps the resolved overrides
// packed for the framebuffer format.

/// Short helpers to access the optional canvas without repeating unwrap.
impl VgaWriter {
    #[inline]
    fn can(&self) -> &CanvasBuffer {
        self.canvas
            .as_ref()
            .expect("VgaWriter canvas not initialized")
    }

    #[inline]
    fn canm(&mut self) -> &mut CanvasBuffer {
        self.canvas
            .as_mut()
            .expect("VgaWriter canvas not initialized")
    }
}

impl VgaWriter {
    /// Maximum capacity of the scrollback ring buffer.
    #[allow(dead_code)] // Retained scrollback capacity helper.
    pub(crate) fn sb_capacity(&self) -> usize {
        self.sb.capacity(self.rows)
    }

    pub(crate) fn sb_row_at(&self, logical_idx: usize) -> Option<&Vec<SbCell>> {
        self.sb.row_at(logical_idx)
    }

    #[allow(dead_code)] // Retained scrollback row insertion helper.
    pub(crate) fn sb_push_row(&mut self, row: Vec<SbCell>) {
        let rows = self.rows;
        self.sb.push_row(row, rows);
    }

    pub(crate) fn build_glyph_mask_cache(font: &'static [u8], info: &FontInfo) -> Vec<u8> {
        let glyph_pixels = info.glyph_w.saturating_mul(info.glyph_h);
        let total_pixels = info.glyph_count.saturating_mul(glyph_pixels);
        let mut cache = Vec::with_capacity(total_pixels);
        if glyph_pixels == 0 || info.glyph_count == 0 {
            return cache;
        }

        let row_bytes = info.glyph_w.div_ceil(8);
        for glyph_index in 0..info.glyph_count {
            let start = info.data_offset + glyph_index * info.bytes_per_glyph;
            let end = start.saturating_add(info.bytes_per_glyph);
            if end > font.len() {
                cache.resize(cache.len().saturating_add(glyph_pixels), 0);
                continue;
            }
            let glyph_ptr = font[start..end].as_ptr();
            for gy in 0..info.glyph_h {
                for gx in 0..info.glyph_w {
                    let byte_idx = gy * row_bytes + gx / 8;
                    // `bytes_per_glyph` comes from the font header and may be
                    // smaller than the declared geometry: never read past the
                    // glyph (or, for the last one, past the font buffer).
                    let bit = byte_idx < info.bytes_per_glyph && {
                        let byte = unsafe { *glyph_ptr.add(byte_idx) };
                        (byte & (0x80u8 >> (gx % 8))) != 0
                    };
                    cache.push(if bit { 1 } else { 0 });
                }
            }
        }
        cache
    }

    pub(crate) fn glyph_mask_slice(&self, glyph_index: usize) -> Option<&[u8]> {
        let glyph_pixels = self
            .font_info
            .glyph_w
            .saturating_mul(self.font_info.glyph_h);
        if glyph_pixels == 0 {
            return None;
        }
        let start = glyph_index.checked_mul(glyph_pixels)?;
        let end = start.checked_add(glyph_pixels)?;
        self.glyph_mask_cache.get(start..end)
    }

    /// Glyph for a codepoint, binary-searching the sorted unicode map.
    #[inline]
    fn unicode_glyph(&self, cp: u32) -> Option<usize> {
        self.unicode_map
            .binary_search_by_key(&cp, |(u, _)| *u)
            .ok()
            .map(|i| self.unicode_map[i].1)
    }

    /// Existing glyph for `ch`, without the '?' fallback of
    /// [`Self::glyph_index_for_char`].
    fn lookup_glyph(&self, ch: char) -> Option<usize> {
        if ch.is_ascii() && (ch as usize) < self.font_info.glyph_count {
            return Some(ch as usize);
        }
        self.unicode_glyph(ch as u32)
    }

    /// Append a glyph made of the full block's pixels, restricted by `cover`.
    fn push_derived_block_glyph(&mut self, cp: u32, cover: impl Fn(usize, usize) -> bool) {
        if self
            .lookup_glyph(char::from_u32(cp).unwrap_or(' '))
            .is_some()
        {
            return; // font already has it: never overwrite a real design
        }
        let Some(full) = self.lookup_glyph('█') else {
            return;
        };
        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        if gw == 0 || gh == 0 {
            return;
        }
        let glyph_pixels = gw * gh;
        let start = full * glyph_pixels;
        let Some(src) = self
            .glyph_mask_cache
            .get(start..start + glyph_pixels)
            .map(<[u8]>::to_vec)
        else {
            return;
        };

        let mut mask = alloc::vec![0u8; glyph_pixels];
        for y in 0..gh {
            for x in 0..gw {
                if cover(x, y) {
                    mask[y * gw + x] = src[y * gw + x];
                }
            }
        }
        let index = self.font_info.glyph_count;
        self.glyph_mask_cache.extend_from_slice(&mask);
        self.font_info.glyph_count += 1;
        self.unicode_map.push((cp, index));
        // Keep the map sorted for the binary-search lookups.
        self.unicode_map.sort_unstable_by_key(|(u, _)| *u);
    }

    /// Fill in the block-element range (U+2580..=U+2593) the loaded font lacks.
    ///
    /// Sparklines and gauges need the eighth-height blocks (▁▂▃▄▅▆▇) to draw a
    /// smooth gradient; most bitmap console fonts only ship ▀▄█▌. GNU Unifont
    /// has the full set, but its 16x16 cell would drop this console from
    /// 160x36 to 80x45, so the missing glyphs are *derived from the font's own
    /// full block* instead: identical metrics, identical style, no extra asset.
    pub(crate) fn synthesize_block_glyphs(&mut self) {
        let w = self.font_info.glyph_w;
        let h = self.font_info.glyph_h;
        if w == 0 || h == 0 {
            return;
        }
        // `n` eighths of a cell, rounded up so 1/8 of a 20px cell is 3px.
        let v_from = |n: usize| -> usize { h - (h * n).div_ceil(8) };
        let h_from = |n: usize| -> usize { (w * n).div_ceil(8) };

        // Lower blocks: U+2581 (1/8) .. U+2587 (7/8).
        for n in 1..=7usize {
            let top = v_from(n);
            self.push_derived_block_glyph(0x2580 + n as u32, |_, y| y >= top);
        }
        // U+2580 upper half, U+2584 lower half.
        self.push_derived_block_glyph(0x2580, |_, y| y < h.div_ceil(2));
        self.push_derived_block_glyph(0x2584, |_, y| y >= v_from(4));

        // Left blocks: U+2589 (7/8) .. U+258F (1/8), plus halves.
        for n in 1..=7usize {
            let right = h_from(n);
            self.push_derived_block_glyph(0x2590 - n as u32, |x, _| x < right);
        }
        self.push_derived_block_glyph(0x258C, |x, _| x < h_from(4));
        self.push_derived_block_glyph(0x2590, |x, _| x >= w.div_ceil(2));

        // Shades: 25 %, 50 %, 75 % dithering.
        self.push_derived_block_glyph(0x2591, |x, y| (x + y) % 4 == 0);
        self.push_derived_block_glyph(0x2592, |x, y| (x + y) % 2 == 0);
        self.push_derived_block_glyph(0x2593, |x, y| (x + y) % 4 != 0);
    }

    /// Creates a new instance.
    pub const fn new() -> Self {
        Self {
            enabled: false,
            canvas: None,
            fmt: PixelFormat {
                bpp: 0,
                red_size: 0,
                red_shift: 0,
                green_size: 0,
                green_shift: 0,
                blue_size: 0,
                blue_shift: 0,
            },
            cols: 0,
            rows: 0,
            col: 0,
            row: 0,
            fg: 0,
            bg: 0,
            sgr_fg: None,
            sgr_bg: None,
            sgr: SgrState::new(),
            ansi: AnsiState::Ground,
            font: &[],
            font_info: FontInfo {
                glyph_count: 0,
                bytes_per_glyph: 0,
                glyph_w: 8,
                glyph_h: 16,
                data_offset: 0,
                unicode_table_offset: None,
            },
            glyph_mask_cache: Vec::new(),
            unicode_map: Vec::new(),
            status_bar_height: 0,
            hud_height: 0,
            clip: ClipRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            sb: ScrollbackBuffer::new(),
            scroll_offset: 0,
            scroll_anim_target: None,
            sb_cache: (usize::MAX, 0, 0),
            console_cells: Vec::new(),
            console_dirty_cells: Vec::new(),
            console_row_head: 0,
            console_pending_scroll: 0,
            console_pending: false,
            cursor: CursorManager::new(),
            sel_active: false,
            sel_start_row: 0,
            sel_start_col: 0,
            sel_end_row: 0,
            sel_end_col: 0,
            prepared_row_cells: Vec::new(),
            console_defer_present: false,
        }
    }

    /// Performs the configure operation.
    pub(crate) fn configure(
        &mut self,
        fb_addr: *mut u8,
        fb_width: usize,
        fb_height: usize,
        pitch: usize,
        fmt: PixelFormat,
    ) -> bool {
        let Some(font_info) = parse_psf(FONT_PSF) else {
            return false;
        };
        if font_info.glyph_w == 0 || font_info.glyph_h == 0 {
            return false;
        }
        if fb_addr.is_null() || fb_width == 0 || fb_height == 0 {
            return false;
        }
        if fmt.bpp != 24 && fmt.bpp != 32 {
            return false;
        }
        let bytes_pp = (fmt.bpp as usize) / 8;
        let Some(min_pitch) = fb_width.checked_mul(bytes_pp) else {
            return false;
        };
        if pitch < min_pitch || pitch.checked_mul(fb_height).is_none() {
            return false;
        }
        let status_bar_height = font_info.glyph_h;
        let hud_height = super::boot_progress::band_height(fb_height, font_info.glyph_h);
        let text_height = fb_height.saturating_sub(status_bar_height + hud_height);
        let cols = fb_width / font_info.glyph_w;
        let rows = text_height / font_info.glyph_h;
        if cols == 0
            || rows == 0
            || cols.checked_mul(rows).is_none_or(|cells| cells > 4_000_000)
        {
            return false;
        }
        let (fr, fg, fb) = color_to_rgb(Color::LightGrey);
        let (br, bg, bb) = color_to_rgb(Color::Black);

        self.enabled = true;
        self.canvas = Some(CanvasBuffer {
            addr: fb_addr,
            width: fb_width,
            height: fb_height,
            pitch,
            bpp: fmt.bpp,
            back_buffer: None,
            draw_to_back: false,
            dirty: DirtyRectSet::empty(),
            track_dirty: false,
            present_pending: false,
            last_present_tick: 0,
            ops: crate::framebuffer::FramebufferOps::detect(),
            wc: crate::memory::paging::framebuffer_wc_supported(),
            present_row_buf: None,
        });
        self.fmt = fmt;
        self.cols = cols;
        self.rows = rows;
        self.col = 0;
        self.row = 0;
        self.fg = fmt.pack_rgb(fr, fg, fb);
        self.bg = fmt.pack_rgb(br, bg, bb);
        self.font = FONT_PSF;
        self.font_info = font_info;
        self.glyph_mask_cache = Self::build_glyph_mask_cache(FONT_PSF, &self.font_info);
        self.unicode_map = parse_psf2_unicode_map(FONT_PSF, &self.font_info);
        // The stock font ships █ but not ▁..▇; sparklines/gauges need the
        // gradient, so derive the missing blocks from █ at native metrics.
        self.synthesize_block_glyphs();
        self.status_bar_height = status_bar_height;
        self.hud_height = hud_height;
        self.clip = ClipRect {
            x: 0,
            y: 0,
            w: fb_width,
            h: fb_height,
        };
        self.sb = ScrollbackBuffer::new();
        self.scroll_offset = 0;
        self.scroll_anim_target = None;
        self.sb_cache = (usize::MAX, 0, 0);
        self.console_cells = alloc::vec![SbCell { ch: ' ', fg: self.fg, bg: self.bg }; cols * rows];
        self.console_dirty_cells = alloc::vec![false; cols * rows];
        self.console_row_head = 0;
        self.console_pending_scroll = 0;
        self.console_pending = false;
        self.cursor = CursorManager::new();
        self.cursor.tc_visible = false;
        self.cursor.tc_col = 0;
        self.cursor.tc_row = 0;
        self.cursor.tc_w = 0;
        self.cursor.tc_h = 0;
        self.cursor.tc_color = 0;
        self.sel_active = false;
        self.prepared_row_cells = Vec::new();
        true
    }

    /// True when the lightweight text console is selected.
    #[inline]
    pub(crate) fn lite_mode(&self) -> bool {
        super::is_lite()
    }

    /// Whether the framebuffer mapping is write-combining.
    pub fn canvas_wc(&self) -> bool {
        self.canvas.as_ref().map(|c| c.wc).unwrap_or(false)
    }

    /// Bulk-fill `count` pixels with `packed`, via the SIMD framebuffer ops.
    ///
    /// The direct-to-hardware paths used to issue one `write_volatile` per
    /// pixel. On a 1080p panel a clear is 2 million stores, and on uncached
    /// MMIO each one is a separate bus transaction: that is the "screen
    /// repaints from top to bottom" boot delay. The SSE2 fill writes 16 bytes
    /// per store and keeps the stores sequential, which is what write-combining
    /// memory needs to merge them into full cache lines.
    #[inline]
    fn hw_fill_row(&self, dst: *mut u8, packed: u32, count: usize) {
        if count == 0 {
            return;
        }
        let ops = self.can().ops;
        // SAFETY: `dst` addresses `count` consecutive 32bpp pixels inside the
        // mapped framebuffer row selected by the caller.
        unsafe { (ops.fill)(dst as *mut u32, packed, count) };
    }

    /// Fence pending write-combining stores so they become visible.
    #[inline]
    fn hw_fence(&self) {
        if !self.canvas_wc() {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
    }

    /// Performs the pack color operation.
    #[inline]
    pub(crate) fn pack_color(&self, color: RgbColor) -> u32 {
        self.fmt.pack_rgb(color.r, color.g, color.b)
    }

    /// Performs the unpack color operation.
    pub(crate) fn unpack_color(&self, value: u32) -> RgbColor {
        /// Extract one channel, tolerating malformed firmware mask sizes.
        fn channel(value: u32, shift: u8, bits: u8) -> u8 {
            if bits == 0 || shift >= 32 {
                return 0;
            }
            let mask = if bits >= 32 {
                u32::MAX
            } else {
                (1u32 << bits) - 1
            };
            let raw = (value >> shift) & mask;
            let max = mask as u64;
            ((raw as u64 * 255) / max) as u8
        }

        RgbColor::new(
            channel(value, self.fmt.red_shift, self.fmt.red_size),
            channel(value, self.fmt.green_shift, self.fmt.green_size),
            channel(value, self.fmt.blue_shift, self.fmt.blue_size),
        )
    }

    /// Sets color.
    pub fn set_color(&mut self, fg: Color, bg: Color) {
        self.set_rgb_color(fg.into(), bg.into());
    }

    /// Sets rgb color.
    pub fn set_rgb_color(&mut self, fg: RgbColor, bg: RgbColor) {
        self.fg = self.pack_color(fg);
        self.bg = self.pack_color(bg);
        // An explicit colour request supersedes any lingering SGR override so
        // the panic path, boot progress and status line keep their own palette.
        self.sgr.reset();
        self.sgr_fg = None;
        self.sgr_bg = None;
    }

    /// Performs the text colors operation.
    pub fn text_colors(&self) -> (RgbColor, RgbColor) {
        (self.unpack_color(self.fg), self.unpack_color(self.bg))
    }

    /// Performs the width operation.
    pub fn width(&self) -> usize {
        self.can().width
    }

    /// Performs the height operation.
    pub fn height(&self) -> usize {
        self.can().height
    }

    /// Performs the cols operation.
    pub fn cols(&self) -> usize {
        self.cols
    }

    /// Performs the rows operation.
    pub fn rows(&self) -> usize {
        self.rows
    }

    /// Performs the glyph size operation.
    pub fn glyph_size(&self) -> (usize, usize) {
        (self.font_info.glyph_w, self.font_info.glyph_h)
    }

    /// Sets cursor cell.
    pub fn set_cursor_cell(&mut self, col: usize, row: usize) {
        if !self.enabled || self.cols == 0 || self.rows == 0 {
            return;
        }
        if self.cursor.tc_visible {
            self.text_cursor_erase_hw();
            self.cursor.tc_visible = false;
            self.cursor.tc_dirty = true;
        }
        self.col = core::cmp::min(col, self.cols - 1);
        self.row = core::cmp::min(row, self.rows - 1);
    }

    /// Performs the text area height operation.
    pub(crate) fn text_area_height(&self) -> usize {
        self.rows * self.font_info.glyph_h
    }

    /// Reserves (or releases, with `h == 0`) the boot HUD band and rebuilds
    /// the text grid to fill the remaining space.
    ///
    /// Called once after the final boot bar to hand the whole screen back to
    /// the text console. Must run outside IRQ context: it reallocates.
    pub(crate) fn set_hud_height(&mut self, h: usize) {
        if !self.enabled || self.hud_height == h {
            return;
        }
        let gh = self.font_info.glyph_h;
        let cols = self.cols;
        if gh == 0 || cols == 0 {
            return;
        }
        let text_height = self.can().height.saturating_sub(self.status_bar_height + h);
        let rows = text_height / gh;
        if rows == 0 {
            return;
        }
        self.hud_height = h;
        self.rows = rows;
        self.console_cells = alloc::vec![SbCell { ch: ' ', fg: self.fg, bg: self.bg }; cols * rows];
        self.console_dirty_cells = alloc::vec![false; cols * rows];
        self.sb_cache = (usize::MAX, 0, 0);
        self.console_row_head = 0;
        self.console_pending_scroll = 0;
        self.console_pending = false;
        if self.row >= rows {
            self.row = rows - 1;
        }
        if self.col >= cols {
            self.col = cols - 1;
        }
        // Clear the released band (between the new text bottom and the status bar).
        let text_bottom = rows * gh;
        let clear_bottom = self.can().height.saturating_sub(self.status_bar_height);
        if clear_bottom > text_bottom {
            let w = self.can().width;
            let color = self.unpack_color(self.bg);
            self.fill_rect(0, text_bottom, w, clear_bottom - text_bottom, color);
        }
        self.render_viewport_full();
    }

    /// Repaint the reserved HUD band after a full-screen clear erased it.
    fn repaint_hud(&mut self) {
        let mut buf = [0u8; 96];
        if let Some((step, label)) = super::boot_progress::last_render(&mut buf) {
            self.draw_boot_progress(step, label);
        }
    }

    /// Draw the reserved boot HUD band (label strip + progress bar) in one
    /// pass under the writer lock, then present it immediately.
    pub(crate) fn draw_boot_progress(&mut self, step: usize, label: &str) {
        if !self.enabled || self.hud_height == 0 {
            return;
        }
        let total = super::boot_progress::TOTAL;
        let step = step.min(total);
        super::boot_progress::remember(step, label);

        let saved_clip = self.clip;
        self.reset_clip_rect();
        let (prev_draw_to_back, prev_track_dirty) = self.begin_viewport_render();

        let w = self.width();
        let h = self.height();
        let gh = self.font_info.glyph_h;
        let l = super::boot_progress::layout(w, h, gh, self.status_bar_height);

        // Clear the whole band first: no residual bar fragments after a redraw.
        let bg = self.unpack_color(self.bg);
        self.fill_rect(0, l.band_y, w, l.band_h, bg);
        self.fill_rect(
            l.bar_x,
            l.label_y,
            l.bar_w,
            gh,
            super::boot_progress::LABEL_BG,
        );

        let mut buf = [0u8; 96];
        let mut len = super::boot_progress::fmt_prefix(&mut buf, step, total);
        let bytes = label.as_bytes();
        let mut n = bytes.len().min(buf.len().saturating_sub(len));
        while n > 0 && !label.is_char_boundary(n) {
            n -= 1;
        }
        buf[len..len + n].copy_from_slice(&bytes[..n]);
        len += n;

        let text = core::str::from_utf8(&buf[..len]).unwrap_or("");
        // Clip the label at a character boundary: `draw_text_at` only clips at
        // the screen edge, so an over-long label would spill past the bar.
        let char_cap = (l.bar_w / self.font_info.glyph_w.max(1)).max(1);
        let mut end = text.len();
        for (count, (idx, _)) in text.char_indices().enumerate() {
            if count == char_cap {
                end = idx;
                break;
            }
        }
        let text = &text[..end];
        self.draw_text_at(
            l.bar_x,
            l.label_y,
            text,
            super::boot_progress::LABEL_FG,
            super::boot_progress::LABEL_BG,
        );

        self.fill_rect(
            l.bar_x,
            l.bar_y,
            l.bar_w,
            l.bar_h,
            super::boot_progress::TRACK,
        );
        let fill_w = l.bar_w.saturating_mul(step) / total.max(1);
        if fill_w > 0 {
            self.fill_rect(
                l.bar_x,
                l.bar_y,
                fill_w,
                l.bar_h,
                super::boot_progress::FILL,
            );
        }
        self.draw_rect(
            l.bar_x,
            l.bar_y,
            l.bar_w,
            l.bar_h,
            super::boot_progress::BORDER,
        );

        // The bar is the boot-time freeze witness: never throttle it.
        self.present_inner(true);

        {
            let canvas = self.canm();
            canvas.draw_to_back = prev_draw_to_back;
            canvas.track_dirty = prev_track_dirty;
        }
        self.clip = saved_clip;
    }

    /// Performs the enabled operation.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Performs the framebuffer info operation.
    pub fn framebuffer_info(&self) -> FramebufferInfo {
        FramebufferInfo {
            available: self.enabled,
            width: self.can().width,
            height: self.can().height,
            pitch: self.can().pitch,
            bpp: self.fmt.bpp,
            red_size: self.fmt.red_size,
            red_shift: self.fmt.red_shift,
            green_size: self.fmt.green_size,
            green_shift: self.fmt.green_shift,
            blue_size: self.fmt.blue_size,
            blue_shift: self.fmt.blue_shift,
            text_cols: self.cols,
            text_rows: self.rows,
            glyph_w: self.font_info.glyph_w,
            glyph_h: self.font_info.glyph_h,
            double_buffer_mode: DOUBLE_BUFFER_MODE.load(Ordering::Relaxed),
            double_buffer_enabled: self.can().draw_to_back && self.can().back_buffer.is_some(),
            ui_scale: current_ui_scale(),
        }
    }

    /// Performs the in clip operation.
    #[inline]
    pub(crate) fn in_clip(&self, x: usize, y: usize) -> bool {
        x >= self.clip.x
            && y >= self.clip.y
            && x < self.clip.x.saturating_add(self.clip.w)
            && y < self.clip.y.saturating_add(self.clip.h)
    }

    /// Performs the clipped rect operation.
    pub(crate) fn clipped_rect(
        &self,
        x: usize,
        y: usize,
        width: usize,
        height: usize,
    ) -> Option<(usize, usize, usize, usize)> {
        if width == 0 || height == 0 || !self.enabled {
            return None;
        }
        let src_x2 = core::cmp::min(x.saturating_add(width), self.can().width);
        let src_y2 = core::cmp::min(y.saturating_add(height), self.can().height);
        let clip_x2 = self.clip.x.saturating_add(self.clip.w);
        let clip_y2 = self.clip.y.saturating_add(self.clip.h);

        let sx = core::cmp::max(x, self.clip.x);
        let sy = core::cmp::max(y, self.clip.y);
        let ex = core::cmp::min(src_x2, clip_x2);
        let ey = core::cmp::min(src_y2, clip_y2);
        if ex <= sx || ey <= sy {
            return None;
        }
        Some((sx, sy, ex - sx, ey - sy))
    }

    /// Performs the clear dirty operation.
    pub(crate) fn clear_dirty(&mut self) {
        self.canm().dirty.clear();
    }

    /// Performs the mark dirty rect operation.
    pub(crate) fn mark_dirty_rect(&mut self, x: usize, y: usize, width: usize, height: usize) {
        let canvas = self.can();
        if !canvas.track_dirty || width == 0 || height == 0 || !self.enabled {
            return;
        }
        let fw = canvas.width;
        let fh = canvas.height;
        let src_x2 = core::cmp::min(x.saturating_add(width), fw);
        let src_y2 = core::cmp::min(y.saturating_add(height), fh);
        let clip_x2 = self.clip.x.saturating_add(self.clip.w);
        let clip_y2 = self.clip.y.saturating_add(self.clip.h);
        let sx = core::cmp::max(x, self.clip.x);
        let sy = core::cmp::max(y, self.clip.y);
        let ex = core::cmp::min(src_x2, clip_x2);
        let ey = core::cmp::min(src_y2, clip_y2);
        if ex <= sx || ey <= sy {
            return;
        }
        let _ = canvas;
        self.canm()
            .dirty
            .include(sx as u32, sy as u32, (ex - sx) as u32, (ey - sy) as u32);
    }

    /// Sets clip rect.
    pub fn set_clip_rect(&mut self, x: usize, y: usize, width: usize, height: usize) {
        self.render_pending_console();
        let x_end = core::cmp::min(x.saturating_add(width), self.can().width);
        let y_end = core::cmp::min(y.saturating_add(height), self.can().height);
        self.clip = ClipRect {
            x,
            y,
            w: x_end.saturating_sub(x),
            h: y_end.saturating_sub(y),
        };
    }

    /// Performs the reset clip rect operation.
    pub fn reset_clip_rect(&mut self) {
        self.render_pending_console();
        self.clip = ClipRect {
            x: 0,
            y: 0,
            w: self.can().width,
            h: self.can().height,
        };
    }

    /// Performs the draw to back buffer operation.
    pub(crate) fn draw_to_back_buffer(&self) -> bool {
        self.can().draw_to_back && self.can().back_buffer.is_some()
    }

    /// Enables double buffer.
    pub fn enable_double_buffer(&mut self) -> bool {
        self.render_pending_console();
        if !self.enabled {
            return false;
        }
        if self.can().back_buffer.is_none() {
            let (fw, fh) = (self.can().width, self.can().height);
            let mut buf = Vec::new();
            if let Err(_) = buf.try_reserve_exact(fw.saturating_mul(fh)) {
                return false;
            }
            if self.lite_mode() {
                // Lite mode owns the whole screen and has just cleared it, so
                // there is nothing worth preserving. Reading every pixel back
                // from the (possibly uncached) framebuffer costs a full panel
                // round-trip on real hardware; fill instead.
                buf.resize(fw.saturating_mul(fh), self.bg);
            } else if self.fmt.bpp == 32 {
                // Wide hardware path: one bulk copy per row.
                buf.resize(fw.saturating_mul(fh), 0);
                let src = self.can().addr;
                let pitch = self.can().pitch;
                for y in 0..fh {
                    // SAFETY: row `y` is `fw` 32bpp pixels wide.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            src.add(y * pitch),
                            buf.as_mut_ptr().add(y * fw) as *mut u8,
                            fw * 4,
                        );
                    }
                }
            } else {
                for y in 0..fh {
                    for x in 0..fw {
                        buf.push(self.read_hw_pixel_packed(x, y));
                    }
                }
            }
            self.canm().back_buffer = Some(buf);
        }
        self.canm().draw_to_back = true;
        self.canm().track_dirty = true;
        // Preserve text damage already materialized before the graphics frame.
        true
    }

    /// Disables double buffer.
    pub fn disable_double_buffer(&mut self, present: bool) {
        self.render_pending_console();
        if present {
            self.present_inner(true);
        }
        self.canm().draw_to_back = false;
        self.canm().track_dirty = false;
        self.clear_dirty();
    }

    /// Performs the present operation.
    pub fn present(&mut self) {
        self.present_inner(false);
    }

    pub(crate) fn present_inner(&mut self, force: bool) {
        if !self.enabled {
            return;
        }

        if !self.console_pending && self.can().track_dirty && self.can().dirty.len == 0 {
            self.canm().present_pending = false;
            return;
        }

        // Gate both rasterization and presentation, not just framebuffer copies.
        let now = crate::process::scheduler::ticks();
        let min_ticks = core::cmp::max(super::present_min_ticks(), 1);
        if !force && now != 0 && now.saturating_sub(self.can().last_present_tick) < min_ticks {
            self.canm().present_pending = true;
            return;
        }

        // Rasterize only the final visible cells for this frame. Intermediate
        // scroll positions and overwritten characters never reach the framebuffer.
        self.render_pending_console();

        // Extract all info through can() first to avoid borrow conflicts
        let bpp = self.fmt.bpp;
        let fb_addr = self.can().addr;
        let pitch = self.can().pitch;
        let fb_width = self.can().width;
        let track_dirty = self.can().track_dirty;

        // Early return: nothing dirty to present
        if track_dirty && self.can().dirty.len == 0 {
            self.canm().present_pending = false;
            return;
        }

        // Copy dirty rects to local array (no borrow on self after this)
        let region_count;
        let mut regions = [ClipRect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        }; MAX_DIRTY_RECTS];
        if track_dirty {
            region_count = self.can().dirty.len;
            for idx in 0..region_count {
                let r = self.can().dirty.rects[idx];
                if r.is_valid() {
                    regions[idx] = ClipRect {
                        x: r.x0 as usize,
                        y: r.y0 as usize,
                        w: r.width() as usize,
                        h: r.height() as usize,
                    };
                }
            }
        } else {
            region_count = 1;
            regions[0] = ClipRect {
                x: 0,
                y: 0,
                w: fb_width,
                h: self.can().height,
            };
        }

        // Scoped block: get raw ptr to back_buffer then release immutable borrow
        let buf_ptr = {
            let Some(buf) = self.can().back_buffer.as_ref() else {
                return;
            };
            buf.as_ptr()
        };

        // Pixel copy loop using local vars only (no live borrow on self)
        for region_idx in 0..region_count {
            let region = regions[region_idx];
            if region.w == 0 || region.h == 0 {
                continue;
            }

            if bpp == 32 {
                let row_bytes = region.w * 4;
                let ops = self.can().ops;
                if region.x == 0 && region.w == fb_width && pitch == row_bytes {
                    // Full-width scroll damage is contiguous in both buffers.
                    unsafe {
                        (ops.blit)(
                            fb_addr.add(region.y * pitch) as *mut u32,
                            buf_ptr.add(region.y * fb_width),
                            region.w * region.h,
                        );
                    }
                } else {
                    for y in region.y..(region.y + region.h) {
                        let src = unsafe { buf_ptr.add(y * fb_width + region.x) };
                        let dst_off = y * pitch + region.x * 4;
                        // SAFETY: `src` is `region.w` u32 inside the back buffer;
                        // `dst_off..dst_off+row_bytes` is inside the mapped row.
                        unsafe {
                            (ops.blit)(fb_addr.add(dst_off) as *mut u32, src, region.w);
                        }
                    }
                }
                self.hw_fence();
            } else {
                // 24bpp: widen the back-buffer pixels straight into the
                // framebuffer row. Sequential stores keep the write-combining
                // buffers fed and avoid the intermediate row copy (which
                // lowered to `rep movsb`).
                for y in region.y..(region.y + region.h) {
                    let src_row = y * fb_width + region.x;
                    // SAFETY: `src_row..src_row+region.w` is inside the back
                    // buffer; the destination span is inside the mapped row.
                    let colors =
                        unsafe { core::slice::from_raw_parts(buf_ptr.add(src_row), region.w) };
                    let dst_off = y * pitch + region.x * 3;
                    unsafe {
                        crate::arch::x86_64::vga::fastfb::store_row(
                            fb_addr.add(dst_off),
                            3,
                            colors,
                        );
                    }
                }
            }

            VGA_PRESENT_REGION_COUNT.fetch_add(1, Ordering::Relaxed);
            VGA_PRESENT_PIXEL_COUNT
                .fetch_add(region.w.saturating_mul(region.h) as u64, Ordering::Relaxed);
        }

        // The mouse sprite is an overlay: draw it after the blit so the dirty
        // rects above only carry clean back-buffer pixels.
        self.overlay_mouse_cursor(&regions[..region_count]);

        PRESENTED_FRAMES.fetch_add(1, Ordering::Relaxed);
        self.clear_dirty();
        self.canm().present_pending = false;
        self.canm().last_present_tick = crate::process::scheduler::ticks();

        if crate::hardware::virtio::gpu::is_available() {
            if let Some(gpu) = crate::hardware::virtio::gpu::get_gpu() {
                gpu.flush_now();
            }
        }
    }

    pub(crate) fn request_present(&mut self) {
        if !self.draw_to_back_buffer() {
            // Direct mode (no back buffer, e.g. a driver that scans out the
            // same surface): rasterize pending cells, there is nothing to copy.
            self.render_pending_console();
            return;
        }
        self.canm().present_pending = true;
        // Early boot has no ticking renderer yet; retain synchronous visibility.
        self.present_if_due(crate::process::scheduler::ticks() == 0);
    }

    /// Present immediately: used by input-driven updates (mouse, wheel, drag,
    /// selection) whose damaged area is small. Never throttled.
    pub(crate) fn request_present_input(&mut self) {
        if !self.draw_to_back_buffer() {
            self.render_pending_console();
            return;
        }
        self.canm().present_pending = true;
        self.present_inner(true);
    }

    pub(crate) fn present_if_due(&mut self, force: bool) {
        if !self.canm().present_pending || !self.draw_to_back_buffer() {
            return;
        }
        let now = crate::process::scheduler::ticks();
        let min_ticks = core::cmp::max(super::present_min_ticks(), 1);
        if force || now.saturating_sub(self.canm().last_present_tick) >= min_ticks {
            self.present_inner(force);
        }
    }

    // Mouse cursor ====================

    /// Mark the sprite's framebuffer rect for repaint from the back buffer.
    fn mark_cursor_rect(&mut self, x: i32, y: i32) {
        let x = x.max(0) as usize;
        let y = y.max(0) as usize;
        self.mark_dirty_rect(x, y, CURSOR_W, CURSOR_H);
    }

    /// Draw the sprite straight to the panel (early-boot direct mode only).
    fn draw_mouse_cursor_direct(&mut self) {
        let x = self.cursor.mc_x;
        let y = self.cursor.mc_y;
        let black = self.pack_color(RgbColor::BLACK);
        let white = self.pack_color(RgbColor::WHITE);
        for cy in 0..CURSOR_H {
            for cx in 0..CURSOR_W {
                let p = CURSOR_PIXELS[cy * CURSOR_W + cx];
                if p == 0 {
                    continue;
                }
                let px = x + cx as i32;
                let py = y + cy as i32;
                if px < 0
                    || py < 0
                    || px as usize >= self.can().width
                    || py as usize >= self.can().height
                {
                    continue;
                }
                let color = if p == 1 { black } else { white };
                self.put_pixel_raw(px as usize, py as usize, color);
            }
        }
        self.hw_fence();
    }

    /// Overlay the mouse sprite on the framebuffer regions just presented.
    ///
    /// The sprite is never part of the back buffer, so a move only damages the
    /// old and new rects; after the blit copies the clean pixels, the sprite is
    /// merged row-by-row with the back buffer and written with wide stores.
    /// `shortcut: direct (no-back-buffer) mode cannot erase the old sprite;`
    /// `revisit if the mouse is ever enabled before double buffering.`
    fn overlay_mouse_cursor(&mut self, regions: &[ClipRect]) {
        if !self.cursor.mc_visible || !self.draw_to_back_buffer() {
            return;
        }
        let fw = self.can().width;
        let fh = self.can().height;
        let x = self.cursor.mc_x;
        let y = self.cursor.mc_y;
        let x0 = x.max(0) as usize;
        let y0 = y.max(0) as usize;
        let x1 = (x as i64 + CURSOR_W as i64).clamp(0, fw as i64) as usize;
        let y1 = (y as i64 + CURSOR_H as i64).clamp(0, fh as i64) as usize;
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        // Only paint when the cursor rect intersects a region we just copied.
        if !regions
            .iter()
            .any(|r| x0 < r.x + r.w && x1 > r.x && y0 < r.y + r.h && y1 > r.y)
        {
            return;
        }
        let Some(buf) = self.can().back_buffer.as_ref() else {
            return;
        };
        let fb_addr = self.can().addr;
        let pitch = self.can().pitch;
        let bpp_bytes = (self.fmt.bpp as usize) / 8;
        let black = self.pack_color(RgbColor::BLACK);
        let white = self.pack_color(RgbColor::WHITE);
        let n = x1 - x0;
        for py in y0..y1 {
            let sy = (py as i32 - y) as usize;
            let mut row = [0u32; CURSOR_W];
            for (i, px) in (x0..x1).enumerate() {
                let sx = (px as i32 - x) as usize;
                let p = CURSOR_PIXELS[sy * CURSOR_W + sx];
                row[i] = if p == 0 {
                    buf[py * fw + px]
                } else if p == 1 {
                    black
                } else {
                    white
                };
            }
            // SAFETY: row `py`, columns `x0..x1` are inside the mapped row.
            unsafe {
                crate::arch::x86_64::vga::fastfb::store_row(
                    fb_addr.add(py * pitch + x0 * bpp_bytes),
                    bpp_bytes,
                    &row[..n],
                );
            }
        }
        self.hw_fence();
    }

    /// Updates mouse cursor.
    pub fn update_mouse_cursor(&mut self, x: i32, y: i32) {
        if !self.enabled {
            return;
        }
        if self.cursor.mc_visible && self.cursor.mc_x == x && self.cursor.mc_y == y {
            return;
        }
        if self.draw_to_back_buffer() {
            if self.cursor.mc_visible {
                self.mark_cursor_rect(self.cursor.mc_x, self.cursor.mc_y);
            }
            self.cursor.mc_x = x;
            self.cursor.mc_y = y;
            self.cursor.mc_visible = true;
            self.mark_cursor_rect(x, y);
            self.request_present_input();
            return;
        }
        // Direct mode: no back buffer to repaint the old rect from.
        self.cursor.mc_x = x;
        self.cursor.mc_y = y;
        self.cursor.mc_visible = true;
        self.draw_mouse_cursor_direct();
    }

    /// Performs the hide mouse cursor operation.
    pub fn hide_mouse_cursor(&mut self) {
        if !self.cursor.mc_visible {
            return;
        }
        if self.draw_to_back_buffer() {
            self.mark_cursor_rect(self.cursor.mc_x, self.cursor.mc_y);
            self.cursor.mc_visible = false;
            self.request_present_input();
        } else {
            self.cursor.mc_visible = false;
        }
    }

    pub(crate) fn text_cursor_rect(&self) -> Option<(usize, usize, usize, usize)> {
        if !self.enabled {
            return None;
        }
        let (gw, gh) = self.glyph_size();
        if gw == 0 || gh == 0 {
            return None;
        }
        let x = self.cursor.tc_col.saturating_mul(gw);
        let y = self.cursor.tc_row.saturating_mul(gh);
        if x >= self.can().width || y >= self.can().height {
            return None;
        }
        Some((
            x,
            y,
            gw.min(TEXT_CURSOR_MAX_DIM).min(self.can().width - x),
            gh.min(TEXT_CURSOR_MAX_DIM).min(self.can().height - y),
        ))
    }

    /// Save text cursor pixels. Uses read_pixel_packed (back-buffer aware).
    pub(crate) fn text_cursor_save_hw(&mut self) {
        let Some((x, y, w, h)) = self.text_cursor_rect() else {
            self.cursor.tc_w = 0;
            self.cursor.tc_h = 0;
            return;
        };
        self.cursor.tc_w = w;
        self.cursor.tc_h = h;
        for cy in 0..h {
            for cx in 0..w {
                self.cursor.tc_save[cy * TEXT_CURSOR_MAX_DIM + cx] =
                    self.read_pixel_packed(x + cx, y + cy);
            }
        }
    }

    /// Draw text cursor. Uses put_pixel_raw (back-buffer aware).
    pub(crate) fn text_cursor_draw_hw(&mut self) {
        let Some((x, y, w, h)) = self.text_cursor_rect() else {
            return;
        };
        for cy in 0..h {
            for cx in 0..w {
                self.put_pixel_raw(x + cx, y + cy, self.cursor.tc_color);
            }
        }
        self.mark_dirty_rect(x, y, w, h);
    }

    /// Erase text cursor (restore saved pixels). Uses put_pixel_raw (back-buffer aware).
    pub(crate) fn text_cursor_erase_hw(&mut self) {
        let Some((x, y, w, h)) = self.text_cursor_rect() else {
            return;
        };
        let restore_w = w.min(self.cursor.tc_w);
        let restore_h = h.min(self.cursor.tc_h);
        for cy in 0..restore_h {
            for cx in 0..restore_w {
                self.put_pixel_raw(
                    x + cx,
                    y + cy,
                    self.cursor.tc_save[cy * TEXT_CURSOR_MAX_DIM + cx],
                );
            }
        }
        self.mark_dirty_rect(x, y, restore_w, restore_h);
    }

    pub(crate) fn draw_text_cursor_overlay(&mut self, color: RgbColor) {
        if !self.enabled {
            return;
        }
        let packed = self.pack_color(color);
        if self.cursor.tc_visible {
            self.text_cursor_erase_hw();
            self.cursor.tc_visible = false;
            self.cursor.tc_dirty = true;
        }
        if packed == self.bg {
            self.present();
            return;
        }
        self.cursor.tc_col = self.col;
        self.cursor.tc_row = self.row;
        self.cursor.tc_color = packed;
        self.text_cursor_save_hw();
        self.text_cursor_draw_hw();
        self.cursor.tc_visible = true;
        // Publish through the normal cadence gate: a full present per
        // keystroke bypasses the frame budget for no visible benefit.
        self.request_present();
    }

    /// Performs the hide text cursor operation on the writer.
    pub fn hide_text_cursor(&mut self) {
        if self.cursor.tc_visible {
            self.text_cursor_erase_hw();
            self.cursor.tc_visible = false;
            self.present();
        }
    }

    //  Text selection ==========

    /// Performs the sel normalized operation.
    pub(crate) fn sel_normalized(&self) -> (usize, usize, usize, usize) {
        let (sr, sc, er, ec) = (
            self.sel_start_row,
            self.sel_start_col,
            self.sel_end_row,
            self.sel_end_col,
        );
        if sr < er || (sr == er && sc <= ec) {
            (sr, sc, er, ec)
        } else {
            (er, ec, sr, sc)
        }
    }

    /// Performs the pixel to sb pos operation.
    pub fn pixel_to_sb_pos(&self, px: usize, py: usize) -> Option<(usize, usize)> {
        if !self.enabled {
            return None;
        }
        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        if gw == 0 || gh == 0 {
            return None;
        }
        let text_h = self.text_area_height();
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        if px >= text_w || py >= text_h {
            return None;
        }
        let vis_row = py / gh;
        let vis_col = px / gw;
        if vis_col >= self.cols {
            return None;
        }
        let total_complete = self.sb.rows.len();
        let has_partial = !self.sb.cur_row.is_empty();
        let total_virtual = total_complete + if has_partial { 1 } else { 0 };
        if total_virtual == 0 {
            return None;
        }
        let view_end = total_virtual.saturating_sub(self.scroll_offset);
        let view_start = view_end.saturating_sub(self.rows);
        let display_len = view_end.saturating_sub(view_start);
        if vis_row >= display_len {
            return None;
        }
        Some((view_start + vis_row, vis_col))
    }

    /// Starts selection.
    pub fn start_selection(&mut self, px: usize, py: usize) {
        if let Some((row, col)) = self.pixel_to_sb_pos(px, py) {
            self.sel_start_row = row;
            self.sel_start_col = col;
            self.sel_end_row = row;
            self.sel_end_col = col;
            self.sel_active = true;
            self.render_viewport_full();
        }
    }

    /// Updates selection.
    pub fn update_selection(&mut self, px: usize, py: usize) {
        if !self.sel_active {
            return;
        }
        if let Some((row, col)) = self.pixel_to_sb_pos(px, py) {
            if row == self.sel_end_row && col == self.sel_end_col {
                return;
            }
            let old_end = self.sel_end_row;
            self.sel_end_row = row;
            self.sel_end_col = col;
            // Only the arm between the old and new selection ends changes;
            // repaint just those visible rows instead of the whole viewport.
            let (_, _, view_start, view_end, _) = self.visible_virtual_bounds();
            if view_end > view_start {
                let lo = old_end.min(row).max(view_start);
                let hi = old_end.max(row).min(view_end - 1);
                if lo <= hi {
                    let (prev_draw, prev_track) = self.begin_viewport_render();
                    self.redraw_visible_rows(lo - view_start, hi - lo + 1);
                    self.end_viewport_render(prev_draw, prev_track);
                }
            }
            self.request_present_input();
        }
    }

    /// Performs the end selection operation.
    pub fn end_selection(&mut self) {
        if !self.sel_active {
            return;
        }
        let (start_row, start_col, end_row, end_col) = self.sel_normalized();
        let mut bytes: alloc::vec::Vec<u8> = alloc::vec::Vec::new();
        for row in start_row..=end_row {
            let len = if row < self.sb.rows.len() {
                self.sb_row_at(row).map(|r| r.len()).unwrap_or(0)
            } else if row == self.sb.rows.len() {
                self.sb.cur_row.len()
            } else {
                break;
            };
            let c0 = if row == start_row {
                start_col.min(len)
            } else {
                0
            };
            let c1 = if row == end_row {
                end_col.min(len)
            } else {
                len
            };
            for col in c0..c1 {
                let ch = if row < self.sb.rows.len() {
                    self.sb_row_at(row)
                        .and_then(|r| r.get(col))
                        .map(|cell| cell.ch)
                        .unwrap_or(' ')
                } else {
                    self.sb.cur_row[col].ch
                };
                let mut buf = [0u8; 4];
                bytes.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            if row < end_row {
                bytes.push(b'\n');
            }
            if bytes.len() >= CLIPBOARD_CAP {
                break;
            }
        }
        clipboard_store(&bytes);
    }

    /// Performs the clear selection operation.
    pub fn clear_selection(&mut self) {
        if self.sel_active {
            self.sel_active = false;
            self.render_viewport_full();
        }
    }

    /// Performs the clear with operation.
    pub fn clear_with(&mut self, color: RgbColor) {
        if !self.enabled {
            return;
        }
        self.console_pending = false;
        self.console_pending_scroll = 0;
        self.console_dirty_cells.fill(false);
        self.sb_cache = (usize::MAX, 0, 0);
        let packed = self.pack_color(color);
        let canvas = self.can();
        let (fw, fh) = (canvas.width, canvas.height);

        if canvas.draw_to_back && canvas.back_buffer.is_some() {
            let _ = canvas;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                buf.fill(packed);
            }
            self.mark_dirty_rect(0, 0, fw, fh);
            self.col = 0;
            self.row = 0;
            self.repaint_hud();
            return;
        }

        let _ = canvas;
        // Direct HW path: one bulk store sequence per row.
        if self.fmt.bpp == 32 {
            let canvas = self.can();
            let pitch = canvas.pitch;
            let base = canvas.addr;
            for y in 0..fh {
                // SAFETY: row `y` of the mapped framebuffer is `fw` pixels wide.
                self.hw_fill_row(unsafe { base.add(y * pitch) }, packed, fw);
            }
        } else if self.fmt.bpp == 24 {
            let canvas = self.can();
            let pitch = canvas.pitch;
            let base = canvas.addr;
            for y in 0..fh {
                // SAFETY: row `y` of the mapped framebuffer is `fw` pixels wide.
                unsafe { super::fastfb::fill_pixels(base.add(y * pitch), 3, packed, fw) };
            }
        }
        self.hw_fence();
        self.col = 0;
        self.row = 0;
        self.repaint_hud();
    }

    /// Performs the clear operation.
    pub fn clear(&mut self) {
        self.clear_with(self.unpack_color(self.bg));
    }

    /// Performs the pixel offset operation.
    #[inline]
    pub(crate) fn pixel_offset(&self, x: usize, y: usize) -> Option<usize> {
        if x >= self.can().width || y >= self.can().height {
            return None;
        }
        let bytes_pp = self.fmt.bpp as usize / 8;
        let row = y.checked_mul(self.can().pitch)?;
        let col = x.checked_mul(bytes_pp)?;
        row.checked_add(col)
    }

    /// Writes hw pixel packed.
    pub(crate) fn write_hw_pixel_packed(&mut self, x: usize, y: usize, color: u32) {
        let Some(off) = self.pixel_offset(x, y) else {
            return;
        };
        unsafe {
            match self.fmt.bpp {
                32 => {
                    core::ptr::write_volatile(self.can().addr.add(off) as *mut u32, color);
                }
                24 => {
                    core::ptr::write_volatile(self.can().addr.add(off), (color & 0xFF) as u8);
                    core::ptr::write_volatile(
                        self.can().addr.add(off + 1),
                        ((color >> 8) & 0xFF) as u8,
                    );
                    core::ptr::write_volatile(
                        self.can().addr.add(off + 2),
                        ((color >> 16) & 0xFF) as u8,
                    );
                }
                _ => {}
            }
        }
    }

    /// Reads hw pixel packed.
    pub(crate) fn read_hw_pixel_packed(&self, x: usize, y: usize) -> u32 {
        let Some(off) = self.pixel_offset(x, y) else {
            return 0;
        };
        unsafe {
            match self.fmt.bpp {
                32 => core::ptr::read_volatile(self.can().addr.add(off) as *const u32),
                24 => {
                    let b0 = core::ptr::read_volatile(self.can().addr.add(off)) as u32;
                    let b1 = core::ptr::read_volatile(self.can().addr.add(off + 1)) as u32;
                    let b2 = core::ptr::read_volatile(self.can().addr.add(off + 2)) as u32;
                    b0 | (b1 << 8) | (b2 << 16)
                }
                _ => 0,
            }
        }
    }

    /// Reads pixel packed.
    pub(crate) fn read_pixel_packed(&self, x: usize, y: usize) -> u32 {
        if x >= self.can().width || y >= self.can().height {
            return 0;
        }
        if self.draw_to_back_buffer() {
            if let Some(buf) = self.can().back_buffer.as_ref() {
                return buf[y * self.can().width + x];
            }
        }
        self.read_hw_pixel_packed(x, y)
    }

    /// Performs the put pixel raw operation.
    ///
    /// Does not mark damage: bulk callers (`draw_line`, `draw_rect`, sprite
    /// blits, glyphs, `fill_rect`) mark their bounding box once.
    pub(crate) fn put_pixel_raw(&mut self, x: usize, y: usize, color: u32) {
        if !self.enabled {
            return;
        }
        // Fast path : inline canvas bounds + clip check in one go.
        let canvas = self.can();
        let (fw, fh) = (canvas.width, canvas.height);
        if x >= fw || y >= fh || !self.in_clip(x, y) {
            return;
        }
        if canvas.draw_to_back && canvas.back_buffer.is_some() {
            let _ = canvas;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                buf[y * fw + x] = color;
            }
            return;
        }
        let _ = canvas;
        self.write_hw_pixel_packed(x, y, color);
    }

    /// Performs the draw pixel operation.
    pub fn draw_pixel(&mut self, x: usize, y: usize, color: RgbColor) {
        self.render_pending_console();
        self.put_pixel_raw(x, y, self.pack_color(color));
        self.mark_dirty_rect(x, y, 1, 1);
    }

    /// Blend one pixel in place, without touching the dirty set.
    ///
    /// Callers that draw many pixels mark their bounding box once.
    fn blend_pixel(&mut self, x: usize, y: usize, color: RgbColor, alpha: u8) {
        if !self.enabled
            || alpha == 0
            || x >= self.can().width
            || y >= self.can().height
            || !self.in_clip(x, y)
        {
            return;
        }
        if alpha == 255 {
            self.put_pixel_raw(x, y, self.pack_color(color));
            return;
        }
        let dst = self.unpack_color(self.read_pixel_packed(x, y));
        let inv = (255u16).saturating_sub(alpha as u16);
        let a = alpha as u16;
        let blended = RgbColor::new(
            ((color.r as u16 * a + dst.r as u16 * inv + 127) / 255) as u8,
            ((color.g as u16 * a + dst.g as u16 * inv + 127) / 255) as u8,
            ((color.b as u16 * a + dst.b as u16 * inv + 127) / 255) as u8,
        );
        self.put_pixel_raw(x, y, self.pack_color(blended));
    }

    /// Performs the draw pixel alpha operation.
    pub fn draw_pixel_alpha(&mut self, x: usize, y: usize, color: RgbColor, alpha: u8) {
        self.render_pending_console();
        self.blend_pixel(x, y, color, alpha);
        self.mark_dirty_rect(x, y, 1, 1);
    }

    /// Performs the draw line operation.
    pub fn draw_line(&mut self, x0: isize, y0: isize, x1: isize, y1: isize, color: RgbColor) {
        self.render_pending_console();
        let mut x = x0;
        let mut y = y0;
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let packed = self.pack_color(color);

        loop {
            if x >= 0 && y >= 0 {
                self.put_pixel_raw(x as usize, y as usize, packed);
            }
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
        let bx0 = x0.min(x1).max(0) as usize;
        let by0 = y0.min(y1).max(0) as usize;
        let bx1 = x0.max(x1).max(0) as usize;
        let by1 = y0.max(y1).max(0) as usize;
        self.mark_dirty_rect(bx0, by0, bx1 - bx0 + 1, by1 - by0 + 1);
    }

    /// Performs the draw rect operation.
    pub fn draw_rect(&mut self, x: usize, y: usize, width: usize, height: usize, color: RgbColor) {
        self.render_pending_console();
        if width == 0 || height == 0 {
            return;
        }
        let x2 = x.saturating_add(width - 1);
        let y2 = y.saturating_add(height - 1);
        self.draw_line(x as isize, y as isize, x2 as isize, y as isize, color);
        self.draw_line(x as isize, y as isize, x as isize, y2 as isize, color);
        self.draw_line(x2 as isize, y as isize, x2 as isize, y2 as isize, color);
        self.draw_line(x as isize, y2 as isize, x2 as isize, y2 as isize, color);
    }

    /// Performs the fill rect operation.
    pub fn fill_rect(&mut self, x: usize, y: usize, width: usize, height: usize, color: RgbColor) {
        self.render_pending_console();
        let Some((sx, sy, sw, sh)) = self.clipped_rect(x, y, width, height) else {
            return;
        };
        let sw = sw.min(self.can().width.saturating_sub(sx));
        let sh = sh.min(self.can().height.saturating_sub(sy));
        if sw == 0 || sh == 0 {
            return;
        }
        let packed = self.pack_color(color);

        if self.draw_to_back_buffer() {
            let fw = self.can().width;
            let wrote = self
                .canm()
                .back_buffer
                .as_mut()
                .map(|buf| {
                    for py in sy..(sy + sh) {
                        let row = py * fw;
                        let start = row + sx;
                        let end = start + sw;
                        buf[start..end].fill(packed);
                    }
                })
                .is_some();
            if wrote {
                self.mark_dirty_rect(sx, sy, sw, sh);
            }
            return;
        }

        if self.fmt.bpp == 32 {
            let pitch = self.can().pitch;
            let base = self.can().addr;
            for py in sy..(sy + sh) {
                let Some(row_off) = py.checked_mul(pitch).and_then(|v| v.checked_add(sx * 4))
                else {
                    continue;
                };
                // SAFETY: `row_off` + sw*4 stays inside the row clip computed above.
                self.hw_fill_row(unsafe { base.add(row_off) }, packed, sw);
            }
            self.hw_fence();
            return;
        }

        for py in sy..(sy + sh) {
            for px in sx..(sx + sw) {
                self.write_hw_pixel_packed(px, py, packed);
            }
        }
    }

    /// Performs the fill rect alpha operation.
    pub fn fill_rect_alpha(
        &mut self,
        x: usize,
        y: usize,
        width: usize,
        height: usize,
        color: RgbColor,
        alpha: u8,
    ) {
        self.render_pending_console();
        if !self.enabled || width == 0 || height == 0 || alpha == 0 {
            return;
        }
        if alpha == 255 {
            self.fill_rect(x, y, width, height, color);
            return;
        }
        let Some((sx, sy, sw, sh)) = self.clipped_rect(x, y, width, height) else {
            return;
        };
        // Blend without the per-pixel dirty merge, then mark the whole
        // rectangle once.
        for py in sy..sy + sh {
            for px in sx..sx + sw {
                self.blend_pixel(px, py, color, alpha);
            }
        }
        self.mark_dirty_rect(sx, sy, sw, sh);
    }

    /// Performs the blit rgb operation.
    pub fn blit_rgb(
        &mut self,
        dst_x: usize,
        dst_y: usize,
        src_width: usize,
        src_height: usize,
        pixels: &[RgbColor],
    ) -> bool {
        self.render_pending_console();
        let len = src_width.saturating_mul(src_height);
        if !self.enabled || src_width == 0 || src_height == 0 || pixels.len() < len {
            return false;
        }
        let x_end = core::cmp::min(dst_x.saturating_add(src_width), self.can().width);
        let y_end = core::cmp::min(dst_y.saturating_add(src_height), self.can().height);
        if x_end <= dst_x || y_end <= dst_y {
            return true;
        }
        let copy_w = x_end - dst_x;
        let copy_h = y_end - dst_y;

        let fmt = self.fmt;
        if self.draw_to_back_buffer() {
            let Some((sx, sy, sw, sh)) = self.clipped_rect(dst_x, dst_y, src_width, src_height)
            else {
                return true;
            };
            let src_x0 = sx - dst_x;
            let src_y0 = sy - dst_y;
            let fb_width = self.can().width;
            let wrote = self
                .canm()
                .back_buffer
                .as_mut()
                .map(|buf| {
                    for row in 0..sh {
                        let src_row = (src_y0 + row) * src_width + src_x0;
                        let dst_row = (sy + row) * fb_width + sx;
                        for col in 0..sw {
                            buf[dst_row + col] = fmt.pack_rgb(
                                pixels[src_row + col].r,
                                pixels[src_row + col].g,
                                pixels[src_row + col].b,
                            );
                        }
                    }
                })
                .is_some();
            if wrote {
                self.mark_dirty_rect(sx, sy, sw, sh);
                return true;
            }
        }

        if fmt.bpp == 32 {
            let mut row_buf = alloc::vec![0u32; copy_w];
            for row in 0..copy_h {
                let src_row = row * src_width;
                for col in 0..copy_w {
                    row_buf[col] = self.pack_color(pixels[src_row + col]);
                }
                if let Some(off) = self.pixel_offset(dst_x, dst_y + row) {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            row_buf.as_ptr(),
                            self.can().addr.add(off) as *mut u32,
                            copy_w,
                        );
                    }
                }
            }
        } else {
            for row in 0..copy_h {
                let src_row = row * src_width;
                for col in 0..copy_w {
                    let color = self.pack_color(pixels[src_row + col]);
                    self.put_pixel_raw(dst_x + col, dst_y + row, color);
                }
            }
            self.mark_dirty_rect(dst_x, dst_y, copy_w, copy_h);
        }
        true
    }

    /// Performs the blit rgb24 operation.
    pub fn blit_rgb24(
        &mut self,
        dst_x: usize,
        dst_y: usize,
        src_width: usize,
        src_height: usize,
        bytes: &[u8],
    ) -> bool {
        self.render_pending_console();
        let needed = src_width.saturating_mul(src_height).saturating_mul(3);
        if !self.enabled || src_width == 0 || src_height == 0 || bytes.len() < needed {
            return false;
        }
        let x_end = core::cmp::min(dst_x.saturating_add(src_width), self.can().width);
        let y_end = core::cmp::min(dst_y.saturating_add(src_height), self.can().height);
        if x_end <= dst_x || y_end <= dst_y {
            return true;
        }
        let copy_w = x_end - dst_x;
        let copy_h = y_end - dst_y;

        let fmt = self.fmt;
        if self.draw_to_back_buffer() {
            let Some((sx, sy, sw, sh)) = self.clipped_rect(dst_x, dst_y, src_width, src_height)
            else {
                return true;
            };
            let src_x0 = sx - dst_x;
            let src_y0 = sy - dst_y;
            let fb_width = self.can().width;
            let wrote = self
                .canm()
                .back_buffer
                .as_mut()
                .map(|buf| {
                    for row in 0..sh {
                        let src_base = (src_y0 + row) * src_width * 3 + src_x0 * 3;
                        let dst_row = (sy + row) * fb_width + sx;
                        for col in 0..sw {
                            let i = src_base + col * 3;
                            buf[dst_row + col] = fmt.pack_rgb(bytes[i], bytes[i + 1], bytes[i + 2]);
                        }
                    }
                })
                .is_some();
            if wrote {
                self.mark_dirty_rect(sx, sy, sw, sh);
                return true;
            }
        }

        if fmt.bpp == 32 {
            let mut row_buf = alloc::vec![0u32; copy_w];
            for row in 0..copy_h {
                let src_base = row * src_width * 3;
                for col in 0..copy_w {
                    let i = src_base + col * 3;
                    row_buf[col] =
                        self.pack_color(RgbColor::new(bytes[i], bytes[i + 1], bytes[i + 2]));
                }
                if let Some(off) = self.pixel_offset(dst_x, dst_y + row) {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            row_buf.as_ptr(),
                            self.can().addr.add(off) as *mut u32,
                            copy_w,
                        );
                    }
                }
            }
        } else {
            for row in 0..copy_h {
                for col in 0..copy_w {
                    let i = (row * src_width + col) * 3;
                    let color =
                        self.pack_color(RgbColor::new(bytes[i], bytes[i + 1], bytes[i + 2]));
                    self.put_pixel_raw(dst_x + col, dst_y + row, color);
                }
            }
            self.mark_dirty_rect(dst_x, dst_y, copy_w, copy_h);
        }
        true
    }

    /// Performs the blit rgba operation.
    pub fn blit_rgba(
        &mut self,
        dst_x: usize,
        dst_y: usize,
        src_width: usize,
        src_height: usize,
        bytes: &[u8],
        global_alpha: u8,
    ) -> bool {
        self.render_pending_console();
        let needed = src_width.saturating_mul(src_height).saturating_mul(4);
        if !self.enabled
            || src_width == 0
            || src_height == 0
            || bytes.len() < needed
            || global_alpha == 0
        {
            return false;
        }

        let Some((sx, sy, sw, sh)) = self.clipped_rect(dst_x, dst_y, src_width, src_height) else {
            return true;
        };
        let src_x0 = sx.saturating_sub(dst_x);
        let src_y0 = sy.saturating_sub(dst_y);

        for row in 0..sh {
            let syi = src_y0 + row;
            for col in 0..sw {
                let sxi = src_x0 + col;
                let i = (syi * src_width + sxi) * 4;
                let r = bytes[i];
                let g = bytes[i + 1];
                let b = bytes[i + 2];
                let sa = bytes[i + 3];
                if sa == 0 {
                    continue;
                }
                let a = ((sa as u16 * global_alpha as u16 + 127) / 255) as u8;
                let dx = sx + col;
                let dy = sy + row;
                // One dirty-rect merge for the whole sprite, below.
                self.blend_pixel(dx, dy, RgbColor::new(r, g, b), a);
            }
        }
        self.mark_dirty_rect(sx, sy, sw, sh);
        true
    }

    /// Performs the blit sprite rgba operation.
    pub fn blit_sprite_rgba(
        &mut self,
        dst_x: usize,
        dst_y: usize,
        sprite: SpriteRgba<'_>,
        global_alpha: u8,
    ) -> bool {
        self.render_pending_console();
        self.blit_rgba(
            dst_x,
            dst_y,
            sprite.width,
            sprite.height,
            sprite.pixels,
            global_alpha,
        )
    }

    /// Performs the draw text at operation.
    pub fn draw_text_at(
        &mut self,
        pixel_x: usize,
        pixel_y: usize,
        text: &str,
        fg: RgbColor,
        bg: RgbColor,
    ) {
        self.render_pending_console();
        if !self.enabled {
            return;
        }
        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        let fg_packed = self.pack_color(fg);
        let bg_packed = self.pack_color(bg);
        let mut cx = pixel_x;
        let cy = pixel_y;
        for ch in text.chars() {
            if ch == '\n' {
                break;
            }
            if cx + gw > self.can().width || cy + gh > self.can().height {
                break;
            }
            self.draw_glyph_at_pixel(cx, cy, ch, fg_packed, bg_packed);
            cx += gw;
        }
    }

    /// Whether the loaded PSF font has a real glyph for `ch` (as opposed to
    /// falling back to `?`). Used by the `top` backend to keep box drawing /
    /// block elements when the font covers them.
    pub(crate) fn supports_char(&self, ch: char) -> bool {
        if ch.is_ascii() && (ch as usize) < self.font_info.glyph_count {
            return true;
        }
        self.unicode_glyph(ch as u32).is_some()
    }

    /// Performs the glyph index for char operation.
    pub(crate) fn glyph_index_for_char(&self, ch: char) -> usize {
        if ch.is_ascii() {
            let idx = ch as usize;
            if idx < self.font_info.glyph_count {
                return idx;
            }
        }
        let cp = ch as u32;
        if let Some(glyph) = self.unicode_glyph(cp) {
            return glyph;
        }
        if let Some(glyph) = self.unicode_glyph('?' as u32) {
            return glyph;
        }
        if ('?' as usize) < self.font_info.glyph_count {
            return '?' as usize;
        }
        0
    }

    /// Performs the draw glyph index at pixel operation.
    pub(crate) fn draw_glyph_index_at_pixel(
        &mut self,
        pixel_x: usize,
        pixel_y: usize,
        glyph_index: usize,
        fg: u32,
        bg: u32,
    ) {
        if !self.enabled {
            return;
        }
        let glyph_index = core::cmp::min(glyph_index, self.font_info.glyph_count.saturating_sub(1));
        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        let glyph_pixels = gw.saturating_mul(gh);
        let Some(mask) = self.glyph_mask_slice(glyph_index) else {
            return;
        };
        let mask_ptr = mask.as_ptr();

        let clip_x_end = self.clip.x.saturating_add(self.clip.w);
        let clip_y_end = self.clip.y.saturating_add(self.clip.h);
        let fully_in_clip = pixel_x >= self.clip.x
            && pixel_y >= self.clip.y
            && pixel_x.saturating_add(gw) <= clip_x_end
            && pixel_y.saturating_add(gh) <= clip_y_end;
        if self.draw_to_back_buffer()
            && fully_in_clip
            && pixel_x + gw <= self.can().width
            && pixel_y + gh <= self.can().height
        {
            let fb_width = self.can().width;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                for gy in 0..gh {
                    let row_start = (pixel_y + gy) * fb_width + pixel_x;
                    buf[row_start..row_start + gw].fill(bg);
                    for gx in 0..gw {
                        let idx = gy * gw + gx;
                        if idx >= glyph_pixels {
                            continue;
                        }
                        let bit = unsafe { *mask_ptr.add(idx) };
                        if bit != 0 {
                            buf[row_start + gx] = fg;
                        }
                    }
                }
            }
            self.mark_dirty_rect(pixel_x, pixel_y, gw, gh);
        } else {
            // Direct (no back buffer): stage each glyph row in a small stack
            // buffer and emit one sequential wide store (8-byte writes via
            // `fastfb::store_row`) when the whole row lands inside the clip
            // and the framebuffer. Partially clipped rows keep the per-pixel
            // path so clipping stays exact; a glyph is 8..16 px wide, so this
            // turns a whole cell into a handful of contiguous stores.
            const MAX_GLYPH_W: usize = 32;
            let bpp_bytes = self.fmt.bpp as usize / 8;
            let stride_ok = bpp_bytes == 3 || bpp_bytes == 4;
            let pitch = self.can().pitch;
            let fw = self.can().width;
            let fh = self.can().height;
            let base = self.can().addr;
            let clip_x2 = self.clip.x.saturating_add(self.clip.w).min(fw);
            let clip_y2 = self.clip.y.saturating_add(self.clip.h).min(fh);
            let full_x = !self.draw_to_back_buffer()
                && gw <= MAX_GLYPH_W
                && stride_ok
                && pixel_x >= self.clip.x
                && pixel_x.saturating_add(gw) <= clip_x2;
            let mut row = [0u32; MAX_GLYPH_W];
            for gy in 0..gh {
                let y = pixel_y + gy;
                if full_x && y >= self.clip.y && y < clip_y2 {
                    for gx in 0..gw {
                        let idx = gy * gw + gx;
                        row[gx] = if idx < glyph_pixels && unsafe { *mask_ptr.add(idx) } != 0 {
                            fg
                        } else {
                            bg
                        };
                    }
                    let off = y * pitch + pixel_x * bpp_bytes;
                    // SAFETY: the row and span were checked to lie inside the
                    // clip and the mapped framebuffer above.
                    unsafe {
                        crate::arch::x86_64::vga::fastfb::store_row(
                            base.add(off),
                            bpp_bytes,
                            &row[..gw],
                        );
                    }
                } else {
                    for gx in 0..gw {
                        let idx = gy * gw + gx;
                        let color = if idx < glyph_pixels && unsafe { *mask_ptr.add(idx) } != 0 {
                            fg
                        } else {
                            bg
                        };
                        self.put_pixel_raw(pixel_x + gx, y, color);
                    }
                }
            }
            self.hw_fence();
        }
    }

    /// Performs the draw glyph at pixel operation.
    pub(crate) fn draw_glyph_at_pixel(
        &mut self,
        pixel_x: usize,
        pixel_y: usize,
        ch: char,
        fg: u32,
        bg: u32,
    ) {
        let glyph_index = self.glyph_index_for_char(ch);
        self.draw_glyph_index_at_pixel(pixel_x, pixel_y, glyph_index, fg, bg);
    }

    pub(crate) fn fill_text_span_bg(
        &mut self,
        pixel_x: usize,
        pixel_y: usize,
        width: usize,
        height: usize,
        bg: u32,
    ) {
        let clip_x_end = self.clip.x.saturating_add(self.clip.w);
        let clip_y_end = self.clip.y.saturating_add(self.clip.h);
        if self.draw_to_back_buffer()
            && pixel_x >= self.clip.x
            && pixel_y >= self.clip.y
            && pixel_x.saturating_add(width) <= clip_x_end
            && pixel_y.saturating_add(height) <= clip_y_end
            && pixel_x + width <= self.can().width
            && pixel_y + height <= self.can().height
        {
            let fb_width = self.can().width;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                for row in 0..height {
                    let start = (pixel_y + row) * fb_width + pixel_x;
                    let end = start + width;
                    buf[start..end].fill(bg);
                }
            }
            self.mark_dirty_rect(pixel_x, pixel_y, width, height);
            return;
        }

        let gh = height;
        let color = self.unpack_color(bg);
        self.fill_rect(pixel_x, pixel_y, width, gh, color);
    }

    pub(crate) fn clear_text_line_pixels(&mut self, vis_row: usize) {
        let gh = self.font_info.glyph_h;
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        self.fill_text_span_bg(0, vis_row.saturating_mul(gh), text_w, gh, self.bg);
    }

    pub(crate) fn visible_virtual_bounds(&self) -> (usize, usize, usize, usize, bool) {
        let total_complete = self.sb.rows.len();
        let has_partial = !self.sb.cur_row.is_empty();
        let total_virtual = total_complete + if has_partial { 1 } else { 0 };
        let view_end = total_virtual.saturating_sub(self.scroll_offset);
        let view_start = view_end.saturating_sub(self.rows);
        (
            total_complete,
            total_virtual,
            view_start,
            view_end,
            has_partial,
        )
    }

    pub(crate) fn sync_live_cursor_from_view(
        &mut self,
        total_complete: usize,
        view_start: usize,
        view_end: usize,
    ) {
        let display_len = view_end.saturating_sub(view_start);
        self.row = if display_len > 0 { display_len - 1 } else { 0 };
        let last_virt = view_start + display_len.saturating_sub(1);
        let last_len = if last_virt < total_complete {
            self.sb_row_at(last_virt).map(|row| row.len()).unwrap_or(0)
        } else if last_virt == total_complete {
            self.sb.cur_row.len()
        } else {
            0
        };
        // Keep the live column addressable: `col == cols` would make the
        // next character overflow into a new row.
        self.col = last_len.min(self.cols.saturating_sub(1));
    }

    pub(crate) fn selection_colors_for_cell(
        &self,
        virt_row: usize,
        col: usize,
        fg: u32,
        bg: u32,
    ) -> (u32, u32) {
        if !self.sel_active {
            return (fg, bg);
        }
        let (sel_sr, sel_sc, sel_er, sel_ec) = self.sel_normalized();
        let in_sel = if virt_row < sel_sr || virt_row > sel_er {
            false
        } else if sel_sr == sel_er {
            col >= sel_sc && col < sel_ec
        } else if virt_row == sel_sr {
            col >= sel_sc
        } else if virt_row == sel_er {
            col < sel_ec
        } else {
            true
        };
        if in_sel {
            (
                self.pack_color(RgbColor::WHITE),
                self.pack_color(RgbColor::new(0x26, 0x5F, 0xCC)),
            )
        } else {
            (fg, bg)
        }
    }

    pub(crate) fn render_virtual_row(
        &mut self,
        virt_row: usize,
        vis_row: usize,
        total_complete: usize,
        has_partial: bool,
    ) {
        let glyph_h = self.font_info.glyph_h;
        let glyph_w = self.font_info.glyph_w;
        let py = vis_row.saturating_mul(glyph_h);

        let (row_ptr, row_len) = if virt_row < total_complete {
            let row = match self.sb_row_at(virt_row) {
                Some(row) => row,
                None => return,
            };
            (row.as_ptr(), row.len())
        } else if has_partial && virt_row == total_complete {
            (self.sb.cur_row.as_ptr(), self.sb.cur_row.len())
        } else {
            (core::ptr::null(), 0)
        };

        let cell_count = row_len.min(self.cols);
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        let used_width = cell_count.saturating_mul(glyph_w).min(text_w);

        if self.draw_to_back_buffer() && py + glyph_h <= self.can().height {
            let fb_width = self.can().width;
            let default_bg = self.bg;
            let glyph_pixels = glyph_w.saturating_mul(glyph_h);
            let glyph_cache_ptr = self.glyph_mask_cache.as_ptr();
            self.prepared_row_cells.clear();
            if self.prepared_row_cells.capacity() < cell_count {
                self.prepared_row_cells
                    .reserve(cell_count - self.prepared_row_cells.capacity());
            }
            for col in 0..cell_count {
                let cell = unsafe { &*row_ptr.add(col) };
                let glyph_index = self.glyph_index_for_char(cell.ch);
                let (draw_fg, draw_bg) =
                    self.selection_colors_for_cell(virt_row, col, cell.fg, cell.bg);
                self.prepared_row_cells
                    .push((glyph_index, draw_fg, draw_bg));
            }
            let cells_ptr = self.prepared_row_cells.as_ptr();
            let cells_len = self.prepared_row_cells.len();
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                for gy in 0..glyph_h {
                    let row_start = (py + gy) * fb_width;
                    buf[row_start..row_start + text_w].fill(default_bg);
                }

                for col in 0..cells_len {
                    let (glyph_index, draw_fg, draw_bg) = unsafe { *cells_ptr.add(col) };
                    let px = col.saturating_mul(glyph_w);
                    if draw_bg != default_bg {
                        for gy in 0..glyph_h {
                            let row_start = (py + gy) * fb_width + px;
                            buf[row_start..row_start + glyph_w].fill(draw_bg);
                        }
                    }

                    let glyph_base = glyph_index.saturating_mul(glyph_pixels);
                    for gy in 0..glyph_h {
                        let row_start = (py + gy) * fb_width + px;
                        for gx in 0..glyph_w {
                            let idx = glyph_base + gy * glyph_w + gx;
                            let bit = unsafe { *glyph_cache_ptr.add(idx) };
                            if bit != 0 {
                                buf[row_start + gx] = draw_fg;
                            }
                        }
                    }
                }
            }

            self.mark_dirty_rect(0, py, text_w, glyph_h);
            return;
        }

        // Direct (no back buffer): rasterize cells one by one, but emit runs of
        // blank cells as a single background row-fill instead of a glyph each.
        let mut col = 0usize;
        while col < cell_count {
            let cell = unsafe { *row_ptr.add(col) };
            let (draw_fg, draw_bg) =
                self.selection_colors_for_cell(virt_row, col, cell.fg, cell.bg);
            if cell.ch == ' ' {
                let start = col;
                col += 1;
                while col < cell_count {
                    let next = unsafe { *row_ptr.add(col) };
                    let (_, next_bg) =
                        self.selection_colors_for_cell(virt_row, col, next.fg, next.bg);
                    if next.ch != ' ' || next_bg != draw_bg {
                        break;
                    }
                    col += 1;
                }
                self.fill_text_span_bg(
                    start * glyph_w,
                    py,
                    (col - start) * glyph_w,
                    glyph_h,
                    draw_bg,
                );
                continue;
            }
            self.draw_glyph_at_pixel(col * glyph_w, py, cell.ch, draw_fg, draw_bg);
            col += 1;
        }
        if text_w > used_width {
            self.fill_text_span_bg(used_width, py, text_w - used_width, glyph_h, self.bg);
        }
    }

    pub(crate) fn redraw_visible_rows(&mut self, start_vis_row: usize, count: usize) {
        let (total_complete, _, view_start, view_end, has_partial) = self.visible_virtual_bounds();
        let display_len = view_end.saturating_sub(view_start);
        let end_vis_row = start_vis_row.saturating_add(count).min(self.rows);
        for vis_row in start_vis_row..end_vis_row {
            if vis_row < display_len {
                self.render_virtual_row(view_start + vis_row, vis_row, total_complete, has_partial);
            } else {
                self.clear_text_line_pixels(vis_row);
            }
        }
    }

    pub(crate) fn ensure_back_buffer_for_viewport(&mut self) {
        if self.can().back_buffer.is_some() {
            return;
        }
        let total = self.can().width.saturating_mul(self.can().height);
        if total == 0 {
            return;
        }
        let mut buf = Vec::new();
        if buf.try_reserve_exact(total).is_err() {
            // Out of memory: keep drawing directly to the framebuffer instead
            // of aborting while holding the console lock.
            return;
        }
        let (fw, fh, pitch, addr) = {
            let canvas = self.can();
            (canvas.width, canvas.height, canvas.pitch, canvas.addr)
        };
        // Sync back buffer from hardware so content written directly
        // (e.g. status bar during boot) survives present().
        if !self.enabled || addr.is_null() {
            buf.resize(total, 0);
        } else if self.lite_mode() {
            // Lite mode owns the screen and has just cleared it, so there is
            // nothing worth preserving. Reading every pixel back from the
            // (possibly uncached) framebuffer costs a full panel round-trip.
            buf.resize(total, self.bg);
        } else if self.fmt.bpp == 32 {
            buf.resize(total, 0);
            unsafe {
                for y in 0..fh {
                    core::ptr::copy_nonoverlapping(
                        addr.add(y * pitch),
                        buf.as_mut_ptr().add(y * fw) as *mut u8,
                        fw * 4,
                    );
                }
            }
        } else {
            for y in 0..fh {
                for x in 0..fw {
                    buf.push(self.read_hw_pixel_packed(x, y));
                }
            }
        }
        self.canm().back_buffer = Some(buf);
    }

    pub(crate) fn begin_viewport_render(&mut self) -> (bool, bool) {
        self.ensure_back_buffer_for_viewport();
        let canvas = self.can();
        let prev_draw_to_back = canvas.draw_to_back;
        let prev_track_dirty = canvas.track_dirty;
        let has_back = canvas.back_buffer.is_some();
        let _ = canvas;
        if has_back {
            let canvas = self.canm();
            canvas.draw_to_back = true;
            canvas.track_dirty = true;
            // Damage belongs to the pending frame, not this text fragment.
            // Keep it until present() has actually copied it to hardware.
        }
        (prev_draw_to_back, prev_track_dirty)
    }

    pub(crate) fn end_viewport_render(&mut self, prev_draw_to_back: bool, prev_track_dirty: bool) {
        let has_back = self.can().back_buffer.is_some();
        if has_back {
            if !self.console_defer_present {
                self.request_present();
                let now = crate::process::scheduler::ticks();
                let force_present = !prev_draw_to_back || !prev_track_dirty || now == 0;
                self.present_if_due(force_present);
            }
            let canvas = self.canm();
            canvas.draw_to_back = prev_draw_to_back;
            canvas.track_dirty = prev_track_dirty;
        }
    }

    pub(crate) fn finalize_live_view_state(&mut self) {
        let (total_complete, _, view_start, view_end, _) = self.visible_virtual_bounds();
        if self.scroll_offset == 0 {
            self.sync_live_cursor_from_view(total_complete, view_start, view_end);
        }
    }

    pub(crate) fn render_viewport_full(&mut self) {
        self.render_pending_console();
        let (prev_draw_to_back, prev_track_dirty) = self.begin_viewport_render();
        let text_h = self.text_area_height();
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        self.fill_rect(0, 0, text_w, text_h, self.unpack_color(self.bg));
        self.redraw_visible_rows(0, self.rows);
        self.finalize_live_view_state();
        self.draw_scrollbar_inner();
        self.end_viewport_render(prev_draw_to_back, prev_track_dirty);
    }

    #[allow(dead_code)] // Retained viewport decoration refresh helper.
    pub(crate) fn refresh_viewport_decorations(&mut self) {
        let (prev_draw_to_back, prev_track_dirty) = self.begin_viewport_render();
        self.finalize_live_view_state();
        self.draw_scrollbar_inner();
        self.end_viewport_render(prev_draw_to_back, prev_track_dirty);
    }

    pub(crate) fn set_scroll_offset_and_render(&mut self, new_offset: usize) {
        self.render_pending_console();
        let old_offset = self.scroll_offset;
        self.scroll_offset = new_offset;
        if !self.redraw_from_scrollback_incremental(old_offset) {
            self.redraw_from_scrollback();
        }
    }

    pub(crate) fn move_text_view_pixels_up(&mut self, pixels: usize) {
        if pixels == 0 {
            return;
        }
        let text_h = self.text_area_height();
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        if pixels >= text_h {
            self.fill_rect(0, 0, text_w, text_h, self.unpack_color(self.bg));
            return;
        }
        let move_rows = text_h - pixels;
        if self.draw_to_back_buffer() {
            let row_width = self.can().width;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                buf.copy_within(pixels * row_width..text_h * row_width, 0);
            }
            self.mark_dirty_rect(0, 0, row_width, text_h);
        } else {
            // Direct mode: move the panel bytes themselves. `ptr::copy`
            // lowers to `rep movsb`, which degrades badly on uncached MMIO;
            // 8-byte stores keep the write-combining buffers fed.
            unsafe {
                let src = self.can().addr.add(pixels * self.can().pitch);
                let dst = self.can().addr;
                crate::arch::x86_64::vga::fastfb::copy_forward(
                    dst,
                    src,
                    move_rows * self.can().pitch,
                );
            }
            self.hw_fence();
        }
        self.fill_rect(0, move_rows, text_w, pixels, self.unpack_color(self.bg));
    }

    pub(crate) fn move_text_view_pixels_down(&mut self, pixels: usize) {
        if pixels == 0 {
            return;
        }
        let text_h = self.text_area_height();
        let text_w = self.can().width.saturating_sub(SCROLLBAR_W);
        if pixels >= text_h {
            self.fill_rect(0, 0, text_w, text_h, self.unpack_color(self.bg));
            return;
        }
        let move_rows = text_h - pixels;
        if self.draw_to_back_buffer() {
            let row_width = self.can().width;
            if let Some(buf) = self.canm().back_buffer.as_mut() {
                buf.copy_within(0..move_rows * row_width, pixels * row_width);
            }
            self.mark_dirty_rect(0, 0, row_width, text_h);
        } else {
            unsafe {
                let src = self.can().addr;
                let dst = self.can().addr.add(pixels * self.can().pitch);
                crate::arch::x86_64::vga::fastfb::copy_backward(
                    dst,
                    src,
                    move_rows * self.can().pitch,
                );
            }
            self.hw_fence();
        }
        self.fill_rect(0, 0, text_w, pixels, self.unpack_color(self.bg));
    }

    /// Performs the layout text lines operation.
    pub(crate) fn layout_text_lines(
        &self,
        text: &str,
        wrap: bool,
        max_cols: Option<usize>,
    ) -> Vec<Vec<char>> {
        let mut lines: Vec<Vec<char>> = Vec::new();
        let mut current: Vec<char> = Vec::new();
        let wrap_cols = max_cols.filter(|&c| c > 0);

        for ch in text.chars() {
            if ch == '\n' {
                lines.push(current);
                current = Vec::new();
                continue;
            }

            if wrap {
                if let Some(cols) = wrap_cols {
                    if current.len() >= cols {
                        lines.push(current);
                        current = Vec::new();
                    }
                }
            }

            current.push(ch);
        }

        lines.push(current);
        lines
    }

    /// Performs the measure text operation.
    pub fn measure_text(&self, text: &str, max_width: Option<usize>, wrap: bool) -> TextMetrics {
        if !self.enabled {
            return TextMetrics {
                width: 0,
                height: 0,
                lines: 0,
            };
        }
        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        let max_cols = max_width.map(|w| core::cmp::max(1, w / gw));

        // Same wrapping rules as `layout_text_lines`, counted in place: no
        // per-line allocation just to measure.
        let wrap_cols = max_cols.filter(|&c| c > 0);
        let mut line_count = 0usize;
        let mut max_line_cols = 0usize;
        let mut current = 0usize;
        for ch in text.chars() {
            if ch == '\n' {
                line_count += 1;
                max_line_cols = max_line_cols.max(current);
                current = 0;
                continue;
            }
            if wrap {
                if let Some(cols) = wrap_cols {
                    if current >= cols {
                        line_count += 1;
                        max_line_cols = max_line_cols.max(current);
                        current = 0;
                    }
                }
            }
            current += 1;
        }
        line_count += 1;
        max_line_cols = max_line_cols.max(current);

        TextMetrics {
            width: max_line_cols * gw,
            height: line_count * gh,
            lines: line_count,
        }
    }

    /// Performs the draw text operation.
    pub fn draw_text(
        &mut self,
        pixel_x: usize,
        pixel_y: usize,
        text: &str,
        opts: TextOptions,
    ) -> TextMetrics {
        self.render_pending_console();
        if !self.enabled {
            return TextMetrics {
                width: 0,
                height: 0,
                lines: 0,
            };
        }

        let gw = self.font_info.glyph_w;
        let gh = self.font_info.glyph_h;
        let max_cols = opts.max_width.map(|w| core::cmp::max(1, w / gw));
        let lines = self.layout_text_lines(text, opts.wrap, max_cols);
        let region_w = opts.max_width.unwrap_or_else(|| {
            let mut max_line_cols = 0usize;
            for line in &lines {
                max_line_cols = core::cmp::max(max_line_cols, line.len());
            }
            max_line_cols * gw
        });

        let fg = self.pack_color(opts.fg);
        let bg = self.pack_color(opts.bg);
        let mut max_line_px = 0usize;

        for (line_idx, line) in lines.iter().enumerate() {
            let line_px = line.len() * gw;
            max_line_px = core::cmp::max(max_line_px, line_px);
            let x = match opts.align {
                TextAlign::Left => pixel_x,
                TextAlign::Center => pixel_x.saturating_add(region_w.saturating_sub(line_px) / 2),
                TextAlign::Right => pixel_x.saturating_add(region_w.saturating_sub(line_px)),
            };
            let y = pixel_y + line_idx * gh;

            for (col, ch) in line.iter().enumerate() {
                self.draw_glyph_at_pixel(x + col * gw, y, *ch, fg, bg);
            }
        }

        TextMetrics {
            width: max_line_px,
            height: lines.len() * gh,
            lines: lines.len(),
        }
    }

    /// Performs the draw strata stack operation.
    pub fn draw_strata_stack(
        &mut self,
        origin_x: usize,
        origin_y: usize,
        layer_w: usize,
        layer_h: usize,
    ) {
        self.render_pending_console();
        if !self.enabled || layer_w == 0 || layer_h == 0 {
            return;
        }

        // Simple "strata" stack: each layer is slightly shifted and tinted.
        let palette = [
            RgbColor::new(0x24, 0x3B, 0x55),
            RgbColor::new(0x2B, 0x54, 0x77),
            RgbColor::new(0x2F, 0x74, 0x93),
            RgbColor::new(0x3A, 0x93, 0xA8),
            RgbColor::new(0x5F, 0xB1, 0xA1),
            RgbColor::new(0xA4, 0xCC, 0x94),
        ];

        let dx = 6usize;
        let dy = 5usize;
        for (i, color) in palette.iter().enumerate() {
            let x = origin_x.saturating_add(i * dx);
            let y = origin_y.saturating_add(i * dy);
            let w = layer_w.saturating_sub(i * dx);
            let h = layer_h.saturating_sub(i * dy);
            if w < 8 || h < 8 {
                break;
            }

            self.fill_rect(x, y, w, h, *color);
            self.draw_rect(x, y, w, h, RgbColor::new(0x10, 0x16, 0x20));
        }
    }

    /// Performs the draw glyph operation.
    #[allow(dead_code)] // Retained cell-based glyph drawing helper.
    pub(crate) fn draw_glyph(&mut self, cx: usize, cy: usize, ch: char) {
        let glyph_index = self.glyph_index_for_char(ch);
        self.draw_glyph_index_at_pixel(
            cx * self.font_info.glyph_w,
            cy * self.font_info.glyph_h,
            glyph_index,
            self.fg,
            self.bg,
        );
    }

    /// Performs the clear row operation.
    #[allow(dead_code)] // Retained row-clearing helper.
    pub(crate) fn clear_row(&mut self, row: usize) {
        if !self.enabled {
            return;
        }
        self.clear_text_line_pixels(row);
    }

    /// Performs the scroll operation.
    pub(crate) fn scroll(&mut self) {
        if !self.enabled {
            return;
        }
        self.console_row_head = (self.console_row_head + 1) % self.rows;
        self.console_pending_scroll = (self.console_pending_scroll + 1).min(self.rows);
        let bottom = ((self.console_row_head + self.rows - 1) % self.rows) * self.cols;
        self.console_cells[bottom..bottom + self.cols].fill(SbCell {
            ch: ' ',
            fg: self.fg,
            bg: self.bg,
        });
        self.console_dirty_cells[bottom..bottom + self.cols].fill(true);
        self.console_pending = true;
        self.row = self.rows - 1;
    }

    /// Writes char.
    pub(crate) fn write_char(&mut self, c: char) {
        if !self.enabled {
            return;
        }
        let c = normalize_console_char(c);

        self.console_pending = true;

        // Mirror into scrollback (always, even when scrolled back) ========================================
        self.sb_mirror_char(c);
        // If the user is viewing history, suppress live rendering.
        if self.scroll_offset > 0 {
            return;
        }
        // ==============================

        match c {
            '\n' => {
                self.col = 0;
                self.row += 1;
            }
            '\r' => {
                // Blank the rest of the line before returning the carriage.
                while self.col < self.cols {
                    self.queue_console_glyph(' ');
                    self.col += 1;
                }
                self.col = 0;
            }
            '\t' => {
                let stop = ((self.col + 4) & !3).min(self.cols);
                while self.col < stop {
                    self.queue_console_glyph(' ');
                    self.col += 1;
                }
            }
            '\u{8}' => {
                if self.col > 0 {
                    self.col -= 1;
                    self.queue_console_glyph(' ');
                }
            }
            '\0' => {}
            ch => {
                self.queue_console_glyph(ch);
                self.col += 1;
            }
        }

        if self.col >= self.cols {
            self.col = 0;
            self.row += 1;
        }

        if self.row >= self.rows {
            self.scroll();
        }
    }

    /// Writes bytes (render only : does NOT present or draw scrollbar).
    /// Call `flush_display()` after a batch of writes to present.
    pub(crate) fn write_bytes(&mut self, s: &str) {
        // Enter the viewport render path for the duration of the write. The
        // canvas flags are intentionally left set afterwards: console output
        // keeps the back-buffer pipeline active for later frames.
        self.begin_viewport_render();
        // Decode UTF-8 properly; swallow ANSI control sequences instead of
        // rendering their bytes as glyphs. The parser state lives in the
        // writer so a sequence split across fragments still works.
        for ch in s.chars() {
            self.feed_char(ch);
        }
        if self.draw_to_back_buffer() && (self.console_pending || self.can().dirty.len != 0) {
            self.canm().present_pending = true;
        }
    }

    /// Feed one character through the persistent ANSI state machine.
    fn feed_char(&mut self, ch: char) {
        match self.ansi {
            AnsiState::Ground => {
                if ch == '\u{1b}' {
                    self.ansi = AnsiState::Esc;
                } else {
                    self.write_char(ch);
                }
            }
            AnsiState::Esc => {
                self.ansi = match ch {
                    // CSI: ESC [ ... final byte in @..~
                    '[' => AnsiState::Csi {
                        params: [0u8; 16],
                        len: 0,
                        valid: true,
                    },
                    // OSC: ESC ] ... BEL or ESC \
                    ']' => AnsiState::Osc,
                    // Two-byte escape or lone ESC: drop both.
                    _ => AnsiState::Ground,
                };
            }
            AnsiState::Csi {
                mut params,
                mut len,
                mut valid,
            } => {
                if ('@'..='~').contains(&ch) {
                    if valid && ch == 'm' && self.sgr.apply(&params[..len]) {
                        let (fg, bg) = (self.sgr.fg(), self.sgr.bg());
                        self.sgr_fg = fg.map(|c| self.pack_color(RgbColor::new(c.r, c.g, c.b)));
                        self.sgr_bg = bg.map(|c| self.pack_color(RgbColor::new(c.r, c.g, c.b)));
                    }
                    self.ansi = AnsiState::Ground;
                } else {
                    if ch == ';' || ch.is_ascii_digit() {
                        if len < params.len() {
                            params[len] = ch as u8;
                            len += 1;
                        } else {
                            valid = false;
                        }
                    } else {
                        // Intermediates/private markers are not SGR.
                        valid = false;
                    }
                    self.ansi = AnsiState::Csi { params, len, valid };
                }
            }
            AnsiState::Osc => {
                self.ansi = match ch {
                    '\u{7}' => AnsiState::Ground,
                    '\u{1b}' => AnsiState::OscEsc,
                    _ => AnsiState::Osc,
                };
            }
            AnsiState::OscEsc => {
                self.ansi = match ch {
                    '\\' => AnsiState::Ground,
                    '\u{1b}' => AnsiState::OscEsc,
                    _ => AnsiState::Osc,
                };
            }
        }
    }

    /// Publish a pending frame; the cadence gate precedes all rasterization.
    pub(crate) fn flush_display(&mut self) {
        if !self.enabled {
            return;
        }
        self.request_present();
    }

    fn queue_console_glyph(&mut self, ch: char) {
        if self.row >= self.rows || self.col >= self.cols {
            return;
        }
        let idx = ((self.console_row_head + self.row) % self.rows) * self.cols + self.col;
        self.console_cells[idx] = SbCell {
            ch,
            fg: self.sgr_fg.unwrap_or(self.fg),
            bg: self.sgr_bg.unwrap_or(self.bg),
        };
        self.console_dirty_cells[idx] = true;
        self.console_pending = true;
    }

    /// Materialize pending text before a present or an explicit graphics draw.
    /// No allocations, and at most one pixel scroll regardless of output volume.
    pub(crate) fn render_pending_console(&mut self) {
        if !self.enabled || !self.console_pending {
            return;
        }
        // Clear first: drawing primitives below may call this ordering barrier.
        self.console_pending = false;
        // Console text is not a widget: a clip rect set by a UI panel must not
        // swallow the pending log lines.
        let saved_clip = self.clip;
        let (full_w, full_h) = {
            let canvas = self.can();
            (canvas.width, canvas.height)
        };
        self.clip = ClipRect {
            x: 0,
            y: 0,
            w: full_w,
            h: full_h,
        };
        let text_visible = self.cursor.tc_visible;
        if text_visible {
            self.text_cursor_erase_hw();
        }
        let scroll = core::mem::take(&mut self.console_pending_scroll);
        if scroll != 0 {
            self.move_text_view_pixels_up(scroll * self.font_info.glyph_h);
        }
        for row in 0..self.rows {
            let start = ((self.console_row_head + row) % self.rows) * self.cols;
            for col in 0..self.cols {
                let idx = start + col;
                if !core::mem::replace(&mut self.console_dirty_cells[idx], false) {
                    continue;
                }
                let cell = self.console_cells[idx];
                self.draw_glyph_at_pixel(
                    col * self.font_info.glyph_w,
                    row * self.font_info.glyph_h,
                    cell.ch,
                    cell.fg,
                    cell.bg,
                );
            }
        }
        if !self.lite_mode() {
            // The scrollbar strip repaints the full right edge on every frame;
            // lite mode is a plain log console with no scrollback UI.
            self.draw_scrollbar_inner();
        }
        // Compose overlays into the completed frame, before present copies it.
        if text_visible {
            // The cursor must follow the text written since the last frame.
            self.cursor.tc_col = self.col.min(self.cols.saturating_sub(1));
            self.cursor.tc_row = self.row.min(self.rows.saturating_sub(1));
            self.text_cursor_save_hw();
            self.text_cursor_draw_hw();
        }
        self.clip = saved_clip;
    }

    // =============================================================
    // Scrollback buffer + scrollbar
    // =============================================================

    /// Mirror a normalized character into the scrollback model.
    /// Called by `write_char` before any live rendering.
    /// Mirror a typed character into the scrollback buffer.
    pub(crate) fn sb_mirror_char(&mut self, c: char) {
        let cols = self.cols;
        // Mirror the colours actually shown on screen: ANSI overrides win
        // over the base palette, as they do in `queue_console_glyph`.
        let fg = self.sgr_fg.unwrap_or(self.fg);
        let bg = self.sgr_bg.unwrap_or(self.bg);
        let rows = self.rows;
        self.sb.mirror_char(c, cols, fg, bg, rows);
    }

    /// Keep the scrollback buffer within MAX_SCROLLBACK + rows.
    #[inline]
    #[allow(dead_code)] // Retained scrollback trimming helper.
    pub(crate) fn sb_trim(&mut self) {
        let rows = self.rows;
        self.sb.trim(rows);
    }

    /// Draw (or refresh) the scrollbar strip on the right edge of the text area.
    ///
    /// Only the union of the old and new thumb boxes is repainted, and nothing
    /// is touched at all while `(total, offset, rows)` is unchanged.
    pub(crate) fn draw_scrollbar_inner(&mut self) {
        if !self.enabled || self.can().width == 0 {
            return;
        }
        let text_h = self.text_area_height();
        if text_h == 0 {
            return;
        }

        fn geometry(
            total: usize,
            offset: usize,
            view_rows: usize,
            text_h: usize,
        ) -> (usize, usize, bool) {
            if total <= view_rows {
                // Not enough content to scroll: full-height thumb with border.
                return (0, text_h, true);
            }
            let max_offset = total - view_rows;
            let thumb_h = ((text_h * view_rows) / total).max(6).min(text_h);
            let avail = text_h.saturating_sub(thumb_h);
            // offset 0 = thumb at bottom; max_offset = thumb at top
            let thumb_y = if offset == 0 || avail == 0 {
                avail
            } else {
                avail - (avail * offset / max_offset)
            };
            (thumb_y, thumb_h, false)
        }

        let total = self.sb.rows.len() + 1; // +1 accounts for current partial row
        let key = (total, self.scroll_offset, self.rows);
        if key == self.sb_cache {
            return;
        }
        let old_key = core::mem::replace(&mut self.sb_cache, key);

        let sb_x = self.can().width.saturating_sub(SCROLLBAR_W);
        let sb_w = SCROLLBAR_W;
        let track_color = self.unpack_color(self.fmt.pack_rgb(0x22, 0x28, 0x38));
        let thumb_color = self.unpack_color(self.fmt.pack_rgb(0x58, 0x72, 0xA0));
        let thumb_hi_color = self.unpack_color(self.fmt.pack_rgb(0x80, 0xA0, 0xC8));

        // Sentinel (never drawn) or same geometry class: cover the whole strip.
        let (old_y, old_h) = if old_key.0 == usize::MAX {
            (0, text_h)
        } else {
            let (y, h, _) = geometry(old_key.0, old_key.1, old_key.2, text_h);
            (y, h)
        };
        let (new_y, new_h, new_full) = geometry(total, self.scroll_offset, self.rows, text_h);

        let top = old_y.min(new_y);
        let bottom = (old_y + old_h).max(new_y + new_h).min(text_h);
        if bottom > top {
            // Erase the union of old/new thumb boxes back to the track.
            self.fill_rect(sb_x, top, sb_w, bottom - top, track_color);
        }
        if new_full {
            if sb_w > 2 && text_h > 2 {
                self.fill_rect(sb_x + 1, 1, sb_w - 2, text_h - 2, thumb_hi_color);
            }
        } else if new_h > 0 && new_h < text_h {
            self.fill_rect(sb_x, new_y, sb_w, new_h, thumb_color);
        }
    }

    /// Redraw the entire text area from the scrollback buffer.
    /// Called when scroll_offset changes.
    pub(crate) fn redraw_from_scrollback(&mut self) {
        if !self.enabled {
            return;
        }
        self.render_viewport_full();
    }

    pub(crate) fn redraw_from_scrollback_incremental(&mut self, old_offset: usize) -> bool {
        if !self.enabled || self.rows == 0 {
            return false;
        }
        let diff = old_offset.abs_diff(self.scroll_offset);
        if diff == 0 || diff >= self.rows {
            return false;
        }
        let pixel_delta = diff.saturating_mul(self.font_info.glyph_h);
        if pixel_delta == 0 {
            return false;
        }

        let (prev_draw_to_back, prev_track_dirty) = self.begin_viewport_render();

        if self.scroll_offset > old_offset {
            self.move_text_view_pixels_down(pixel_delta);
            self.redraw_visible_rows(0, diff);
        } else {
            self.move_text_view_pixels_up(pixel_delta);
            self.redraw_visible_rows(self.rows.saturating_sub(diff), diff);
        }

        self.finalize_live_view_state();
        self.draw_scrollbar_inner();
        self.end_viewport_render(prev_draw_to_back, prev_track_dirty);
        true
    }

    /// Scroll the view up (backward in history) by `lines` lines.
    pub fn scroll_view_up(&mut self, lines: usize) {
        if !self.enabled {
            return;
        }
        self.scroll_anim_target = None;
        let total = self.sb.rows.len() + 1;
        let max_off = total.saturating_sub(self.rows);
        let new = (self.scroll_offset + lines).min(max_off);
        if new == self.scroll_offset {
            return;
        }
        self.set_scroll_offset_and_render(new);
        self.request_present_input();
    }

    /// Scroll the view down (forward, toward live) by `lines` lines.
    pub fn scroll_view_down(&mut self, lines: usize) {
        if !self.enabled {
            return;
        }
        self.scroll_anim_target = None;
        let new = self.scroll_offset.saturating_sub(lines);
        if new == self.scroll_offset {
            return;
        }
        self.set_scroll_offset_and_render(new);
        self.request_present_input();
    }

    /// Request an eased scroll of `lines` (positive = history back, offset grows).
    ///
    /// Only stores the absolute target; [`Self::tick_scroll_anim`] applies it
    /// one line per tick so the mouse wheel glides instead of jumping. Used by
    /// the wheel only: keyboard, scrollbar and shell scrolling stay instant.
    pub(crate) fn request_scroll_delta(&mut self, lines: isize) {
        if !self.enabled || lines == 0 {
            return;
        }
        let total = self.sb.rows.len() + 1;
        let max_off = total.saturating_sub(self.rows);
        let current = self.scroll_anim_target.unwrap_or(self.scroll_offset);
        let target = (current as isize)
            .saturating_add(lines)
            .clamp(0, max_off as isize) as usize;
        self.scroll_anim_target = if target == self.scroll_offset {
            None
        } else {
            Some(target)
        };
    }

    /// Advance the eased wheel scroll by one line.
    ///
    /// Returns `true` when the view moved, so the frame presenter can publish
    /// it. A wheel notch of `LINES_PER_NOTCH` lines settles in that many ticks.
    pub(crate) fn tick_scroll_anim(&mut self) -> bool {
        let Some(target) = self.scroll_anim_target else {
            return false;
        };
        if target == self.scroll_offset {
            self.scroll_anim_target = None;
            return false;
        }
        let next = if target > self.scroll_offset {
            self.scroll_offset + 1
        } else {
            self.scroll_offset - 1
        };
        if next == target {
            self.scroll_anim_target = None;
        }
        self.set_scroll_offset_and_render(next);
        true
    }

    /// Immediately return to the live (bottom) view.
    pub fn scroll_to_live(&mut self) {
        self.scroll_anim_target = None;
        if self.scroll_offset == 0 {
            return;
        }
        self.set_scroll_offset_and_render(0);
    }

    /// Handle a click at pixel `(px_x, px_y)` : if it falls in the scrollbar,
    /// jump the view to the corresponding scroll position.
    pub fn scrollbar_click(&mut self, px_x: usize, px_y: usize) {
        if !self.enabled {
            return;
        }
        self.scroll_anim_target = None;
        let sb_x = self.can().width.saturating_sub(SCROLLBAR_W);
        if px_x < sb_x {
            return;
        }
        let text_h = self.text_area_height();
        if text_h <= 1 {
            return;
        }
        let total = self.sb.rows.len() + 1;
        let max_off = total.saturating_sub(self.rows);
        if max_off == 0 {
            return;
        }
        // py = 0 => top = oldest = max_offset; py = text_h - 1 => bottom = 0
        let py = px_y.min(text_h - 1);
        let offset = max_off * (text_h - 1 - py) / (text_h - 1);
        let offset = offset.min(max_off);
        if offset == self.scroll_offset {
            return;
        }
        self.set_scroll_offset_and_render(offset);
        self.request_present_input();
    }

    /// Drag the scrollbar thumb to vertical pixel `px_y`.
    ///
    /// Unlike `scrollbar_click`, this only depends on Y and is intended for
    /// click-and-drag interactions where the pointer may slightly leave the
    /// scrollbar strip horizontally.
    pub fn scrollbar_drag_to(&mut self, px_y: usize) {
        if !self.enabled {
            return;
        }
        self.scroll_anim_target = None;
        let text_h = self.text_area_height();
        if text_h <= 1 {
            return;
        }
        let total = self.sb.rows.len() + 1;
        let max_off = total.saturating_sub(self.rows);
        if max_off == 0 {
            return;
        }
        // py = 0 -> top = oldest = max_offset; py = text_h - 1 -> bottom = 0
        let py = px_y.min(text_h - 1);
        let offset = max_off * (text_h - 1 - py) / (text_h - 1);
        let offset = offset.min(max_off);
        if offset == self.scroll_offset {
            return;
        }
        self.set_scroll_offset_and_render(offset);
        self.request_present_input();
    }

    /// Returns `true` if the pixel coordinates fall within the scrollbar strip.
    pub fn scrollbar_hit_test(&self, px_x: usize, px_y: usize) -> bool {
        if !self.enabled {
            return false;
        }
        let sb_x = self.can().width.saturating_sub(SCROLLBAR_W);
        px_x >= sb_x && px_y < self.text_area_height()
    }
}

/// Performs the normalize console char operation.
fn normalize_console_char(ch: char) -> char {
    match ch {
        '\n' | '\r' | '\t' | '\u{8}' => ch,
        c if c.is_control() => '\0',
        // Graceful fallback when font lacks box-drawing coverage.
        '\u{2500}' | '\u{2501}' | '\u{2504}' | '\u{2505}' | '\u{2013}' | '\u{2014}' => '-',
        '\u{2502}' | '\u{2503}' => '|',
        '\u{250c}' | '\u{2510}' | '\u{2514}' | '\u{2518}' | '\u{251c}' | '\u{2524}'
        | '\u{252c}' | '\u{2534}' | '\u{253c}' => '+',
        '\u{00a0}' => ' ',
        _ => ch,
    }
}

impl fmt::Write for VgaWriter {
    /// Writes str.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.enabled {
            self.write_bytes(s);
        } else {
            crate::arch::x86_64::serial::_print(format_args!("{}", s));
        }
        Ok(())
    }
}
