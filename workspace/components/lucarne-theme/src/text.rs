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

//! Shared 8x16 text drawing for every theme.

use crate::serenity::{Rect, Target};

/// Glyph bitmap of `ch`, or `None` outside printable ASCII.
pub(crate) fn glyph(ch: u8) -> Option<&'static [u8; 16]> {
    if (0x20..=0x7e).contains(&ch) {
        Some(&font_data::FONT_8X16[(ch - 0x20) as usize])
    } else {
        None
    }
}

/// Blit one glyph at `(gx, gy)`, clipped to the target and to `clip`.
/// Pixels with `x >= x_limit` are skipped (title-bar button reservation).
fn blit<T: Target + ?Sized>(
    t: &mut T,
    bits: &[u8; 16],
    gx: i64,
    gy: i64,
    color: u32,
    x_limit: i64,
    clip: Option<Rect>,
) {
    let (tw, th) = (t.width() as i64, t.height() as i64);
    for (row, bits) in bits.iter().enumerate() {
        for col in 0..8i64 {
            if *bits & (0x80 >> col) == 0 {
                continue;
            }
            let px = gx + col;
            if px >= x_limit {
                continue;
            }
            let py = gy + row as i64;
            if px < 0 || py < 0 || px >= tw || py >= th {
                continue;
            }
            if let Some(c) = clip {
                let (cx, cy) = (c.x as i64, c.y as i64);
                if px < cx || py < cy || px >= cx + c.w as i64 || py >= cy + c.h as i64 {
                    continue;
                }
            }
            t.put(px as u32, py as u32, color);
        }
    }
}

/// Draw one 8x16 glyph for `ch` at `(x, y)`.
pub(crate) fn draw_glyph<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, ch: u8, color: u32) {
    if let Some(bits) = glyph(ch) {
        blit(t, bits, x as i64, y as i64, color, i64::MAX, None);
    }
}

/// Draw `text` with 8 px advance per character.
pub(crate) fn draw_text<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, text: &str, color: u32) {
    let mut gx = x as i64;
    for ch in text.bytes() {
        if let Some(bits) = glyph(ch) {
            blit(t, bits, gx, y as i64, color, i64::MAX, None);
        }
        gx += 8;
    }
}

/// Draw `text` clipped to `clip`, skipping glyph pixels right of `x_limit`.
pub(crate) fn draw_text_clipped<T: Target + ?Sized>(
    t: &mut T,
    clip: Rect,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    x_limit: i64,
) {
    let mut gx = x as i64;
    for ch in text.bytes() {
        if let Some(bits) = glyph(ch) {
            blit(t, bits, gx, y as i64, color, x_limit, Some(clip));
        }
        gx += 8;
    }
}

// Shared 8x16 font from terminal-core's source. Included by path rather than
// adding `terminal-core` as a dependency: that crate does `extern crate alloc`
// unconditionally, which would force the no_std `vasistas` image to grow a
// global allocator just to paint a title bar.
#[rustfmt::skip]
#[path = "../../terminal-core/src/font_data.rs"]
mod font_data;
