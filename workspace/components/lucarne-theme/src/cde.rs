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

//! AIX 7.3 / CDE look for the graphical demo.
//!
//! Everything here comes from the reverse of the AIX windowing stack:
//!
//! - colours, frame metrics and system buttons: `dtwm` / Motif 1.2
//!   (`AIX-DTWM-REVERSE.md`, `aix-cde-assets/theme/cde-classic.json`) ;
//! - desktop icons and front-panel icons: `X11.Dt` (`aix-cde-assets/icons`) ;
//! - backdrop: CDE `CobbleRound` (`aix-cde-assets/backdrops`) ;
//! - pointer: the X11 `cursor` font shipped by AIX (`left_ptr` glyph 68 and
//!   its mask 69), pre-decoded by `tools/gen_cde_assets.py`.
//!
//! CDE has no compositor: its windows are real X windows with Motif bevels.
//! This module reproduces that rendering (`shadowThickness: 1`, resize border
//! 5 px, title bar 22 px, 16x16 system buttons) on the demo's software canvas.

use super::{draw_glyph, Buffer, Color};
use crate::cde_assets::{self, Icon};

// ---------------------------------------------------------------------------
// CDE classic tokens (GrayScale.dp + Default.dp accents)
// ---------------------------------------------------------------------------

pub const BASE: Color = Color::new(188, 188, 188);
pub const LIGHT: Color = Color::new(195, 195, 195);
pub const DARK: Color = Color::new(148, 148, 147);
pub const DARKER: Color = Color::new(147, 147, 147);
pub const TITLE_ACTIVE: Color = Color::new(137, 152, 170);
pub const TITLE_INACTIVE: Color = Color::new(153, 153, 153);
pub const TEXT_ACTIVE: Color = Color::new(255, 255, 255);
pub const TEXT_INACTIVE: Color = Color::new(60, 60, 60);
pub const DESKTOP: Color = Color::new(70, 78, 92);
pub const CLIENT_LIGHT: Color = Color::new(240, 240, 240);
pub const CLIENT_DARK: Color = Color::new(20, 24, 32);
pub const WHITE: Color = Color::new(255, 255, 255);
pub const BLACK: Color = Color::new(0, 0, 0);

/// `Dtwm*resizeBorderWidth` / `frameBorderWidth`.
pub const BORDER: u32 = 5;
/// `titleBarHeight` measured from the active font.
pub const TITLE_H: u32 = 22;
/// Motif system button (`16x16`, bevel 1 px).
pub const SYS_BTN: u32 = 16;
/// Gap between the three title-bar buttons.
pub const SYS_GAP: u32 = 2;
/// Right padding of the system button group.
pub const SYS_PAD: u32 = 4;
/// Height of the front panel.
pub const PANEL_H: u32 = 64;

// ---------------------------------------------------------------------------
// Primitives
// ---------------------------------------------------------------------------

fn bevel_up(buf: &Buffer, x: u32, y: u32, w: u32, h: u32) {
    if w == 0 || h == 0 {
        return;
    }
    buf.hline(x, y, w, LIGHT);
    buf.vline(x, y, h, LIGHT);
    buf.hline(x, y + h - 1, w, DARK);
    buf.vline(x + w - 1, y, h, DARK);
}

fn bevel_down(buf: &Buffer, x: u32, y: u32, w: u32, h: u32) {
    if w == 0 || h == 0 {
        return;
    }
    buf.hline(x, y, w, DARK);
    buf.vline(x, y, h, DARK);
    buf.hline(x, y + h - 1, w, LIGHT);
    buf.vline(x + w - 1, y, h, LIGHT);
}

fn button(buf: &Buffer, x: u32, y: u32, w: u32, h: u32, pressed: bool) {
    buf.fill(x, y, w, h, BASE);
    if pressed {
        bevel_down(buf, x, y, w, h);
    } else {
        bevel_up(buf, x, y, w, h);
    }
}

fn read_pixel(buf: &Buffer, x: u32, y: u32) -> Color {
    let bytes = buf.bpp as u32 / 8;
    let offset = (y * buf.stride + x * bytes) as usize;
    // SAFETY: caller checked `x < buf.w` and `y < buf.h`; the buffer owns
    // `stride * h` bytes.
    let packed = unsafe {
        if bytes == 4 {
            core::ptr::read_unaligned(buf.ptr.add(offset) as *const u32)
        } else {
            let p = buf.ptr.add(offset);
            (*p as u32) | ((*p.add(1) as u32) << 8) | ((*p.add(2) as u32) << 16)
        }
    };
    Color::new(
        ((packed >> buf.red_shift) & 0xFF) as u8,
        ((packed >> buf.green_shift) & 0xFF) as u8,
        ((packed >> buf.blue_shift) & 0xFF) as u8,
    )
}

/// Source-over alpha blend of one RGBA pixel.
fn blend(buf: &Buffer, x: u32, y: u32, r: u8, g: u8, b: u8, a: u8) {
    if a == 0 {
        return;
    }
    let color = if a == 255 {
        Color::new(r, g, b)
    } else {
        let dst = read_pixel(buf, x, y);
        let sa = a as u32;
        let da = 255 - sa;
        Color::new(
            ((r as u32 * sa + dst.r as u32 * da) / 255) as u8,
            ((g as u32 * sa + dst.g as u32 * da) / 255) as u8,
            ((b as u32 * sa + dst.b as u32 * da) / 255) as u8,
        )
    };
    buf.pixel(x as i32, y as i32, color);
}

// ---------------------------------------------------------------------------
// Backdrop and icons
// ---------------------------------------------------------------------------

/// Tile the CDE `CobbleRound` backdrop over the whole canvas.
pub fn draw_backdrop(buf: &Buffer) {
    let tile = &cde_assets::BACKDROP;
    if tile.width == 0 || tile.height == 0 {
        buf.fill(0, 0, buf.w, buf.h, DESKTOP);
        return;
    }
    let tw = tile.width as u32;
    let th = tile.height as u32;
    let mut y = 0u32;
    while y < buf.h {
        let mut x = 0u32;
        while x < buf.w {
            draw_icon(buf, tile, x, y);
            x += tw;
        }
        y += th;
    }
}

/// Alpha-blit one pre-decoded RGBA icon at `(x, y)`.
pub fn draw_icon(buf: &Buffer, icon: &Icon, x: u32, y: u32) {
    if x >= buf.w || y >= buf.h {
        return;
    }
    let w = icon.width as u32;
    let h = icon.height as u32;
    let max_w = (buf.w - x).min(w);
    let max_h = (buf.h - y).min(h);
    for row in 0..max_h {
        for col in 0..max_w {
            let offset = ((row * w + col) * 4) as usize;
            let Some(pixel) = icon.data.get(offset..offset + 4) else {
                return;
            };
            blend(
                buf,
                x + col,
                y + row,
                pixel[0],
                pixel[1],
                pixel[2],
                pixel[3],
            );
        }
    }
}

/// Draw the desktop icon column(s), CDE style: icon, then a white label.
pub fn draw_desktop_icons(buf: &Buffer) {
    const COL_W: u32 = 96;
    const ROW_H: u32 = 74;
    for (index, icon) in cde_assets::DESKTOP_ICONS.iter().enumerate() {
        let col = (index % 2) as u32;
        let row = (index / 2) as u32;
        let x = 24 + col * COL_W;
        let y = 32 + row * ROW_H;
        if y + 48 >= buf.h.saturating_sub(PANEL_H) {
            break;
        }
        draw_icon(buf, icon, x + 16, y);
        draw_label_centered(buf, x + 16, y + 36, 32, icon.name, WHITE);
    }
}

fn draw_label_centered(buf: &Buffer, x: u32, y: u32, width: u32, text: &str, color: Color) {
    let glyphs = text.len() as u32 * 8;
    let start = x.saturating_add(width.saturating_sub(glyphs) / 2);
    let mut tx = start as i32;
    for &byte in text.as_bytes() {
        draw_glyph(buf, tx, y as i32, byte.to_ascii_uppercase(), color);
        tx += 8;
    }
}

/// Icon under `(px, py)` on the desktop, if any. Hit box: 64x48 (icon +
/// label), matching [`draw_desktop_icons`].
pub fn desktop_icon_at(px: i32, py: i32) -> Option<&'static Icon> {
    const COL_W: u32 = 96;
    const ROW_H: u32 = 74;
    if px < 0 || py < 0 {
        return None;
    }
    let (px, py) = (px as u32, py as u32);
    for (index, icon) in cde_assets::DESKTOP_ICONS.iter().enumerate() {
        let col = (index % 2) as u32;
        let row = (index / 2) as u32;
        let x = 24 + col * COL_W;
        let y = 32 + row * ROW_H;
        if px >= x && px < x + 64 && py >= y && py < y + 48 {
            return Some(icon);
        }
    }
    None
}

/// Front-panel application icon under `(px, py)`, if any.
pub fn front_panel_icon_at(screen_h: u32, px: i32, py: i32) -> Option<&'static Icon> {
    let y0 = screen_h.checked_sub(PANEL_H)?;
    if px < 0 || py < y0 as i32 {
        return None;
    }
    let mut x = 124u32;
    for icon in cde_assets::FRONT_PANEL_ICONS.iter() {
        if px >= x as i32 && px < (x + 40) as i32 && py >= (y0 + 12) as i32 && py < (y0 + 52) as i32
        {
            return Some(icon);
        }
        x += 44;
    }
    None
}

// ---------------------------------------------------------------------------
// Window frame (CDE / Motif)
// ---------------------------------------------------------------------------

/// Rectangle of the close button of a window whose frame is
/// `(x, y, w, h)`. Used by the demo's hit-test so the visible button and the
/// clickable area cannot drift apart.
pub fn close_button_rect(x: i32, y: i32, w: u32) -> (i32, i32, u32, u32) {
    let group = 3 * SYS_BTN + 2 * SYS_GAP;
    let bx = x + w as i32 - BORDER as i32 - SYS_PAD as i32 - group as i32;
    let by = y + BORDER as i32 + (TITLE_H as i32 - SYS_BTN as i32) / 2;
    (bx + 2 * (SYS_BTN + SYS_GAP) as i32, by, SYS_BTN, SYS_BTN)
}

fn system_button(buf: &Buffer, x: i32, y: i32, glyph: u8) {
    let x = x.max(0) as u32;
    let y = y.max(0) as u32;
    button(buf, x, y, SYS_BTN, SYS_BTN, false);
    draw_glyph(buf, x as i32 + 4, y as i32 + 4, glyph, BLACK);
}

/// Draw one CDE/Motif window frame and its client area.
pub fn draw_window(
    buf: &Buffer,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    title: &str,
    active: bool,
    client: Color,
) {
    if w < 2 * BORDER + 8 || h < 2 * BORDER + TITLE_H + 2 {
        return;
    }
    // Drop shadow, like the Motif frame in the CDE screenshots.
    if x + 4 >= 0 && y + 4 >= 0 {
        buf.fill((x + 4) as u32, (y + 4) as u32, w, h, BLACK);
    }

    // Frame body + 1 px bevel.
    let fx = x.max(0) as u32;
    let fy = y.max(0) as u32;
    buf.fill(fx, fy, w, h, BASE);
    bevel_up(buf, fx, fy, w, h);

    // Title bar.
    let title_color = if active { TITLE_ACTIVE } else { TITLE_INACTIVE };
    let text_color = if active { TEXT_ACTIVE } else { TEXT_INACTIVE };
    let tx = x + BORDER as i32;
    let ty = y + BORDER as i32;
    buf.fill(
        tx.max(0) as u32,
        ty.max(0) as u32,
        w - 2 * BORDER,
        TITLE_H,
        title_color,
    );
    bevel_up(
        buf,
        tx.max(0) as u32,
        ty.max(0) as u32,
        w - 2 * BORDER,
        TITLE_H,
    );

    // Title text, clipped to the space left of the system buttons.
    let mut cursor = tx + 8;
    let limit = close_button_rect(x, y, w).0 - 8;
    for &byte in title.as_bytes() {
        if cursor + 8 > limit {
            break;
        }
        draw_glyph(buf, cursor, ty + 7, byte.to_ascii_uppercase(), text_color);
        cursor += 8;
    }

    // System buttons: minimize, maximize, close.
    let group = 3 * SYS_BTN + 2 * SYS_GAP;
    let bx = x + w as i32 - BORDER as i32 - SYS_PAD as i32 - group as i32;
    let by = y + BORDER as i32 + (TITLE_H as i32 - SYS_BTN as i32) / 2;
    system_button(buf, bx, by, b'-');
    system_button(buf, bx + (SYS_BTN + SYS_GAP) as i32, by, b'[');
    system_button(buf, bx + 2 * (SYS_BTN + SYS_GAP) as i32, by, b'X');

    // Client area.
    let cx = x + BORDER as i32;
    let cy = y + BORDER as i32 + TITLE_H as i32;
    let cw = w - 2 * BORDER;
    let ch = h - 2 * BORDER - TITLE_H;
    buf.fill(cx.max(0) as u32, cy.max(0) as u32, cw, ch, client);
    bevel_down(buf, cx.max(0) as u32, cy.max(0) as u32, cw, ch);

    // Resize grip (bottom-right): three short diagonal strokes.
    let gx = x + w as i32 - 9;
    let gy = y + h as i32 - 9;
    for step in 0..3i32 {
        for run in 0..(3 - step) {
            buf.pixel(gx + step * 2 + run, gy + (2 - step) * 2, DARKER);
            buf.pixel(gx + step * 2 + run, gy + (2 - step) * 2 + 1, DARKER);
        }
    }
}

// ---------------------------------------------------------------------------
// Front panel
// ---------------------------------------------------------------------------

fn panel_workspaces(buf: &Buffer, y0: u32) {
    for index in 0..4u32 {
        let x = 8 + index * 26;
        let active = index == 0;
        button(buf, x, y0 + 10, 22, 22, active);
        draw_glyph(buf, x as i32 + 7, y0 as i32 + 17, b'1' + index as u8, BLACK);
    }
}

fn panel_apps(buf: &Buffer, y0: u32) {
    let mut x = 124u32;
    for icon in cde_assets::FRONT_PANEL_ICONS.iter() {
        button(buf, x, y0 + 12, 40, 40, false);
        draw_icon(buf, icon, x + 4, y0 + 16);
        x += 44;
    }
}

fn panel_clock(buf: &Buffer, sw: u32, y0: u32) {
    let text = "12:34";
    let mut x = sw.saturating_sub(64) as i32;
    for &byte in text.as_bytes() {
        draw_glyph(buf, x, y0 as i32 + 26, byte, BLACK);
        x += 8;
    }
}

/// Draw the CDE front panel along the bottom edge.
pub fn draw_front_panel(buf: &Buffer) {
    if buf.h < PANEL_H + 8 {
        return;
    }
    let y0 = buf.h - PANEL_H;
    buf.fill(0, y0, buf.w, PANEL_H, BASE);
    bevel_up(buf, 0, y0, buf.w, PANEL_H);
    panel_workspaces(buf, y0);
    panel_apps(buf, y0);
    panel_clock(buf, buf.w, y0);
}

// ---------------------------------------------------------------------------
// Pointer (AIX X11 cursor font, left_ptr)
// ---------------------------------------------------------------------------

/// Draw the `left_ptr` glyph from the X11 `cursor` font.
///
/// `CURSOR_LEFT_PTR` holds one byte per pixel: 0 transparent, 1 black core,
/// 2 white outline. The glyph has a one-pixel margin, so the hotspot (arrow
/// tip) is at `(x, y)` and the canvas starts at `(x-1, y-1)`.
pub fn draw_cursor(buf: &Buffer, x: i32, y: i32) {
    for row in 0..16i32 {
        for col in 0..16i32 {
            let style = cde_assets::CURSOR_LEFT_PTR[(row * 16 + col) as usize];
            if style == 0 {
                continue;
            }
            let color = if style == 1 { BLACK } else { WHITE };
            buf.pixel(x + col - 1, y + row - 1, color);
        }
    }
}
