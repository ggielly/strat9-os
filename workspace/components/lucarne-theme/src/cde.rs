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
//!
//! CDE has no compositor: its windows are real X windows with Motif bevels.
//! This module reproduces that rendering (`shadowThickness: 1`, resize border
//! 5 px, title bar 22 px, 16x16 system buttons) on the demo's software canvas.

use crate::{
    cde_assets::{self, Icon},
    menu_item_rect,
    serenity::{self, Rect, Target},
    text, MenuItem, MENU_CHECK_MARK, MENU_CHECK_W,
};

// ---------------------------------------------------------------------------
// CDE classic tokens (GrayScale.dp + Default.dp accents)
// ---------------------------------------------------------------------------

pub const BASE: u32 = 0x00BCBCBC;
pub const LIGHT: u32 = 0x00C3C3C3;
pub const DARK: u32 = 0x00949493;
pub const DARKER: u32 = 0x00939393;
pub const TITLE_ACTIVE: u32 = 0x008998AA;
pub const TITLE_INACTIVE: u32 = 0x00999999;
pub const TEXT_ACTIVE: u32 = 0x00FFFFFF;
pub const TEXT_INACTIVE: u32 = 0x003C3C3C;
pub const DESKTOP: u32 = 0x00464E5C;
pub const CLIENT_LIGHT: u32 = 0x00F0F0F0;
pub const CLIENT_DARK: u32 = 0x00141820;
pub const WHITE: u32 = 0x00FFFFFF;
pub const BLACK: u32 = 0x00000000;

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

fn fill<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, w: u32, h: u32, color: u32) {
    let x2 = x.min(t.width());
    let y2 = y.min(t.height());
    let w = w.min(t.width() - x2);
    let h = h.min(t.height() - y2);
    for row in y2..y2 + h {
        for col in x2..x2 + w {
            t.put(col, row, color);
        }
    }
}

fn hline<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, w: u32, color: u32) {
    fill(t, x, y, w, 1, color);
}

fn vline<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, h: u32, color: u32) {
    fill(t, x, y, 1, h, color);
}

fn pixel<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, color: u32) {
    if x < 0 || y < 0 || x >= t.width() as i32 || y >= t.height() as i32 {
        return;
    }
    t.put(x as u32, y as u32, color);
}

fn bevel_up<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, w: u32, h: u32) {
    if w == 0 || h == 0 {
        return;
    }
    hline(t, x, y, w, LIGHT);
    vline(t, x, y, h, LIGHT);
    hline(t, x, y + h - 1, w, DARK);
    vline(t, x + w - 1, y, h, DARK);
}

fn bevel_down<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, w: u32, h: u32) {
    if w == 0 || h == 0 {
        return;
    }
    hline(t, x, y, w, DARK);
    vline(t, x, y, h, DARK);
    hline(t, x, y + h - 1, w, LIGHT);
    vline(t, x + w - 1, y, h, LIGHT);
}

fn button<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, w: u32, h: u32, pressed: bool) {
    fill(t, x, y, w, h, BASE);
    if pressed {
        bevel_down(t, x, y, w, h);
    } else {
        bevel_up(t, x, y, w, h);
    }
}

/// Read a pixel, forwarding to [`Target::get`].
#[allow(dead_code)]
fn read_pixel<T: Target + ?Sized>(t: &T, x: u32, y: u32) -> Option<u32> {
    t.get(x, y)
}

/// Source-over alpha blend of one RGBA pixel.
fn blend<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, r: u8, g: u8, b: u8, a: u8) {
    serenity::put_rgba(t, x, y, r, g, b, a);
}

// ---------------------------------------------------------------------------
// Backdrop and icons
// ---------------------------------------------------------------------------

/// Tile the CDE `CobbleRound` backdrop over the whole canvas.
pub fn draw_backdrop<T: Target + ?Sized>(t: &mut T) {
    let tile = &cde_assets::BACKDROP;
    if tile.width == 0 || tile.height == 0 {
        fill(t, 0, 0, t.width(), t.height(), DESKTOP);
        return;
    }
    let tw = tile.width as u32;
    let th = tile.height as u32;
    let mut y = 0u32;
    while y < t.height() {
        let mut x = 0u32;
        while x < t.width() {
            draw_icon(t, tile, x, y);
            x += tw;
        }
        y += th;
    }
}

/// Alpha-blit one pre-decoded RGBA icon at `(x, y)`.
pub fn draw_icon<T: Target + ?Sized>(t: &mut T, icon: &Icon, x: u32, y: u32) {
    if x >= t.width() || y >= t.height() {
        return;
    }
    let w = icon.width as u32;
    let h = icon.height as u32;
    let max_w = (t.width() - x).min(w);
    let max_h = (t.height() - y).min(h);
    for row in 0..max_h {
        for col in 0..max_w {
            let offset = ((row * w + col) * 4) as usize;
            let Some(pixel) = icon.data.get(offset..offset + 4) else {
                return;
            };
            blend(t, x + col, y + row, pixel[0], pixel[1], pixel[2], pixel[3]);
        }
    }
}

/// Draw the desktop icon column(s), CDE style: icon, then a white label.
pub fn draw_desktop_icons<T: Target + ?Sized>(t: &mut T) {
    const COL_W: u32 = 96;
    const ROW_H: u32 = 74;
    for (index, icon) in cde_assets::DESKTOP_ICONS.iter().enumerate() {
        let col = (index % 2) as u32;
        let row = (index / 2) as u32;
        let x = 24 + col * COL_W;
        let y = 32 + row * ROW_H;
        if y + 48 >= t.height().saturating_sub(PANEL_H) {
            break;
        }
        draw_icon(t, icon, x + 16, y);
        draw_label_centered(t, x + 16, y + 36, 32, icon.name, WHITE);
    }
}

fn draw_label_centered<T: Target + ?Sized>(
    t: &mut T,
    x: u32,
    y: u32,
    width: u32,
    text: &str,
    color: u32,
) {
    let glyphs = text.len() as u32 * 8;
    let start = x.saturating_add(width.saturating_sub(glyphs) / 2);
    let mut tx = start as i32;
    for &byte in text.as_bytes() {
        text::draw_glyph(t, tx, y as i32, byte.to_ascii_uppercase(), color);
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

/// Draw one CDE/Motif system button with a glyph centred in it.
pub fn system_button<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, glyph: u8) {
    let x = x.max(0) as u32;
    let y = y.max(0) as u32;
    button(t, x, y, SYS_BTN, SYS_BTN, false);
    text::draw_glyph(t, x as i32 + 4, y as i32, glyph, BLACK);
}

/// Draw one CDE/Motif window frame and its client area.
#[allow(clippy::too_many_arguments)]
pub fn draw_window<T: Target + ?Sized>(
    t: &mut T,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    title: &str,
    active: bool,
    client: u32,
) {
    if w < 2 * BORDER + 8 || h < 2 * BORDER + TITLE_H + 2 {
        return;
    }
    // Drop shadow, like the Motif frame in the CDE screenshots.
    if x + 4 >= 0 && y + 4 >= 0 {
        fill(t, (x + 4) as u32, (y + 4) as u32, w, h, BLACK);
    }

    // Frame body + 1 px bevel.
    let fx = x.max(0) as u32;
    let fy = y.max(0) as u32;
    fill(t, fx, fy, w, h, BASE);
    bevel_up(t, fx, fy, w, h);

    // Title bar.
    let title_color = if active { TITLE_ACTIVE } else { TITLE_INACTIVE };
    let text_color = if active { TEXT_ACTIVE } else { TEXT_INACTIVE };
    let tx = x + BORDER as i32;
    let ty = y + BORDER as i32;
    fill(
        t,
        tx.max(0) as u32,
        ty.max(0) as u32,
        w - 2 * BORDER,
        TITLE_H,
        title_color,
    );
    bevel_up(
        t,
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
        text::draw_glyph(t, cursor, ty + 3, byte.to_ascii_uppercase(), text_color);
        cursor += 8;
    }

    // System buttons: minimize, maximize, close.
    let group = 3 * SYS_BTN + 2 * SYS_GAP;
    let bx = x + w as i32 - BORDER as i32 - SYS_PAD as i32 - group as i32;
    let by = y + BORDER as i32 + (TITLE_H as i32 - SYS_BTN as i32) / 2;
    system_button(t, bx, by, b'-');
    system_button(t, bx + (SYS_BTN + SYS_GAP) as i32, by, b'[');
    system_button(t, bx + 2 * (SYS_BTN + SYS_GAP) as i32, by, b'X');

    // Client area.
    let cx = x + BORDER as i32;
    let cy = y + BORDER as i32 + TITLE_H as i32;
    let cw = w - 2 * BORDER;
    let ch = h - 2 * BORDER - TITLE_H;
    fill(t, cx.max(0) as u32, cy.max(0) as u32, cw, ch, client);
    bevel_down(t, cx.max(0) as u32, cy.max(0) as u32, cw, ch);

    // Resize grip (bottom-right): three short diagonal strokes.
    let gx = x + w as i32 - 9;
    let gy = y + h as i32 - 9;
    for step in 0..3i32 {
        for run in 0..(3 - step) {
            pixel(t, gx + step * 2 + run, gy + (2 - step) * 2, DARKER);
            pixel(t, gx + step * 2 + run, gy + (2 - step) * 2 + 1, DARKER);
        }
    }
}

// ---------------------------------------------------------------------------
// Front panel
// ---------------------------------------------------------------------------

fn panel_workspaces<T: Target + ?Sized>(t: &mut T, y0: u32, active_desktop: usize) {
    for index in 0..4u32 {
        let x = 8 + index * 26;
        let active = index as usize == active_desktop;
        button(t, x, y0 + 10, 22, 22, active);
        text::draw_glyph(t, x as i32 + 7, y0 as i32 + 3, b'1' + index as u8, BLACK);
    }
}

fn panel_apps<T: Target + ?Sized>(t: &mut T, y0: u32) {
    let mut x = 124u32;
    for icon in cde_assets::FRONT_PANEL_ICONS.iter() {
        button(t, x, y0 + 12, 40, 40, false);
        draw_icon(t, icon, x + 4, y0 + 16);
        x += 44;
    }
}

fn panel_clock<T: Target + ?Sized>(t: &mut T, sw: u32, y0: u32, clock: Option<&str>) {
    if let Some(clock) = clock {
        let text_w = clock.len() as u32 * 8;
        let x = sw.saturating_sub(8 + text_w) as i32;
        text::draw_text(t, x, y0 as i32 + 24, clock, BLACK);
    }
}

/// Longest clock string (12-hour with two-digit hour and PM).
const CLOCK_SAMPLE: &str = "12:57 PM";
/// Padding inside the CDE clock zone.
const CLOCK_PAD: u32 = 16;
const ENTRY_MIN_W: u32 = 24;
const ENTRY_MAX_W: u32 = 140;
const ENTRY_GAP: u32 = 3;
const ENTRY_H: u32 = 24;
/// Left edge of the window-entry strip (after the front-panel app icons).
const ENTRY_LEFT: u32 = 436;

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Width reserved at the right edge of the front panel for the clock zone.
pub fn clock_zone_width(clock: Option<&str>) -> u32 {
    let mut len = CLOCK_SAMPLE.len();
    if let Some(clock) = clock {
        len = len.max(clock.len());
    }
    len as u32 * 8 + CLOCK_PAD
}

/// Entry `index` of `count` in the front-panel entry strip, sharing the
/// bounded width between the app icons and the clock/Log Off zone.
pub fn panel_entry_rect(screen: Rect, count: usize, index: usize) -> Option<Rect> {
    if screen.h < PANEL_H || screen.w == 0 || count == 0 || index >= count {
        return None;
    }
    let left = screen.x as i64 + ENTRY_LEFT as i64;
    let right_limit = screen.x as i64 + screen.w as i64
        - clock_zone_width(None) as i64
        - crate::PANEL_LOGOFF_W as i64
        - crate::PANEL_LOGOFF_GAP as i64;
    let zone = right_limit - left;
    if zone < ENTRY_MIN_W as i64 {
        return None;
    }
    let gaps = count.saturating_sub(1) as i64 * ENTRY_GAP as i64;
    let width = ((zone - gaps) / count as i64).clamp(ENTRY_MIN_W as i64, ENTRY_MAX_W as i64);
    let x = left + index as i64 * (width + ENTRY_GAP as i64);
    if x < left || x + width > right_limit {
        return None;
    }
    let y = screen.y as i64 + screen.h as i64 - PANEL_H as i64 + (PANEL_H - ENTRY_H) as i64 / 2;
    Some(Rect {
        x: clamp_i32(x),
        y: clamp_i32(y),
        w: width as u32,
        h: ENTRY_H,
    })
}

fn truncate_ascii(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

fn panel_entries<T: Target + ?Sized>(t: &mut T, y0: u32, entries: &[crate::PanelEntry<'_>]) {
    let screen = Rect {
        x: 0,
        y: 0,
        w: t.width(),
        h: t.height(),
    };
    for (index, entry) in entries.iter().enumerate() {
        let Some(r) = panel_entry_rect(screen, entries.len(), index) else {
            continue;
        };
        let x = r.x.max(0) as u32;
        let y = r.y.max(y0 as i32) as u32;
        button(t, x, y, r.w, r.h, entry.active);
        let max_chars = (r.w.saturating_sub(8) / 8) as usize;
        let label = truncate_ascii(entry.title, max_chars);
        let ty = r.y + ((r.h as i64 - 16) / 2) as i32;
        text::draw_text_clipped(t, r, r.x + 4, ty, label, BLACK, r.x as i64 + r.w as i64 - 4);
    }
}

/// Draw the CDE front panel along the bottom edge.
pub fn draw_front_panel<T: Target + ?Sized>(
    t: &mut T,
    entries: &[crate::PanelEntry<'_>],
    clock: Option<&str>,
    active_desktop: usize,
) {
    if t.height() < PANEL_H + 8 {
        return;
    }
    let y0 = t.height() - PANEL_H;
    fill(t, 0, y0, t.width(), PANEL_H, BASE);
    bevel_up(t, 0, y0, t.width(), PANEL_H);
    panel_workspaces(t, y0, active_desktop);
    panel_apps(t, y0);
    panel_entries(t, y0, entries);
    panel_clock(t, t.width(), y0, clock);
}

// ---------------------------------------------------------------------------
// Pointer (AIX X11 cursor font, left_ptr)
// ---------------------------------------------------------------------------

/// Draw the `left_ptr` glyph from the X11 `cursor` font.
///
/// `CURSOR_LEFT_PTR` holds one byte per pixel: 0 transparent, 1 black core,
/// 2 white outline. The glyph has a one-pixel margin, so the hotspot (arrow
/// tip) is at `(x, y)` and the canvas starts at `(x-1, y-1)`.
pub fn draw_cursor<T: Target + ?Sized>(t: &mut T, x: i32, y: i32) {
    for row in 0..16i32 {
        for col in 0..16i32 {
            let style = cde_assets::CURSOR_LEFT_PTR[(row * 16 + col) as usize];
            if style == 0 {
                continue;
            }
            let color = if style == 1 { BLACK } else { WHITE };
            pixel(t, x + col - 1, y + row - 1, color);
        }
    }
}

// ---------------------------------------------------------------------------
// Window switcher overlay
// ---------------------------------------------------------------------------

/// Height of one row of the window-switcher overlay.
pub const OVERLAY_ROW_H: u32 = 22;
/// Padding between the frame and the rows.
const OVERLAY_PAD: i32 = 6;

/// Fill `r`, clipped to `clip` and to the target.
fn overlay_fill<T: Target + ?Sized>(
    t: &mut T,
    clip: serenity::Rect,
    r: serenity::Rect,
    color: u32,
) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let x0 = (r.x as i64).max(clip.x as i64).max(0);
    let y0 = (r.y as i64).max(clip.y as i64).max(0);
    let x1 = (r.x as i64 + r.w as i64)
        .min(clip.x as i64 + clip.w as i64)
        .min(t.width() as i64);
    let y1 = (r.y as i64 + r.h as i64)
        .min(clip.y as i64 + clip.h as i64)
        .min(t.height() as i64);
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            t.put(x as u32, y as u32, color);
            x += 1;
        }
        y += 1;
    }
}

/// 1 px CDE bevel inside `clip`.
fn overlay_bevel<T: Target + ?Sized>(t: &mut T, clip: serenity::Rect, r: serenity::Rect, up: bool) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let (tl, br) = if up { (LIGHT, DARK) } else { (DARK, LIGHT) };
    overlay_fill(
        t,
        clip,
        serenity::Rect {
            x: r.x,
            y: r.y,
            w: r.w,
            h: 1,
        },
        tl,
    );
    overlay_fill(
        t,
        clip,
        serenity::Rect {
            x: r.x,
            y: r.y,
            w: 1,
            h: r.h,
        },
        tl,
    );
    overlay_fill(
        t,
        clip,
        serenity::Rect {
            x: r.x,
            y: r.y + r.h as i32 - 1,
            w: r.w,
            h: 1,
        },
        br,
    );
    overlay_fill(
        t,
        clip,
        serenity::Rect {
            x: r.x + r.w as i32 - 1,
            y: r.y,
            w: 1,
            h: r.h,
        },
        br,
    );
}

/// Paint the window switcher: a raised CDE bevel with one row per item.
///
/// The private `bevel_up`/`fill` helpers do not clip to a sub-rect, so this
/// rebuilds the same `BASE`/`LIGHT`/`DARK` bevel from `draw_window` with
/// [`overlay_fill`]; the look is identical and a partially off-screen rect is
/// clipped without panicking. The selected row reuses the active title-bar
/// colours (`TITLE_ACTIVE` fill, white text).
pub fn paint_overlay<T: Target + ?Sized>(
    t: &mut T,
    rect: serenity::Rect,
    items: &[&str],
    selected: usize,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    overlay_fill(t, rect, rect, BASE);
    overlay_bevel(t, rect, rect, true);
    // 1 px inner border, like the frame body in `draw_window`.
    overlay_bevel(
        t,
        rect,
        serenity::Rect {
            x: rect.x + 1,
            y: rect.y + 1,
            w: rect.w.saturating_sub(2),
            h: rect.h.saturating_sub(2),
        },
        false,
    );

    let row_x = rect.x + OVERLAY_PAD;
    let row_w = rect.w.saturating_sub(2 * OVERLAY_PAD as u32);
    let row_h = OVERLAY_ROW_H;
    let row_bottom = rect.y + rect.h as i32;
    let text_limit = rect.x as i64 + rect.w as i64 - 4;
    for (i, title) in items.iter().enumerate() {
        let y = rect.y + OVERLAY_PAD + i as i32 * row_h as i32;
        if y + row_h as i32 > row_bottom {
            break;
        }
        let row = serenity::Rect {
            x: row_x,
            y,
            w: row_w,
            h: row_h,
        };
        let selected_row = i == selected;
        let bg = if selected_row { TITLE_ACTIVE } else { BASE };
        overlay_fill(t, rect, row, bg);
        // 2 px left marker in the active-title colour.
        overlay_fill(
            t,
            rect,
            serenity::Rect {
                x: row_x,
                y,
                w: 2,
                h: row_h,
            },
            TITLE_ACTIVE,
        );
        let color = if selected_row { WHITE } else { BLACK };
        text::draw_text_clipped(
            t,
            rect,
            row_x + 8,
            y + (row_h as i32 - 16) / 2,
            title,
            color,
            text_limit,
        );
    }
}

/* ------------------------------------------------------------------------- */
/* Menubar and popup menus */
/* ------------------------------------------------------------------------- */

/// CDE has no menu row under the title bar.
pub fn menubar_rect(_frame: Rect) -> Option<Rect> {
    None
}

/// CDE has no menu row labels.
pub fn menubar_label_rect(_frame: Rect, _labels: &[&str], _index: usize) -> Option<Rect> {
    None
}

/// CDE has no menu row labels.
pub fn menubar_label_at(_frame: Rect, _labels: &[&str], _px: i32, _py: i32) -> Option<usize> {
    None
}

/// CDE has no menu row to highlight.
pub fn paint_menubar_active<T: Target + ?Sized>(
    _t: &mut T,
    _frame: Rect,
    _labels: &[&str],
    _active: Option<usize>,
) {
}

/// Painted width for a Motif popup menu containing `items`.
pub fn menu_width(items: &[MenuItem]) -> u32 {
    let mut width = 120u32;
    for item in items {
        if item.separator {
            continue;
        }
        let mut row = MENU_CHECK_W
            .saturating_add((item.label.len() as u32).saturating_mul(8))
            .saturating_add(16);
        if !item.shortcut.is_empty() {
            row = row
                .saturating_add(12)
                .saturating_add((item.shortcut.len() as u32).saturating_mul(8));
        }
        width = width.max(row);
    }
    width
}

/// Paint a Motif-style popup/dropdown menu: black drop shadow, `BASE` face,
/// raised bevel, active-title selection, check column, disabled text,
/// separators and a right-aligned shortcut column.
pub fn paint_menu<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    items: &[MenuItem],
    hover: Option<usize>,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let full = Rect {
        x: 0,
        y: 0,
        w: t.width(),
        h: t.height(),
    };
    let shadow = Rect {
        x: rect.x.saturating_add(3),
        y: rect.y.saturating_add(3),
        w: rect.w,
        h: rect.h,
    };
    overlay_fill(t, full, shadow, BLACK);
    overlay_fill(t, rect, rect, BASE);
    overlay_bevel(t, rect, rect, true);
    overlay_bevel(
        t,
        rect,
        Rect {
            x: rect.x.saturating_add(1),
            y: rect.y.saturating_add(1),
            w: rect.w.saturating_sub(2),
            h: rect.h.saturating_sub(2),
        },
        false,
    );

    let menu_bottom = rect.y as i64 + rect.h as i64;
    for (i, item) in items.iter().enumerate() {
        let Some(row) = menu_item_rect(rect, items, i) else {
            continue;
        };
        if row.y as i64 + row.h as i64 > menu_bottom {
            break;
        }
        if item.separator {
            let sy = row.y as i64 + row.h as i64 / 2;
            overlay_fill(
                t,
                rect,
                Rect {
                    x: row.x.saturating_add(2),
                    y: clamp_i32(sy),
                    w: row.w.saturating_sub(4),
                    h: 1,
                },
                DARK,
            );
            overlay_fill(
                t,
                rect,
                Rect {
                    x: row.x.saturating_add(2),
                    y: clamp_i32(sy + 1),
                    w: row.w.saturating_sub(4),
                    h: 1,
                },
                LIGHT,
            );
            continue;
        }
        let is_hover = item.enabled && hover == Some(i);
        if is_hover {
            overlay_fill(t, rect, row, TITLE_ACTIVE);
        }
        let color = if !item.enabled {
            DARK
        } else if is_hover {
            WHITE
        } else {
            BLACK
        };
        if item.checked {
            let ox = row.x as i64 + 5;
            let oy = row.y as i64 + (row.h as i64 - 8) / 2;
            for (row_index, bits) in MENU_CHECK_MARK.iter().enumerate() {
                for col in 0..8i64 {
                    if *bits & (0x80 >> col) != 0 {
                        overlay_fill(
                            t,
                            rect,
                            Rect {
                                x: clamp_i32(ox + col),
                                y: clamp_i32(oy + row_index as i64),
                                w: 1,
                                h: 1,
                            },
                            color,
                        );
                    }
                }
            }
        }
        let row_right = row.x as i64 + row.w as i64;
        let label_x = row.x as i64 + MENU_CHECK_W as i64;
        let sw = item.shortcut.len() as i64 * 8;
        let raw_shortcut_x = row_right - 4 - sw;
        let show_shortcut = sw > 0 && raw_shortcut_x >= label_x + 8;
        let avail = if show_shortcut {
            (raw_shortcut_x - 8 - label_x).max(0)
        } else {
            (row_right - 4 - label_x).max(0)
        };
        let max_chars = (avail / 8).max(0) as usize;
        let n = item.label.len().min(max_chars);
        let label = core::str::from_utf8(&item.label.as_bytes()[..n]).unwrap_or("");
        let ty = clamp_i32(row.y as i64 + (row.h as i64 - 16) / 2);
        text::draw_text_clipped(t, row, clamp_i32(label_x), ty, label, color, row_right - 4);
        if show_shortcut {
            text::draw_text_clipped(
                t,
                row,
                clamp_i32(raw_shortcut_x),
                ty,
                item.shortcut,
                color,
                row_right - 4,
            );
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cde, Theme};
    use std::vec::Vec;

    const SENTINEL: u32 = 0x00123456;

    struct TestTarget {
        w: u32,
        h: u32,
        pixels: Vec<u32>,
    }

    impl TestTarget {
        fn new(w: u32, h: u32) -> Self {
            Self {
                w,
                h,
                pixels: std::vec![SENTINEL; (w * h) as usize],
            }
        }

        fn get(&self, x: u32, y: u32) -> u32 {
            self.pixels[(y * self.w + x) as usize]
        }
    }

    impl Target for TestTarget {
        fn width(&self) -> u32 {
            self.w
        }
        fn height(&self) -> u32 {
            self.h
        }
        fn put(&mut self, x: u32, y: u32, color: u32) {
            if x < self.w && y < self.h {
                self.pixels[(y * self.w + x) as usize] = color;
            }
        }
        fn get(&self, x: u32, y: u32) -> Option<u32> {
            (x < self.w && y < self.h).then(|| self.pixels[(y * self.w + x) as usize])
        }
    }

    #[test]
    fn backdrop_tiles_every_pixel_from_cobble() {
        // `CobbleRound` is two opaque colours; an untouched pixel keeps the
        // sentinel and fails the palette check.
        let cobble = [0x00535569, 0x006F718C];
        let mut t = TestTarget::new(100, 70);
        draw_backdrop(&mut t);
        for y in 0..70 {
            for x in 0..100 {
                let px = t.get(x, y);
                assert!(cobble.contains(&px), "({x},{y}) = {px:#010X}");
            }
        }
    }

    #[test]
    fn window_bevel_title_and_close_button() {
        let mut t = TestTarget::new(210, 130);
        draw_window(&mut t, 0, 0, 200, 120, "Test", true, CLIENT_LIGHT);

        // Outer 5 px bevel (light top/left, dark bottom/right).
        assert_eq!(t.get(0, 0), LIGHT);
        assert_eq!(t.get(0, 60), LIGHT);
        assert_eq!(t.get(199, 60), DARK);
        assert_eq!(t.get(100, 119), DARK);
        assert_eq!(t.get(6, 5), LIGHT);
        assert_eq!(t.get(100, 26), DARK);

        // Title bar fill, active and inactive.
        assert_eq!(t.get(100, 10), TITLE_ACTIVE);
        let mut i = TestTarget::new(210, 130);
        draw_window(&mut i, 0, 0, 200, 120, "Test", false, CLIENT_LIGHT);
        assert_eq!(i.get(100, 10), TITLE_INACTIVE);

        // The visible close button stays inside the title bar.
        let (cx, cy, cw, ch) = close_button_rect(0, 0, 200);
        assert!(cx >= BORDER as i32 && cy >= BORDER as i32);
        assert!(cx + cw as i32 <= 200 - BORDER as i32);
        assert!(cy + ch as i32 <= BORDER as i32 + TITLE_H as i32);
    }

    #[test]
    fn icon_blends_opaque_and_skips_transparent() {
        let icon = &cde_assets::DESKTOP_ICONS[0];
        let mut opaque = None;
        let mut clear = None;
        for (i, px) in icon.data.chunks_exact(4).enumerate() {
            let (x, y) = (
                (i as u32) % icon.width as u32,
                (i as u32) / icon.width as u32,
            );
            match px[3] {
                255 if opaque.is_none() => opaque = Some((x, y, px[0], px[1], px[2])),
                0 if clear.is_none() => clear = Some((x, y)),
                _ => {}
            }
        }
        let (ox, oy, r, g, b) = opaque.expect("opaque pixel");
        let (cx, cy) = clear.expect("transparent pixel");

        let mut t = TestTarget::new(32, 32);
        draw_icon(&mut t, icon, 0, 0);
        assert_eq!(
            t.get(ox, oy),
            ((r as u32) << 16) | ((g as u32) << 8) | b as u32
        );
        assert_eq!(t.get(cx, cy), SENTINEL);
    }

    #[test]
    fn cursor_draws_mask_and_clips() {
        let lit = cde_assets::CURSOR_LEFT_PTR
            .iter()
            .filter(|&&s| s != 0)
            .count();
        let mut t = TestTarget::new(32, 32);
        draw_cursor(&mut t, 10, 10);
        let changed = (0..32)
            .flat_map(|y| (0..32).map(move |x| (x, y)))
            .filter(|&(x, y)| t.get(x, y) != SENTINEL)
            .count();
        assert_eq!(changed, lit);

        // Edge clipping must not panic or write out of bounds.
        let mut small = TestTarget::new(8, 8);
        draw_cursor(&mut small, 0, 0);
        draw_cursor(&mut small, 8, 8);
        draw_cursor(&mut small, -4, 3);
    }

    #[test]
    fn cde_theme_reports_metrics() {
        let m = Cde.metrics();
        assert_eq!(m.border, 5);
        assert_eq!(m.title_h, 22);
        assert_eq!(m.button, 16);
    }
}
