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

//! `Win95` theme for the Lucarne desktop.
//!
//! A sober Windows-95 look with a discreet CDE/Motif touch (virtual-desktop
//! buttons in the taskbar, 3px frame, uppercase title, vertical separators
//! between taskbar zones). Never GNOME. All artwork is drawn for this
//! repository (see `assets/win95/README.md`); no Microsoft resource is
//! embedded.
//!
//! Like the other themes this module is dependency-free, `no_std` and
//! allocation-free: everything clips to both the target and the drawn rect,
//! does `i64` arithmetic before casting, and never panics on off-screen,
//! negative or degenerate rects. It reuses `serenity::Rect`/`Target`/`Metrics`
//! and the shared `text` glyph table (never duplicating it).

use crate::{
    serenity::{self, ButtonKind, FrameStyle, Metrics, Palette, Rect, Target},
    text, win95_assets,
};
use win95_assets::{
    FontGlyph, FONT_ASCENT, FONT_ATLAS, FONT_ATLAS_W, FONT_BOLD_ATLAS, FONT_BOLD_GLYPHS,
    FONT_CELL_H, FONT_CELL_W, FONT_COLS, FONT_DESCENT, FONT_GLYPHS, FONT_PEN_X, FONT_PEN_Y,
};

// ---------------------------------------------------------------------------
// Colours (exact 0x00RRGGBB)
// ---------------------------------------------------------------------------

pub const DESKTOP: u32 = 0x008080;
pub const DESKTOP_DARK: u32 = 0x007878;
pub const FACE: u32 = 0xC0C0C0;
pub const LIGHT: u32 = 0xFFFFFF;
pub const SHADOW: u32 = 0x808080;
pub const DARK_SHADOW: u32 = 0x000000;
pub const ACTIVE_GRAD_START: u32 = 0x000080;
pub const ACTIVE_GRAD_END: u32 = 0x1084D0;
pub const INACTIVE_GRAD_START: u32 = 0x808080;
pub const INACTIVE_GRAD_END: u32 = 0xB5B5B5;
pub const TITLE_TEXT: u32 = 0xFFFFFF;
pub const WINDOW_TEXT: u32 = 0x000000;
pub const SELECTION: u32 = 0x000080;
pub const SELECTION_TEXT: u32 = 0xFFFFFF;
pub const FIELD: u32 = 0xFFFFFF;
pub const TOOLTIP: u32 = 0xFFFFE1;
pub const DISABLED: u32 = 0x808080;

// Rich 24-bit colours: smooth gradients and glows (Win95 identity, modern
// depth). These are only used by the Win95 painter, never the palette.
pub const DESKTOP_TOP: u32 = 0x008080; // classic teal, top of the backdrop
pub const DESKTOP_BOTTOM: u32 = 0x0A2E52; // deep blue, bottom of the backdrop
pub const BUTTON_TOP: u32 = 0xECECEC; // button face, lit from above
pub const BUTTON_BOTTOM: u32 = 0xC0C0C0;
pub const BUTTON_HOVER_TOP: u32 = 0xFFFFFF;
pub const BUTTON_HOVER_BOTTOM: u32 = 0xD8E6F0;
pub const PANEL_TOP: u32 = 0xE6E6E6; // taskbar band, lit from above
pub const PANEL_BOTTOM: u32 = 0xB4B4B4;
pub const MENU_HOVER_TOP: u32 = 0x1E90FF; // start-menu hover row
pub const MENU_HOVER_BOTTOM: u32 = 0x000080;
pub const START_BANNER_TOP: u32 = 0x1084D0; // start-menu side banner
pub const START_BANNER_BOTTOM: u32 = 0x000080;
pub const TITLE_SHEEN: u32 = 0x39A0E0; // subtle inner highlight under the title

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

/// Frame border (3px; the double bevel is asymmetric, see `paint_window_frame`).
pub const BORDER: u32 = 3;
/// Title-bar height.
pub const TITLE_H: u32 = 18;
/// Title-button size (width x height).
pub const TITLE_BUTTON_W: u32 = 16;
pub const TITLE_BUTTON_H: u32 = 14;
/// Menu row under the title bar.
pub const MENUBAR_H: u32 = 20;
/// Taskbar height.
pub const TASKBAR_H: u32 = 28;
/// Number of virtual desktops.
pub const DESKTOPS: usize = 4;

pub const WIN95_METRICS: Metrics = Metrics {
    border: BORDER,
    title_h: TITLE_H,
    button: TITLE_BUTTON_W,
};

/// `0x00RRGGBB` palette mapped onto the shared `Palette` shape.
pub const WIN95_PALETTE: Palette = Palette {
    desktop: DESKTOP,
    window: FACE,
    button: FACE,
    base: FIELD,
    threed_highlight: LIGHT,
    threed_shadow1: SHADOW,
    threed_shadow2: DARK_SHADOW,
    active_border1: ACTIVE_GRAD_START,
    active_border2: ACTIVE_GRAD_END,
    active_title: TITLE_TEXT,
    active_title_shadow: DARK_SHADOW,
    active_title_stripes: ACTIVE_GRAD_START,
    inactive_border1: INACTIVE_GRAD_START,
    inactive_border2: INACTIVE_GRAD_END,
    inactive_title: TITLE_TEXT,
    inactive_title_shadow: DARK_SHADOW,
    inactive_title_stripes: INACTIVE_GRAD_START,
    hover_highlight: FACE,
    base_text: WINDOW_TEXT,
};

// ---------------------------------------------------------------------------
// Clipping primitives (i64 before casts, no panic on degenerate/offscreen)
// ---------------------------------------------------------------------------

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn clamp_u32(v: i64) -> u32 {
    v.clamp(0, u32::MAX as i64) as u32
}

fn rect_right(r: Rect) -> i64 {
    r.x as i64 + r.w as i64 - 1
}

fn rect_bottom(r: Rect) -> i64 {
    r.y as i64 + r.h as i64 - 1
}

fn contains(r: Rect, px: i64, py: i64) -> bool {
    px >= r.x as i64
        && py >= r.y as i64
        && px < r.x as i64 + r.w as i64
        && py < r.y as i64 + r.h as i64
}

fn shrink(r: Rect, dx: u32, dy: u32) -> Rect {
    Rect {
        x: clamp_i32(r.x as i64 + dx as i64),
        y: clamp_i32(r.y as i64 + dy as i64),
        w: r.w.saturating_sub(2 * dx),
        h: r.h.saturating_sub(2 * dy),
    }
}

fn put_clipped<T: Target + ?Sized>(t: &mut T, clip: Rect, x: i64, y: i64, color: u32) {
    if x < 0 || y < 0 || x > u32::MAX as i64 || y > u32::MAX as i64 {
        return;
    }
    if x < clip.x as i64
        || y < clip.y as i64
        || x >= clip.x as i64 + clip.w as i64
        || y >= clip.y as i64 + clip.h as i64
    {
        return;
    }
    let (x, y) = (x as u32, y as u32);
    if x < t.width() && y < t.height() {
        t.put(x, y, color);
    }
}

fn clamp_span<T: Target + ?Sized>(
    t: &T,
    clip: Rect,
    a: i64,
    b: i64,
    is_x: bool,
) -> Option<(i64, i64)> {
    let lo = if is_x { clip.x } else { clip.y } as i64;
    let hi = if is_x {
        clip.x as i64 + clip.w as i64
    } else {
        clip.y as i64 + clip.h as i64
    };
    let limit = if is_x { t.width() } else { t.height() } as i64;
    let start = a.max(lo).max(0);
    let end = b.min(hi - 1).min(limit - 1);
    if start > end {
        None
    } else {
        Some((start, end))
    }
}

/// Fill a clipped horizontal span of one row.
///
/// The single place that calls [`Target::fill_span`], so whole-row fills use
/// the target's fast path instead of one `put` per pixel.
fn fill_span_clipped<T: Target + ?Sized>(
    t: &mut T,
    clip: Rect,
    x0: i64,
    x1: i64,
    y: i64,
    color: u32,
) {
    if y < 0 || y > u32::MAX as i64 {
        return;
    }
    if y < clip.y as i64 || y >= clip.y as i64 + clip.h as i64 {
        return;
    }
    let y = y as u32;
    if y >= t.height() {
        return;
    }
    let lo = clip.x as i64;
    let hi = clip.x as i64 + clip.w as i64;
    let limit = t.width() as i64;
    let start = x0.max(lo).max(0);
    let end = x1.min(hi - 1).min(limit - 1);
    if start > end {
        return;
    }
    t.fill_span(start as u32, y, (end - start + 1) as u32, color);
}

fn fill_rect<T: Target + ?Sized>(t: &mut T, clip: Rect, r: Rect, color: u32) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let x0 = r.x as i64;
    let y0 = r.y as i64;
    let Some((x0, x1)) = clamp_span(t, clip, x0, x0 + r.w as i64 - 1, true) else {
        return;
    };
    let Some((y0, y1)) = clamp_span(t, clip, y0, y0 + r.h as i64 - 1, false) else {
        return;
    };
    let len = (x1 - x0 + 1) as u32;
    let mut y = y0;
    while y <= y1 {
        t.fill_span(x0 as u32, y as u32, len, color);
        y += 1;
    }
}

fn hline<T: Target + ?Sized>(t: &mut T, clip: Rect, x0: i64, x1: i64, y: i64, color: u32) {
    fill_span_clipped(t, clip, x0, x1, y, color);
}

fn vline<T: Target + ?Sized>(t: &mut T, clip: Rect, x: i64, y0: i64, y1: i64, color: u32) {
    if let Some((y0, y1)) = clamp_span(t, clip, y0, y1, false) {
        let mut y = y0;
        while y <= y1 {
            put_clipped(t, clip, x, y, color);
            y += 1;
        }
    }
}

/// Source-over one pixel of `color` at `a` alpha, clipped to `clip` and the
/// target. Reads the existing pixel back through [`Target::get`] so soft
/// shadows, glows and anti-aliased text blend over the desktop instead of
/// overwriting it.
fn put_aa<T: Target + ?Sized>(t: &mut T, clip: Rect, x: i64, y: i64, color: u32, a: u8) {
    if a == 0 || x < 0 || y < 0 || x > u32::MAX as i64 || y > u32::MAX as i64 {
        return;
    }
    if x < clip.x as i64
        || y < clip.y as i64
        || x >= clip.x as i64 + clip.w as i64
        || y >= clip.y as i64 + clip.h as i64
    {
        return;
    }
    let (x, y) = (x as u32, y as u32);
    if x < t.width() && y < t.height() {
        let (r, g, b) = channels(color);
        serenity::put_rgba(t, x, y, r, g, b, a);
    }
}

fn hline_aa<T: Target + ?Sized>(t: &mut T, clip: Rect, x0: i64, x1: i64, y: i64, a: u8) {
    if a == 0 {
        return;
    }
    let lo = clip.x as i64;
    let hi = clip.x as i64 + clip.w as i64;
    let start = x0.max(lo).max(0);
    let end = x1.min(hi - 1);
    let mut x = start;
    while x <= end {
        put_aa(t, clip, x, y, DARK_SHADOW, a);
        x += 1;
    }
}

fn vline_aa<T: Target + ?Sized>(t: &mut T, clip: Rect, x: i64, y0: i64, y1: i64, a: u8) {
    if a == 0 {
        return;
    }
    let lo = clip.y as i64;
    let hi = clip.y as i64 + clip.h as i64;
    let start = y0.max(lo).max(0);
    let end = y1.min(hi - 1);
    let mut y = start;
    while y <= end {
        put_aa(t, clip, x, y, DARK_SHADOW, a);
        y += 1;
    }
}

/// Blend `color` at `a` alpha over `rect` (used for greyed/selected icons).
fn tint_rect<T: Target + ?Sized>(t: &mut T, clip: Rect, rect: Rect, color: u32, a: u8) {
    if rect.w == 0 || rect.h == 0 || a == 0 {
        return;
    }
    let Some((x0, x1)) = clamp_span(t, clip, rect.x as i64, rect_right(rect), true) else {
        return;
    };
    let Some((y0, y1)) = clamp_span(t, clip, rect.y as i64, rect_bottom(rect), false) else {
        return;
    };
    let mut y = y0;
    while y <= y1 {
        let mut x = x0;
        while x <= x1 {
            put_aa(t, clip, x, y, color, a);
            x += 1;
        }
        y += 1;
    }
}

// ---------------------------------------------------------------------------
// Bevel (the Win95 3D edge)
// ---------------------------------------------------------------------------

/// The Win95 3D bevel, drawn on `rect`'s edges (no face fill).
///
/// `raised` (top/left light, bottom/right dark with an outer black pixel):
/// - top row and left column are `LIGHT`;
/// - one pixel in from the bottom/right is `SHADOW`;
/// - the outermost bottom row and right column are `DARK_SHADOW`.
///
/// `sunken` mirrors it: outer black on top/left, `SHADOW` one pixel in,
/// `LIGHT` on the bottom/right.
pub fn paint_bevel<T: Target + ?Sized>(t: &mut T, rect: Rect, raised: bool) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    let x1 = rect_right(rect);
    let y1 = rect_bottom(rect);
    if raised {
        hline(t, rect, x0, x1, y0, LIGHT);
        vline(t, rect, x0, y0, y1, LIGHT);
        hline(t, rect, x0 + 1, x1 - 1, y1 - 1, SHADOW);
        vline(t, rect, x1 - 1, y0 + 1, y1 - 1, SHADOW);
        hline(t, rect, x0, x1, y1, DARK_SHADOW);
        vline(t, rect, x1, y0 + 1, y1, DARK_SHADOW);
    } else {
        hline(t, rect, x0, x1, y0, DARK_SHADOW);
        vline(t, rect, x0, y0, y1, DARK_SHADOW);
        hline(t, rect, x0 + 1, x1 - 1, y0 + 1, SHADOW);
        vline(t, rect, x0 + 1, y0 + 1, y1 - 1, SHADOW);
        hline(t, rect, x0, x1, y1, LIGHT);
        vline(t, rect, x1, y0 + 1, y1, LIGHT);
    }
}

// ---------------------------------------------------------------------------
// Drop shadow (soft, alpha-blended, approximated by stacked alpha rects)
// ---------------------------------------------------------------------------

/// Blur radius of the soft drop shadow, in px.
pub const SHADOW_EXTENT: u32 = 6;
/// Shadow offset (a few px down and to the right).
pub const SHADOW_DX: i32 = 3;
pub const SHADOW_DY: i32 = 4;
/// Largest shadow margin around a window, for damage rects (bottom + dy).
pub const SHADOW_MARGIN: i32 = SHADOW_EXTENT as i32 + SHADOW_DY;

fn shadow_alpha(d: i64) -> u8 {
    let extent = SHADOW_EXTENT as i64;
    (64 * (extent - d) / extent) as u8
}

/// Soft drop shadow under `rect`: stacked 1px bands below and to the right,
/// darkest nearest the window and fading outward. Drawn before the window so
/// the frame overwrites the interior. Blends over the existing pixels.
pub fn paint_drop_shadow<T: Target + ?Sized>(t: &mut T, rect: Rect, clip: Rect) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let extent = SHADOW_EXTENT as i64;
    let x0 = rect.x as i64 + SHADOW_DX as i64;
    let y0 = rect.y as i64 + SHADOW_DY as i64;
    let right = rect_right(rect);
    let bottom = rect_bottom(rect);

    // Bottom band: stacked rows below the window, fading as `d` grows.
    let mut d = 0i64;
    while d < extent {
        hline_aa(t, clip, x0, right + extent, bottom + 1 + d, shadow_alpha(d));
        d += 1;
    }
    // Right band: stacked columns, overlapping the bottom band in the corner
    // (the natural double-darkening of a corner shadow).
    let mut d = 0i64;
    while d < extent {
        vline_aa(t, clip, right + 1 + d, y0, bottom + extent, shadow_alpha(d));
        d += 1;
    }
}

// ---------------------------------------------------------------------------
// Geometry
// ---------------------------------------------------------------------------

/// Title bar rect inside `frame` (inside the 3px border).
pub fn titlebar_rect(frame: Rect) -> Rect {
    Rect {
        x: clamp_i32(frame.x as i64 + BORDER as i64),
        y: clamp_i32(frame.y as i64 + BORDER as i64),
        w: frame.w.saturating_sub(2 * BORDER),
        h: TITLE_H,
    }
}

/// Content rect inside `frame`: under the title bar and the menu row.
pub fn content_rect(frame: Rect) -> Rect {
    let b = BORDER as i64;
    Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b + TITLE_H as i64 + MENUBAR_H as i64),
        w: clamp_u32(frame.w as i64 - 2 * b),
        h: clamp_u32(frame.h as i64 - 2 * b - TITLE_H as i64 - MENUBAR_H as i64),
    }
}

/// Three 16x14 title buttons, right-aligned in the title bar, left-to-right:
/// Minimize, Maximize, Close.
pub fn button_rects(frame: Rect) -> [(ButtonKind, Rect); 3] {
    let tb = titlebar_rect(frame);
    let right = tb.x as i64 + tb.w as i64 - 2;
    let by = tb.y as i64 + (TITLE_H as i64 - TITLE_BUTTON_H as i64) / 2;
    let make = |x: i64| Rect {
        x: clamp_i32(x),
        y: clamp_i32(by),
        w: TITLE_BUTTON_W,
        h: TITLE_BUTTON_H,
    };
    let step = TITLE_BUTTON_W as i64 + 2;
    let close = make(right - TITLE_BUTTON_W as i64);
    let maximize = make(right - TITLE_BUTTON_W as i64 - step);
    let minimize = make(right - TITLE_BUTTON_W as i64 - 2 * step);
    [
        (ButtonKind::Minimize, minimize),
        (ButtonKind::Maximize, maximize),
        (ButtonKind::Close, close),
    ]
}

/// True when `(px, py)` is inside `kind`'s title button of `frame`.
pub fn hit_button(frame: Rect, kind: ButtonKind, px: i32, py: i32) -> bool {
    button_rects(frame)
        .iter()
        .any(|&(k, r)| k == kind && contains(r, px as i64, py as i64))
}

// ---------------------------------------------------------------------------
// Title-button glyphs (8x8, MSB-left, black)
// ---------------------------------------------------------------------------

const GLYPH_MINIMIZE: [u8; 8] = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00];
const GLYPH_MAXIMIZE: [u8; 8] = [0xFF, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0xFF];
const GLYPH_CLOSE: [u8; 8] = [0xC3, 0x66, 0x3C, 0x18, 0x18, 0x3C, 0x66, 0xC3];

/// Paint one 16x14 title button: face + raised/sunken bevel + black glyph.
pub fn paint_title_button<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    kind: ButtonKind,
    pressed: bool,
    hovered: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    // Face: subtle vertical gradient, brightened on hover (glow).
    if hovered && !pressed {
        fill_vgradient(t, rect, rect, BUTTON_HOVER_TOP, BUTTON_HOVER_BOTTOM);
    } else if pressed {
        fill_rect(t, rect, rect, BUTTON_BOTTOM);
    } else {
        fill_vgradient(t, rect, rect, BUTTON_TOP, BUTTON_BOTTOM);
    }
    paint_bevel(t, rect, !pressed);

    let glyph = match kind {
        ButtonKind::Close => &GLYPH_CLOSE,
        ButtonKind::Maximize => &GLYPH_MAXIMIZE,
        ButtonKind::Minimize => &GLYPH_MINIMIZE,
    };
    let shift = if pressed { 1 } else { 0 };
    let ox = rect.x as i64 + (rect.w as i64 - 8) / 2 + shift;
    let oy = rect.y as i64 + (rect.h as i64 - 8) / 2 + shift;
    for (row, bits) in glyph.iter().enumerate() {
        for col in 0..8i64 {
            if *bits & (0x80 >> col) != 0 {
                put_clipped(t, rect, ox + col, oy + row as i64, DARK_SHADOW);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Wallpaper
// ---------------------------------------------------------------------------

/// Vertical teal → deep-blue backdrop over `rect`, replacing the flat checker.
pub fn paint_desktop<T: Target + ?Sized>(t: &mut T, rect: Rect) {
    fill_vgradient(t, rect, rect, DESKTOP_TOP, DESKTOP_BOTTOM);
}

// ---------------------------------------------------------------------------
// Window frame
// ---------------------------------------------------------------------------

fn channels(c: u32) -> (u8, u8, u8) {
    (
        ((c >> 16) & 0xff) as u8,
        ((c >> 8) & 0xff) as u8,
        (c & 0xff) as u8,
    )
}

fn pack(r: u8, g: u8, b: u8) -> u32 {
    ((r as u32) << 16) | ((g as u32) << 8) | b as u32
}

fn lerp_channel(a: u8, b: u8, num: i64, den: i64) -> u8 {
    let delta = b as i64 - a as i64;
    let n = delta * num;
    let rounded = if n >= 0 {
        (n + den / 2) / den
    } else {
        -((-n + den / 2) / den)
    };
    (a as i64 + rounded).clamp(0, 255) as u8
}

fn fill_hgradient<T: Target + ?Sized>(t: &mut T, clip: Rect, r: Rect, start: u32, end: u32) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let den = r.w as i64 - 1;
    if den <= 0 {
        fill_rect(t, clip, r, start);
        return;
    }
    let (sr, sg, sb) = channels(start);
    let (er, eg, eb) = channels(end);
    let mut x = 0i64;
    while x <= den {
        let color = pack(
            lerp_channel(sr, er, x, den),
            lerp_channel(sg, eg, x, den),
            lerp_channel(sb, eb, x, den),
        );
        vline(t, clip, r.x as i64 + x, r.y as i64, rect_bottom(r), color);
        x += 1;
    }
}

fn fill_vgradient<T: Target + ?Sized>(t: &mut T, clip: Rect, r: Rect, top: u32, bottom: u32) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let den = r.h as i64 - 1;
    if den <= 0 {
        fill_rect(t, clip, r, top);
        return;
    }
    let (tr, tg, tb) = channels(top);
    let (br, bg, bb) = channels(bottom);
    let mut y = 0i64;
    while y <= den {
        let color = pack(
            lerp_channel(tr, br, y, den),
            lerp_channel(tg, bg, y, den),
            lerp_channel(tb, bb, y, den),
        );
        hline(t, clip, r.x as i64, rect_right(r), r.y as i64 + y, color);
        y += 1;
    }
}

// ---------------------------------------------------------------------------
// Anti-aliased text (DejaVu Sans, 8-bit alpha atlas, no_std)
// ---------------------------------------------------------------------------

/// The UI font line height (`ascent + descent`), for vertical centring.
pub fn font_line_height() -> u32 {
    FONT_ASCENT + FONT_DESCENT
}

fn font_glyph(ch: u8) -> Option<FontGlyph> {
    if (0x20..=0x7e).contains(&ch) {
        Some(FONT_GLYPHS[(ch - 0x20) as usize])
    } else {
        None
    }
}

/// Proportional advance (px) of `ch` in the regular font; 0 outside ASCII.
fn char_advance(ch: char) -> i64 {
    if ch.is_ascii() {
        font_glyph(ch as u8).map_or(0, |g| g.advance as i64)
    } else {
        0
    }
}

/// Pixel width of `text` in the regular font.
pub fn text_width(text: &str) -> u32 {
    text_width_impl(text, false)
}

/// Pixel width of `text` in the bold font (titles).
pub fn text_width_bold(text: &str) -> u32 {
    text_width_impl(text, true)
}

fn text_width_impl(text: &str, bold: bool) -> u32 {
    let mut w = 0u32;
    for ch in text.bytes() {
        let table = if bold {
            &FONT_BOLD_GLYPHS
        } else {
            &FONT_GLYPHS
        };
        if (0x20..=0x7e).contains(&ch) {
            w = w.saturating_add(table[(ch - 0x20) as usize].advance as u32);
        }
    }
    w
}

/// Longest prefix of `s` whose width in the chosen font fits in `max_px`.
fn longest_prefix_fit(s: &str, max_px: i64, bold: bool) -> &str {
    let table = if bold {
        &FONT_BOLD_GLYPHS
    } else {
        &FONT_GLYPHS
    };
    let mut w = 0i64;
    let mut end = 0usize;
    for (i, ch) in s.char_indices() {
        let cw = if (0x20..=0x7e).contains(&(ch as u32)) {
            table[(ch as u8 - 0x20) as usize].advance as i64
        } else {
            0
        };
        if w + cw > max_px {
            return &s[..end];
        }
        w += cw;
        end = i + ch.len_utf8();
    }
    s
}

/// Blit one anti-aliased glyph at pen `(pen, y)` (y = line top). Returns the
/// glyph advance so the caller advances the pen proportionally.
fn draw_glyph_aa<T: Target + ?Sized>(
    t: &mut T,
    pen: i64,
    y: i64,
    ch: u8,
    color: u32,
    clip: Rect,
    bold: bool,
) -> u8 {
    let (atlas, glyphs) = if bold {
        (FONT_BOLD_ATLAS, &FONT_BOLD_GLYPHS)
    } else {
        (FONT_ATLAS, &FONT_GLYPHS)
    };
    let g = glyphs[(ch - 0x20) as usize];
    if g.w == 0 || g.h == 0 {
        return g.advance;
    }
    let idx = (ch - 0x20) as i64;
    let col = idx % FONT_COLS as i64;
    let row = idx / FONT_COLS as i64;
    let cell_x0 = col * FONT_CELL_W as i64 + FONT_PEN_X as i64 + g.lsb as i64;
    let cell_y0 = row * FONT_CELL_H as i64 + FONT_PEN_Y as i64 + g.top as i64;
    let mut dy = 0i64;
    while dy < g.h as i64 {
        let mut dx = 0i64;
        while dx < g.w as i64 {
            let idx = (cell_y0 + dy) * FONT_ATLAS_W as i64 + (cell_x0 + dx);
            let a = atlas.get(idx as usize).copied().unwrap_or(0);
            if a != 0 {
                put_aa(
                    t,
                    clip,
                    pen + g.lsb as i64 + dx,
                    y + g.top as i64 + dy,
                    color,
                    a,
                );
            }
            dx += 1;
        }
        dy += 1;
    }
    g.advance
}

/// Draw `text` with the anti-aliased proportional font at line top `(x, y)`,
/// clipped to `clip` and the target.
pub fn draw_text_aa<T: Target + ?Sized>(
    t: &mut T,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    clip: Rect,
) {
    let mut pen = x as i64;
    for ch in text.bytes() {
        if (0x20..=0x7e).contains(&ch) {
            pen += draw_glyph_aa(t, pen, y as i64, ch, color, clip, false) as i64;
        }
    }
}

/// Draw `text` clipped to `clip`; an alias of [`draw_text_aa`] that spells the
/// clipping contract out at the call site.
pub fn draw_text_aa_clipped<T: Target + ?Sized>(
    t: &mut T,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    clip: Rect,
) {
    draw_text_aa(t, x, y, text, color, clip);
}

/// Bold variant of [`draw_text_aa`] (titles, banner).
pub fn draw_text_aa_bold<T: Target + ?Sized>(
    t: &mut T,
    x: i32,
    y: i32,
    text: &str,
    color: u32,
    clip: Rect,
) {
    let mut pen = x as i64;
    for ch in text.bytes() {
        if (0x20..=0x7e).contains(&ch) {
            pen += draw_glyph_aa(t, pen, y as i64, ch, color, clip, true) as i64;
        }
    }
}

/// Draw a single anti-aliased glyph.
pub fn draw_text_aa_char<T: Target + ?Sized>(
    t: &mut T,
    x: i32,
    y: i32,
    ch: u8,
    color: u32,
    clip: Rect,
) {
    if (0x20..=0x7e).contains(&ch) {
        draw_glyph_aa(t, x as i64, y as i64, ch, color, clip, false);
    }
}

/// Paint a full Win95 window frame: 3px double bevel (outer black + raised +
/// sunken), the gradient title bar, truncated white title text, and the 16x16
/// icon slot on the left.
pub fn paint_window_frame<T: Target + ?Sized>(t: &mut T, frame: Rect, title: &str, active: bool) {
    if frame.w == 0 || frame.h == 0 {
        return;
    }
    let x0 = frame.x as i64;
    let y0 = frame.y as i64;
    let x1 = rect_right(frame);
    let y1 = rect_bottom(frame);

    // 3px double bevel: outer black, raised ring, sunken ring.
    hline(t, frame, x0, x1, y0, DARK_SHADOW);
    hline(t, frame, x0, x1, y1, DARK_SHADOW);
    vline(t, frame, x0, y0, y1, DARK_SHADOW);
    vline(t, frame, x1, y0, y1, DARK_SHADOW);
    hline(t, frame, x0 + 1, x1 - 1, y0 + 1, LIGHT);
    vline(t, frame, x0 + 1, y0 + 1, y1 - 1, LIGHT);
    hline(t, frame, x0 + 1, x1 - 1, y1 - 1, SHADOW);
    vline(t, frame, x1 - 1, y0 + 1, y1 - 1, SHADOW);
    hline(t, frame, x0 + 2, x1 - 2, y0 + 2, SHADOW);
    vline(t, frame, x0 + 2, y0 + 2, y1 - 2, SHADOW);
    hline(t, frame, x0 + 2, x1 - 2, y1 - 2, LIGHT);
    vline(t, frame, x1 - 2, y0 + 2, y1 - 2, LIGHT);

    // Title bar: horizontal gradient.
    let tb = titlebar_rect(frame);
    let (start, end) = if active {
        (ACTIVE_GRAD_START, ACTIVE_GRAD_END)
    } else {
        (INACTIVE_GRAD_START, INACTIVE_GRAD_END)
    };
    fill_hgradient(t, frame, tb, start, end);
    // Subtle inner highlight along the bottom of the title bar.
    hline(
        t,
        frame,
        tb.x as i64 + 2,
        rect_right(tb) - 2,
        rect_bottom(tb),
        TITLE_SHEEN,
    );

    // Title text (CDE touch: in CAPITALS), anti-aliased and bold, truncated to
    // fit left of the buttons, with the 16x16 icon on the left.
    let text_x = tb.x as i64 + 2 + 16 + 2;
    let leftmost_button = button_rects(frame)[0].1.x as i64;
    let clip_right = leftmost_button - 3;
    let avail = (clip_right - text_x).max(0);
    // Uppercase into a stack buffer (no allocation), then truncate by width.
    // The cut is pulled back to a char boundary so a long title never
    // disappears through an invalid UTF-8 slice.
    let mut upper = [0u8; 64];
    let mut n = title.len().min(upper.len());
    while n > 0 && !title.is_char_boundary(n) {
        n -= 1;
    }
    for (i, b) in title.bytes().take(n).enumerate() {
        upper[i] = b.to_ascii_uppercase();
    }
    let prefix = longest_prefix_fit(core::str::from_utf8(&upper[..n]).unwrap_or(""), avail, true);
    let ty = tb.y + ((TITLE_H as i64 - font_line_height() as i64) / 2) as i32;
    draw_text_aa_bold(t, text_x as i32, ty, prefix, TITLE_TEXT, tb);
}

/// Menu-row rect of `frame`, matching `paint_menubar`.
pub fn menubar_rect(frame: Rect) -> Option<Rect> {
    let b = BORDER as i64;
    let rect = Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b + TITLE_H as i64),
        w: frame.w.saturating_sub(2 * BORDER),
        h: MENUBAR_H,
    };
    (rect.w != 0 && rect.h != 0).then_some(rect)
}

/// Painted rect of top-level label `index` (start x+8, width
/// `text_width(label)+12`), clipped to the menu row's right edge.
pub fn menubar_label_rect(frame: Rect, labels: &[&str], index: usize) -> Option<Rect> {
    let rect = menubar_rect(frame)?;
    let right = rect.x as i64 + rect.w as i64;
    let mut x = rect.x as i64 + 8;
    for (i, label) in labels.iter().enumerate() {
        if x >= right {
            break;
        }
        let advance = text_width(label) as i64 + 12;
        if i == index {
            let w = advance.min(right - x).max(0) as u32;
            if w == 0 {
                return None;
            }
            return Some(Rect {
                x: clamp_i32(x),
                y: rect.y,
                w,
                h: rect.h,
            });
        }
        x += advance;
    }
    None
}

/// Top-level menu label index under `(px, py)`.
pub fn menubar_label_at(frame: Rect, labels: &[&str], px: i32, py: i32) -> Option<usize> {
    for (i, _) in labels.iter().enumerate() {
        let r = menubar_label_rect(frame, labels, i)?;
        if contains(r, px as i64, py as i64) {
            return Some(i);
        }
    }
    None
}

/// Paint the menu row of `frame`, highlighting `active` (if any).
pub fn paint_menubar_active<T: Target + ?Sized>(
    t: &mut T,
    frame: Rect,
    labels: &[&str],
    active: Option<usize>,
) {
    let Some(rect) = menubar_rect(frame) else {
        return;
    };
    fill_rect(t, rect, rect, FACE);
    let ty = rect.y + ((rect.h as i64 - font_line_height() as i64) / 2) as i32;
    for (i, label) in labels.iter().enumerate() {
        let Some(lr) = menubar_label_rect(frame, labels, i) else {
            break;
        };
        let is_active = active == Some(i);
        if is_active {
            fill_rect(t, rect, lr, SELECTION);
        }
        let color = if is_active {
            SELECTION_TEXT
        } else {
            WINDOW_TEXT
        };
        draw_text_aa(t, lr.x, ty, label, color, rect);
    }
}

/// Paint the menu row of `frame`: face-coloured strip, labels left-aligned.
pub fn paint_menubar<T: Target + ?Sized>(t: &mut T, frame: Rect, labels: &[&str]) {
    paint_menubar_active(t, frame, labels, None);
}

// ---------------------------------------------------------------------------
// Icons
// ---------------------------------------------------------------------------

/// Window/desktop icon. `RecycleBin`, `Settings` and `Help` exist for the
/// desktop and the (optional) wider window-icon set; the shared `Theme` trait
/// only maps `Terminal`, `FileManager` and `Generic` onto them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WindowIcon {
    Terminal,
    FileManager,
    RecycleBin,
    Settings,
    Help,
    Generic,
    Notepad,
    Calculator,
    Search,
    TaskManager,
    ImageViewer,
    MediaPlayer,
    DiskMap,
    Shortcuts,
    Notifications,
    DeviceManager,
    EventViewer,
    DiskManagement,
    ConfigEditor,
    Maintenance,
    Folder,
    TextFile,
    ImageFile,
    Drive,
}

fn icon16(icon: WindowIcon) -> &'static [u8; 1024] {
    match icon {
        WindowIcon::Terminal => win95_assets::TERMINAL16,
        WindowIcon::FileManager => win95_assets::FILE_MANAGER16,
        WindowIcon::RecycleBin => win95_assets::RECYCLE_BIN16,
        WindowIcon::Settings => win95_assets::SETTINGS16,
        WindowIcon::Help => win95_assets::HELP16,
        WindowIcon::Generic => win95_assets::GENERIC16,
        WindowIcon::Notepad => win95_assets::NOTEPAD16,
        WindowIcon::Calculator => win95_assets::CALCULATOR16,
        WindowIcon::Search => win95_assets::SEARCH16,
        WindowIcon::TaskManager => win95_assets::TASK_MANAGER16,
        WindowIcon::ImageViewer => win95_assets::IMAGE_VIEWER16,
        WindowIcon::MediaPlayer => win95_assets::MEDIA_PLAYER16,
        WindowIcon::DiskMap => win95_assets::DISK_MAP16,
        WindowIcon::Shortcuts => win95_assets::SHORTCUTS16,
        WindowIcon::Notifications => win95_assets::NOTIFICATIONS16,
        WindowIcon::DeviceManager => win95_assets::DEVICE_MANAGER16,
        WindowIcon::EventViewer => win95_assets::EVENT_VIEWER16,
        WindowIcon::DiskManagement => win95_assets::DISK_MANAGEMENT16,
        WindowIcon::ConfigEditor => win95_assets::CONFIG_EDITOR16,
        WindowIcon::Maintenance => win95_assets::MAINTENANCE16,
        WindowIcon::Folder => win95_assets::FOLDER16,
        WindowIcon::TextFile => win95_assets::TEXT_FILE16,
        WindowIcon::ImageFile => win95_assets::IMAGE_FILE16,
        WindowIcon::Drive => win95_assets::DRIVE16,
    }
}

fn icon32(icon: WindowIcon) -> &'static [u8; 4096] {
    match icon {
        WindowIcon::Terminal => win95_assets::TERMINAL32,
        WindowIcon::FileManager => win95_assets::FILE_MANAGER32,
        WindowIcon::RecycleBin => win95_assets::RECYCLE_BIN32,
        WindowIcon::Settings => win95_assets::SETTINGS32,
        WindowIcon::Help => win95_assets::HELP32,
        WindowIcon::Generic => win95_assets::GENERIC32,
        WindowIcon::Notepad => win95_assets::NOTEPAD32,
        WindowIcon::Calculator => win95_assets::CALCULATOR32,
        WindowIcon::Search => win95_assets::SEARCH32,
        WindowIcon::TaskManager => win95_assets::TASK_MANAGER32,
        WindowIcon::ImageViewer => win95_assets::IMAGE_VIEWER32,
        WindowIcon::MediaPlayer => win95_assets::MEDIA_PLAYER32,
        WindowIcon::DiskMap => win95_assets::DISK_MAP32,
        WindowIcon::Shortcuts => win95_assets::SHORTCUTS32,
        WindowIcon::Notifications => win95_assets::NOTIFICATIONS32,
        WindowIcon::DeviceManager => win95_assets::DEVICE_MANAGER32,
        WindowIcon::EventViewer => win95_assets::EVENT_VIEWER32,
        WindowIcon::DiskManagement => win95_assets::DISK_MANAGEMENT32,
        WindowIcon::ConfigEditor => win95_assets::CONFIG_EDITOR32,
        WindowIcon::Maintenance => win95_assets::MAINTENANCE32,
        WindowIcon::Folder => win95_assets::FOLDER32,
        WindowIcon::TextFile => win95_assets::TEXT_FILE32,
        WindowIcon::ImageFile => win95_assets::IMAGE_FILE32,
        WindowIcon::Drive => win95_assets::DRIVE32,
    }
}

/// Paint a 16x16 icon with its top-left corner at `(x, y)`, source-over and
/// clipped to the target bounds.
pub fn paint_icon16<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, icon: WindowIcon) {
    draw_icon16(t, x, y, icon16(icon));
}

/// Paint a 32x32 icon with its top-left corner at `(x, y)`, source-over and
/// clipped to the target bounds.
pub fn paint_icon32<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, icon: WindowIcon) {
    draw_icon32(t, x, y, icon);
}

/// Source-over a 16x16 window icon at `rect`.
pub fn paint_window_icon<T: Target + ?Sized>(t: &mut T, rect: Rect, icon: WindowIcon) {
    draw_icon16(t, rect.x, rect.y, icon16(icon));
}

fn draw_icon16<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, data: &[u8; 1024]) {
    draw_rgba16(t, x, y, data);
}

fn draw_rgba16<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, data: &[u8; 1024]) {
    for row in 0..16i64 {
        for col in 0..16i64 {
            let i = ((row * 16 + col) * 4) as usize;
            let r = data[i];
            let g = data[i + 1];
            let b = data[i + 2];
            let a = data[i + 3];
            let (px, py) = (x as i64 + col, y as i64 + row);
            if px < 0 || py < 0 || px > u32::MAX as i64 || py > u32::MAX as i64 {
                continue;
            }
            serenity::put_rgba(t, px as u32, py as u32, r, g, b, a);
        }
    }
}

/// Desktop icon column: `(icon, label)` in top-left layout order.
pub const DESKTOP_ICONS: [(WindowIcon, &str); 6] = [
    (WindowIcon::Terminal, "Terminal"),
    (WindowIcon::FileManager, "Files"),
    (WindowIcon::RecycleBin, "Trash"),
    (WindowIcon::Settings, "Settings"),
    (WindowIcon::Help, "Help"),
    (WindowIcon::Generic, "Generic"),
];

/// Desktop icon layout (pure, tested).
pub const DESKTOP_ICON_X: i32 = 24;
pub const DESKTOP_ICON_Y: i32 = 24;
pub const DESKTOP_ICON_STEP: i32 = 56;
pub const DESKTOP_ICON_W: u32 = 32;
pub const DESKTOP_ICON_H: u32 = 32;

/// Selectable rect (icon plus its right-side label) of desktop icon `index`.
pub fn desktop_icon_rect(index: usize) -> Option<Rect> {
    let (_, name) = *DESKTOP_ICONS.get(index)?;
    let y = DESKTOP_ICON_Y + index as i32 * DESKTOP_ICON_STEP;
    Some(Rect {
        x: DESKTOP_ICON_X,
        y,
        w: 36 + text_width(name) + 4,
        h: DESKTOP_ICON_H,
    })
}

/// Whether desktop icon `index` fits above the taskbar on a `screen_h`-tall
/// surface. Shared by the painter and the hit-test so an invisible icon is
/// never clickable.
pub fn desktop_icon_visible(index: usize, screen_h: u32) -> bool {
    if index >= DESKTOP_ICONS.len() {
        return false;
    }
    let y = DESKTOP_ICON_Y + index as i32 * DESKTOP_ICON_STEP;
    y + (DESKTOP_ICON_H as i32) < screen_h.saturating_sub(TASKBAR_H) as i32
}

/// Index of the visible desktop icon under `(px, py)`, or `None`.
pub fn desktop_icon_at(px: i32, py: i32, screen_h: u32) -> Option<usize> {
    for i in 0..DESKTOP_ICONS.len() {
        if !desktop_icon_visible(i, screen_h) {
            continue;
        }
        if let Some(r) = desktop_icon_rect(i) {
            if contains(r, px as i64, py as i64) {
                return Some(i);
            }
        }
    }
    None
}

/// Draw the desktop icon column; the selected icon is tinted and its label
/// gets a selection-blue background with white text.
pub fn draw_desktop_icons<T: Target + ?Sized>(t: &mut T, selected: Option<usize>) {
    let full = Rect {
        x: 0,
        y: 0,
        w: t.width(),
        h: t.height(),
    };
    for (i, (icon, name)) in DESKTOP_ICONS.iter().enumerate() {
        if !desktop_icon_visible(i, t.height()) {
            break;
        }
        let y = DESKTOP_ICON_Y + i as i32 * DESKTOP_ICON_STEP;
        let is_sel = selected == Some(i);
        draw_icon32(t, DESKTOP_ICON_X, y, *icon);
        if is_sel {
            tint_rect(
                t,
                full,
                Rect {
                    x: DESKTOP_ICON_X,
                    y,
                    w: DESKTOP_ICON_W,
                    h: DESKTOP_ICON_H,
                },
                0x3080FF,
                110,
            );
        }
        let lx = DESKTOP_ICON_X + 36;
        let ly = y + 8;
        if is_sel {
            let lw = text_width(name);
            let label = Rect {
                x: lx - 2,
                y: ly - 1,
                w: lw + 4,
                h: font_line_height() + 2,
            };
            fill_rect(t, label, label, SELECTION);
            draw_text_aa(t, lx, ly, name, SELECTION_TEXT, label);
        } else {
            draw_text_aa(t, lx, ly, name, LIGHT, full);
        }
    }
}

fn draw_icon32<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, icon: WindowIcon) {
    let data = icon32(icon);
    for row in 0..32i64 {
        for col in 0..32i64 {
            let i = ((row * 32 + col) * 4) as usize;
            let r = data[i];
            let g = data[i + 1];
            let b = data[i + 2];
            let a = data[i + 3];
            let (px, py) = (x as i64 + col, y as i64 + row);
            if px < 0 || py < 0 || px > u32::MAX as i64 || py > u32::MAX as i64 {
                continue;
            }
            serenity::put_rgba(t, px as u32, py as u32, r, g, b, a);
        }
    }
}

// ---------------------------------------------------------------------------
// Widgets (Win95 restyling of the serenity primitives)
// ---------------------------------------------------------------------------

/// Frame edges only, no face fill.
pub fn paint_frame<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    _palette: &Palette,
    style: FrameStyle,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    match style {
        FrameStyle::RaisedBox | FrameStyle::RaisedPanel => paint_bevel(t, rect, true),
        FrameStyle::SunkenBox | FrameStyle::SunkenPanel => paint_bevel(t, rect, false),
        FrameStyle::RaisedContainer => {
            paint_bevel(t, rect, true);
            paint_bevel(t, shrink(rect, 1, 1), true);
        }
        FrameStyle::SunkenContainer => {
            paint_bevel(t, rect, false);
            paint_bevel(t, shrink(rect, 1, 1), false);
        }
        FrameStyle::Plain => {
            hline(
                t,
                rect,
                rect.x as i64,
                rect_right(rect),
                rect.y as i64,
                SHADOW,
            );
            vline(
                t,
                rect,
                rect.x as i64,
                rect.y as i64,
                rect_bottom(rect),
                SHADOW,
            );
            hline(
                t,
                rect,
                rect.x as i64,
                rect_right(rect),
                rect_bottom(rect),
                LIGHT,
            );
            vline(
                t,
                rect,
                rect_right(rect),
                rect.y as i64,
                rect_bottom(rect),
                LIGHT,
            );
        }
    }
}

/// Win95 push button: face + raised/sunken bevel, focus ring when focused,
/// muted (flat) when disabled.
pub fn paint_button<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    pressed: bool,
    hovered: bool,
    enabled: bool,
    focused: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    // Face: subtle vertical gradient; hover brightens it (glow).
    if enabled {
        if hovered && !pressed {
            fill_vgradient(t, rect, rect, BUTTON_HOVER_TOP, BUTTON_HOVER_BOTTOM);
        } else if pressed {
            fill_rect(t, rect, rect, BUTTON_BOTTOM);
        } else {
            fill_vgradient(t, rect, rect, BUTTON_TOP, BUTTON_BOTTOM);
        }
    } else {
        fill_rect(t, rect, rect, palette.button);
    }
    if enabled {
        paint_bevel(t, rect, !pressed);
    } else {
        // Flat etched border: no 3D bevel, just a grey outline.
        hline(
            t,
            rect,
            rect.x as i64,
            rect_right(rect),
            rect.y as i64,
            SHADOW,
        );
        vline(
            t,
            rect,
            rect.x as i64,
            rect.y as i64,
            rect_bottom(rect),
            SHADOW,
        );
        hline(
            t,
            rect,
            rect.x as i64,
            rect_right(rect),
            rect_bottom(rect),
            LIGHT,
        );
        vline(
            t,
            rect,
            rect_right(rect),
            rect.y as i64,
            rect_bottom(rect),
            LIGHT,
        );
    }
    if focused {
        let inner = shrink(rect, 3, 3);
        if inner.w >= 2 && inner.h >= 2 {
            let x0 = inner.x as i64;
            let y0 = inner.y as i64;
            let x1 = rect_right(inner);
            let y1 = rect_bottom(inner);
            hline(t, rect, x0, x1, y0, DARK_SHADOW);
            hline(t, rect, x0, x1, y1, DARK_SHADOW);
            vline(t, rect, x0, y0, y1, DARK_SHADOW);
            vline(t, rect, x1, y0, y1, DARK_SHADOW);
        }
    }
}

/// Segmented progress bar: sunken field with selection-blue blocks.
pub fn paint_progressbar<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    min: i32,
    max: i32,
    value: i32,
    text: Option<&str>,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, palette.base);
    paint_bevel(t, rect, false);
    let inner = shrink(rect, 2, 2);
    if inner.w == 0 || inner.h == 0 {
        return;
    }

    const SEG_W: i64 = 7;
    const SEG_GAP: i64 = 1;
    let range = max as i64 - min as i64;
    let filled = if range <= 0 {
        inner.w as i64
    } else {
        (value as i64 - min as i64).clamp(0, range) * inner.w as i64 / range
    };
    let mut x = inner.x as i64;
    let limit = inner.x as i64 + filled;
    while x < limit {
        let w = SEG_W.min(limit - x);
        let seg = Rect {
            x: clamp_i32(x),
            y: inner.y,
            w: w as u32,
            h: inner.h,
        };
        fill_rect(t, rect, seg, SELECTION);
        x += SEG_W + SEG_GAP;
    }

    if let Some(text) = text {
        let text_w = text.len() as i64 * 8;
        let text_x = rect.x as i64 + (rect.w as i64 - text_w) / 2;
        text::draw_text_clipped(
            t,
            rect,
            text_x as i32,
            rect.y + ((rect.h as i64 - 16) / 2) as i32,
            text,
            WINDOW_TEXT,
            rect.x as i64 + rect.w as i64,
        );
    }
}

const CHECK_MARK: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x03, 0x06, 0x0C, 0x00];

/// Checkbox: white field + sunken bevel + black check mark.
pub fn paint_check_box<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    enabled: bool,
    checked: bool,
    pressed: bool,
) {
    if rect.w < 4 || rect.h < 4 {
        return;
    }
    fill_rect(
        t,
        rect,
        rect,
        if enabled {
            palette.base
        } else {
            palette.window
        },
    );
    paint_bevel(t, rect, false);
    if pressed {
        let inner = shrink(rect, 4, 4);
        if inner.w >= 2 && inner.h >= 2 {
            fill_rect(t, rect, inner, SHADOW);
        }
    }
    if checked {
        let ox = rect.x as i64 + (rect.w as i64 - 8) / 2;
        let oy = rect.y as i64 + (rect.h as i64 - 8) / 2;
        let color = if enabled { WINDOW_TEXT } else { DISABLED };
        for (row, bits) in CHECK_MARK.iter().enumerate() {
            for col in 0..8i64 {
                if *bits & (0x80 >> col) != 0 {
                    put_clipped(t, rect, ox + col, oy + row as i64, color);
                }
            }
        }
    }
}

const RADIO_DOT: [u8; 8] = [0x00, 0x1C, 0x3E, 0x7F, 0x7F, 0x3E, 0x1C, 0x00];

/// Radio button: white field + sunken circle + black dot when checked.
pub fn paint_radio_button<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    checked: bool,
    pressed: bool,
) {
    if rect.w < 8 || rect.h < 8 {
        return;
    }
    let inner = shrink(rect, 2, 2);
    fill_rect(t, rect, rect, palette.base);
    paint_bevel(t, rect, false);
    if pressed {
        fill_rect(t, rect, inner, SHADOW);
    }
    if checked {
        let ox = rect.x as i64 + (rect.w as i64 - 8) / 2;
        let oy = rect.y as i64 + (rect.h as i64 - 8) / 2;
        for (row, bits) in RADIO_DOT.iter().enumerate() {
            for col in 0..8i64 {
                if *bits & (0x80 >> col) != 0 {
                    put_clipped(t, rect, ox + col, oy + row as i64, WINDOW_TEXT);
                }
            }
        }
    }
}

/// Sunken text entry with a 1px caret at the cursor glyph.
pub fn paint_text_field<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    text: &str,
    cursor: usize,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, palette.base);
    paint_bevel(t, rect, false);
    let tx = rect.x as i64 + 4;
    let ty = rect.y + ((rect.h as i64 - 16) / 2) as i32;
    text::draw_text_clipped(
        t,
        rect,
        tx as i32,
        ty,
        text,
        WINDOW_TEXT,
        rect.x as i64 + rect.w as i64 - 4,
    );
    let caret_x = tx + cursor as i64 * 8;
    vline(
        t,
        rect,
        caret_x,
        rect.y as i64 + 3,
        rect_bottom(rect) - 3,
        WINDOW_TEXT,
    );
}

/// Thumb rect of a vertical scrollbar inside `track` (between the arrows).
pub fn scrollbar_thumb_rect(track: Rect, value: i32, min: i32, max: i32, page: i32) -> Rect {
    const ARROW: u32 = 16;
    let inner_h = track.h.saturating_sub(2 * ARROW);
    let range = (max as i64 - min as i64 - page as i64).max(1);
    let max_thumb = inner_h as i64;
    let thumb_h =
        ((page as i64 * inner_h as i64) / range).clamp(max_thumb.min(8), max_thumb) as u32;
    let span = (max as i64 - min as i64 - page as i64).max(0);
    let pos = if span == 0 {
        0
    } else {
        (value as i64 - min as i64).clamp(0, span) * (inner_h as i64 - thumb_h as i64) / range
    };
    Rect {
        x: clamp_i32(track.x as i64 + 2),
        y: clamp_i32(track.y as i64 + ARROW as i64 + pos),
        w: track.w.saturating_sub(4),
        h: thumb_h,
    }
}

/// Vertical scrollbar: sunken track, top/bottom arrow buttons, raised thumb.
pub fn paint_scrollbar<T: Target + ?Sized>(
    t: &mut T,
    track: Rect,
    palette: &Palette,
    value: i32,
    min: i32,
    max: i32,
    page: i32,
) {
    if track.w < 2 || track.h < 2 {
        return;
    }
    fill_rect(t, track, track, palette.window);
    paint_bevel(t, track, false);

    const ARROW: u32 = 16;
    let top = Rect {
        x: track.x + 1,
        y: track.y + 1,
        w: track.w - 2,
        h: ARROW - 1,
    };
    let bottom = Rect {
        x: track.x + 1,
        y: track.y + track.h as i32 - ARROW as i32,
        w: track.w - 2,
        h: ARROW - 1,
    };
    fill_rect(t, track, top, palette.button);
    paint_bevel(t, top, true);
    fill_rect(t, track, bottom, palette.button);
    paint_bevel(t, bottom, true);

    let thumb = scrollbar_thumb_rect(track, value, min, max, page);
    fill_rect(t, track, thumb, palette.button);
    paint_bevel(t, thumb, true);
}

/// Thumb rect of a horizontal scrollbar inside `track` (between the arrows).
pub fn scrollbar_h_thumb_rect(track: Rect, value: i32, min: i32, max: i32, page: i32) -> Rect {
    const ARROW: u32 = 16;
    let inner_w = track.w.saturating_sub(2 * ARROW);
    let total = (max as i64 - min as i64).max(1);
    let max_thumb = inner_w as i64;
    let thumb_w =
        ((page as i64 * inner_w as i64) / total).clamp(max_thumb.min(8), max_thumb) as u32;
    let span = (max as i64 - min as i64 - page as i64).max(0);
    let denom = (inner_w as i64 - thumb_w as i64).max(0);
    let pos = if span == 0 || denom == 0 {
        0
    } else {
        (value as i64 - min as i64).clamp(0, span) * denom / span
    };
    Rect {
        x: clamp_i32(track.x as i64 + ARROW as i64 + pos),
        y: clamp_i32(track.y as i64 + 2),
        w: thumb_w,
        h: track.h.saturating_sub(4),
    }
}

/// Horizontal scrollbar: sunken track, left/right arrow buttons, raised thumb.
pub fn paint_scrollbar_h<T: Target + ?Sized>(
    t: &mut T,
    track: Rect,
    palette: &Palette,
    value: i32,
    min: i32,
    max: i32,
    page: i32,
) {
    if track.w < 2 || track.h < 2 {
        return;
    }
    fill_rect(t, track, track, palette.window);
    paint_bevel(t, track, false);
    const ARROW: u32 = 16;
    let left = Rect {
        x: track.x + 1,
        y: track.y + 1,
        w: ARROW - 1,
        h: track.h.saturating_sub(2),
    };
    let right = Rect {
        x: track.x + track.w as i32 - ARROW as i32,
        y: track.y + 1,
        w: ARROW - 1,
        h: track.h.saturating_sub(2),
    };
    fill_rect(t, track, left, palette.button);
    paint_bevel(t, left, true);
    fill_rect(t, track, right, palette.button);
    paint_bevel(t, right, true);
    let thumb = scrollbar_h_thumb_rect(track, value, min, max, page);
    fill_rect(t, track, thumb, palette.button);
    paint_bevel(t, thumb, true);
}

/// Tooltip: yellow field, black border, black text.
pub fn paint_tooltip<T: Target + ?Sized>(t: &mut T, rect: Rect, text: &str) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    // Soft shadow under the tooltip, clipped to the whole target (the shadow
    // extends a few px past the tooltip's own rect).
    let full = Rect {
        x: 0,
        y: 0,
        w: t.width(),
        h: t.height(),
    };
    paint_drop_shadow(t, rect, full);

    fill_rect(t, rect, rect, TOOLTIP);
    hline(
        t,
        rect,
        rect.x as i64,
        rect_right(rect),
        rect.y as i64,
        DARK_SHADOW,
    );
    hline(
        t,
        rect,
        rect.x as i64,
        rect_right(rect),
        rect_bottom(rect),
        DARK_SHADOW,
    );
    vline(
        t,
        rect,
        rect.x as i64,
        rect.y as i64,
        rect_bottom(rect),
        DARK_SHADOW,
    );
    vline(
        t,
        rect,
        rect_right(rect),
        rect.y as i64,
        rect_bottom(rect),
        DARK_SHADOW,
    );
    let ty = rect.y + ((rect.h as i64 - font_line_height() as i64) / 2) as i32;
    draw_text_aa(t, rect.x + 3, ty, text, WINDOW_TEXT, rect);
}

// ---------------------------------------------------------------------------
// Reusable widget primitives (menu, button, list row, header, tab, status,
// group box, settings card)
// ---------------------------------------------------------------------------

pub use crate::{
    menu_height, menu_item_at, menu_item_height, menu_item_rect, menu_next_enabled, menu_rect,
    MenuItem, MENU_CHECK_W, MENU_PAD, MENU_ROW_H, MENU_SEP_H,
};

/// Painted width for a popup menu containing `items`.
pub fn menu_width(items: &[MenuItem]) -> u32 {
    let mut width = 120u32;
    for item in items {
        if item.separator {
            continue;
        }
        let mut row = MENU_CHECK_W
            .saturating_add(text_width(item.label))
            .saturating_add(16);
        if !item.shortcut.is_empty() {
            row = row
                .saturating_add(12)
                .saturating_add(text_width(item.shortcut));
        }
        width = width.max(row);
    }
    width
}

/// Paint a popup menu: face body, raised bevel, optional check mark, blue
/// hover gradient with white text, grey disabled rows, etched separators,
/// and a right-aligned shortcut column.
///
/// Like [`paint_tooltip`], the menu has no clip parameter, so its soft drop
/// shadow is clipped to the whole target before the menu body is drawn.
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
    paint_drop_shadow(t, rect, full);
    fill_rect(t, rect, rect, FACE);
    paint_bevel(t, rect, true);

    let bottom = rect.y as i64 + rect.h as i64 - MENU_PAD as i64;
    let mut y = rect.y as i64 + MENU_PAD as i64;
    for (i, item) in items.iter().enumerate() {
        let h = menu_item_height(item) as i64;
        if y + h > bottom {
            break;
        }
        if item.separator {
            let sy = y + h / 2;
            hline(t, rect, rect.x as i64 + 4, rect_right(rect) - 4, sy, SHADOW);
            hline(
                t,
                rect,
                rect.x as i64 + 4,
                rect_right(rect) - 4,
                sy + 1,
                LIGHT,
            );
            y += h;
            continue;
        }
        let row = Rect {
            x: clamp_i32(rect.x as i64 + MENU_PAD as i64),
            y: clamp_i32(y),
            w: rect.w.saturating_sub(2 * MENU_PAD),
            h: h as u32,
        };
        let is_hover = item.enabled && hover == Some(i);
        if is_hover {
            fill_vgradient(t, rect, row, MENU_HOVER_TOP, MENU_HOVER_BOTTOM);
        }
        let color = if !item.enabled {
            DISABLED
        } else if is_hover {
            SELECTION_TEXT
        } else {
            WINDOW_TEXT
        };
        if item.checked {
            let ox = row.x as i64 + 5;
            let oy = y + (h - 8) / 2;
            for (row_index, bits) in CHECK_MARK.iter().enumerate() {
                for col in 0..8i64 {
                    if *bits & (0x80 >> col) != 0 {
                        put_clipped(t, rect, ox + col, oy + row_index as i64, color);
                    }
                }
            }
        }
        let label_x = row.x as i64 + MENU_CHECK_W as i64;
        let right_pad = row.x as i64 + row.w as i64 - 4;
        let sw = if item.shortcut.is_empty() {
            0
        } else {
            text_width(item.shortcut) as i64
        };
        let raw_shortcut_x = row.x as i64 + row.w as i64 - 4 - sw;
        let show_shortcut = sw > 0 && raw_shortcut_x >= label_x + 8;
        let avail = if show_shortcut {
            (raw_shortcut_x - 8 - label_x).max(0)
        } else {
            (right_pad - label_x).max(0)
        };
        let prefix = longest_prefix_fit(item.label, avail, false);
        let ty = y + (h - font_line_height() as i64) / 2;
        draw_text_aa(t, clamp_i32(label_x), clamp_i32(ty), prefix, color, row);
        if show_shortcut {
            draw_text_aa(
                t,
                clamp_i32(raw_shortcut_x),
                clamp_i32(ty),
                item.shortcut,
                color,
                row,
            );
        }
        y += h;
    }
}

/// Push button with centered, clipped label; disabled text is grey.
pub fn paint_button_labeled<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    label: &str,
    pressed: bool,
    hovered: bool,
    enabled: bool,
    focused: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    paint_button(t, rect, palette, pressed, hovered, enabled, focused);
    let clip = shrink(rect, 4, 2);
    if clip.w == 0 || clip.h == 0 || label.is_empty() {
        return;
    }
    let prefix = longest_prefix_fit(label, clip.w as i64, false);
    let tw = text_width(prefix) as i64;
    let shift = if pressed { 1 } else { 0 };
    let tx = clip.x as i64 + (clip.w as i64 - tw) / 2 + shift;
    let ty = clip.y as i64 + (clip.h as i64 - font_line_height() as i64) / 2 + shift;
    let color = if enabled { WINDOW_TEXT } else { DISABLED };
    draw_text_aa(t, clamp_i32(tx), clamp_i32(ty), prefix, color, clip);
}

/// Toolbar button: push-button chrome with a centered 16x16 icon.
pub fn paint_toolbar_button<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    icon: WindowIcon,
    pressed: bool,
    hovered: bool,
    enabled: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    paint_button(t, rect, palette, pressed, hovered, enabled, false);
    if rect.w < 16 || rect.h < 16 {
        return;
    }
    let ix = clamp_i32(rect.x as i64 + (rect.w as i64 - 16) / 2);
    let iy = clamp_i32(rect.y as i64 + (rect.h as i64 - 16) / 2);
    paint_icon16(t, ix, iy, icon);
    if !enabled {
        let icon_rect = Rect {
            x: ix,
            y: iy,
            w: 16,
            h: 16,
        };
        tint_rect(t, rect, icon_rect, FACE, 150);
    }
}

fn paint_dotted_outline<T: Target + ?Sized>(t: &mut T, clip: Rect, r: Rect, color: u32) {
    if r.w < 2 || r.h < 2 {
        return;
    }
    let x0 = r.x as i64;
    let x1 = rect_right(r);
    let y0 = r.y as i64;
    let y1 = rect_bottom(r);
    if let Some((a, b)) = clamp_span(t, clip, x0, x1, true) {
        let mut x = if (a - x0) % 2 == 0 { a } else { a + 1 };
        while x <= b {
            put_clipped(t, clip, x, y0, color);
            put_clipped(t, clip, x, y1, color);
            x += 2;
        }
    }
    if let Some((a, b)) = clamp_span(t, clip, y0, y1, false) {
        let mut y = if (a - y0) % 2 == 0 { a } else { a + 1 };
        while y <= b {
            put_clipped(t, clip, x0, y, color);
            put_clipped(t, clip, x1, y, color);
            y += 2;
        }
    }
}

/// List row: `SELECTION` when selected, focused rows get an inner dotted
/// outline, others use `FIELD`; disabled rows fall back to `FACE`.
pub fn paint_list_row<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    selected: bool,
    focused: bool,
    enabled: bool,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    if !enabled {
        fill_rect(t, rect, rect, FACE);
        return;
    }
    fill_rect(t, rect, rect, if selected { SELECTION } else { FIELD });
    if focused {
        let inner = shrink(rect, 2, 2);
        if inner.w >= 2 && inner.h >= 2 {
            let color = if selected { LIGHT } else { DARK_SHADOW };
            paint_dotted_outline(t, rect, inner, color);
        }
    }
}

/// Raised column header cell with clipped text, left- or right-aligned.
pub fn paint_header_cell<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    label: &str,
    right_align: bool,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, FACE);
    paint_bevel(t, rect, true);
    if label.is_empty() {
        return;
    }
    let clip = shrink(rect, 4, 2);
    if clip.w == 0 || clip.h == 0 {
        return;
    }
    let prefix = longest_prefix_fit(label, clip.w as i64, false);
    let tw = text_width(prefix) as i64;
    let x = if right_align {
        clip.x as i64 + clip.w as i64 - tw
    } else {
        clip.x as i64
    };
    let ty = clip.y as i64 + (clip.h as i64 - font_line_height() as i64) / 2;
    draw_text_aa(t, clamp_i32(x), clamp_i32(ty), prefix, WINDOW_TEXT, clip);
}

/// Resizable column divider inside a header strip: a subtle etched 1 px
/// separator (`SHADOW` left, `LIGHT` right), replaced by a `SELECTION`
/// highlight while hovered or dragged. Coordinates are clipped to `header`
/// so a divider on an edge or degenerate header paints nothing.
pub fn paint_header_divider<T: Target + ?Sized>(t: &mut T, header: Rect, x: i32, hovered: bool) {
    if header.w == 0 || header.h == 0 {
        return;
    }
    let x0 = header.x as i64;
    let x1 = x0 + header.w as i64;
    let x = x as i64;
    if x <= x0 || x >= x1 {
        return;
    }
    let y0 = header.y as i64;
    let y1 = y0 + header.h as i64;
    let mut y = y0;
    while y < y1 {
        if hovered {
            put_clipped(t, header, x, y, SELECTION);
        } else {
            put_clipped(t, header, x - 1, y, SHADOW);
            put_clipped(t, header, x, y, LIGHT);
        }
        y += 1;
    }
}

/// Header cell clipped to a table viewport, used while columns are scrolled
/// horizontally. The cell may start left of `clip`; its face and label are
/// clipped to `clip`, and its bevel is painted only when fully visible.
pub fn paint_header_cell_clipped<T: Target + ?Sized>(
    t: &mut T,
    cell: Rect,
    clip: Rect,
    label: &str,
    right_align: bool,
) {
    if cell.w == 0 || cell.h == 0 || clip.w == 0 || clip.h == 0 {
        return;
    }
    let x0 = cell.x.max(clip.x) as i64;
    let x1 = (cell.x as i64 + cell.w as i64).min(clip.x as i64 + clip.w as i64);
    if x1 <= x0 {
        return;
    }
    fill_rect(t, clip, cell, FACE);
    let fully_visible =
        cell.x >= clip.x && cell.x as i64 + cell.w as i64 <= clip.x as i64 + clip.w as i64;
    if fully_visible {
        paint_bevel(t, cell, true);
    }
    if label.is_empty() {
        return;
    }
    let inner = shrink(cell, 4, 2);
    if inner.w == 0 || inner.h == 0 {
        return;
    }
    let prefix = longest_prefix_fit(label, inner.w as i64, false);
    if prefix.is_empty() {
        return;
    }
    let tw = text_width(prefix) as i64;
    let x = if right_align {
        inner.x as i64 + inner.w as i64 - tw
    } else {
        inner.x as i64
    };
    let ty = inner.y as i64 + (inner.h as i64 - font_line_height() as i64) / 2;
    draw_text_aa(t, clamp_i32(x), clamp_i32(ty), prefix, WINDOW_TEXT, clip);
}

/// Vertical resize guide drawn through a table body while a column divider
/// is hovered or dragged. Clipped to `clip`; a non-positive height paints
/// nothing.
pub fn paint_column_guide<T: Target + ?Sized>(t: &mut T, clip: Rect, x: i32, color: u32) {
    if clip.w == 0 || clip.h == 0 {
        return;
    }
    let x = x as i64;
    if x < clip.x as i64 || x >= clip.x as i64 + clip.w as i64 {
        return;
    }
    let y0 = clip.y as i64;
    let y1 = y0 + clip.h as i64;
    let mut y = y0;
    while y < y1 {
        put_clipped(t, clip, x, y, color);
        y += 1;
    }
}

/// Tab: active tab raised with a lit face, inactive tab face recessed; label
/// centered and clipped to the tab.
pub fn paint_tab<T: Target + ?Sized>(t: &mut T, rect: Rect, label: &str, active: bool) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    if active {
        fill_vgradient(t, rect, rect, BUTTON_TOP, BUTTON_BOTTOM);
        paint_bevel(t, rect, true);
    } else {
        fill_rect(t, rect, rect, FACE);
        paint_bevel(t, rect, false);
    }
    if label.is_empty() || rect.w < 2 || rect.h < 2 {
        return;
    }
    let clip = shrink(rect, 4, 2);
    if clip.w == 0 || clip.h == 0 {
        return;
    }
    let prefix = longest_prefix_fit(label, clip.w as i64, false);
    let tw = text_width(prefix) as i64;
    let tx = clip.x as i64 + (clip.w as i64 - tw) / 2;
    let ty = clip.y as i64 + (clip.h as i64 - font_line_height() as i64) / 2;
    draw_text_aa(t, clamp_i32(tx), clamp_i32(ty), prefix, WINDOW_TEXT, clip);
}

/// Sunken status-bar cell filled with `FACE`; the caller draws its text.
pub fn paint_status_panel<T: Target + ?Sized>(t: &mut T, rect: Rect) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, FACE);
    paint_bevel(t, rect, false);
}

/// Etched group box with the title sitting in a notch of the top border.
pub fn paint_group_box<T: Target + ?Sized>(t: &mut T, rect: Rect, title: &str) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    let x1 = rect_right(rect);
    let y1 = rect_bottom(rect);

    let max_title = (rect.w as i64 - 16).max(0);
    let prefix = longest_prefix_fit(title, max_title, false);
    let tw = text_width(prefix) as i64;
    let title_x = x0 + 8;
    if prefix.is_empty() {
        hline(t, rect, x0, x1, y0, SHADOW);
    } else {
        let gap_start = title_x - 3;
        let gap_end = title_x + tw + 3;
        let left_end = (gap_start - 1).min(x1);
        if left_end >= x0 {
            hline(t, rect, x0, left_end, y0, SHADOW);
        }
        let right_start = (gap_end + 1).max(x0);
        if right_start <= x1 {
            hline(t, rect, right_start, x1, y0, SHADOW);
        }
    }
    vline(t, rect, x0, y0, y1, SHADOW);
    hline(t, rect, x0, x1, y1, LIGHT);
    vline(t, rect, x1, y0, y1, LIGHT);

    if !prefix.is_empty() {
        let line_h = font_line_height() as i64;
        let clip = Rect {
            x: rect.x,
            y: clamp_i32(y0 - line_h),
            w: rect.w,
            h: clamp_u32(rect.h as i64 + 2 * line_h),
        };
        let ty = (y0 - line_h / 2) as i32;
        draw_text_aa(t, clamp_i32(title_x), ty, prefix, WINDOW_TEXT, clip);
    }
}

/// Raised clickable settings card; hover lifts it with a light gradient. The
/// caller paints its icon and text inside.
pub fn paint_card<T: Target + ?Sized>(t: &mut T, rect: Rect, hovered: bool) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    if hovered {
        fill_vgradient(t, rect, rect, BUTTON_HOVER_TOP, BUTTON_HOVER_BOTTOM);
    } else {
        fill_rect(t, rect, rect, FACE);
    }
    paint_bevel(t, rect, true);
}

// ---------------------------------------------------------------------------
// Taskbar
// ---------------------------------------------------------------------------

const START_W: u32 = 54;
const START_H: u32 = 22;
const START_INSET: u32 = 2;
const DESKTOP_BTN_W: u32 = 22;
const DESKTOP_BTN_H: u32 = 18;
const DESKTOP_GAP: u32 = 2;
const ENTRY_MAX_W: u32 = 160;
const ENTRY_MIN_W: u32 = 16;
const ENTRY_GAP: u32 = 2;
const ENTRY_H: u32 = 22;
const SEP: i64 = 2;
/// Longest clock string (12-hour with two-digit hour and PM).
const CLOCK_SAMPLE: &str = "12:57 PM";
/// Horizontal padding inside the clock zone (field insets + separator gap).
const CLOCK_PAD: u32 = 16;

/// Width reserved at the right edge of the taskbar for the clock zone,
/// enough for the longest 12h/24h string.
pub fn clock_zone_width(clock: Option<&str>) -> u32 {
    let mut text_w = text_width(CLOCK_SAMPLE);
    if let Some(clock) = clock {
        text_w = text_w.max(text_width(clock));
    }
    text_w + CLOCK_PAD
}

/// Right boundary for window entries: left of the Log Off button, which is
/// itself left of the clock zone.
fn entry_right_limit(band: Rect) -> i64 {
    rect_right(band)
        - clock_zone_width(None) as i64
        - crate::PANEL_LOGOFF_W as i64
        - crate::PANEL_LOGOFF_GAP as i64
}

fn panel_band(screen: Rect) -> Option<Rect> {
    if screen.h < TASKBAR_H || screen.w == 0 {
        return None;
    }
    Some(Rect {
        x: screen.x,
        y: clamp_i32(screen.y as i64 + screen.h as i64 - TASKBAR_H as i64),
        w: screen.w,
        h: TASKBAR_H,
    })
}

/// Start-button rect (the launcher).
pub fn start_rect(screen: Rect) -> Option<Rect> {
    let band = panel_band(screen)?;
    if band.w < START_INSET + START_W + START_INSET {
        return None;
    }
    Some(Rect {
        x: clamp_i32(band.x as i64 + START_INSET as i64),
        y: band.y + ((TASKBAR_H - START_H) as i32) / 2,
        w: START_W,
        h: START_H,
    })
}

/// Left edge of the window-entry zone (after Start + separator + 4 desktop
/// buttons + separator).
fn entries_left(band: Rect) -> i64 {
    band.x as i64
        + START_INSET as i64
        + START_W as i64
        + SEP
        + 2
        + DESKTOPS as i64 * (DESKTOP_BTN_W as i64 + DESKTOP_GAP as i64)
        + SEP
        + 2
}

/// Rect of desktop button `index` (0..4).
pub fn desktop_button_rect(screen: Rect, index: usize) -> Option<Rect> {
    if index >= DESKTOPS {
        return None;
    }
    let band = panel_band(screen)?;
    let x = band.x as i64
        + START_INSET as i64
        + START_W as i64
        + SEP
        + 2
        + index as i64 * (DESKTOP_BTN_W as i64 + DESKTOP_GAP as i64);
    if x + DESKTOP_BTN_W as i64 > entry_right_limit(band) {
        return None;
    }
    Some(Rect {
        x: clamp_i32(x),
        y: band.y + ((TASKBAR_H - DESKTOP_BTN_H) as i32) / 2,
        w: DESKTOP_BTN_W,
        h: DESKTOP_BTN_H,
    })
}

/// Entry `index` of `count` along the taskbar, after the desktop buttons.
/// Entries share the available width dynamically, clamped to
/// `[ENTRY_MIN_W, ENTRY_MAX_W]`; entries that no longer fit return `None`.
pub fn panel_entry_rect(screen: Rect, count: usize, index: usize) -> Option<Rect> {
    let band = panel_band(screen)?;
    if count == 0 || index >= count {
        return None;
    }
    let left = entries_left(band);
    let right_limit = entry_right_limit(band);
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
    Some(Rect {
        x: clamp_i32(x),
        y: band.y + ((TASKBAR_H - ENTRY_H) as i32) / 2,
        w: width as u32,
        h: ENTRY_H,
    })
}

/// Draw a 1px sunken groove separator between taskbar zones.
fn paint_separator<T: Target + ?Sized>(t: &mut T, band: Rect, x: i64) {
    let y0 = band.y as i64 + 4;
    let y1 = band.y as i64 + TASKBAR_H as i64 - 5;
    vline(t, band, x, y0, y1, SHADOW);
    vline(t, band, x + 1, y0, y1, LIGHT);
}

/// Paint the 4 virtual-desktop buttons (active one sunken).
pub fn paint_desktops<T: Target + ?Sized>(t: &mut T, screen: Rect, active: usize) {
    const DIGITS: [&str; DESKTOPS] = ["1", "2", "3", "4"];
    for index in 0..DESKTOPS {
        let Some(r) = desktop_button_rect(screen, index) else {
            continue;
        };
        fill_rect(t, r, r, FACE);
        paint_bevel(t, r, index != active);
        let label = DIGITS.get(index).copied().unwrap_or("1");
        let cw = text_width(label) as i32;
        let ty = r.y + ((r.h as i64 - font_line_height() as i64) / 2) as i32;
        draw_text_aa(t, r.x + (r.w as i32 - cw) / 2, ty, label, WINDOW_TEXT, r);
    }
}

/// Paint the whole taskbar: face band, Start button, desktop buttons, window
/// entries, clock, and the separators between zones.
pub fn paint_panel<T: Target + ?Sized>(
    t: &mut T,
    screen: Rect,
    entries: &[crate::PanelEntry<'_>],
    clock: Option<&str>,
    active_desktop: usize,
) {
    let Some(band) = panel_band(screen) else {
        return;
    };
    // Taskbar: subtle vertical gradient, lit from above, plus the classic 1px
    // top highlight.
    fill_vgradient(t, band, band, PANEL_TOP, PANEL_BOTTOM);
    hline(
        t,
        band,
        band.x as i64,
        rect_right(band),
        band.y as i64,
        LIGHT,
    );

    if let Some(start) = start_rect(screen) {
        fill_vgradient(t, start, start, BUTTON_TOP, BUTTON_BOTTOM);
        paint_bevel(t, start, true);
        let logo_x = start.x + 3;
        let logo_y = start.y + (START_H as i32 - 16) / 2;
        draw_icon16(t, logo_x, logo_y, win95_assets::START16);
        let ty = start.y + ((START_H as i64 - font_line_height() as i64) / 2) as i32;
        draw_text_aa(t, start.x + 3 + 16 + 2, ty, "Start", WINDOW_TEXT, start);
    }

    paint_separator(
        t,
        band,
        band.x as i64 + START_INSET as i64 + START_W as i64 + 1,
    );
    paint_desktops(t, screen, active_desktop);
    paint_separator(t, band, entries_left(band) - 3);

    for (i, entry) in entries.iter().enumerate() {
        let Some(r) = panel_entry_rect(screen, entries.len(), i) else {
            continue;
        };
        fill_vgradient(t, r, r, BUTTON_TOP, BUTTON_BOTTOM);
        paint_bevel(t, r, !entry.active);
        let color = if entry.minimized {
            DISABLED
        } else {
            WINDOW_TEXT
        };
        let ty = r.y + ((r.h as i64 - font_line_height() as i64) / 2) as i32;
        let avail = (r.w as i64 - 8).max(0);
        let prefix = longest_prefix_fit(entry.title, avail, false);
        draw_text_aa(t, r.x + 4, ty, prefix, color, r);
    }

    // Clock zone: separator + sunken field + centered HH:MM / H:MM AM.
    let clock_w = clock_zone_width(None);
    let cx = band.x as i64 + band.w as i64 - clock_w as i64;
    paint_separator(t, band, cx - 2);
    let zone = Rect {
        x: clamp_i32(cx),
        y: band.y + 4,
        w: clock_w - 6,
        h: TASKBAR_H - 8,
    };
    fill_rect(t, band, zone, FACE);
    paint_bevel(t, zone, false);
    if let Some(clock) = clock {
        let text_w = text_width(clock) as i64;
        let x = zone.x as i64 + (zone.w as i64 - text_w) / 2;
        let ty = zone.y + ((zone.h as i64 - font_line_height() as i64) / 2) as i32;
        draw_text_aa(t, x as i32, ty, clock, WINDOW_TEXT, zone);
    }
}

// ---------------------------------------------------------------------------
// Window-switcher overlay
// ---------------------------------------------------------------------------

/// Height of one overlay row.
pub const OVERLAY_ROW_H: u32 = 22;
const OVERLAY_PAD: i32 = 6;

/// Paint the switcher: face fill, raised frame, one row per item, the selected
/// row in selection blue with white text.
pub fn paint_overlay<T: Target + ?Sized>(t: &mut T, rect: Rect, items: &[&str], selected: usize) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, FACE);
    paint_bevel(t, rect, true);

    let row_x = rect.x + OVERLAY_PAD;
    let row_w = rect.w.saturating_sub(2 * OVERLAY_PAD as u32);
    let row_bottom = rect.y + rect.h as i32;
    for (i, title) in items.iter().enumerate() {
        let y = rect.y + OVERLAY_PAD + i as i32 * OVERLAY_ROW_H as i32;
        if y + OVERLAY_ROW_H as i32 > row_bottom {
            break;
        }
        let row = Rect {
            x: row_x,
            y,
            w: row_w,
            h: OVERLAY_ROW_H,
        };
        let selected_row = i == selected;
        let bg = if selected_row { SELECTION } else { FIELD };
        fill_rect(t, rect, row, bg);
        let color = if selected_row {
            SELECTION_TEXT
        } else {
            WINDOW_TEXT
        };
        let ty = y + ((OVERLAY_ROW_H as i64 - font_line_height() as i64) / 2) as i32;
        draw_text_aa(t, row.x + 4, ty, title, color, rect);
    }
}

// ---------------------------------------------------------------------------
// Start menu
// ---------------------------------------------------------------------------

/// One start-menu row: an item, or a separator line immediately above it.
#[derive(Clone, Copy)]
pub struct StartMenuEntry {
    pub label: &'static str,
    pub icon: WindowIcon,
    pub enabled: bool,
    pub separator: bool,
}

/// The fixed Win95 start menu: three live entries, three greyed (no WinKind),
/// a separator, and a disabled "Shut Down…".
pub const START_MENU_ENTRIES: [StartMenuEntry; 7] = [
    StartMenuEntry {
        label: "Terminal",
        icon: WindowIcon::Terminal,
        enabled: true,
        separator: false,
    },
    StartMenuEntry {
        label: "Demo",
        icon: WindowIcon::Generic,
        enabled: true,
        separator: false,
    },
    StartMenuEntry {
        label: "Widgets",
        icon: WindowIcon::Generic,
        enabled: true,
        separator: false,
    },
    StartMenuEntry {
        label: "File Manager",
        icon: WindowIcon::FileManager,
        enabled: false,
        separator: false,
    },
    StartMenuEntry {
        label: "Settings",
        icon: WindowIcon::Settings,
        enabled: false,
        separator: false,
    },
    StartMenuEntry {
        label: "Help",
        icon: WindowIcon::Help,
        enabled: false,
        separator: false,
    },
    StartMenuEntry {
        label: "Shut Down...",
        icon: WindowIcon::Generic,
        enabled: false,
        separator: true,
    },
];

pub const START_MENU_W: u32 = 200;
pub const START_MENU_ITEM_H: u32 = 24;
pub const START_MENU_SEP_H: u32 = 8;
pub const START_MENU_BANNER_W: u32 = 24;
pub const START_MENU_PAD: u32 = 2;

fn menu_row_h(entry: &StartMenuEntry) -> u32 {
    if entry.separator {
        START_MENU_SEP_H
    } else {
        START_MENU_ITEM_H
    }
}

/// Height of the menu for `entries` (saturating: never overflows).
pub fn start_menu_height(entries: &[StartMenuEntry]) -> u32 {
    entries.iter().fold(2 * START_MENU_PAD, |acc, e| {
        acc.saturating_add(menu_row_h(e))
    })
}

/// Popup rect above the taskbar, left-aligned on the Start button.
pub fn start_menu_rect(screen: Rect, entries: &[StartMenuEntry]) -> Option<Rect> {
    let band = panel_band(screen)?;
    let start = start_rect(screen)?;
    let h = start_menu_height(entries);
    Some(Rect {
        x: start.x,
        y: clamp_i32(band.y as i64 - h as i64),
        w: START_MENU_W,
        h,
    })
}

/// Global range `(start, end)` of entries visible from `scroll` within
/// `max_h` pixels. Leading and trailing separators are dropped so the menu
/// never opens on a bare separator line.
pub fn start_menu_visible_range(
    entries: &[StartMenuEntry],
    max_h: u32,
    scroll: usize,
) -> (usize, usize) {
    let len = entries.len();
    let mut start = scroll.min(len);
    while start < len && entries[start].separator {
        start += 1;
    }
    if start >= len {
        return (start, start);
    }
    let avail = max_h.saturating_sub(2 * START_MENU_PAD);
    let mut used = 0u32;
    let mut end = start;
    let mut last_content = start;
    while end < len {
        let h = menu_row_h(&entries[end]);
        if used.saturating_add(h) > avail {
            break;
        }
        used += h;
        end += 1;
        if !entries[end - 1].separator {
            last_content = end;
        }
    }
    if last_content <= start {
        (start, start)
    } else {
        (start, last_content)
    }
}

/// Highest useful scroll offset: the trailing page that still fits `max_h`.
pub fn start_menu_max_scroll(entries: &[StartMenuEntry], max_h: u32) -> usize {
    let len = entries.len();
    if len == 0 {
        return 0;
    }
    let avail = max_h.saturating_sub(2 * START_MENU_PAD);
    let mut used = 0u32;
    let mut start = len;
    for i in (0..len).rev() {
        let h = menu_row_h(&entries[i]);
        if used.saturating_add(h) > avail {
            break;
        }
        used += h;
        start = i;
    }
    let mut s = start.min(len - 1);
    while s < len && entries[s].separator {
        s += 1;
    }
    s.min(len - 1)
}

/// Scroll offset that keeps entry `index` inside the visible range.
pub fn start_menu_scroll_for_index(entries: &[StartMenuEntry], max_h: u32, index: usize) -> usize {
    let len = entries.len();
    if len == 0 {
        return 0;
    }
    let index = index.min(len - 1);
    let max_scroll = start_menu_max_scroll(entries, max_h);
    let ceiling = index.min(max_scroll);
    for scroll in (0..=ceiling).rev() {
        let (start, end) = start_menu_visible_range(entries, max_h, scroll);
        if index >= start && index < end {
            return scroll;
        }
    }
    ceiling
}

/// Bounded scrollbar track painted on a scrolled start menu's right edge.
pub fn start_menu_scrollbar_rect(menu: Rect) -> Rect {
    Rect {
        x: clamp_i32(menu.x as i64 + menu.w as i64 - 18),
        y: menu.y + 4,
        w: 16,
        h: menu.h.saturating_sub(8),
    }
}

/// Row rect of entry `index` (right of the banner), or `None`.
pub fn start_menu_item_rect(menu: Rect, entries: &[StartMenuEntry], index: usize) -> Option<Rect> {
    if index >= entries.len() {
        return None;
    }
    let mut y = menu.y as i64 + START_MENU_PAD as i64;
    for e in &entries[..index] {
        y += menu_row_h(e) as i64;
    }
    let h = menu_row_h(&entries[index]);
    Some(Rect {
        x: clamp_i32(menu.x as i64 + START_MENU_BANNER_W as i64),
        y: clamp_i32(y),
        w: menu.w.saturating_sub(START_MENU_BANNER_W),
        h,
    })
}

/// Index of the enabled item under `(px, py)`, or `None` (banner, separator,
/// disabled row, or outside the menu).
pub fn start_menu_item_at(
    menu: Rect,
    entries: &[StartMenuEntry],
    px: i32,
    py: i32,
) -> Option<usize> {
    for i in 0..entries.len() {
        if entries[i].separator || !entries[i].enabled {
            continue;
        }
        if let Some(r) = start_menu_item_rect(menu, entries, i) {
            if contains(r, px as i64, py as i64) {
                return Some(i);
            }
        }
    }
    None
}

/// Paint the start menu: face body, vertical side banner, rows, separators.
///
/// Clips every row to `menu` (rows that do not fit are dropped) and assumes
/// nothing about `entries` matching `menu`'s height, so a degenerate rect or
/// an over-long slice is safe.
pub fn paint_start_menu<T: Target + ?Sized>(
    t: &mut T,
    menu: Rect,
    entries: &[StartMenuEntry],
    hovered: Option<usize>,
) {
    if menu.w <= START_MENU_BANNER_W || menu.h == 0 {
        return;
    }
    fill_rect(t, menu, menu, FACE);
    paint_bevel(t, menu, true);
    paint_start_banner(t, menu);

    let menu_bottom = menu.y as i64 + menu.h as i64;
    let mut y = menu.y as i64 + START_MENU_PAD as i64;
    for (i, e) in entries.iter().enumerate() {
        let h = menu_row_h(e) as i64;
        if y + h > menu_bottom {
            break;
        }
        if e.separator {
            let sy = y + h / 2;
            hline(t, menu, menu.x as i64 + 3, rect_right(menu) - 3, sy, SHADOW);
            hline(
                t,
                menu,
                menu.x as i64 + 3,
                rect_right(menu) - 3,
                sy + 1,
                LIGHT,
            );
            y += h;
            continue;
        }
        let row = Rect {
            x: clamp_i32(menu.x as i64 + START_MENU_BANNER_W as i64),
            y: y as i32,
            w: menu.w.saturating_sub(START_MENU_BANNER_W),
            h: h as u32,
        };
        let is_hover = hovered == Some(i) && e.enabled;
        if is_hover {
            fill_vgradient(t, menu, row, MENU_HOVER_TOP, MENU_HOVER_BOTTOM);
        }
        let icon_rect = Rect {
            x: row.x + 4,
            y: row.y + (row.h as i32 - 16) / 2,
            w: 16,
            h: 16,
        };
        draw_icon16(t, icon_rect.x, icon_rect.y, icon16(e.icon));
        if !e.enabled {
            tint_rect(t, menu, icon_rect, FACE, 150);
        }
        let color = if !e.enabled {
            DISABLED
        } else if is_hover {
            SELECTION_TEXT
        } else {
            WINDOW_TEXT
        };
        let ty = row.y + ((row.h as i64 - font_line_height() as i64) / 2) as i32;
        draw_text_aa(t, row.x + 4 + 16 + 4, ty, e.label, color, menu);
        y += h;
    }
}

/// Vertical side banner: gradient plus a stacked "Win95" label.
fn paint_start_banner<T: Target + ?Sized>(t: &mut T, menu: Rect) {
    let banner = Rect {
        x: clamp_i32(menu.x as i64 + 2),
        y: clamp_i32(menu.y as i64 + 2),
        w: START_MENU_BANNER_W - 2,
        h: menu.h.saturating_sub(4),
    };
    if banner.w == 0 || banner.h == 0 {
        return;
    }
    fill_vgradient(t, menu, banner, START_BANNER_TOP, START_BANNER_BOTTOM);
    let label = "Win95";
    let step = font_line_height() as i32 + 2;
    let mut ly = banner.y as i64 + 6;
    let banner_bottom = banner.y as i64 + banner.h as i64;
    for ch in label.bytes() {
        if ly + font_line_height() as i64 > banner_bottom {
            break;
        }
        let cw = char_advance(ch as char) as i32;
        let cx = banner.x + (banner.w as i32 - cw) / 2;
        draw_text_aa_char(t, cx, ly as i32, ch, TITLE_TEXT, banner);
        ly += step as i64;
    }
}

// ---------------------------------------------------------------------------
// Virtual desktops (pure, allocation-free model)
// ---------------------------------------------------------------------------

/// Pure visibility model for `DESKTOPS` virtual desktops.
///
/// `workspace_of[i]` is the workspace that window `i` belongs to. On workspace
/// `active`, only the windows whose `workspace_of` equals `active` are visible
/// (`true`); every other desktop's windows stay in their list but are hidden.
/// `lucarne` mirrors this same rule over its `[Workspace; 4]` state.
pub fn switch_workspace<const N: usize>(active: usize, workspace_of: &[u8; N]) -> [bool; N] {
    let mut visible = [false; N];
    for (i, &ws) in workspace_of.iter().enumerate() {
        visible[i] = ws as usize == active;
    }
    visible
}

// ---------------------------------------------------------------------------
// Cursor drawing (deliverable tables; Vasistas owns the on-screen pointer)
// ---------------------------------------------------------------------------

/// Draw a 16x16 pointer cursor table (0 transparent, 1 black, 2 white) with
/// its hotspot at `(x, y)`.
pub fn draw_cursor<T: Target + ?Sized>(t: &mut T, x: i32, y: i32, table: &[[u8; 16]; 16]) {
    for (row, cells) in table.iter().enumerate() {
        for (col, &style) in cells.iter().enumerate() {
            if style == 0 {
                continue;
            }
            let color = if style == 1 { DARK_SHADOW } else { LIGHT };
            let (px, py) = (x as i64 + col as i64, y as i64 + row as i64);
            if px < 0 || py < 0 || px > u32::MAX as i64 || py > u32::MAX as i64 {
                continue;
            }
            let (px, py) = (px as u32, py as u32);
            if px < t.width() && py < t.height() {
                t.put(px, py, color);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const SENTINEL: u32 = 0x0012_3456;

    struct Buf {
        w: u32,
        h: u32,
        px: Vec<u32>,
    }

    impl Buf {
        fn new(w: u32, h: u32) -> Self {
            Self {
                w,
                h,
                px: std::vec![SENTINEL; (w * h) as usize],
            }
        }
        fn get(&self, x: u32, y: u32) -> u32 {
            self.px[(y * self.w + x) as usize]
        }
        fn count(&self, color: u32) -> usize {
            self.px.iter().filter(|&&p| p == color).count()
        }
    }

    impl Target for Buf {
        fn width(&self) -> u32 {
            self.w
        }
        fn height(&self) -> u32 {
            self.h
        }
        fn put(&mut self, x: u32, y: u32, color: u32) {
            if x < self.w && y < self.h {
                self.px[(y * self.w + x) as usize] = color;
            }
        }
        fn get(&self, x: u32, y: u32) -> Option<u32> {
            if x < self.w && y < self.h {
                Some(self.px[(y * self.w + x) as usize])
            } else {
                None
            }
        }
    }

    #[test]
    fn palette_and_metrics_are_exact() {
        assert_eq!(WIN95_PALETTE.desktop, 0x008080);
        assert_eq!(WIN95_PALETTE.button, 0xC0C0C0);
        assert_eq!(WIN95_PALETTE.threed_highlight, 0xFFFFFF);
        assert_eq!(WIN95_PALETTE.threed_shadow1, 0x808080);
        assert_eq!(WIN95_PALETTE.threed_shadow2, 0x000000);
        assert_eq!(WIN95_PALETTE.active_border1, 0x000080);
        assert_eq!(WIN95_PALETTE.active_border2, 0x1084D0);
        assert_eq!(WIN95_PALETTE.active_title, 0xFFFFFF);
        assert_eq!(WIN95_PALETTE.base_text, 0x000000);
        assert_eq!(WIN95_PALETTE.inactive_border1, 0x808080);
        assert_eq!(WIN95_PALETTE.inactive_border2, 0xB5B5B5);

        assert_eq!(WIN95_METRICS.border, 3);
        assert_eq!(WIN95_METRICS.title_h, 18);
        assert_eq!(WIN95_METRICS.button, 16);
        assert_eq!(TASKBAR_H, 28);
        assert_eq!(MENUBAR_H, 20);
    }

    #[test]
    fn raised_bevel_four_sides_and_black_outer() {
        let rect = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 20,
        };
        let mut t = Buf::new(20, 20);
        paint_bevel(&mut t, rect, true);
        // Top/left light.
        assert_eq!(t.get(0, 0), LIGHT);
        assert_eq!(t.get(10, 0), LIGHT);
        assert_eq!(t.get(0, 10), LIGHT);
        // Inner bottom/right shadow.
        assert_eq!(t.get(10, 18), SHADOW);
        assert_eq!(t.get(18, 10), SHADOW);
        // Outer black bottom/right.
        assert_eq!(t.get(10, 19), DARK_SHADOW);
        assert_eq!(t.get(19, 10), DARK_SHADOW);
        // Top-right corner stays light, bottom-left corner black.
        assert_eq!(t.get(19, 0), LIGHT);
        assert_eq!(t.get(0, 19), DARK_SHADOW);
    }

    #[test]
    fn sunken_bevel_four_sides_and_black_outer() {
        let rect = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 20,
        };
        let mut t = Buf::new(20, 20);
        paint_bevel(&mut t, rect, false);
        // Outer black top/left.
        assert_eq!(t.get(10, 0), DARK_SHADOW);
        assert_eq!(t.get(0, 10), DARK_SHADOW);
        // Inner top/left shadow.
        assert_eq!(t.get(10, 1), SHADOW);
        assert_eq!(t.get(1, 10), SHADOW);
        // Bottom/right light.
        assert_eq!(t.get(10, 19), LIGHT);
        assert_eq!(t.get(19, 10), LIGHT);
    }

    #[test]
    fn window_frame_title_gradient_active_and_inactive() {
        let frame = Rect {
            x: 0,
            y: 0,
            w: 200,
            h: 120,
        };
        let mut active = Buf::new(200, 120);
        paint_window_frame(&mut active, frame, "Test", true);
        let tb = titlebar_rect(frame);
        assert_eq!(active.get(tb.x as u32, tb.y as u32), ACTIVE_GRAD_START);
        assert_eq!(
            active.get((tb.x + tb.w as i32 - 1) as u32, tb.y as u32),
            ACTIVE_GRAD_END
        );
        // Readable white title text present in the title bar.
        assert!(active.count(TITLE_TEXT) > 0, "no title text painted");

        let mut inactive = Buf::new(200, 120);
        paint_window_frame(&mut inactive, frame, "Test", false);
        assert_eq!(inactive.get(tb.x as u32, tb.y as u32), INACTIVE_GRAD_START);
        assert_eq!(
            inactive.get((tb.x + tb.w as i32 - 1) as u32, tb.y as u32),
            INACTIVE_GRAD_END
        );
        assert!(inactive.count(TITLE_TEXT) > 0, "no inactive title text");
    }

    #[test]
    fn title_buttons_three_states_and_nonempty_glyphs() {
        let rect = Rect {
            x: 2,
            y: 2,
            w: 16,
            h: 14,
        };
        let mut up = Buf::new(24, 24);
        paint_title_button(&mut up, rect, ButtonKind::Close, false, false);
        assert_eq!(up.get(2, 2), LIGHT);

        let mut down = Buf::new(24, 24);
        paint_title_button(&mut down, rect, ButtonKind::Close, true, false);
        assert_eq!(down.get(2, 2), DARK_SHADOW);

        for kind in [
            ButtonKind::Minimize,
            ButtonKind::Maximize,
            ButtonKind::Close,
        ] {
            for state in [(false, false), (true, false), (false, true)] {
                let mut t = Buf::new(24, 24);
                paint_title_button(&mut t, rect, kind, state.0, state.1);
                assert!(t.count(DARK_SHADOW) > 0, "{kind:?} {:?} empty glyph", state);
            }
        }
    }

    #[test]
    fn taskbar_paints_band_start_desktops_entries_and_clock() {
        let screen = Rect {
            x: 0,
            y: 0,
            w: 1600,
            h: 1200,
        };
        let mut t = Buf::new(1600, 1200);
        let entries = [crate::PanelEntry {
            title: "Terminal",
            active: true,
            minimized: false,
        }];
        paint_panel(&mut t, screen, &entries, Some("12:34"), 1);

        // Every pixel of the band is painted (no sentinel left).
        let band_y = (1200 - TASKBAR_H as i32) as u32;
        for y in band_y..1200 {
            for x in 0..1600 {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }

        // Start + 4 desktop buttons + one entry, non-overlapping and in width.
        let start = start_rect(screen).expect("start");
        assert!(start.x >= 0 && start.x + start.w as i32 <= 1600);
        let mut prev_right = start.x + start.w as i32;
        for i in 0..DESKTOPS {
            let d = desktop_button_rect(screen, i).expect("desktop button");
            assert!(d.x >= prev_right, "desktop button overlaps");
            assert!(d.x + d.w as i32 <= 1600);
            prev_right = d.x + d.w as i32;
        }
        let entry = panel_entry_rect(screen, 1, 0).expect("entry");
        assert!(entry.x >= prev_right, "entry overlaps desktop buttons");
        let clock_zone = clock_zone_width(None) as i32;
        assert!(entry.x + entry.w as i32 <= 1600 - clock_zone - 2);

        // Clock right-aligned: the time text is painted in the right zone.
        let mut clock_pixels = 0;
        for y in band_y..1200 {
            for x in (1600 - clock_zone) as u32..1600 {
                if t.get(x, y) == WINDOW_TEXT {
                    clock_pixels += 1;
                }
            }
        }
        assert!(clock_pixels > 0, "clock text not in the right zone");
    }

    #[test]
    fn switch_workspace_hides_other_desktops_windows() {
        let assignment = [0u8, 1, 1, 2, 3];
        assert_eq!(
            switch_workspace(1, &assignment),
            [false, true, true, false, false]
        );
        assert_eq!(
            switch_workspace(0, &assignment),
            [true, false, false, false, false]
        );
    }

    #[test]
    fn progressbar_segmented_blocks_alternate() {
        let rect = Rect {
            x: 0,
            y: 0,
            w: 100,
            h: 12,
        };
        let mut t = Buf::new(100, 12);
        paint_progressbar(&mut t, rect, &WIN95_PALETTE, 0, 100, 50, None);
        // Inside the field the filled blocks are selection blue...
        assert_eq!(t.get(2, 2), SELECTION);
        // ...and the gap after a block is white (the field).
        assert_eq!(t.get(2 + 7, 2), FIELD);
    }

    #[test]
    fn checkbox_checked_differs_from_unchecked() {
        let rect = Rect {
            x: 0,
            y: 0,
            w: 16,
            h: 16,
        };
        let mut off = Buf::new(16, 16);
        paint_check_box(&mut off, rect, &WIN95_PALETTE, true, false, false);
        let mut on = Buf::new(16, 16);
        paint_check_box(&mut on, rect, &WIN95_PALETTE, true, true, false);
        // A mark pixel (rightmost column of the check mark) is field-white when
        // unchecked and text-black when checked.
        assert_eq!(off.get(11, 7), FIELD);
        assert_eq!(on.get(11, 7), WINDOW_TEXT);
    }

    #[test]
    fn scrollbar_thumb_is_inside_track() {
        let track = Rect {
            x: 0,
            y: 0,
            w: 16,
            h: 100,
        };
        let thumb = scrollbar_thumb_rect(track, 0, 0, 100, 20);
        // Between the two 16px arrows and inside the horizontal span.
        assert!(thumb.y >= track.y + 16);
        assert!(thumb.y + thumb.h as i32 <= track.y + track.h as i32 - 16);
        assert!(thumb.x >= track.x);
        assert!(thumb.x + thumb.w as i32 <= track.x + track.w as i32);
    }

    #[test]
    fn scrollbar_small_tracks_do_not_panic() {
        for h in [0u32, 1, 2, 10, 31, 32] {
            let track = Rect {
                x: 0,
                y: 0,
                w: 16,
                h,
            };
            let thumb = scrollbar_thumb_rect(track, 0, 0, 100, 20);
            assert!(thumb.h <= h);
            let mut t = Buf::new(32, 32);
            paint_scrollbar(&mut t, track, &WIN95_PALETTE, 0, 0, 100, 20);
        }
    }

    #[test]
    fn overlay_covers_whole_rect_and_marks_selection() {
        let rect = Rect {
            x: 100,
            y: 100,
            w: 360,
            h: 56,
        };
        let mut t = Buf::new(1600, 1200);
        paint_overlay(&mut t, rect, &["Alpha", "Beta"], 0);
        for y in rect.y as u32..(rect.y as u32 + rect.h) {
            for x in rect.x as u32..(rect.x as u32 + rect.w) {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }
        let row_h = OVERLAY_ROW_H;
        let sample_x = (rect.x + rect.w as i32 - 8) as u32;
        let selected_y = (rect.y + 6 + row_h as i32 / 2) as u32;
        let plain_y = (rect.y + 6 + row_h as i32 + row_h as i32 / 2) as u32;
        assert_ne!(
            t.get(sample_x, selected_y),
            t.get(sample_x, plain_y),
            "selected and plain rows identical"
        );
    }

    #[test]
    fn desktop_gradient_is_vertical_and_monotonic() {
        let rect = Rect {
            x: 0,
            y: 0,
            w: 64,
            h: 64,
        };
        let mut t = Buf::new(64, 64);
        paint_desktop(&mut t, rect);
        assert_eq!(t.get(0, 0), DESKTOP_TOP);
        assert_eq!(t.get(0, 63), DESKTOP_BOTTOM);
        // The green channel decreases monotonically from top to bottom.
        let green = |y: u32| (t.get(10, y) >> 8) & 0xff;
        for y in 1..64 {
            assert!(green(y) <= green(y - 1), "green channel increased at y={y}");
        }
    }

    #[test]
    fn shadow_darkens_outside_not_inside() {
        let full = Rect {
            x: 0,
            y: 0,
            w: 100,
            h: 100,
        };
        let mut t = Buf::new(100, 100);
        fill_rect(&mut t, full, full, FACE);
        let bg = t.get(50, 50);
        let rect = Rect {
            x: 20,
            y: 20,
            w: 40,
            h: 30,
        };
        paint_drop_shadow(&mut t, rect, full);
        // Below-right of the window is darkened.
        let outside = t.get(
            (rect.x + rect.w as i32 + 2) as u32,
            (rect.y + rect.h as i32 + 2) as u32,
        );
        assert!(outside < bg, "shadow did not darken outside the window");
        // The interior is untouched.
        assert_eq!(t.get(40, 35), bg, "shadow darkened the interior");
        // The shadow fades outward: nearer pixels are darker.
        let near = t.get(
            (rect.x + rect.w as i32 + 1) as u32,
            (rect.y + rect.h as i32 + 1) as u32,
        );
        let far = t.get(
            (rect.x + rect.w as i32 + 6) as u32,
            (rect.y + rect.h as i32 + 6) as u32,
        );
        assert!(near < far, "shadow should fade outward");
    }

    #[test]
    fn font_text_width_positive_and_aa() {
        assert_eq!(text_width(""), 0);
        assert!(text_width("W") > 0);
        assert!(text_width(" ") > 0, "space must have a non-zero advance");
        assert!(text_width("WW") > text_width("W"));

        // "W" in black over flat FACE: anti-aliasing must leave pixels that
        // are neither the background nor the exact text colour.
        let mut t = Buf::new(64, 64);
        let full = Rect {
            x: 0,
            y: 0,
            w: 64,
            h: 64,
        };
        fill_rect(&mut t, full, full, FACE);
        draw_text_aa(&mut t, 4, 4, "W", WINDOW_TEXT, full);
        let mut partial = 0usize;
        for y in 0..64 {
            for x in 0..64 {
                let p = t.get(x, y);
                if p != FACE && p != WINDOW_TEXT {
                    partial += 1;
                }
            }
        }
        assert!(partial > 0, "no partial-alpha pixels (no anti-aliasing)");
    }

    #[test]
    fn start_menu_layout_and_hit_test() {
        let screen = Rect {
            x: 0,
            y: 0,
            w: 1600,
            h: 1200,
        };
        let entries = START_MENU_ENTRIES;
        let menu = start_menu_rect(screen, &entries).expect("menu");
        let band_y = (1200 - TASKBAR_H as i32) as i32;
        assert!(
            menu.y + menu.h as i32 <= band_y,
            "menu overlaps the taskbar"
        );
        assert!(menu.x >= 0 && menu.x + menu.w as i32 <= 1600);
        assert_eq!(menu.h, start_menu_height(&entries));

        // The first (enabled) row hits; the banner and a disabled row do not.
        let r0 = start_menu_item_rect(menu, &entries, 0).expect("row 0");
        assert_eq!(
            start_menu_item_at(
                menu,
                &entries,
                r0.x + r0.w as i32 / 2,
                r0.y + r0.h as i32 / 2
            ),
            Some(0)
        );
        assert_eq!(
            start_menu_item_at(menu, &entries, menu.x + 2, r0.y + r0.h as i32 / 2),
            None
        );
        let r3 = start_menu_item_rect(menu, &entries, 3).expect("row 3");
        assert_eq!(
            start_menu_item_at(menu, &entries, r3.x + 10, r3.y + r3.h as i32 / 2),
            None
        );
        assert_eq!(start_menu_item_at(menu, &entries, 1500, 100), None);
    }

    #[test]
    fn desktop_icon_hit_test_and_selection() {
        let screen_h = 1200;
        let r0 = desktop_icon_rect(0).expect("icon 0");
        assert_eq!(desktop_icon_at(r0.x + 10, r0.y + 10, screen_h), Some(0));
        let r1 = desktop_icon_rect(1).expect("icon 1");
        assert_eq!(desktop_icon_at(r1.x + 10, r1.y + 10, screen_h), Some(1));
        assert_eq!(desktop_icon_at(1000, 1000, screen_h), None);

        // On a short screen an icon the painter skips is not clickable either:
        // 120 px tall still contains the point, but not the whole icon row.
        let short = 120;
        assert!(!desktop_icon_visible(1, short));
        assert_eq!(desktop_icon_at(r1.x + 10, r1.y + 10, short), None);

        // Selection paints the SELECTION background behind the selected label.
        let mut t = Buf::new(400, 300);
        draw_desktop_icons(&mut t, Some(0));
        let lx = (DESKTOP_ICON_X + 36) as u32;
        let ly = (DESKTOP_ICON_Y + 8) as u32;
        assert_eq!(t.get(lx, ly), SELECTION);
    }

    #[test]
    fn panel_marks_the_active_desktop_button_sunken() {
        let screen = Rect {
            x: 0,
            y: 0,
            w: 1600,
            h: 1200,
        };
        for active in 0..DESKTOPS {
            let mut t = Buf::new(1600, 1200);
            paint_panel(&mut t, screen, &[], Some("12:34"), active);
            for i in 0..DESKTOPS {
                let r = desktop_button_rect(screen, i).expect("desktop button");
                let top_left = t.get(r.x as u32, r.y as u32);
                if i == active {
                    assert_eq!(top_left, DARK_SHADOW, "desktop {i} should be sunken");
                } else {
                    assert_eq!(top_left, LIGHT, "desktop {i} should be raised");
                }
            }
        }
    }

    #[test]
    fn opaque_fills_use_row_spans_not_per_pixel_puts() {
        struct SpanCounter {
            spans: usize,
            pixels: usize,
            w: u32,
            h: u32,
        }
        impl Target for SpanCounter {
            fn width(&self) -> u32 {
                self.w
            }
            fn height(&self) -> u32 {
                self.h
            }
            fn put(&mut self, _x: u32, _y: u32, _color: u32) {
                self.pixels += 1;
            }
            fn fill_span(&mut self, _x: u32, _y: u32, len: u32, _color: u32) {
                self.spans += 1;
                self.pixels += len as usize;
            }
        }
        // A 64x16 backdrop: one span per row, never a per-pixel put.
        let mut t = SpanCounter {
            spans: 0,
            pixels: 0,
            w: 64,
            h: 16,
        };
        paint_desktop(
            &mut t,
            Rect {
                x: 0,
                y: 0,
                w: 64,
                h: 16,
            },
        );
        assert_eq!(t.spans, 16, "one fill_span per gradient row");
        assert_eq!(t.pixels, 64 * 16);
    }

    const ALL_ICONS: [WindowIcon; 24] = [
        WindowIcon::Terminal,
        WindowIcon::FileManager,
        WindowIcon::RecycleBin,
        WindowIcon::Settings,
        WindowIcon::Help,
        WindowIcon::Generic,
        WindowIcon::Notepad,
        WindowIcon::Calculator,
        WindowIcon::Search,
        WindowIcon::TaskManager,
        WindowIcon::ImageViewer,
        WindowIcon::MediaPlayer,
        WindowIcon::DiskMap,
        WindowIcon::Shortcuts,
        WindowIcon::Notifications,
        WindowIcon::DeviceManager,
        WindowIcon::EventViewer,
        WindowIcon::DiskManagement,
        WindowIcon::ConfigEditor,
        WindowIcon::Maintenance,
        WindowIcon::Folder,
        WindowIcon::TextFile,
        WindowIcon::ImageFile,
        WindowIcon::Drive,
    ];

    #[test]
    fn all_icons_have_alpha_and_are_2x_upscaled() {
        for icon in ALL_ICONS {
            let small = icon16(icon);
            let big = icon32(icon);
            assert_eq!(small.len(), 1024);
            assert_eq!(big.len(), 4096);
            let mut opaque = 0usize;
            for px in small.chunks_exact(4) {
                assert!(px[3] == 0 || px[3] == 255, "{icon:?} partial alpha");
                if px[3] != 0 {
                    opaque += 1;
                }
            }
            assert!(opaque > 0, "{icon:?} has no opaque pixels");
            for y in 0..16usize {
                for x in 0..16usize {
                    let si = (y * 16 + x) * 4;
                    for dy in 0..2usize {
                        for dx in 0..2usize {
                            let bi = ((y * 2 + dy) * 32 + (x * 2 + dx)) * 4;
                            assert_eq!(
                                &big[bi..bi + 4],
                                &small[si..si + 4],
                                "{icon:?} 32x32 is not a 2x upscale at ({x},{y})"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn icon_painters_are_bounds_safe() {
        let mut tiny = Buf::new(8, 8);
        for icon in ALL_ICONS {
            paint_icon16(&mut tiny, -8, -8, icon);
            paint_icon16(&mut tiny, 4, 4, icon);
            paint_icon16(&mut tiny, i32::MAX, i32::MAX, icon);
            paint_icon32(&mut tiny, -20, -20, icon);
            paint_icon32(&mut tiny, 3, 3, icon);
            paint_icon32(&mut tiny, i32::MIN, i32::MIN, icon);
            paint_window_icon(
                &mut tiny,
                Rect {
                    x: -1,
                    y: -1,
                    w: 4,
                    h: 4,
                },
                icon,
            );
        }
        let mut t16 = Buf::new(16, 16);
        paint_icon16(&mut t16, 0, 0, WindowIcon::Terminal);
        assert_ne!(t16.get(0, 0), SENTINEL);
        let mut t32 = Buf::new(32, 32);
        paint_icon32(&mut t32, 0, 0, WindowIcon::Terminal);
        assert_ne!(t32.get(0, 0), SENTINEL);
        // Clipped at the target edge: no panic and visible part inside.
        let mut edge = Buf::new(8, 8);
        paint_icon32(&mut edge, 4, 4, WindowIcon::Terminal);
        assert_ne!(edge.get(4, 4), SENTINEL);
    }

    fn sample_menu() -> [MenuItem; 4] {
        [
            MenuItem {
                label: "Open",
                shortcut: "",
                enabled: true,
                separator: false,
                checked: true,
            },
            MenuItem {
                label: "Disabled",
                shortcut: "",
                enabled: false,
                separator: false,
                checked: false,
            },
            MenuItem {
                label: "",
                shortcut: "",
                enabled: true,
                separator: true,
                checked: false,
            },
            MenuItem {
                label: "Quit",
                shortcut: "",
                enabled: true,
                separator: false,
                checked: false,
            },
        ]
    }

    #[test]
    fn menu_geometry_clamping_and_hit_test() {
        let items = sample_menu();
        assert_eq!(menu_height(&items), 4 + 20 + 20 + 8 + 20);
        assert_eq!(menu_height(&[]), 4);

        let screen = Rect {
            x: 100,
            y: 100,
            w: 400,
            h: 300,
        };
        let normal = menu_rect(110, 120, 120, &items, screen).expect("fits");
        assert_eq!((normal.x, normal.y, normal.w), (110, 120, 120));
        assert_eq!(normal.h, menu_height(&items));

        // Overflow to the right and bottom: shifted fully inside the screen.
        let clamped = menu_rect(480, 420, 120, &items, screen).expect("shifted");
        assert_eq!(clamped.x, 380);
        assert_eq!(clamped.y, 328);
        assert!(clamped.x >= screen.x && clamped.y >= screen.y);
        assert!(clamped.x + clamped.w as i32 <= screen.x + screen.w as i32);
        assert!(clamped.y + clamped.h as i32 <= screen.y + screen.h as i32);

        // Negative anchor: clamped to the screen origin.
        let neg = menu_rect(-50, -50, 120, &items, screen).expect("clamped");
        assert_eq!((neg.x, neg.y), (100, 100));

        // Cannot fit: zero width or larger than the screen.
        assert!(menu_rect(0, 0, 0, &items, screen).is_none());
        assert!(menu_rect(0, 0, 401, &items, screen).is_none());
        let zero_screen = Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        assert!(menu_rect(0, 0, 120, &items, zero_screen).is_none());

        // Hit-test: enabled non-separator rows hit; disabled/separator do not.
        for index in [0usize, 3] {
            let r = menu_item_rect(normal, &items, index).expect("row");
            assert_eq!(
                menu_item_at(normal, &items, r.x + r.w as i32 / 2, r.y + r.h as i32 / 2),
                Some(index)
            );
        }
        let disabled = menu_item_rect(normal, &items, 1).expect("disabled row");
        assert_eq!(
            menu_item_at(
                normal,
                &items,
                disabled.x + disabled.w as i32 / 2,
                disabled.y + disabled.h as i32 / 2
            ),
            None
        );
        let sep = menu_item_rect(normal, &items, 2).expect("separator");
        assert_eq!(
            menu_item_at(
                normal,
                &items,
                sep.x + sep.w as i32 / 2,
                sep.y + sep.h as i32 / 2
            ),
            None
        );
        assert_eq!(menu_item_at(normal, &items, normal.x - 1, normal.y), None);
        assert_eq!(menu_item_at(normal, &items, 900, 900), None);
        let flat = Rect {
            x: normal.x,
            y: normal.y,
            w: 40,
            h: 10,
        };
        assert_eq!(menu_item_at(flat, &items, flat.x + 10, flat.y + 10), None);
    }

    #[test]
    fn paint_menu_draws_hover_check_disabled_and_separator() {
        let items = sample_menu();
        let screen = Rect {
            x: 0,
            y: 0,
            w: 300,
            h: 200,
        };
        let rect = menu_rect(20, 20, 140, &items, screen).expect("menu");
        let mut t = Buf::new(300, 200);
        paint_menu(&mut t, rect, &items, Some(0));

        for y in rect.y as u32..(rect.y as u32 + rect.h) {
            for x in rect.x as u32..(rect.x as u32 + rect.w) {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }

        let row0 = menu_item_rect(rect, &items, 0).expect("row 0");
        let hover_x = (row0.x + row0.w as i32 - 2) as u32;
        assert_eq!(
            t.get(hover_x, row0.y as u32),
            MENU_HOVER_TOP,
            "hovered row top should use the hover gradient"
        );
        // Check mark is white on the hovered row. CHECK_MARK row 4 has bits
        // for columns 6 and 7; the mark origin is (row.x + 5, row.y + 6).
        assert_eq!(
            t.get((row0.x + 12) as u32, (row0.y + 10) as u32),
            SELECTION_TEXT
        );

        let disabled = menu_item_rect(rect, &items, 1).expect("disabled");
        assert_eq!(
            t.get(
                (disabled.x + disabled.w as i32 - 2) as u32,
                disabled.y as u32 + 2
            ),
            FACE
        );

        let sep = menu_item_rect(rect, &items, 2).expect("separator");
        let sx = (sep.x + 6) as u32;
        let sy = (sep.y + sep.h as i32 / 2) as u32;
        assert_eq!(t.get(sx, sy), SHADOW);
        assert_eq!(t.get(sx, sy + 1), LIGHT);

        // Hovering a disabled row must not highlight it.
        let mut disabled_hover = Buf::new(300, 200);
        paint_menu(&mut disabled_hover, rect, &items, Some(1));
        assert_eq!(
            disabled_hover.get(
                (disabled.x + disabled.w as i32 - 2) as u32,
                disabled.y as u32 + 2
            ),
            FACE
        );
    }

    #[test]
    fn labeled_button_and_toolbar_icon_paint_expected_pixels() {
        let rect = Rect {
            x: 4,
            y: 4,
            w: 80,
            h: 24,
        };
        let mut up = Buf::new(100, 40);
        paint_button_labeled(
            &mut up,
            rect,
            &WIN95_PALETTE,
            "OK",
            false,
            false,
            true,
            false,
        );
        assert_eq!(up.get(rect.x as u32, rect.y as u32), LIGHT);
        assert!(up.count(WINDOW_TEXT) > 0, "label not painted");

        let mut focused = Buf::new(100, 40);
        paint_button_labeled(
            &mut focused,
            rect,
            &WIN95_PALETTE,
            "OK",
            false,
            false,
            true,
            true,
        );
        assert_eq!(
            focused.get((rect.x + 3) as u32, (rect.y + 3) as u32),
            DARK_SHADOW,
            "focus ring missing"
        );

        let mut pressed = Buf::new(100, 40);
        paint_button_labeled(
            &mut pressed,
            rect,
            &WIN95_PALETTE,
            "OK",
            true,
            false,
            true,
            false,
        );
        assert_eq!(pressed.get(rect.x as u32, rect.y as u32), DARK_SHADOW);

        let mut disabled = Buf::new(100, 40);
        paint_button_labeled(
            &mut disabled,
            rect,
            &WIN95_PALETTE,
            "OK",
            false,
            false,
            false,
            false,
        );
        assert_eq!(disabled.get(rect.x as u32, rect.y as u32), SHADOW);
        assert_eq!(disabled.count(WINDOW_TEXT), 0, "disabled label is black");

        // Toolbar button: 32x24 button centers a 16x16 icon at (12, 8); the
        // generated terminal icon has an opaque grey pixel at its top-left.
        let tool = Rect {
            x: 4,
            y: 4,
            w: 32,
            h: 24,
        };
        let mut tb = Buf::new(44, 32);
        paint_toolbar_button(
            &mut tb,
            tool,
            &WIN95_PALETTE,
            WindowIcon::Terminal,
            false,
            false,
            true,
        );
        assert_eq!(tb.get(tool.x as u32, tool.y as u32), LIGHT);
        assert_eq!(tb.get((tool.x + 8) as u32, (tool.y + 4) as u32), SHADOW);

        let mut tb_disabled = Buf::new(44, 32);
        paint_toolbar_button(
            &mut tb_disabled,
            tool,
            &WIN95_PALETTE,
            WindowIcon::Terminal,
            false,
            false,
            false,
        );
        assert_ne!(
            tb_disabled.get((tool.x + 8) as u32, (tool.y + 4) as u32),
            SHADOW,
            "disabled icon should be dimmed"
        );
    }

    #[test]
    fn list_row_header_tab_and_status_paint_expected_pixels() {
        let row = Rect {
            x: 2,
            y: 2,
            w: 60,
            h: 18,
        };
        let mut sel = Buf::new(80, 30);
        paint_list_row(&mut sel, row, true, true, true);
        assert_eq!(sel.get((row.x + 10) as u32, (row.y + 10) as u32), SELECTION);
        assert_eq!(sel.get((row.x + 2) as u32, (row.y + 2) as u32), LIGHT);

        let mut plain = Buf::new(80, 30);
        paint_list_row(&mut plain, row, false, true, true);
        assert_eq!(plain.get((row.x + 10) as u32, (row.y + 10) as u32), FIELD);
        assert_eq!(
            plain.get((row.x + 2) as u32, (row.y + 2) as u32),
            DARK_SHADOW
        );

        let mut sel_plain = Buf::new(80, 30);
        paint_list_row(&mut sel_plain, row, true, false, true);
        assert_eq!(
            sel_plain.get((row.x + 2) as u32, (row.y + 2) as u32),
            SELECTION
        );

        let mut disabled = Buf::new(80, 30);
        paint_list_row(&mut disabled, row, true, true, false);
        assert_eq!(disabled.get((row.x + 10) as u32, (row.y + 10) as u32), FACE);
        assert_eq!(disabled.get((row.x + 2) as u32, (row.y + 2) as u32), FACE);

        let header = Rect {
            x: 2,
            y: 2,
            w: 120,
            h: 20,
        };
        let mut left = Buf::new(160, 40);
        paint_header_cell(&mut left, header, "Name", false);
        assert_eq!(left.get(header.x as u32, header.y as u32), LIGHT);
        assert_eq!(
            left.get(
                (header.x + header.w as i32 - 1) as u32,
                (header.y + header.h as i32 - 1) as u32
            ),
            DARK_SHADOW
        );
        assert!(left.count(WINDOW_TEXT) > 0, "header text missing");
        let mut right = Buf::new(160, 40);
        paint_header_cell(&mut right, header, "Name", true);
        assert_ne!(left.px, right.px, "right align should differ");
        let min_x = |b: &Buf| -> u32 {
            let mut m = u32::MAX;
            for y in (header.y + 1) as u32..(header.y + header.h as i32 - 1) as u32 {
                for x in (header.x + 1) as u32..(header.x + header.w as i32 - 1) as u32 {
                    if b.get(x, y) == WINDOW_TEXT {
                        m = m.min(x);
                    }
                }
            }
            m
        };
        assert!(min_x(&right) > min_x(&left));

        let tab = Rect {
            x: 2,
            y: 2,
            w: 80,
            h: 24,
        };
        let mut active = Buf::new(100, 40);
        paint_tab(&mut active, tab, "General", true);
        assert_eq!(active.get(tab.x as u32, tab.y as u32), LIGHT);
        assert!(active.count(WINDOW_TEXT) > 0, "tab text missing");
        let mut inactive = Buf::new(100, 40);
        paint_tab(&mut inactive, tab, "General", false);
        assert_eq!(inactive.get(tab.x as u32, tab.y as u32), DARK_SHADOW);
        assert!(active.px != inactive.px);

        let status = Rect {
            x: 2,
            y: 2,
            w: 100,
            h: 22,
        };
        let mut st = Buf::new(120, 30);
        paint_status_panel(&mut st, status);
        assert_eq!(st.get(status.x as u32, status.y as u32), DARK_SHADOW);
        assert_eq!(
            st.get(
                (status.x + status.w as i32 - 1) as u32,
                (status.y + status.h as i32 - 1) as u32
            ),
            LIGHT
        );
        assert_eq!(st.get((status.x + 10) as u32, (status.y + 10) as u32), FACE);
    }

    #[test]
    fn group_box_notch_and_card_hover_paint_expected_pixels() {
        let rect = Rect {
            x: 10,
            y: 20,
            w: 120,
            h: 60,
        };
        let mut t = Buf::new(160, 100);
        paint_group_box(&mut t, rect, "Options");
        assert_eq!(t.get(rect.x as u32, rect.y as u32), SHADOW);
        assert_eq!(t.get((rect.x + 4) as u32, rect.y as u32), SHADOW);
        // The top edge is skipped at the start of the title notch.
        assert_ne!(t.get((rect.x + 6) as u32, rect.y as u32), SHADOW);
        assert_eq!(
            t.get((rect.x + rect.w as i32 - 5) as u32, rect.y as u32),
            SHADOW
        );
        assert_eq!(
            t.get(rect.x as u32, (rect.y + 30) as u32),
            SHADOW,
            "left edge"
        );
        assert_eq!(
            t.get((rect.x + 50) as u32, (rect.y + rect.h as i32 - 1) as u32),
            LIGHT,
            "bottom edge"
        );
        assert_eq!(
            t.get((rect.x + rect.w as i32 - 1) as u32, (rect.y + 30) as u32),
            LIGHT,
            "right edge"
        );
        assert!(t.count(WINDOW_TEXT) > 0, "group title missing");

        let mut plain = Buf::new(160, 100);
        paint_group_box(&mut plain, rect, "");
        assert_eq!(
            plain.get((rect.x + 50) as u32, rect.y as u32),
            SHADOW,
            "empty title keeps the top border continuous"
        );

        let card = Rect {
            x: 5,
            y: 5,
            w: 80,
            h: 50,
        };
        let mut normal = Buf::new(100, 70);
        paint_card(&mut normal, card, false);
        assert_eq!(normal.get(card.x as u32, card.y as u32), LIGHT);
        assert_eq!(normal.get((card.x + 10) as u32, (card.y + 10) as u32), FACE);
        let mut hovered = Buf::new(100, 70);
        paint_card(&mut hovered, card, true);
        assert_eq!(hovered.get(card.x as u32, card.y as u32), LIGHT);
        assert_ne!(
            hovered.get((card.x + 10) as u32, (card.y + 2) as u32),
            FACE,
            "hover card should lift with a lighter gradient"
        );
        assert!(normal.px != hovered.px);
    }

    #[test]
    fn widget_primitives_do_not_panic_on_degenerate_rects() {
        let items = sample_menu();
        let rects = [
            Rect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            },
            Rect {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
            },
            Rect {
                x: -50,
                y: -50,
                w: 10,
                h: 10,
            },
            Rect {
                x: 4,
                y: 4,
                w: 2,
                h: 2,
            },
            Rect {
                x: 7,
                y: 7,
                w: 1,
                h: 20,
            },
            Rect {
                x: 5,
                y: 5,
                w: 20,
                h: 1,
            },
            Rect {
                x: 1_000_000,
                y: 1_000_000,
                w: 100,
                h: 100,
            },
            Rect {
                x: -1_000_000,
                y: -1_000_000,
                w: 100,
                h: 100,
            },
        ];
        for rect in rects {
            let mut t = Buf::new(32, 32);
            paint_menu(&mut t, rect, &items, Some(0));
            paint_menu(&mut t, rect, &items, Some(99));
            paint_menu(&mut t, rect, &[], None);
            paint_button_labeled(
                &mut t,
                rect,
                &WIN95_PALETTE,
                "A very long button label",
                true,
                true,
                true,
                true,
            );
            paint_toolbar_button(
                &mut t,
                rect,
                &WIN95_PALETTE,
                WindowIcon::Drive,
                false,
                true,
                true,
            );
            paint_list_row(&mut t, rect, true, true, true);
            paint_list_row(&mut t, rect, false, true, false);
            paint_header_cell(&mut t, rect, "Column", true);
            paint_tab(&mut t, rect, "Tab", true);
            paint_tab(&mut t, rect, "Tab", false);
            paint_status_panel(&mut t, rect);
            paint_group_box(&mut t, rect, "Group");
            paint_group_box(&mut t, rect, "");
            paint_card(&mut t, rect, true);
            paint_card(&mut t, rect, false);
            let _ = menu_item_at(rect, &items, 0, 0);
        }
        let tiny_screen = Rect {
            x: 0,
            y: 0,
            w: 10,
            h: 10,
        };
        assert!(menu_rect(0, 0, 100, &items, tiny_screen).is_none());
        assert!(menu_rect(0, 0, 10, &items, tiny_screen).is_none());
        assert!(menu_rect(i32::MIN, i32::MIN, 10, &[], tiny_screen).is_some());
    }

    #[test]
    fn clock_zone_reserves_longest_12h_string() {
        let sample = text_width("12:57 PM");
        assert!(clock_zone_width(None) >= sample + CLOCK_PAD);
        assert!(clock_zone_width(Some("12:57 PM")) >= sample + CLOCK_PAD);
        assert!(clock_zone_width(None) >= text_width("12:34"));
    }

    #[test]
    fn taskbar_dynamic_entries_fit_twenty_on_wide_and_are_bounded_on_narrow() {
        let wide = Rect {
            x: 0,
            y: 0,
            w: 1600,
            h: 1200,
        };
        let mut prev_right = -1i32;
        let mut count = 0usize;
        for index in 0..20 {
            let rect = panel_entry_rect(wide, 20, index)
                .unwrap_or_else(|| panic!("entry {index} did not fit on 1600 px"));
            assert!(
                rect.x >= prev_right,
                "entry {index} overlaps the previous entry"
            );
            assert!(rect.w >= ENTRY_MIN_W && rect.w <= ENTRY_MAX_W);
            prev_right = rect.x + rect.w as i32;
            count += 1;
        }
        assert_eq!(count, 20);

        let narrow = Rect {
            x: 0,
            y: 0,
            w: 640,
            h: 360,
        };
        let right_limit = 640
            - clock_zone_width(None) as i32
            - crate::PANEL_LOGOFF_W as i32
            - crate::PANEL_LOGOFF_GAP as i32;
        let mut fitted = 0usize;
        let mut prev_right = -1i32;
        for index in 0..20 {
            match panel_entry_rect(narrow, 20, index) {
                Some(rect) => {
                    assert!(rect.x >= prev_right);
                    assert!(rect.x + rect.w as i32 <= right_limit);
                    prev_right = rect.x + rect.w as i32;
                    fitted += 1;
                }
                None => break,
            }
        }
        assert!(fitted > 0 && fitted < 20, "640 px fit {fitted} entries");
    }

    #[test]
    fn start_menu_visible_range_fits_short_screens_and_drops_separators() {
        let item = StartMenuEntry {
            label: "App",
            icon: WindowIcon::Generic,
            enabled: true,
            separator: false,
        };
        let sep = StartMenuEntry {
            label: "",
            icon: WindowIcon::Generic,
            enabled: false,
            separator: true,
        };
        let mut entries = [item; 26];
        for index in [5, 9, 14, 18] {
            entries[index] = sep;
        }
        assert!(start_menu_height(&entries) > 540);

        for screen_h in [360u32, 576u32] {
            let max_h = screen_h - TASKBAR_H - 8;
            let (start, end) = start_menu_visible_range(&entries, max_h, 0);
            assert!(end > start);
            assert!(!entries[start].separator);
            assert!(!entries[end - 1].separator);
            assert!(
                start_menu_height(&entries[start..end]) <= max_h,
                "menu height {} exceeds {max_h}",
                start_menu_height(&entries[start..end])
            );
        }

        let max_h = 360 - TASKBAR_H - 8;
        let max_scroll = start_menu_max_scroll(&entries, max_h);
        let (start, end) = start_menu_visible_range(&entries, max_h, max_scroll);
        assert!(end == entries.len(), "trailing page misses the last entry");
        assert!(!entries[start].separator);
        assert!(start_menu_height(&entries[start..end]) <= max_h);
        let scroll = start_menu_scroll_for_index(&entries, max_h, entries.len() - 1);
        let (s, e) = start_menu_visible_range(&entries, max_h, scroll);
        assert!(scroll <= max_scroll && entries.len() - 1 >= s && entries.len() - 1 < e);
    }

    #[test]
    fn header_divider_paints_etched_and_hovered_clipped() {
        let header = Rect {
            x: 4,
            y: 2,
            w: 20,
            h: 10,
        };
        let mut t = Buf::new(32, 16);
        paint_header_divider(&mut t, header, 10, false);
        for y in 2..12u32 {
            assert_eq!(t.get(9, y), SHADOW);
            assert_eq!(t.get(10, y), LIGHT);
        }
        // Edges outside the header remain untouched.
        assert_eq!(t.get(8, 2), SENTINEL);
        assert_eq!(t.get(11, 2), SENTINEL);
        assert_eq!(t.get(10, 12), SENTINEL);

        let mut hover = Buf::new(32, 16);
        paint_header_divider(&mut hover, header, 10, true);
        for y in 2..12u32 {
            assert_eq!(hover.get(10, y), SELECTION);
            assert_eq!(hover.get(9, y), SENTINEL);
        }

        // Boundary calls paint nothing.
        let mut t = Buf::new(32, 16);
        paint_header_divider(&mut t, header, 4, false);
        paint_header_divider(&mut t, header, 24, false);
        paint_header_divider(&mut t, header, 3, false);
        paint_header_divider(&mut t, header, 25, false);
        assert_eq!(t.count(SENTINEL), 32 * 16);
        let mut t = Buf::new(32, 16);
        let empty = Rect {
            x: 4,
            y: 2,
            w: 0,
            h: 10,
        };
        paint_header_divider(&mut t, empty, 4, true);
        assert_eq!(t.count(SENTINEL), 32 * 16);
    }

    #[test]
    fn horizontal_scrollbar_thumb_and_paint() {
        let track = Rect {
            x: 0,
            y: 0,
            w: 132,
            h: 16,
        };
        let thumb = scrollbar_h_thumb_rect(track, 0, 0, 200, 100);
        assert_eq!((thumb.x, thumb.w), (16, 50));
        let mid = scrollbar_h_thumb_rect(track, 50, 0, 200, 100);
        assert_eq!((mid.x, mid.w), (41, 50));
        let end = scrollbar_h_thumb_rect(track, 100, 0, 200, 100);
        assert_eq!((end.x, end.w), (66, 50));
        let full = scrollbar_h_thumb_rect(track, 0, 0, 100, 100);
        assert_eq!((full.x, full.w), (16, 100));

        let mut t = Buf::new(132, 16);
        paint_scrollbar_h(&mut t, track, &WIN95_PALETTE, 50, 0, 200, 100);
        assert_eq!(t.get(1, 1), LIGHT);
        assert_eq!(t.get(130, 14), DARK_SHADOW);
        assert_eq!(t.get(60, 8), WIN95_PALETTE.button);
        let mut tiny = Buf::new(2, 2);
        let small = Rect {
            x: 0,
            y: 0,
            w: 1,
            h: 1,
        };
        paint_scrollbar_h(&mut tiny, small, &WIN95_PALETTE, 0, 0, 10, 5);
        assert_eq!(tiny.count(SENTINEL), 4);
    }

    #[test]
    fn column_guide_paints_clipped_line() {
        let clip = Rect {
            x: 10,
            y: 5,
            w: 20,
            h: 8,
        };
        let mut t = Buf::new(32, 16);
        paint_column_guide(&mut t, clip, 15, SELECTION);
        for y in 5..13u32 {
            assert_eq!(t.get(15, y), SELECTION);
        }
        assert_eq!(t.get(15, 4), SENTINEL);
        assert_eq!(t.get(15, 13), SENTINEL);
        assert_eq!(t.get(14, 5), SENTINEL);
        assert_eq!(t.get(16, 5), SENTINEL);
        let mut t = Buf::new(32, 16);
        paint_column_guide(&mut t, clip, 9, SELECTION);
        paint_column_guide(&mut t, clip, 30, SELECTION);
        paint_column_guide(
            &mut t,
            Rect {
                x: 10,
                y: 5,
                w: 0,
                h: 8,
            },
            15,
            SELECTION,
        );
        assert_eq!(t.count(SENTINEL), 32 * 16);
    }

    #[test]
    fn clipped_header_cell_stays_inside_viewport() {
        let cell = Rect {
            x: -20,
            y: 0,
            w: 60,
            h: 18,
        };
        let clip = Rect {
            x: 0,
            y: 0,
            w: 30,
            h: 18,
        };
        let mut t = Buf::new(40, 20);
        paint_header_cell_clipped(&mut t, cell, clip, "Very long header label", false);
        assert_eq!(t.get(39, 0), SENTINEL);
        assert_eq!(t.get(31, 5), SENTINEL);
        assert_eq!(t.get(30, 5), SENTINEL);
        assert_eq!(t.get(0, 5), FACE);
        let mut inside_clip = 0;
        for y in 0..18u32 {
            for x in 0..30u32 {
                if t.get(x, y) != FACE && t.get(x, y) != SENTINEL {
                    inside_clip += 1;
                }
            }
        }
        assert!(inside_clip > 0);
        let mut t = Buf::new(40, 20);
        let off = Rect {
            x: 30,
            y: 0,
            w: 10,
            h: 18,
        };
        let clip = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 18,
        };
        paint_header_cell_clipped(&mut t, off, clip, "X", false);
        assert_eq!(t.count(SENTINEL), 40 * 20);
    }
}
