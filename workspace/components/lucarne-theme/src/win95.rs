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
    serenity::{self, ButtonKind, FrameStyle, Metrics, Palette, Rect, Target, WallpaperMode},
    text, win95_assets,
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
    let mut y = y0;
    while y <= y1 {
        let mut x = x0;
        while x <= x1 {
            put_clipped(t, clip, x, y, color);
            x += 1;
        }
        y += 1;
    }
}

fn hline<T: Target + ?Sized>(t: &mut T, clip: Rect, x0: i64, x1: i64, y: i64, color: u32) {
    if let Some((x0, x1)) = clamp_span(t, clip, x0, x1, true) {
        let mut x = x0;
        while x <= x1 {
            put_clipped(t, clip, x, y, color);
            x += 1;
        }
    }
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
    _hovered: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    fill_rect(t, rect, rect, FACE);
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

/// Two-teal 2px checker (0x008080 / 0x007878), tiled over `rect`.
pub fn paint_desktop<T: Target + ?Sized>(t: &mut T, rect: Rect) {
    serenity::paint_wallpaper(t, rect, win95_assets::CHECKER, WallpaperMode::Tile);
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

fn longest_glyph_prefix(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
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

    // Title text (CDE touch: in CAPITALS), truncated to fit left of the
    // buttons, with the 16x16 icon on the left.
    let text_x = tb.x as i64 + 2 + 16 + 2;
    let leftmost_button = button_rects(frame)[0].1.x as i64;
    let clip_right = leftmost_button - 3;
    let max_glyphs = ((clip_right - text_x) / 8).max(0) as usize;
    let prefix = longest_glyph_prefix(title, max_glyphs);
    let mut upper = [0u8; 64];
    let n = prefix.len().min(upper.len());
    for (i, b) in prefix.bytes().take(n).enumerate() {
        upper[i] = b.to_ascii_uppercase();
    }
    text::draw_text_clipped(
        t,
        tb,
        text_x as i32,
        tb.y + (TITLE_H as i32 - 16) / 2,
        core::str::from_utf8(&upper[..n]).unwrap_or(""),
        TITLE_TEXT,
        clip_right,
    );
}

/// Paint the menu row of `frame`: face-coloured strip, labels left-aligned.
pub fn paint_menubar<T: Target + ?Sized>(t: &mut T, frame: Rect, labels: &[&str]) {
    let b = BORDER as i64;
    let rect = Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b + TITLE_H as i64),
        w: frame.w.saturating_sub(2 * BORDER),
        h: MENUBAR_H,
    };
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    fill_rect(t, rect, rect, FACE);
    let ty = rect.y + ((rect.h as i64 - 16) / 2) as i32;
    let mut x = rect.x as i64 + 8;
    for label in labels {
        text::draw_text_clipped(
            t,
            rect,
            x as i32,
            ty,
            label,
            WINDOW_TEXT,
            rect.x as i64 + rect.w as i64,
        );
        x += label.len() as i64 * 8 + 12;
        if x >= rect.x as i64 + rect.w as i64 {
            break;
        }
    }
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
}

fn icon16(icon: WindowIcon) -> &'static [u8; 1024] {
    match icon {
        WindowIcon::Terminal => win95_assets::TERMINAL16,
        WindowIcon::FileManager => win95_assets::FILE_MANAGER16,
        WindowIcon::RecycleBin => win95_assets::RECYCLE_BIN16,
        WindowIcon::Settings => win95_assets::SETTINGS16,
        WindowIcon::Help => win95_assets::HELP16,
        WindowIcon::Generic => win95_assets::GENERIC16,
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
    }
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

/// Draw the desktop icon column (Terminal, Files, Trash, Settings, Help).
pub fn draw_desktop_icons<T: Target + ?Sized>(t: &mut T) {
    const COL_H: i32 = 56;
    const X: i32 = 24;
    const Y: i32 = 24;
    let order = [
        WindowIcon::Terminal,
        WindowIcon::FileManager,
        WindowIcon::RecycleBin,
        WindowIcon::Settings,
        WindowIcon::Help,
        WindowIcon::Generic,
    ];
    let names = ["Terminal", "Files", "Trash", "Settings", "Help", "Generic"];
    for (i, (&icon, name)) in order.iter().zip(names.iter()).enumerate() {
        let y = Y + i as i32 * COL_H;
        if y + 48 >= t.height().saturating_sub(TASKBAR_H) as i32 {
            break;
        }
        draw_icon32(t, X, y, icon);
        text::draw_text(t, X + 36, y + 8, name, LIGHT);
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
    _hovered: bool,
    enabled: bool,
    focused: bool,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    fill_rect(t, rect, rect, palette.button);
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
    let range = (max - min - page).max(1);
    let thumb_h = ((page as i64 * inner_h as i64) / range as i64).clamp(8, inner_h as i64) as u32;
    let pos = if max - min - page <= 0 {
        0
    } else {
        (value - min).clamp(0, max - min - page) as i64 * (inner_h as i64 - thumb_h as i64)
            / range as i64
    };
    Rect {
        x: track.x + 2,
        y: track.y + ARROW as i32 + pos as i32,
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

/// Tooltip: yellow field, black border, black text.
pub fn paint_tooltip<T: Target + ?Sized>(t: &mut T, rect: Rect, text: &str) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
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
    text::draw_text_clipped(
        t,
        rect,
        rect.x + 2,
        rect.y + ((rect.h as i64 - 16) / 2) as i32,
        text,
        WINDOW_TEXT,
        rect.x as i64 + rect.w as i64,
    );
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
const CLOCK_W: u32 = 64;
const SEP: i64 = 2;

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
    if x + DESKTOP_BTN_W as i64 > band.x as i64 + band.w as i64 - CLOCK_W as i64 {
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
pub fn panel_entry_rect(screen: Rect, count: usize, index: usize) -> Option<Rect> {
    let band = panel_band(screen)?;
    if index >= count {
        return None;
    }
    let x = entries_left(band) + index as i64 * (ENTRY_MAX_W + ENTRY_GAP) as i64;
    let right_limit = band.x as i64 + band.w as i64 - CLOCK_W as i64 - SEP - 2;
    let avail = right_limit - x;
    if avail < ENTRY_MIN_W as i64 {
        return None;
    }
    Some(Rect {
        x: clamp_i32(x),
        y: band.y + ((TASKBAR_H - ENTRY_H) as i32) / 2,
        w: (avail as u32).min(ENTRY_MAX_W),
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
    for index in 0..DESKTOPS {
        let Some(r) = desktop_button_rect(screen, index) else {
            continue;
        };
        fill_rect(t, r, r, FACE);
        paint_bevel(t, r, index != active);
        text::draw_glyph(
            t,
            r.x + (r.w as i32 - 8) / 2,
            r.y + (r.h as i32 - 16) / 2 + 1,
            b'1' + index as u8,
            WINDOW_TEXT,
        );
    }
}

/// Paint the whole taskbar: face band, Start button, desktop buttons, window
/// entries, clock, and the separators between zones.
pub fn paint_panel<T: Target + ?Sized>(
    t: &mut T,
    screen: Rect,
    entries: &[crate::PanelEntry<'_>],
    clock: Option<&str>,
) {
    let Some(band) = panel_band(screen) else {
        return;
    };
    fill_rect(t, band, band, FACE);
    // 1px top highlight, classic taskbar edge.
    hline(
        t,
        band,
        band.x as i64,
        rect_right(band),
        band.y as i64,
        LIGHT,
    );

    if let Some(start) = start_rect(screen) {
        fill_rect(t, start, start, FACE);
        paint_bevel(t, start, true);
        let logo_x = start.x + 3;
        let logo_y = start.y + (START_H as i32 - 16) / 2;
        draw_icon16(t, logo_x, logo_y, win95_assets::START16);
        text::draw_text_clipped(
            t,
            start,
            start.x + 3 + 16 + 2,
            start.y + (START_H as i32 - 16) / 2,
            "Start",
            WINDOW_TEXT,
            start.x as i64 + START_W as i64 - 2,
        );
    }

    paint_separator(
        t,
        band,
        band.x as i64 + START_INSET as i64 + START_W as i64 + 1,
    );
    paint_desktops(t, screen, 0);
    paint_separator(t, band, entries_left(band) - 3);

    for (i, entry) in entries.iter().enumerate() {
        let Some(r) = panel_entry_rect(screen, entries.len(), i) else {
            continue;
        };
        fill_rect(t, r, r, FACE);
        paint_bevel(t, r, !entry.active);
        let color = if entry.minimized {
            DISABLED
        } else {
            WINDOW_TEXT
        };
        let max = (r.w.saturating_sub(8) / 8) as usize;
        text::draw_text_clipped(
            t,
            r,
            r.x + 4,
            r.y + (r.h as i32 - 16) / 2,
            longest_glyph_prefix(entry.title, max),
            color,
            r.x as i64 + r.w as i64 - 4,
        );
    }

    // Clock zone: separator + sunken field + right-aligned HH:MM.
    let cx = band.x as i64 + band.w as i64 - CLOCK_W as i64;
    paint_separator(t, band, cx - 2);
    let zone = Rect {
        x: clamp_i32(cx),
        y: band.y + 4,
        w: CLOCK_W - 6,
        h: TASKBAR_H - 8,
    };
    fill_rect(t, band, zone, FACE);
    paint_bevel(t, zone, false);
    if let Some(clock) = clock {
        let text_w = clock.len() as i64 * 8;
        let x = zone.x as i64 + (zone.w as i64 - text_w) / 2;
        text::draw_text_clipped(
            t,
            zone,
            x as i32,
            zone.y + ((zone.h as i64 - 16) / 2) as i32,
            clock,
            WINDOW_TEXT,
            zone.x as i64 + zone.w as i64,
        );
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
    let text_limit = rect.x as i64 + rect.w as i64 - 4;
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
        text::draw_text_clipped(
            t,
            rect,
            row.x + 4,
            y + (OVERLAY_ROW_H as i32 - 16) / 2,
            title,
            color,
            text_limit,
        );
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
        paint_panel(&mut t, screen, &entries, Some("12:34"));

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
        assert!(entry.x + entry.w as i32 <= 1600 - CLOCK_W as i32 - 2);

        // Clock right-aligned: the HH:MM text is painted in the right zone.
        let mut clock_pixels = 0;
        for y in band_y..1200 {
            for x in (1600 - CLOCK_W as i32) as u32..1600 {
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
}
