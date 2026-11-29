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
 *
 * Portions derived from SerenityOS (https://serenityos.org),
 * Copyright (c) 2018-2026, the SerenityOS developers. BSD-2-Clause.
 * The palette, frame metrics and drawing algorithms in this module are a
 * faithful port of SerenityOS' Classic ("Default") window theme:
 * Base/res/themes/Default.ini, LibGfx/ClassicWindowTheme.cpp and
 * LibGfx/ClassicStylePainter.cpp.
 */

//! SerenityOS *Default* ("Classic") window-theme drawing primitives.
//!
//! The visual constants and rendering math are ported from SerenityOS
//! (`ClassicWindowTheme`, `ClassicStylePainter`) so the compositor can paint
//! pixel-faithful classic frames without depending on the C++ tree. Nothing
//! here is wired into the compositor yet.
//!
//! Everything clips to both the target bounds and the drawn rect, uses only
//! `core`, and never allocates or panics on degenerate rects.

use crate::text;

/// A rectangle, matching SerenityOS' integer `IntRect` (right/bottom are
/// inclusive).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

/// Pixel sink with clipping. Colours are `0x00RRGGBB`.
pub trait Target {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn put(&mut self, x: u32, y: u32, color: u32);

    /// Read a pixel back. Only alpha blending needs it; targets without a
    /// readable surface keep the default `None` and become opaque-only for
    /// semi-transparent source pixels.
    fn get(&self, _x: u32, _y: u32) -> Option<u32> {
        None
    }
}

/// Source-over alpha blend of one RGBA pixel into `t`.
///
/// Fully opaque pixels go straight to [`Target::put`], fully transparent ones
/// are dropped. Partial alpha blends with the existing pixel when
/// [`Target::get`] can read it; otherwise the documented fallback is to write
/// the source colour unmixed when `a >= 128` (no read-back target).
pub fn put_rgba<T: Target + ?Sized>(t: &mut T, x: u32, y: u32, r: u8, g: u8, b: u8, a: u8) {
    if a == 0 || x >= t.width() || y >= t.height() {
        return;
    }
    if a == 255 {
        t.put(x, y, pack(r, g, b));
        return;
    }
    match t.get(x, y) {
        Some(dst) => {
            let sa = a as u32;
            let da = 255 - sa;
            let blend = |s: u8, d: u8| ((s as u32 * sa + d as u32 * da + 127) / 255) as u8;
            let (dr, dg, db) = channels(dst);
            t.put(x, y, pack(blend(r, dr), blend(g, dg), blend(b, db)));
        }
        None if a >= 128 => t.put(x, y, pack(r, g, b)),
        None => {}
    }
}

/// Window frame metrics from `Default.ini` `[Metrics]`.
#[derive(Clone, Copy)]
pub struct Metrics {
    pub border: u32,
    pub title_h: u32,
    pub button: u32,
}

pub const DEFAULT_METRICS: Metrics = Metrics {
    border: 4,
    title_h: 19,
    button: 15,
};

/// `0x00RRGGBB` palette of `Base/res/themes/Default.ini`.
pub struct Palette {
    pub desktop: u32,
    pub window: u32,
    pub button: u32,
    pub base: u32,
    pub threed_highlight: u32,
    pub threed_shadow1: u32,
    pub threed_shadow2: u32,
    pub active_border1: u32,
    pub active_border2: u32,
    pub active_title: u32,
    pub active_title_shadow: u32,
    pub active_title_stripes: u32,
    pub inactive_border1: u32,
    pub inactive_border2: u32,
    pub inactive_title: u32,
    pub inactive_title_shadow: u32,
    pub inactive_title_stripes: u32,
    pub hover_highlight: u32,
}

pub const DEFAULT_PALETTE: Palette = Palette {
    desktop: 0x505050,
    window: 0xd4d0c8,
    button: 0xd4d0c8,
    base: 0xffffff,
    threed_highlight: 0xffffff,
    threed_shadow1: 0x808080,
    threed_shadow2: 0x404040,
    active_border1: 0x6e2209,
    active_border2: 0xf4ca9e,
    active_title: 0xffffff,
    active_title_shadow: 0x421405,
    active_title_stripes: 0x6e2209,
    inactive_border1: 0x808080,
    inactive_border2: 0xc0c0c0,
    inactive_title: 0xd5d0c7,
    inactive_title_shadow: 0x4c4c4c,
    inactive_title_stripes: 0x808080,
    hover_highlight: 0xe3dfdb,
};

pub fn active_palette() -> &'static Palette {
    &DEFAULT_PALETTE
}

/// Title-bar buttons in left-to-right order (SerenityOS appends close,
/// maximize, minimize and lays them out right-to-left).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ButtonKind {
    Close,
    Maximize,
    Minimize,
}

/* ------------------------------------------------------------------------- */
/* Geometry                                                                   */
/* ------------------------------------------------------------------------- */

/// Outer frame rect for a content rect (`ClassicWindowTheme::frame_rect_for_window`,
/// `WindowType::Normal`, no menubar).
pub fn frame_rect(content: Rect, m: Metrics) -> Rect {
    let b = m.border as i64;
    let th = m.title_h as i64;
    Rect {
        x: clamp_i32(content.x as i64 - b),
        y: clamp_i32(content.y as i64 - th - b - 1),
        w: clamp_u32(content.w as i64 + 2 * b),
        h: clamp_u32(content.h as i64 + 2 * b + 1 + th),
    }
}

/// Inverse of [`frame_rect`].
pub fn content_rect(frame: Rect, m: Metrics) -> Rect {
    let b = m.border as i64;
    let th = m.title_h as i64;
    Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b + th + 1),
        w: clamp_u32(frame.w as i64 - 2 * b),
        h: clamp_u32(frame.h as i64 - 2 * b - th - 1),
    }
}

/// Title bar rect inside the frame (`ClassicWindowTheme::titlebar_rect`).
pub fn titlebar_rect(frame: Rect, m: Metrics) -> Rect {
    let b = m.border as i64;
    Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b),
        w: clamp_u32(frame.w as i64 - 2 * b),
        h: m.title_h,
    }
}

/// Three 15x15 buttons, right-aligned in the title bar, left-to-right:
/// Minimize, Maximize, Close.
pub fn button_rects(frame: Rect, m: Metrics) -> [(ButtonKind, Rect); 3] {
    let tb = titlebar_rect(frame, m);
    let bw = m.button as i64;
    let bh = m.button as i64;
    let button_y = clamp_i32(tb.y as i64 + (tb.h as i64 - bh) / 2);
    // `titlebar_text_rect` without the (not drawn) 16px icon: x+3, width-5.
    let text_right = tb.x as i64 + 3 + (tb.w as i64 - 5) - 1;
    let mut pos = text_right;

    let make = |pos: i64| Rect {
        x: clamp_i32(pos),
        y: button_y,
        w: m.button,
        h: m.button,
    };

    pos -= bw;
    let close = make(pos);
    pos -= bw;
    let maximize = make(pos);
    pos -= bw;
    let minimize = make(pos);

    [
        (ButtonKind::Minimize, minimize),
        (ButtonKind::Maximize, maximize),
        (ButtonKind::Close, close),
    ]
}

/// True when `(px, py)` is inside `kind`'s button of `frame`.
pub fn hit_button(frame: Rect, m: Metrics, kind: ButtonKind, px: i32, py: i32) -> bool {
    button_rects(frame, m)
        .iter()
        .any(|&(k, r)| k == kind && contains(r, px as i64, py as i64))
}

fn contains(r: Rect, px: i64, py: i64) -> bool {
    let x = r.x as i64;
    let y = r.y as i64;
    px >= x && py >= y && px < x + r.w as i64 && py < y + r.h as i64
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn clamp_u32(v: i64) -> u32 {
    v.clamp(0, u32::MAX as i64) as u32
}

/* ------------------------------------------------------------------------- */
/* Clipping primitives                                                       */
/* ------------------------------------------------------------------------- */

fn put_clipped<T: Target>(t: &mut T, clip: Rect, x: i64, y: i64, color: u32) {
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

/// Clamp an inclusive line span to `clip`, then to the target.
fn clamp_span<T: Target>(t: &T, clip: Rect, a: i64, b: i64, is_x: bool) -> Option<(i64, i64)> {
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

fn fill_rect<T: Target>(t: &mut T, clip: Rect, r: Rect, color: u32) {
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

fn hline<T: Target>(t: &mut T, clip: Rect, x0: i64, x1: i64, y: i64, color: u32) {
    if let Some((x0, x1)) = clamp_span(t, clip, x0, x1, true) {
        let mut x = x0;
        while x <= x1 {
            put_clipped(t, clip, x, y, color);
            x += 1;
        }
    }
}

fn vline<T: Target>(t: &mut T, clip: Rect, x: i64, y0: i64, y1: i64, color: u32) {
    if let Some((y0, y1)) = clamp_span(t, clip, y0, y1, false) {
        let mut y = y0;
        while y <= y1 {
            put_clipped(t, clip, x, y, color);
            y += 1;
        }
    }
}

fn rect_right(r: Rect) -> i64 {
    r.x as i64 + r.w as i64 - 1
}

fn rect_bottom(r: Rect) -> i64 {
    r.y as i64 + r.h as i64 - 1
}

/* ------------------------------------------------------------------------- */
/* Painting                                                                  */
/* ------------------------------------------------------------------------- */

pub fn paint_desktop<T: Target>(t: &mut T, rect: Rect) {
    fill_rect(t, rect, rect, DEFAULT_PALETTE.desktop);
}

/// Full classic frame: the 4px bevel, the gradient title bar, title text
/// (shadow + main), the button separator line and the horizontal stripes.
pub fn paint_window_frame<T: Target>(
    t: &mut T,
    frame: Rect,
    title: &str,
    active: bool,
    m: Metrics,
) {
    let pal = active_palette();
    let x0 = frame.x as i64;
    let y0 = frame.y as i64;
    let x1 = rect_right(frame);
    let y1 = rect_bottom(frame);
    if frame.w == 0 || frame.h == 0 {
        return;
    }

    // Base ring (`draw_rect_with_thickness` in paint_window_frame).
    let b = m.border as i64;
    fill_rect(
        t,
        frame,
        Rect {
            x: frame.x,
            y: frame.y,
            w: frame.w,
            h: clamp_u32(b),
        },
        pal.button,
    );
    fill_rect(
        t,
        frame,
        Rect {
            x: frame.x,
            y: clamp_i32(y1 - b + 1),
            w: frame.w,
            h: clamp_u32(b),
        },
        pal.button,
    );
    fill_rect(
        t,
        frame,
        Rect {
            x: frame.x,
            y: clamp_i32(y0 + b),
            w: clamp_u32(b),
            h: clamp_u32(frame.h as i64 - 2 * b),
        },
        pal.button,
    );
    fill_rect(
        t,
        frame,
        Rect {
            x: clamp_i32(x1 - b + 1),
            y: clamp_i32(y0 + b),
            w: clamp_u32(b),
            h: clamp_u32(frame.h as i64 - 2 * b),
        },
        pal.button,
    );

    // Top / left light bevel.
    vline(t, frame, x0, y0 + 1, y1 - 1, pal.button);
    hline(t, frame, x0 + 1, x1 - 1, y0 + 1, pal.threed_highlight);
    vline(t, frame, x0 + 1, y0 + 1, y1 - 2, pal.threed_highlight);
    hline(t, frame, x0 + 2, x1 - 2, y0 + 2, pal.button);
    vline(t, frame, x0 + 2, y0 + 2, y1 - 3, pal.button);
    hline(t, frame, x0 + 3, x1 - 3, y0 + 3, pal.button);
    vline(t, frame, x0 + 3, y0 + 3, y1 - 4, pal.button);

    // Right / bottom dark bevel.
    vline(t, frame, x1, y0, y1 - 1, pal.threed_shadow2);
    vline(t, frame, x1 - 1, y0 + 1, y1 - 2, pal.threed_shadow1);
    vline(t, frame, x1 - 2, y0 + 2, y1 - 3, pal.button);
    vline(t, frame, x1 - 3, y0 + 3, y1 - 4, pal.button);
    hline(t, frame, x0, x1 - 1, y1, pal.threed_shadow2);
    hline(t, frame, x0 + 1, x1 - 2, y1 - 1, pal.threed_shadow1);
    hline(t, frame, x0 + 2, x1 - 3, y1 - 2, pal.button);
    hline(t, frame, x0 + 3, x1 - 4, y1 - 3, pal.button);

    // Title bar.
    let tb = titlebar_rect(frame, m);
    let (border1, border2, title_color, shadow, stripes) = if active {
        (
            pal.active_border1,
            pal.active_border2,
            pal.active_title,
            pal.active_title_shadow,
            pal.active_title_stripes,
        )
    } else {
        (
            pal.inactive_border1,
            pal.inactive_border2,
            pal.inactive_title,
            pal.inactive_title_shadow,
            pal.inactive_title_stripes,
        )
    };
    fill_rect_with_horizontal_gradient(t, tb, border1, border2);

    // `draw_line(titlebar_rect.bottom_left().moved_down(1), ...)`.
    let under_y = rect_bottom(tb) + 1;
    hline(
        t,
        frame,
        tb.x as i64,
        rect_right(tb) - 1,
        under_y,
        pal.button,
    );

    let text_x = tb.x as i64 + 3;
    let title_right = text_x + title.len() as i64 * 8 - 1;
    let buttons = button_rects(frame, m);
    let leftmost_button_left = buttons[0].1.x as i64;
    let stripe_right = leftmost_button_left - 3;
    let clip_title = stripe_right;

    draw_title(t, tb, title, text_x, shadow, 1, 2, clip_title);
    draw_title(t, tb, title, text_x, title_color, 0, 1, clip_title);

    // CenterLeft stripes.
    if stripes != 0 {
        let stripe_left = title_right + 4;
        if stripe_left < stripe_right {
            let mut i = 2i64;
            while i <= tb.h as i64 - 2 {
                hline(t, tb, stripe_left, stripe_right, tb.y as i64 + i, stripes);
                i += 2;
            }
        }
    }
}

fn fill_rect_with_horizontal_gradient<T: Target>(t: &mut T, r: Rect, start: u32, end: u32) {
    if r.w == 0 || r.h == 0 {
        return;
    }
    let den = r.w as i64 - 1;
    if den <= 0 {
        fill_rect(t, r, r, start);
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
        vline(t, r, r.x as i64 + x, r.y as i64, rect_bottom(r), color);
        x += 1;
    }
}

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

/// Mirrors `Color::interpolate` + `round_to<u8>` at `num / den`.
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

#[allow(clippy::too_many_arguments)]
fn draw_title<T: Target>(
    t: &mut T,
    tb: Rect,
    title: &str,
    text_x: i64,
    color: u32,
    dx: i64,
    dy: i64,
    clip_right: i64,
) {
    text::draw_text_clipped(
        t,
        tb,
        (text_x + dx) as i32,
        tb.y + 1 + dy as i32,
        title,
        color,
        clip_right,
    );
}

/// 3D bevel button (`ClassicStylePainter::paint_button_new`, `ButtonStyle::Normal`)
/// plus the SerenityOS icon, centred and shifted by `(1, 1)` when pressed.
pub fn paint_title_button<T: Target>(
    t: &mut T,
    rect: Rect,
    kind: ButtonKind,
    pressed: bool,
    hovered: bool,
) {
    let pal = active_palette();
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    let x1 = rect_right(rect);
    let y1 = rect_bottom(rect);
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let button_color = if hovered {
        pal.hover_highlight
    } else {
        pal.button
    };

    if pressed {
        fill_rect(
            t,
            rect,
            Rect {
                x: clamp_i32(x0 + 1),
                y: clamp_i32(y0 + 1),
                w: rect.w - 2,
                h: rect.h - 2,
            },
            button_color,
        );
        hline(t, rect, x0, x1 - 1, y0, pal.threed_shadow2);
        vline(t, rect, x0, y0, y1 - 1, pal.threed_shadow2);
        hline(t, rect, x0 + 1, x1 - 2, y0 + 1, pal.threed_shadow1);
        vline(t, rect, x0 + 1, y0 + 2, y1 - 2, pal.threed_shadow1);
        hline(t, rect, x0, x1, y1, pal.threed_highlight);
        vline(t, rect, x1, y0, y1 - 1, pal.threed_highlight);
        hline(t, rect, x0 + 1, x1 - 1, y1 - 1, pal.button);
        vline(t, rect, x1 - 1, y0 + 1, y1 - 2, pal.button);
    } else {
        fill_rect(t, rect, rect, button_color);
        hline(t, rect, x0, x1 - 1, y0, pal.threed_highlight);
        vline(t, rect, x0, y0, y1 - 1, pal.threed_highlight);
        hline(t, rect, x0, x1, y1, pal.threed_shadow2);
        vline(t, rect, x1, y0, y1 - 1, pal.threed_shadow2);
        hline(t, rect, x0 + 1, x1 - 1, y1 - 1, pal.threed_shadow1);
        vline(t, rect, x1 - 1, y0 + 1, y1 - 2, pal.threed_shadow1);
    }

    let icon = match kind {
        ButtonKind::Close => &CLOSE,
        ButtonKind::Maximize => &MAXIMIZE,
        ButtonKind::Minimize => &MINIMIZE,
    };
    let shift = if pressed { 1 } else { 0 };
    let ox = x0 + (rect.w as i64 - 16) / 2 + shift;
    let oy = y0 + (rect.h as i64 - 16) / 2 + shift;
    for (row, bits) in icon.iter().enumerate() {
        for col in 0..16i64 {
            if *bits & (1u16 << (15 - col)) != 0 {
                put_clipped(t, rect, ox + col, oy + row as i64, 0x000000);
            }
        }
    }
}

/// Minimal 1px bevel for ordinary widgets (`paint_frame`, RaisedBox/SunkenBox).
pub fn paint_bevel<T: Target>(t: &mut T, rect: Rect, raised: bool) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let pal = active_palette();
    let (top_left, bottom_right) = if raised {
        (pal.threed_highlight, pal.threed_shadow1)
    } else {
        (pal.threed_shadow1, pal.threed_highlight)
    };
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    let x1 = rect_right(rect);
    let y1 = rect_bottom(rect);
    hline(t, rect, x0, x1, y0, top_left);
    vline(t, rect, x0, y0 + 1, y1, top_left);
    hline(t, rect, x0, x1, y1, bottom_right);
    vline(t, rect, x1, y0, y1 - 1, bottom_right);
}

/* ------------------------------------------------------------------------- */
/* Icons (16x16 black alpha masks from Base/res/icons/16x16)                 */
/* ------------------------------------------------------------------------- */

const CLOSE: [u16; 16] = [
    0x0000, 0x0000, 0x0000, 0x0000, 0x0c30, 0x0e70, 0x07e0, 0x03c0, 0x03c0, 0x07e0, 0x0e70, 0x0c30,
    0x0000, 0x0000, 0x0000, 0x0000,
];

const MAXIMIZE: [u16; 16] = [
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0180, 0x03c0, 0x07e0, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000,
];

const MINIMIZE: [u16; 16] = [
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x07e0, 0x03c0, 0x0180, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000,
];

/* ------------------------------------------------------------------------- */
/* Tests                                                                     */
/* ------------------------------------------------------------------------- */

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    struct TestTarget {
        w: u32,
        h: u32,
        pixels: Vec<u32>,
    }

    impl TestTarget {
        fn new(w: u32, h: u32) -> Self {
            let mut pixels = Vec::new();
            pixels.resize((w * h) as usize, 0u32);
            Self { w, h, pixels }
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
    }

    #[test]
    fn frame_and_content_rect_round_trip() {
        let m = DEFAULT_METRICS;
        let content = Rect {
            x: 10,
            y: 20,
            w: 100,
            h: 60,
        };
        let frame = frame_rect(content, m);
        assert_eq!(frame.x, content.x - m.border as i32);
        assert_eq!(frame.y, content.y - (m.title_h + m.border + 1) as i32);
        assert_eq!(frame.w, content.w + 2 * m.border);
        assert_eq!(frame.h, content.h + 2 * m.border + 1 + m.title_h);
        assert_eq!(content_rect(frame, m), content);
    }

    #[test]
    fn titlebar_is_inside_frame() {
        let m = DEFAULT_METRICS;
        let frame = Rect {
            x: 5,
            y: 7,
            w: 200,
            h: 120,
        };
        let tb = titlebar_rect(frame, m);
        assert_eq!(
            tb,
            Rect {
                x: frame.x + m.border as i32,
                y: frame.y + m.border as i32,
                w: frame.w - 2 * m.border,
                h: 19
            }
        );
    }

    #[test]
    fn buttons_are_right_aligned_and_ordered() {
        let m = DEFAULT_METRICS;
        let frame = Rect {
            x: 0,
            y: 0,
            w: 200,
            h: 120,
        };
        let rects = button_rects(frame, m);
        for (kind, r) in rects {
            assert!(matches!(
                kind,
                ButtonKind::Minimize | ButtonKind::Maximize | ButtonKind::Close
            ));
            assert_eq!((r.w, r.h), (15, 15));
            assert_eq!(r.y, titlebar_rect(frame, m).y + 2);
        }
        assert_eq!(rects[0].1.x, 148);
        assert_eq!(rects[1].1.x, 163);
        assert_eq!(rects[2].1.x, 178);
        assert!(rects[0].1.x < rects[1].1.x && rects[1].1.x < rects[2].1.x);
        // Exclusive right edge is titlebar_text_rect.right() (193).
        assert_eq!(rects[2].1.x + 15, 193);
    }

    #[test]
    fn frame_bevel_and_gradient() {
        let m = DEFAULT_METRICS;
        let pal = active_palette();
        let frame = Rect {
            x: 0,
            y: 0,
            w: 200,
            h: 120,
        };
        let mut t = TestTarget::new(200, 120);
        paint_window_frame(&mut t, frame, "Test", true, m);

        // Four 1px bevel lines.
        assert_eq!(t.get(1, 1), pal.threed_highlight);
        assert_eq!(t.get(1, 50), pal.threed_highlight);
        assert_eq!(t.get(199, 50), pal.threed_shadow2);
        assert_eq!(t.get(50, 119), pal.threed_shadow2);
        assert_eq!(t.get(198, 50), pal.threed_shadow1);
        assert_eq!(t.get(50, 118), pal.threed_shadow1);

        let tb = titlebar_rect(frame, m);
        assert_eq!(t.get(tb.x as u32, tb.y as u32), pal.active_border1);
        assert_eq!(
            t.get(rect_right(tb) as u32, tb.y as u32),
            pal.active_border2
        );

        // Button separator line under the title bar.
        assert_eq!(
            t.get(tb.x as u32 + 5, (rect_bottom(tb) + 1) as u32),
            pal.button
        );
    }

    #[test]
    fn title_button_pressed_vs_unpressed() {
        let pal = active_palette();
        let rect = Rect {
            x: 2,
            y: 3,
            w: 15,
            h: 15,
        };

        let mut up = TestTarget::new(24, 24);
        paint_title_button(&mut up, rect, ButtonKind::Close, false, false);
        assert_eq!(up.get(2, 3), pal.threed_highlight);

        let mut down = TestTarget::new(24, 24);
        paint_title_button(&mut down, rect, ButtonKind::Close, true, false);
        assert_eq!(down.get(2, 3), pal.threed_shadow2);
    }

    #[test]
    fn hit_button_matches_layout() {
        let m = DEFAULT_METRICS;
        let frame = Rect {
            x: 10,
            y: 10,
            w: 200,
            h: 120,
        };
        for (kind, r) in button_rects(frame, m) {
            let cx = r.x + r.w as i32 / 2;
            let cy = r.y + r.h as i32 / 2;
            assert!(hit_button(frame, m, kind, cx, cy));
            assert!(!hit_button(frame, m, kind, r.x - 1, cy));
            assert!(!hit_button(frame, m, kind, cx, r.y - 1));
        }
    }

    #[test]
    fn desktop_fills_solid() {
        let mut t = TestTarget::new(20, 10);
        paint_desktop(
            &mut t,
            Rect {
                x: 0,
                y: 0,
                w: 20,
                h: 10,
            },
        );
        for y in 0..10 {
            for x in 0..20 {
                assert_eq!(t.get(x, y), 0x505050);
            }
        }
    }
}
