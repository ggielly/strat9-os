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

use crate::{menu_item_rect, text, MenuItem, PanelEntry, MENU_CHECK_MARK, MENU_CHECK_W};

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

    /// Fill `len` consecutive pixels of row `y` from `x` with `color`.
    ///
    /// A row-at-a-time primitive: the default loops [`Target::put`], and a
    /// target backed by a contiguous buffer overrides it to fill the whole
    /// span at once. Full-backdrop washes and taskbar bands are row fills,
    /// so this is the hot path of every repaint.
    fn fill_span(&mut self, x: u32, y: u32, len: u32, color: u32) {
        let mut i = 0u32;
        while i < len {
            match x.checked_add(i) {
                Some(px) => self.put(px, y, color),
                None => break,
            }
            i += 1;
        }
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
    /// Default text colour drawn on `base` surfaces (`BaseText` in
    /// `Default.ini`).
    pub base_text: u32,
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
    base_text: 0x000000,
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

/// Clamp an inclusive line span to `clip`, then to the target.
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

/* ------------------------------------------------------------------------- */
/* Wallpaper                                                                  */
/* ------------------------------------------------------------------------- */

/// SerenityOS `WallpaperMode` (`WindowServer/Compositor.cpp`).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum WallpaperMode {
    /// Repeat the image from the rect's top-left, clipping the last partial tile.
    #[default]
    Tile,
    /// Draw the image once, centred (cropped if larger than the rect).
    Center,
    /// Map the whole rect onto the image with nearest-neighbour sampling.
    Stretch,
    /// Uniform integer scale so both dimensions cover, then centre-crop.
    Fill,
}

/// A decoded RGBA8888 image (top-down rows, `width*height*4` bytes).
#[derive(Clone, Copy)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    pub data: &'static [u8],
}

/// SerenityOS `Base/res/wallpapers/tile.png` (8x4, RGBA8888).
pub const SERENITY_TILE_WALLPAPER: Image = Image {
    width: 8,
    height: 4,
    data: include_bytes!("../assets/serenity/wallpaper/tile.rgba"),
};

/// Paint `image` over `rect` using `mode`, clipped to `rect` and the target.
pub fn paint_wallpaper<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    image: Image,
    mode: WallpaperMode,
) {
    if rect.w == 0 || rect.h == 0 || image.width == 0 || image.height == 0 {
        return;
    }
    // A short buffer is treated as an empty image rather than indexing past it.
    let Some(need) = (image.width as u64)
        .checked_mul(image.height as u64)
        .and_then(|v| v.checked_mul(4))
    else {
        return;
    };
    if (image.data.len() as u64) < need {
        return;
    }
    match mode {
        WallpaperMode::Tile => paint_tile(t, rect, image),
        WallpaperMode::Center => paint_center(t, rect, image),
        WallpaperMode::Stretch => paint_stretch(t, rect, image),
        WallpaperMode::Fill => paint_fill(t, rect, image),
    }
}

fn image_pixel(image: Image, x: u32, y: u32) -> (u8, u8, u8, u8) {
    let i = ((y * image.width + x) * 4) as usize;
    (
        image.data[i],
        image.data[i + 1],
        image.data[i + 2],
        image.data[i + 3],
    )
}

/// Source-over one image pixel after clipping to `rect` and the target.
fn put_in_rect<T: Target + ?Sized>(t: &mut T, rect: Rect, x: i64, y: i64, p: (u8, u8, u8, u8)) {
    if x < rect.x as i64
        || y < rect.y as i64
        || x >= rect.x as i64 + rect.w as i64
        || y >= rect.y as i64 + rect.h as i64
        || x < 0
        || y < 0
        || x > u32::MAX as i64
        || y > u32::MAX as i64
    {
        return;
    }
    put_rgba(t, x as u32, y as u32, p.0, p.1, p.2, p.3);
}

fn paint_tile<T: Target + ?Sized>(t: &mut T, rect: Rect, image: Image) {
    let mut dy = 0u32;
    while dy < rect.h {
        let sy = dy % image.height;
        let mut dx = 0u32;
        while dx < rect.w {
            let sx = dx % image.width;
            let p = image_pixel(image, sx, sy);
            put_in_rect(
                t,
                rect,
                rect.x as i64 + dx as i64,
                rect.y as i64 + dy as i64,
                p,
            );
            dx += 1;
        }
        dy += 1;
    }
}

fn paint_center<T: Target + ?Sized>(t: &mut T, rect: Rect, image: Image) {
    let ox = rect.x as i64 + (rect.w as i64 - image.width as i64) / 2;
    let oy = rect.y as i64 + (rect.h as i64 - image.height as i64) / 2;
    let mut iy = 0u32;
    while iy < image.height {
        let mut ix = 0u32;
        while ix < image.width {
            let p = image_pixel(image, ix, iy);
            put_in_rect(t, rect, ox + ix as i64, oy + iy as i64, p);
            ix += 1;
        }
        iy += 1;
    }
}

fn paint_stretch<T: Target + ?Sized>(t: &mut T, rect: Rect, image: Image) {
    let mut dy = 0u32;
    while dy < rect.h {
        // i64 before the multiply: `dst * img` stays exact for large rects.
        let sy = (dy as i64 * image.height as i64 / rect.h as i64) as u32;
        let sy = sy.min(image.height - 1);
        let mut dx = 0u32;
        while dx < rect.w {
            let sx = (dx as i64 * image.width as i64 / rect.w as i64) as u32;
            let sx = sx.min(image.width - 1);
            let p = image_pixel(image, sx, sy);
            put_in_rect(
                t,
                rect,
                rect.x as i64 + dx as i64,
                rect.y as i64 + dy as i64,
                p,
            );
            dx += 1;
        }
        dy += 1;
    }
}

/// Uniform integer scale covering both axes, then centre-cropped (matches
/// SerenityOS' integer `Fill`; non-integer downscales are approximated).
fn paint_fill<T: Target + ?Sized>(t: &mut T, rect: Rect, image: Image) {
    let scale = (rect.w / image.width).max(rect.h / image.height).max(1);
    let dw = image.width * scale;
    let dh = image.height * scale;
    let ox = rect.x as i64 + (rect.w as i64 - dw as i64) / 2;
    let oy = rect.y as i64 + (rect.h as i64 - dh as i64) / 2;
    let mut py = 0u32;
    while py < dh {
        let sy = py / scale;
        let mut px = 0u32;
        while px < dw {
            let sx = px / scale;
            let p = image_pixel(image, sx, sy);
            put_in_rect(t, rect, ox + px as i64, oy + py as i64, p);
            px += 1;
        }
        py += 1;
    }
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

    // `titlebar_text_rect`: 3 px, then the 16 px icon and its 2 px gap.
    let text_x = tb.x as i64 + 3 + 16 + 2;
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

    // Subtle bottom-right resize grip (three diagonal dots).
    for i in 0..3i64 {
        let px = x1 - 3 - i * 2;
        let py = y1 - 3 - i * 2;
        put_clipped(t, frame, px, py, pal.threed_shadow1);
    }
}

fn fill_rect_with_horizontal_gradient<T: Target + ?Sized>(
    t: &mut T,
    r: Rect,
    start: u32,
    end: u32,
) {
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
pub fn paint_bevel<T: Target + ?Sized>(t: &mut T, rect: Rect, raised: bool) {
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
/* ClassicStylePainter widgets                                               */
/* ------------------------------------------------------------------------- */

/// `Gfx::FrameStyle` subset used by `paint_frame` (no `NoFrame`/`Window`: the
/// window chrome has its own painter).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameStyle {
    RaisedBox,
    SunkenBox,
    RaisedContainer,
    SunkenContainer,
    RaisedPanel,
    SunkenPanel,
    Plain,
}

/// Draw the four bevel edges the way `ClassicStylePainter::paint_frame` does:
/// top and bottom end one pixel short, the right edge sits at `x + w - 1`.
fn paint_edges<T: Target + ?Sized>(t: &mut T, r: Rect, top_left: u32, bottom_right: u32) {
    if r.w < 2 || r.h < 2 {
        return;
    }
    let x0 = r.x as i64;
    let y0 = r.y as i64;
    let x1 = rect_right(r);
    let y1 = rect_bottom(r);
    hline(t, r, x0, x1 - 1, y0, top_left);
    hline(t, r, x0, x1 - 1, y1 - 1, bottom_right);
    vline(t, r, x0, y0 + 1, y1 - 2, top_left);
    vline(t, r, x1 - 1, y0, y1 - 2, bottom_right);
}

/// `ClassicStylePainter::paint_frame`.
pub fn paint_frame<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    style: FrameStyle,
) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let light = palette.threed_highlight;
    let mut dark = palette.threed_shadow1;
    if style == FrameStyle::RaisedContainer {
        dark = palette.threed_shadow2;
    }
    let (top_left, bottom_right) = match style {
        FrameStyle::RaisedBox | FrameStyle::RaisedContainer | FrameStyle::RaisedPanel => {
            (light, dark)
        }
        FrameStyle::SunkenBox | FrameStyle::SunkenContainer | FrameStyle::SunkenPanel => {
            (dark, light)
        }
        FrameStyle::Plain => (dark, dark),
    };
    paint_edges(t, rect, top_left, bottom_right);

    if style == FrameStyle::RaisedContainer || style == FrameStyle::SunkenContainer {
        let (inner_tl, inner_br) = if style == FrameStyle::RaisedContainer {
            (palette.button, palette.threed_shadow1)
        } else {
            (palette.threed_shadow2, palette.button)
        };
        paint_edges(t, shrink(rect, 2, 2), inner_tl, inner_br);
    }

    if style == FrameStyle::RaisedBox || style == FrameStyle::SunkenBox {
        paint_edges(t, shrink(rect, 2, 2), bottom_right, top_left);
    }
}

fn shrink(r: Rect, dx: u32, dy: u32) -> Rect {
    Rect {
        x: clamp_i32(r.x as i64 + dx as i64),
        y: clamp_i32(r.y as i64 + dy as i64),
        w: r.w.saturating_sub(2 * dx),
        h: r.h.saturating_sub(2 * dy),
    }
}

/// `ClassicStylePainter::paint_button` for the `Normal` style
/// (`paint_button_new`). `checked` has no caller here, so the pressed branch
/// doubles for it.
pub fn paint_button<T: Target + ?Sized>(
    t: &mut T,
    a_rect: Rect,
    palette: &Palette,
    pressed: bool,
    hovered: bool,
    enabled: bool,
    focused: bool,
) {
    if a_rect.w < 2 || a_rect.h < 2 {
        return;
    }
    let button_color = if hovered && enabled {
        palette.hover_highlight
    } else {
        palette.button
    };

    // Focused/default: 1 px shadow outline around the whole button, then the
    // bevel is drawn two pixels in.
    let rect = if focused {
        let x0 = a_rect.x as i64;
        let y0 = a_rect.y as i64;
        let x1 = rect_right(a_rect);
        let y1 = rect_bottom(a_rect);
        hline(t, a_rect, x0, x1, y0, palette.threed_shadow2);
        hline(t, a_rect, x0, x1, y1, palette.threed_shadow2);
        vline(t, a_rect, x0, y0, y1, palette.threed_shadow2);
        vline(t, a_rect, x1, y0, y1, palette.threed_shadow2);
        shrink(a_rect, 2, 2)
    } else {
        a_rect
    };
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    let x1 = rect_right(rect);
    let y1 = rect_bottom(rect);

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

        // Top shadow.
        hline(t, rect, x0, x1 - 1, y0, palette.threed_shadow2);
        vline(t, rect, x0, y0, y1 - 1, palette.threed_shadow2);
        // Sunken shadow.
        hline(t, rect, x0 + 1, x1 - 2, y0 + 1, palette.threed_shadow1);
        vline(t, rect, x0 + 1, y0 + 2, y1 - 2, palette.threed_shadow1);
        // Outer highlight.
        hline(t, rect, x0, x1, y1, palette.threed_highlight);
        vline(t, rect, x1, y0, y1 - 1, palette.threed_highlight);
        // Inner highlight.
        hline(t, rect, x0 + 1, x1 - 1, y1 - 1, palette.button);
        vline(t, rect, x1 - 1, y0 + 1, y1 - 2, palette.button);
    } else {
        fill_rect(t, rect, rect, button_color);

        // Top highlight.
        hline(t, rect, x0, x1 - 1, y0, palette.threed_highlight);
        vline(t, rect, x0, y0, y1 - 1, palette.threed_highlight);
        // Outer shadow.
        hline(t, rect, x0, x1, y1, palette.threed_shadow2);
        vline(t, rect, x1, y0, y1 - 1, palette.threed_shadow2);
        // Inner shadow.
        hline(t, rect, x0 + 1, x1 - 1, y1 - 1, palette.threed_shadow1);
        vline(t, rect, x1 - 1, y0 + 1, y1 - 2, palette.threed_shadow1);
    }
}

fn inverted(c: u32) -> u32 {
    !c & 0x00ff_ffff
}

/// `ClassicStylePainter::paint_progressbar`, horizontal only.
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
    fill_rect_with_horizontal_gradient(t, rect, palette.active_border1, palette.active_border2);

    let text_w = text.map_or(0, |s| s.len()) as i64 * 8;
    let text_x = rect.x as i64 + (rect.w as i64 - text_w) / 2;

    // Shadow at +1/+1, foreground at the origin, both clipped to the gradient.
    if let Some(text) = text {
        text::draw_text_clipped(
            t,
            rect,
            (text_x + 1) as i32,
            rect.y + 1,
            text,
            palette.base_text,
            i64::MAX,
        );
        text::draw_text_clipped(
            t,
            rect,
            text_x as i32,
            rect.y,
            text,
            inverted(palette.base_text),
            i64::MAX,
        );
    }

    let range = max as i64 - min as i64;
    let progress = if range <= 0 {
        0
    } else {
        (value as i64 - min as i64).clamp(0, range)
    };
    let filled = if range <= 0 {
        0
    } else {
        (progress * rect.w as i64 / range).clamp(0, rect.w as i64)
    };
    let hole = Rect {
        x: clamp_i32(rect.x as i64 + filled),
        y: rect.y,
        w: (rect.w as i64 - filled).max(0) as u32,
        h: rect.h,
    };
    if hole.w == 0 {
        return;
    }
    fill_rect(t, hole, hole, palette.base);
    if let Some(text) = text {
        text::draw_text_clipped(
            t,
            hole,
            text_x as i32,
            rect.y,
            text,
            palette.base_text,
            i64::MAX,
        );
    }
}

// `s_checked_bitmap` of `ClassicStylePainter` (9x9).
const CHECK: [u16; 9] = [
    0x000, 0x002, 0x006, 0x00e, 0x0dc, 0x0f8, 0x0e0, 0x020, 0x000,
];

/// `ClassicStylePainter::paint_check_box`.
pub fn paint_check_box<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    palette: &Palette,
    enabled: bool,
    checked: bool,
    pressed: bool,
) {
    if rect.w == 0 || rect.h == 0 {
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
    paint_frame(t, rect, palette, FrameStyle::SunkenContainer);

    if pressed {
        let inner = shrink(rect, 4, 4);
        if inner.w >= 2 && inner.h >= 2 {
            let x0 = inner.x as i64;
            let y0 = inner.y as i64;
            let x1 = rect_right(inner);
            let y1 = rect_bottom(inner);
            hline(t, inner, x0, x1, y0, 0x00808080);
            hline(t, inner, x0, x1, y1, 0x00808080);
            vline(t, inner, x0, y0, y1, 0x00808080);
            vline(t, inner, x1, y0, y1, 0x00808080);
        }
    }

    if checked {
        let ox = rect.x as i64 + (rect.w as i64 - 9) / 2;
        let oy = rect.y as i64 + (rect.h as i64 - 9) / 2;
        let color = if enabled {
            palette.base_text
        } else {
            palette.threed_shadow1
        };
        for (row, bits) in CHECK.iter().enumerate() {
            for col in 0..9i64 {
                if *bits & (1u16 << (8 - col)) != 0 {
                    put_clipped(t, rect, ox + col, oy + row as i64, color);
                }
            }
        }
    }
}

/// Pixel arcs of `ClassicStylePainter::paint_radio_button`.
const OUTER_TOP_LEFT: [(i64, i64); 16] = [
    (1, 9),
    (1, 8),
    (0, 7),
    (0, 6),
    (0, 5),
    (0, 4),
    (1, 3),
    (1, 2),
    (2, 1),
    (3, 1),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 1),
    (9, 1),
];
const OUTER_BOTTOM_RIGHT: [(i64, i64); 16] = [
    (10, 2),
    (10, 3),
    (11, 4),
    (11, 5),
    (11, 6),
    (11, 7),
    (10, 8),
    (10, 9),
    (9, 10),
    (8, 10),
    (7, 11),
    (6, 11),
    (5, 11),
    (4, 11),
    (3, 10),
    (2, 10),
];
const INNER_TOP_LEFT: [(i64, i64); 17] = [
    (2, 8),
    (1, 7),
    (1, 6),
    (1, 5),
    (1, 4),
    (2, 3),
    (2, 2),
    (3, 2),
    (3, 2),
    (3, 2),
    (3, 2),
    (4, 1),
    (5, 1),
    (6, 1),
    (7, 1),
    (8, 2),
    (9, 2),
];
const INNER_BOTTOM_RIGHT: [(i64, i64); 14] = [
    (9, 3),
    (10, 4),
    (10, 5),
    (10, 6),
    (10, 7),
    (9, 8),
    (9, 9),
    (8, 9),
    (7, 10),
    (6, 10),
    (5, 10),
    (4, 10),
    (3, 9),
    (2, 9),
];
const PRESSED_CIRCLE: [(i64, i64); 20] = [
    (3, 3),
    (4, 2),
    (5, 2),
    (6, 2),
    (7, 2),
    (8, 3),
    (9, 4),
    (9, 5),
    (9, 6),
    (9, 7),
    (8, 8),
    (7, 9),
    (6, 9),
    (5, 9),
    (4, 9),
    (3, 8),
    (2, 7),
    (2, 6),
    (2, 5),
    (2, 4),
];
const CHECKED_CIRCLE: [(i64, i64); 12] = [
    (5, 4),
    (6, 4),
    (4, 5),
    (5, 5),
    (6, 5),
    (7, 5),
    (4, 6),
    (5, 6),
    (6, 6),
    (7, 6),
    (5, 7),
    (6, 7),
];

/// `ClassicStylePainter::paint_radio_button` (fixed 12x12).
pub fn paint_radio_button<T: Target + ?Sized>(
    t: &mut T,
    a_rect: Rect,
    palette: &Palette,
    checked: bool,
    pressed: bool,
) {
    let rect = Rect {
        x: a_rect.x,
        y: a_rect.y,
        w: 12,
        h: 12,
    };
    let x0 = rect.x as i64;
    let y0 = rect.y as i64;
    if x0 < 0 || y0 < 0 {
        return;
    }
    fill_rect(t, rect, shrink(rect, 4, 4), palette.base);
    let set = |t: &mut T, points: &[(i64, i64)], color: u32| {
        for (dx, dy) in points {
            put_clipped(t, rect, x0 + dx, y0 + dy, color);
        }
    };
    set(t, &OUTER_TOP_LEFT, palette.threed_shadow1);
    set(t, &OUTER_BOTTOM_RIGHT, palette.threed_highlight);
    set(t, &INNER_TOP_LEFT, palette.threed_shadow2);
    set(t, &INNER_BOTTOM_RIGHT, palette.button);
    if pressed {
        set(t, &PRESSED_CIRCLE, palette.threed_shadow1);
    }
    if checked {
        set(t, &CHECKED_CIRCLE, palette.base_text);
    }
}

/// A sunken text entry: `Base` fill, `SunkenBox` frame, 8x16 text and a 1 px
/// caret at the cursor glyph.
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
    paint_frame(t, rect, palette, FrameStyle::SunkenBox);
    let tx = rect.x as i64 + 2;
    let ty = rect.y + ((rect.h as i64 - 16) / 2) as i32;
    text::draw_text_clipped(
        t,
        rect,
        tx as i32,
        ty,
        text,
        palette.base_text,
        rect.x as i64 + rect.w as i64,
    );
    let caret_x = tx + cursor as i64 * 8;
    vline(
        t,
        rect,
        caret_x,
        rect.y as i64 + 2,
        rect_bottom(rect) - 2,
        palette.base_text,
    );
}

/// Title-bar / window icon.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WindowIcon {
    Terminal,
    FileManager,
    Generic,
}

const TERMINAL_ICON: &[u8; 1024] = include_bytes!("../assets/serenity/icons/terminal.rgba");
const FILE_MANAGER_ICON: &[u8; 1024] = include_bytes!("../assets/serenity/icons/file-manager.rgba");
const GENERIC_ICON: &[u8; 1024] = include_bytes!("../assets/serenity/icons/window.rgba");

/// Decode one of the 16x16 RGBA8888 assets, source-over, clipped to `rect`.
pub fn paint_window_icon<T: Target + ?Sized>(t: &mut T, rect: Rect, icon: WindowIcon) {
    let data = match icon {
        WindowIcon::Terminal => TERMINAL_ICON,
        WindowIcon::FileManager => FILE_MANAGER_ICON,
        WindowIcon::Generic => GENERIC_ICON,
    };
    for y in 0..16i64 {
        for x in 0..16i64 {
            let i = ((y * 16 + x) * 4) as usize;
            let px = rect.x as i64 + x;
            let py = rect.y as i64 + y;
            if px < 0 || py < 0 || px >= u32::MAX as i64 || py >= u32::MAX as i64 {
                continue;
            }
            put_rgba(
                t,
                px as u32,
                py as u32,
                data[i],
                data[i + 1],
                data[i + 2],
                data[i + 3],
            );
        }
    }
}

/// Height of the menu row under the title bar (`max(20, 16 + 6)`).
pub fn menubar_height() -> u32 {
    22
}

/// Menu-row rect of `frame`, matching `paint_menubar`.
pub fn menubar_rect(frame: Rect) -> Option<Rect> {
    let m = DEFAULT_METRICS;
    let b = m.border as i64;
    let rect = Rect {
        x: clamp_i32(frame.x as i64 + b),
        y: clamp_i32(frame.y as i64 + b + m.title_h as i64 + 1),
        w: frame.w.saturating_sub(2 * m.border),
        h: menubar_height(),
    };
    (rect.w != 0 && rect.h != 0).then_some(rect)
}

/// Painted rect of top-level label `index` (start x+16, width
/// `label.len()*8+16`), clipped to the menu row's right edge.
pub fn menubar_label_rect(frame: Rect, labels: &[&str], index: usize) -> Option<Rect> {
    let rect = menubar_rect(frame)?;
    let right = rect.x as i64 + rect.w as i64;
    let mut x = rect.x as i64 + 16;
    for (i, label) in labels.iter().enumerate() {
        if x >= right {
            break;
        }
        let advance = label.len() as i64 * 8 + 16;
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
    palette: &Palette,
) {
    let Some(rect) = menubar_rect(frame) else {
        return;
    };
    fill_rect(t, rect, rect, palette.button);
    let ty = rect.y + ((rect.h as i64 - 16) / 2) as i32;
    for (i, label) in labels.iter().enumerate() {
        let Some(lr) = menubar_label_rect(frame, labels, i) else {
            break;
        };
        let is_active = active == Some(i);
        if is_active {
            fill_rect(t, rect, lr, palette.active_border1);
        }
        let color = if is_active {
            palette.active_title
        } else {
            palette.base_text
        };
        text::draw_text_clipped(
            t,
            rect,
            lr.x,
            ty,
            label,
            color,
            rect.x as i64 + rect.w as i64,
        );
    }
}

/// Paint the menu row of `frame`: button-coloured strip, labels left-aligned
/// with 16 px padding.
pub fn paint_menubar<T: Target + ?Sized>(
    t: &mut T,
    frame: Rect,
    labels: &[&str],
    palette: &Palette,
) {
    paint_menubar_active(t, frame, labels, None, palette);
}

/// Painted width for a popup menu containing `items`.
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

/// Soft drop shadow under a popup menu, clipped to the target.
fn paint_menu_shadow<T: Target + ?Sized>(t: &mut T, rect: Rect) {
    let x0 = (rect.x as i64 + 3).max(0);
    let y0 = (rect.y as i64 + 3).max(0);
    let x1 = (rect.x as i64 + 3 + rect.w as i64).min(t.width() as i64);
    let y1 = (rect.y as i64 + 3 + rect.h as i64).min(t.height() as i64);
    let mut y = y0;
    while y < y1 {
        let mut x = x0;
        while x < x1 {
            put_rgba(t, x as u32, y as u32, 0, 0, 0, 96);
            x += 1;
        }
        y += 1;
    }
}

/// Paint a Serenity-style popup/dropdown menu: drop shadow, button face,
/// raised bevel, hover highlight, check column, disabled text, separators and
/// a right-aligned shortcut column.
pub fn paint_menu<T: Target + ?Sized>(
    t: &mut T,
    rect: Rect,
    items: &[MenuItem],
    hover: Option<usize>,
) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let pal = active_palette();
    paint_menu_shadow(t, rect);
    fill_rect(t, rect, rect, pal.button);
    paint_frame(t, rect, pal, FrameStyle::RaisedBox);

    let menu_right = rect.x as i64 + rect.w as i64;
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
            hline(
                t,
                rect,
                rect.x as i64 + 4,
                menu_right - 5,
                sy,
                pal.threed_shadow1,
            );
            hline(
                t,
                rect,
                rect.x as i64 + 4,
                menu_right - 5,
                sy + 1,
                pal.threed_highlight,
            );
            continue;
        }
        let is_hover = item.enabled && hover == Some(i);
        if is_hover {
            fill_rect(t, rect, row, pal.hover_highlight);
        }
        let color = if !item.enabled {
            pal.threed_shadow1
        } else {
            pal.base_text
        };
        if item.checked {
            let ox = row.x as i64 + 5;
            let oy = row.y as i64 + (row.h as i64 - 8) / 2;
            for (row_index, bits) in MENU_CHECK_MARK.iter().enumerate() {
                for col in 0..8i64 {
                    if *bits & (0x80 >> col) != 0 {
                        put_clipped(t, row, ox + col, oy + row_index as i64, color);
                    }
                }
            }
        }
        let ty = row.y + ((row.h as i64 - 16) / 2) as i32;
        let label_x = row.x as i64 + MENU_CHECK_W as i64;
        let sw = item.shortcut.len() as i64 * 8;
        let raw_shortcut_x = row.x as i64 + row.w as i64 - 4 - sw;
        let show_shortcut = sw > 0 && raw_shortcut_x >= label_x + 8;
        let avail = if show_shortcut {
            (raw_shortcut_x - 8 - label_x).max(0)
        } else {
            (row.x as i64 + row.w as i64 - 4 - label_x).max(0)
        };
        let max_chars = (avail / 8).max(0) as usize;
        let n = item.label.len().min(max_chars);
        let label = core::str::from_utf8(&item.label.as_bytes()[..n]).unwrap_or("");
        text::draw_text_clipped(
            t,
            row,
            label_x as i32,
            ty,
            label,
            color,
            row.x as i64 + row.w as i64 - 4,
        );
        if show_shortcut {
            text::draw_text_clipped(
                t,
                row,
                raw_shortcut_x as i32,
                ty,
                item.shortcut,
                color,
                row.x as i64 + row.w as i64 - 4,
            );
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Bottom panel (taskbar)                                                    */
/* ------------------------------------------------------------------------- */

/// Serenity taskbar height.
pub const TASKBAR_H: u32 = 22;
/// Launcher button width and height, inset 2 px from the left of the band.
const LAUNCHER_W: u32 = 68;
const LAUNCHER_H: u32 = 18;
const LAUNCHER_INSET: u32 = 2;
/// Window entry geometry: 160 px max each, 2 px gap, 18 px tall.
const ENTRY_MAX_W: u32 = 160;
const ENTRY_MIN_W: u32 = 16;
const ENTRY_GAP: u32 = 2;
const ENTRY_H: u32 = 18;
/// Space between the launcher and the first entry.
const ENTRY_LEAD: u32 = 4;
/// Longest clock string (12-hour with two-digit hour and PM).
const CLOCK_SAMPLE: &str = "12:57 PM";
/// Padding inside the clock zone.
const CLOCK_PAD: u32 = 16;

/// Width reserved at the right edge of the taskbar for the clock zone.
pub fn clock_zone_width(clock: Option<&str>) -> u32 {
    let mut len = CLOCK_SAMPLE.len();
    if let Some(clock) = clock {
        len = len.max(clock.len());
    }
    len as u32 * 8 + CLOCK_PAD
}

/// Right boundary for entries: left of the Log Off button and clock zone.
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

/// Launcher rect of the taskbar, inset 2 px from the band's left edge.
pub fn panel_launcher_rect(screen: Rect) -> Option<Rect> {
    let band = panel_band(screen)?;
    if band.w < LAUNCHER_INSET + LAUNCHER_W + LAUNCHER_INSET {
        return None;
    }
    Some(Rect {
        x: clamp_i32(band.x as i64 + LAUNCHER_INSET as i64),
        y: band.y + (TASKBAR_H - LAUNCHER_H) as i32 / 2,
        w: LAUNCHER_W,
        h: LAUNCHER_H,
    })
}

/// Entry `index` of `count` along the taskbar. Entries share the available
/// width dynamically, clamped to `[ENTRY_MIN_W, ENTRY_MAX_W]`; entries that
/// would cross the trailing zone return `None`.
pub fn panel_entry_rect(screen: Rect, count: usize, index: usize) -> Option<Rect> {
    let band = panel_band(screen)?;
    if count == 0 || index >= count {
        return None;
    }
    let left = band.x as i64 + (LAUNCHER_INSET + LAUNCHER_W + ENTRY_LEAD) as i64;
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
        y: band.y + (TASKBAR_H - ENTRY_H) as i32 / 2,
        w: width as u32,
        h: ENTRY_H,
    })
}

/// Longest prefix of `s` that fits in `max` 8 px glyphs.
fn truncate_glyphs(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

/// Raised bevel using `shadow` on the bottom/right edges.
fn paint_raised<T: Target + ?Sized>(t: &mut T, r: Rect, pal: &Palette, shadow: u32) {
    let x0 = r.x as i64;
    let y0 = r.y as i64;
    let x1 = rect_right(r);
    let y1 = rect_bottom(r);
    fill_rect(t, r, r, pal.button);
    hline(t, r, x0, x1 - 1, y0, pal.threed_highlight);
    vline(t, r, x0, y0 + 1, y1 - 1, pal.threed_highlight);
    hline(t, r, x0, x1, y1, shadow);
    vline(t, r, x1, y0, y1 - 1, shadow);
}

/// Paint the Serenity taskbar: button-coloured band with a 1 px top
/// highlight, the launcher button, then one bevel per window entry.
pub fn paint_panel<T: Target + ?Sized>(
    t: &mut T,
    screen: Rect,
    entries: &[PanelEntry<'_>],
    clock: Option<&str>,
) {
    let Some(band) = panel_band(screen) else {
        return;
    };
    let pal = active_palette();
    fill_rect(t, band, band, pal.button);
    hline(
        t,
        band,
        band.x as i64,
        rect_right(band),
        band.y as i64,
        pal.threed_highlight,
    );

    if let Some(l) = panel_launcher_rect(screen) {
        paint_raised(t, l, pal, pal.threed_shadow2);
        let label = "Terminal";
        let text_w = label.len() as i64 * 8;
        let tx = l.x as i64 + (l.w as i64 - text_w) / 2;
        text::draw_text(t, tx as i32, l.y + 1, label, 0x000000);
    }

    for (i, entry) in entries.iter().enumerate() {
        let Some(r) = panel_entry_rect(screen, entries.len(), i) else {
            continue;
        };
        paint_bevel(t, r, !entry.active);
        let color = if entry.active {
            // Sunken segment: title-bar fill with white text, like the frame.
            let inner = Rect {
                x: r.x + 1,
                y: r.y + 1,
                w: r.w.saturating_sub(2),
                h: r.h.saturating_sub(2),
            };
            fill_rect(t, r, inner, pal.active_border1);
            pal.active_title
        } else if entry.minimized {
            pal.threed_shadow1
        } else {
            0x000000
        };
        let max = (r.w.saturating_sub(8) / 8) as usize;
        text::draw_text(
            t,
            r.x + 4,
            r.y + 1,
            truncate_glyphs(entry.title, max),
            color,
        );
    }

    if let Some(clock) = clock {
        let text_w = clock.len() as i64 * 8;
        let x = band.x as i64 + band.w as i64 - 8 - text_w;
        let y = band.y + ((TASKBAR_H as i64 - 16) / 2) as i32;
        text::draw_text(t, clamp_i32(x), y, clock, pal.base_text);
    }
}

/* ------------------------------------------------------------------------- */
/* Window switcher overlay                                                   */
/* ------------------------------------------------------------------------- */

/// Height of one row of the window-switcher overlay.
pub const OVERLAY_ROW_H: u32 = 22;
/// Padding between the frame and the rows.
const OVERLAY_PAD: i32 = 6;

/// Paint the window-switcher overlay: a raised frame over a `window` fill, one
/// `base` row per item, and the selected row inverted.
///
/// `Palette` has no dedicated `selection` entry (it predates the switcher); the
/// closest existing highlight is `active_border1`, the focused title-bar fill,
/// which stands out against both `window` and `base`. The 2 px left marker uses
/// that same highlight, and the selected row is filled with it and labelled in
/// `active_title` (white), the readable contrast on it.
pub fn paint_overlay<T: Target + ?Sized>(t: &mut T, rect: Rect, items: &[&str], selected: usize) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let pal = active_palette();
    fill_rect(t, rect, rect, pal.window);
    paint_frame(t, rect, pal, FrameStyle::RaisedBox);
    // 1 px inner border so the rows never touch the bevel.
    paint_edges(
        t,
        shrink(rect, 1, 1),
        pal.threed_shadow1,
        pal.threed_shadow1,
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
        let row = Rect {
            x: row_x,
            y,
            w: row_w,
            h: row_h,
        };
        let selected_row = i == selected;
        let bg = if selected_row {
            pal.active_border1
        } else {
            pal.base
        };
        fill_rect(t, rect, row, bg);
        // 2 px left marker in the highlight colour.
        fill_rect(
            t,
            rect,
            Rect {
                x: row.x,
                y: row.y,
                w: 2,
                h: row.h,
            },
            pal.active_border1,
        );
        let color = if selected_row {
            pal.active_title
        } else {
            pal.base_text
        };
        text::draw_text_clipped(
            t,
            rect,
            row.x + 8,
            y + (row_h as i32 - 16) / 2,
            title,
            color,
            text_limit,
        );
    }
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

    fn count(t: &TestTarget, color: u32) -> usize {
        t.pixels.iter().filter(|&&p| p == color).count()
    }

    #[test]
    fn button_pressed_vs_unpressed_corner() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 20,
        };
        let mut up = TestTarget::new(20, 20);
        paint_button(&mut up, rect, pal, false, false, true, false);
        assert_eq!(up.get(0, 0), pal.threed_highlight);

        let mut down = TestTarget::new(20, 20);
        paint_button(&mut down, rect, pal, true, false, true, false);
        assert_eq!(down.get(0, 0), pal.threed_shadow2);
        assert_ne!(up.get(0, 0), down.get(0, 0));
    }

    #[test]
    fn raised_and_sunken_box_differ_on_top_left() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 20,
        };
        let mut raised = TestTarget::new(20, 20);
        paint_frame(&mut raised, rect, pal, FrameStyle::RaisedBox);
        let mut sunken = TestTarget::new(20, 20);
        paint_frame(&mut sunken, rect, pal, FrameStyle::SunkenBox);
        assert_eq!(raised.get(0, 0), pal.threed_highlight);
        assert_eq!(sunken.get(0, 0), pal.threed_shadow1);
        assert_ne!(raised.get(0, 0), sunken.get(0, 0));
    }

    #[test]
    fn progressbar_fills_left_40_percent() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 100,
            h: 10,
        };
        let mut t = TestTarget::new(100, 10);
        paint_progressbar(&mut t, rect, pal, 0, 100, 40, None);
        assert_eq!(t.get(0, 0), pal.active_border1);
        assert_eq!(t.get(90, 0), pal.base);
    }

    #[test]
    fn checkbox_checked_adds_mark_pixels() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 20,
            h: 20,
        };
        let mut off = TestTarget::new(20, 20);
        paint_check_box(&mut off, rect, pal, true, false, false);
        let mut on = TestTarget::new(20, 20);
        paint_check_box(&mut on, rect, pal, true, true, false);
        assert_eq!(count(&off, pal.base_text), 0);
        assert!(count(&on, pal.base_text) > 0);
        assert_ne!(count(&off, pal.base_text), count(&on, pal.base_text));
    }

    #[test]
    fn radio_checked_circle_is_symmetric() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 12,
            h: 12,
        };
        let mut t = TestTarget::new(12, 12);
        paint_radio_button(&mut t, rect, pal, true, false);
        for (x, y) in CHECKED_CIRCLE {
            assert_eq!(t.get(x as u32, y as u32), pal.base_text);
            assert_eq!(
                t.get(11 - x as u32, 11 - y as u32),
                pal.base_text,
                "mirror of ({x},{y})"
            );
        }
    }

    #[test]
    fn text_field_caret_is_one_pixel_column() {
        let pal = active_palette();
        let rect = Rect {
            x: 0,
            y: 0,
            w: 80,
            h: 22,
        };
        let mut t = TestTarget::new(80, 22);
        paint_text_field(&mut t, rect, pal, "", 2);
        let caret_x = 2 + 2 * 8;
        let mut rows = 0;
        for y in 0..22 {
            if t.get(caret_x, y) == pal.base_text {
                rows += 1;
            }
        }
        assert_eq!(rows, 18, "2..=19");
        for y in 0..22 {
            assert_ne!(t.get(caret_x + 1, y), pal.base_text);
        }
    }

    #[test]
    fn window_icon_respects_alpha() {
        let rect = Rect {
            x: 4,
            y: 4,
            w: 16,
            h: 16,
        };
        let mut t = TestTarget::new(24, 24);
        paint_window_icon(&mut t, rect, WindowIcon::Terminal);
        // terminal.rgba (0,0) is transparent, (0,1) is opaque #848684.
        assert_eq!(t.get(4, 4), 0);
        assert_eq!(t.get(4, 5), 0x0084_8684);
    }

    #[test]
    fn menubar_height_is_22() {
        assert_eq!(menubar_height(), 22);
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

    const WALL: Image = Image {
        width: 8,
        height: 4,
        data: include_bytes!("../assets/serenity/wallpaper/tile.rgba"),
    };

    fn filled(w: u32, h: u32, color: u32) -> TestTarget {
        let mut t = TestTarget::new(w, h);
        for p in &mut t.pixels {
            *p = color;
        }
        t
    }

    #[test]
    fn wallpaper_tile_repeats_and_clips_at_seam() {
        let mut t = TestTarget::new(32, 16);
        let rect = Rect {
            x: 0,
            y: 0,
            w: 32,
            h: 16,
        };
        paint_wallpaper(&mut t, rect, WALL, WallpaperMode::Tile);
        // Row 0 of the 8x4 tile: 0f 54 54 2f 2f 54 54 0f.
        assert_eq!(t.get(0, 0), 0x000f_0f0f);
        assert_eq!(t.get(1, 0), 0x0054_5454);
        assert_eq!(t.get(3, 0), 0x002f_2f2f);
        // Seam at x=8 repeats the tile's left edge.
        assert_eq!(t.get(8, 0), t.get(0, 0));
        // Seam at y=4 repeats row 0 (the tile is 4 rows high).
        assert_eq!(t.get(0, 4), t.get(0, 0));
        assert_eq!(t.get(2, 4), t.get(2, 0));
    }

    #[test]
    fn wallpaper_center_leaves_border_untouched() {
        let mut t = TestTarget::new(32, 16);
        let rect = Rect {
            x: 0,
            y: 0,
            w: 32,
            h: 16,
        };
        paint_wallpaper(&mut t, rect, WALL, WallpaperMode::Center);
        // 8x4 image centred in 32x16 -> origin (12, 6).
        assert_eq!(t.get(0, 0), 0);
        assert_eq!(t.get(31, 15), 0);
        assert_eq!(t.get(11, 6), 0);
        assert_eq!(t.get(12, 6), 0x000f_0f0f);
        assert_eq!(t.get(19, 9), WALL_PIXEL_7_3);
    }

    const WALL_PIXEL_7_3: u32 = 0x000f_0f0f;

    #[test]
    fn wallpaper_stretch_covers_rect_and_maps_corners() {
        let mut t = filled(16, 8, 0xdead_beef);
        let rect = Rect {
            x: 0,
            y: 0,
            w: 16,
            h: 8,
        };
        paint_wallpaper(&mut t, rect, WALL, WallpaperMode::Stretch);
        for y in 0..8 {
            for x in 0..16 {
                assert_ne!(t.get(x, y), 0xdead_beef, "({x},{y}) untouched");
            }
        }
        // All four image corners are 0x0f0f0f in tile.rgba.
        assert_eq!(t.get(0, 0), WALL_PIXEL_7_3);
        assert_eq!(t.get(15, 0), WALL_PIXEL_7_3);
        assert_eq!(t.get(0, 7), WALL_PIXEL_7_3);
        assert_eq!(t.get(15, 7), WALL_PIXEL_7_3);
    }

    #[test]
    fn wallpaper_fill_covers_wide_rect_and_centres() {
        let mut t = filled(32, 8, 0xdead_beef);
        let rect = Rect {
            x: 0,
            y: 0,
            w: 32,
            h: 8,
        };
        paint_wallpaper(&mut t, rect, WALL, WallpaperMode::Fill);
        for y in 0..8 {
            for x in 0..32 {
                assert_ne!(t.get(x, y), 0xdead_beef, "({x},{y}) untouched");
            }
        }
        // Rect centre maps to image centre (4, 2) = 0x545454.
        assert_eq!(t.get(16, 4), 0x0054_5454);
    }

    #[test]
    fn wallpaper_short_buffer_draws_nothing() {
        let short = Image {
            width: 8,
            height: 4,
            data: &[0u8; 16],
        };
        for mode in [
            WallpaperMode::Tile,
            WallpaperMode::Center,
            WallpaperMode::Stretch,
            WallpaperMode::Fill,
        ] {
            let mut t = filled(32, 16, 0xdead_beef);
            paint_wallpaper(
                &mut t,
                Rect {
                    x: 0,
                    y: 0,
                    w: 32,
                    h: 16,
                },
                short,
                mode,
            );
            assert!(t.pixels.iter().all(|&p| p == 0xdead_beef), "{mode:?}");
        }
    }
}
