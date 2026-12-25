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
//! Image viewer: built-in sample gallery, VFS album and bounded PPM/BMP view.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::{
    image::{self, ImageError, RgbaImage},
    path,
};
use lucarne_theme::{
    serenity::{self, Rect as ThemeRect, Target},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent, WinKind};
use crate::{desktop::Canvas, vfs};
use vasistas_protocol::{CURSOR_SHAPE_GRAB, CURSOR_SHAPE_GRABBING};

/// Maximum image file size read from the VFS (4 MiB).
const MAX_IMAGE_FILE: usize = 4 * 1024 * 1024;
/// Button indices in the toolbar.
const BTN_PREV: usize = 0;
const BTN_NEXT: usize = 1;
const BTN_ZOOM_IN: usize = 2;
const BTN_ZOOM_OUT: usize = 3;
const BTN_FIT: usize = 4;
const BTN_100: usize = 5;
const BTN_ROT_L: usize = 6;
const BTN_ROT_R: usize = 7;
const BTN_OPEN: usize = 8;
const BTN_COUNT: usize = 9;
const BTN_LABELS: [&str; BTN_COUNT] = [
    "Prev", "Next", "Zoom+", "Zoom-", "Fit", "100%", "RotL", "RotR", "Open",
];
/// Available manual zoom percentages, ascending.
const ZOOM_STEPS: [u32; 15] = [
    25, 33, 50, 67, 75, 100, 125, 150, 200, 250, 300, 400, 500, 600, 800,
];
/// Zoom percentages are clamped to this range.
const ZOOM_MIN: u32 = 25;
const ZOOM_MAX: u32 = 800;
const DOUBLE_CLICK_NS: u64 = 500_000_000;
const SAMPLE_NAMES: [&str; 4] = ["Checkerboard", "Gradient", "Stripes", "Color Bars"];
const VIEW_BG: u32 = 0x202830;
const STATUS_H: u32 = 38;
const TOOLBAR_PAD: i32 = 4;
const TOOLBAR_GAP: i32 = 4;
const TOOLBAR_BTN_H: u32 = 24;
const TOOLBAR_ROW_H: i32 = 24;

#[derive(Debug, Clone)]
struct AlbumItem {
    path: Option<String>,
    name: String,
    sample: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct Drag {
    start_x: i32,
    start_y: i32,
    start_pan_x: i32,
    start_pan_y: i32,
}

#[derive(Debug, Clone, Copy)]
struct Layout {
    buttons: [ThemeRect; BTN_COUNT],
    viewport: ThemeRect,
    inner: ThemeRect,
    status: ThemeRect,
}

struct ImageViewer {
    album: Vec<AlbumItem>,
    index: usize,
    image: Option<RgbaImage>,
    zoom_pct: u32,
    fit: bool,
    pan_x: i32,
    pan_y: i32,
    rotation: u16,
    notice: String,
    error: bool,
    drag: Option<Drag>,
    last_click_valid: bool,
    last_click_ns: u64,
    last_click_x: i32,
    last_click_y: i32,
}

/// Create the Image viewer application state.
pub fn new() -> Box<dyn App> {
    let mut album = Vec::new();
    for (sample, name) in SAMPLE_NAMES.iter().enumerate() {
        album.push(AlbumItem {
            path: None,
            name: String::from(*name),
            sample: Some(sample),
        });
    }
    let mut app = ImageViewer {
        album,
        index: 0,
        image: None,
        zoom_pct: 100,
        fit: true,
        pan_x: 0,
        pan_y: 0,
        rotation: 0,
        notice: String::new(),
        error: false,
        drag: None,
        last_click_valid: false,
        last_click_ns: 0,
        last_click_x: 0,
        last_click_y: 0,
    };
    app.load_index(0);
    Box::new(app)
}

fn layout(w: u32, h: u32) -> Layout {
    let wi = w.min(i32::MAX as u32) as i32;
    let hi = h.min(i32::MAX as u32) as i32;
    let mut buttons = [ThemeRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; BTN_COUNT];
    let usable = (wi - 2 * TOOLBAR_PAD).max(0);
    let single_w = if usable > TOOLBAR_GAP * (BTN_COUNT as i32 - 1) {
        (usable - TOOLBAR_GAP * (BTN_COUNT as i32 - 1)) / BTN_COUNT as i32
    } else {
        0
    };
    let toolbar_h = if single_w >= 38 {
        for (i, button) in buttons.iter_mut().enumerate() {
            button.x = TOOLBAR_PAD + i as i32 * (single_w + TOOLBAR_GAP);
            button.y = TOOLBAR_PAD;
            button.w = single_w.max(1) as u32;
            button.h = TOOLBAR_BTN_H;
        }
        (TOOLBAR_PAD + TOOLBAR_ROW_H + TOOLBAR_PAD).max(0) as u32
    } else {
        let row_counts = [5usize, BTN_COUNT - 5];
        let mut next = 0usize;
        for (row, &count) in row_counts.iter().enumerate() {
            let gaps = TOOLBAR_GAP * (count as i32 - 1);
            let bw = ((usable - gaps) / count as i32).max(1);
            let ry = TOOLBAR_PAD + row as i32 * (TOOLBAR_ROW_H + TOOLBAR_GAP);
            for col in 0..count {
                buttons[next] = ThemeRect {
                    x: TOOLBAR_PAD + col as i32 * (bw + TOOLBAR_GAP),
                    y: ry,
                    w: bw as u32,
                    h: TOOLBAR_BTN_H,
                };
                next += 1;
            }
        }
        (TOOLBAR_PAD + 2 * TOOLBAR_ROW_H + TOOLBAR_GAP + TOOLBAR_PAD).max(0) as u32
    };

    let status_h = STATUS_H.min(h);
    let status_y = (hi - status_h as i32).max(0);
    let viewport_y = toolbar_h as i32 + 2;
    let viewport_h = (status_y - 2 - viewport_y).max(0) as u32;
    let viewport = ThemeRect {
        x: 6,
        y: viewport_y,
        w: w.saturating_sub(12),
        h: viewport_h,
    };
    let inner = ThemeRect {
        x: viewport.x + 2,
        y: viewport.y + 2,
        w: viewport.w.saturating_sub(4),
        h: viewport.h.saturating_sub(4),
    };
    let status = ThemeRect {
        x: 0,
        y: status_y,
        w,
        h: status_h,
    };
    Layout {
        buttons,
        viewport,
        inner,
        status,
    }
}

fn translated(rect: ThemeRect, content: ThemeRect) -> ThemeRect {
    ThemeRect {
        x: content.x.saturating_add(rect.x),
        y: content.y.saturating_add(rect.y),
        w: rect.w,
        h: rect.h,
    }
}

fn contains(rect: ThemeRect, x: i32, y: i32) -> bool {
    let x = x as i64;
    let y = y as i64;
    x >= rect.x as i64
        && y >= rect.y as i64
        && x < rect.x as i64 + rect.w as i64
        && y < rect.y as i64 + rect.h as i64
}

fn fill_clipped(canvas: &mut Canvas, clip: ThemeRect, rect: ThemeRect, color: u32) {
    let x0 = (rect.x as i64).max(clip.x as i64).max(0);
    let y0 = (rect.y as i64).max(clip.y as i64).max(0);
    let x1 = (rect.x as i64 + rect.w as i64)
        .min(clip.x as i64 + clip.w as i64)
        .min(canvas.width() as i64);
    let y1 = (rect.y as i64 + rect.h as i64)
        .min(clip.y as i64 + clip.h as i64)
        .min(canvas.height() as i64);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let len = (x1 - x0) as u32;
    let mut y = y0;
    while y < y1 {
        canvas.fill_span(x0 as u32, y as u32, len, color);
        y += 1;
    }
}

fn rotated_dims(width: u32, height: u32, rotation: u16) -> (u32, u32) {
    match rotation % 360 {
        90 | 270 => (height, width),
        _ => (width, height),
    }
}

fn map_rotated(width: u32, height: u32, rotation: u16, dx: u32, dy: u32) -> (u32, u32) {
    match rotation % 360 {
        90 => (dy, height.saturating_sub(1).saturating_sub(dx)),
        180 => (
            width.saturating_sub(1).saturating_sub(dx),
            height.saturating_sub(1).saturating_sub(dy),
        ),
        270 => (width.saturating_sub(1).saturating_sub(dy), dx),
        _ => (dx, dy),
    }
}

fn is_album_image(name: &str) -> bool {
    let Some(ext) = path::extension(name) else {
        return false;
    };
    let ext = ext.strip_prefix('.').unwrap_or(ext);
    path::is_image_extension(ext)
        || ext.eq_ignore_ascii_case("p3")
        || ext.eq_ignore_ascii_case("p6")
}

fn sample_image(kind: usize) -> RgbaImage {
    let (width, height): (usize, usize) = match kind % 4 {
        0 | 1 | 2 => (96, 64),
        _ => (128, 72),
    };
    let mut pixels = Vec::with_capacity(width * height * 4);
    for y in 0..height {
        for x in 0..width {
            let (r, g, b) = match kind % 4 {
                0 => {
                    if ((x / 12) + (y / 12)) % 2 == 0 {
                        (30, 110, 140)
                    } else {
                        (230, 230, 230)
                    }
                }
                1 => {
                    let wd = width.saturating_sub(1).max(1);
                    let hd = height.saturating_sub(1).max(1);
                    let denom = (width + height).saturating_sub(2).max(1);
                    (
                        (x * 255 / wd) as u8,
                        (y * 255 / hd) as u8,
                        (255 - (x + y) * 255 / denom) as u8,
                    )
                }
                2 => {
                    if ((x + y) / 8) % 2 == 0 {
                        (30, 60, 120)
                    } else {
                        (240, 150, 40)
                    }
                }
                _ => {
                    const BARS: [(u8, u8, u8); 8] = [
                        (255, 255, 255),
                        (255, 255, 0),
                        (0, 255, 255),
                        (0, 255, 0),
                        (255, 0, 255),
                        (255, 0, 0),
                        (0, 0, 255),
                        (20, 20, 20),
                    ];
                    let bar = (x * 8 / width.max(1)).min(7);
                    let (r, g, b) = BARS[bar];
                    if y >= height * 3 / 4 {
                        (r / 2, g / 2, b / 2)
                    } else {
                        (r, g, b)
                    }
                }
            };
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
    }
    RgbaImage {
        width: width as u32,
        height: height as u32,
        pixels,
    }
}

impl ImageViewer {
    fn display_dims(&self, inner_w: u32, inner_h: u32) -> Option<(u32, u32)> {
        let image = self.image.as_ref()?;
        if inner_w == 0 || inner_h == 0 {
            return None;
        }
        let (rw, rh) = rotated_dims(image.width, image.height, self.rotation);
        let rw64 = rw as u64;
        let rh64 = rh as u64;
        let (dw, dh) = if self.fit {
            let mw = inner_w as u64;
            let mh = inner_h as u64;
            let width_limited = rw64.checked_mul(mh)? >= rh64.checked_mul(mw)?;
            let (mut dw, mut dh) = if width_limited {
                let dw = mw;
                let dh = rh64.checked_mul(mw)?.checked_add(rw64 / 2)? / rw64;
                (dw, dh.max(1))
            } else {
                let dh = mh;
                let dw = rw64.checked_mul(mh)?.checked_add(rh64 / 2)? / rh64;
                (dw.max(1), dh)
            };
            let cap_w = rw64.checked_mul(8)?;
            let cap_h = rh64.checked_mul(8)?;
            if dw > cap_w || dh > cap_h {
                dw = cap_w.max(1);
                dh = cap_h.max(1);
            }
            (dw, dh)
        } else {
            let z = self.zoom_pct.clamp(ZOOM_MIN, ZOOM_MAX) as u64;
            let dw = rw64.checked_mul(z)?.checked_add(50)? / 100;
            let dh = rh64.checked_mul(z)?.checked_add(50)? / 100;
            (dw.max(1), dh.max(1))
        };
        Some((u32::try_from(dw).ok()?, u32::try_from(dh).ok()?))
    }

    fn clamp_pan(&self, content_w: u32, content_h: u32, pan_x: i32, pan_y: i32) -> (i32, i32) {
        let lay = layout(content_w, content_h);
        let Some((dw, dh)) = self.display_dims(lay.inner.w, lay.inner.h) else {
            return (0, 0);
        };
        let max_x = (dw as i64 - lay.inner.w as i64).max(0) / 2;
        let max_y = (dh as i64 - lay.inner.h as i64).max(0) / 2;
        (
            (pan_x as i64).clamp(-max_x, max_x) as i32,
            (pan_y as i64).clamp(-max_y, max_y) as i32,
        )
    }

    fn effective_zoom_pct(&self, content_w: u32, content_h: u32) -> u32 {
        if !self.fit {
            return self.zoom_pct.clamp(ZOOM_MIN, ZOOM_MAX);
        }
        let Some(image) = self.image.as_ref() else {
            return self.zoom_pct;
        };
        let lay = layout(content_w, content_h);
        let Some((dw, _)) = self.display_dims(lay.inner.w, lay.inner.h) else {
            return self.zoom_pct;
        };
        let (rw, _) = rotated_dims(image.width, image.height, self.rotation);
        if rw == 0 {
            return self.zoom_pct;
        }
        let num = (dw as u64)
            .checked_mul(100)
            .and_then(|v| v.checked_add(rw as u64 / 2))
            .unwrap_or(0);
        (num / rw as u64).clamp(1, ZOOM_MAX as u64) as u32
    }

    fn load_file(&mut self, path: &str, name: &str) {
        if let Ok(st) = vfs::stat(path) {
            if st.st_size > MAX_IMAGE_FILE as u64 {
                self.notice = String::from("Image file too large (limit 4 MiB)");
                self.error = true;
                return;
            }
        }
        let data = match vfs::read_file(path, MAX_IMAGE_FILE) {
            Ok(data) => data,
            Err(err) => {
                self.notice = format!("Cannot read {}: {}", name, err);
                self.error = true;
                return;
            }
        };
        match image::decode(&data) {
            Ok(decoded) => {
                self.image = Some(decoded);
                self.notice.clear();
                self.error = false;
            }
            Err(ImageError::Unsupported) => {
                self.notice = String::from("Unsupported image format (PPM/BMP only)");
                self.error = true;
            }
            Err(err) => {
                self.notice = format!("Cannot decode image: {}", err);
                self.error = true;
            }
        }
    }

    fn load_index(&mut self, index: usize) -> bool {
        let Some(item) = self.album.get(index) else {
            return false;
        };
        let sample = item.sample;
        let path = item.path.clone();
        let name = item.name.clone();
        self.index = index;
        self.pan_x = 0;
        self.pan_y = 0;
        self.rotation = 0;
        self.drag = None;
        match (sample, path) {
            (Some(sample), _) => {
                self.image = Some(sample_image(sample));
                self.notice.clear();
                self.error = false;
            }
            (_, Some(path)) => self.load_file(&path, &name),
            _ => {}
        }
        true
    }

    fn navigate(&mut self, delta: i32) -> bool {
        if self.album.is_empty() {
            return false;
        }
        let len = self.album.len();
        let current = self.index.min(len - 1);
        let next = if delta < 0 {
            current.saturating_sub(1)
        } else if delta > 0 {
            current.saturating_add(1).min(len - 1)
        } else {
            current
        };
        if next == current {
            return false;
        }
        self.load_index(next)
    }

    fn first(&mut self) -> bool {
        if self.album.is_empty() || self.index == 0 {
            return false;
        }
        self.load_index(0)
    }

    fn last(&mut self) -> bool {
        if self.album.is_empty() {
            return false;
        }
        let last = self.album.len() - 1;
        if self.index == last {
            return false;
        }
        self.load_index(last)
    }

    fn set_fit(&mut self) -> bool {
        if self.fit && self.pan_x == 0 && self.pan_y == 0 {
            return false;
        }
        self.fit = true;
        self.pan_x = 0;
        self.pan_y = 0;
        true
    }

    fn actual_size(&mut self) -> bool {
        if !self.fit && self.zoom_pct == 100 && self.pan_x == 0 && self.pan_y == 0 {
            return false;
        }
        self.fit = false;
        self.zoom_pct = 100;
        self.pan_x = 0;
        self.pan_y = 0;
        true
    }

    fn zoom_in(&mut self, content_w: u32, content_h: u32) -> bool {
        if self.image.is_none() {
            return false;
        }
        let current = self.effective_zoom_pct(content_w, content_h);
        if !self.fit && self.zoom_pct >= ZOOM_MAX {
            return false;
        }
        let next = ZOOM_STEPS
            .iter()
            .copied()
            .find(|&step| step > current)
            .unwrap_or(ZOOM_MAX);
        let changed = self.fit || self.zoom_pct != next || self.pan_x != 0 || self.pan_y != 0;
        self.fit = false;
        self.zoom_pct = next;
        self.pan_x = 0;
        self.pan_y = 0;
        changed
    }

    fn zoom_out(&mut self, content_w: u32, content_h: u32) -> bool {
        if self.image.is_none() {
            return false;
        }
        let current = self.effective_zoom_pct(content_w, content_h);
        if current <= ZOOM_MIN {
            return false;
        }
        let next = ZOOM_STEPS
            .iter()
            .copied()
            .rev()
            .find(|&step| step < current)
            .unwrap_or(ZOOM_MIN);
        let changed = self.fit || self.zoom_pct != next || self.pan_x != 0 || self.pan_y != 0;
        self.fit = false;
        self.zoom_pct = next;
        self.pan_x = 0;
        self.pan_y = 0;
        changed
    }

    fn rotate(&mut self, delta: i32) -> bool {
        if self.image.is_none() {
            return false;
        }
        let next = (self.rotation as i32 + delta).rem_euclid(360) as u16;
        if next == self.rotation && self.pan_x == 0 && self.pan_y == 0 {
            return false;
        }
        self.rotation = next;
        self.pan_x = 0;
        self.pan_y = 0;
        true
    }

    fn press_button(&mut self, button: usize, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        match button {
            BTN_PREV => self.navigate(-1),
            BTN_NEXT => self.navigate(1),
            BTN_ZOOM_IN => self.zoom_in(env.content.w, env.content.h),
            BTN_ZOOM_OUT => self.zoom_out(env.content.w, env.content.h),
            BTN_FIT => self.set_fit(),
            BTN_100 => self.actual_size(),
            BTN_ROT_L => self.rotate(-90),
            BTN_ROT_R => self.rotate(90),
            BTN_OPEN => {
                out.push(AppAction::OpenApp(WinKind::Files));
                false
            }
            _ => false,
        }
    }

    fn paint_status(&self, canvas: &mut Canvas, content: ThemeRect, lay: Layout) {
        let status = translated(lay.status, content);
        win95::paint_status_panel(canvas, status);
        if status.w < 4 || status.h < 4 {
            return;
        }
        let clip = ThemeRect {
            x: status.x + 6,
            y: status.y + 1,
            w: status.w.saturating_sub(12),
            h: status.h.saturating_sub(2),
        };
        let name = self
            .album
            .get(self.index)
            .map(|item| item.name.as_str())
            .unwrap_or("No image");
        let dims = match self.image.as_ref() {
            Some(image) => format!("{}x{}", image.width, image.height),
            None => String::from("--"),
        };
        let zoom = self.effective_zoom_pct(content.w, content.h);
        let mode = if self.fit { "fit" } else { "manual" };
        let line1 = format!(
            "{}  {}  {}% ({})  Rot {}",
            name, dims, zoom, mode, self.rotation
        );
        let source = if self
            .album
            .get(self.index)
            .is_some_and(|item| item.path.is_some())
        {
            "file"
        } else {
            "sample"
        };
        let line2 = if self.notice.is_empty() {
            format!("Source: {}", source)
        } else {
            format!("Source: {} | {}", source, self.notice)
        };
        let line_h = win95::font_line_height() as i32;
        let y1 = clip.y.saturating_add(2);
        let y2 = y1.saturating_add(line_h);
        win95::draw_text_aa(canvas, clip.x, y1, &line1, win95::WINDOW_TEXT, clip);
        let color2 = if self.error {
            0x800000
        } else {
            win95::WINDOW_TEXT
        };
        win95::draw_text_aa(canvas, clip.x, y2, &line2, color2, clip);
    }

    fn paint_viewport(&self, canvas: &mut Canvas, content: ThemeRect, lay: Layout) {
        let viewport = translated(lay.viewport, content);
        fill_clipped(canvas, viewport, viewport, VIEW_BG);
        win95::paint_bevel(canvas, viewport, false);
        let clip = translated(lay.inner, content);
        let Some(image) = self.image.as_ref() else {
            win95::draw_text_aa(
                canvas,
                clip.x.saturating_add(8),
                clip.y.saturating_add(8),
                "No image loaded",
                win95::LIGHT,
                clip,
            );
            return;
        };
        let Some((dw, dh)) = self.display_dims(lay.inner.w, lay.inner.h) else {
            return;
        };
        let (pan_x, pan_y) = self.clamp_pan(content.w, content.h, self.pan_x, self.pan_y);
        let left = clip.x as i64 + (lay.inner.w as i64 - dw as i64) / 2 + pan_x as i64;
        let top = clip.y as i64 + (lay.inner.h as i64 - dh as i64) / 2 + pan_y as i64;
        let right = left.saturating_add(dw as i64);
        let bottom = top.saturating_add(dh as i64);
        let clip_x1 = (clip.x as i64).saturating_add(clip.w as i64);
        let clip_y1 = (clip.y as i64).saturating_add(clip.h as i64);
        let canvas_x1 = canvas.width() as i64;
        let canvas_y1 = canvas.height() as i64;
        let x0 = left.max(clip.x as i64).max(0);
        let y0 = top.max(clip.y as i64).max(0);
        let x1 = right.min(clip_x1).min(canvas_x1);
        let y1 = bottom.min(clip_y1).min(canvas_y1);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let (rw, rh) = rotated_dims(image.width, image.height, self.rotation);
        if rw == 0 || rh == 0 {
            return;
        }
        let dw64 = dw as u64;
        let dh64 = dh as u64;
        let rw64 = rw as u64;
        let rh64 = rh as u64;
        let mut y = y0;
        while y < y1 {
            let dy = (y - top).clamp(0, dh as i64 - 1) as u64;
            let sy_rot = ((dy * rh64) / dh64) as u32;
            let mut x = x0;
            while x < x1 {
                let dx = (x - left).clamp(0, dw as i64 - 1) as u64;
                let sx_rot = ((dx * rw64) / dw64) as u32;
                let (sx, sy) =
                    map_rotated(image.width, image.height, self.rotation, sx_rot, sy_rot);
                let idx = (sy as usize)
                    .checked_mul(image.width as usize)
                    .and_then(|v| v.checked_add(sx as usize))
                    .and_then(|v| v.checked_mul(4));
                if let Some(idx) = idx {
                    if let Some(end) = idx.checked_add(4) {
                        if let Some(px) = image.pixels.get(idx..end) {
                            serenity::put_rgba(
                                canvas, x as u32, y as u32, px[0], px[1], px[2], px[3],
                            );
                        }
                    }
                }
                x += 1;
            }
            y += 1;
        }
    }
}

impl App for ImageViewer {
    fn paint(&self, canvas: &mut Canvas, content: ThemeRect, _env: &AppEnv) {
        let lay = layout(content.w, content.h);
        for (i, button) in lay.buttons.iter().enumerate() {
            let rect = translated(*button, content);
            let pressed =
                (i == BTN_FIT && self.fit) || (i == BTN_100 && !self.fit && self.zoom_pct == 100);
            win95::paint_button_labeled(
                canvas,
                rect,
                &win95::WIN95_PALETTE,
                BTN_LABELS[i],
                pressed,
                false,
                true,
                false,
            );
        }
        self.paint_viewport(canvas, content, lay);
        self.paint_status(canvas, content, lay);
    }

    fn cursor_at(&self, local_x: i32, local_y: i32, env: &AppEnv) -> Option<u32> {
        if self.drag.is_some() {
            return Some(CURSOR_SHAPE_GRABBING);
        }
        if self.image.is_some() {
            let lay = layout(env.content.w, env.content.h);
            if contains(lay.inner, local_x, local_y) {
                return Some(CURSOR_SHAPE_GRAB);
            }
        }
        None
    }

    fn pointer_press(
        &mut self,
        local_x: i32,
        local_y: i32,
        button: u8,
        env: &AppEnv,
        out: &mut Vec<AppAction>,
    ) -> bool {
        if button != 0 {
            return false;
        }
        let lay = layout(env.content.w, env.content.h);
        for i in 0..BTN_COUNT {
            if contains(lay.buttons[i], local_x, local_y) {
                self.drag = None;
                self.last_click_valid = false;
                return self.press_button(i, env, out);
            }
        }
        if !contains(lay.inner, local_x, local_y) || self.image.is_none() {
            self.last_click_valid = false;
            return false;
        }
        let is_double = self.last_click_valid
            && env.now_ns.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS
            && (local_x as i64 - self.last_click_x as i64).abs() <= 6
            && (local_y as i64 - self.last_click_y as i64).abs() <= 6;
        if is_double {
            self.last_click_valid = false;
            self.drag = None;
            return if self.fit {
                self.actual_size()
            } else {
                self.set_fit()
            };
        }
        self.last_click_valid = true;
        self.last_click_ns = env.now_ns;
        self.last_click_x = local_x;
        self.last_click_y = local_y;
        self.drag = Some(Drag {
            start_x: local_x,
            start_y: local_y,
            start_pan_x: self.pan_x,
            start_pan_y: self.pan_y,
        });
        true
    }

    fn pointer_release(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        self.drag.take().is_some()
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let Some(drag) = self.drag else {
            return false;
        };
        let dx = local_x as i64 - drag.start_x as i64;
        let dy = local_y as i64 - drag.start_y as i64;
        let want_x = (drag.start_pan_x as i64 + dx).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let want_y = (drag.start_pan_y as i64 + dy).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        let (pan_x, pan_y) = self.clamp_pan(env.content.w, env.content.h, want_x, want_y);
        if pan_x == self.pan_x && pan_y == self.pan_y {
            return false;
        }
        self.pan_x = pan_x;
        self.pan_y = pan_y;
        true
    }

    fn pointer_axis(
        &mut self,
        local_x: i32,
        local_y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let lay = layout(env.content.w, env.content.h);
        if delta == 0 || !contains(lay.inner, local_x, local_y) {
            return false;
        }
        if delta > 0 {
            self.zoom_in(env.content.w, env.content.h)
        } else {
            self.zoom_out(env.content.w, env.content.h)
        }
    }

    fn key(&mut self, key: KeyEvent, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        match key.code {
            0x14B => self.navigate(-1),
            0x14D => self.navigate(1),
            0x147 => self.first(),
            0x14F => self.last(),
            _ => false,
        }
    }

    fn text(&mut self, text: &str, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let mut changed = false;
        for ch in text.chars() {
            let action = match ch {
                '+' => self.zoom_in(env.content.w, env.content.h),
                '-' => self.zoom_out(env.content.w, env.content.h),
                'r' => self.rotate(90),
                'R' => self.rotate(-90),
                'f' | 'F' => self.set_fit(),
                '1' => self.actual_size(),
                _ => false,
            };
            changed |= action;
        }
        changed
    }

    fn open_path(&mut self, path: &str, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let norm = path::normalize(path);
        let dir = path::parent(&norm).unwrap_or_else(|| String::from("/"));
        let mut items = Vec::new();
        if let Ok(entries) = vfs::read_dir(&dir) {
            for entry in entries {
                if entry.is_dir || !is_album_image(&entry.name) {
                    continue;
                }
                let full = path::join(&dir, &entry.name);
                items.push(AlbumItem {
                    path: Some(full),
                    name: entry.name,
                    sample: None,
                });
            }
        }
        if !items
            .iter()
            .any(|item| item.path.as_deref() == Some(norm.as_str()))
        {
            let mut name = String::from(path::basename(&norm));
            if name.is_empty() {
                name = String::from("/");
            }
            items.push(AlbumItem {
                path: Some(norm.clone()),
                name,
                sample: None,
            });
            items.sort_by(|a, b| a.name.cmp(&b.name));
        }
        let index = items
            .iter()
            .position(|item| item.path.as_deref() == Some(norm.as_str()))
            .unwrap_or(0);
        self.album = items;
        self.index = index;
        self.load_index(index);
        true
    }
}
