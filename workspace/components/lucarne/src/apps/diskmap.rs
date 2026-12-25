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
//! Disk usage map application: bounded VFS walk and treemap tiles.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use lucarne_core::{path, procfs::format_bytes, treemap};
use lucarne_theme::{
    serenity::{Rect, Target},
    win95,
};

use super::{App, AppAction, AppEnv};
use crate::{desktop::Canvas, vfs};
use vasistas_protocol::CURSOR_SHAPE_CROSSHAIR;

const MAX_VISITED: usize = 2048;
const MAX_DEPTH: u8 = 6;
const MAX_TILES: usize = 256;
const DOUBLE_NS: u64 = 500_000_000;
const LINE_H: i32 = 16;

const PSEUDO_DIRS: [&str; 7] = ["/proc", "/dev", "/net", "/srv", "/bus", "/thread", "/sys"];
const TILE_PALETTE: [u32; 10] = [
    0x4E79A7, 0xF28E2B, 0xE15759, 0x76B7B2, 0x59A14F, 0xEDC948, 0xB07AA1, 0xFF9DA7, 0x9C755F,
    0xBAB0AC,
];

const ROOT_BTN: Rect = Rect {
    x: 6,
    y: 6,
    w: 54,
    h: 22,
};
const RAM_BTN: Rect = Rect {
    x: 64,
    y: 6,
    w: 48,
    h: 22,
};
const INITFS_BTN: Rect = Rect {
    x: 116,
    y: 6,
    w: 60,
    h: 22,
};
const UP_BTN: Rect = Rect {
    x: 180,
    y: 6,
    w: 42,
    h: 22,
};
const REFRESH_BTN: Rect = Rect {
    x: 226,
    y: 6,
    w: 66,
    h: 22,
};

struct DiskEntry {
    name: String,
    path: String,
    size: u64,
    is_dir: bool,
}

struct WalkState {
    entries: Vec<DiskEntry>,
    visited: usize,
    truncated: bool,
}

pub struct DiskMap {
    root: String,
    root_depth: u8,
    entries: Vec<DiskEntry>,
    total_bytes: u64,
    visited: usize,
    truncated: bool,
    error: Option<String>,
    selected: Option<usize>,
    last_click: Option<(usize, u64)>,
}

/// Create the Disk map application state.
pub fn new() -> Box<dyn App> {
    let mut app = DiskMap {
        root: String::from("/ram"),
        root_depth: 0,
        entries: Vec::new(),
        total_bytes: 0,
        visited: 0,
        truncated: false,
        error: None,
        selected: None,
        last_click: None,
    };
    app.scan();
    Box::new(app)
}

fn skip_pseudo(path: &str) -> bool {
    PSEUDO_DIRS.contains(&path)
}

fn walk_dir(path: &str, level: u8, top: bool, state: &mut WalkState) -> (u64, bool) {
    let entries = match vfs::read_dir(path) {
        Ok(entries) => entries,
        Err(_) => return (0, false),
    };
    let mut total = 0u64;
    for entry in entries {
        if state.visited >= MAX_VISITED {
            state.truncated = true;
            break;
        }
        let child = path::join(path, &entry.name);
        let is_dir = entry.is_dir && !entry.is_link;
        if is_dir {
            if skip_pseudo(&child) {
                continue;
            }
            state.visited += 1;
            let size = if level + 1 < MAX_DEPTH {
                walk_dir(&child, level + 1, false, state).0
            } else {
                0
            };
            if top {
                if state.entries.len() >= MAX_TILES {
                    state.truncated = true;
                } else {
                    state.entries.push(DiskEntry {
                        name: entry.name,
                        path: child,
                        size,
                        is_dir: true,
                    });
                }
            }
            total = total.saturating_add(size);
        } else {
            state.visited += 1;
            let size = vfs::stat(&child).map(|st| st.st_size).unwrap_or(0);
            if top {
                if state.entries.len() >= MAX_TILES {
                    state.truncated = true;
                } else {
                    state.entries.push(DiskEntry {
                        name: entry.name,
                        path: child,
                        size,
                        is_dir: false,
                    });
                }
            }
            total = total.saturating_add(size);
        }
    }
    (total, true)
}

impl DiskMap {
    fn scan(&mut self) {
        self.entries.clear();
        self.total_bytes = 0;
        self.visited = 0;
        self.truncated = false;
        self.error = None;
        self.selected = None;
        self.last_click = None;
        if let Err(e) = vfs::read_dir(&self.root) {
            self.error = Some(format!("{} unreadable: {:?}", self.root, e));
            return;
        }
        let mut state = WalkState {
            entries: Vec::new(),
            visited: 0,
            truncated: false,
        };
        let (total, _) = walk_dir(&self.root, 0, true, &mut state);
        state
            .entries
            .sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.name.cmp(&b.name)));
        if state.entries.len() > MAX_TILES {
            state.entries.truncate(MAX_TILES);
            state.truncated = true;
        }
        self.total_bytes = total;
        self.visited = state.visited;
        self.truncated = state.truncated;
        self.entries = state.entries;
    }

    fn set_root(&mut self, root: String, depth: u8) {
        self.root = root;
        self.root_depth = depth;
        self.scan();
    }

    fn tile_indices(&self) -> Vec<usize> {
        let mut out = Vec::new();
        for (i, entry) in self.entries.iter().enumerate() {
            if out.len() >= MAX_TILES {
                break;
            }
            if entry.size > 0 {
                out.push(i);
            }
        }
        out
    }

    fn find_tile(&self, x: i32, y: i32, width: u32, height: u32) -> Option<(usize, treemap::Tile)> {
        let (area, _) = tile_areas(width, height);
        let inner = treemap_inner(area);
        let indices = self.tile_indices();
        if indices.is_empty() {
            return None;
        }
        let sizes: Vec<u64> = indices.iter().map(|&i| self.entries[i].size).collect();
        let tiles = treemap::layout(&sizes, inner);
        for (pos, tile) in tiles.iter().enumerate() {
            if tile.w == 0 || tile.h == 0 {
                continue;
            }
            if x >= tile.x
                && y >= tile.y
                && x < tile.x + tile.w as i32
                && y < tile.y + tile.h as i32
            {
                return Some((indices[pos], *tile));
            }
        }
        None
    }

    fn paint_tiles(&self, canvas: &mut Canvas, content: Rect) {
        let (area, _) = tile_areas(content.w, content.h);
        let indices = self.tile_indices();
        if indices.is_empty() {
            let msg = format!("No sized entries under {}", self.root);
            draw_wrapped(
                canvas,
                on(content, area),
                content.x + area.x + 8,
                content.y + area.y + 10,
                (area.w.saturating_sub(16)) as i32,
                2,
                &msg,
                win95::DISABLED,
            );
            return;
        }
        let inner = treemap_inner(area);
        let sizes: Vec<u64> = indices.iter().map(|&i| self.entries[i].size).collect();
        let tiles = treemap::layout(&sizes, inner);
        for (pos, tile) in tiles.iter().enumerate() {
            if tile.w == 0 || tile.h == 0 {
                continue;
            }
            let idx = indices[pos];
            let entry = &self.entries[idx];
            let local = Rect {
                x: tile.x,
                y: tile.y,
                w: tile.w,
                h: tile.h,
            };
            let surf = on(content, local);
            fill_clipped(canvas, content, surf, tile_color(&entry.path));
            stroke_clipped(canvas, content, surf, win95::DARK_SHADOW, 1);
            if self.selected == Some(idx) {
                stroke_clipped(canvas, content, surf, win95::LIGHT, 2);
            }
            if surf.w >= 28 && surf.h >= 16 {
                win95::draw_text_aa(
                    canvas,
                    surf.x + 3,
                    surf.y + 2,
                    &entry.name,
                    win95::LIGHT,
                    surf,
                );
            }
            if surf.w >= 28 && surf.h >= 30 {
                let size = format_bytes(entry.size);
                win95::draw_text_aa(canvas, surf.x + 3, surf.y + 18, &size, win95::LIGHT, surf);
            }
        }
    }
}

impl App for DiskMap {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let palette = &win95::WIN95_PALETTE;
        let width = content.w;
        let height = content.h;
        win95::paint_button_labeled(
            canvas,
            on(content, ROOT_BTN),
            palette,
            "Root /",
            false,
            false,
            true,
            false,
        );
        win95::paint_button_labeled(
            canvas,
            on(content, RAM_BTN),
            palette,
            "RAM",
            false,
            false,
            true,
            false,
        );
        win95::paint_button_labeled(
            canvas,
            on(content, INITFS_BTN),
            palette,
            "/initfs",
            false,
            false,
            true,
            false,
        );
        let can_up = path::parent(&self.root).is_some();
        win95::paint_button_labeled(
            canvas,
            on(content, UP_BTN),
            palette,
            "Up",
            false,
            false,
            can_up,
            false,
        );
        win95::paint_button_labeled(
            canvas,
            on(content, REFRESH_BTN),
            palette,
            "Refresh",
            false,
            false,
            true,
            false,
        );
        let info = if let Some(err) = &self.error {
            err.clone()
        } else {
            let suffix = if self.truncated { " (truncated)" } else { "" };
            format!(
                "{} - {} entries, {}{}",
                self.root,
                self.visited,
                format_bytes(self.total_bytes),
                suffix
            )
        };
        win95::draw_text_aa(
            canvas,
            content.x + 8,
            content.y + 32,
            &info,
            win95::WINDOW_TEXT,
            content,
        );

        let (area, status) = tile_areas(width, height);
        let tree_surf = on(content, area);
        fill_clipped(canvas, content, tree_surf, win95::FIELD);
        stroke_clipped(canvas, content, tree_surf, win95::SHADOW, 1);
        if let Some(err) = &self.error {
            draw_wrapped(
                canvas,
                tree_surf,
                content.x + area.x + 8,
                content.y + area.y + 10,
                (area.w.saturating_sub(16)) as i32,
                4,
                err,
                win95::WINDOW_TEXT,
            );
        } else if self.entries.is_empty() {
            let msg = format!("{} is empty", self.root);
            draw_wrapped(
                canvas,
                tree_surf,
                content.x + area.x + 8,
                content.y + area.y + 10,
                (area.w.saturating_sub(16)) as i32,
                2,
                &msg,
                win95::DISABLED,
            );
        } else {
            self.paint_tiles(canvas, content);
        }

        let status_surf = on(content, status);
        win95::paint_status_panel(canvas, status_surf);
        let clip = shrink_rect(status_surf, 6, 4);
        if let Some(entry) = self.selected.and_then(|i| self.entries.get(i)) {
            let head = format!(
                "{}  ({}, {})",
                entry.path,
                format_bytes(entry.size),
                if entry.is_dir { "directory" } else { "file" }
            );
            draw_wrapped(
                canvas,
                clip,
                clip.x,
                clip.y,
                clip.w as i32,
                2,
                &head,
                win95::WINDOW_TEXT,
            );
            if entry.is_dir && self.root_depth >= MAX_DEPTH {
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    clip.y + 2 * LINE_H,
                    "Depth limit reached for rescan.",
                    win95::DISABLED,
                    clip,
                );
            } else if entry.is_dir {
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    clip.y + 2 * LINE_H,
                    "Double-click to rescan into this directory.",
                    win95::DISABLED,
                    clip,
                );
            } else {
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    clip.y + 2 * LINE_H,
                    "File entry (read-only size from stat).",
                    win95::DISABLED,
                    clip,
                );
            }
        } else if let Some(err) = &self.error {
            draw_wrapped(
                canvas,
                clip,
                clip.x,
                clip.y,
                clip.w as i32,
                3,
                err,
                win95::WINDOW_TEXT,
            );
        } else {
            let summary = format!(
                "Root: {}  Entries: {}  Total: {}",
                self.root,
                self.visited,
                format_bytes(self.total_bytes)
            );
            win95::draw_text_aa(canvas, clip.x, clip.y, &summary, win95::WINDOW_TEXT, clip);
            win95::draw_text_aa(
                canvas,
                clip.x,
                clip.y + LINE_H,
                "Click a tile for details; double-click a directory to open it.",
                win95::DISABLED,
                clip,
            );
        }
    }

    fn cursor_at(&self, local_x: i32, local_y: i32, env: &AppEnv) -> Option<u32> {
        let (area, _) = tile_areas(env.content.w, env.content.h);
        if in_rect(area, local_x, local_y) {
            Some(CURSOR_SHAPE_CROSSHAIR)
        } else {
            None
        }
    }

    fn pointer_press(
        &mut self,
        local_x: i32,
        local_y: i32,
        button: u8,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if button != 0 {
            return false;
        }
        if in_rect(ROOT_BTN, local_x, local_y) {
            self.set_root(String::from("/"), 0);
            return true;
        }
        if in_rect(RAM_BTN, local_x, local_y) {
            self.set_root(String::from("/ram"), 0);
            return true;
        }
        if in_rect(INITFS_BTN, local_x, local_y) {
            self.set_root(String::from("/initfs"), 0);
            return true;
        }
        if in_rect(UP_BTN, local_x, local_y) {
            if let Some(parent) = path::parent(&self.root) {
                let depth = self.root_depth.saturating_sub(1);
                self.set_root(parent, depth);
                return true;
            }
            return false;
        }
        if in_rect(REFRESH_BTN, local_x, local_y) {
            self.scan();
            return true;
        }
        let width = env.content.w;
        let height = env.content.h;
        match self.find_tile(local_x, local_y, width, height) {
            Some((idx, _tile)) => {
                let now = env.now_ns;
                let double = self.last_click.is_some_and(|(last_idx, last_ns)| {
                    last_idx == idx
                        && ((now == 0 && last_ns == 0) || now.saturating_sub(last_ns) <= DOUBLE_NS)
                });
                if double {
                    if let Some(entry) = self.entries.get(idx) {
                        if entry.is_dir && self.root_depth < MAX_DEPTH {
                            let path = entry.path.clone();
                            let depth = self.root_depth + 1;
                            self.set_root(path, depth);
                            return true;
                        }
                    }
                }
                self.selected = Some(idx);
                self.last_click = Some((idx, now));
                true
            }
            None => {
                if self.selected.is_some() {
                    self.selected = None;
                    return true;
                }
                false
            }
        }
    }
}

fn tile_areas(width: u32, height: u32) -> (Rect, Rect) {
    let status_h = if height >= 280 { 68 } else { 54 };
    let status = Rect {
        x: 6,
        y: (height as i32 - status_h as i32 - 6).max(0),
        w: width.saturating_sub(12),
        h: status_h,
    };
    let top = 54;
    let bottom = (status.y - 8).max(top);
    let area = Rect {
        x: 8,
        y: top,
        w: width.saturating_sub(16),
        h: (bottom - top).max(0) as u32,
    };
    (area, status)
}

fn treemap_inner(area: Rect) -> treemap::Tile {
    treemap::Tile {
        x: area.x + 2,
        y: area.y + 2,
        w: area.w.saturating_sub(4),
        h: area.h.saturating_sub(4),
    }
}

fn tile_color(path: &str) -> u32 {
    let mut hash = 2166136261u32;
    for byte in path.bytes() {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    TILE_PALETTE[(hash as usize) % TILE_PALETTE.len()]
}

fn on(content: Rect, local: Rect) -> Rect {
    Rect {
        x: content.x + local.x,
        y: content.y + local.y,
        w: local.w,
        h: local.h,
    }
}

fn in_rect(r: Rect, x: i32, y: i32) -> bool {
    x >= r.x && y >= r.y && x < r.x + r.w as i32 && y < r.y + r.h as i32
}

fn shrink_rect(r: Rect, dx: u32, dy: u32) -> Rect {
    Rect {
        x: r.x + dx as i32,
        y: r.y + dy as i32,
        w: r.w.saturating_sub(2 * dx),
        h: r.h.saturating_sub(2 * dy),
    }
}

fn fill_clipped(canvas: &mut Canvas, clip: Rect, rect: Rect, color: u32) {
    let x0 = rect.x.max(clip.x).max(0) as i64;
    let y0 = rect.y.max(clip.y).max(0) as i64;
    let x1 = (rect.x as i64 + rect.w as i64)
        .min(clip.x as i64 + clip.w as i64)
        .min(canvas.width() as i64);
    let y1 = (rect.y as i64 + rect.h as i64)
        .min(clip.y as i64 + clip.h as i64)
        .min(canvas.height() as i64);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    for y in y0..y1 {
        canvas.fill_span(x0 as u32, y as u32, (x1 - x0) as u32, color);
    }
}

fn stroke_clipped(canvas: &mut Canvas, clip: Rect, rect: Rect, color: u32, thickness: u32) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let t = thickness.max(1).min(rect.w.min(rect.h));
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: rect.w,
            h: t,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y + rect.h as i32 - t as i32,
            w: rect.w,
            h: t,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: t,
            h: rect.h,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x + rect.w as i32 - t as i32,
            y: rect.y,
            w: t,
            h: rect.h,
        },
        color,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_wrapped(
    canvas: &mut Canvas,
    clip: Rect,
    x: i32,
    y: i32,
    max_w: i32,
    max_lines: usize,
    text: &str,
    color: u32,
) {
    if max_w <= 0 || max_lines == 0 {
        return;
    }
    let line_h = win95::font_line_height() as i32;
    let mut line = String::new();
    let mut cy = y;
    let mut lines = 0usize;
    for ch in text.chars() {
        if ch == '\n' {
            win95::draw_text_aa(canvas, x, cy, &line, color, clip);
            lines += 1;
            if lines >= max_lines {
                return;
            }
            cy += line_h;
            line.clear();
            continue;
        }
        let c = if ch.is_ascii_graphic() || ch == ' ' {
            ch
        } else {
            '?'
        };
        line.push(c);
        if win95::text_width(&line) > max_w as u32 && line.chars().count() > 1 {
            line.pop();
            win95::draw_text_aa(canvas, x, cy, &line, color, clip);
            lines += 1;
            if lines >= max_lines {
                return;
            }
            cy += line_h;
            line.clear();
            line.push(c);
        }
    }
    if !line.is_empty() && lines < max_lines {
        win95::draw_text_aa(canvas, x, cy, &line, color, clip);
    }
}
