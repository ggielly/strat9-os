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
//! Search application: bounded VFS name search, app launcher and calculator.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use super::{meta, App, AppAction, AppEnv, ColumnPress, ColumnState, KeyEvent, WinKind};
use crate::{desktop::Canvas, vfs};
use lucarne_core::{calc, columns, editor::TextEdit, path, selection};
use lucarne_theme::{
    serenity::{Rect, Target as _},
    win95,
};
use vasistas_protocol::{CURSOR_SHAPE_RESIZE_H, CURSOR_SHAPE_TEXT};

const MAX_QUERY: usize = 128;
const MAX_RESULTS: usize = 128;
const MAX_VISITED: usize = 2000;
const MAX_DEPTH: usize = 6;
const MAX_QUICK: usize = 4;
const MAX_HIT_PATH: usize = 1024;
const DOUBLE_CLICK_NS: u64 = 500_000_000;
const PAD: i32 = 8;
const QUERY_H: u32 = 24;
const SEARCH_W: u32 = 64;
const CLEAR_W: u32 = 52;
const GAP: i32 = 6;
const QUICK_ROW_H: u32 = 18;
const HEADER_H: u32 = 20;
const LIST_ROW_H: u32 = 18;
const STATUS_H: u32 = 20;
const SCROLLBAR_W: u32 = 16;
const WHEEL_STEP: usize = 3;
const COLUMN_WEIGHTS: [u32; 2] = [42, 58];

const SKIP_DIRS: &[&str] = &["proc", "dev", "net", "srv", "bus", "thread", "sys"];
const APPS: &[WinKind] = &[
    WinKind::Terminal,
    WinKind::Files,
    WinKind::RecycleBin,
    WinKind::Notepad,
    WinKind::Calculator,
    WinKind::Search,
    WinKind::TaskManager,
    WinKind::Settings,
    WinKind::ImageViewer,
    WinKind::MediaPlayer,
    WinKind::DiskMap,
    WinKind::Shortcuts,
    WinKind::Notifications,
    WinKind::DeviceManager,
    WinKind::EventViewer,
    WinKind::DiskManagement,
    WinKind::ConfigEditor,
    WinKind::Maintenance,
    WinKind::Help,
    WinKind::Widgets,
    WinKind::Resolution,
];

#[derive(Clone)]
enum Quick {
    Calc(String),
    App(WinKind),
}

struct Hit {
    path: String,
    name: String,
    is_dir: bool,
}

struct Layout {
    query: Rect,
    search_btn: Rect,
    clear_btn: Rect,
    quick: Rect,
    quick_rows: usize,
    header_name: Rect,
    header_path: Rect,
    list: Rect,
    scrollbar: Rect,
    hscroll: Option<Rect>,
    status: Rect,
    visible_rows: usize,
}

impl Layout {
    fn quick_row(&self, idx: usize) -> Rect {
        let inner = inset(self.quick, 2, 2);
        Rect {
            x: inner.x,
            y: inner.y + idx as i32 * QUICK_ROW_H as i32,
            w: inner.w,
            h: QUICK_ROW_H,
        }
    }

    fn result_row(&self, slot: usize) -> Rect {
        Rect {
            x: self.list.x,
            y: self.list.y + slot as i32 * LIST_ROW_H as i32,
            w: self.list.w,
            h: LIST_ROW_H,
        }
    }
}

fn layout(content: Rect, quick_rows: usize, cols: &ColumnState) -> Layout {
    let inner_w = content.w.saturating_sub((2 * PAD) as u32);
    let left = content.x + PAD;
    let right = left + inner_w as i32;
    let top = content.y + PAD;
    let clear_w = CLEAR_W.min(inner_w);
    let search_w = SEARCH_W.min(inner_w.saturating_sub(clear_w));
    let clear_x = right - clear_w as i32;
    let search_x = clear_x - GAP - search_w as i32;
    let query_w = (search_x - GAP - left).max(0) as u32;
    let query = Rect {
        x: left,
        y: top,
        w: query_w,
        h: QUERY_H,
    };
    let search_btn = Rect {
        x: search_x,
        y: top,
        w: search_w,
        h: QUERY_H,
    };
    let clear_btn = Rect {
        x: clear_x,
        y: top,
        w: clear_w,
        h: QUERY_H,
    };
    let mut y = top + QUERY_H as i32 + GAP;
    let quick_h = if quick_rows == 0 {
        0
    } else {
        (quick_rows as u32 * QUICK_ROW_H + 4).min(content.h)
    };
    let quick = Rect {
        x: left,
        y,
        w: inner_w,
        h: quick_h,
    };
    if quick_h > 0 {
        y += quick_h as i32 + GAP;
    }
    let status = Rect {
        x: left,
        y: content.y + content.h as i32 - PAD - STATUS_H as i32,
        w: inner_w,
        h: STATUS_H,
    };
    let header_y = y;
    let scroll_w = SCROLLBAR_W.min(inner_w);
    let list_w = inner_w.saturating_sub(scroll_w + 2);
    let mut col_w = [0u32; 2];
    cols.fitted_into(list_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, &mut col_w);
    let content_w = columns::content_width(&col_w);
    let name_w = col_w[0];
    let header_name = Rect {
        x: left,
        y: header_y,
        w: name_w,
        h: HEADER_H,
    };
    let header_path = Rect {
        x: left + name_w as i32,
        y: header_y,
        w: col_w[1],
        h: HEADER_H,
    };
    let list_y = header_y + HEADER_H as i32 + 2;
    let list_bottom = status.y - GAP;
    let full_list_h = (list_bottom - list_y).max(0) as u32;
    let hscroll_on = content_w > list_w && list_w > 0 && full_list_h > LIST_ROW_H;
    let list_h = full_list_h - if hscroll_on { LIST_ROW_H } else { 0 };
    let hscroll = if hscroll_on {
        Some(Rect {
            x: left,
            y: list_y + list_h as i32,
            w: list_w,
            h: LIST_ROW_H,
        })
    } else {
        None
    };
    let scrollbar = Rect {
        x: right - scroll_w as i32,
        y: list_y,
        w: scroll_w,
        h: list_h,
    };
    let list = Rect {
        x: left,
        y: list_y,
        w: list_w,
        h: list_h,
    };
    let visible_rows = (list_h / LIST_ROW_H) as usize;
    Layout {
        query,
        search_btn,
        clear_btn,
        quick,
        quick_rows,
        header_name,
        header_path,
        list,
        scrollbar,
        hscroll,
        status,
        visible_rows,
    }
}

fn point_in(rect: Rect, x: i32, y: i32) -> bool {
    rect.w > 0
        && rect.h > 0
        && x >= rect.x
        && y >= rect.y
        && x < rect.x + rect.w as i32
        && y < rect.y + rect.h as i32
}

fn inset(rect: Rect, dx: u32, dy: u32) -> Rect {
    Rect {
        x: rect.x + dx as i32,
        y: rect.y + dy as i32,
        w: rect.w.saturating_sub(2 * dx),
        h: rect.h.saturating_sub(2 * dy),
    }
}

fn intersect(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.max(b.x) as i64;
    let y0 = a.y.max(b.y) as i64;
    let x1 = (a.x as i64 + a.w as i64).min(b.x as i64 + b.w as i64);
    let y1 = (a.y as i64 + a.h as i64).min(b.y as i64 + b.h as i64);
    if x1 <= x0 || y1 <= y0 {
        return Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
    }
    Rect {
        x: x0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        y: y0.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        w: (x1 - x0).min(u32::MAX as i64) as u32,
        h: (y1 - y0).min(u32::MAX as i64) as u32,
    }
}

fn fill_clipped(canvas: &mut Canvas, rect: Rect, clip: Rect, color: u32) {
    let r = intersect(rect, clip);
    if r.w == 0 || r.h == 0 {
        return;
    }
    let x0 = (r.x as i64).max(0);
    let y0 = (r.y as i64).max(0);
    let x1 = r.x as i64 + r.w as i64;
    let y1 = r.y as i64 + r.h as i64;
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let x0 = x0.min(u32::MAX as i64) as u32;
    let width = (x1 - x0 as i64).min(u32::MAX as i64) as u32;
    let mut y = y0;
    let end = y1.min(u32::MAX as i64);
    while y < end {
        canvas.fill_span(x0, y as u32, width, color);
        y += 1;
    }
}

fn contains_icase(haystack: &str, needle: &str) -> bool {
    let hay = haystack.as_bytes();
    let needle = needle.as_bytes();
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    for start in 0..=hay.len() - needle.len() {
        if hay[start..start + needle.len()]
            .iter()
            .zip(needle)
            .all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn is_skipped_dir(name: &str) -> bool {
    SKIP_DIRS.iter().any(|&skip| name == skip)
}

struct Walk<'a> {
    query: &'a str,
    results: &'a mut Vec<Hit>,
    visited: usize,
    unreadable: usize,
    hit_limit: bool,
    visit_limit: bool,
    depth_limit: bool,
    root_error: Option<vfs::Error>,
}

impl<'a> Walk<'a> {
    fn new(query: &'a str, results: &'a mut Vec<Hit>) -> Self {
        Self {
            query,
            results,
            visited: 0,
            unreadable: 0,
            hit_limit: false,
            visit_limit: false,
            depth_limit: false,
            root_error: None,
        }
    }

    fn walk(&mut self, dir: &str, depth: usize) {
        if depth >= MAX_DEPTH {
            self.depth_limit = true;
            return;
        }
        if self.results.len() >= MAX_RESULTS {
            self.hit_limit = true;
            return;
        }
        if self.visited >= MAX_VISITED {
            self.visit_limit = true;
            return;
        }
        let entries = match vfs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                if depth == 0 {
                    self.root_error = Some(e);
                } else {
                    self.unreadable += 1;
                }
                return;
            }
        };
        for entry in entries {
            if depth == 0 && entry.is_dir && is_skipped_dir(&entry.name) {
                continue;
            }
            if self.visited >= MAX_VISITED {
                self.visit_limit = true;
                break;
            }
            self.visited += 1;
            let child = path::join(dir, &entry.name);
            let path_ok = child.len() <= MAX_HIT_PATH;
            if path_ok && contains_icase(&entry.name, self.query) {
                self.results.push(Hit {
                    path: child.clone(),
                    name: entry.name.clone(),
                    is_dir: entry.is_dir,
                });
                if self.results.len() >= MAX_RESULTS {
                    self.hit_limit = true;
                    break;
                }
            }
            if entry.is_dir && !entry.is_link && path_ok {
                let prewalked = depth == 0 && (entry.name == "ram" || entry.name == "initfs");
                if !prewalked {
                    if depth + 1 < MAX_DEPTH {
                        self.walk(&child, depth + 1);
                        if self.results.len() >= MAX_RESULTS {
                            self.hit_limit = true;
                            break;
                        }
                        if self.visited >= MAX_VISITED {
                            self.visit_limit = true;
                            break;
                        }
                    } else {
                        self.depth_limit = true;
                    }
                }
            }
        }
    }
}

fn draw_row_text(canvas: &mut Canvas, x: i32, row: Rect, text: &str, color: u32) {
    let ty = row.y + ((row.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
    win95::draw_text_aa(canvas, x, ty, text, color, row);
}

struct SearchApp {
    query: TextEdit,
    results: Vec<Hit>,
    quick: Vec<Quick>,
    selected: Option<usize>,
    scroll: usize,
    visited: usize,
    status: String,
    error: String,
    searched: bool,
    query_dirty: bool,
    last_click: Option<(usize, u64)>,
    cols: ColumnState,
}

impl SearchApp {
    fn new_state() -> Self {
        Self {
            query: TextEdit::new(MAX_QUERY, ""),
            results: Vec::new(),
            quick: Vec::new(),
            selected: None,
            scroll: 0,
            visited: 0,
            status: String::from("Search files, apps or a calculation"),
            error: String::new(),
            searched: false,
            query_dirty: false,
            last_click: None,
            cols: ColumnState::with_key("search"),
        }
    }

    fn autofit_width(&self, divider: usize) -> u32 {
        let labels = ["Name", "Path"];
        let mut max_px = win95::text_width(labels.get(divider).copied().unwrap_or(""));
        for hit in self.results.iter().take(1024) {
            let px = match divider {
                0 => 22u32.saturating_add(win95::text_width(&hit.name)),
                1 => 4u32.saturating_add(win95::text_width(&hit.path)),
                _ => 0,
            };
            max_px = max_px.max(px);
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }

    fn clear_all(&mut self) {
        let _ = self.query.set_text("");
        self.results.clear();
        self.quick.clear();
        self.selected = None;
        self.scroll = 0;
        self.visited = 0;
        self.status = String::from("Enter a search term");
        self.error.clear();
        self.searched = false;
        self.query_dirty = false;
        self.last_click = None;
    }

    fn execute_search(&mut self) {
        let query = String::from(self.query.text().trim());
        self.query_dirty = false;
        self.results.clear();
        self.quick.clear();
        self.selected = None;
        self.scroll = 0;
        self.visited = 0;
        self.error.clear();
        self.last_click = None;
        self.searched = true;
        if query.is_empty() {
            self.status = String::from("Enter a search term");
            return;
        }
        if let Ok(v) = calc::eval(&query) {
            self.quick
                .push(Quick::Calc(format!("= {}", calc::format_result(v))));
        }
        for &kind in APPS {
            if self.quick.len() >= MAX_QUICK {
                break;
            }
            if contains_icase(meta(kind).title, &query) {
                self.quick.push(Quick::App(kind));
            }
        }
        let (visited, unreadable, hit_limit, visit_limit, depth_limit, root_error) = {
            let mut walker = Walk::new(&query, &mut self.results);
            for root in ["/ram", "/initfs"] {
                if walker.results.len() >= MAX_RESULTS || walker.visited >= MAX_VISITED {
                    break;
                }
                walker.walk(root, 1);
            }
            if walker.results.len() < MAX_RESULTS && walker.visited < MAX_VISITED {
                walker.walk("/", 0);
            }
            (
                walker.visited,
                walker.unreadable,
                walker.hit_limit,
                walker.visit_limit,
                walker.depth_limit,
                walker.root_error,
            )
        };
        self.visited = visited;
        if let Some(e) = root_error {
            self.error = format!("Search failed: {}", e.name());
        }
        let total = self.quick.len() + self.results.len();
        if total > 0 {
            self.selected = Some(0);
        }
        let mut status = String::new();
        if !self.error.is_empty() {
            status.push_str(&self.error);
            status.push_str(" | ");
        }
        status.push_str(&format!("{} results | {} visited", total, self.visited));
        if unreadable > 0 {
            status.push_str(&format!(" | {} unreadable", unreadable));
        }
        if hit_limit {
            status.push_str(" | result limit 128");
        } else if visit_limit {
            status.push_str(" | entry limit 2000");
        } else if depth_limit {
            status.push_str(" | depth limit 6");
        }
        self.status = status;
    }

    fn result_selection(&self) -> Option<usize> {
        self.selected.and_then(|i| {
            if i >= self.quick.len() {
                Some(i - self.quick.len())
            } else {
                None
            }
        })
    }

    fn paint_scroll(&self, visible: usize) -> usize {
        selection::clamp_scroll(self.scroll, None, visible, self.results.len())
    }

    fn activate_row(&mut self, idx: usize, out: &mut Vec<AppAction>) -> bool {
        if idx < self.quick.len() {
            return match &self.quick[idx] {
                Quick::App(kind) => {
                    out.push(AppAction::OpenApp(*kind));
                    true
                }
                Quick::Calc(_) => false,
            };
        }
        let ri = idx - self.quick.len();
        if let Some(hit) = self.results.get(ri) {
            out.push(AppAction::OpenFile(hit.path.clone()));
            return true;
        }
        false
    }

    fn click_row(&mut self, idx: usize, now_ns: u64, out: &mut Vec<AppAction>) -> bool {
        let is_double = self
            .last_click
            .is_some_and(|(last, at)| last == idx && now_ns.saturating_sub(at) <= DOUBLE_CLICK_NS);
        self.selected = Some(idx);
        if is_double {
            self.last_click = None;
            let _ = self.activate_row(idx, out);
            return true;
        }
        self.last_click = Some((idx, now_ns));
        true
    }

    fn delete_selected(&mut self, visible: usize) -> bool {
        let Some(sel) = self.selected else {
            return false;
        };
        if sel < self.quick.len() {
            return false;
        }
        let ri = sel - self.quick.len();
        if ri >= self.results.len() {
            return false;
        }
        self.results.remove(ri);
        self.last_click = None;
        let total = self.quick.len() + self.results.len();
        if total == 0 {
            self.selected = None;
        } else if sel >= total {
            self.selected = Some(total - 1);
        }
        self.scroll = selection::clamp_scroll(
            self.scroll,
            self.result_selection(),
            visible,
            self.results.len(),
        );
        self.status = format!("{} results | {} visited", total, self.visited);
        true
    }
}

impl App for SearchApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let l = layout(content, self.quick.len(), &self.cols);
        let pal = &win95::WIN95_PALETTE;
        fill_clipped(canvas, l.query, l.query, win95::FIELD);
        win95::paint_bevel(canvas, l.query, false);
        let q_inner = inset(l.query, 4, 2);
        let ty = l.query.y + ((l.query.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
        win95::draw_text_aa(
            canvas,
            q_inner.x,
            ty,
            self.query.text(),
            win95::WINDOW_TEXT,
            q_inner,
        );
        let cursor = self.query.cursor().min(self.query.len());
        let cx = q_inner.x + win95::text_width(&self.query.text()[..cursor]) as i32;
        fill_clipped(
            canvas,
            Rect {
                x: cx,
                y: l.query.y + 3,
                w: 2,
                h: l.query.h.saturating_sub(6),
            },
            q_inner,
            win95::WINDOW_TEXT,
        );
        win95::paint_button_labeled(
            canvas,
            l.search_btn,
            pal,
            "Search",
            false,
            false,
            true,
            false,
        );
        win95::paint_button_labeled(canvas, l.clear_btn, pal, "Clear", false, false, true, false);

        if l.quick_rows > 0 {
            fill_clipped(canvas, l.quick, l.quick, win95::FIELD);
            win95::paint_bevel(canvas, l.quick, false);
            for i in 0..l.quick_rows {
                let row = l.quick_row(i);
                let selected = self.selected == Some(i);
                win95::paint_list_row(canvas, row, selected, selected, true);
                let fg = if selected {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                match &self.quick[i] {
                    Quick::Calc(text) => {
                        win95::paint_icon16(
                            canvas,
                            row.x + 2,
                            row.y + 1,
                            win95::WindowIcon::Calculator,
                        );
                        draw_row_text(canvas, row.x + 22, row, text, fg);
                    }
                    Quick::App(kind) => {
                        win95::paint_icon16(canvas, row.x + 2, row.y + 1, meta(*kind).icon);
                        draw_row_text(canvas, row.x + 22, row, "Open ", fg);
                        let ox = row.x + 22 + win95::text_width("Open ") as i32;
                        draw_row_text(canvas, ox, row, meta(*kind).title, fg);
                    }
                }
            }
        }

        let content_w = l.header_name.w.saturating_add(l.header_path.w);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, l.list.w)) as i32;
        let header = Rect {
            x: l.header_name.x,
            y: l.header_name.y,
            w: l.list.w.min(content_w),
            h: l.header_name.h,
        };
        let header_clip = Rect {
            x: l.header_name.x,
            y: l.header_name.y,
            w: l.list.w,
            h: l.header_name.h,
        };
        win95::paint_header_cell_clipped(
            canvas,
            Rect {
                x: l.header_name.x - scroll_x,
                y: l.header_name.y,
                w: l.header_name.w,
                h: l.header_name.h,
            },
            header_clip,
            "Name",
            false,
        );
        win95::paint_header_cell_clipped(
            canvas,
            Rect {
                x: l.header_path.x - scroll_x,
                y: l.header_path.y,
                w: l.header_path.w,
                h: l.header_path.h,
            },
            header_clip,
            "Path",
            false,
        );
        let div_x = l.header_name.x + l.header_name.w as i32 - scroll_x;
        win95::paint_header_divider(canvas, header, div_x, self.cols.highlighted() == Some(0));

        let visible = l.visible_rows;
        let scroll = self.paint_scroll(visible);
        if visible > 0 && !self.results.is_empty() {
            for slot in 0..visible {
                let ri = scroll + slot;
                let Some(hit) = self.results.get(ri) else {
                    break;
                };
                let row = l.result_row(slot);
                let selected = self.selected == Some(l.quick_rows + ri);
                win95::paint_list_row(canvas, row, selected, selected, true);
                let fg = if selected {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                let icon = if hit.is_dir {
                    win95::WindowIcon::Folder
                } else {
                    match path::extension(&hit.name) {
                        Some(ext) if path::is_image_extension(ext) => win95::WindowIcon::ImageFile,
                        _ => win95::WindowIcon::TextFile,
                    }
                };
                let icon_x = row.x + 2 - scroll_x;
                if icon_x >= l.list.x && icon_x + 16 <= l.list.x + l.list.w as i32 {
                    win95::paint_icon16(canvas, icon_x, row.y + 1, icon);
                }
                let ty = row.y + ((row.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
                let name_cell = Rect {
                    x: l.header_name.x + 22 - scroll_x,
                    y: row.y,
                    w: l.header_name.w.saturating_sub(22),
                    h: row.h,
                };
                let name_clip = intersect(name_cell, l.list);
                if name_clip.w > 0 {
                    win95::draw_text_aa(canvas, name_cell.x, ty, &hit.name, fg, name_clip);
                }
                let path_cell = Rect {
                    x: l.header_path.x - scroll_x,
                    y: row.y,
                    w: l.header_path.w,
                    h: row.h,
                };
                let path_clip = intersect(path_cell, l.list);
                if path_clip.w > 0 {
                    win95::draw_text_aa(canvas, path_cell.x, ty, &hit.path, fg, path_clip);
                }
            }
        }
        if self.cols.highlighted() == Some(0) {
            win95::paint_column_guide(canvas, l.list, div_x, win95::SELECTION);
        }
        if let Some(hs) = l.hscroll {
            win95::paint_scrollbar_h(
                canvas,
                hs,
                pal,
                scroll_x,
                0,
                content_w.min(i32::MAX as u32) as i32,
                l.list.w.min(i32::MAX as u32) as i32,
            );
        }

        win95::paint_scrollbar(
            canvas,
            l.scrollbar,
            pal,
            scroll as i32,
            0,
            self.results.len() as i32,
            visible.max(1) as i32,
        );
        win95::paint_status_panel(canvas, l.status);
        let s_inner = inset(l.status, 4, 2);
        let s_y = l.status.y + ((l.status.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
        let msg = if self.error.is_empty() {
            &self.status
        } else {
            &self.error
        };
        win95::draw_text_aa(canvas, s_inner.x, s_y, msg, win95::WINDOW_TEXT, s_inner);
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
        let l = layout(env.content, self.quick.len(), &self.cols);
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        if point_in(l.search_btn, x, y) {
            self.execute_search();
            return true;
        }
        if point_in(l.clear_btn, x, y) {
            self.clear_all();
            return true;
        }
        let content_w = l.header_name.w.saturating_add(l.header_path.w);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, l.list.w)) as i32;
        let header = Rect {
            x: l.header_name.x,
            y: l.header_name.y,
            w: l.list.w,
            h: l.header_name.h,
        };
        if point_in(header, x, y) || point_in(l.list, x, y) {
            match self.cols.press(
                l.list.w,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                l.header_name.x - scroll_x,
                x,
                env.now_ns,
            ) {
                ColumnPress::None => {}
                ColumnPress::Drag(_) => return true,
                ColumnPress::AutoFit(i) => {
                    let w = self.autofit_width(i);
                    self.cols
                        .set_width(i, w, l.list.w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W);
                    return true;
                }
            }
        }
        if let Some(hs) = l.hscroll {
            if point_in(hs, x, y) {
                return self.cols.hbar_press(hs, x, content_w, l.list.w);
            }
        }
        if point_in(l.quick, x, y) {
            for i in 0..self.quick.len() {
                if point_in(l.quick_row(i), x, y) {
                    return self.click_row(i, env.now_ns, out);
                }
            }
            return false;
        }
        if point_in(l.list, x, y) {
            let scroll = self.paint_scroll(l.visible_rows);
            let slot = ((y - l.list.y) / LIST_ROW_H as i32) as usize;
            if slot < l.visible_rows {
                let ri = scroll + slot;
                if ri < self.results.len() {
                    return self.click_row(self.quick.len() + ri, env.now_ns, out);
                }
            }
            return false;
        }
        if point_in(l.scrollbar, x, y) {
            let visible = l.visible_rows;
            let count = self.results.len();
            if count == 0 || visible == 0 {
                return false;
            }
            let mut scroll = self.paint_scroll(visible);
            let thumb = win95::scrollbar_thumb_rect(
                l.scrollbar,
                scroll as i32,
                0,
                count as i32,
                visible as i32,
            );
            if y < l.scrollbar.y + 16 {
                scroll = scroll.saturating_sub(1);
            } else if y >= l.scrollbar.y + l.scrollbar.h as i32 - 16 {
                scroll = scroll.saturating_add(1);
            } else if y < thumb.y {
                scroll = scroll.saturating_sub(visible);
            } else if y >= thumb.y + thumb.h as i32 {
                scroll = scroll.saturating_add(visible);
            }
            let next = selection::clamp_scroll(scroll, None, visible, count);
            if next != self.scroll {
                self.scroll = next;
                return true;
            }
            return false;
        }
        false
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let l = layout(env.content, self.quick.len(), &self.cols);
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        let content_w = l.header_name.w.saturating_add(l.header_path.w);
        if self.cols.dragging() {
            return self
                .cols
                .motion(l.list.w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, x);
        }
        if self.cols.hbar_dragging() {
            if let Some(hs) = l.hscroll {
                return self.cols.hbar_motion(hs, x, content_w, l.list.w);
            }
            return false;
        }
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, l.list.w)) as i32;
        let header = Rect {
            x: l.header_name.x,
            y: l.header_name.y,
            w: l.list.w,
            h: l.header_name.h,
        };
        self.cols.hover_update(
            l.list.w,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            l.header_name.x - scroll_x,
            x,
            point_in(header, x, y) || point_in(l.list, x, y),
        )
    }

    fn pointer_release(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let ended = self.cols.release();
        if ended {
            self.cols.save_widths();
        }
        ended
    }

    fn cursor_at(&self, local_x: i32, local_y: i32, env: &AppEnv) -> Option<u32> {
        if self.cols.dragging() || self.cols.hbar_dragging() {
            return Some(CURSOR_SHAPE_RESIZE_H);
        }
        let l = layout(env.content, self.quick.len(), &self.cols);
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        if point_in(l.query, x, y) {
            return Some(CURSOR_SHAPE_TEXT);
        }
        let content_w = l.header_name.w.saturating_add(l.header_path.w);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, l.list.w)) as i32;
        let header = Rect {
            x: l.header_name.x,
            y: l.header_name.y,
            w: l.list.w,
            h: l.header_name.h,
        };
        if !(point_in(header, x, y) || point_in(l.list, x, y)) {
            return None;
        }
        let widths = [l.header_name.w, l.header_path.w];
        columns::hit_divider(
            &widths,
            l.header_name.x - scroll_x,
            x,
            columns::COLUMN_GRIP_TOLERANCE,
        )
        .map(|_| CURSOR_SHAPE_RESIZE_H)
    }

    fn pointer_axis(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 {
            return false;
        }
        let l = layout(env.content, self.quick.len(), &self.cols);
        if env.shift {
            let content_w = l.header_name.w.saturating_add(l.header_path.w);
            let dx = if delta > 0 { -32 } else { 32 };
            return self.cols.scroll_by(dx, content_w, l.list.w);
        }
        if self.results.is_empty() || l.visible_rows == 0 {
            return false;
        }
        let current = self.paint_scroll(l.visible_rows);
        let scrolled = if delta > 0 {
            current.saturating_sub(WHEEL_STEP)
        } else {
            current.saturating_add(WHEEL_STEP)
        };
        let next = selection::clamp_scroll(scrolled, None, l.visible_rows, self.results.len());
        if next != self.scroll {
            self.scroll = next;
            true
        } else {
            false
        }
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        let l = layout(env.content, self.quick.len(), &self.cols);
        let visible = l.visible_rows;
        let total = self.quick.len() + self.results.len();
        if key.code == 0x153 {
            return self.delete_selected(visible);
        }
        if key.code == 0x14B || key.code == 0x14D {
            return if key.code == 0x14B {
                self.query.move_left()
            } else {
                self.query.move_right()
            };
        }
        let next_selected = match key.code {
            0x148 => selection::move_selection(self.selected, total, -1),
            0x150 => selection::move_selection(self.selected, total, 1),
            0x147 => {
                if total == 0 {
                    None
                } else {
                    Some(0)
                }
            }
            0x14F => {
                if total == 0 {
                    None
                } else {
                    Some(total - 1)
                }
            }
            0x149 => {
                let page = selection::page_delta(visible) as i32;
                selection::move_selection(self.selected, total, -page)
            }
            0x151 => {
                let page = selection::page_delta(visible) as i32;
                selection::move_selection(self.selected, total, page)
            }
            _ => return false,
        };
        let mut changed = false;
        if next_selected != self.selected {
            self.selected = next_selected;
            changed = true;
        }
        let next_scroll = selection::clamp_scroll(
            self.scroll,
            self.result_selection(),
            visible,
            self.results.len(),
        );
        if next_scroll != self.scroll {
            self.scroll = next_scroll;
            changed = true;
        }
        changed
    }

    fn text(&mut self, text: &str, _env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        let mut changed = false;
        for c in text.chars() {
            if c == '\n' {
                if self.query_dirty || !self.searched || self.selected.is_none() {
                    self.execute_search();
                    changed = true;
                } else if let Some(idx) = self.selected {
                    changed |= self.activate_row(idx, out);
                }
                continue;
            }
            match c {
                '\u{08}' => {
                    if self.query.backspace() {
                        self.query_dirty = true;
                        self.status = String::from("Press Enter or Search");
                        self.error.clear();
                        self.last_click = None;
                        changed = true;
                    }
                }
                c if c >= ' ' && c != '\u{7f}' => {
                    if self.query.insert_char(c) {
                        self.query_dirty = true;
                        self.status = String::from("Press Enter or Search");
                        self.error.clear();
                        self.last_click = None;
                        changed = true;
                    }
                }
                _ => {}
            }
        }
        changed
    }
}

/// Create the Search application state.
pub fn new() -> Box<dyn App> {
    Box::new(SearchApp::new_state())
}
