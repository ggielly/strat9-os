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
//! File explorer application backed by the Strat9 VFS.
//!
//! Navigation, creation and deletion are bounded and honest: listings are
//! capped by the VFS wrapper, writes are restricted to the `/ram` subtree,
//! and every failure is shown in the status line instead of being hidden.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use core::cmp::Ordering;

use super::{App, AppAction, AppEnv, ColumnPress, ColumnState, KeyEvent};
use crate::{desktop::Canvas, vfs};
use lucarne_core::{columns, path, procfs, selection};
use lucarne_theme::{
    serenity::{FrameStyle, Rect as ThemeRect},
    win95::{self, WindowIcon},
};
use vasistas_protocol::CURSOR_SHAPE_RESIZE_H;

const START_PATH: &str = "/";
const FALLBACK_PATH: &str = "/ram";
const WRITABLE_ROOT: &str = "/ram";
const MAX_HISTORY: usize = 64;
const MAX_NAME_ATTEMPTS: u32 = 256;
const DOUBLE_CLICK_NS: u64 = 500_000_000;
const WHEEL_ROWS: usize = 3;

const TOOLBAR_H: i32 = 30;
const ADDRESS_H: i32 = 26;
const STATUS_H: i32 = 22;
const ROW_H: i32 = 20;
const HEADER_H: i32 = 20;
const SCROLLBAR_W: i32 = 16;
const HSCROLL_H: i32 = 16;
const SIDEBAR_COL_W: i32 = 132;
const PLACE_H: i32 = 24;
const GAP: i32 = 4;
const LABELS_MIN_W: i32 = 540;
const SIDEBAR_MIN_W: i32 = 420;

const TOOLBAR_BUTTONS: usize = 9;
const COLUMN_WEIGHTS: [u32; 3] = [2, 1, 1];
const BTN_BACK: usize = 0;
const BTN_FWD: usize = 1;
const BTN_UP: usize = 2;
const BTN_HOME: usize = 3;
const BTN_REFRESH: usize = 4;
const BTN_NEWDIR: usize = 5;
const BTN_NEWFILE: usize = 6;
const BTN_DELETE: usize = 7;
const BTN_OPEN: usize = 8;

const BUTTON_LABELS: [&str; TOOLBAR_BUTTONS] = [
    "Back", "Fwd", "Up", "Home", "Refresh", "NewDir", "NewFile", "Delete", "Open",
];
const BUTTON_ICONS: [WindowIcon; TOOLBAR_BUTTONS] = [
    WindowIcon::Generic,
    WindowIcon::Generic,
    WindowIcon::Folder,
    WindowIcon::Drive,
    WindowIcon::Generic,
    WindowIcon::Folder,
    WindowIcon::TextFile,
    WindowIcon::RecycleBin,
    WindowIcon::FileManager,
];

struct Place {
    label: &'static str,
    path: &'static str,
    icon: WindowIcon,
}

const PLACES: [Place; 5] = [
    Place {
        label: "Root /",
        path: "/",
        icon: WindowIcon::Drive,
    },
    Place {
        label: "RAM /ram",
        path: "/ram",
        icon: WindowIcon::Folder,
    },
    Place {
        label: "Proc /proc",
        path: "/proc",
        icon: WindowIcon::Folder,
    },
    Place {
        label: "Initfs /initfs",
        path: "/initfs",
        icon: WindowIcon::Folder,
    },
    Place {
        label: "Dev /dev",
        path: "/dev",
        icon: WindowIcon::Folder,
    },
];

#[derive(Debug)]
struct Entry {
    name: String,
    is_dir: bool,
    is_link: bool,
    size: u64,
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn make_rect(x: i32, y: i32, w: i32, h: i32) -> ThemeRect {
    ThemeRect {
        x,
        y,
        w: w.max(0) as u32,
        h: h.max(0) as u32,
    }
}

fn offset_rect(origin: ThemeRect, r: ThemeRect) -> ThemeRect {
    ThemeRect {
        x: origin.x.saturating_add(r.x),
        y: origin.y.saturating_add(r.y),
        w: r.w,
        h: r.h,
    }
}

fn intersect(a: ThemeRect, b: ThemeRect) -> ThemeRect {
    let x0 = a.x.max(b.x) as i64;
    let y0 = a.y.max(b.y) as i64;
    let x1 = (a.x as i64 + a.w as i64).min(b.x as i64 + b.w as i64);
    let y1 = (a.y as i64 + a.h as i64).min(b.y as i64 + b.h as i64);
    if x1 <= x0 || y1 <= y0 {
        return make_rect(0, 0, 0, 0);
    }
    ThemeRect {
        x: x0 as i32,
        y: y0 as i32,
        w: (x1 - x0) as u32,
        h: (y1 - y0) as u32,
    }
}
fn inset(r: ThemeRect, dx: u32, dy: u32) -> ThemeRect {
    ThemeRect {
        x: r.x.saturating_add(dx as i32),
        y: r.y.saturating_add(dy as i32),
        w: r.w.saturating_sub(dx.saturating_mul(2)),
        h: r.h.saturating_sub(dy.saturating_mul(2)),
    }
}

fn hit(r: ThemeRect, px: i32, py: i32) -> bool {
    let x = px as i64;
    let y = py as i64;
    x >= r.x as i64 && y >= r.y as i64 && x < r.x as i64 + r.w as i64 && y < r.y as i64 + r.h as i64
}

fn centered_y(r: ThemeRect) -> i32 {
    clamp_i32(r.y as i64 + (r.h as i64 - win95::font_line_height() as i64) / 2)
}

fn cmp_ci(a: &str, b: &str) -> Ordering {
    let mut ai = a.bytes();
    let mut bi = b.bytes();
    loop {
        match (ai.next(), bi.next()) {
            (Some(x), Some(y)) => {
                let lx = x.to_ascii_lowercase();
                let ly = y.to_ascii_lowercase();
                if lx != ly {
                    return lx.cmp(&ly);
                }
            }
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn compare_entries(a: &Entry, b: &Entry) -> Ordering {
    b.is_dir
        .cmp(&a.is_dir)
        .then_with(|| cmp_ci(&a.name, &b.name))
        .then_with(|| a.name.cmp(&b.name))
}

fn read_entries(dir: &str) -> Result<Vec<Entry>, String> {
    let raw = vfs::read_dir(dir).map_err(|e| format!("Cannot read {}: {}", dir, e))?;
    let mut entries = Vec::with_capacity(raw.len());
    for item in raw {
        let full = path::join(dir, &item.name);
        let size = if item.is_dir {
            0
        } else {
            vfs::stat(&full).map(|st| st.st_size).unwrap_or(0)
        };
        entries.push(Entry {
            name: item.name,
            is_dir: item.is_dir,
            is_link: item.is_link,
            size,
        });
    }
    entries.sort_by(compare_entries);
    Ok(entries)
}

fn is_writable_dir(raw: &str) -> bool {
    let p = path::normalize(raw);
    (p == WRITABLE_ROOT || p.starts_with("/ram/")) && !p.starts_with("/ram/.trash")
}

fn is_writable_entry(raw: &str) -> bool {
    let p = path::normalize(raw);
    p.starts_with("/ram/") && !p.starts_with("/ram/.trash")
}

fn push_history(stack: &mut Vec<String>, path: String) {
    if stack.len() >= MAX_HISTORY {
        let _ = stack.remove(0);
    }
    stack.push(path);
}

fn entry_icon(entry: &Entry) -> WindowIcon {
    if entry.is_dir {
        return WindowIcon::Folder;
    }
    if entry.is_link {
        return WindowIcon::Generic;
    }
    match path::extension(&entry.name) {
        Some(ext) if path::is_image_extension(ext) => WindowIcon::ImageFile,
        Some(ext) if path::is_text_extension(ext) => WindowIcon::TextFile,
        _ => WindowIcon::Generic,
    }
}

#[derive(Clone, Copy)]
struct Layout {
    buttons: [ThemeRect; TOOLBAR_BUTTONS],
    icon_mode: bool,
    address: ThemeRect,
    sidebar: Option<ThemeRect>,
    header: ThemeRect,
    list: ThemeRect,
    scrollbar: ThemeRect,
    hscroll: Option<ThemeRect>,
    columns: [ThemeRect; 3],
    status_left: ThemeRect,
    status_right: ThemeRect,
    visible_rows: usize,
}

impl Layout {
    fn compute(content_w: u32, content_h: u32, cols: &ColumnState) -> Self {
        let w = content_w.min(i32::MAX as u32) as i32;
        let h = content_h.min(i32::MAX as u32) as i32;

        let icon_mode = w < LABELS_MIN_W;
        let btn_gap = 2;
        let count = TOOLBAR_BUTTONS as i32;
        let bw = if icon_mode {
            26
        } else {
            ((w - 2 * GAP - (count - 1) * btn_gap) / count).clamp(28, 72)
        };
        let mut buttons = [make_rect(0, 0, 0, 0); TOOLBAR_BUTTONS];
        for (i, button) in buttons.iter_mut().enumerate() {
            let x = GAP + i as i32 * (bw + btn_gap);
            *button = make_rect(x, GAP, bw, 22);
        }

        let address = make_rect(GAP, TOOLBAR_H + GAP, w - 2 * GAP, ADDRESS_H - 2 * GAP);

        let status_y = h - STATUS_H;
        let left_w = 92.min((w - 2 * GAP).max(0));
        let status_left = make_rect(GAP, status_y + 2, left_w, STATUS_H - 4);
        let right_x = status_left.x + left_w + GAP;
        let status_right = make_rect(right_x, status_y + 2, w - GAP - right_x, STATUS_H - 4);

        let body_y = TOOLBAR_H + ADDRESS_H;
        let body_h = (status_y - body_y).max(0);
        let (sidebar, main_x, main_w) = if w >= SIDEBAR_MIN_W {
            let sidebar = make_rect(GAP, body_y, SIDEBAR_COL_W - 2 * GAP, body_h);
            (
                Some(sidebar),
                SIDEBAR_COL_W,
                (w - SIDEBAR_COL_W - GAP).max(0),
            )
        } else {
            (None, 0, w)
        };

        let header = make_rect(main_x, body_y, main_w, HEADER_H.min(body_h));
        let list_y = body_y + HEADER_H;
        let full_list_h = (body_h - HEADER_H).max(0);
        let list_w = (main_w - SCROLLBAR_W).max(0);

        let mut widths = [0u32; 3];
        cols.fitted_into(
            list_w.max(0) as u32,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            &mut widths,
        );
        let content_w: u32 = columns::content_width(&widths);
        let hscroll_on = content_w > list_w.max(0) as u32 && list_w > 0 && full_list_h > HSCROLL_H;
        let list_h = full_list_h - if hscroll_on { HSCROLL_H } else { 0 };
        let list = make_rect(main_x, list_y, list_w, list_h);
        let scrollbar = make_rect(main_x + list_w, list_y, SCROLLBAR_W, list_h);
        let hscroll = if hscroll_on {
            Some(make_rect(main_x, list_y + list_h, list_w, HSCROLL_H))
        } else {
            None
        };
        let name_w = widths[0] as i32;
        let type_w = widths[1] as i32;
        let size_w = widths[2] as i32;
        let columns = [
            make_rect(main_x, list_y, name_w, list_h),
            make_rect(main_x + name_w, list_y, type_w, list_h),
            make_rect(main_x + name_w + type_w, list_y, size_w, list_h),
        ];
        let visible_rows = if list.h > 0 {
            (list.h / ROW_H as u32) as usize
        } else {
            0
        };

        Self {
            buttons,
            icon_mode,
            address,
            sidebar,
            header,
            list,
            scrollbar,
            hscroll,
            columns,
            status_left,
            status_right,
            visible_rows,
        }
    }
}

fn place_rect(sidebar: ThemeRect, index: usize) -> Option<ThemeRect> {
    if index >= PLACES.len() {
        return None;
    }
    let r = make_rect(
        sidebar.x + GAP,
        sidebar.y + GAP + index as i32 * PLACE_H,
        sidebar.w as i32 - 2 * GAP,
        PLACE_H,
    );
    let bottom = sidebar.y as i64 + sidebar.h as i64;
    if r.w == 0 || r.h == 0 || r.y as i64 + r.h as i64 > bottom {
        return None;
    }
    Some(r)
}

struct FilesApp {
    current: String,
    entries: Vec<Entry>,
    selected: Option<usize>,
    scroll: usize,
    back: Vec<String>,
    forward: Vec<String>,
    status: Option<String>,
    pending_refresh: bool,
    last_click: Option<usize>,
    last_click_ns: u64,
    cols: ColumnState,
}

/// Create the Files application state.
pub fn new() -> Box<dyn App> {
    let mut app = FilesApp {
        current: String::from(START_PATH),
        entries: Vec::new(),
        selected: None,
        scroll: 0,
        back: Vec::new(),
        forward: Vec::new(),
        status: None,
        pending_refresh: false,
        last_click: None,
        last_click_ns: 0,
        cols: ColumnState::with_key("files"),
    };
    app.load_initial();
    Box::new(app)
}

impl FilesApp {
    fn load_initial(&mut self) {
        match read_entries(START_PATH) {
            Ok(entries) => {
                self.current = String::from(START_PATH);
                self.entries = entries;
            }
            Err(first) => match read_entries(FALLBACK_PATH) {
                Ok(entries) => {
                    self.current = String::from(FALLBACK_PATH);
                    self.entries = entries;
                }
                Err(second) => {
                    self.current = String::from(START_PATH);
                    self.entries.clear();
                    self.status = Some(format!(
                        "Cannot read /: {}; fallback /ram: {}",
                        first, second
                    ));
                }
            },
        }
    }

    fn apply_entries(
        &mut self,
        entries: Vec<Entry>,
        status: Option<String>,
        select: Option<&str>,
        visible: usize,
    ) {
        self.entries = entries;
        self.selected = select.and_then(|name| self.entries.iter().position(|e| e.name == name));
        self.scroll = selection::clamp_scroll(0, self.selected, visible, self.entries.len());
        self.status = status;
        self.last_click = None;
    }

    fn navigate_to(&mut self, target: &str, env: &AppEnv) -> bool {
        let target = path::normalize(target);
        match read_entries(&target) {
            Ok(entries) => {
                if target != self.current {
                    let old = core::mem::replace(&mut self.current, target);
                    push_history(&mut self.back, old);
                    self.forward.clear();
                }
                let visible =
                    Layout::compute(env.content.w, env.content.h, &self.cols).visible_rows;
                self.apply_entries(entries, None, None, visible);
                true
            }
            Err(err) => {
                self.status = Some(err);
                true
            }
        }
    }

    fn go_back(&mut self, env: &AppEnv) -> bool {
        let Some(target) = self.back.pop() else {
            return false;
        };
        match read_entries(&target) {
            Ok(entries) => {
                let old = core::mem::replace(&mut self.current, target);
                push_history(&mut self.forward, old);
                let visible =
                    Layout::compute(env.content.w, env.content.h, &self.cols).visible_rows;
                self.apply_entries(entries, None, None, visible);
                true
            }
            Err(err) => {
                self.back.push(target);
                self.status = Some(err);
                true
            }
        }
    }

    fn go_forward(&mut self, env: &AppEnv) -> bool {
        let Some(target) = self.forward.pop() else {
            return false;
        };
        match read_entries(&target) {
            Ok(entries) => {
                let old = core::mem::replace(&mut self.current, target);
                push_history(&mut self.back, old);
                let visible =
                    Layout::compute(env.content.w, env.content.h, &self.cols).visible_rows;
                self.apply_entries(entries, None, None, visible);
                true
            }
            Err(err) => {
                self.forward.push(target);
                self.status = Some(err);
                true
            }
        }
    }

    fn go_up(&mut self, env: &AppEnv) -> bool {
        match path::parent(&self.current) {
            Some(parent) => self.navigate_to(&parent, env),
            None => false,
        }
    }

    fn refresh(&mut self, env: &AppEnv) {
        let visible = Layout::compute(env.content.w, env.content.h, &self.cols).visible_rows;
        match read_entries(&self.current) {
            Ok(entries) => {
                let previous = self
                    .selected
                    .and_then(|i| self.entries.get(i))
                    .map(|e| e.name.clone());
                self.entries = entries;
                self.selected =
                    previous.and_then(|name| self.entries.iter().position(|e| e.name == name));
                self.status = None;
                self.last_click = None;
            }
            Err(err) => {
                self.entries.clear();
                self.selected = None;
                self.status = Some(err);
                self.last_click = None;
            }
        }
        self.scroll =
            selection::clamp_scroll(self.scroll, self.selected, visible, self.entries.len());
    }

    fn open_selected(&mut self, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        let Some(index) = self.selected else {
            self.status = Some(String::from("No selection"));
            return true;
        };
        let Some(entry) = self.entries.get(index) else {
            self.status = Some(String::from("No selection"));
            return true;
        };
        let is_dir = entry.is_dir;
        let full = path::join(&self.current, &entry.name);
        if is_dir {
            self.navigate_to(&full, env)
        } else {
            out.push(AppAction::OpenFile(full));
            true
        }
    }

    fn delete_selected(&mut self, out: &mut Vec<AppAction>) -> bool {
        let Some(index) = self.selected else {
            self.status = Some(String::from("No selection"));
            return true;
        };
        let Some(entry) = self.entries.get(index) else {
            self.status = Some(String::from("No selection"));
            return true;
        };
        let full = path::join(&self.current, &entry.name);
        if !is_writable_entry(&full) {
            self.status = Some(String::from("Read-only path"));
            return true;
        }
        self.pending_refresh = true;
        out.push(AppAction::TrashPath(full));
        true
    }

    fn create_entry(&mut self, is_dir: bool, env: &AppEnv) -> bool {
        if !is_writable_dir(&self.current) {
            self.status = Some(String::from("Read-only path"));
            return true;
        }
        let mut created: Option<String> = None;
        for attempt in 0..MAX_NAME_ATTEMPTS {
            let name = if is_dir {
                if attempt == 0 {
                    String::from("NewFolder")
                } else {
                    format!("NewFolder{}", attempt + 1)
                }
            } else if attempt == 0 {
                String::from("NewFile.txt")
            } else {
                format!("NewFile{}.txt", attempt + 1)
            };
            let full = path::join(&self.current, &name);
            if vfs::exists(&full) {
                continue;
            }
            let result = if is_dir {
                vfs::mkdir(&full, vfs::default_dir_mode())
            } else {
                vfs::write_file(&full, &[])
            };
            match result {
                Ok(()) => {
                    created = Some(name);
                    break;
                }
                Err(err) => {
                    let what = if is_dir { "folder" } else { "file" };
                    self.status = Some(format!("Cannot create {}: {}", what, err));
                    return true;
                }
            }
        }
        let Some(name) = created else {
            self.status = Some(String::from("No free name for new item"));
            return true;
        };
        let visible = Layout::compute(env.content.w, env.content.h, &self.cols).visible_rows;
        let status = Some(format!("Created {}", name));
        match read_entries(&self.current) {
            Ok(entries) => {
                self.apply_entries(entries, status, Some(&name), visible);
            }
            Err(err) => {
                self.entries.clear();
                self.selected = None;
                self.scroll = 0;
                self.status = Some(err);
                self.last_click = None;
            }
        }
        true
    }

    fn press_toolbar(&mut self, index: usize, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        match index {
            BTN_BACK => self.go_back(env),
            BTN_FWD => self.go_forward(env),
            BTN_UP => self.go_up(env),
            BTN_HOME => self.navigate_to(START_PATH, env),
            BTN_REFRESH => {
                self.refresh(env);
                true
            }
            BTN_NEWDIR => self.create_entry(true, env),
            BTN_NEWFILE => self.create_entry(false, env),
            BTN_DELETE => self.delete_selected(out),
            BTN_OPEN => self.open_selected(env, out),
            _ => false,
        }
    }

    fn set_selection_next(&mut self, next: Option<usize>, visible: usize) -> bool {
        let count = self.entries.len();
        let old_selected = self.selected;
        let old_scroll = self.scroll;
        self.selected = next.filter(|&i| i < count);
        self.scroll = selection::clamp_scroll(self.scroll, self.selected, visible, count);
        let changed = old_selected != self.selected || old_scroll != self.scroll;
        if changed {
            self.last_click = None;
        }
        changed
    }

    fn move_selection(&mut self, delta: i32, visible: usize) -> bool {
        let count = self.entries.len();
        let next = selection::move_selection(self.selected, count, delta);
        self.set_selection_next(next, visible)
    }

    fn select_index(&mut self, index: usize, visible: usize) -> bool {
        let count = self.entries.len();
        if count == 0 {
            return false;
        }
        self.set_selection_next(Some(index.min(count - 1)), visible)
    }

    fn press_scrollbar(&mut self, layout: &Layout, local_y: i32) -> bool {
        let count = self.entries.len();
        let visible = layout.visible_rows;
        if count == 0 || visible == 0 {
            return false;
        }
        let track = layout.scrollbar;
        let scroll = selection::clamp_scroll(self.scroll, None, visible, count);
        let thumb = win95::scrollbar_thumb_rect(
            track,
            clamp_i32(scroll as i64),
            0,
            clamp_i32(count as i64),
            clamp_i32(visible as i64),
        );
        let target = if local_y < thumb.y {
            if local_y < track.y + 16 {
                scroll.saturating_sub(1)
            } else {
                scroll.saturating_sub(visible)
            }
        } else if local_y >= thumb.y + thumb.h as i32 {
            if local_y >= track.y + track.h as i32 - 16 {
                scroll.saturating_add(1)
            } else {
                scroll.saturating_add(visible)
            }
        } else {
            scroll
        };
        let clamped = selection::clamp_scroll(target, None, visible, count);
        if clamped != self.scroll {
            self.scroll = clamped;
            true
        } else {
            false
        }
    }

    fn paint_row(
        &self,
        canvas: &mut Canvas,
        content: ThemeRect,
        layout: &Layout,
        row_local: ThemeRect,
        entry: &Entry,
        index: usize,
        scroll_x: i32,
    ) {
        let row = offset_rect(content, row_local);
        let selected = self.selected == Some(index);
        win95::paint_list_row(canvas, row, selected, selected, true);
        let viewport = offset_rect(content, layout.list);
        let clip_to_view = |r: ThemeRect| intersect(r, viewport);
        let icon_x = row.x + 4 - scroll_x;
        if icon_x >= viewport.x && icon_x + 16 <= viewport.x + viewport.w as i32 {
            win95::paint_icon16(
                canvas,
                icon_x,
                row.y + (row.h as i32 - 16) / 2,
                entry_icon(entry),
            );
        }
        let color = if selected {
            win95::SELECTION_TEXT
        } else {
            win95::WINDOW_TEXT
        };
        let ty = centered_y(row);

        let name_col = layout.columns[0];
        if name_col.w > 24 {
            let cell_surf = offset_rect(
                content,
                make_rect(
                    name_col.x + 24 - scroll_x,
                    row_local.y,
                    name_col.w as i32 - 24,
                    ROW_H,
                ),
            );
            let clip = clip_to_view(cell_surf);
            if clip.w > 0 {
                win95::draw_text_aa(canvas, cell_surf.x, ty, &entry.name, color, clip);
            }
        }

        let type_col = layout.columns[1];
        if type_col.w > 4 {
            let cell_surf = offset_rect(
                content,
                make_rect(
                    type_col.x + 4 - scroll_x,
                    row_local.y,
                    type_col.w as i32 - 4,
                    ROW_H,
                ),
            );
            let clip = clip_to_view(cell_surf);
            let label = if entry.is_link {
                "Link"
            } else if entry.is_dir {
                "Folder"
            } else {
                "File"
            };
            if clip.w > 0 {
                win95::draw_text_aa(canvas, cell_surf.x, ty, label, color, clip);
            }
        }

        let size_col = layout.columns[2];
        if size_col.w > 8 {
            let text = procfs::format_bytes(entry.size);
            let cell_surf = offset_rect(
                content,
                make_rect(
                    size_col.x + 2 - scroll_x,
                    row_local.y,
                    size_col.w as i32 - 4,
                    ROW_H,
                ),
            );
            let clip = clip_to_view(cell_surf);
            if clip.w > 0 {
                let tw = win95::text_width(&text) as i64;
                let x = (clip.x as i64 + clip.w as i64 - 2 - tw).max(clip.x as i64);
                win95::draw_text_aa(canvas, clamp_i32(x), ty, &text, color, clip);
            }
        }
    }

    fn paint_status(&self, canvas: &mut Canvas, content: ThemeRect, layout: &Layout) {
        let left = offset_rect(content, layout.status_left);
        if left.w > 0 && left.h > 0 {
            win95::paint_status_panel(canvas, left);
            let clip = inset(left, 4, 1);
            if clip.w > 0 && clip.h > 0 {
                let count = self.entries.len();
                let text = format!("{} item{}", count, if count == 1 { "" } else { "s" });
                let ty = centered_y(left);
                win95::draw_text_aa(canvas, clip.x, ty, &text, win95::WINDOW_TEXT, clip);
            }
        }
        let right = offset_rect(content, layout.status_right);
        if right.w > 8 && right.h > 0 {
            win95::paint_status_panel(canvas, right);
            let clip = inset(right, 4, 1);
            if clip.w > 0 && clip.h > 0 {
                let ty = centered_y(right);
                if let Some(message) = self.status.as_deref() {
                    win95::draw_text_aa(canvas, clip.x, ty, message, win95::WINDOW_TEXT, clip);
                } else if let Some(entry) = self.selected.and_then(|i| self.entries.get(i)) {
                    let detail = format!(
                        "Selected: {} ({})",
                        entry.name,
                        procfs::format_bytes(entry.size)
                    );
                    win95::draw_text_aa(canvas, clip.x, ty, &detail, win95::WINDOW_TEXT, clip);
                }
            }
        }
    }
}

fn paint_empty(
    canvas: &mut Canvas,
    content: ThemeRect,
    list_local: ThemeRect,
    status: Option<&str>,
) {
    let list = offset_rect(content, list_local);
    if list.w < 48 || list.h < 48 {
        return;
    }
    let cx = list.x + (list.w as i32 - 32) / 2;
    let icon_y = list.y + (list.h as i32 / 2) - 30;
    if icon_y >= list.y {
        win95::paint_icon32(canvas, cx, icon_y, WindowIcon::Folder);
    }
    let msg = status.unwrap_or("This folder is empty");
    let color = if status.is_some() {
        win95::WINDOW_TEXT
    } else {
        win95::DISABLED
    };
    let max_w = list.w.saturating_sub(8) as i32;
    let tw = win95::text_width(msg) as i32;
    let tx = if tw <= max_w {
        list.x + (list.w as i32 - tw) / 2
    } else {
        list.x + 4
    };
    let ty = clamp_i32(list.y as i64 + list.h as i64 / 2 + 8);
    let clip = inset(list, 4, 0);
    if clip.w > 0 {
        win95::draw_text_aa(canvas, tx, ty, msg, color, clip);
    }
}

impl FilesApp {
    fn layout_widths(layout: &Layout) -> [u32; 3] {
        [
            layout.columns[0].w,
            layout.columns[1].w,
            layout.columns[2].w,
        ]
    }

    fn effective_scroll(&self, layout: &Layout) -> i32 {
        let widths = Self::layout_widths(layout);
        let content_w = columns::content_width(&widths);
        let max = columns::max_scroll_content(content_w, layout.list.w as u32);
        self.cols.scroll_x().min(max) as i32
    }

    fn autofit_width(&self, divider: usize) -> u32 {
        let labels = ["Name", "Type", "Size"];
        let mut max_px = win95::text_width(labels.get(divider).copied().unwrap_or(""));
        for entry in self.entries.iter().take(1024) {
            let px = match divider {
                0 => 24u32.saturating_add(win95::text_width(&entry.name)),
                1 => {
                    let label = if entry.is_link {
                        "Link"
                    } else if entry.is_dir {
                        "Folder"
                    } else {
                        "File"
                    };
                    4u32.saturating_add(win95::text_width(label))
                }
                2 => 4u32.saturating_add(win95::text_width(&procfs::format_bytes(entry.size))),
                _ => 0,
            };
            max_px = max_px.max(px);
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }
}

impl App for FilesApp {
    fn paint(&self, canvas: &mut Canvas, content: ThemeRect, _env: &AppEnv) {
        let layout = Layout::compute(content.w, content.h, &self.cols);
        let pal = &win95::WIN95_PALETTE;

        for (i, button) in layout.buttons.iter().enumerate() {
            let r = offset_rect(content, *button);
            let enabled = match i {
                BTN_BACK => !self.back.is_empty(),
                BTN_FWD => !self.forward.is_empty(),
                BTN_UP => path::parent(&self.current).is_some(),
                BTN_OPEN => self.selected.is_some(),
                _ => true,
            };
            if layout.icon_mode {
                win95::paint_toolbar_button(canvas, r, pal, BUTTON_ICONS[i], false, false, enabled);
            } else {
                win95::paint_button_labeled(
                    canvas,
                    r,
                    pal,
                    BUTTON_LABELS[i],
                    false,
                    false,
                    enabled,
                    false,
                );
            }
        }

        let address = offset_rect(content, layout.address);
        if address.w > 0 && address.h > 0 {
            win95::paint_list_row(canvas, address, false, false, true);
            win95::paint_frame(canvas, address, pal, FrameStyle::SunkenBox);
            let inner = inset(address, 5, 1);
            if inner.w > 0 && inner.h > 0 {
                let ty = centered_y(inner);
                win95::draw_text_aa(
                    canvas,
                    inner.x,
                    ty,
                    &self.current,
                    win95::WINDOW_TEXT,
                    inner,
                );
            }
        }

        if let Some(sidebar) = layout.sidebar {
            let sb = offset_rect(content, sidebar);
            if sb.w > 0 && sb.h > 0 {
                win95::paint_list_row(canvas, sb, false, false, true);
                win95::paint_frame(canvas, sb, pal, FrameStyle::SunkenBox);
                for (i, place) in PLACES.iter().enumerate() {
                    let Some(place_local) = place_rect(sidebar, i) else {
                        continue;
                    };
                    let pr = offset_rect(content, place_local);
                    let selected = self.current == place.path;
                    win95::paint_list_row(canvas, pr, selected, false, true);
                    if pr.h >= 16 {
                        win95::paint_icon16(
                            canvas,
                            pr.x + 4,
                            pr.y + (pr.h as i32 - 16) / 2,
                            place.icon,
                        );
                    }
                    if pr.w > 24 {
                        let clip = make_rect(pr.x + 24, pr.y, pr.w as i32 - 24, pr.h as i32);
                        let color = if selected {
                            win95::SELECTION_TEXT
                        } else {
                            win95::WINDOW_TEXT
                        };
                        let ty = centered_y(pr);
                        win95::draw_text_aa(canvas, clip.x, ty, place.label, color, clip);
                    }
                }
            }
        }

        let scroll_x = self.effective_scroll(&layout);
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        let viewport_w = layout.list.w;
        let header = offset_rect(content, layout.header);
        let header_clip = offset_rect(
            content,
            make_rect(
                layout.header.x,
                layout.header.y,
                viewport_w as i32,
                layout.header.h as i32,
            ),
        );
        if header_clip.w > 0 && header_clip.h > 0 {
            let labels = ["Name", "Type", "Size"];
            for (i, label) in labels.iter().enumerate() {
                let col = layout.columns[i];
                let cell_local = make_rect(
                    col.x - scroll_x,
                    layout.header.y,
                    col.w as i32,
                    layout.header.h as i32,
                );
                let cell = offset_rect(content, cell_local);
                win95::paint_header_cell_clipped(canvas, cell, header_clip, label, i == 2);
            }
            if layout.header.w > content_w {
                let extra_local = make_rect(
                    layout.header.x + content_w as i32 - scroll_x,
                    layout.header.y,
                    layout.header.w as i32 - content_w as i32,
                    layout.header.h as i32,
                );
                let extra = offset_rect(content, extra_local);
                win95::paint_header_cell_clipped(canvas, extra, header_clip, "", false);
            }
            let mut div_x = header.x as i64;
            for i in 0..layout.columns.len() - 1 {
                div_x += layout.columns[i].w as i64;
                win95::paint_header_divider(
                    canvas,
                    header_clip,
                    div_x as i32 - scroll_x,
                    self.cols.highlighted() == Some(i),
                );
            }
        }

        let list = offset_rect(content, layout.list);
        if list.w > 0 && list.h > 0 {
            win95::paint_list_row(canvas, list, false, false, true);
            if self.entries.is_empty() {
                paint_empty(canvas, content, layout.list, self.status.as_deref());
            } else {
                let count = self.entries.len();
                let scroll = selection::clamp_scroll(self.scroll, None, layout.visible_rows, count);
                let end = (scroll + layout.visible_rows).min(count);
                for index in scroll..end {
                    if let Some(entry) = self.entries.get(index) {
                        let row_local = make_rect(
                            layout.list.x,
                            layout.list.y + (index - scroll) as i32 * ROW_H,
                            layout.list.w as i32,
                            ROW_H,
                        );
                        self.paint_row(canvas, content, &layout, row_local, entry, index, scroll_x);
                    }
                }
            }
            if let Some(i) = self.cols.highlighted() {
                let mut edge = header.x as i64;
                for w in layout.columns.iter().take(i + 1) {
                    edge += w.w as i64;
                }
                win95::paint_column_guide(
                    canvas,
                    list,
                    clamp_i32(edge) - scroll_x,
                    win95::SELECTION,
                );
            }
        }

        if let Some(hs) = layout.hscroll {
            let track = offset_rect(content, hs);
            win95::paint_scrollbar_h(
                canvas,
                track,
                pal,
                scroll_x,
                0,
                clamp_i32(content_w as i64),
                clamp_i32(viewport_w as i64),
            );
        }

        let sb = offset_rect(content, layout.scrollbar);
        if sb.w > 0 && sb.h > 0 {
            let count = self.entries.len();
            let scroll = selection::clamp_scroll(self.scroll, None, layout.visible_rows, count);
            win95::paint_scrollbar(
                canvas,
                sb,
                pal,
                clamp_i32(scroll as i64),
                0,
                clamp_i32(count as i64),
                clamp_i32(layout.visible_rows.max(1) as i64),
            );
        }

        self.paint_status(canvas, content, &layout);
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        let scroll_x = self.effective_scroll(&layout);
        if hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y) {
            match self.cols.press(
                layout.list.w as u32,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                layout.header.x - scroll_x,
                local_x,
                env.now_ns,
            ) {
                ColumnPress::None => {}
                ColumnPress::Drag(_) => {
                    self.last_click = None;
                    return true;
                }
                ColumnPress::AutoFit(i) => {
                    if i < 3 {
                        let w = self.autofit_width(i);
                        self.cols.set_width(
                            i,
                            w,
                            layout.list.w as u32,
                            &COLUMN_WEIGHTS,
                            columns::MIN_COLUMN_W,
                        );
                    }
                    self.last_click = None;
                    return true;
                }
            }
        }
        for (i, button_rect) in layout.buttons.iter().enumerate() {
            if hit(*button_rect, local_x, local_y) {
                self.last_click = None;
                return self.press_toolbar(i, env, out);
            }
        }
        if let Some(sidebar) = layout.sidebar {
            for (i, place) in PLACES.iter().enumerate() {
                let Some(pr) = place_rect(sidebar, i) else {
                    continue;
                };
                if hit(pr, local_x, local_y) {
                    self.last_click = None;
                    return self.navigate_to(place.path, env);
                }
            }
        }
        if let Some(hs) = layout.hscroll {
            if hit(hs, local_x, local_y) {
                return self
                    .cols
                    .hbar_press(hs, local_x, content_w, layout.list.w as u32);
            }
        }
        if hit(layout.list, local_x, local_y) {
            let count = self.entries.len();
            let visible = layout.visible_rows;
            let scroll = selection::clamp_scroll(self.scroll, None, visible, count);
            if scroll != self.scroll {
                self.scroll = scroll;
            }
            let row = scroll + ((local_y - layout.list.y) / ROW_H) as usize;
            if row < count && row < scroll + visible {
                let now = env.now_ns;
                let is_double = self.last_click == Some(row)
                    && now.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS;
                let prev = self.selected;
                self.selected = Some(row);
                self.scroll = selection::clamp_scroll(self.scroll, self.selected, visible, count);
                self.last_click = Some(row);
                self.last_click_ns = now;
                if is_double {
                    self.last_click = None;
                    self.open_selected(env, out);
                    return true;
                }
                return prev != self.selected;
            }
            if self.selected.is_some() {
                self.selected = None;
                self.last_click = None;
                return true;
            }
            return false;
        }
        if hit(layout.scrollbar, local_x, local_y) {
            return self.press_scrollbar(&layout, local_y);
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if self.cols.dragging() {
            return self.cols.motion(
                layout.list.w as u32,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                local_x,
            );
        }
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        if self.cols.hbar_dragging() {
            if let Some(hs) = layout.hscroll {
                return self
                    .cols
                    .hbar_motion(hs, local_x, content_w, layout.list.w as u32);
            }
            return false;
        }
        let scroll_x = self.effective_scroll(&layout);
        let over_table = hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y);
        self.cols.hover_update(
            layout.list.w as u32,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            layout.header.x - scroll_x,
            local_x,
            over_table,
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if !(hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y)) {
            return None;
        }
        let widths = Self::layout_widths(&layout);
        let scroll_x = self.effective_scroll(&layout);
        columns::hit_divider(
            &widths,
            layout.header.x - scroll_x,
            local_x,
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if env.shift {
            let widths = Self::layout_widths(&layout);
            let content_w = columns::content_width(&widths);
            let dx = if delta > 0 { -32 } else { 32 };
            return self.cols.scroll_by(dx, content_w, layout.list.w as u32);
        }
        let count = self.entries.len();
        let visible = layout.visible_rows;
        if count == 0 || visible == 0 {
            return false;
        }
        let target = if delta < 0 {
            self.scroll.saturating_add(WHEEL_ROWS)
        } else {
            self.scroll.saturating_sub(WHEEL_ROWS)
        };
        let clamped = selection::clamp_scroll(target, None, visible, count);
        if clamped != self.scroll {
            self.scroll = clamped;
            true
        } else {
            false
        }
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let visible = layout.visible_rows;
        match key.code {
            0x148 => self.move_selection(-1, visible),
            0x150 => self.move_selection(1, visible),
            0x147 => self.select_index(0, visible),
            0x14F => {
                let count = self.entries.len();
                if count == 0 {
                    false
                } else {
                    self.select_index(count - 1, visible)
                }
            }
            0x149 => {
                let delta = selection::page_delta(visible) as i32;
                self.move_selection(-delta, visible)
            }
            0x151 => {
                let delta = selection::page_delta(visible) as i32;
                self.move_selection(delta, visible)
            }
            0x1C => self.open_selected(env, out),
            0x0E | 0x14B => self.go_up(env),
            0x153 => self.delete_selected(out),
            0x14D => self.open_selected(env, out),
            _ => false,
        }
    }

    fn tick(&mut self, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let mut changed = false;
        if self.pending_refresh {
            self.pending_refresh = false;
            self.refresh(env);
            changed = true;
        }
        if self.selected.is_some_and(|i| i >= self.entries.len()) {
            self.selected = None;
            changed = true;
        }
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let visible = layout.visible_rows;
        let clamped =
            selection::clamp_scroll(self.scroll, self.selected, visible, self.entries.len());
        if clamped != self.scroll {
            self.scroll = clamped;
            changed = true;
        }
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        if self.cols.clamp_scroll(content_w, layout.list.w as u32) {
            changed = true;
        }
        changed
    }

    fn open_path(&mut self, path_str: &str, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let norm = path::normalize(path_str);
        if vfs::is_dir(&norm) {
            self.navigate_to(&norm, env);
            true
        } else {
            false
        }
    }
}
