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
//! Configuration Editor: registry-style tree adapted to in-memory shell
//! options and read-only /proc snapshots.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::{
    procfs::{format_bytes, parse_meminfo, MemInfo},
    selection::{clamp_scroll, move_selection, page_delta},
};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};

use super::{App, AppAction, AppEnv, ConfigChange, KeyEvent};
use crate::{desktop::Canvas, vfs};

const CATEGORIES: [&str; 4] = ["Shell", "Display", "System", "Limits / About"];
const VERSION_CAP: usize = 512;
const MEMINFO_CAP: usize = 2048;
const ROW_H: u32 = 20;
const SCROLL_W: u32 = 14;

/// Create the Configuration Editor application state.
pub fn new() -> Box<dyn App> {
    let sys = load_system();
    Box::new(ConfigApp {
        selected_cat: Some(0),
        prop_selected: Some(0),
        tree_scroll: 0,
        prop_scroll: 0,
        focus_props: false,
        version: sys.0,
        version_err: sys.1,
        mem: sys.2,
        mem_err: sys.3,
    })
}

struct ConfigApp {
    selected_cat: Option<usize>,
    prop_selected: Option<usize>,
    tree_scroll: usize,
    prop_scroll: usize,
    focus_props: bool,
    version: Option<String>,
    version_err: Option<String>,
    mem: Option<MemInfo>,
    mem_err: Option<String>,
}

struct Layout {
    refresh: Rect,
    info: Rect,
    tree: Rect,
    props: Rect,
    details: Rect,
    note: Rect,
}

fn hit(r: Rect, x: i32, y: i32) -> bool {
    let (x, y) = (x as i64, y as i64);
    x >= r.x as i64 && y >= r.y as i64 && x < r.x as i64 + r.w as i64 && y < r.y as i64 + r.h as i64
}

fn make_rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect { x, y, w, h }
}

fn layout(content: Rect) -> Layout {
    let pad = 6u32;
    let left = content.x + pad as i32;
    let width = content.w.saturating_sub(pad * 2);
    let refresh = make_rect(left, content.y + 5, 72, 22);
    let info = make_rect(left + 78, content.y + 5, width.saturating_sub(78), 22);
    let note_y = content.y + content.h as i32 - 4 - 16;
    let note = make_rect(left, note_y, width, 16);
    let main_y = content.y + 5 + 22 + 5;
    let main_h = (note_y - 3 - main_y).max(0) as u32;
    let gap = 6u32;
    let left_w = (width * 34 / 100)
        .clamp(84, 150)
        .min(width.saturating_sub(gap));
    let tree = make_rect(left, main_y, left_w, main_h);
    let right_x = left + left_w as i32 + gap as i32;
    let right_w = width.saturating_sub(left_w + gap);
    let prop_h = main_h * 56 / 100;
    let props = make_rect(right_x, main_y, right_w, prop_h);
    let details = make_rect(
        right_x,
        main_y + prop_h as i32 + 4,
        right_w,
        main_h.saturating_sub(prop_h + 4),
    );
    Layout {
        refresh,
        info,
        tree,
        props,
        details,
        note,
    }
}

fn prop_count(cat: usize) -> usize {
    match cat {
        0 => 3,
        1 => 3,
        2 => 4,
        _ => 4,
    }
}

fn prop_name(cat: usize, idx: usize) -> &'static str {
    match (cat, idx) {
        (0, 0) => "show_desktop_icons",
        (0, 1) => "clock_24h",
        (0, 2) => "toasts",
        (1, 0) => "output width",
        (1, 1) => "output height",
        (1, 2) => "surface model",
        (2, 0) => "kernel version",
        (2, 1) => "memory total",
        (2, 2) => "memory free",
        (2, 3) => "memory available",
        (3, 0) => "registry",
        (3, 1) => "values",
        (3, 2) => "persistence",
        (3, 3) => "scope",
        _ => "",
    }
}

fn shell_change(idx: usize) -> Option<ConfigChange> {
    match idx {
        0 => Some(ConfigChange::ToggleDesktopIcons),
        1 => Some(ConfigChange::ToggleClock24h),
        2 => Some(ConfigChange::ToggleToasts),
        _ => None,
    }
}

fn read_text(path: &str, cap: usize) -> Result<String, String> {
    match vfs::read_file(path, cap) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) => Err(format!("{:?}", e)),
    }
}

fn load_system() -> (
    Option<String>,
    Option<String>,
    Option<MemInfo>,
    Option<String>,
) {
    let (version, version_err) = match read_text("/proc/version", VERSION_CAP) {
        Ok(raw) => {
            let line = raw.lines().next().unwrap_or("").trim();
            if line.is_empty() {
                (None, Some(String::from("empty /proc/version")))
            } else {
                let mut s = String::from(line);
                if s.chars().count() > 200 {
                    s = s.chars().take(200).collect();
                }
                (Some(s), None)
            }
        }
        Err(e) => (None, Some(e)),
    };
    let (mem, mem_err) = match read_text("/proc/meminfo", MEMINFO_CAP) {
        Ok(raw) => match parse_meminfo(&raw) {
            Some(info) => (Some(info), None),
            None => (None, Some(String::from("unparsable /proc/meminfo"))),
        },
        Err(e) => (None, Some(e)),
    };
    (version, version_err, mem, mem_err)
}

fn wrap_text(text: &str, max_w: u32, max_lines: usize) -> Vec<String> {
    let max_w = max_w.max(12);
    let mut out = Vec::new();
    for para in text.split('\n') {
        if out.len() >= max_lines {
            break;
        }
        if para.trim().is_empty() {
            if out.len() < max_lines {
                out.push(String::new());
            }
            continue;
        }
        let mut line = String::new();
        for word in para.split_whitespace() {
            if out.len() >= max_lines {
                break;
            }
            if !line.is_empty()
                && win95::text_width(&line).saturating_add(win95::text_width(word)) + 5 > max_w
            {
                out.push(line);
                line = String::new();
                if out.len() >= max_lines {
                    break;
                }
            }
            if win95::text_width(word) > max_w {
                for ch in word.chars() {
                    if out.len() >= max_lines {
                        break;
                    }
                    let mut trial = line.clone();
                    trial.push(ch);
                    if !line.is_empty() && win95::text_width(&trial) > max_w {
                        out.push(line);
                        line = String::new();
                    }
                    line.push(ch);
                }
            } else {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(word);
            }
        }
        if !line.is_empty() && out.len() < max_lines {
            out.push(line);
        }
    }
    out
}

impl ConfigApp {
    fn cat(&self) -> usize {
        self.selected_cat.unwrap_or(0).min(CATEGORIES.len() - 1)
    }

    fn prop(&self) -> usize {
        let n = prop_count(self.cat());
        self.prop_selected.unwrap_or(0).min(n.saturating_sub(1))
    }

    fn value_text(&self, cat: usize, idx: usize, env: &AppEnv) -> String {
        match (cat, idx) {
            (0, 0) => String::from(if env.config.show_desktop_icons {
                "true"
            } else {
                "false"
            }),
            (0, 1) => String::from(if env.config.clock_24h {
                "true"
            } else {
                "false"
            }),
            (0, 2) => String::from(if env.config.toasts { "true" } else { "false" }),
            (1, 0) => format!("{} px", env.output_w),
            (1, 1) => format!("{} px", env.output_h),
            (1, 2) => String::from("single-window"),
            (2, 0) => match &self.version {
                Some(v) => v.clone(),
                None => String::from("Unavailable"),
            },
            (2, 1) => self
                .mem
                .map(|m| format!("{}", format_bytes(m.total_kb.saturating_mul(1024))))
                .unwrap_or_else(|| String::from("Unavailable")),
            (2, 2) => self
                .mem
                .map(|m| format!("{}", format_bytes(m.free_kb.saturating_mul(1024))))
                .unwrap_or_else(|| String::from("Unavailable")),
            (2, 3) => self
                .mem
                .map(|m| format!("{}", format_bytes(m.available_kb.saturating_mul(1024))))
                .unwrap_or_else(|| String::from("Unavailable")),
            (3, 0) => String::from("not available on strat9"),
            (3, 1) => String::from("shell memory + /proc"),
            (3, 2) => String::from("session only"),
            (3, 3) => String::from("desktop config adaptation"),
            _ => String::new(),
        }
    }

    fn description(&self, cat: usize, idx: usize) -> String {
        match (cat, idx) {
            (0, _) => String::from(
                "In-memory shell option. Click the row or press Enter to toggle it through the shell; the value is session-only.",
            ),
            (1, _) => String::from(
                "Read-only dimensions of the single Vasistas output surface used by this desktop.",
            ),
            (2, 0) => match &self.version_err {
                Some(e) => format!("Read-only /proc/version snapshot. Error: {}", e),
                None => String::from("Read-only kernel version line from /proc/version."),
            },
            (2, _) => match &self.mem_err {
                Some(e) => format!("Read-only /proc/meminfo snapshot. Error: {}", e),
                None => String::from("Read-only value from /proc/meminfo."),
            },
            (3, 0) => String::from(
                "No registry exists on strat9. This editor is an adaptation over in-memory shell options and read-only /proc data.",
            ),
            (3, 1) => String::from(
                "Values are in-memory shell options plus read-only /proc data; no configuration hive is written.",
            ),
            (3, 2) => String::from(
                "Persistence is session-only: changes last until the desktop session ends.",
            ),
            (3, 3) => String::from(
                "Registry-style tree adapted to Lucarne; no keys, hives, permissions or imports are exposed.",
            ),
            _ => String::new(),
        }
    }

    fn clamp_state(&mut self, content: Rect) {
        let lay = layout(content);
        let tree_visible = ((lay.tree.h.saturating_sub(4) / ROW_H) as usize).max(1);
        let prop_visible = (((lay.props.h.saturating_sub(2)) / ROW_H) as usize).max(1);
        self.selected_cat = Some(self.cat());
        let n = prop_count(self.cat());
        self.prop_selected = Some(self.prop().min(n.saturating_sub(1)));
        self.prop_scroll = clamp_scroll(self.prop_scroll, self.prop_selected, prop_visible, n);
        self.tree_scroll = clamp_scroll(
            self.tree_scroll,
            self.selected_cat,
            tree_visible,
            CATEGORIES.len(),
        );
    }
}

impl App for ConfigApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content);
        win95::paint_button_labeled(
            canvas,
            lay.refresh,
            pal,
            "Refresh",
            false,
            false,
            true,
            false,
        );
        win95::draw_text_aa(
            canvas,
            lay.info.x,
            lay.info.y + 4,
            "In-memory shell options + read-only /proc snapshot",
            win95::WINDOW_TEXT,
            lay.info,
        );

        win95::paint_list_row(canvas, lay.tree, false, false, true);
        win95::paint_frame(canvas, lay.tree, pal, FrameStyle::SunkenBox);
        win95::paint_list_row(canvas, lay.props, false, false, true);
        win95::paint_frame(canvas, lay.props, pal, FrameStyle::SunkenBox);
        win95::paint_list_row(canvas, lay.details, false, false, true);
        win95::paint_frame(canvas, lay.details, pal, FrameStyle::SunkenBox);

        let cat = self.cat();
        let pidx = self.prop();
        let tree_visible = ((lay.tree.h.saturating_sub(4) / ROW_H) as usize).max(1);
        let tree_scroll = clamp_scroll(
            self.tree_scroll,
            self.selected_cat,
            tree_visible,
            CATEGORIES.len(),
        );
        let tree_w = lay.tree.w.saturating_sub(4);
        for row in 0..tree_visible {
            let idx = tree_scroll + row;
            let Some(label) = CATEGORIES.get(idx) else {
                break;
            };
            let ry = lay.tree.y + 2 + row as i32 * ROW_H as i32;
            if ry + ROW_H as i32 > lay.tree.y + lay.tree.h as i32 {
                break;
            }
            let row_rect = make_rect(lay.tree.x + 2, ry, tree_w, ROW_H);
            let is_sel = self.selected_cat.unwrap_or(0) == idx;
            win95::paint_list_row(canvas, row_rect, is_sel, is_sel && !self.focus_props, true);
            let color = if is_sel {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let clip = make_rect(row_rect.x + 4, ry, row_rect.w.saturating_sub(8), ROW_H);
            win95::draw_text_aa(canvas, clip.x, ry + 1, label, color, clip);
        }
        if CATEGORIES.len() > tree_visible && lay.tree.h > 32 {
            let track = make_rect(
                lay.tree.x + lay.tree.w as i32 - SCROLL_W as i32 - 1,
                lay.tree.y + 2,
                SCROLL_W,
                lay.tree.h.saturating_sub(4),
            );
            win95::paint_scrollbar(
                canvas,
                track,
                pal,
                tree_scroll as i32,
                0,
                CATEGORIES.len() as i32,
                tree_visible as i32,
            );
        }

        let pcount = prop_count(cat);
        let prop_visible = (((lay.props.h.saturating_sub(2)) / ROW_H) as usize).max(1);
        let prop_scroll = clamp_scroll(self.prop_scroll, self.prop_selected, prop_visible, pcount);
        let has_bar = pcount > prop_visible && lay.props.h > 32;
        let row_w = lay
            .props
            .w
            .saturating_sub(4 + if has_bar { SCROLL_W } else { 0 });
        let name_w = (row_w * 44 / 100).clamp(60, 180);
        for row in 0..prop_visible {
            let idx = prop_scroll + row;
            if idx >= pcount {
                break;
            }
            let ry = lay.props.y + 2 + row as i32 * ROW_H as i32;
            if ry + ROW_H as i32 > lay.props.y + lay.props.h as i32 {
                break;
            }
            let row_rect = make_rect(lay.props.x + 2, ry, row_w, ROW_H);
            let is_sel = pidx == idx;
            win95::paint_list_row(canvas, row_rect, is_sel, is_sel && self.focus_props, true);
            let color = if is_sel {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let name_clip = make_rect(row_rect.x + 4, ry, name_w.saturating_sub(6), ROW_H);
            win95::draw_text_aa(
                canvas,
                name_clip.x,
                ry + 2,
                prop_name(cat, idx),
                color,
                name_clip,
            );
            let value = self.value_text(cat, idx, env);
            let value_clip = make_rect(
                row_rect.x + name_w as i32 + 4,
                ry,
                row_rect.w.saturating_sub(name_w + 8),
                ROW_H,
            );
            win95::draw_text_aa(canvas, value_clip.x, ry + 2, &value, color, value_clip);
        }
        if has_bar {
            let track = make_rect(
                lay.props.x + lay.props.w as i32 - SCROLL_W as i32 - 1,
                lay.props.y + 2,
                SCROLL_W,
                lay.props.h.saturating_sub(4),
            );
            win95::paint_scrollbar(
                canvas,
                track,
                pal,
                prop_scroll as i32,
                0,
                pcount as i32,
                prop_visible as i32,
            );
        }

        let detail_clip = make_rect(
            lay.details.x + 6,
            lay.details.y + 4,
            lay.details.w.saturating_sub(12),
            lay.details.h.saturating_sub(8),
        );
        let mut lines = Vec::new();
        let name = prop_name(cat, pidx);
        let value = self.value_text(cat, pidx, env);
        let desc = self.description(cat, pidx);
        let logical = [format!("{} = {}", name, value), desc];
        for text in logical {
            for wrapped in wrap_text(&text, detail_clip.w, 16usize.saturating_sub(lines.len())) {
                if lines.len() >= 16 {
                    break;
                }
                lines.push(wrapped);
            }
        }
        let lh = win95::font_line_height() as i32 + 2;
        let mut cy = detail_clip.y;
        for line in lines {
            if cy + lh > detail_clip.y + detail_clip.h as i32 {
                break;
            }
            win95::draw_text_aa(
                canvas,
                detail_clip.x,
                cy,
                &line,
                win95::WINDOW_TEXT,
                detail_clip,
            );
            cy += lh;
        }

        win95::paint_status_panel(canvas, lay.note);
        win95::draw_text_aa(
            canvas,
            lay.note.x + 4,
            lay.note.y + 1,
            "No registry on strat9; values are session-only",
            win95::WINDOW_TEXT,
            lay.note,
        );
    }

    fn pointer_press(
        &mut self,
        x: i32,
        y: i32,
        _button: u8,
        env: &AppEnv,
        out: &mut Vec<AppAction>,
    ) -> bool {
        let lay = layout(env.content);
        if hit(lay.refresh, x, y) {
            let sys = load_system();
            self.version = sys.0;
            self.version_err = sys.1;
            self.mem = sys.2;
            self.mem_err = sys.3;
            self.clamp_state(env.content);
            return true;
        }
        if hit(lay.tree, x, y) {
            let tree_visible = ((lay.tree.h.saturating_sub(4) / ROW_H) as usize).max(1);
            let tree_scroll = clamp_scroll(
                self.tree_scroll,
                self.selected_cat,
                tree_visible,
                CATEGORIES.len(),
            );
            let ry = y - (lay.tree.y + 2);
            if ry >= 0 {
                let row = (ry / ROW_H as i32) as usize;
                let idx = tree_scroll + row;
                if row < tree_visible && idx < CATEGORIES.len() {
                    if self.selected_cat != Some(idx) {
                        self.selected_cat = Some(idx);
                        self.prop_selected = Some(0);
                        self.prop_scroll = 0;
                    }
                    self.focus_props = false;
                    self.clamp_state(env.content);
                    return true;
                }
            }
            self.focus_props = false;
            return false;
        }
        if hit(lay.props, x, y) {
            let cat = self.cat();
            let pcount = prop_count(cat);
            let prop_visible = (((lay.props.h.saturating_sub(2)) / ROW_H) as usize).max(1);
            let prop_scroll =
                clamp_scroll(self.prop_scroll, self.prop_selected, prop_visible, pcount);
            let ry = y - (lay.props.y + 2);
            if ry >= 0 {
                let row = (ry / ROW_H as i32) as usize;
                let idx = prop_scroll + row;
                if row < prop_visible && idx < pcount {
                    self.focus_props = true;
                    self.prop_selected = Some(idx);
                    if cat == 0 {
                        if let Some(change) = shell_change(idx) {
                            out.push(AppAction::SetConfig(change));
                        }
                    }
                    self.clamp_state(env.content);
                    return true;
                }
            }
            return false;
        }
        if hit(lay.details, x, y) {
            self.focus_props = true;
            return false;
        }
        false
    }

    fn pointer_axis(
        &mut self,
        x: i32,
        _y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 {
            return false;
        }
        let lay = layout(env.content);
        if hit(lay.tree, x, _y) {
            let visible = ((lay.tree.h.saturating_sub(4) / ROW_H) as usize).max(1);
            let cur = clamp_scroll(
                self.tree_scroll,
                self.selected_cat,
                visible,
                CATEGORIES.len(),
            );
            let next = if delta > 0 {
                cur.saturating_sub(1)
            } else {
                cur.saturating_add(1)
            };
            let next = clamp_scroll(next, self.selected_cat, visible, CATEGORIES.len());
            if next != self.tree_scroll {
                self.tree_scroll = next;
                return true;
            }
            return false;
        }
        if hit(lay.props, x, _y) {
            let n = prop_count(self.cat());
            let visible = (((lay.props.h.saturating_sub(2)) / ROW_H) as usize).max(1);
            let cur = clamp_scroll(self.prop_scroll, self.prop_selected, visible, n);
            let next = if delta > 0 {
                cur.saturating_sub(1)
            } else {
                cur.saturating_add(1)
            };
            let next = clamp_scroll(next, self.prop_selected, visible, n);
            if next != self.prop_scroll {
                self.prop_scroll = next;
                return true;
            }
        }
        false
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        let lay = layout(env.content);
        let prop_visible = (((lay.props.h.saturating_sub(2)) / ROW_H) as usize).max(1);
        if key.code == 0x0F {
            self.focus_props = !self.focus_props;
            return true;
        }
        if !self.focus_props {
            let sel = self.selected_cat;
            match key.code {
                0x150 | 0x148 => {
                    let d = if key.code == 0x150 { 1 } else { -1 };
                    let next = move_selection(sel, CATEGORIES.len(), d);
                    if next != self.selected_cat {
                        self.selected_cat = next;
                        self.prop_selected = Some(0);
                        self.prop_scroll = 0;
                    }
                }
                0x147 => self.selected_cat = Some(0),
                0x14F => self.selected_cat = Some(CATEGORIES.len() - 1),
                0x14D => self.focus_props = true,
                0x14B => return false,
                0x1C | 0x39 => {
                    self.focus_props = true;
                }
                _ => return false,
            }
            self.clamp_state(env.content);
            return true;
        }
        let cat = self.cat();
        let n = prop_count(cat);
        let sel = Some(self.prop());
        match key.code {
            0x150 | 0x148 => {
                let d = if key.code == 0x150 { 1 } else { -1 };
                self.prop_selected = move_selection(sel, n, d);
            }
            0x149 => {
                self.prop_selected = move_selection(sel, n, -(page_delta(prop_visible) as i32));
            }
            0x151 => {
                self.prop_selected = move_selection(sel, n, page_delta(prop_visible) as i32);
            }
            0x147 => self.prop_selected = Some(0),
            0x14F => self.prop_selected = Some(n - 1),
            0x14B => {
                self.focus_props = false;
            }
            0x1C | 0x39 => {
                if cat == 0 {
                    if let Some(change) = shell_change(self.prop()) {
                        out.push(AppAction::SetConfig(change));
                    }
                }
            }
            _ => return false,
        }
        self.clamp_state(env.content);
        true
    }
}
