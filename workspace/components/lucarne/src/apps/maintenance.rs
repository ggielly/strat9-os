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
//! System Maintenance: read-only status and safe shell shortcuts, without
//! destructive cleanup actions.

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};

use lucarne_core::{
    procfs::{format_bytes, parse_meminfo, MemInfo},
    selection::page_delta,
};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent, WinKind};
use crate::{desktop::Canvas, vfs};

const MEMINFO_CAP: usize = 2048;
const SILOS_CAP: usize = 8192;
const BTN_H: u32 = 20;
const BTN_GAP: u32 = 3;
const SCROLL_W: u32 = 14;
const UNAVAILABLE: &str = "Debloat, app purge, registry/service cleanup are not applicable/available on strat9 (no registry, Appx, telemetry services); no destructive action is performed.";

/// Create the Maintenance application state.
pub fn new() -> Box<dyn App> {
    Box::new(MaintenanceApp {
        data: load_data(),
        confirm_empty: false,
        scroll: 0,
    })
}

struct MaintenanceData {
    mem: Option<MemInfo>,
    mem_err: Option<String>,
    silo_summary: String,
}

struct MaintenanceApp {
    data: MaintenanceData,
    confirm_empty: bool,
    scroll: usize,
}

struct Layout {
    title: Rect,
    content: Rect,
    buttons: [Rect; 5],
}

fn hit(r: Rect, x: i32, y: i32) -> bool {
    let (x, y) = (x as i64, y as i64);
    x >= r.x as i64 && y >= r.y as i64 && x < r.x as i64 + r.w as i64 && y < r.y as i64 + r.h as i64
}

fn make_rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect { x, y, w, h }
}

fn labels(confirm: bool) -> [&'static str; 5] {
    [
        if confirm {
            "Confirm Empty Recycle Bin"
        } else {
            "Empty Recycle Bin"
        },
        "Open Task Manager",
        "Open Disk Management",
        "Open Event Viewer",
        "Refresh",
    ]
}

fn layout(content: Rect, confirm: bool) -> Layout {
    let pad = 6u32;
    let left = content.x + pad as i32;
    let width = content.w.saturating_sub(pad * 2);
    let title = make_rect(left, content.y + 4, width, 18);
    let lbl = labels(confirm);
    // Greedy wrap into rows; compute bottom-anchored button block.
    let mut rects = [make_rect(0, 0, 0, 0); 5];
    let mut positions = [(0u32, 0u32, 0u32); 5];
    let mut x = 0u32;
    let mut row = 0u32;
    for i in 0..5 {
        let want = win95::text_width(lbl[i])
            .saturating_add(14)
            .min(width)
            .max(24);
        if x > 0 && x.saturating_add(want) > width {
            row += 1;
            x = 0;
        }
        let w = if x == 0 {
            want.min(width)
        } else {
            want.min(width.saturating_sub(x))
        };
        positions[i] = (x, row, w);
        x = x.saturating_add(w).saturating_add(BTN_GAP);
    }
    let rows = row + 1;
    let total_h = rows * BTN_H + (rows.saturating_sub(1)) * BTN_GAP;
    let btn_top = content.y + content.h as i32 - 4 - total_h as i32;
    for i in 0..5 {
        let (px, prow, pw) = positions[i];
        let y = btn_top + (prow * (BTN_H + BTN_GAP)) as i32;
        rects[i] = make_rect(left + px as i32, y, pw, BTN_H);
    }
    let content_top = title.y + title.h as i32 + 4;
    let content_h = (btn_top - 4 - content_top).max(0) as u32;
    let content_rect = make_rect(left, content_top, width, content_h);
    Layout {
        title,
        content: content_rect,
        buttons: rects,
    }
}

fn read_text(path: &str, cap: usize) -> Result<String, String> {
    match vfs::read_file(path, cap) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) => Err(format!("{:?}", e)),
    }
}

fn load_data() -> MaintenanceData {
    let (mem, mem_err) = match read_text("/proc/meminfo", MEMINFO_CAP) {
        Ok(raw) => match parse_meminfo(&raw) {
            Some(info) => (Some(info), None),
            None => (None, Some(String::from("unparsable /proc/meminfo"))),
        },
        Err(e) => (None, Some(e)),
    };
    let silo_summary = match read_text("/proc/silos", SILOS_CAP) {
        Ok(raw) => summarize_silos(&raw),
        Err(e) => format!("Unavailable: {}", e),
    };
    MaintenanceData {
        mem,
        mem_err,
        silo_summary,
    }
}

fn summarize_silos(raw: &str) -> String {
    let mut idx_state = 1usize;
    let mut idx_id = 0usize;
    let mut lines = raw.lines().peekable();
    if let Some(first) = lines.peek().copied() {
        let cols: Vec<&str> = first.split('\t').map(|c| c.trim()).collect();
        if cols.iter().any(|c| *c == "id") {
            for (i, c) in cols.iter().enumerate() {
                match *c {
                    "id" => idx_id = i,
                    "state" => idx_state = i,
                    _ => {}
                }
            }
            let _ = lines.next();
        }
    }
    let mut total = 0usize;
    let mut states: Vec<(String, usize)> = Vec::new();
    let mut extra = 0usize;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').map(|c| c.trim()).collect();
        if cols.len() <= idx_state.max(idx_id) || cols[idx_id].is_empty() {
            continue;
        }
        total += 1;
        let state = cols[idx_state];
        if let Some(pair) = states.iter_mut().find(|(s, _)| s == state) {
            pair.1 += 1;
        } else if states.len() < 6 {
            states.push((String::from(state), 1));
        } else {
            extra += 1;
        }
    }
    if total == 0 {
        return String::from("No silos listed in /proc/silos");
    }
    let mut out = format!("{} silo(s)", total);
    if !states.is_empty() {
        out.push_str(": ");
        for (i, (state, count)) in states.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("{} {}", state, count));
        }
        if extra > 0 {
            out.push_str(&format!(", +{} other", extra));
        }
    }
    out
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

impl MaintenanceApp {
    fn status_lines(&self, env: &AppEnv, text_w: u32) -> Vec<String> {
        let mut lines = Vec::new();
        let mem_line = match &self.data.mem {
            Some(m) => format!(
                "Memory: total {}, free {}, available {}",
                format_bytes(m.total_kb.saturating_mul(1024)),
                format_bytes(m.free_kb.saturating_mul(1024)),
                format_bytes(m.available_kb.saturating_mul(1024))
            ),
            None => format!(
                "Memory: unavailable ({})",
                self.data.mem_err.as_deref().unwrap_or("unknown error")
            ),
        };
        let trash_count = env.trash.len();
        let trash_bytes: u64 = env
            .trash
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size));
        let trash_line = format!(
            "Recycle Bin: {} item(s), {}",
            trash_count,
            format_bytes(trash_bytes)
        );
        let silos_line = format!("Services / Silos: {}", self.data.silo_summary);
        let events_line = format!(
            "Event log: {} event(s) in the in-memory session log",
            env.events.len()
        );
        let mut logical = vec![mem_line, trash_line, silos_line, events_line];
        if self.confirm_empty && trash_count > 0 {
            logical.push(format!(
                "Click Confirm Empty Recycle Bin again to empty {} item(s).",
                trash_count
            ));
        }
        for text in logical {
            let wrapped = wrap_text(&text, text_w, 8);
            let mut added = 0usize;
            for line in wrapped {
                lines.push(line);
                added += 1;
                if added >= 6 {
                    break;
                }
            }
        }
        lines
    }

    fn build_content(&self, env: &AppEnv, text_w: u32) -> (Vec<String>, Vec<String>, i32, i32) {
        let status = self.status_lines(env, text_w);
        let box_lines = wrap_text(UNAVAILABLE, text_w.saturating_sub(12), 12);
        let lh = win95::font_line_height() as i32 + 2;
        let box_h = (box_lines.len() as i32 * lh + 24).max(32);
        let total = status.len() as i32 * lh + 8 + box_h + 8;
        (status, box_lines, box_h, total)
    }

    fn clamp_scroll(&mut self, env: &AppEnv) {
        let lay = layout(env.content, self.confirm_empty);
        let text_w = lay.content.w.saturating_sub(SCROLL_W + 4);
        let (_, _, _, total) = self.build_content(env, text_w);
        let max = (total - lay.content.h as i32).max(0) as usize;
        self.scroll = self.scroll.min(max);
    }
}

impl App for MaintenanceApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content, self.confirm_empty);
        win95::draw_text_aa_bold(
            canvas,
            lay.title.x,
            lay.title.y,
            "System Maintenance",
            win95::WINDOW_TEXT,
            lay.title,
        );

        let text_w = lay.content.w.saturating_sub(SCROLL_W + 4);
        let (status, box_lines, box_h, total) = self.build_content(env, text_w);
        let max_scroll = (total - lay.content.h as i32).max(0) as usize;
        let scroll = self.scroll.min(max_scroll);
        let lh = win95::font_line_height() as i32 + 2;
        let clip = lay.content;

        let mut cy = clip.y + 4 - scroll as i32;
        for line in &status {
            if cy + lh > clip.y && cy < clip.y + clip.h as i32 {
                win95::draw_text_aa(canvas, clip.x, cy, line, win95::WINDOW_TEXT, clip);
            }
            cy += lh;
        }
        let box_y = clip.y + 4 + status.len() as i32 * lh + 8 - scroll as i32;
        let box_h_total = box_h;
        if box_y < clip.y + clip.h as i32 && box_y + box_h_total > clip.y {
            let y0 = box_y.max(clip.y);
            let y1 = (box_y + box_h_total).min(clip.y + clip.h as i32);
            if y1 > y0 {
                let inter = make_rect(clip.x + 2, y0, clip.w.saturating_sub(4), (y1 - y0) as u32);
                win95::paint_frame(canvas, inter, pal, FrameStyle::SunkenBox);
            }
            let title_y = box_y + 4;
            if title_y + lh > clip.y && title_y < clip.y + clip.h as i32 {
                win95::draw_text_aa_bold(
                    canvas,
                    clip.x + 8,
                    title_y,
                    "Unavailable on strat9",
                    win95::WINDOW_TEXT,
                    clip,
                );
            }
            let mut ly = box_y + 4 + lh + 2;
            for line in &box_lines {
                if ly + lh > clip.y && ly < clip.y + clip.h as i32 {
                    win95::draw_text_aa(canvas, clip.x + 8, ly, line, win95::WINDOW_TEXT, clip);
                }
                ly += lh;
            }
        }
        if max_scroll > 0 {
            let track = make_rect(
                clip.x + clip.w as i32 - SCROLL_W as i32,
                clip.y,
                SCROLL_W,
                clip.h,
            );
            if track.h >= 32 {
                win95::paint_scrollbar(canvas, track, pal, scroll as i32, 0, total, clip.h as i32);
            }
        }

        let lbl = labels(self.confirm_empty);
        for i in 0..5 {
            let enabled = i != 0 || !env.trash.is_empty();
            win95::paint_button_labeled(
                canvas,
                lay.buttons[i],
                pal,
                lbl[i],
                false,
                false,
                enabled,
                false,
            );
        }
    }

    fn pointer_press(
        &mut self,
        x: i32,
        y: i32,
        _button: u8,
        env: &AppEnv,
        out: &mut Vec<AppAction>,
    ) -> bool {
        let lay = layout(env.content, self.confirm_empty);
        if hit(lay.buttons[0], x, y) {
            if env.trash.is_empty() {
                return false;
            }
            if self.confirm_empty {
                self.confirm_empty = false;
                out.push(AppAction::EmptyTrash);
                return true;
            }
            self.confirm_empty = true;
            self.clamp_scroll(env);
            return true;
        }
        if hit(lay.buttons[1], x, y) {
            self.confirm_empty = false;
            out.push(AppAction::OpenApp(WinKind::TaskManager));
            return true;
        }
        if hit(lay.buttons[2], x, y) {
            self.confirm_empty = false;
            out.push(AppAction::OpenApp(WinKind::DiskManagement));
            return true;
        }
        if hit(lay.buttons[3], x, y) {
            self.confirm_empty = false;
            out.push(AppAction::OpenApp(WinKind::EventViewer));
            return true;
        }
        if hit(lay.buttons[4], x, y) {
            self.confirm_empty = false;
            self.data = load_data();
            self.clamp_scroll(env);
            return true;
        }
        // Content scrollbar clicks.
        let text_w = lay.content.w.saturating_sub(SCROLL_W + 4);
        let (_, _, _, total) = self.build_content(env, text_w);
        let max_scroll = (total - lay.content.h as i32).max(0) as usize;
        if max_scroll > 0 && hit(lay.content, x, y) {
            let track = make_rect(
                lay.content.x + lay.content.w as i32 - SCROLL_W as i32,
                lay.content.y,
                SCROLL_W,
                lay.content.h,
            );
            if track.h >= 32 && hit(track, x, y) {
                let page = (lay.content.h as usize).max(1);
                let cur = self.scroll.min(max_scroll);
                let next = if y < track.y + 16 {
                    cur.saturating_sub(lh_step())
                } else if y >= track.y + track.h as i32 - 16 {
                    cur.saturating_add(lh_step())
                } else if y < track.y + track.h as i32 / 2 {
                    cur.saturating_sub(page)
                } else {
                    cur.saturating_add(page)
                };
                let next = next.min(max_scroll);
                if next != self.scroll {
                    self.scroll = next;
                    return true;
                }
            }
        }
        false
    }

    fn pointer_axis(
        &mut self,
        _x: i32,
        _y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 {
            return false;
        }
        let lay = layout(env.content, self.confirm_empty);
        let text_w = lay.content.w.saturating_sub(SCROLL_W + 4);
        let (_, _, _, total) = self.build_content(env, text_w);
        let max_scroll = (total - lay.content.h as i32).max(0) as usize;
        if max_scroll == 0 {
            return false;
        }
        let step = lh_step() * 3;
        let cur = self.scroll.min(max_scroll);
        let next = if delta > 0 {
            cur.saturating_sub(step)
        } else {
            cur.saturating_add(step)
        };
        let next = next.min(max_scroll);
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
        let lay = layout(env.content, self.confirm_empty);
        let text_w = lay.content.w.saturating_sub(SCROLL_W + 4);
        let (_, _, _, total) = self.build_content(env, text_w);
        let max_scroll = (total - lay.content.h as i32).max(0) as usize;
        if max_scroll == 0 {
            return false;
        }
        let page = (lay.content.h as usize).max(1);
        let cur = self.scroll.min(max_scroll);
        let next = match key.code {
            0x150 => cur.saturating_add(lh_step()),
            0x148 => cur.saturating_sub(lh_step()),
            0x151 => cur.saturating_add(page_delta(page / lh_step().max(1)) * lh_step()),
            0x149 => cur.saturating_sub(page_delta(page / lh_step().max(1)) * lh_step()),
            0x147 => 0,
            0x14F => max_scroll,
            _ => return false,
        };
        let next = next.min(max_scroll);
        if next != self.scroll {
            self.scroll = next;
            true
        } else {
            false
        }
    }
}

fn lh_step() -> usize {
    (win95::font_line_height() as usize + 2).max(1)
}
