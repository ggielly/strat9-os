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
//! Help and About: tabbed, scrollable documentation of the desktop.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::selection::page_delta;
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent, WinKind};
use crate::desktop::Canvas;

const TABS: [&str; 4] = ["About", "Shortcuts", "Apps", "Limits"];
const SCROLL_W: u32 = 14;
const MAX_LINES: usize = 180;

/// Create the Help application state.
pub fn new() -> Box<dyn App> {
    Box::new(HelpApp { tab: 0, scroll: 0 })
}

struct HelpApp {
    tab: usize,
    scroll: usize,
}

struct Layout {
    tabs: [Rect; 4],
    content: Rect,
    buttons: [Rect; 3],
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
    let gap = 3u32;
    let tab_w = width.saturating_sub(gap * 3) / 4;
    let tab_y = content.y + 5;
    let mut tabs = [make_rect(0, 0, 0, 0); 4];
    for i in 0..4 {
        tabs[i] = make_rect(left + (i as u32 * (tab_w + gap)) as i32, tab_y, tab_w, 22);
    }
    let btn_y = content.y + content.h as i32 - 4 - 22;
    let bgap = 4u32;
    let bw = width.saturating_sub(bgap * 2) / 3;
    let mut buttons = [make_rect(0, 0, 0, 0); 3];
    for i in 0..3 {
        buttons[i] = make_rect(left + (i as u32 * (bw + bgap)) as i32, btn_y, bw, 22);
    }
    let content_top = tab_y + 22 + 5;
    let content_h = (btn_y - 4 - content_top).max(0) as u32;
    let content_rect = make_rect(left, content_top, width, content_h);
    Layout {
        tabs,
        content: content_rect,
        buttons,
    }
}

fn text_width_avail(content: Rect) -> u32 {
    content.w.saturating_sub(24).max(24)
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

fn push_wrapped(out: &mut Vec<String>, text: &str, max_w: u32) {
    if out.len() >= MAX_LINES {
        return;
    }
    let room = MAX_LINES.saturating_sub(out.len());
    for line in wrap_text(text, max_w, room) {
        out.push(line);
    }
}

fn lines_for(tab: usize, env: &AppEnv, max_w: u32) -> Vec<String> {
    let mut out = Vec::new();
    match tab {
        0 => {
            push_wrapped(&mut out, "Lucarne Desktop 0.1.0", max_w);
            push_wrapped(&mut out, "License: GPL-3.0-or-later", max_w);
            push_wrapped(&mut out, "", max_w);
            push_wrapped(
                &mut out,
                "Single-window desktop drawn in-process on one Vasistas surface. All windows, dialogs, menus and overlays share that surface and its XRGB8888 buffers.",
                max_w,
            );
            push_wrapped(
                &mut out,
                &format!("Current output: {} x {} pixels", env.output_w, env.output_h),
                max_w,
            );
            push_wrapped(
                &mut out,
                "Session surface quota: 8 MiB. Applications are isolated modules in one process.",
                max_w,
            );
        }
        1 => {
            push_wrapped(&mut out, "Global shortcuts", max_w);
            push_wrapped(&mut out, "Escape - close menus, popups or overlays", max_w);
            push_wrapped(&mut out, "Ctrl+Esc - toggle the Start menu", max_w);
            push_wrapped(&mut out, "Alt+Tab - cycle open windows", max_w);
            push_wrapped(&mut out, "F1 - open Help", max_w);
            push_wrapped(
                &mut out,
                "Right-click - desktop or window context menu",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Double-click titlebar - maximize or restore window",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Drag titlebar - move window; drag edges/corners - resize in 8 directions",
                max_w,
            );
            push_wrapped(
                &mut out,
                "F10 - open window menu bar; Up/Down/Left/Right/Enter/Escape navigate menus",
                max_w,
            );
            push_wrapped(&mut out, "", max_w);
            push_wrapped(&mut out, "Per-application hints", max_w);
            push_wrapped(
                &mut out,
                "Files / Notepad - arrow keys navigate and edit, Enter confirms, Backspace goes up",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Notifications / Event Viewer - Up/Down select, PgUp/PgDn scroll, wheel scrolls",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Device Manager - click categories to expand; arrows move; wheel scrolls",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Disk Management - Up/Down selects a mount; Refresh re-probes",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Config Editor - Tab switches pane; Enter toggles Shell options",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Maintenance - buttons open views; Empty Recycle Bin asks twice",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Help - Left/Right switches tabs; Up/Down and wheel scroll",
                max_w,
            );
        }
        2 => {
            push_wrapped(&mut out, "Applications", max_w);
            let apps = [
                "Terminal - local built-in shell over VFS; no PTY or external process",
                "Widgets - theme widget and primitive gallery",
                "Files - VFS file browser",
                "Recycle Bin - session recycle bin for VFS files",
                "Notepad - bounded text editor over VFS files",
                "Calculator - expression calculator",
                "Search - VFS name search and application launcher",
                "Task Manager - /proc process and memory overview",
                "Settings - desktop appearance and session options",
                "Image Viewer - files with supported image decoders",
                "Media Player - playlist shell; no playback device",
                "Disk Map - bounded VFS usage treemap",
                "Shortcuts - desktop shortcut reference",
                "Notifications - in-memory notification centre",
                "Device Manager - read-only /proc and /dev inventory",
                "Event Viewer - read-only in-memory event log",
                "Disk Management - read-only mount overview",
                "Config Editor - in-memory shell options and /proc view",
                "Maintenance - system status and safe shortcuts",
                "Help - this About and limitations window",
            ];
            for line in apps {
                push_wrapped(&mut out, line, max_w);
            }
        }
        _ => {
            push_wrapped(&mut out, "Limitations", max_w);
            push_wrapped(
                &mut out,
                "Rendering: 12h/24h panel clock, up to 20 taskbar entries with dynamic widths, a scrollable Start menu on short screens, runtime theme switching, theme-drawn context/dropdown menus and 8-way window resizing are available.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Menus: window dropdown entries are fixed; Edit/Format commands and media transport controls are disabled when no backend exists.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Terminal: built-in local shell for VFS file and directory commands (help, ls, cat, write, rm, ...); no PTY or external process.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Images: only binary/ASCII PPM and uncompressed 24/32-bit BMP images are decoded.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Media: no audio or video playback device or codec is available.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Network: no network applications are exposed in this desktop.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "System: no registry, service manager or update API is exposed.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Disks: statvfs capacity and format/resize/create/delete are unavailable.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Hardware: only /proc and /dev data; no wider hardware enumeration.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "State: settings, notifications and events are in-memory for the session.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Labels: ASCII glyphs only (characters 32 through 126).",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Surface: one external surface and an 8 MiB session quota.",
                max_w,
            );
            push_wrapped(
                &mut out,
                "Cleanup: debloat, app purge and registry/service cleanup are not applicable.",
                max_w,
            );
        }
    }
    if out.len() >= MAX_LINES {
        if let Some(last) = out.last_mut() {
            *last = String::from("... (content capped)");
        }
    }
    out
}

impl HelpApp {
    fn tab(&self) -> usize {
        self.tab.min(TABS.len() - 1)
    }

    fn max_scroll(&self, env: &AppEnv) -> usize {
        let lay = layout(env.content);
        let lines = lines_for(self.tab(), env, text_width_avail(lay.content));
        let lh = (win95::font_line_height() as u32 + 2).max(1);
        let visible = ((lay.content.h.saturating_sub(6)) / lh) as usize;
        lines.len().saturating_sub(visible)
    }

    fn set_tab(&mut self, tab: usize) {
        let tab = tab.min(TABS.len() - 1);
        if tab != self.tab {
            self.tab = tab;
            self.scroll = 0;
        }
    }
}

impl App for HelpApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content);
        let tab = self.tab();
        for i in 0..4 {
            win95::paint_tab(canvas, lay.tabs[i], TABS[i], i == tab);
        }

        win95::paint_list_row(canvas, lay.content, false, false, true);
        win95::paint_frame(canvas, lay.content, pal, FrameStyle::SunkenBox);
        let lines = lines_for(tab, env, text_width_avail(lay.content));
        let lh = win95::font_line_height() as i32 + 2;
        let visible = ((lay.content.h.saturating_sub(6)) / lh as u32).max(1) as usize;
        let max_scroll = lines.len().saturating_sub(visible);
        let scroll = self.scroll.min(max_scroll);
        let inner = make_rect(
            lay.content.x + 5,
            lay.content.y + 3,
            lay.content
                .w
                .saturating_sub(if max_scroll > 0 { 24 } else { 10 }),
            lay.content.h.saturating_sub(6),
        );
        let mut cy = inner.y;
        for i in scroll..lines.len().min(scroll + visible) {
            if cy + lh > lay.content.y + lay.content.h as i32 - 3 {
                break;
            }
            win95::draw_text_aa(canvas, inner.x, cy, &lines[i], win95::WINDOW_TEXT, inner);
            cy += lh;
        }
        if max_scroll > 0 && lay.content.h >= 32 {
            let track = make_rect(
                lay.content.x + lay.content.w as i32 - SCROLL_W as i32 - 2,
                lay.content.y + 2,
                SCROLL_W,
                lay.content.h.saturating_sub(4),
            );
            win95::paint_scrollbar(
                canvas,
                track,
                pal,
                scroll as i32,
                0,
                lines.len() as i32,
                visible as i32,
            );
        }

        let labels = ["Open Settings", "Open Notifications", "Open Files"];
        for i in 0..3 {
            win95::paint_button_labeled(
                canvas,
                lay.buttons[i],
                pal,
                labels[i],
                false,
                false,
                true,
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
        let lay = layout(env.content);
        for i in 0..4 {
            if hit(lay.tabs[i], x, y) {
                if i != self.tab {
                    self.set_tab(i);
                    return true;
                }
                return false;
            }
        }
        if hit(lay.buttons[0], x, y) {
            out.push(AppAction::OpenApp(WinKind::Settings));
            return true;
        }
        if hit(lay.buttons[1], x, y) {
            out.push(AppAction::OpenApp(WinKind::Notifications));
            return true;
        }
        if hit(lay.buttons[2], x, y) {
            out.push(AppAction::OpenApp(WinKind::Files));
            return true;
        }
        if hit(lay.content, x, y) {
            let max_scroll = self.max_scroll(env);
            if max_scroll > 0 && lay.content.h >= 32 {
                let track = make_rect(
                    lay.content.x + lay.content.w as i32 - SCROLL_W as i32 - 2,
                    lay.content.y + 2,
                    SCROLL_W,
                    lay.content.h.saturating_sub(4),
                );
                if hit(track, x, y) {
                    let cur = self.scroll.min(max_scroll);
                    let page = (lay.content.h as usize
                        / ((win95::font_line_height() as usize) + 2).max(1))
                    .max(1);
                    let next = if y < track.y + 16 {
                        cur.saturating_sub(1)
                    } else if y >= track.y + track.h as i32 - 16 {
                        cur.saturating_add(1)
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
                    return false;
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
        let max_scroll = self.max_scroll(env);
        if max_scroll == 0 {
            return false;
        }
        let cur = self.scroll.min(max_scroll);
        let next = if delta > 0 {
            cur.saturating_sub(3)
        } else {
            cur.saturating_add(3)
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
        match key.code {
            0x14B => {
                let next = self.tab().saturating_sub(1);
                if next != self.tab {
                    self.set_tab(next);
                    return true;
                }
                return false;
            }
            0x14D => {
                let next = (self.tab() + 1).min(TABS.len() - 1);
                if next != self.tab {
                    self.set_tab(next);
                    return true;
                }
                return false;
            }
            _ => {}
        }
        let max_scroll = self.max_scroll(env);
        if max_scroll == 0 {
            return false;
        }
        let lay = layout(env.content);
        let lh = (win95::font_line_height() as u32 + 2).max(1);
        let visible = ((lay.content.h.saturating_sub(6)) / lh).max(1) as usize;
        let cur = self.scroll.min(max_scroll);
        let next = match key.code {
            0x150 => cur.saturating_add(1),
            0x148 => cur.saturating_sub(1),
            0x151 => cur.saturating_add(page_delta(visible)),
            0x149 => cur.saturating_sub(page_delta(visible)),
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
