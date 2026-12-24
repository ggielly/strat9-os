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
//! Shortcuts application: fixed binding reference and focused key tester.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use lucarne_core::selection;
use lucarne_theme::{
    serenity::{Rect, Target},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent};
use crate::desktop::Canvas;

const LINE_H: i32 = 16;
const GROUP_H: i32 = 20;
const ROW_H: i32 = 18;
const GROUP_GAP: i32 = 6;
const LIST_TOP: i32 = 22;
const KEY_UP: u16 = 0x148;
const KEY_HOME: u16 = 0x147;
const KEY_PGUP: u16 = 0x149;
const KEY_END: u16 = 0x14F;
const KEY_DOWN: u16 = 0x150;
const KEY_PGDN: u16 = 0x151;

struct Shortcut {
    keys: &'static str,
    action: &'static str,
}

struct Group {
    title: &'static str,
    items: &'static [Shortcut],
}

const DESKTOP_ITEMS: [Shortcut; 6] = [
    Shortcut {
        keys: "Escape",
        action: "Close menus / overlays",
    },
    Shortcut {
        keys: "Ctrl+Esc",
        action: "Open or close Start menu",
    },
    Shortcut {
        keys: "Alt+Tab",
        action: "Window switcher (cycle, release to focus)",
    },
    Shortcut {
        keys: "F1",
        action: "Open Help",
    },
    Shortcut {
        keys: "Double-click titlebar",
        action: "Maximize / restore window",
    },
    Shortcut {
        keys: "Right-click desktop/titlebar",
        action: "Open context menus",
    },
];

const FILES_ITEMS: [Shortcut; 5] = [
    Shortcut {
        keys: "Double-click",
        action: "Open item",
    },
    Shortcut {
        keys: "Enter",
        action: "Open selected item",
    },
    Shortcut {
        keys: "Backspace",
        action: "Go to parent directory",
    },
    Shortcut {
        keys: "Delete",
        action: "Move selected item to Recycle Bin",
    },
    Shortcut {
        keys: "Arrows / Home / End / PgUp / PgDn",
        action: "Move selection and scroll",
    },
];

const NOTEPAD_ITEMS: [Shortcut; 5] = [
    Shortcut {
        keys: "Arrows / Home / End",
        action: "Move cursor",
    },
    Shortcut {
        keys: "Delete",
        action: "Delete character",
    },
    Shortcut {
        keys: "Ctrl+S",
        action: "Save file",
    },
    Shortcut {
        keys: "Ctrl+N",
        action: "New buffer",
    },
    Shortcut {
        keys: "Tab",
        action: "Focus path field",
    },
];

const CALCULATOR_ITEMS: [Shortcut; 3] = [
    Shortcut {
        keys: "Digits / operators",
        action: "Enter expression",
    },
    Shortcut {
        keys: "Enter",
        action: "Evaluate",
    },
    Shortcut {
        keys: "Backspace",
        action: "Delete last character",
    },
];

const SEARCH_ITEMS: [Shortcut; 2] = [
    Shortcut {
        keys: "Enter",
        action: "Run search",
    },
    Shortcut {
        keys: "Arrows / Enter",
        action: "Move selection / open result",
    },
];

const GROUPS: [Group; 5] = [
    Group {
        title: "Desktop global",
        items: &DESKTOP_ITEMS,
    },
    Group {
        title: "Files",
        items: &FILES_ITEMS,
    },
    Group {
        title: "Notepad",
        items: &NOTEPAD_ITEMS,
    },
    Group {
        title: "Calculator",
        items: &CALCULATOR_ITEMS,
    },
    Group {
        title: "Search",
        items: &SEARCH_ITEMS,
    },
];

pub struct Shortcuts {
    selected: Option<usize>,
    scroll: i32,
    test_focused: bool,
    has_key: bool,
    key_name: String,
    key_shift: bool,
    key_ctrl: bool,
    key_alt: bool,
    pending_text: bool,
}

/// Create the Shortcuts application state.
pub fn new() -> Box<dyn App> {
    Box::new(Shortcuts {
        selected: Some(0),
        scroll: 0,
        test_focused: true,
        has_key: false,
        key_name: String::new(),
        key_shift: false,
        key_ctrl: false,
        key_alt: false,
        pending_text: false,
    })
}

fn item_count() -> usize {
    GROUPS.iter().map(|g| g.items.len()).sum()
}

fn total_height() -> i32 {
    let mut y = 0i32;
    for group in &GROUPS {
        y += GROUP_H + group.items.len() as i32 * ROW_H + GROUP_GAP;
    }
    y
}

fn item_at(flat: usize) -> Option<(i32, &'static Shortcut)> {
    let mut y = 0i32;
    let mut remaining = flat;
    for group in &GROUPS {
        y += GROUP_H;
        if remaining < group.items.len() {
            return Some((y + remaining as i32 * ROW_H, &group.items[remaining]));
        }
        remaining -= group.items.len();
        y += group.items.len() as i32 * ROW_H + GROUP_GAP;
    }
    None
}

fn list_rects(width: u32, height: u32) -> (Rect, Rect, Rect, i32) {
    let panel_h = (height / 3)
        .clamp(96, 132)
        .min(height.saturating_sub(72))
        .max(64);
    let panel_y = height as i32 - panel_h as i32 - 6;
    let panel = Rect {
        x: 6,
        y: panel_y,
        w: width.saturating_sub(12),
        h: panel_h,
    };
    let list_h = (panel_y - LIST_TOP - 4).max(10) as u32;
    let list = Rect {
        x: 6,
        y: LIST_TOP,
        w: width.saturating_sub(12),
        h: list_h,
    };
    let track = Rect {
        x: list.x + list.w as i32 - 18,
        y: list.y + 4,
        w: 16,
        h: list.h.saturating_sub(8),
    };
    let visible_h = list.h.saturating_sub(8) as i32;
    (list, track, panel, visible_h)
}

fn max_scroll(visible_h: i32) -> i32 {
    total_height().saturating_sub(visible_h).max(0)
}

fn clear_rect(panel: Rect) -> Rect {
    Rect {
        x: panel.x + panel.w as i32 - 62,
        y: panel.y + 6,
        w: 56,
        h: 20,
    }
}

fn decode_key(code: u16) -> Option<&'static str> {
    match code {
        0x01 => Some("Escape"),
        0x0E => Some("Backspace"),
        0x0F => Some("Tab"),
        0x1C | 0x11C => Some("Enter"),
        0x1D | 0x11D => Some("Ctrl"),
        0x2A | 0x36 => Some("Shift"),
        0x38 => Some("Alt"),
        0x138 => Some("AltGr"),
        0x39 => Some("Space"),
        0x3A => Some("Caps Lock"),
        0x3B => Some("F1"),
        0x3C => Some("F2"),
        0x3D => Some("F3"),
        0x3E => Some("F4"),
        0x3F => Some("F5"),
        0x40 => Some("F6"),
        0x41 => Some("F7"),
        0x42 => Some("F8"),
        0x43 => Some("F9"),
        0x44 => Some("F10"),
        0x57 => Some("F11"),
        0x58 => Some("F12"),
        0x147 => Some("Home"),
        0x148 => Some("Up"),
        0x149 => Some("Page Up"),
        0x14B => Some("Left"),
        0x14D => Some("Right"),
        0x14F => Some("End"),
        0x150 => Some("Down"),
        0x151 => Some("Page Down"),
        0x152 => Some("Insert"),
        0x153 => Some("Delete"),
        _ => None,
    }
}

impl Shortcuts {
    fn clear_key(&mut self) {
        self.has_key = false;
        self.key_name.clear();
        self.key_shift = false;
        self.key_ctrl = false;
        self.key_alt = false;
        self.pending_text = false;
    }

    fn capture_key(&mut self, key: KeyEvent) -> bool {
        if !key.pressed {
            return false;
        }
        let (name, pending) = match decode_key(key.code) {
            Some(name) => (String::from(name), false),
            None => (format!("Key 0x{:X}", key.code), true),
        };
        self.has_key = true;
        self.key_name = name;
        self.key_shift = key.shift;
        self.key_ctrl = key.ctrl;
        self.key_alt = key.alt;
        self.pending_text = pending;
        true
    }

    fn keep_selected_visible(&mut self, visible_h: i32, list_y: i32) {
        let max = max_scroll(visible_h);
        let Some(sel) = self.selected else {
            self.scroll = self.scroll.clamp(0, max);
            return;
        };
        let Some((rel_y, _)) = item_at(sel) else {
            self.scroll = self.scroll.clamp(0, max);
            return;
        };
        let top = rel_y;
        let bottom = top + ROW_H;
        if top < self.scroll {
            self.scroll = top;
        } else if bottom > self.scroll + visible_h {
            self.scroll = bottom - visible_h;
        }
        let _ = list_y;
        self.scroll = self.scroll.clamp(0, max);
    }

    fn paint_list(&self, canvas: &mut Canvas, content: Rect, selected_scroll: i32) {
        let palette = &win95::WIN95_PALETTE;
        let (list, track, _, visible_h) = list_rects(content.w, content.h);
        let list_surf = on(content, list);
        fill_clipped(canvas, content, list_surf, win95::FIELD);
        stroke_clipped(canvas, content, list_surf, win95::SHADOW, 1);
        let inner_clip = shrink_rect(list_surf, 3, 3);
        let content_x = list.x + 4;
        let content_w = list.w.saturating_sub(28);
        let key_w = ((content_w as i32 * 42) / 100).max(56);
        let action_x = content_x + key_w + 6;
        let action_w = (content_w as i32 - key_w - 6).max(10);
        let mut y = list.y + 4 - selected_scroll;
        let mut flat = 0usize;
        for group in &GROUPS {
            let head_local = Rect {
                x: content_x,
                y,
                w: content_w,
                h: GROUP_H as u32,
            };
            let head_surf = on(content, head_local);
            let clip = intersect_rect(head_surf, inner_clip);
            if clip.w > 0 && clip.h > 0 {
                let ty = head_surf.y + ((GROUP_H - win95::font_line_height() as i32) / 2).max(0);
                win95::draw_text_aa_bold(
                    canvas,
                    head_surf.x + 2,
                    ty,
                    group.title,
                    win95::WINDOW_TEXT,
                    clip,
                );
            }
            y += GROUP_H;
            for item in group.items {
                let row_local = Rect {
                    x: content_x,
                    y,
                    w: content_w,
                    h: ROW_H as u32,
                };
                let row_surf = on(content, row_local);
                let selected = self.selected == Some(flat);
                if selected {
                    fill_clipped(canvas, inner_clip, row_surf, win95::SELECTION);
                }
                let color = if selected {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                let key_local = Rect {
                    x: content_x,
                    y,
                    w: key_w as u32,
                    h: ROW_H as u32,
                };
                let key_surf = on(content, key_local);
                let key_clip = intersect_rect(key_surf, inner_clip);
                if key_clip.w > 0 && key_clip.h > 0 {
                    let ty = key_surf.y + ((ROW_H - win95::font_line_height() as i32) / 2).max(0);
                    win95::draw_text_aa(canvas, key_surf.x + 2, ty, item.keys, color, key_clip);
                }
                let act_local = Rect {
                    x: action_x,
                    y,
                    w: action_w as u32,
                    h: ROW_H as u32,
                };
                let act_surf = on(content, act_local);
                let act_clip = intersect_rect(act_surf, inner_clip);
                if act_clip.w > 0 && act_clip.h > 0 {
                    let ty = act_surf.y + ((ROW_H - win95::font_line_height() as i32) / 2).max(0);
                    win95::draw_text_aa(canvas, act_surf.x + 2, ty, item.action, color, act_clip);
                }
                y += ROW_H;
                flat += 1;
            }
            y += GROUP_GAP;
        }
        if track.h >= 34 && visible_h > 0 {
            let scroll = selected_scroll.clamp(0, max_scroll(visible_h));
            win95::paint_scrollbar(
                canvas,
                on(content, track),
                palette,
                scroll,
                0,
                total_height(),
                visible_h,
            );
        }
    }

    fn paint_key_test(&self, canvas: &mut Canvas, content: Rect, panel: Rect) {
        let palette = &win95::WIN95_PALETTE;
        let panel_surf = on(content, panel);
        win95::paint_status_panel(canvas, panel_surf);
        if self.test_focused {
            stroke_clipped(canvas, content, panel_surf, win95::SELECTION, 2);
        }
        let clip = shrink_rect(panel_surf, 6, 4);
        win95::draw_text_aa_bold(
            canvas,
            clip.x,
            panel_surf.y + 6,
            "Key test",
            win95::WINDOW_TEXT,
            clip,
        );
        let clear = on(content, clear_rect(panel));
        win95::paint_button_labeled(canvas, clear, palette, "Clear", false, false, true, false);
        let mut y = panel_surf.y + 28;
        let key_line = if self.has_key {
            self.key_name.as_str()
        } else {
            "No key captured yet."
        };
        win95::draw_text_aa(canvas, clip.x, y, key_line, win95::WINDOW_TEXT, clip);
        y += LINE_H + 4;
        let mods = format!(
            "Shift: {}   Ctrl: {}   Alt: {}",
            on_off(self.key_shift),
            on_off(self.key_ctrl),
            on_off(self.key_alt)
        );
        win95::draw_text_aa(canvas, clip.x, y, &mods, win95::WINDOW_TEXT, clip);
        y += LINE_H + 2;
        let hint = if self.test_focused {
            "Capturing key presses (releases ignored). Click list to navigate."
        } else {
            "Click this panel to capture keys."
        };
        win95::draw_text_aa(canvas, clip.x, y, hint, win95::DISABLED, clip);
    }
}

impl App for Shortcuts {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let (_, _, panel, visible_h) = list_rects(content.w, content.h);
        let scroll = self.scroll.clamp(0, max_scroll(visible_h));
        win95::draw_text_aa(
            canvas,
            content.x + 8,
            content.y + 4,
            "Fixed desktop bindings; no rebinding registry.",
            win95::WINDOW_TEXT,
            content,
        );
        self.paint_list(canvas, content, scroll);
        self.paint_key_test(canvas, content, panel);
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
        let (list, _, panel, visible_h) = list_rects(env.content.w, env.content.h);
        let clear = clear_rect(panel);
        if in_rect(clear, local_x, local_y) {
            self.clear_key();
            return true;
        }
        if in_rect(panel, local_x, local_y) {
            if !self.test_focused {
                self.test_focused = true;
                return true;
            }
            return false;
        }
        if in_rect(list, local_x, local_y) {
            let mut changed = self.test_focused;
            self.test_focused = false;
            let scroll = self.scroll.clamp(0, max_scroll(visible_h));
            let content_x = list.x + 4;
            let content_w = list.w.saturating_sub(28) as i32;
            if local_x >= content_x && local_x < content_x + content_w {
                let mut y = 4i32;
                let mut flat = 0usize;
                'outer: for group in &GROUPS {
                    y += GROUP_H;
                    for _ in group.items {
                        let row_top = list.y + y - scroll;
                        if local_y >= row_top && local_y < row_top + ROW_H {
                            if self.selected != Some(flat) {
                                self.selected = Some(flat);
                                changed = true;
                            }
                            break 'outer;
                        }
                        y += ROW_H;
                        flat += 1;
                    }
                    y += GROUP_GAP;
                }
            }
            return changed;
        }
        false
    }

    fn pointer_axis(
        &mut self,
        local_x: i32,
        local_y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 {
            return false;
        }
        let (list, _, _, visible_h) = list_rects(env.content.w, env.content.h);
        if !in_rect(list, local_x, local_y) {
            return false;
        }
        let max = max_scroll(visible_h);
        if max == 0 {
            return false;
        }
        let step = if delta > 0 { -3 * ROW_H } else { 3 * ROW_H };
        let current = self.scroll.clamp(0, max);
        let next = (current + step).clamp(0, max);
        if next == current {
            return false;
        }
        self.scroll = next;
        true
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        if self.test_focused {
            return self.capture_key(key);
        }
        let (_, _, _, visible_h) = list_rects(env.content.w, env.content.h);
        let count = item_count();
        if count == 0 || visible_h <= 0 {
            return false;
        }
        let old_selected = self.selected;
        let old_scroll = self.scroll;
        let next = match key.code {
            KEY_UP => selection::move_selection(old_selected, count, -1),
            KEY_DOWN => selection::move_selection(old_selected, count, 1),
            KEY_HOME => Some(0),
            KEY_END => Some(count - 1),
            KEY_PGUP => selection::move_selection(
                old_selected,
                count,
                -(selection::page_delta(visible_h as usize) as i32),
            ),
            KEY_PGDN => selection::move_selection(
                old_selected,
                count,
                selection::page_delta(visible_h as usize) as i32,
            ),
            _ => return false,
        }
        .map(|i| i.min(count - 1));
        self.selected = next;
        self.keep_selected_visible(visible_h, LIST_TOP);
        if self.selected == old_selected && self.scroll == old_scroll {
            return false;
        }
        true
    }

    fn text(&mut self, text: &str, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !self.test_focused {
            return false;
        }
        for ch in text.chars() {
            if ch.is_ascii_graphic() || ch == ' ' {
                if self.pending_text || !self.has_key || self.key_name.starts_with("Key 0x") {
                    self.key_name = format!("Text '{}'", ch);
                    self.has_key = true;
                    self.pending_text = false;
                    return true;
                }
                return false;
            }
        }
        false
    }
}

fn on_off(value: bool) -> &'static str {
    if value {
        "On"
    } else {
        "Off"
    }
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

fn intersect_rect(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.max(b.x);
    let y0 = a.y.max(b.y);
    let x1 = (a.x as i64 + a.w as i64).min(b.x as i64 + b.w as i64);
    let y1 = (a.y as i64 + a.h as i64).min(b.y as i64 + b.h as i64);
    if x1 <= x0 as i64 || y1 <= y0 as i64 {
        return Rect {
            x: x0,
            y: y0,
            w: 0,
            h: 0,
        };
    }
    Rect {
        x: x0,
        y: y0,
        w: (x1 - x0 as i64) as u32,
        h: (y1 - y0 as i64) as u32,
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
