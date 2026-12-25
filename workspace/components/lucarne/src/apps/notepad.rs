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
//! Notepad application: bounded UTF-8 editor with VFS open and save.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::{editor::TextEdit, path};
use lucarne_theme::{
    serenity::{Rect, Target as _},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent};
use crate::{desktop::Canvas, vfs};
use vasistas_protocol::CURSOR_SHAPE_TEXT;

const MAX_TEXT: usize = 65_536;
const MAX_PATH: usize = 128;
const DEFAULT_PATH: &str = "/ram/notes.txt";
const PAD: i32 = 6;
const BUTTON_W: u32 = 56;
const ROW_H: u32 = 22;
const LINE_H: i32 = 16;
const STATUS_H: u32 = 20;
const GAP: i32 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Editor,
    Path,
}

struct Layout {
    new_btn: Rect,
    open_btn: Rect,
    save_btn: Rect,
    path_field: Rect,
    editor: Rect,
    status: Rect,
}

fn layout(content: Rect) -> Layout {
    let inner_w = content.w.saturating_sub((2 * PAD) as u32);
    let left = content.x + PAD;
    let right = left + inner_w as i32;
    let top = content.y + PAD;
    let new_btn = Rect {
        x: left,
        y: top,
        w: BUTTON_W.min(inner_w),
        h: ROW_H,
    };
    let open_btn = Rect {
        x: new_btn.x + BUTTON_W as i32 + GAP,
        y: top,
        w: BUTTON_W.min(inner_w),
        h: ROW_H,
    };
    let save_btn = Rect {
        x: open_btn.x + BUTTON_W as i32 + GAP,
        y: top,
        w: BUTTON_W.min(inner_w),
        h: ROW_H,
    };
    let path_x = save_btn.x + BUTTON_W as i32 + 8;
    let path_field = Rect {
        x: path_x,
        y: top,
        w: (right - path_x).max(0) as u32,
        h: ROW_H,
    };
    let status_y = content.y + content.h as i32 - PAD - STATUS_H as i32;
    let editor_y = top + ROW_H as i32 + 8;
    let editor = Rect {
        x: left,
        y: editor_y,
        w: inner_w,
        h: (status_y - 6 - editor_y).max(0) as u32,
    };
    let status = Rect {
        x: left,
        y: status_y,
        w: inner_w,
        h: STATUS_H,
    };
    Layout {
        new_btn,
        open_btn,
        save_btn,
        path_field,
        editor,
        status,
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

fn visible_rows(editor: Rect) -> usize {
    let inner = inset(editor, 4, 4);
    (inner.h / LINE_H as u32) as usize
}

struct Notepad {
    edit: TextEdit,
    path: TextEdit,
    focus: Focus,
    dirty: bool,
    status: String,
    scroll: usize,
    opened_path: String,
}

impl Notepad {
    fn new_state() -> Self {
        Self {
            edit: TextEdit::new(MAX_TEXT, ""),
            path: TextEdit::new(MAX_PATH, DEFAULT_PATH),
            focus: Focus::Editor,
            dirty: false,
            status: String::from("Ready"),
            scroll: 0,
            opened_path: String::from(DEFAULT_PATH),
        }
    }

    fn total_lines(&self) -> usize {
        self.edit.text().bytes().filter(|&b| b == b'\n').count() + 1
    }

    fn cursor_line(&self) -> usize {
        let text = self.edit.text();
        let cursor = self.edit.cursor().min(text.len());
        text.as_bytes()[..cursor]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
    }

    fn update_scroll(&mut self, content: Rect) -> bool {
        let rows = visible_rows(layout(content).editor);
        if rows == 0 {
            return false;
        }
        let max_scroll = self.total_lines().saturating_sub(rows);
        let cursor_line = self.cursor_line();
        let mut next = self.scroll.min(max_scroll);
        if cursor_line < next {
            next = cursor_line;
        } else if cursor_line >= next + rows {
            next = cursor_line + 1 - rows;
        }
        next = next.min(max_scroll);
        if next != self.scroll {
            self.scroll = next;
            true
        } else {
            false
        }
    }

    fn new_document(&mut self) -> bool {
        let _ = self.edit.set_text("");
        let _ = self.path.set_text(DEFAULT_PATH);
        self.focus = Focus::Editor;
        self.dirty = false;
        self.status = String::from("New document");
        self.scroll = 0;
        self.opened_path = String::from(DEFAULT_PATH);
        true
    }

    fn load(&mut self, raw: &str, content: Rect, out: &mut Vec<AppAction>) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            let msg = String::from("Open failed: empty path");
            self.status = msg.clone();
            out.push(AppAction::Notify {
                title: String::from("Notepad"),
                body: msg,
            });
            return false;
        }
        let norm = path::normalize(trimmed);
        match vfs::read_file(&norm, MAX_TEXT) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let full = self.edit.set_text(text.as_ref());
                let _ = self.path.set_text(&norm);
                self.focus = Focus::Editor;
                self.dirty = false;
                self.scroll = 0;
                self.opened_path = norm.clone();
                let msg = if full {
                    format!("Opened {}", norm)
                } else {
                    format!("Opened {} (truncated to {} bytes)", norm, MAX_TEXT)
                };
                self.status = msg.clone();
                let _ = self.update_scroll(content);
                out.push(AppAction::Notify {
                    title: String::from("Notepad"),
                    body: msg,
                });
                true
            }
            Err(e) => {
                let msg = format!("Open failed: {} ({})", norm, e.name());
                self.status = msg.clone();
                out.push(AppAction::Notify {
                    title: String::from("Notepad"),
                    body: msg,
                });
                false
            }
        }
    }

    fn save(&mut self, out: &mut Vec<AppAction>) -> bool {
        let raw = String::from(self.path.text());
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            let msg = String::from("Save failed: empty path");
            self.status = msg.clone();
            out.push(AppAction::Notify {
                title: String::from("Notepad"),
                body: msg,
            });
            return true;
        }
        let norm = path::normalize(trimmed);
        let renamed = self.opened_path != norm;
        match vfs::write_file(&norm, self.edit.text().as_bytes()) {
            Ok(()) => {
                self.dirty = false;
                let _ = self.path.set_text(&norm);
                self.opened_path = norm.clone();
                let msg = if renamed {
                    format!("Saved as {}", norm)
                } else {
                    format!("Saved {}", norm)
                };
                self.status = msg.clone();
                out.push(AppAction::Notify {
                    title: String::from("Notepad"),
                    body: msg,
                });
            }
            Err(e) => {
                let msg = format!("Save failed: {} ({})", norm, e.name());
                self.status = msg.clone();
                out.push(AppAction::Notify {
                    title: String::from("Notepad"),
                    body: msg,
                });
            }
        }
        true
    }

    fn limit_reached(&mut self, msg: &str) -> bool {
        self.status = String::from(msg);
        true
    }

    fn edit_text(&mut self, input: &str, content: Rect) -> bool {
        let mut changed = false;
        for c in input.chars() {
            match c {
                '\n' => {
                    if self.edit.insert_newline() {
                        self.dirty = true;
                        changed = true;
                    } else {
                        changed |= self.limit_reached("Size limit reached (65536 bytes)");
                    }
                }
                '\t' => {
                    if self.edit.insert_tab() {
                        self.dirty = true;
                        changed = true;
                    } else {
                        changed |= self.limit_reached("Size limit reached (65536 bytes)");
                    }
                }
                '\u{08}' => {
                    if self.edit.backspace() {
                        self.dirty = true;
                        changed = true;
                    }
                }
                c if c >= ' ' && c != '\u{7f}' => {
                    if self.edit.insert_char(c) {
                        self.dirty = true;
                        changed = true;
                    } else {
                        changed |= self.limit_reached("Size limit reached (65536 bytes)");
                    }
                }
                _ => {}
            }
        }
        if changed {
            let _ = self.update_scroll(content);
        }
        changed
    }

    fn edit_path(&mut self, input: &str) -> bool {
        let mut changed = false;
        for c in input.chars() {
            match c {
                '\u{08}' => {
                    if self.path.backspace() {
                        changed = true;
                    }
                }
                c if c >= ' ' && c != '\u{7f}' => {
                    if self.path.insert_char(c) {
                        changed = true;
                    } else {
                        changed |= self.limit_reached("Path limit reached (128 bytes)");
                    }
                }
                _ => {}
            }
        }
        changed
    }
}

impl App for Notepad {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let l = layout(content);
        let pal = &win95::WIN95_PALETTE;
        win95::paint_button_labeled(canvas, l.new_btn, pal, "New", false, false, true, false);
        win95::paint_button_labeled(canvas, l.open_btn, pal, "Open", false, false, true, false);
        win95::paint_button_labeled(canvas, l.save_btn, pal, "Save", false, false, true, false);

        fill_clipped(canvas, l.path_field, l.path_field, win95::FIELD);
        win95::paint_bevel(canvas, l.path_field, false);
        let p_inner = inset(l.path_field, 4, 2);
        let pty = l.path_field.y
            + ((l.path_field.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
        win95::draw_text_aa(
            canvas,
            p_inner.x,
            pty,
            self.path.text(),
            win95::WINDOW_TEXT,
            p_inner,
        );
        if self.focus == Focus::Path {
            let cursor = self.path.cursor().min(self.path.len());
            let prefix = &self.path.text()[..cursor];
            let cx = p_inner.x + win95::text_width(prefix) as i32;
            fill_clipped(
                canvas,
                Rect {
                    x: cx,
                    y: l.path_field.y + 3,
                    w: 2,
                    h: l.path_field.h.saturating_sub(6),
                },
                p_inner,
                win95::WINDOW_TEXT,
            );
        }

        fill_clipped(canvas, l.editor, l.editor, win95::FIELD);
        win95::paint_bevel(canvas, l.editor, false);
        let inner = inset(l.editor, 4, 4);
        let rows = (inner.h / LINE_H as u32) as usize;
        let text = self.edit.text();
        let total = self.total_lines();
        let cursor_line = self.cursor_line();
        let max_scroll = total.saturating_sub(rows);
        let mut scroll = self.scroll.min(max_scroll);
        if rows > 0 {
            if cursor_line < scroll {
                scroll = cursor_line;
            } else if cursor_line >= scroll + rows {
                scroll = cursor_line + 1 - rows;
            }
            scroll = scroll.min(max_scroll);
            let mut y = inner.y;
            for line in text.split('\n').skip(scroll).take(rows) {
                win95::draw_text_aa(canvas, inner.x, y, line, win95::WINDOW_TEXT, inner);
                y += LINE_H;
            }
            if self.focus == Focus::Editor && cursor_line >= scroll && cursor_line - scroll < rows {
                let cursor = self.edit.cursor().min(text.len());
                let line_start = text[..cursor].rfind('\n').map(|i| i + 1).unwrap_or(0);
                let prefix = &text[line_start..cursor];
                let cx = inner.x + win95::text_width(prefix) as i32;
                let cy = inner.y + (cursor_line - scroll) as i32 * LINE_H;
                fill_clipped(
                    canvas,
                    Rect {
                        x: cx,
                        y: cy + 1,
                        w: 2,
                        h: (LINE_H - 2) as u32,
                    },
                    inner,
                    win95::WINDOW_TEXT,
                );
            }
        }

        let (line, col) = self.edit.line_col();
        let info = format!(
            "Ln {}, Col {} | {} chars | {}",
            line,
            col,
            self.edit.char_count(),
            if self.dirty { "modified" } else { "clean" }
        );
        let info_w = (win95::text_width(&info) + 14).min(l.status.w);
        let info_rect = Rect {
            x: l.status.x + l.status.w as i32 - info_w as i32,
            y: l.status.y,
            w: info_w,
            h: l.status.h,
        };
        let msg_w = l.status.w.saturating_sub(info_w).saturating_sub(2);
        if msg_w >= 4 {
            let msg_rect = Rect {
                x: l.status.x,
                y: l.status.y,
                w: msg_w,
                h: l.status.h,
            };
            win95::paint_status_panel(canvas, msg_rect);
            let clip = inset(msg_rect, 4, 2);
            let ty =
                msg_rect.y + ((msg_rect.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
            win95::draw_text_aa(canvas, clip.x, ty, &self.status, win95::WINDOW_TEXT, clip);
        }
        if info_w >= 4 {
            win95::paint_status_panel(canvas, info_rect);
            let clip = inset(info_rect, 4, 2);
            let ty =
                info_rect.y + ((info_rect.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
            win95::draw_text_aa(canvas, clip.x, ty, &info, win95::WINDOW_TEXT, clip);
        }
    }

    fn cursor_at(&self, local_x: i32, local_y: i32, env: &AppEnv) -> Option<u32> {
        let l = layout(env.content);
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        if point_in(l.editor, x, y) || point_in(l.path_field, x, y) {
            Some(CURSOR_SHAPE_TEXT)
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
        out: &mut Vec<AppAction>,
    ) -> bool {
        if button != 0 {
            return false;
        }
        let l = layout(env.content);
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        if point_in(l.new_btn, x, y) {
            return self.new_document();
        }
        if point_in(l.open_btn, x, y) {
            let raw = String::from(self.path.text());
            let _ = self.load(&raw, env.content, out);
            return true;
        }
        if point_in(l.save_btn, x, y) {
            return self.save(out);
        }
        if point_in(l.editor, x, y) {
            if self.focus != Focus::Editor {
                self.focus = Focus::Editor;
                return true;
            }
            return false;
        }
        if point_in(l.path_field, x, y) {
            if self.focus != Focus::Path {
                self.focus = Focus::Path;
                return true;
            }
            return false;
        }
        false
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        if key.ctrl && key.code == 0x1F {
            return self.save(out);
        }
        if key.ctrl && key.code == 0x31 {
            return self.new_document();
        }
        if key.code == 0x0F {
            self.focus = match self.focus {
                Focus::Editor => Focus::Path,
                Focus::Path => Focus::Editor,
            };
            return true;
        }
        let changed = match self.focus {
            Focus::Editor => match key.code {
                0x14B => self.edit.move_left(),
                0x14D => self.edit.move_right(),
                0x148 => self.edit.move_up(),
                0x150 => self.edit.move_down(),
                0x147 => self.edit.move_home(),
                0x14F => self.edit.move_end(),
                0x153 => self.edit.delete(),
                _ => false,
            },
            Focus::Path => match key.code {
                0x14B => self.path.move_left(),
                0x14D => self.path.move_right(),
                0x147 => self.path.move_home(),
                0x14F => self.path.move_end(),
                0x153 => self.path.delete(),
                _ => false,
            },
        };
        if changed {
            if self.focus == Focus::Editor {
                let _ = self.update_scroll(env.content);
            }
            return true;
        }
        false
    }

    fn text(&mut self, text: &str, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        match self.focus {
            Focus::Editor => self.edit_text(text, env.content),
            Focus::Path => self.edit_path(text),
        }
    }

    fn open_path(&mut self, path: &str, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        self.load(path, env.content, out)
    }
}

/// Create the Notepad application state.
pub fn new() -> Box<dyn App> {
    Box::new(Notepad::new_state())
}
