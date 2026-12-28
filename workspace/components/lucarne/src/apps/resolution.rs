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
//! Screen resolution picker: lists `/dev/vasistas/modes` and requests a
//! compositor mode change.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use lucarne_core::modes::{parse_modes, VideoMode};
use lucarne_theme::{serenity::Rect, win95};
use vasistas_protocol::{ERROR_BAD_LENGTH, ERROR_BAD_STATE, ERROR_INTERNAL, ERROR_UNSUPPORTED};

use super::{App, AppAction, AppEnv, KeyEvent};
use crate::{desktop::Canvas, vfs};

const HEAD_Y: i32 = 10;
const CURRENT_Y: i32 = 30;
const HINT_Y: i32 = 52;
const ROWS_Y: i32 = 76;
const ROW_H: u32 = 24;
const ROW_STEP: i32 = 30;
const ERROR_BLOCK_H: i32 = 36;
const KEY_ESC: u16 = 0x01;
const KEY_ENTER: u16 = 0x1C;
const KEY_SPACE: u16 = 0x39;
const KEY_HOME: u16 = 0x147;
const KEY_UP: u16 = 0x148;
const KEY_LEFT: u16 = 0x14B;
const KEY_RIGHT: u16 = 0x14D;
const KEY_END: u16 = 0x14F;
const KEY_DOWN: u16 = 0x150;

pub struct Resolution {
    modes: Vec<VideoMode>,
    current: Option<VideoMode>,
    selected: usize,
    scroll: usize,
    hover: Option<usize>,
    error: Option<String>,
    pending: Option<VideoMode>,
}

/// Create the Screen Resolution window state.
pub fn new() -> Box<dyn App> {
    let mut app = Resolution {
        modes: Vec::new(),
        current: None,
        selected: 0,
        scroll: 0,
        hover: None,
        error: None,
        pending: None,
    };
    app.refresh(true);
    Box::new(app)
}

fn mode_error(code: u32) -> String {
    match code {
        ERROR_UNSUPPORTED => {
            String::from("Mode not supported by the display adapter\n(bootloader framebuffer?)")
        }
        ERROR_BAD_LENGTH => String::from("Invalid display mode"),
        ERROR_BAD_STATE => String::from("Only the desktop shell may change resolution"),
        ERROR_INTERNAL => String::from("Resolution change failed"),
        other => format!("Resolution change failed (error {})", other),
    }
}

fn row_rect(slot: usize, width: u32) -> Rect {
    Rect {
        x: 16,
        y: ROWS_Y + slot as i32 * ROW_STEP,
        w: 300.min(width.saturating_sub(32)),
        h: ROW_H,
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

fn in_rect(rect: Rect, x: i32, y: i32) -> bool {
    x >= rect.x && y >= rect.y && x < rect.x + rect.w as i32 && y < rect.y + rect.h as i32
}

fn fully_in_content(local: Rect, width: u32, height: u32) -> bool {
    local.x >= 0
        && local.y >= 0
        && local.x + local.w as i32 <= width as i32
        && local.y + local.h as i32 <= height as i32
}

impl Resolution {
    fn refresh(&mut self, clear_error: bool) {
        if clear_error {
            self.error = None;
        }
        match vfs::read_file("/dev/vasistas/modes", 4096) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let list = parse_modes(&text);
                self.modes = list.supported;
                self.current = list.current;
                if let Some(index) = self
                    .current
                    .and_then(|current| self.modes.iter().position(|&mode| mode == current))
                {
                    self.selected = index;
                } else if self.selected >= self.modes.len() {
                    self.selected = self.modes.len().saturating_sub(1);
                }
                self.scroll = 0;
            }
            Err(error) => {
                self.modes.clear();
                self.current = None;
                self.selected = 0;
                self.scroll = 0;
                self.error = Some(format!("/dev/vasistas/modes unavailable: {:?}", error));
            }
        }
    }

    fn visible_rows(&self, height: u32) -> usize {
        let available = (height as i32 - ROWS_Y - ERROR_BLOCK_H).max(0);
        let rows = (available / ROW_STEP).max(1) as usize;
        rows.min(self.modes.len().max(1))
    }

    fn ensure_visible(&mut self, height: u32) {
        let rows = self.visible_rows(height);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        }
        if self.selected >= self.scroll.saturating_add(rows) {
            self.scroll = self.selected + 1 - rows;
        }
        let max_scroll = self.modes.len().saturating_sub(rows);
        self.scroll = self.scroll.min(max_scroll);
    }

    fn row_at(&self, local_x: i32, local_y: i32, width: u32, height: u32) -> Option<usize> {
        let rows = self.visible_rows(height);
        let scroll = self.scroll.min(self.modes.len().saturating_sub(rows));
        for slot in 0..rows.min(self.modes.len().saturating_sub(scroll)) {
            let rect = row_rect(slot, width);
            if fully_in_content(rect, width, height) && in_rect(rect, local_x, local_y) {
                return Some(scroll + slot);
            }
        }
        None
    }

    fn apply(&mut self, index: usize, out: &mut Vec<AppAction>) -> bool {
        let Some(&mode) = self.modes.get(index) else {
            return false;
        };
        if self.pending.is_some() {
            return false;
        }
        self.selected = index;
        self.error = None;
        self.pending = Some(mode);
        out.push(AppAction::SetOutputMode {
            width: mode.width,
            height: mode.height,
        });
        true
    }
}

impl App for Resolution {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let x = content.x + 16;
        let palette = &win95::WIN95_PALETTE;
        let output = format!("Output resolution: {} x {}", env.output_w, env.output_h);
        win95::draw_text_aa_bold(canvas, x, content.y + HEAD_Y, &output, win95::WINDOW_TEXT, content);
        let current = match self.current {
            Some(mode) => format!("Current mode: {} x {}", mode.width, mode.height),
            None => String::from("Current mode: unknown"),
        };
        win95::draw_text_aa(
            canvas,
            x,
            content.y + CURRENT_Y,
            &current,
            win95::WINDOW_TEXT,
            content,
        );
        win95::draw_text_aa(
            canvas,
            x,
            content.y + HINT_Y,
            "Select a resolution (click or Up/Down, Enter applies):",
            win95::DISABLED,
            content,
        );
        let rows = self.visible_rows(content.h);
        let scroll = self.scroll.min(self.modes.len().saturating_sub(rows));
        for slot in 0..rows.min(self.modes.len().saturating_sub(scroll)) {
            let index = scroll + slot;
            let mode = self.modes[index];
            let local = row_rect(slot, content.w);
            if !fully_in_content(local, content.w, content.h) {
                continue;
            }
            let surf = on(content, local);
            let selected = self.selected == index;
            let hovered = self.hover == Some(index);
            let is_current = self.current == Some(mode);
            win95::paint_list_row(canvas, surf, selected, hovered, true);
            let radio = Rect {
                x: surf.x + 6,
                y: surf.y + (surf.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            win95::paint_radio_button(canvas, radio, palette, is_current, false);
            let text_color = if selected {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let ty = surf.y + ((surf.h as i32 - win95::font_line_height() as i32) / 2);
            let label = format!("{} x {}", mode.width, mode.height);
            win95::draw_text_aa(canvas, surf.x + 28, ty, &label, text_color, surf);
        }
        let msg_y = content.y + ROWS_Y + rows as i32 * ROW_STEP + 2;
        if let Some(error) = &self.error {
            for (line_index, line) in error.lines().enumerate() {
                win95::draw_text_aa(
                    canvas,
                    x,
                    msg_y + line_index as i32 * 16,
                    line,
                    win95::WINDOW_TEXT,
                    content,
                );
            }
        } else if let Some(pending) = self.pending {
            let msg = format!("Applying {} x {}...", pending.width, pending.height);
            win95::draw_text_aa(canvas, x, msg_y, &msg, win95::DISABLED, content);
        }
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let hover = self.row_at(local_x, local_y, env.content.w, env.content.h);
        if hover == self.hover {
            return false;
        }
        self.hover = hover;
        true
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
        let Some(index) = self.row_at(local_x, local_y, env.content.w, env.content.h) else {
            return false;
        };
        self.selected = index;
        self.apply(index, out);
        self.ensure_visible(env.content.h);
        true
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        let last = self.modes.len().saturating_sub(1);
        match key.code {
            KEY_ESC => false,
            KEY_UP => {
                self.selected = self.selected.saturating_sub(1);
                self.ensure_visible(env.content.h);
                true
            }
            KEY_DOWN => {
                self.selected = (self.selected + 1).min(last);
                self.ensure_visible(env.content.h);
                true
            }
            KEY_LEFT => {
                self.selected = self.selected.saturating_sub(1);
                self.ensure_visible(env.content.h);
                true
            }
            KEY_RIGHT => {
                self.selected = (self.selected + 1).min(last);
                self.ensure_visible(env.content.h);
                true
            }
            KEY_HOME => {
                self.selected = 0;
                self.ensure_visible(env.content.h);
                true
            }
            KEY_END => {
                self.selected = last;
                self.ensure_visible(env.content.h);
                true
            }
            KEY_ENTER | KEY_SPACE => self.apply(self.selected, out),
            _ => false,
        }
    }

    fn output_mode_result(&mut self, _width: u32, _height: u32, result: Result<(), u32>) -> bool {
        self.pending = None;
        match result {
            Ok(()) => {
                self.error = None;
                self.refresh(true);
            }
            Err(code) => {
                self.error = Some(mode_error(code));
            }
        }
        true
    }
}
