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
//! Calculator application: expression keypad, history and keyboard input.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::calc;
use lucarne_theme::{
    serenity::{Rect, Target as _},
    win95,
};

use super::{App, AppAction, AppEnv};
use crate::desktop::Canvas;

const MAX_EXPR: usize = 128;
const MAX_HISTORY: usize = 192;
const PAD: u32 = 8;
const DISPLAY_H: u32 = 64;
const HELP_H: u32 = 20;
const GAP: u32 = 4;

const KEYS: [&str; 20] = [
    "C", "BS", "%", "/", "7", "8", "9", "*", "4", "5", "6", "-", "1", "2", "3", "+", "+/-", "0",
    ".", "=",
];

struct Grid {
    x: i32,
    y: i32,
    btn_w: i32,
    btn_h: i32,
    gap: i32,
}

impl Grid {
    fn rect(&self, idx: usize) -> Rect {
        let col = (idx % 4) as i32;
        let row = (idx / 4) as i32;
        Rect {
            x: self.x + col * (self.btn_w + self.gap),
            y: self.y + row * (self.btn_h + self.gap),
            w: self.btn_w.max(0) as u32,
            h: self.btn_h.max(0) as u32,
        }
    }

    fn hit(&self, x: i32, y: i32) -> Option<usize> {
        (0..KEYS.len()).find(|&idx| point_in(self.rect(idx), x, y))
    }
}

struct Layout {
    display: Rect,
    help: Rect,
    grid: Grid,
}

fn layout(content: Rect) -> Layout {
    let inner_w = content.w.saturating_sub(2 * PAD);
    let left = content.x + PAD as i32;
    let top = content.y + PAD as i32;
    let bottom = content.y + content.h as i32 - PAD as i32;
    let display = Rect {
        x: left,
        y: top,
        w: inner_w,
        h: DISPLAY_H.min(content.h),
    };
    let help = Rect {
        x: left,
        y: bottom - HELP_H as i32,
        w: inner_w,
        h: HELP_H,
    };
    let grid_top = top + DISPLAY_H as i32 + 8;
    let grid_bottom = help.y - 8;
    let grid_h = (grid_bottom - grid_top).max(0);
    let gap = GAP as i32;
    let btn_w = (inner_w as i32 - 3 * gap) / 4;
    let btn_h = (grid_h - 4 * gap) / 5;
    Layout {
        display,
        help,
        grid: Grid {
            x: left,
            y: grid_top,
            btn_w,
            btn_h,
            gap,
        },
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

fn is_operator(c: char) -> bool {
    matches!(c, '+' | '-' | '*' | '/' | '%' | '^')
}

fn is_input_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, '.' | '(' | ')' | '+' | '-' | '*' | '/' | '%' | '^')
}

fn is_simple_number(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let start = if matches!(bytes[0], b'+' | b'-') {
        1
    } else {
        0
    };
    if start >= bytes.len() {
        return false;
    }
    let mut digits = 0usize;
    for &b in &bytes[start..] {
        if b.is_ascii_digit() {
            digits += 1;
        } else if b != b'.' {
            return false;
        }
    }
    digits > 0
}

fn truncate_utf8(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
    s
}

struct Calculator {
    expression: String,
    history: String,
    error: String,
    just_evaluated: bool,
    hovered: Option<usize>,
    pressed: Option<usize>,
}

impl Calculator {
    fn new_state() -> Self {
        Self {
            expression: String::new(),
            history: String::new(),
            error: String::new(),
            just_evaluated: false,
            hovered: None,
            pressed: None,
        }
    }

    fn clear(&mut self) {
        self.expression.clear();
        self.history.clear();
        self.error.clear();
        self.just_evaluated = false;
    }

    fn input_char(&mut self, c: char) -> bool {
        if !is_input_char(c) {
            return false;
        }
        self.error.clear();
        if self.just_evaluated {
            if is_operator(c) {
                self.just_evaluated = false;
            } else if c.is_ascii_digit() || c == '.' || c == '(' {
                self.expression.clear();
                self.just_evaluated = false;
            } else {
                return false;
            }
        }
        if self.expression.len() + c.len_utf8() <= MAX_EXPR {
            self.expression.push(c);
        } else {
            self.error = String::from("expression limit reached");
        }
        true
    }

    fn backspace(&mut self) -> bool {
        let had_error = !self.error.is_empty();
        self.error.clear();
        let popped = self.expression.pop().is_some();
        self.just_evaluated = false;
        popped || had_error
    }

    fn toggle_leading_sign(&mut self) -> bool {
        if self.expression.starts_with('-') {
            self.expression.remove(0);
        } else if self.expression.starts_with('+') {
            self.expression.remove(0);
            if self.expression.len() + 1 <= MAX_EXPR {
                self.expression.insert(0, '-');
            }
        } else if self.expression.len() + 1 <= MAX_EXPR {
            self.expression.insert(0, '-');
        }
        true
    }

    fn toggle_sign(&mut self) -> bool {
        self.error.clear();
        if self.expression == "-" || self.expression == "+" {
            self.expression.clear();
            return true;
        }
        if self.just_evaluated || is_simple_number(&self.expression) {
            return self.toggle_leading_sign();
        }
        if self.expression.is_empty() {
            if self.expression.len() + 1 <= MAX_EXPR {
                self.expression.push('-');
            }
            return true;
        }
        if let Some(last) = self.expression.chars().last() {
            if is_operator(last) || last == '(' {
                if self.expression.len() + 1 <= MAX_EXPR {
                    self.expression.push('-');
                }
                return true;
            }
        }
        false
    }

    fn evaluate(&mut self) -> bool {
        if self.expression.is_empty() {
            self.error = String::from("empty expression");
            self.just_evaluated = false;
            return true;
        }
        match calc::eval(&self.expression) {
            Ok(v) => {
                let result = calc::format_result(v);
                let mut hist = String::with_capacity(self.expression.len() + result.len() + 3);
                hist.push_str(&self.expression);
                hist.push_str(" = ");
                hist.push_str(&result);
                self.history = truncate_utf8(hist, MAX_HISTORY);
                self.expression = result;
                self.error.clear();
                self.just_evaluated = true;
            }
            Err(e) => {
                self.error = format!("{}", e);
                self.just_evaluated = false;
            }
        }
        true
    }

    fn activate(&mut self, idx: usize) {
        let Some(label) = KEYS.get(idx).copied() else {
            return;
        };
        match label {
            "C" => self.clear(),
            "BS" => {
                self.backspace();
            }
            "+/-" => {
                self.toggle_sign();
            }
            "=" => {
                self.evaluate();
            }
            other => {
                for c in other.chars() {
                    self.input_char(c);
                }
            }
        }
    }
}

impl App for Calculator {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let l = layout(content);
        fill_clipped(canvas, l.display, l.display, win95::FIELD);
        win95::paint_bevel(canvas, l.display, false);
        let inner = inset(l.display, 4, 2);
        if !self.history.is_empty() {
            win95::draw_text_aa(
                canvas,
                inner.x,
                l.display.y + 6,
                &self.history,
                win95::SHADOW,
                inner,
            );
        }
        let main = if self.expression.is_empty() {
            "0"
        } else {
            self.expression.as_str()
        };
        let tw = win95::text_width(main) as i64;
        let mx =
            (inner.x as i64 + inner.w as i64 - tw).clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        win95::draw_text_aa_bold(
            canvas,
            mx,
            l.display.y + 30,
            main,
            win95::WINDOW_TEXT,
            inner,
        );

        for (idx, label) in KEYS.iter().enumerate() {
            let rect = l.grid.rect(idx);
            win95::paint_button_labeled(
                canvas,
                rect,
                &win95::WIN95_PALETTE,
                label,
                self.pressed == Some(idx),
                self.hovered == Some(idx),
                true,
                false,
            );
        }

        let help_y = l.help.y + ((l.help.h as i32 - win95::font_line_height() as i32).max(0)) / 2;
        if self.error.is_empty() {
            win95::draw_text_aa(
                canvas,
                l.help.x + 2,
                help_y,
                "Enter = evaluate",
                win95::WINDOW_TEXT,
                l.help,
            );
        } else {
            win95::draw_text_aa(
                canvas,
                l.help.x + 2,
                help_y,
                "Error: ",
                win95::WINDOW_TEXT,
                l.help,
            );
            let ex = l.help.x + 2 + win95::text_width("Error: ") as i32;
            win95::draw_text_aa(canvas, ex, help_y, &self.error, win95::WINDOW_TEXT, l.help);
        }
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let l = layout(env.content);
        let hit = l.grid.hit(env.content.x + local_x, env.content.y + local_y);
        if hit != self.hovered {
            self.hovered = hit;
            true
        } else {
            false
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
        let l = layout(env.content);
        if let Some(idx) = l.grid.hit(env.content.x + local_x, env.content.y + local_y) {
            self.pressed = Some(idx);
            self.hovered = Some(idx);
            self.activate(idx);
            return true;
        }
        let mut changed = self.pressed.take().is_some();
        if self.hovered.take().is_some() {
            changed = true;
        }
        changed
    }

    fn pointer_release(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if button != 0 {
            return false;
        }
        self.pressed.take().is_some()
    }

    fn text(&mut self, text: &str, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let mut changed = false;
        for c in text.chars() {
            match c {
                '\n' => {
                    changed |= self.evaluate();
                }
                '\u{08}' => {
                    changed |= self.backspace();
                }
                'c' | 'C' => {
                    self.clear();
                    changed = true;
                }
                '=' => {
                    changed |= self.evaluate();
                }
                c if is_input_char(c) => {
                    changed |= self.input_char(c);
                }
                _ => {}
            }
        }
        changed
    }
}

/// Create the Calculator application state.
pub fn new() -> Box<dyn App> {
    Box::new(Calculator::new_state())
}
