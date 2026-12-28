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

//! Startup login screen: choose a desktop theme or one application.
//!
//! The list is exhaustive and fixed: three desktop interfaces (Win95,
//! Serenity Classic, CDE Motif) followed by `WinKind::ALL`. No account or
//! credential is involved; the screen only selects what the desktop shows
//! next. Selection, scrolling and double-click launch are bounded and
//! clamped, and the panel is sized to scroll on short displays.

use alloc::format;
use lucarne_theme::{
    serenity::{Rect as ThemeRect, Target},
    win95,
};

use crate::{
    apps::{self, WinKind},
    desktop::{point_in, Canvas, ThemeKind},
};

/// Fixed upper bound for the login interface list.
pub const MAX_LOGIN_ENTRIES: usize = 32;
/// Three desktop interfaces plus every application in `WinKind::ALL`.
pub const LOGIN_ENTRY_COUNT: usize = 3 + WinKind::ALL.len();
const _: () = assert!(LOGIN_ENTRY_COUNT <= MAX_LOGIN_ENTRIES);

const PANEL_W: u32 = 560;
const PANEL_MAX_H: u32 = 680;
const ROW_H: u32 = 24;
const HEADER_H: u32 = 26;
const PAD: i32 = 10;
const LOGIN_BTN_W: u32 = 110;
const LOGIN_BTN_H: u32 = 26;
const DOUBLE_CLICK_NS: u64 = 500_000_000;
const HOVER_BG: u32 = 0xE4EEF8;

/// What confirming one login row launches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LoginTarget {
    Desktop(ThemeKind),
    App(WinKind),
}

#[derive(Clone, Copy)]
pub struct LoginEntry {
    pub label: &'static str,
    pub icon: win95::WindowIcon,
    pub target: LoginTarget,
}

const fn blank_entry() -> LoginEntry {
    LoginEntry {
        label: "",
        icon: win95::WindowIcon::Generic,
        target: LoginTarget::Desktop(ThemeKind::Win95),
    }
}

#[derive(Clone, Copy)]
struct Layout {
    panel: ThemeRect,
    interior: ThemeRect,
    list: ThemeRect,
    scrollbar: Option<ThemeRect>,
    visible_rows: usize,
    button: ThemeRect,
}

fn layout(screen_w: u32, screen_h: u32, count: usize) -> Layout {
    let w = PANEL_W.min(screen_w.saturating_sub(16)).max(1);
    let h = PANEL_MAX_H.min(screen_h.saturating_sub(24)).max(1);
    let x = screen_w.saturating_sub(w) as i32 / 2;
    let y = screen_h.saturating_sub(h) as i32 / 2;
    let panel = ThemeRect { x, y, w, h };
    let interior = ThemeRect {
        x: x + win95::BORDER as i32,
        y: y + win95::BORDER as i32 + win95::TITLE_H as i32,
        w: w.saturating_sub(2 * win95::BORDER),
        h: h.saturating_sub(2 * win95::BORDER + win95::TITLE_H),
    };
    let ix = interior.x + PAD;
    let iy = interior.y + PAD;
    let inner_w = interior.w.saturating_sub(2 * PAD as u32);
    let inner_h = interior.h.saturating_sub(2 * PAD as u32);
    let bw = LOGIN_BTN_W.min(inner_w).max(1);
    let bh = LOGIN_BTN_H.min(inner_h).max(1);
    let button = ThemeRect {
        x: ix + (inner_w.saturating_sub(bw)) as i32,
        y: iy + (inner_h.saturating_sub(bh)) as i32,
        w: bw,
        h: bh,
    };
    let list_top = iy + HEADER_H as i32;
    let list_bottom = (button.y - 6).max(list_top);
    let list_h = (list_bottom - list_top).max(0) as u32;
    let full_list = ThemeRect {
        x: ix,
        y: list_top,
        w: inner_w,
        h: list_h,
    };
    let visible_rows = ((list_h / ROW_H) as usize).max(1);
    let need_scrollbar = count > visible_rows;
    let list = if need_scrollbar {
        ThemeRect {
            w: full_list.w.saturating_sub(18),
            ..full_list
        }
    } else {
        full_list
    };
    let scrollbar = if need_scrollbar {
        Some(ThemeRect {
            x: ix + inner_w.saturating_sub(16) as i32,
            y: list_top,
            w: 16,
            h: list_h,
        })
    } else {
        None
    };
    Layout {
        panel,
        interior,
        list,
        scrollbar,
        visible_rows,
        button,
    }
}

fn fill<T: Target + ?Sized>(t: &mut T, rect: ThemeRect, color: u32) {
    if rect.w == 0 || rect.h == 0 {
        return;
    }
    let x0 = rect.x.max(0) as u32;
    let y0 = rect.y.max(0) as u32;
    let x1 = (rect.x as i64 + rect.w as i64).min(t.width() as i64).max(0) as u32;
    let y1 = (rect.y as i64 + rect.h as i64)
        .min(t.height() as i64)
        .max(0) as u32;
    for y in y0..y1 {
        for x in x0..x1 {
            t.put(x, y, color);
        }
    }
}

fn build_entries() -> ([LoginEntry; MAX_LOGIN_ENTRIES], usize) {
    let mut entries = [blank_entry(); MAX_LOGIN_ENTRIES];
    let mut count = 0usize;
    let desktops = [
        (
            "Windows 95 Desktop",
            win95::WindowIcon::Settings,
            ThemeKind::Win95,
        ),
        (
            "Serenity Classic Desktop",
            win95::WindowIcon::Generic,
            ThemeKind::Serenity,
        ),
        (
            "CDE Motif Desktop",
            win95::WindowIcon::Maintenance,
            ThemeKind::Cde,
        ),
    ];
    for (label, icon, theme) in desktops {
        if count < MAX_LOGIN_ENTRIES {
            entries[count] = LoginEntry {
                label,
                icon,
                target: LoginTarget::Desktop(theme),
            };
            count += 1;
        }
    }
    for kind in WinKind::ALL {
        if count >= MAX_LOGIN_ENTRIES {
            break;
        }
        let meta = apps::meta(kind);
        entries[count] = LoginEntry {
            label: meta.title,
            icon: meta.icon,
            target: LoginTarget::App(kind),
        };
        count += 1;
    }
    (entries, count)
}

pub struct Login {
    screen_w: u32,
    screen_h: u32,
    entries: [LoginEntry; MAX_LOGIN_ENTRIES],
    count: usize,
    selected: usize,
    scroll: usize,
    hover: Option<usize>,
    hover_login: bool,
    last_click_row: Option<usize>,
    last_click_ns: u64,
    launch: Option<LoginTarget>,
}

impl Login {
    pub fn new(screen_w: u32, screen_h: u32) -> Self {
        let (entries, count) = build_entries();
        Self {
            screen_w,
            screen_h,
            entries,
            count,
            selected: 0,
            scroll: 0,
            hover: None,
            hover_login: false,
            last_click_row: None,
            last_click_ns: 0,
            launch: None,
        }
    }

    /// Fit the login panel to a new screen size.
    pub fn resize(&mut self, screen_w: u32, screen_h: u32) {
        self.screen_w = screen_w.max(1);
        self.screen_h = screen_h.max(1);
        self.hover = None;
        self.hover_login = false;
        self.last_click_row = None;
        self.last_click_ns = 0;
        self.ensure_visible();
    }

    pub fn take_launch(&mut self) -> Option<LoginTarget> {
        self.launch.take()
    }

    fn layout(&self) -> Layout {
        layout(self.screen_w, self.screen_h, self.count)
    }

    fn row_at(&self, lay: &Layout, px: i32, py: i32) -> Option<usize> {
        if !point_in(lay.list, px, py) {
            return None;
        }
        let rel = py - lay.list.y;
        if rel < 0 {
            return None;
        }
        let row = (rel / ROW_H as i32) as usize;
        let index = self.scroll.checked_add(row)?;
        if index < self.count {
            Some(index)
        } else {
            None
        }
    }

    fn ensure_visible(&mut self) {
        let lay = self.layout();
        let max_scroll = self.count.saturating_sub(lay.visible_rows);
        if self.selected < self.scroll {
            self.scroll = self.selected;
        }
        if self.selected >= self.scroll.saturating_add(lay.visible_rows) {
            self.scroll = self.selected + 1 - lay.visible_rows;
        }
        self.scroll = self.scroll.min(max_scroll);
    }

    fn launch_selected(&mut self) {
        if let Some(entry) = self.entries.get(self.selected) {
            self.launch = Some(entry.target);
        }
    }

    pub fn pointer_motion(&mut self, px: i32, py: i32) -> bool {
        let lay = self.layout();
        let hover = self.row_at(&lay, px, py);
        let hover_login = point_in(lay.button, px, py);
        if hover != self.hover || hover_login != self.hover_login {
            self.hover = hover;
            self.hover_login = hover_login;
            true
        } else {
            false
        }
    }

    pub fn pointer_press(&mut self, px: i32, py: i32, button: u8, now_ns: u64) -> bool {
        if button != 0 {
            return false;
        }
        let lay = self.layout();
        if point_in(lay.button, px, py) {
            self.last_click_row = None;
            self.launch_selected();
            return true;
        }
        let Some(index) = self.row_at(&lay, px, py) else {
            return false;
        };
        let is_double = self.last_click_row == Some(index)
            && now_ns.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS;
        if is_double {
            self.selected = index;
            self.launch = self.entries.get(index).map(|e| e.target);
            self.last_click_row = None;
            self.last_click_ns = 0;
        } else {
            self.selected = index;
            self.last_click_row = Some(index);
            self.last_click_ns = now_ns;
        }
        self.ensure_visible();
        true
    }

    pub fn pointer_axis(&mut self, _px: i32, _py: i32, delta: i32) -> bool {
        if delta == 0 {
            return false;
        }
        let lay = self.layout();
        let max_scroll = self.count.saturating_sub(lay.visible_rows);
        let step = if delta > 0 { -3 } else { 3 };
        let next = (self.scroll as i32 + step).clamp(0, max_scroll as i32) as usize;
        if next == self.scroll {
            return false;
        }
        self.scroll = next;
        self.hover = None;
        true
    }

    pub fn key_event(&mut self, code: u16, pressed: bool) -> bool {
        if !pressed {
            return false;
        }
        let lay = self.layout();
        let last = self.count.saturating_sub(1);
        match code {
            0x1C => {
                self.launch_selected();
                return true;
            }
            0x148 => self.selected = self.selected.saturating_sub(1),
            0x150 => self.selected = (self.selected + 1).min(last),
            0x147 => self.selected = 0,
            0x14F => self.selected = last,
            0x149 => self.selected = self.selected.saturating_sub(lay.visible_rows),
            0x151 => self.selected = (self.selected + lay.visible_rows).min(last),
            _ => return false,
        }
        self.ensure_visible();
        true
    }
}

/// Paint the whole login screen into `canvas`.
pub fn paint_login(login: &Login, canvas: &mut Canvas, clock: Option<&str>) {
    let screen = ThemeRect {
        x: 0,
        y: 0,
        w: canvas.width(),
        h: canvas.height(),
    };
    win95::paint_desktop(canvas, screen);

    let lay = layout(login.screen_w, login.screen_h, login.count);
    win95::paint_drop_shadow(canvas, lay.panel, screen);
    win95::paint_window_frame(canvas, lay.panel, "Lucarne Login", true);
    fill(canvas, lay.interior, win95::FACE);

    let line_h = win95::font_line_height() as i32;
    let ix = lay.interior.x + PAD;
    let inner_right = ix + lay.interior.w.saturating_sub(2 * PAD as u32) as i32;
    let header_y = lay.interior.y + PAD + (HEADER_H as i32 - line_h) / 2;
    let subtitle = "No account required - choose a graphical interface";
    let subtitle_clip = ThemeRect {
        x: ix,
        y: header_y,
        w: lay.interior.w.saturating_sub(2 * PAD as u32),
        h: HEADER_H,
    };
    win95::draw_text_aa(
        canvas,
        ix,
        header_y,
        subtitle,
        win95::WINDOW_TEXT,
        subtitle_clip,
    );

    let count_text = format!("{} interfaces", login.count);
    let mut right = inner_right;
    if let Some(clock) = clock {
        let cw = win95::text_width(clock) as i32;
        right -= cw;
        let clip = ThemeRect {
            x: right,
            y: header_y,
            w: cw.max(1) as u32,
            h: HEADER_H,
        };
        win95::draw_text_aa(canvas, right, header_y, clock, win95::WINDOW_TEXT, clip);
        right -= 16;
    }
    let count_w = win95::text_width(&count_text) as i32;
    let count_x = right - count_w;
    let count_clip = ThemeRect {
        x: count_x,
        y: header_y,
        w: count_w.max(1) as u32,
        h: HEADER_H,
    };
    win95::draw_text_aa(
        canvas,
        count_x,
        header_y,
        &count_text,
        win95::WINDOW_TEXT,
        count_clip,
    );

    fill(canvas, lay.list, win95::FACE);
    let pal = win95::WIN95_PALETTE;
    let scroll = login.scroll.min(login.count);
    let end = (scroll + lay.visible_rows).min(login.count);
    for index in scroll..end {
        let Some(entry) = login.entries.get(index) else {
            break;
        };
        let row_top = lay.list.y + (index - scroll) as i32 * ROW_H as i32;
        let row_h = (lay.list.y + lay.list.h as i32 - row_top).clamp(0, ROW_H as i32) as u32;
        if row_h < 2 {
            break;
        }
        let row = ThemeRect {
            x: lay.list.x,
            y: row_top,
            w: lay.list.w,
            h: row_h,
        };
        let selected = index == login.selected;
        let hovered = login.hover == Some(index);
        if selected {
            win95::paint_list_row(canvas, row, true, false, true);
        } else if hovered {
            win95::paint_list_row(canvas, row, false, false, true);
            fill(canvas, row, HOVER_BG);
        } else {
            win95::paint_list_row(canvas, row, false, false, true);
        }
        let text_color = if selected {
            win95::SELECTION_TEXT
        } else {
            win95::WINDOW_TEXT
        };
        let icon_y = row.y + (row.h as i32 - 16) / 2;
        win95::paint_icon16(canvas, row.x + 6, icon_y, entry.icon);
        let text_x = row.x + 28;
        let ty = row.y + (row.h as i32 - line_h) / 2;
        let clip = ThemeRect {
            x: text_x,
            y: row.y,
            w: row.w.saturating_sub(32),
            h: row.h,
        };
        win95::draw_text_aa(canvas, text_x, ty, entry.label, text_color, clip);
    }

    if let Some(sb) = lay.scrollbar {
        win95::paint_scrollbar(
            canvas,
            sb,
            &pal,
            scroll as i32,
            0,
            login.count as i32,
            lay.visible_rows as i32,
        );
    }

    let button_y = lay.button.y + (lay.button.h as i32 - line_h) / 2;
    let btn_label = "Log In";
    win95::paint_button_labeled(
        canvas,
        lay.button,
        &pal,
        btn_label,
        false,
        login.hover_login,
        true,
        true,
    );

    let hints = "Up/Down select, Enter login, wheel scroll";
    let hints_w = lay.button.x - 8 - ix;
    if hints_w > 16 {
        let clip = ThemeRect {
            x: ix,
            y: button_y,
            w: hints_w as u32,
            h: lay.button.h,
        };
        win95::draw_text_aa(canvas, ix, button_y, hints, win95::WINDOW_TEXT, clip);
    }
}
