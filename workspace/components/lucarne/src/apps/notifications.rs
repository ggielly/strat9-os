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
//! Notifications centre: in-memory session history, newest first.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::selection::{clamp_scroll, move_selection, page_delta};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};

use super::{App, AppAction, AppEnv, ConfigChange, KeyEvent, Notification, WinKind};
use crate::desktop::Canvas;

const ROW_H: u32 = 34;
const SCROLL_W: u32 = 14;

/// Create the Notifications application state.
pub fn new() -> Box<dyn App> {
    Box::new(NotificationsApp {
        selected: None,
        scroll: 0,
    })
}

struct NotificationsApp {
    selected: Option<usize>,
    scroll: usize,
}

struct Layout {
    list: Rect,
    details: Rect,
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
    let pad = 8u32;
    let left = content.x + pad as i32;
    let width = content.w.saturating_sub(pad * 2);
    let note_y = content.y + 5;
    let btn_h = 22u32;
    let btn_y = content.y + content.h as i32 - 5 - btn_h as i32;
    let main_y = note_y + 18;
    let main_h = (btn_y - 4 - main_y).max(0) as u32;
    let gap: u32 = 6;
    let bw = width.saturating_sub(gap * 2) / 3;
    let buttons = [
        make_rect(left, btn_y, bw, btn_h),
        make_rect(left + (bw + gap) as i32, btn_y, bw, btn_h),
        make_rect(left + 2 * (bw + gap) as i32, btn_y, bw, btn_h),
    ];
    let (list, details) = if width >= 400 && main_h >= 40 {
        let lw = width * 52 / 100;
        (
            make_rect(left, main_y, lw.saturating_sub(3), main_h),
            make_rect(
                left + lw as i32 + 3,
                main_y,
                width.saturating_sub(lw + 3),
                main_h,
            ),
        )
    } else {
        let top_h = main_h * 48 / 100;
        (
            make_rect(left, main_y, width, top_h),
            make_rect(
                left,
                main_y + top_h as i32 + 4,
                width,
                main_h.saturating_sub(top_h + 4),
            ),
        )
    };
    Layout {
        list,
        details,
        buttons,
    }
}

fn visible_rows(list: Rect) -> usize {
    ((list.h / ROW_H) as usize).max(1)
}

fn scrollbar_rect(list: Rect, count: usize, visible: usize) -> Option<Rect> {
    if count <= visible || list.h < 32 {
        return None;
    }
    Some(make_rect(
        list.x + list.w as i32 - SCROLL_W as i32,
        list.y,
        SCROLL_W,
        list.h,
    ))
}

fn click_scrollbar(track: Rect, y: i32, scroll: usize, count: usize, visible: usize) -> usize {
    let page = page_delta(visible);
    let next = if y < track.y + 16 {
        scroll.saturating_sub(1)
    } else if y >= track.y + track.h as i32 - 16 {
        scroll.saturating_add(1)
    } else if y < track.y + track.h as i32 / 2 {
        scroll.saturating_sub(page)
    } else {
        scroll.saturating_add(page)
    };
    clamp_scroll(next, None, visible, count)
}

fn format_utc(sec: i64) -> String {
    let days = sec.div_euclid(86_400).clamp(-36_524_000, 36_524_000);
    let sod = sec.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year,
        month,
        day,
        sod / 3_600,
        (sod % 3_600) / 60,
        sod % 60
    )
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

fn draw_wrapped(
    canvas: &mut Canvas,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    clip: Rect,
    text: &str,
    color: u32,
    max_lines: usize,
) {
    let lines = wrap_text(text, w, max_lines);
    let lh = win95::font_line_height() as i32 + 2;
    let mut cy = y;
    for line in lines {
        if cy + lh - y > h as i32 {
            break;
        }
        win95::draw_text_aa(canvas, x, cy, &line, color, clip);
        cy += lh;
    }
}

fn effective_selection(selected: Option<usize>, count: usize) -> Option<usize> {
    if count == 0 {
        None
    } else {
        Some(selected.unwrap_or(0).min(count - 1))
    }
}

fn item_at<'a>(env: &'a AppEnv, index: usize) -> Option<&'a Notification> {
    let len = env.notifications.len();
    if index >= len {
        return None;
    }
    env.notifications.get(len - 1 - index)
}

impl App for NotificationsApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content);
        let note_clip = make_rect(
            content.x + 8,
            content.y + 5,
            content.w.saturating_sub(16),
            16,
        );
        win95::draw_text_aa(
            canvas,
            content.x + 8,
            content.y + 5,
            "Notifications are in-memory for this session",
            win95::WINDOW_TEXT,
            note_clip,
        );

        win95::paint_list_row(canvas, lay.list, false, false, true);
        win95::paint_frame(canvas, lay.list, pal, FrameStyle::SunkenBox);
        win95::paint_list_row(canvas, lay.details, false, false, true);
        win95::paint_frame(canvas, lay.details, pal, FrameStyle::SunkenBox);

        let count = env.notifications.len();
        let visible = visible_rows(lay.list);
        let sel = effective_selection(self.selected, count);
        let scroll = clamp_scroll(self.scroll, sel, visible, count);
        let bar = scrollbar_rect(lay.list, count, visible);
        let row_w = lay
            .list
            .w
            .saturating_sub(if bar.is_some() { SCROLL_W } else { 0 });

        if count == 0 {
            win95::draw_text_aa(
                canvas,
                lay.list.x + 8,
                lay.list.y + 8,
                "No notifications",
                win95::WINDOW_TEXT,
                lay.list,
            );
        } else {
            for row in 0..visible {
                let idx = scroll + row;
                let Some(n) = item_at(env, idx) else {
                    break;
                };
                let ry = lay.list.y + 2 + row as i32 * ROW_H as i32;
                if ry >= lay.list.y + lay.list.h as i32 {
                    break;
                }
                let row_rect = make_rect(lay.list.x + 2, ry, row_w.saturating_sub(4), ROW_H - 2);
                let is_sel = sel == Some(idx);
                win95::paint_list_row(canvas, row_rect, is_sel, false, true);
                let color = if is_sel {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                let text_clip = make_rect(
                    row_rect.x + 4,
                    row_rect.y + 1,
                    row_rect.w.saturating_sub(8),
                    row_rect.h,
                );
                win95::draw_text_aa(canvas, text_clip.x, text_clip.y, &n.title, color, text_clip);
                let time = format_utc(n.time_sec);
                let tw = win95::text_width(&time) as i32;
                let tx = (text_clip.x + text_clip.w as i32 - tw).max(text_clip.x);
                win95::draw_text_aa(canvas, tx, text_clip.y, &time, color, text_clip);
                let body_y = text_clip.y + win95::font_line_height() as i32 + 1;
                let preview: String = n.body.chars().take(72).collect();
                win95::draw_text_aa(canvas, text_clip.x, body_y, &preview, color, text_clip);
            }
            if let Some(track) = bar {
                win95::paint_scrollbar(
                    canvas,
                    track,
                    pal,
                    scroll as i32,
                    0,
                    count as i32,
                    visible as i32,
                );
            }
        }

        // Details panel.
        if let Some(idx) = sel {
            if let Some(n) = item_at(env, idx) {
                let clip = make_rect(
                    lay.details.x + 6,
                    lay.details.y + 4,
                    lay.details.w.saturating_sub(12),
                    lay.details.h.saturating_sub(8),
                );
                let lh = win95::font_line_height() as i32 + 2;
                win95::draw_text_aa(canvas, clip.x, clip.y, &n.title, win95::WINDOW_TEXT, clip);
                let time = format_utc(n.time_sec);
                win95::draw_text_aa(canvas, clip.x, clip.y + lh, &time, win95::DISABLED, clip);
                let body_y = clip.y + 2 * lh + 2;
                let max_lines = ((clip.y + clip.h as i32 - body_y).max(0) / lh).max(0) as usize;
                if max_lines > 0 {
                    draw_wrapped(
                        canvas,
                        clip.x,
                        body_y,
                        clip.w,
                        clip.h.saturating_sub((2 * lh + 2) as u32),
                        clip,
                        &n.body,
                        win95::WINDOW_TEXT,
                        max_lines.min(32),
                    );
                }
            }
        } else {
            win95::draw_text_aa(
                canvas,
                lay.details.x + 8,
                lay.details.y + 8,
                "No notification selected",
                win95::DISABLED,
                lay.details,
            );
        }

        let labels = [
            if env.config.toasts {
                "Toasts: On"
            } else {
                "Toasts: Off"
            },
            "Open Settings",
            "Open Maintenance",
        ];
        for (i, label) in labels.iter().enumerate() {
            win95::paint_button_labeled(
                canvas,
                lay.buttons[i],
                pal,
                label,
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
        let count = env.notifications.len();
        let visible = visible_rows(lay.list);
        let sel = effective_selection(self.selected, count);

        if hit(lay.buttons[0], x, y) {
            out.push(AppAction::SetConfig(ConfigChange::ToggleToasts));
            return true;
        }
        if hit(lay.buttons[1], x, y) {
            out.push(AppAction::OpenApp(WinKind::Settings));
            return true;
        }
        if hit(lay.buttons[2], x, y) {
            out.push(AppAction::OpenApp(WinKind::Maintenance));
            return true;
        }
        if let Some(track) = scrollbar_rect(lay.list, count, visible) {
            if hit(track, x, y) {
                let next = click_scrollbar(
                    track,
                    y,
                    clamp_scroll(self.scroll, sel, visible, count),
                    count,
                    visible,
                );
                if next != self.scroll {
                    self.scroll = next;
                    return true;
                }
                return false;
            }
        }
        if hit(lay.list, x, y) && count > 0 {
            let row_w =
                lay.list
                    .w
                    .saturating_sub(if scrollbar_rect(lay.list, count, visible).is_some() {
                        SCROLL_W
                    } else {
                        0
                    });
            if row_w > 0
                && x >= lay.list.x + 2
                && x < lay.list.x + 2 + row_w.saturating_sub(4) as i32
            {
                let ry = y - (lay.list.y + 2);
                if ry >= 0 {
                    let row = (ry / ROW_H as i32) as usize;
                    let idx = clamp_scroll(self.scroll, sel, visible, count) + row;
                    if row < visible && idx < count {
                        self.selected = Some(idx);
                        self.scroll = clamp_scroll(self.scroll, Some(idx), visible, count);
                        return true;
                    }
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
        let lay = layout(env.content);
        let count = env.notifications.len();
        let visible = visible_rows(lay.list);
        let sel = effective_selection(self.selected, count);
        let cur = clamp_scroll(self.scroll, sel, visible, count);
        let next = if delta > 0 {
            cur.saturating_sub(3)
        } else {
            cur.saturating_add(3)
        };
        let next = clamp_scroll(next, sel, visible, count);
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
        let lay = layout(env.content);
        let count = env.notifications.len();
        if count == 0 {
            return false;
        }
        let visible = visible_rows(lay.list);
        let sel = effective_selection(self.selected, count);
        let next = match key.code {
            0x150 => move_selection(sel, count, 1),
            0x148 => move_selection(sel, count, -1),
            0x149 => move_selection(sel, count, -(page_delta(visible) as i32)),
            0x151 => move_selection(sel, count, page_delta(visible) as i32),
            0x147 => Some(0),
            0x14F => Some(count - 1),
            _ => return false,
        };
        self.selected = next;
        let scroll = clamp_scroll(self.scroll, self.selected, visible, count);
        let changed = next != sel || scroll != self.scroll;
        self.scroll = scroll;
        changed
    }
}
