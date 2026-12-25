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
//! Event Viewer: read-only view of the shell's bounded in-memory event log.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use super::{App, AppAction, AppEnv, ColumnPress, ColumnState, EventRecord, KeyEvent};
use crate::desktop::Canvas;
use lucarne_core::{
    columns,
    selection::{clamp_scroll, move_selection, page_delta},
};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};
use vasistas_protocol::CURSOR_SHAPE_RESIZE_H;

const ROW_H: u32 = 18;
const HEADER_H: u32 = 18;
const SCROLL_W: u32 = 14;
const MAX_CATS: usize = 8;
const COLUMN_WEIGHTS: [u32; 3] = [4, 2, 3];

/// Create the Event Viewer application state.
pub fn new() -> Box<dyn App> {
    Box::new(EventsApp {
        selected: None,
        scroll: 0,
        filter: None,
        cols: ColumnState::with_key("events"),
    })
}

struct EventsApp {
    selected: Option<usize>,
    scroll: usize,
    filter: Option<&'static str>,
    cols: ColumnState,
}

struct Layout {
    filters: [Rect; MAX_CATS],
    filter_count: usize,
    list: Rect,
    details: Rect,
    refresh: Rect,
    note: Rect,
    cats: [&'static str; MAX_CATS],
}

fn hit(r: Rect, x: i32, y: i32) -> bool {
    let (x, y) = (x as i64, y as i64);
    x >= r.x as i64 && y >= r.y as i64 && x < r.x as i64 + r.w as i64 && y < r.y as i64 + r.h as i64
}

fn make_rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
    Rect { x, y, w, h }
}
fn intersect(a: Rect, b: Rect) -> Rect {
    let x0 = a.x.max(b.x) as i64;
    let y0 = a.y.max(b.y) as i64;
    let x1 = (a.x as i64 + a.w as i64).min(b.x as i64 + b.w as i64);
    let y1 = (a.y as i64 + a.h as i64).min(b.y as i64 + b.h as i64);
    if x1 <= x0 || y1 <= y0 {
        return make_rect(0, 0, 0, 0);
    }
    Rect {
        x: x0 as i32,
        y: y0 as i32,
        w: (x1 - x0) as u32,
        h: (y1 - y0) as u32,
    }
}

fn collect_categories(env: &AppEnv) -> ([&'static str; MAX_CATS], usize) {
    let mut cats = [""; MAX_CATS];
    cats[0] = "All";
    let mut n = 1usize;
    for ev in env.events {
        if n >= MAX_CATS {
            break;
        }
        if ev.source == "All" || cats[..n].iter().any(|c| *c == ev.source) {
            continue;
        }
        cats[n] = ev.source;
        n += 1;
    }
    (cats, n)
}

fn active_filter(filter: Option<&'static str>, env: &AppEnv) -> Option<&'static str> {
    let f = filter?;
    if env.events.iter().any(|e| e.source == f) {
        Some(f)
    } else {
        None
    }
}

fn layout(content: Rect, env: &AppEnv) -> Layout {
    let pad = 6u32;
    let left = content.x + pad as i32;
    let width = content.w.saturating_sub(pad * 2);
    let (cats, cat_count) = collect_categories(env);
    let filter_y = content.y + 5;
    let filter_h = 20u32;
    let mut filters = [make_rect(0, 0, 0, 0); MAX_CATS];
    if cat_count > 0 && width > 0 {
        let natural: u32 = cats[..cat_count]
            .iter()
            .map(|c| win95::text_width(c).saturating_add(16))
            .sum();
        let gap = 3u32;
        let total_avail = width.saturating_sub(gap * (cat_count as u32 - 1));
        let equal = total_avail / cat_count as u32;
        let use_natural = natural <= total_avail;
        let mut x = left;
        for i in 0..cat_count {
            let w = if use_natural {
                win95::text_width(cats[i])
                    .saturating_add(16)
                    .min(total_avail)
            } else {
                equal
            };
            filters[i] = make_rect(x, filter_y, w, filter_h);
            x = x.saturating_add(w as i32 + gap as i32);
        }
    }
    let refresh = make_rect(left, content.y + content.h as i32 - 25, 72, 22);
    let note = make_rect(
        left + 78,
        content.y + content.h as i32 - 25,
        width.saturating_sub(78),
        22,
    );
    let main_y = filter_y + filter_h as i32 + 5;
    let main_h = (refresh.y - 4 - main_y).max(0) as u32;
    let table_h = main_h * 58 / 100;
    let list = make_rect(left, main_y, width, table_h);
    let details = make_rect(
        left,
        main_y + table_h as i32 + 4,
        width,
        main_h.saturating_sub(table_h + 4),
    );
    Layout {
        filters,
        filter_count: cat_count,
        list,
        details,
        refresh,
        note,
        cats,
    }
}

fn list_rows_rect(list: Rect) -> Rect {
    make_rect(
        list.x,
        list.y + HEADER_H as i32,
        list.w,
        list.h.saturating_sub(HEADER_H),
    )
}

fn bar_rect(rows: Rect, count: usize, visible: usize) -> Option<Rect> {
    if count <= visible || rows.h < 32 {
        return None;
    }
    Some(make_rect(
        rows.x + rows.w as i32 - SCROLL_W as i32,
        rows.y,
        SCROLL_W,
        rows.h,
    ))
}

struct TableView {
    col_w: u32,
    widths: [u32; 3],
    rows: Rect,
    bar: Option<Rect>,
    hscroll: Option<Rect>,
    visible: usize,
}

fn table_view(list: Rect, count: usize, cols: &ColumnState) -> TableView {
    let full_rows = list_rows_rect(list);
    let mut rows = full_rows;
    let mut visible = ((rows.h / ROW_H) as usize).max(1);
    let mut bar = bar_rect(rows, count, visible);
    let mut col_w =
        list.w
            .saturating_sub(4)
            .saturating_sub(if bar.is_some() { SCROLL_W } else { 0 });
    let mut widths = [0u32; 3];
    cols.fitted_into(col_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, &mut widths);
    let mut content_w = columns::content_width(&widths);
    let mut hscroll = None;
    if content_w > col_w && full_rows.h > ROW_H {
        rows = make_rect(full_rows.x, full_rows.y, full_rows.w, full_rows.h - ROW_H);
        visible = ((rows.h / ROW_H) as usize).max(1);
        bar = bar_rect(rows, count, visible);
        col_w = list
            .w
            .saturating_sub(4)
            .saturating_sub(if bar.is_some() { SCROLL_W } else { 0 });
        cols.fitted_into(col_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, &mut widths);
        content_w = columns::content_width(&widths);
        if content_w > col_w {
            hscroll = Some(make_rect(
                list.x + 2,
                list.y + list.h as i32 - ROW_H as i32,
                col_w,
                ROW_H,
            ));
        }
    }
    TableView {
        col_w,
        widths,
        rows,
        bar,
        hscroll,
        visible,
    }
}

fn table_header(list: Rect, col_w: u32) -> Rect {
    make_rect(list.x + 2, list.y + 2, col_w, HEADER_H - 2)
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

fn count_filtered(events: &[EventRecord], filter: Option<&'static str>) -> usize {
    events
        .iter()
        .filter(|e| filter.map_or(true, |f| e.source == f))
        .count()
}

fn filtered_at<'a>(
    events: &'a [EventRecord],
    filter: Option<&'static str>,
    index: usize,
) -> Option<&'a EventRecord> {
    events
        .iter()
        .rev()
        .filter(|e| filter.map_or(true, |f| e.source == f))
        .nth(index)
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

fn effective_selection(selected: Option<usize>, count: usize) -> Option<usize> {
    if count == 0 {
        None
    } else {
        Some(selected.unwrap_or(0).min(count - 1))
    }
}

impl EventsApp {
    fn autofit_width(&self, divider: usize, env: &AppEnv) -> u32 {
        let labels = ["Time", "Source", "Message"];
        let mut max_px = win95::text_width(labels.get(divider).copied().unwrap_or(""));
        for ev in env.events.iter().take(1024) {
            let px = match divider {
                0 => 4u32.saturating_add(win95::text_width(&format_utc(ev.time_sec))),
                1 => 4u32.saturating_add(win95::text_width(ev.source)),
                2 => 4u32.saturating_add(win95::text_width(&ev.message)),
                _ => 0,
            };
            max_px = max_px.max(px);
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }

    fn set_filter(&mut self, filter: Option<&'static str>) {
        self.filter = filter;
        self.selected = None;
        self.scroll = 0;
    }

    fn cycle_filter(&mut self, env: &AppEnv, delta: i32) {
        let (cats, n) = collect_categories(env);
        if n == 0 {
            return;
        }
        let cur = active_filter(self.filter, env);
        let mut pos = cats[..n]
            .iter()
            .position(|c| *c == cur.unwrap_or("All"))
            .unwrap_or(0) as i32;
        pos = (pos + delta).rem_euclid(n as i32);
        let next = if pos == 0 {
            None
        } else {
            Some(cats[pos as usize])
        };
        self.set_filter(next);
    }
}

impl App for EventsApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content, env);
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        let view = table_view(lay.list, count, &self.cols);
        let visible = view.visible;
        let sel = effective_selection(self.selected, count);
        let scroll = clamp_scroll(self.scroll, sel, visible, count);
        let widths = view.widths;
        let content_w = columns::content_width(&widths);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, view.col_w)) as i32;

        // Filter buttons.
        for i in 0..lay.filter_count {
            let label = lay.cats[i];
            let is_active = if i == 0 {
                filter.is_none()
            } else {
                filter == Some(label)
            };
            win95::paint_tab(canvas, lay.filters[i], label, is_active);
        }
        // Table header and body.
        win95::paint_list_row(canvas, lay.list, false, false, true);
        win95::paint_frame(canvas, lay.list, pal, FrameStyle::SunkenBox);
        let bar = view.bar;
        let row_area = view.rows;
        let col_w = view.col_w;
        let time_w = widths[0];
        let source_w = widths[1];
        let msg_w = widths[2];
        let header = table_header(lay.list, col_w);
        let hx = header.x;
        let hy = header.y;
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(hx - scroll_x, hy, time_w, HEADER_H - 2),
            header,
            "Time",
            false,
        );
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(hx + time_w as i32 - scroll_x, hy, source_w, HEADER_H - 2),
            header,
            "Source",
            false,
        );
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(
                hx + (time_w + source_w) as i32 - scroll_x,
                hy,
                msg_w,
                HEADER_H - 2,
            ),
            header,
            "Message",
            false,
        );
        win95::paint_header_divider(
            canvas,
            header,
            hx + time_w as i32 - scroll_x,
            self.cols.highlighted() == Some(0),
        );
        win95::paint_header_divider(
            canvas,
            header,
            hx + (time_w + source_w) as i32 - scroll_x,
            self.cols.highlighted() == Some(1),
        );

        if count == 0 {
            let msg = if env.events.is_empty() {
                "No events recorded"
            } else {
                "No events for this filter"
            };
            win95::draw_text_aa(
                canvas,
                row_area.x + 8,
                row_area.y + 8,
                msg,
                win95::WINDOW_TEXT,
                row_area,
            );
        } else {
            let row_clip = make_rect(row_area.x + 2, row_area.y, col_w, row_area.h);
            for row in 0..visible {
                let idx = scroll + row;
                let Some(ev) = filtered_at(env.events, filter, idx) else {
                    break;
                };
                let ry = row_area.y + row as i32 * ROW_H as i32;
                if ry >= row_area.y + row_area.h as i32 {
                    break;
                }
                let row_rect = make_rect(row_area.x + 2, ry, col_w, ROW_H);
                let is_sel = sel == Some(idx);
                win95::paint_list_row(canvas, row_rect, is_sel, false, true);
                let color = if is_sel {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                let time = format_utc(ev.time_sec);
                let c_time = make_rect(
                    row_rect.x + 4 - scroll_x,
                    ry,
                    time_w.saturating_sub(4),
                    ROW_H,
                );
                let clip = intersect(c_time, row_clip);
                if clip.w > 0 {
                    win95::draw_text_aa(canvas, c_time.x, ry + 1, &time, color, clip);
                }
                let c_src = make_rect(row_rect.x + time_w as i32 - scroll_x, ry, source_w, ROW_H);
                let clip = intersect(c_src, row_clip);
                if clip.w > 0 {
                    win95::draw_text_aa(canvas, c_src.x + 4, ry + 1, ev.source, color, clip);
                }
                let c_msg = make_rect(
                    row_rect.x + (time_w + source_w) as i32 + 4 - scroll_x,
                    ry,
                    msg_w.saturating_sub(4),
                    ROW_H,
                );
                let clip = intersect(c_msg, row_clip);
                if clip.w > 0 {
                    win95::draw_text_aa(canvas, c_msg.x, ry + 1, &ev.message, color, clip);
                }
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
        if let Some(i) = self.cols.highlighted() {
            let mut edge = hx as i64;
            for w in widths.iter().take(i + 1) {
                edge += *w as i64;
            }
            let guide_clip = make_rect(row_area.x + 2, row_area.y, col_w, row_area.h);
            win95::paint_column_guide(canvas, guide_clip, edge as i32 - scroll_x, win95::SELECTION);
        }
        if let Some(hs) = view.hscroll {
            win95::paint_scrollbar_h(
                canvas,
                hs,
                pal,
                scroll_x,
                0,
                content_w.min(i32::MAX as u32) as i32,
                view.col_w.min(i32::MAX as u32) as i32,
            );
        }

        // Details pane.
        win95::paint_list_row(canvas, lay.details, false, false, true);
        win95::paint_frame(canvas, lay.details, pal, FrameStyle::SunkenBox);
        if let Some(idx) = sel {
            if let Some(ev) = filtered_at(env.events, filter, idx) {
                let clip = make_rect(
                    lay.details.x + 6,
                    lay.details.y + 4,
                    lay.details.w.saturating_sub(12),
                    lay.details.h.saturating_sub(8),
                );
                let lh = win95::font_line_height() as i32 + 2;
                let time = format_utc(ev.time_sec);
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    clip.y,
                    &format!("Time: {}", time),
                    win95::WINDOW_TEXT,
                    clip,
                );
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    clip.y + lh,
                    &format!("Source: {}", ev.source),
                    win95::WINDOW_TEXT,
                    clip,
                );
                let body_y = clip.y + 2 * lh + 2;
                let max_lines = ((clip.y + clip.h as i32 - body_y).max(0) / lh).max(0) as usize;
                if max_lines > 0 {
                    let lines = wrap_text(&ev.message, clip.w, max_lines.min(24));
                    let mut cy = body_y;
                    for line in lines {
                        if cy + lh > clip.y + clip.h as i32 {
                            break;
                        }
                        win95::draw_text_aa(canvas, clip.x, cy, &line, win95::WINDOW_TEXT, clip);
                        cy += lh;
                    }
                }
            }
        } else {
            win95::draw_text_aa(
                canvas,
                lay.details.x + 8,
                lay.details.y + 8,
                "No event selected",
                win95::DISABLED,
                lay.details,
            );
        }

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
            lay.note.x,
            lay.note.y + 4,
            "Read-only in-memory session log",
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
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let x = env.content.x + x;
        let y = env.content.y + y;
        let lay = layout(env.content, env);
        for i in 0..lay.filter_count {
            if hit(lay.filters[i], x, y) {
                let next = if i == 0 { None } else { Some(lay.cats[i]) };
                if next != self.filter {
                    self.set_filter(next);
                    return true;
                }
                return false;
            }
        }
        let filter0 = active_filter(self.filter, env);
        let count0 = count_filtered(env.events, filter0);
        let view0 = table_view(lay.list, count0, &self.cols);
        let col_w0 = view0.col_w;
        let header0 = table_header(lay.list, col_w0);
        let content_w0 = columns::content_width(&view0.widths);
        let scroll_x0 = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w0, col_w0)) as i32;
        if hit(header0, x, y) || hit(view0.rows, x, y) {
            match self.cols.press(
                col_w0,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                header0.x - scroll_x0,
                x,
                env.now_ns,
            ) {
                ColumnPress::None => {}
                ColumnPress::Drag(_) => return true,
                ColumnPress::AutoFit(i) => {
                    let w = self.autofit_width(i, env);
                    self.cols
                        .set_width(i, w, col_w0, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W);
                    return true;
                }
            }
        }
        if hit(lay.refresh, x, y) {
            let filter = active_filter(self.filter, env);
            let count = count_filtered(env.events, filter);
            let view = table_view(lay.list, count, &self.cols);
            let sel = effective_selection(self.selected, count);
            self.selected = sel;
            self.scroll = clamp_scroll(self.scroll, sel, view.visible, count);
            return true;
        }
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        let view = table_view(lay.list, count, &self.cols);
        let visible = view.visible;
        let sel = effective_selection(self.selected, count);
        if let Some(track) = view.hscroll {
            if hit(track, x, y) {
                return self.cols.hbar_press(track, x, content_w0, col_w0);
            }
        }
        if let Some(track) = view.bar {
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
        let row_area = view.rows;
        let row_w = view.col_w;
        if count > 0 && hit(row_area, x, y) && x < row_area.x + 2 + row_w as i32 {
            let ry = y - row_area.y;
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
        false
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        let lay = layout(env.content, env);
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        let view = table_view(lay.list, count, &self.cols);
        let col_w = view.col_w;
        let header = table_header(lay.list, col_w);
        if self.cols.dragging() {
            return self
                .cols
                .motion(col_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, x);
        }
        if self.cols.hbar_dragging() {
            if let Some(track) = view.hscroll {
                let content_w = columns::content_width(&view.widths);
                return self.cols.hbar_motion(track, x, content_w, col_w);
            }
            return false;
        }
        let content_w = columns::content_width(&view.widths);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, col_w)) as i32;
        self.cols.hover_update(
            col_w,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            header.x - scroll_x,
            x,
            hit(header, x, y) || hit(view.rows, x, y),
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
        let x = env.content.x + local_x;
        let y = env.content.y + local_y;
        let lay = layout(env.content, env);
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        let view = table_view(lay.list, count, &self.cols);
        let col_w = view.col_w;
        let header = table_header(lay.list, col_w);
        if !(hit(header, x, y) || hit(view.rows, x, y)) {
            return None;
        }
        let content_w = columns::content_width(&view.widths);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, col_w)) as i32;
        columns::hit_divider(
            &view.widths,
            header.x - scroll_x,
            x,
            columns::COLUMN_GRIP_TOLERANCE,
        )
        .map(|_| CURSOR_SHAPE_RESIZE_H)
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
        let lay = layout(env.content, env);
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        let view = table_view(lay.list, count, &self.cols);
        if env.shift {
            let content_w = columns::content_width(&view.widths);
            let dx = if delta > 0 { -32 } else { 32 };
            return self.cols.scroll_by(dx, content_w, view.col_w);
        }
        let visible = view.visible;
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
        let lay = layout(env.content, env);
        let filter = active_filter(self.filter, env);
        let count = count_filtered(env.events, filter);
        if key.code == 0x14B || key.code == 0x14D || key.code == 0x0F {
            let dir = if key.code == 0x14B { -1 } else { 1 };
            self.cycle_filter(env, dir);
            return true;
        }
        if count == 0 {
            return false;
        }
        let view = table_view(lay.list, count, &self.cols);
        let visible = view.visible;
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
