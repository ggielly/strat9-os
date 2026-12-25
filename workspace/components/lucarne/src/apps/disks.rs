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
//! Disk Management: read-only mount overview probed through the VFS.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use super::{App, AppAction, AppEnv, ColumnPress, ColumnState, KeyEvent, WinKind};
use crate::{desktop::Canvas, vfs};
use lucarne_core::{
    columns, path,
    procfs::format_bytes,
    selection::{clamp_scroll, move_selection, page_delta},
};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};
use vasistas_protocol::CURSOR_SHAPE_RESIZE_H;

const MOUNTS: [&str; 7] = ["/", "/ram", "/initfs", "/proc", "/dev", "/net", "/srv"];
const ROW_H: u32 = 18;
const HEADER_H: u32 = 18;
const SCROLL_W: u32 = 14;
const WALK_LIMIT: usize = 1024;
const COLUMN_WEIGHTS: [u32; 4] = [22, 30, 20, 28];

/// Create the Disk Management application state.
pub fn new() -> Box<dyn App> {
    Box::new(DisksApp {
        rows: load_rows(),
        selected: Some(0),
        scroll: 0,
        cols: ColumnState::with_key("disks"),
    })
}

struct VolumeRow {
    mount: &'static str,
    status: String,
    entries: Option<usize>,
    bytes: Option<u64>,
    truncated: bool,
    error: Option<String>,
}

struct DisksApp {
    rows: Vec<VolumeRow>,
    selected: Option<usize>,
    scroll: usize,
    cols: ColumnState,
}

struct Layout {
    buttons: [Rect; 3],
    table: Rect,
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

fn layout(content: Rect) -> Layout {
    let pad = 6u32;
    let left = content.x + pad as i32;
    let width = content.w.saturating_sub(pad * 2);
    let btn_y = content.y + 5;
    let btn_h = 22u32;
    let gap = 4u32;
    let labels = ["Refresh", "Open Files", "Open Disk Map"];
    let natural: u32 = labels
        .iter()
        .map(|l| win95::text_width(l).saturating_add(14))
        .sum();
    let avail = width.saturating_sub(gap * 2);
    let use_natural = natural <= avail;
    let equal = avail / 3;
    let mut buttons = [make_rect(0, 0, 0, 0); 3];
    let mut bx = left;
    for i in 0..3 {
        let w = if use_natural {
            win95::text_width(labels[i]).saturating_add(14).min(avail)
        } else {
            equal
        };
        buttons[i] = make_rect(bx, btn_y, w, btn_h);
        bx = bx.saturating_add(w as i32 + gap as i32);
    }
    let note_h = 30u32;
    let note_y = content.y + content.h as i32 - 4 - note_h as i32;
    let note = make_rect(left, note_y, width, note_h);
    let main_y = btn_y + btn_h as i32 + 5;
    let main_h = (note_y - 4 - main_y).max(0) as u32;
    let table_h = main_h * 56 / 100;
    let table = make_rect(left, main_y, width, table_h);
    let details = make_rect(
        left,
        main_y + table_h as i32 + 4,
        width,
        main_h.saturating_sub(table_h + 4),
    );
    Layout {
        buttons,
        table,
        details,
        note,
    }
}

fn rows_rect(table: Rect) -> Rect {
    make_rect(
        table.x,
        table.y + HEADER_H as i32,
        table.w,
        table.h.saturating_sub(HEADER_H),
    )
}

fn visible_rows(table: Rect) -> usize {
    ((rows_rect(table).h / ROW_H) as usize).max(1)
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
    widths: [u32; 4],
    rows: Rect,
    bar: Option<Rect>,
    hscroll: Option<Rect>,
    visible: usize,
}

fn table_view(table: Rect, count: usize, cols: &ColumnState) -> TableView {
    let full_rows = rows_rect(table);
    let mut rows = full_rows;
    let mut visible = ((rows.h / ROW_H) as usize).max(1);
    let mut bar = bar_rect(rows, count, visible);
    let mut col_w = table
        .w
        .saturating_sub(4 + if bar.is_some() { SCROLL_W } else { 0 });
    let mut widths = [0u32; 4];
    cols.fitted_into(col_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, &mut widths);
    let mut content_w = columns::content_width(&widths);
    let mut hscroll = None;
    if content_w > col_w && full_rows.h > ROW_H {
        rows = make_rect(full_rows.x, full_rows.y, full_rows.w, full_rows.h - ROW_H);
        visible = ((rows.h / ROW_H) as usize).max(1);
        bar = bar_rect(rows, count, visible);
        col_w = table
            .w
            .saturating_sub(4 + if bar.is_some() { SCROLL_W } else { 0 });
        cols.fitted_into(col_w, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W, &mut widths);
        content_w = columns::content_width(&widths);
        if content_w > col_w {
            hscroll = Some(make_rect(
                table.x + 2,
                table.y + table.h as i32 - ROW_H as i32,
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

fn table_header(table: Rect, col_w: u32) -> Rect {
    make_rect(table.x + 2, table.y + 2, col_w, HEADER_H - 2)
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

fn walk_size(path: &str, budget: &mut usize, depth: usize) -> u64 {
    if *budget == 0 || depth > 8 {
        return 0;
    }
    let Ok(entries) = vfs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries {
        if *budget == 0 {
            break;
        }
        *budget -= 1;
        let child = path::join(path, &entry.name);
        if entry.is_dir && !entry.is_link {
            total = total.saturating_add(walk_size(&child, budget, depth + 1));
        } else if let Ok(st) = vfs::stat(&child) {
            total = total.saturating_add(st.st_size);
        }
    }
    total
}

fn probe(mount: &'static str) -> VolumeRow {
    if !vfs::exists(mount) {
        return VolumeRow {
            mount,
            status: String::from("Absent"),
            entries: None,
            bytes: None,
            truncated: false,
            error: Some(String::from("Path does not exist")),
        };
    }
    if !vfs::is_dir(mount) {
        return VolumeRow {
            mount,
            status: String::from("Not a dir"),
            entries: None,
            bytes: None,
            truncated: false,
            error: Some(String::from("Path exists but is not a directory")),
        };
    }
    match vfs::read_dir(mount) {
        Ok(entries) => {
            let mut bytes = None;
            let mut truncated = false;
            if mount == "/ram" {
                let mut budget = WALK_LIMIT;
                let sum = walk_size(mount, &mut budget, 0);
                bytes = Some(sum);
                truncated = budget == 0;
            }
            VolumeRow {
                mount,
                status: String::from("Mounted"),
                entries: Some(entries.len()),
                bytes,
                truncated,
                error: None,
            }
        }
        Err(e) => VolumeRow {
            mount,
            status: String::from("Error"),
            entries: None,
            bytes: None,
            truncated: false,
            error: Some(format!("{:?}", e)),
        },
    }
}

fn load_rows() -> Vec<VolumeRow> {
    MOUNTS.iter().map(|m| probe(m)).collect()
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

impl DisksApp {
    fn autofit_width(&self, divider: usize) -> u32 {
        let labels = ["Mount", "Status", "Entries", "Bytes"];
        let mut max_px = win95::text_width(labels.get(divider).copied().unwrap_or(""));
        for v in self.rows.iter().take(1024) {
            let px = match divider {
                0 => 4u32.saturating_add(win95::text_width(v.mount)),
                1 => 4u32.saturating_add(win95::text_width(&v.status)),
                2 => {
                    let ent = v
                        .entries
                        .map(|n| format!("{}", n))
                        .unwrap_or_else(|| String::from("-"));
                    4u32.saturating_add(win95::text_width(&ent))
                }
                3 => {
                    let bytes = v
                        .bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| String::from("n/a"));
                    4u32.saturating_add(win95::text_width(&bytes))
                }
                _ => 0,
            };
            max_px = max_px.max(px);
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }

    fn clamp_state(&mut self, content: Rect) {
        let count = self.rows.len();
        let lay = layout(content);
        let visible = visible_rows(lay.table);
        self.selected = effective_selection(self.selected, count);
        self.scroll = clamp_scroll(self.scroll, self.selected, visible, count);
    }
}

impl App for DisksApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content);
        let labels = ["Refresh", "Open Files", "Open Disk Map"];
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

        win95::paint_list_row(canvas, lay.table, false, false, true);
        win95::paint_frame(canvas, lay.table, pal, FrameStyle::SunkenBox);
        let count = self.rows.len();
        let view = table_view(lay.table, count, &self.cols);
        let visible = view.visible;
        let sel = effective_selection(self.selected, count);
        let scroll = clamp_scroll(self.scroll, sel, visible, count);
        let bar = view.bar;
        let rows = view.rows;
        let col_w = view.col_w;
        let widths = view.widths;
        let content_w = columns::content_width(&widths);
        let scroll_x = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, col_w)) as i32;
        let mount_w = widths[0];
        let status_w = widths[1];
        let entries_w = widths[2];
        let bytes_w = widths[3];
        let header = table_header(lay.table, col_w);
        let hx = header.x;
        let hy = header.y;
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(hx - scroll_x, hy, mount_w, HEADER_H - 2),
            header,
            "Mount",
            false,
        );
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(hx + mount_w as i32 - scroll_x, hy, status_w, HEADER_H - 2),
            header,
            "Status",
            false,
        );
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(
                hx + (mount_w + status_w) as i32 - scroll_x,
                hy,
                entries_w,
                HEADER_H - 2,
            ),
            header,
            "Entries",
            true,
        );
        win95::paint_header_cell_clipped(
            canvas,
            make_rect(
                hx + (mount_w + status_w + entries_w) as i32 - scroll_x,
                hy,
                bytes_w,
                HEADER_H - 2,
            ),
            header,
            "Bytes",
            true,
        );
        let mut div_x = hx as i64;
        for (i, &w) in widths.iter().enumerate().take(3) {
            div_x += w as i64;
            win95::paint_header_divider(
                canvas,
                header,
                div_x as i32 - scroll_x,
                self.cols.highlighted() == Some(i),
            );
        }

        if count == 0 {
            win95::draw_text_aa(
                canvas,
                rows.x + 8,
                rows.y + 8,
                "No volumes",
                win95::WINDOW_TEXT,
                rows,
            );
        } else {
            let row_clip = make_rect(rows.x + 2, rows.y, col_w, rows.h);
            for row in 0..visible {
                let idx = scroll + row;
                let Some(v) = self.rows.get(idx) else {
                    break;
                };
                let ry = rows.y + row as i32 * ROW_H as i32;
                if ry >= rows.y + rows.h as i32 {
                    break;
                }
                let row_rect = make_rect(rows.x + 2, ry, col_w, ROW_H);
                let is_sel = sel == Some(idx);
                win95::paint_list_row(canvas, row_rect, is_sel, false, true);
                let color = if is_sel {
                    win95::SELECTION_TEXT
                } else {
                    win95::WINDOW_TEXT
                };
                let c_mount = make_rect(
                    row_rect.x + 4 - scroll_x,
                    ry,
                    mount_w.saturating_sub(4),
                    ROW_H,
                );
                let clip = intersect(c_mount, row_clip);
                if clip.w > 0 {
                    win95::draw_text_aa(canvas, c_mount.x, ry + 1, v.mount, color, clip);
                }
                let c_status =
                    make_rect(row_rect.x + mount_w as i32 - scroll_x, ry, status_w, ROW_H);
                let clip = intersect(c_status, row_clip);
                if clip.w > 0 {
                    win95::draw_text_aa(canvas, c_status.x + 4, ry + 1, &v.status, color, clip);
                }
                let c_ent = make_rect(
                    row_rect.x + (mount_w + status_w) as i32 - scroll_x,
                    ry,
                    entries_w,
                    ROW_H,
                );
                let ent = v
                    .entries
                    .map(|n| format!("{}", n))
                    .unwrap_or_else(|| String::from("-"));
                let clip = intersect(c_ent, row_clip);
                if clip.w > 0 {
                    let ent_w = win95::text_width(&ent) as i32;
                    win95::draw_text_aa(
                        canvas,
                        c_ent.x + c_ent.w as i32 - ent_w - 4,
                        ry + 1,
                        &ent,
                        color,
                        clip,
                    );
                }
                let c_bytes = make_rect(
                    row_rect.x + (mount_w + status_w + entries_w) as i32 - scroll_x,
                    ry,
                    bytes_w,
                    ROW_H,
                );
                let bytes = v
                    .bytes
                    .map(format_bytes)
                    .unwrap_or_else(|| String::from("n/a"));
                let clip = intersect(c_bytes, row_clip);
                if clip.w > 0 {
                    let b_w = win95::text_width(&bytes) as i32;
                    win95::draw_text_aa(
                        canvas,
                        c_bytes.x + c_bytes.w as i32 - b_w - 4,
                        ry + 1,
                        &bytes,
                        color,
                        clip,
                    );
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
            let guide_clip = make_rect(rows.x + 2, rows.y, col_w, rows.h);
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
                col_w.min(i32::MAX as u32) as i32,
            );
        }

        win95::paint_list_row(canvas, lay.details, false, false, true);
        win95::paint_frame(canvas, lay.details, pal, FrameStyle::SunkenBox);
        let detail_clip = make_rect(
            lay.details.x + 6,
            lay.details.y + 4,
            lay.details.w.saturating_sub(12),
            lay.details.h.saturating_sub(8),
        );
        let mut lines: Vec<String> = Vec::new();
        if let Some(v) = sel.and_then(|i| self.rows.get(i)) {
            let entries = v
                .entries
                .map(|n| format!("{}", n))
                .unwrap_or_else(|| String::from("-"));
            let mut logical = Vec::new();
            logical.push(format!("Mount: {}", v.mount));
            logical.push(format!("Status: {}", v.status));
            logical.push(format!("Top-level entries: {}", entries));
            if let Some(b) = v.bytes {
                logical.push(format!("Bytes (/ram walk): {}", b));
                if v.truncated {
                    logical.push(format!("Walk capped at {} entries", WALK_LIMIT));
                }
            } else {
                logical.push(String::from("Bytes: not summed for this mount"));
            }
            if let Some(e) = &v.error {
                logical.push(format!("Error: {}", e));
            }
            for line in logical {
                for wrapped in wrap_text(&line, detail_clip.w, 16usize.saturating_sub(lines.len()))
                {
                    if lines.len() >= 16 {
                        break;
                    }
                    lines.push(wrapped);
                }
            }
        } else {
            lines.push(String::from("No volume selected"));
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

        let note_lines = wrap_text(
            "statvfs capacity unavailable; format/resize/create/delete unavailable in this cooperative desktop",
            lay.note.w,
            2,
        );
        let mut ny = lay.note.y;
        for line in note_lines {
            if ny + lh > lay.note.y + lay.note.h as i32 {
                break;
            }
            win95::draw_text_aa(canvas, lay.note.x, ny, &line, win95::WINDOW_TEXT, lay.note);
            ny += lh;
        }
        let _ = env;
    }

    fn pointer_press(
        &mut self,
        x: i32,
        y: i32,
        _button: u8,
        env: &AppEnv,
        out: &mut Vec<AppAction>,
    ) -> bool {
        let x = env.content.x + x;
        let y = env.content.y + y;
        let lay = layout(env.content);
        if hit(lay.buttons[0], x, y) {
            self.rows = load_rows();
            self.clamp_state(env.content);
            return true;
        }
        if hit(lay.buttons[1], x, y) {
            out.push(AppAction::OpenApp(WinKind::Files));
            return true;
        }
        if hit(lay.buttons[2], x, y) {
            out.push(AppAction::OpenApp(WinKind::DiskMap));
            return true;
        }
        let count = self.rows.len();
        let view = table_view(lay.table, count, &self.cols);
        let visible = view.visible;
        let sel = effective_selection(self.selected, count);
        let col_w0 = view.col_w;
        let header0 = table_header(lay.table, col_w0);
        let content_w0 = columns::content_width(&view.widths);
        let scroll_x0 = self
            .cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w0, col_w0)) as i32;
        if hit(header0, x, y) || hit(view.rows, x, y) {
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
                    let w = self.autofit_width(i);
                    self.cols
                        .set_width(i, w, col_w0, &COLUMN_WEIGHTS, columns::MIN_COLUMN_W);
                    return true;
                }
            }
        }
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
        let rows = view.rows;
        if hit(rows, x, y) && count > 0 {
            let ry = y - rows.y;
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
        let lay = layout(env.content);
        let count = self.rows.len();
        let view = table_view(lay.table, count, &self.cols);
        let col_w = view.col_w;
        let header = table_header(lay.table, col_w);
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
        let lay = layout(env.content);
        let count = self.rows.len();
        let view = table_view(lay.table, count, &self.cols);
        let col_w = view.col_w;
        let header = table_header(lay.table, col_w);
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
        let lay = layout(env.content);
        let count = self.rows.len();
        let view = table_view(lay.table, count, &self.cols);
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
        let count = self.rows.len();
        if count == 0 {
            return false;
        }
        let lay = layout(env.content);
        let view = table_view(lay.table, count, &self.cols);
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
