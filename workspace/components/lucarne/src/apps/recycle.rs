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
//! Recycle bin application backed by the shell's logical trash list.
//!
//! The shell owns the physical `/ram/.trash` moves; this window lists the
//! entries exposed through `AppEnv::trash`, restores or empties them through
//! `AppAction`, and clamps its selection when the list shrinks.

use alloc::{boxed::Box, format, vec::Vec};

use super::{App, AppAction, AppEnv, ColumnPress, ColumnState, KeyEvent, TrashItem, WinKind};
use crate::desktop::Canvas;
use lucarne_core::{columns, path, procfs, selection};
use lucarne_theme::{
    serenity::{FrameStyle, Rect as ThemeRect},
    win95::{self, WindowIcon},
};
use vasistas_protocol::CURSOR_SHAPE_RESIZE_H;

const DOUBLE_CLICK_NS: u64 = 500_000_000;
const WHEEL_ROWS: usize = 3;

const TOOLBAR_H: i32 = 32;
const HEADER_H: i32 = 20;
const ROW_H: i32 = 20;
const DETAILS_H: i32 = 42;
const STATUS_H: i32 = 22;
const SCROLLBAR_W: i32 = 16;
const HSCROLL_H: i32 = 16;
const GAP: i32 = 4;

const TOOLBAR_BUTTONS: usize = 3;
const COLUMN_WEIGHTS: [u32; 3] = [2, 2, 1];
const BTN_RESTORE: usize = 0;
const BTN_EMPTY: usize = 1;
const BTN_FILES: usize = 2;

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

fn make_rect(x: i32, y: i32, w: i32, h: i32) -> ThemeRect {
    ThemeRect {
        x,
        y,
        w: w.max(0) as u32,
        h: h.max(0) as u32,
    }
}

fn offset_rect(origin: ThemeRect, r: ThemeRect) -> ThemeRect {
    ThemeRect {
        x: origin.x.saturating_add(r.x),
        y: origin.y.saturating_add(r.y),
        w: r.w,
        h: r.h,
    }
}

fn intersect(a: ThemeRect, b: ThemeRect) -> ThemeRect {
    let x0 = a.x.max(b.x) as i64;
    let y0 = a.y.max(b.y) as i64;
    let x1 = (a.x as i64 + a.w as i64).min(b.x as i64 + b.w as i64);
    let y1 = (a.y as i64 + a.h as i64).min(b.y as i64 + b.h as i64);
    if x1 <= x0 || y1 <= y0 {
        return make_rect(0, 0, 0, 0);
    }
    ThemeRect {
        x: x0 as i32,
        y: y0 as i32,
        w: (x1 - x0) as u32,
        h: (y1 - y0) as u32,
    }
}
fn inset(r: ThemeRect, dx: u32, dy: u32) -> ThemeRect {
    ThemeRect {
        x: r.x.saturating_add(dx as i32),
        y: r.y.saturating_add(dy as i32),
        w: r.w.saturating_sub(dx.saturating_mul(2)),
        h: r.h.saturating_sub(dy.saturating_mul(2)),
    }
}

fn hit(r: ThemeRect, px: i32, py: i32) -> bool {
    let x = px as i64;
    let y = py as i64;
    x >= r.x as i64 && y >= r.y as i64 && x < r.x as i64 + r.w as i64 && y < r.y as i64 + r.h as i64
}

fn centered_y(r: ThemeRect) -> i32 {
    clamp_i32(r.y as i64 + (r.h as i64 - win95::font_line_height() as i64) / 2)
}

#[derive(Clone, Copy)]
struct Layout {
    buttons: [ThemeRect; TOOLBAR_BUTTONS],
    header: ThemeRect,
    list: ThemeRect,
    scrollbar: ThemeRect,
    hscroll: Option<ThemeRect>,
    columns: [ThemeRect; 3],
    details: ThemeRect,
    status: ThemeRect,
    visible_rows: usize,
}

impl Layout {
    fn compute(content_w: u32, content_h: u32, cols: &ColumnState) -> Self {
        let w = content_w.min(i32::MAX as u32) as i32;
        let h = content_h.min(i32::MAX as u32) as i32;

        let btn_gap = 4;
        let count = TOOLBAR_BUTTONS as i32;
        let bw = ((w - 2 * GAP - (count - 1) * btn_gap) / count).clamp(32, 120);
        let mut buttons = [make_rect(0, 0, 0, 0); TOOLBAR_BUTTONS];
        for (i, button) in buttons.iter_mut().enumerate() {
            let x = GAP + i as i32 * (bw + btn_gap);
            *button = make_rect(x, GAP, bw, 24);
        }

        let list_y = TOOLBAR_H + HEADER_H;
        let status_y = h - STATUS_H;
        let details_y = status_y - DETAILS_H;
        let full_list_h = (details_y - list_y).max(0);
        let list_w = (w - 2 * GAP - SCROLLBAR_W).max(0);
        let mut widths = [0u32; 3];
        cols.fitted_into(
            list_w as u32,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            &mut widths,
        );
        let content_w = columns::content_width(&widths);
        let hscroll_on = content_w > list_w as u32 && list_w > 0 && full_list_h > HSCROLL_H;
        let list_h = full_list_h - if hscroll_on { HSCROLL_H } else { 0 };
        let list = make_rect(GAP, list_y, list_w, list_h);
        let scrollbar = make_rect(GAP + list_w, list_y, SCROLLBAR_W, list_h);
        let hscroll = if hscroll_on {
            Some(make_rect(GAP, list_y + list_h, list_w, HSCROLL_H))
        } else {
            None
        };
        let header = make_rect(GAP, TOOLBAR_H, (w - 2 * GAP).max(0), HEADER_H);

        let name_w = widths[0] as i32;
        let path_w = widths[1] as i32;
        let size_w = widths[2] as i32;
        let columns = [
            make_rect(GAP, list_y, name_w, list_h),
            make_rect(GAP + name_w, list_y, path_w, list_h),
            make_rect(GAP + name_w + path_w, list_y, size_w, list_h),
        ];
        let details = make_rect(GAP, details_y + 2, w - 2 * GAP, DETAILS_H - 4);
        let status = make_rect(GAP, status_y + 2, w - 2 * GAP, STATUS_H - 4);
        let visible_rows = if list.h > 0 {
            (list.h / ROW_H as u32) as usize
        } else {
            0
        };

        Self {
            buttons,
            header,
            list,
            scrollbar,
            hscroll,
            columns,
            details,
            status,
            visible_rows,
        }
    }
}

fn row_icon(item: &TrashItem) -> WindowIcon {
    match path::extension(&item.name) {
        Some(ext) if path::is_text_extension(ext) => WindowIcon::TextFile,
        _ => WindowIcon::RecycleBin,
    }
}

fn draw_centered(canvas: &mut Canvas, area: ThemeRect, y: i32, text: &str, color: u32) {
    let clip = inset(area, 4, 0);
    if clip.w == 0 || clip.h == 0 {
        return;
    }
    let tw = win95::text_width(text) as i32;
    let x = if tw <= clip.w as i32 {
        clip.x + (clip.w as i32 - tw) / 2
    } else {
        clip.x
    };
    win95::draw_text_aa(canvas, x, y, text, color, clip);
}

fn paint_empty_state(canvas: &mut Canvas, list: ThemeRect) {
    if list.w < 64 || list.h < 48 {
        return;
    }
    if list.h >= 84 {
        let top = list.y + (list.h as i32 - 70) / 2;
        let cx = list.x + (list.w as i32 - 32) / 2;
        win95::paint_icon32(canvas, cx, top, WindowIcon::RecycleBin);
        draw_centered(
            canvas,
            list,
            top + 38,
            "Recycle Bin is empty",
            win95::WINDOW_TEXT,
        );
        draw_centered(
            canvas,
            list,
            top + 55,
            "Deleted items appear here",
            win95::DISABLED,
        );
    } else {
        let top = list.y + (list.h as i32 - 48) / 2;
        let cx = list.x + (list.w as i32 - 16) / 2;
        win95::paint_icon16(canvas, cx, top, WindowIcon::RecycleBin);
        draw_centered(
            canvas,
            list,
            top + 20,
            "Recycle Bin is empty",
            win95::WINDOW_TEXT,
        );
    }
}

struct RecycleApp {
    selected: Option<usize>,
    scroll: usize,
    confirm_empty: bool,
    last_click_index: Option<usize>,
    last_click_ns: u64,
    cols: ColumnState,
}

/// Create the Recycle bin application state.
pub fn new() -> Box<dyn App> {
    Box::new(RecycleApp {
        selected: None,
        scroll: 0,
        confirm_empty: false,
        last_click_index: None,
        last_click_ns: 0,
        cols: ColumnState::with_key("recycle"),
    })
}

impl RecycleApp {
    fn layout_widths(layout: &Layout) -> [u32; 3] {
        [
            layout.columns[0].w,
            layout.columns[1].w,
            layout.columns[2].w,
        ]
    }

    fn effective_scroll(&self, layout: &Layout) -> i32 {
        let widths = Self::layout_widths(layout);
        let content_w = columns::content_width(&widths);
        let max = columns::max_scroll_content(content_w, layout.list.w as u32);
        self.cols.scroll_x().min(max) as i32
    }

    fn autofit_width(&self, divider: usize, env: &AppEnv) -> u32 {
        let labels = ["Name", "Original Path", "Size"];
        let mut max_px = win95::text_width(labels.get(divider).copied().unwrap_or(""));
        for item in env.trash.iter().take(1024) {
            let px = match divider {
                0 => 24u32.saturating_add(win95::text_width(&item.name)),
                1 => 4u32.saturating_add(win95::text_width(&item.orig_path)),
                2 => 4u32.saturating_add(win95::text_width(&procfs::format_bytes(item.size))),
                _ => 0,
            };
            max_px = max_px.max(px);
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }
}

impl RecycleApp {
    fn effective_selection(&self, count: usize) -> Option<usize> {
        self.selected.filter(|&i| i < count)
    }

    fn set_selection(&mut self, next: Option<usize>, visible: usize, count: usize) -> bool {
        let old_selected = self.selected;
        let old_scroll = self.scroll;
        self.selected = next.filter(|&i| i < count);
        self.scroll = selection::clamp_scroll(self.scroll, self.selected, visible, count);
        let changed = old_selected != self.selected || old_scroll != self.scroll;
        if old_selected != self.selected {
            self.confirm_empty = false;
            self.last_click_index = None;
        }
        changed
    }

    fn move_selection(&mut self, delta: i32, visible: usize, count: usize) -> bool {
        let next = selection::move_selection(self.effective_selection(count), count, delta);
        self.set_selection(next, visible, count)
    }

    fn select_index(&mut self, index: usize, visible: usize, count: usize) -> bool {
        if count == 0 {
            return false;
        }
        self.set_selection(Some(index.min(count - 1)), visible, count)
    }

    fn press_button(&mut self, index: usize, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        let count = env.trash.len();
        let selected = self.effective_selection(count);
        let was_confirm = self.confirm_empty;
        match index {
            BTN_RESTORE => {
                self.confirm_empty = false;
                self.last_click_index = None;
                if let Some(item) = selected {
                    out.push(AppAction::RestoreTrash(item));
                    true
                } else {
                    was_confirm
                }
            }
            BTN_EMPTY => {
                if count == 0 {
                    self.confirm_empty = false;
                    was_confirm
                } else if self.confirm_empty {
                    self.confirm_empty = false;
                    out.push(AppAction::EmptyTrash);
                    true
                } else {
                    self.confirm_empty = true;
                    true
                }
            }
            BTN_FILES => {
                self.confirm_empty = false;
                out.push(AppAction::OpenApp(WinKind::Files));
                true
            }
            _ => false,
        }
    }

    fn press_scrollbar(&mut self, layout: &Layout, local_y: i32, count: usize) -> bool {
        let visible = layout.visible_rows;
        if count == 0 || visible == 0 {
            return false;
        }
        let track = layout.scrollbar;
        let scroll = selection::clamp_scroll(self.scroll, None, visible, count);
        let thumb = win95::scrollbar_thumb_rect(
            track,
            clamp_i32(scroll as i64),
            0,
            clamp_i32(count as i64),
            clamp_i32(visible as i64),
        );
        let target = if local_y < thumb.y {
            if local_y < track.y + 16 {
                scroll.saturating_sub(1)
            } else {
                scroll.saturating_sub(visible)
            }
        } else if local_y >= thumb.y + thumb.h as i32 {
            if local_y >= track.y + track.h as i32 - 16 {
                scroll.saturating_add(1)
            } else {
                scroll.saturating_add(visible)
            }
        } else {
            scroll
        };
        let clamped = selection::clamp_scroll(target, None, visible, count);
        if clamped != self.scroll {
            self.scroll = clamped;
            true
        } else {
            false
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_row(
        &self,
        canvas: &mut Canvas,
        content: ThemeRect,
        layout: &Layout,
        row_local: ThemeRect,
        item: &TrashItem,
        index: usize,
        selected: Option<usize>,
        scroll_x: i32,
    ) {
        let row = offset_rect(content, row_local);
        let is_selected = selected == Some(index);
        win95::paint_list_row(canvas, row, is_selected, is_selected, true);
        let viewport = offset_rect(content, layout.list);
        let icon_x = row.x + 4 - scroll_x;
        if icon_x >= viewport.x && icon_x + 16 <= viewport.x + viewport.w as i32 {
            win95::paint_icon16(
                canvas,
                icon_x,
                row.y + (row.h as i32 - 16) / 2,
                row_icon(item),
            );
        }
        let color = if is_selected {
            win95::SELECTION_TEXT
        } else {
            win95::WINDOW_TEXT
        };
        let ty = centered_y(row);

        let name_col = layout.columns[0];
        if name_col.w > 24 {
            let cell_surf = offset_rect(
                content,
                make_rect(
                    name_col.x + 24 - scroll_x,
                    row_local.y,
                    name_col.w as i32 - 24,
                    ROW_H,
                ),
            );
            let clip = intersect(cell_surf, viewport);
            if clip.w > 0 {
                win95::draw_text_aa(canvas, cell_surf.x, ty, &item.name, color, clip);
            }
        }

        let path_col = layout.columns[1];
        if path_col.w > 4 {
            let cell_surf = offset_rect(
                content,
                make_rect(
                    path_col.x + 4 - scroll_x,
                    row_local.y,
                    path_col.w as i32 - 4,
                    ROW_H,
                ),
            );
            let clip = intersect(cell_surf, viewport);
            if clip.w > 0 {
                win95::draw_text_aa(canvas, cell_surf.x, ty, &item.orig_path, color, clip);
            }
        }

        let size_col = layout.columns[2];
        if size_col.w > 8 {
            let text = procfs::format_bytes(item.size);
            let cell_surf = offset_rect(
                content,
                make_rect(
                    size_col.x + 2 - scroll_x,
                    row_local.y,
                    size_col.w as i32 - 4,
                    ROW_H,
                ),
            );
            let clip = intersect(cell_surf, viewport);
            if clip.w > 0 {
                let tw = win95::text_width(&text) as i64;
                let x = (clip.x as i64 + clip.w as i64 - 2 - tw).max(clip.x as i64);
                win95::draw_text_aa(canvas, clamp_i32(x), ty, &text, color, clip);
            }
        }
    }

    fn paint_details(
        &self,
        canvas: &mut Canvas,
        content: ThemeRect,
        layout: &Layout,
        item: Option<&TrashItem>,
    ) {
        let pal = &win95::WIN95_PALETTE;
        let details = offset_rect(content, layout.details);
        if details.w == 0 || details.h == 0 {
            return;
        }
        win95::paint_list_row(canvas, details, false, false, true);
        win95::paint_frame(canvas, details, pal, FrameStyle::SunkenBox);
        let inner = inset(details, 6, 2);
        if inner.w == 0 || inner.h == 0 {
            return;
        }
        let Some(item) = item else {
            let ty = centered_y(details);
            win95::draw_text_aa(
                canvas,
                inner.x,
                ty,
                "No item selected",
                win95::DISABLED,
                inner,
            );
            return;
        };
        let line_h = win95::font_line_height().max(1) as i32;
        let inner_bottom = inner.y as i64 + inner.h as i64;
        let size_text = format!("Size: {}", procfs::format_bytes(item.size));
        let size_w = win95::text_width(&size_text) as i32;
        let left_w = (inner.w as i32 - size_w - 12).max(0);
        let line_h_clamped = line_h.min(inner.h as i32);
        if left_w > 0 {
            let clip = make_rect(inner.x, inner.y, left_w, line_h_clamped);
            let name_text = format!("Name: {}", item.name);
            win95::draw_text_aa(canvas, clip.x, clip.y, &name_text, win95::WINDOW_TEXT, clip);
        }
        if size_w <= inner.w as i32 {
            let clip = make_rect(
                inner.x + inner.w as i32 - size_w,
                inner.y,
                size_w,
                line_h_clamped,
            );
            win95::draw_text_aa(canvas, clip.x, clip.y, &size_text, win95::WINDOW_TEXT, clip);
        }
        let y2 = inner.y.saturating_add(line_h).saturating_add(2);
        let remaining = inner_bottom - y2 as i64;
        if remaining >= line_h as i64 {
            let clip = make_rect(
                inner.x,
                y2,
                inner.w as i32,
                line_h.min(remaining.min(i32::MAX as i64) as i32),
            );
            let orig = format!("Original: {}", item.orig_path);
            win95::draw_text_aa(canvas, clip.x, clip.y, &orig, win95::WINDOW_TEXT, clip);
        }
    }
}

impl App for RecycleApp {
    fn paint(&self, canvas: &mut Canvas, content: ThemeRect, env: &AppEnv) {
        let layout = Layout::compute(content.w, content.h, &self.cols);
        let pal = &win95::WIN95_PALETTE;
        let count = env.trash.len();
        let selected = self.effective_selection(count);

        for (i, button) in layout.buttons.iter().enumerate() {
            let r = offset_rect(content, *button);
            let (label, enabled, pressed) = match i {
                BTN_RESTORE => ("Restore", selected.is_some(), false),
                BTN_EMPTY => (
                    if self.confirm_empty {
                        "Confirm Empty"
                    } else {
                        "Empty"
                    },
                    count > 0,
                    self.confirm_empty,
                ),
                BTN_FILES => ("Open Files", true, false),
                _ => ("", false, false),
            };
            win95::paint_button_labeled(canvas, r, pal, label, pressed, false, enabled, false);
        }

        let scroll_x = self.effective_scroll(&layout);
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        let viewport_w = layout.list.w;
        let header = offset_rect(content, layout.header);
        let header_clip = offset_rect(
            content,
            make_rect(
                layout.header.x,
                layout.header.y,
                viewport_w as i32,
                layout.header.h as i32,
            ),
        );
        if header_clip.w > 0 && header_clip.h > 0 {
            let labels = ["Name", "Original Path", "Size"];
            for (i, label) in labels.iter().enumerate() {
                let col = layout.columns[i];
                let cell_local = make_rect(
                    col.x - scroll_x,
                    layout.header.y,
                    col.w as i32,
                    layout.header.h as i32,
                );
                let cell = offset_rect(content, cell_local);
                win95::paint_header_cell_clipped(canvas, cell, header_clip, label, i == 2);
            }
            if layout.header.w > content_w {
                let extra_local = make_rect(
                    layout.header.x + content_w as i32 - scroll_x,
                    layout.header.y,
                    layout.header.w as i32 - content_w as i32,
                    layout.header.h as i32,
                );
                let extra = offset_rect(content, extra_local);
                win95::paint_header_cell_clipped(canvas, extra, header_clip, "", false);
            }
            let mut div_x = header.x as i64;
            for i in 0..layout.columns.len() - 1 {
                div_x += layout.columns[i].w as i64;
                win95::paint_header_divider(
                    canvas,
                    header_clip,
                    div_x as i32 - scroll_x,
                    self.cols.highlighted() == Some(i),
                );
            }
        }

        let list = offset_rect(content, layout.list);
        if list.w > 0 && list.h > 0 {
            win95::paint_list_row(canvas, list, false, false, true);
            if count == 0 {
                paint_empty_state(canvas, list);
            } else {
                let scroll = selection::clamp_scroll(self.scroll, None, layout.visible_rows, count);
                let end = (scroll + layout.visible_rows).min(count);
                for index in scroll..end {
                    if let Some(item) = env.trash.get(index) {
                        let row_local = make_rect(
                            layout.list.x,
                            layout.list.y + (index - scroll) as i32 * ROW_H,
                            layout.list.w as i32,
                            ROW_H,
                        );
                        self.paint_row(
                            canvas, content, &layout, row_local, item, index, selected, scroll_x,
                        );
                    }
                }
            }
            if let Some(i) = self.cols.highlighted() {
                let mut edge = header.x as i64;
                for w in layout.columns.iter().take(i + 1) {
                    edge += w.w as i64;
                }
                win95::paint_column_guide(
                    canvas,
                    list,
                    clamp_i32(edge) - scroll_x,
                    win95::SELECTION,
                );
            }
        }

        if let Some(hs) = layout.hscroll {
            let track = offset_rect(content, hs);
            win95::paint_scrollbar_h(
                canvas,
                track,
                pal,
                scroll_x,
                0,
                clamp_i32(content_w as i64),
                clamp_i32(viewport_w as i64),
            );
        }

        let sb = offset_rect(content, layout.scrollbar);
        if sb.w > 0 && sb.h > 0 {
            let scroll = selection::clamp_scroll(self.scroll, None, layout.visible_rows, count);
            win95::paint_scrollbar(
                canvas,
                sb,
                pal,
                clamp_i32(scroll as i64),
                0,
                clamp_i32(count as i64),
                clamp_i32(layout.visible_rows.max(1) as i64),
            );
        }

        self.paint_details(
            canvas,
            content,
            &layout,
            selected.and_then(|i| env.trash.get(i)),
        );

        let status = offset_rect(content, layout.status);
        if status.w > 0 && status.h > 0 {
            win95::paint_status_panel(canvas, status);
            let clip = inset(status, 6, 1);
            if clip.w > 0 && clip.h > 0 {
                let text = format!("{} item(s) | backed by /ram/.trash", count);
                let ty = centered_y(status);
                win95::draw_text_aa(canvas, clip.x, ty, &text, win95::WINDOW_TEXT, clip);
            }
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let count = env.trash.len();
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        let scroll_x = self.effective_scroll(&layout);

        if hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y) {
            match self.cols.press(
                layout.list.w as u32,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                layout.header.x - scroll_x,
                local_x,
                env.now_ns,
            ) {
                ColumnPress::None => {}
                ColumnPress::Drag(_) => return true,
                ColumnPress::AutoFit(i) => {
                    if i < 3 {
                        let w = self.autofit_width(i, env);
                        self.cols.set_width(
                            i,
                            w,
                            layout.list.w as u32,
                            &COLUMN_WEIGHTS,
                            columns::MIN_COLUMN_W,
                        );
                    }
                    return true;
                }
            }
        }
        for (i, button_rect) in layout.buttons.iter().enumerate() {
            if hit(*button_rect, local_x, local_y) {
                return self.press_button(i, env, out);
            }
        }

        let mut changed = false;
        if self.confirm_empty {
            self.confirm_empty = false;
            changed = true;
        }

        if let Some(hs) = layout.hscroll {
            if hit(hs, local_x, local_y) {
                return changed
                    || self
                        .cols
                        .hbar_press(hs, local_x, content_w, layout.list.w as u32);
            }
        }
        if hit(layout.list, local_x, local_y) {
            let visible = layout.visible_rows;
            let scroll = selection::clamp_scroll(self.scroll, None, visible, count);
            if scroll != self.scroll {
                self.scroll = scroll;
            }
            let row = scroll + ((local_y - layout.list.y) / ROW_H) as usize;
            if row < count && row < scroll + visible {
                let now = env.now_ns;
                let is_double = self.last_click_index == Some(row)
                    && now.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS;
                let prev = self.selected;
                self.selected = Some(row);
                self.scroll = selection::clamp_scroll(self.scroll, self.selected, visible, count);
                self.last_click_index = Some(row);
                self.last_click_ns = now;
                if is_double {
                    self.last_click_index = None;
                    self.confirm_empty = false;
                    out.push(AppAction::RestoreTrash(row));
                    return true;
                }
                return changed || prev != self.selected;
            }
            self.last_click_index = None;
            if self.selected.is_some() {
                self.selected = None;
                return true;
            }
            return changed;
        }

        if hit(layout.scrollbar, local_x, local_y) {
            let scrolled = self.press_scrollbar(&layout, local_y, count);
            return changed || scrolled;
        }

        changed
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if self.cols.dragging() {
            return self.cols.motion(
                layout.list.w as u32,
                &COLUMN_WEIGHTS,
                columns::MIN_COLUMN_W,
                local_x,
            );
        }
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        if self.cols.hbar_dragging() {
            if let Some(hs) = layout.hscroll {
                return self
                    .cols
                    .hbar_motion(hs, local_x, content_w, layout.list.w as u32);
            }
            return false;
        }
        let scroll_x = self.effective_scroll(&layout);
        let over_table = hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y);
        self.cols.hover_update(
            layout.list.w as u32,
            &COLUMN_WEIGHTS,
            columns::MIN_COLUMN_W,
            layout.header.x - scroll_x,
            local_x,
            over_table,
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
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if !(hit(layout.header, local_x, local_y) || hit(layout.list, local_x, local_y)) {
            return None;
        }
        let widths = Self::layout_widths(&layout);
        let scroll_x = self.effective_scroll(&layout);
        columns::hit_divider(
            &widths,
            layout.header.x - scroll_x,
            local_x,
            columns::COLUMN_GRIP_TOLERANCE,
        )
        .map(|_| CURSOR_SHAPE_RESIZE_H)
    }

    fn pointer_axis(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 {
            return false;
        }
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        if env.shift {
            let widths = Self::layout_widths(&layout);
            let content_w = columns::content_width(&widths);
            let dx = if delta > 0 { -32 } else { 32 };
            return self.cols.scroll_by(dx, content_w, layout.list.w as u32);
        }
        let count = env.trash.len();
        let visible = layout.visible_rows;
        if count == 0 || visible == 0 {
            return false;
        }
        let target = if delta < 0 {
            self.scroll.saturating_add(WHEEL_ROWS)
        } else {
            self.scroll.saturating_sub(WHEEL_ROWS)
        };
        let clamped = selection::clamp_scroll(target, None, visible, count);
        if clamped != self.scroll {
            self.scroll = clamped;
            true
        } else {
            false
        }
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let visible = layout.visible_rows;
        let count = env.trash.len();
        match key.code {
            0x148 => self.move_selection(-1, visible, count),
            0x150 => self.move_selection(1, visible, count),
            0x147 => self.select_index(0, visible, count),
            0x14F => {
                if count == 0 {
                    false
                } else {
                    self.select_index(count - 1, visible, count)
                }
            }
            0x149 => {
                let delta = selection::page_delta(visible) as i32;
                self.move_selection(-delta, visible, count)
            }
            0x151 => {
                let delta = selection::page_delta(visible) as i32;
                self.move_selection(delta, visible, count)
            }
            0x1C => {
                let Some(item) = self.effective_selection(count) else {
                    return false;
                };
                self.confirm_empty = false;
                self.last_click_index = None;
                out.push(AppAction::RestoreTrash(item));
                true
            }
            _ => false,
        }
    }

    fn tick(&mut self, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let count = env.trash.len();
        let layout = Layout::compute(env.content.w, env.content.h, &self.cols);
        let mut changed = false;
        if self.selected.is_some_and(|i| i >= count) {
            self.selected = if count == 0 { None } else { Some(count - 1) };
            self.confirm_empty = false;
            self.last_click_index = None;
            changed = true;
        }
        if count == 0 && self.confirm_empty {
            self.confirm_empty = false;
            changed = true;
        }
        if self.last_click_index.is_some_and(|i| i >= count) {
            self.last_click_index = None;
        }
        let clamped =
            selection::clamp_scroll(self.scroll, self.selected, layout.visible_rows, count);
        if clamped != self.scroll {
            self.scroll = clamped;
            changed = true;
        }
        let widths = Self::layout_widths(&layout);
        let content_w = columns::content_width(&widths);
        if self.cols.clamp_scroll(content_w, layout.list.w as u32) {
            changed = true;
        }
        changed
    }
}
