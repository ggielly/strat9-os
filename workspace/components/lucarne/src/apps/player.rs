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
//! Media player: honest playlist management with no audio/video backend.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::{path, procfs, selection};
use lucarne_theme::{
    serenity::{Rect as ThemeRect, Target},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent, WinKind};
use crate::{desktop::Canvas, vfs};

const PLAYLIST_DIR: &str = "/ram";
const MAX_TRACKS: usize = 256;
const MEDIA_EXTS: [&str; 9] = [
    "wav", "mp3", "ogg", "flac", "m4a", "mp4", "mkv", "avi", "webm",
];
const ROW_H: u32 = 20;
const STATUS_H: u32 = 38;
const PAD: i32 = 4;
const GAP: i32 = 4;
const BTN_H: u32 = 24;
const BTN_PREV: usize = 0;
const BTN_PLAY: usize = 1;
const BTN_PAUSE: usize = 2;
const BTN_STOP: usize = 3;
const BTN_NEXT: usize = 4;
const BTN_REFRESH: usize = 5;
const BTN_FILES: usize = 6;
const BTN_COUNT: usize = 7;
const BTN_LABELS: [&str; BTN_COUNT] = ["Prev", "Play", "Pause", "Stop", "Next", "Refresh", "Files"];
const NOTIFY_BODY: &str =
    "Playback unavailable: no audio/video decoder or output device in Lucarne";
const DISPLAY_BG: u32 = 0x101820;

#[derive(Debug, Clone)]
struct Track {
    name: String,
    path: String,
    size: u64,
    format: String,
}

#[derive(Debug, Clone, Copy)]
struct Layout {
    display: ThemeRect,
    buttons: [ThemeRect; BTN_COUNT],
    playlist: ThemeRect,
    list: ThemeRect,
    status: ThemeRect,
}

impl Layout {
    fn visible_rows(&self) -> usize {
        (self.list.h / ROW_H) as usize
    }
}

struct MediaPlayer {
    tracks: Vec<Track>,
    selected: Option<usize>,
    scroll: usize,
    scan_error: bool,
}

/// Create the Media player application state.
pub fn new() -> Box<dyn App> {
    let mut app = MediaPlayer {
        tracks: Vec::new(),
        selected: None,
        scroll: 0,
        scan_error: false,
    };
    app.refresh();
    Box::new(app)
}

fn is_media_name(name: &str) -> bool {
    let Some(ext) = path::extension(name) else {
        return false;
    };
    let ext = ext.strip_prefix('.').unwrap_or(ext);
    MEDIA_EXTS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

fn layout(w: u32, h: u32) -> Layout {
    let wi = w.min(i32::MAX as u32) as i32;
    let hi = h.min(i32::MAX as u32) as i32;
    let max_display = (hi - STATUS_H as i32 - BTN_H as i32 - 2 * PAD - 2 * GAP).max(0);
    let display_min: u32 = if wi < 420 { 72 } else { 78 };
    let display_h = ((h / 4).clamp(display_min, 92) as i32)
        .min(max_display)
        .max(0);
    let display = ThemeRect {
        x: PAD,
        y: PAD,
        w: w.saturating_sub(2 * PAD as u32),
        h: display_h as u32,
    };
    let btn_y = PAD + display_h + GAP;
    let usable = (wi - 2 * PAD).max(0);
    let btn_w = if usable > GAP * (BTN_COUNT as i32 - 1) {
        ((usable - GAP * (BTN_COUNT as i32 - 1)) / BTN_COUNT as i32).max(1)
    } else {
        1
    };
    let mut buttons = [ThemeRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; BTN_COUNT];
    for (i, button) in buttons.iter_mut().enumerate() {
        button.x = PAD + i as i32 * (btn_w + GAP);
        button.y = btn_y;
        button.w = btn_w as u32;
        button.h = BTN_H;
    }
    let playlist_y = btn_y + BTN_H as i32 + GAP;
    let status_h = STATUS_H.min(h);
    let status_y = (hi - status_h as i32).max(0);
    let playlist_h = (status_y - GAP - playlist_y).max(0) as u32;
    let playlist = ThemeRect {
        x: PAD,
        y: playlist_y,
        w: w.saturating_sub(2 * PAD as u32),
        h: playlist_h,
    };
    let list = ThemeRect {
        x: playlist.x + 1,
        y: playlist.y + 1,
        w: playlist.w.saturating_sub(18),
        h: playlist.h.saturating_sub(2),
    };
    let status = ThemeRect {
        x: 0,
        y: status_y,
        w,
        h: status_h,
    };
    Layout {
        display,
        buttons,
        playlist,
        list,
        status,
    }
}

fn translated(rect: ThemeRect, content: ThemeRect) -> ThemeRect {
    ThemeRect {
        x: content.x.saturating_add(rect.x),
        y: content.y.saturating_add(rect.y),
        w: rect.w,
        h: rect.h,
    }
}

fn contains(rect: ThemeRect, x: i32, y: i32) -> bool {
    let x = x as i64;
    let y = y as i64;
    x >= rect.x as i64
        && y >= rect.y as i64
        && x < rect.x as i64 + rect.w as i64
        && y < rect.y as i64 + rect.h as i64
}

fn fill_clipped(canvas: &mut Canvas, clip: ThemeRect, rect: ThemeRect, color: u32) {
    let x0 = (rect.x as i64).max(clip.x as i64).max(0);
    let y0 = (rect.y as i64).max(clip.y as i64).max(0);
    let x1 = (rect.x as i64 + rect.w as i64)
        .min(clip.x as i64 + clip.w as i64)
        .min(canvas.width() as i64);
    let y1 = (rect.y as i64 + rect.h as i64)
        .min(clip.y as i64 + clip.h as i64)
        .min(canvas.height() as i64);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let len = (x1 - x0) as u32;
    let mut y = y0;
    while y < y1 {
        canvas.fill_span(x0 as u32, y as u32, len, color);
        y += 1;
    }
}

impl MediaPlayer {
    fn refresh(&mut self) {
        let previous = self
            .selected
            .and_then(|index| self.tracks.get(index))
            .map(|track| track.path.clone());
        let mut tracks = Vec::new();
        let mut scan_error = false;
        match vfs::read_dir(PLAYLIST_DIR) {
            Ok(entries) => {
                for entry in entries {
                    if tracks.len() >= MAX_TRACKS {
                        break;
                    }
                    if entry.is_dir || !is_media_name(&entry.name) {
                        continue;
                    }
                    let full_path = path::join(PLAYLIST_DIR, &entry.name);
                    let size = vfs::stat(&full_path).map(|st| st.st_size).unwrap_or(0);
                    let format = path::extension(&full_path)
                        .map(|ext| ext.to_ascii_lowercase())
                        .unwrap_or_default();
                    tracks.push(Track {
                        name: entry.name,
                        path: full_path,
                        size,
                        format,
                    });
                }
            }
            Err(_) => scan_error = true,
        }
        self.tracks = tracks;
        self.scan_error = scan_error;
        self.selected = if self.tracks.is_empty() {
            None
        } else {
            let found =
                previous.and_then(|path| self.tracks.iter().position(|track| track.path == path));
            Some(found.unwrap_or(0))
        };
        self.scroll = 0;
    }

    fn select_index(&mut self, index: Option<usize>, env: &AppEnv) -> bool {
        let count = self.tracks.len();
        let selected = index.and_then(|i| {
            if count == 0 {
                None
            } else {
                Some(i.min(count - 1))
            }
        });
        let visible = layout(env.content.w, env.content.h).visible_rows();
        let scroll = selection::clamp_scroll(self.scroll, selected, visible, count);
        if self.selected == selected && self.scroll == scroll {
            return false;
        }
        self.selected = selected;
        self.scroll = scroll;
        true
    }

    fn move_selection(&mut self, delta: i32, env: &AppEnv) -> bool {
        let next = selection::move_selection(self.selected, self.tracks.len(), delta);
        self.select_index(next, env)
    }

    fn move_page(&mut self, direction: i32, env: &AppEnv) -> bool {
        let visible = layout(env.content.w, env.content.h)
            .visible_rows()
            .max(1)
            .min(i32::MAX as usize) as i32;
        let delta = if direction < 0 { -visible } else { visible };
        self.move_selection(delta, env)
    }

    fn press_button(&mut self, button: usize, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        match button {
            BTN_PREV => self.move_selection(-1, env),
            BTN_PLAY | BTN_PAUSE | BTN_STOP => {
                out.push(AppAction::Notify {
                    title: String::from("Media Player"),
                    body: String::from(NOTIFY_BODY),
                });
                false
            }
            BTN_NEXT => self.move_selection(1, env),
            BTN_REFRESH => {
                self.refresh();
                true
            }
            BTN_FILES => {
                out.push(AppAction::OpenApp(WinKind::Files));
                false
            }
            _ => false,
        }
    }

    fn paint_display(&self, canvas: &mut Canvas, content: ThemeRect, lay: Layout) {
        let display = translated(lay.display, content);
        fill_clipped(canvas, content, display, DISPLAY_BG);
        win95::paint_bevel(canvas, display, false);
        if display.w < 4 || display.h < 4 {
            return;
        }
        let inner = ThemeRect {
            x: display.x + 2,
            y: display.y + 2,
            w: display.w.saturating_sub(4),
            h: display.h.saturating_sub(4),
        };
        let line_h = win95::font_line_height() as i32;
        let tx = inner.x.saturating_add(6);
        let mut ty = inner.y;
        if let Some(track) = self.selected.and_then(|index| self.tracks.get(index)) {
            win95::draw_text_aa_bold(canvas, tx, ty, &track.name, win95::TITLE_TEXT, inner);
            ty = ty.saturating_add(line_h);
            let path_line = format!("Path: {}", track.path);
            win95::draw_text_aa(canvas, tx, ty, &path_line, 0xD0D8E0, inner);
            ty = ty.saturating_add(line_h);
            let ext = track.format.to_ascii_uppercase();
            let format_label = if ext.is_empty() {
                "unknown"
            } else {
                ext.as_str()
            };
            let details = format!(
                "Size: {}   Format: {}",
                procfs::format_bytes(track.size),
                format_label
            );
            win95::draw_text_aa(canvas, tx, ty, &details, 0xD0D8E0, inner);
        } else {
            win95::draw_text_aa_bold(
                canvas,
                tx,
                ty,
                "No track selected",
                win95::TITLE_TEXT,
                inner,
            );
            ty = ty.saturating_add(line_h);
            win95::draw_text_aa(
                canvas,
                tx,
                ty,
                "Add media files to /ram and press Refresh",
                0xD0D8E0,
                inner,
            );
            ty = ty.saturating_add(line_h);
            win95::draw_text_aa(
                canvas,
                tx,
                ty,
                "Supported: wav mp3 ogg flac m4a mp4 mkv avi webm",
                0xD0D8E0,
                inner,
            );
        }
        let notice_y = inner.y.saturating_add(line_h.saturating_mul(3));
        win95::draw_text_aa_bold(canvas, tx, notice_y, "No output device", 0xFFD050, inner);
    }

    fn paint_playlist(&self, canvas: &mut Canvas, content: ThemeRect, lay: Layout) {
        let playlist = translated(lay.playlist, content);
        fill_clipped(canvas, content, playlist, win95::FIELD);
        win95::paint_bevel(canvas, playlist, false);
        if playlist.w < 4 || playlist.h < 4 {
            return;
        }
        let list = translated(lay.list, content);
        let count = self.tracks.len();
        let visible = lay.visible_rows();
        let scroll_eff = selection::clamp_scroll(self.scroll, self.selected, visible, count);
        let line_h = win95::font_line_height() as i32;
        if count == 0 {
            let clip = list;
            let empty = if self.scan_error {
                "Cannot read /ram"
            } else {
                "No audio/video files in /ram"
            };
            win95::draw_text_aa(
                canvas,
                clip.x.saturating_add(4),
                clip.y.saturating_add(2),
                empty,
                win95::WINDOW_TEXT,
                clip,
            );
            win95::draw_text_aa(
                canvas,
                clip.x.saturating_add(4),
                clip.y.saturating_add(2).saturating_add(line_h),
                "Supported extensions:",
                win95::WINDOW_TEXT,
                clip,
            );
            win95::draw_text_aa(
                canvas,
                clip.x.saturating_add(4),
                clip.y
                    .saturating_add(2)
                    .saturating_add(line_h.saturating_mul(2)),
                "wav mp3 ogg flac m4a mp4 mkv avi webm",
                win95::WINDOW_TEXT,
                clip,
            );
            return;
        }
        for row in 0..visible {
            let Some(index) = scroll_eff.checked_add(row) else {
                break;
            };
            if index >= count {
                break;
            }
            let row_rect = ThemeRect {
                x: list.x,
                y: list
                    .y
                    .saturating_add((row as i32).saturating_mul(ROW_H as i32)),
                w: list.w,
                h: ROW_H,
            };
            let selected = self.selected == Some(index);
            win95::paint_list_row(canvas, row_rect, selected, false, true);
            let Some(track) = self.tracks.get(index) else {
                continue;
            };
            let color = if selected {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let clip = ThemeRect {
                x: row_rect.x.saturating_add(4),
                y: row_rect.y,
                w: row_rect.w.saturating_sub(8),
                h: row_rect.h,
            };
            let ty = row_rect
                .y
                .saturating_add((row_rect.h as i32 - line_h).max(0) / 2);
            win95::draw_text_aa(canvas, clip.x, ty, &track.name, color, clip);
        }
        if playlist.h > 34 && visible > 0 {
            let track_rect = ThemeRect {
                x: playlist.x + playlist.w as i32 - 15,
                y: playlist.y.saturating_add(1),
                w: 14,
                h: playlist.h.saturating_sub(2),
            };
            win95::paint_scrollbar(
                canvas,
                track_rect,
                &win95::WIN95_PALETTE,
                scroll_eff.min(i32::MAX as usize) as i32,
                0,
                count.min(i32::MAX as usize) as i32,
                visible.min(i32::MAX as usize) as i32,
            );
        }
    }

    fn paint_status(&self, canvas: &mut Canvas, content: ThemeRect, lay: Layout) {
        let status = translated(lay.status, content);
        win95::paint_status_panel(canvas, status);
        if status.w < 4 || status.h < 4 {
            return;
        }
        let clip = ThemeRect {
            x: status.x + 6,
            y: status.y + 2,
            w: status.w.saturating_sub(12),
            h: status.h.saturating_sub(4),
        };
        let line_h = win95::font_line_height() as i32;
        let y1 = clip.y;
        let y2 = y1.saturating_add(line_h);
        win95::draw_text_aa(
            canvas,
            clip.x,
            y1,
            "Playback unavailable (no codec/output device)",
            win95::WINDOW_TEXT,
            clip,
        );
        win95::draw_text_aa(
            canvas,
            clip.x,
            y2,
            "Playlist management only; no audio backend",
            win95::WINDOW_TEXT,
            clip,
        );
    }
}

impl App for MediaPlayer {
    fn paint(&self, canvas: &mut Canvas, content: ThemeRect, _env: &AppEnv) {
        let lay = layout(content.w, content.h);
        self.paint_display(canvas, content, lay);
        for (i, button) in lay.buttons.iter().enumerate() {
            win95::paint_button_labeled(
                canvas,
                translated(*button, content),
                &win95::WIN95_PALETTE,
                BTN_LABELS[i],
                false,
                false,
                true,
                false,
            );
        }
        self.paint_playlist(canvas, content, lay);
        self.paint_status(canvas, content, lay);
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
        let lay = layout(env.content.w, env.content.h);
        for i in 0..BTN_COUNT {
            if contains(lay.buttons[i], local_x, local_y) {
                return self.press_button(i, env, out);
            }
        }
        if contains(lay.list, local_x, local_y) {
            let offset = local_y as i64 - lay.list.y as i64;
            if offset < 0 {
                return false;
            }
            let row = (offset / ROW_H as i64) as usize;
            let visible = lay.visible_rows();
            if row < visible {
                let scroll_eff =
                    selection::clamp_scroll(self.scroll, self.selected, visible, self.tracks.len());
                let index = scroll_eff.saturating_add(row);
                if index < self.tracks.len() {
                    return self.select_index(Some(index), env);
                }
            }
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
        if delta == 0 || self.tracks.is_empty() {
            return false;
        }
        let lay = layout(env.content.w, env.content.h);
        if !contains(lay.playlist, local_x, local_y) {
            return false;
        }
        self.move_selection(if delta > 0 { -1 } else { 1 }, env)
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        match key.code {
            0x148 | 0x14B => self.move_selection(-1, env),
            0x150 | 0x14D => self.move_selection(1, env),
            0x149 => self.move_page(-1, env),
            0x151 => self.move_page(1, env),
            0x147 => {
                let first = if self.tracks.is_empty() {
                    None
                } else {
                    Some(0)
                };
                self.select_index(first, env)
            }
            0x14F => {
                let last = if self.tracks.is_empty() {
                    None
                } else {
                    Some(self.tracks.len() - 1)
                };
                self.select_index(last, env)
            }
            _ => false,
        }
    }

    fn open_path(&mut self, path: &str, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        let norm = path::normalize(path);
        self.refresh();
        if let Some(index) = self.tracks.iter().position(|track| track.path == norm) {
            self.selected = Some(index);
            self.scroll = 0;
            self.select_index(Some(index), env);
        }
        true
    }
}
