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
//! Task manager application: processes, memory performance and silos.

use super::{App, AppAction, AppEnv, ColumnPress, ColumnState, KeyEvent};
use crate::{desktop::Canvas, vfs};
use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use lucarne_core::{
    columns,
    procfs::{self, MemInfo, ProcStatus},
    selection,
};
use lucarne_theme::{
    serenity::{Rect, Target},
    win95,
};
use vasistas_protocol::CURSOR_SHAPE_RESIZE_H;

const MAX_PROCS: usize = 128;
const MAX_SILO_ROWS: usize = 64;
const MAX_SILO_CELLS: usize = 16;
const HISTORY_LEN: usize = 48;
const REFRESH_NS: u64 = 2_000_000_000;

const MARGIN: i32 = 6;
const TAB_Y: i32 = 4;
const TAB_H: u32 = 24;
const INFO_Y: i32 = 32;
const HEADER_Y: i32 = 48;
const HEADER_H: u32 = 20;
const ROWS_Y: i32 = 68;
const ROW_H: i32 = 18;
const LINE_H: i32 = 16;

const KEY_TAB: u16 = 0x0F;
const KEY_F5: u16 = 0x3F;
const KEY_LEFT: u16 = 0x14B;
const KEY_RIGHT: u16 = 0x14D;
const KEY_HOME: u16 = 0x147;
const KEY_UP: u16 = 0x148;
const KEY_PGUP: u16 = 0x149;
const KEY_END: u16 = 0x14F;
const KEY_DOWN: u16 = 0x150;
const KEY_PGDN: u16 = 0x151;

const TAB_LABELS: [&str; 3] = ["Processes", "Performance", "Services"];
const PROC_COLS: [&str; 5] = ["PID", "Name", "State", "PPID", "Memory"];
const SILO_COLS: [&str; 5] = ["ID", "State", "Name", "Tasks", "Mem"];
const PROC_WEIGHTS: [u32; 5] = [1, 4, 2, 1, 2];
const SILO_FALLBACK_WEIGHTS: [u32; 5] = [1, 1, 3, 1, 1];

#[derive(Clone)]
struct ProcRow {
    pid: u32,
    ppid: u32,
    name: String,
    state: String,
    mem_kb: Option<u64>,
}

struct SiloRow {
    cells: Vec<String>,
}

struct Silos {
    columns: Vec<String>,
    rows: Vec<SiloRow>,
    error: Option<String>,
}

pub struct TaskManager {
    tab: usize,
    procs: Vec<ProcRow>,
    proc_error: Option<String>,
    selected_proc: Option<usize>,
    scroll_proc: usize,
    mem: Option<MemInfo>,
    mem_error: Option<String>,
    version: Option<String>,
    cpu_model: Option<String>,
    cpu_vendor: Option<String>,
    cpu_cores: u32,
    cpu_error: bool,
    history: [u64; HISTORY_LEN],
    hist_len: usize,
    hist_pos: usize,
    silos: Silos,
    selected_silo: Option<usize>,
    scroll_silo: usize,
    proc_cols: ColumnState,
    silo_cols: ColumnState,
    last_refresh_ns: u64,
}

/// Create the Task manager application state.
pub fn new() -> Box<dyn App> {
    let mut app = TaskManager {
        tab: 0,
        procs: Vec::new(),
        proc_error: None,
        selected_proc: None,
        scroll_proc: 0,
        mem: None,
        mem_error: None,
        version: None,
        cpu_model: None,
        cpu_vendor: None,
        cpu_cores: 0,
        cpu_error: false,
        history: [0; HISTORY_LEN],
        hist_len: 0,
        hist_pos: 0,
        silos: Silos {
            columns: Vec::new(),
            rows: Vec::new(),
            error: None,
        },
        selected_silo: None,
        scroll_silo: 0,
        proc_cols: ColumnState::with_key("taskmgr.proc"),
        silo_cols: ColumnState::with_key("taskmgr.silos"),
        last_refresh_ns: 0,
    };
    app.refresh();
    Box::new(app)
}

fn from_status(st: ProcStatus) -> ProcRow {
    ProcRow {
        pid: st.pid,
        ppid: st.ppid,
        name: st.name,
        state: st.state,
        mem_kb: st.vm_kb,
    }
}

fn clip_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn push_history(app: &mut TaskManager, used_kb: u64) {
    app.history[app.hist_pos] = used_kb;
    app.hist_pos = (app.hist_pos + 1) % HISTORY_LEN;
    if app.hist_len < HISTORY_LEN {
        app.hist_len += 1;
    }
}

fn parse_cpuinfo(raw: &str) -> (u32, Option<String>, Option<String>) {
    let mut cores = 0u32;
    let mut model: Option<String> = None;
    let mut vendor: Option<String> = None;
    for line in raw.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        if key.eq_ignore_ascii_case("processor") && value.parse::<u32>().is_ok() {
            cores += 1;
        } else if model.is_none()
            && (key.eq_ignore_ascii_case("model name")
                || key.eq_ignore_ascii_case("processor")
                || key.eq_ignore_ascii_case("hardware")
                || key.eq_ignore_ascii_case("cpu model"))
        {
            if !value.is_empty() {
                model = Some(clip_chars(value, 120));
            }
        } else if vendor.is_none()
            && (key.eq_ignore_ascii_case("vendor_id")
                || key.eq_ignore_ascii_case("cpu implementer"))
            && !value.is_empty()
        {
            vendor = Some(clip_chars(value, 80));
        }
    }
    (cores, model, vendor)
}

fn parse_silos(raw: &str) -> Silos {
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Silos {
            columns: Vec::new(),
            rows: Vec::new(),
            error: Some(String::from("/proc/silos unavailable")),
        };
    };
    if !header.contains('\t') {
        return Silos {
            columns: Vec::new(),
            rows: Vec::new(),
            error: Some(String::from("/proc/silos unavailable (unexpected format)")),
        };
    }
    let columns: Vec<String> = header
        .split('\t')
        .take(MAX_SILO_CELLS)
        .map(|s| clip_chars(s.trim(), 48))
        .collect();
    let mut rows = Vec::new();
    for line in lines {
        if rows.len() >= MAX_SILO_ROWS {
            break;
        }
        let cells: Vec<String> = line
            .split('\t')
            .take(MAX_SILO_CELLS)
            .map(|s| clip_chars(s.trim(), 64))
            .collect();
        if cells.is_empty() || (cells.len() == 1 && cells[0].is_empty()) {
            continue;
        }
        rows.push(SiloRow { cells });
    }
    Silos {
        columns,
        rows,
        error: None,
    }
}

fn silo_column_weight(name: &str) -> u32 {
    if name.eq_ignore_ascii_case("name") {
        3
    } else if name.eq_ignore_ascii_case("id")
        || name.eq_ignore_ascii_case("state")
        || name.eq_ignore_ascii_case("tasks")
    {
        1
    } else {
        2
    }
}

fn silo_cell(row: &SiloRow, idx: usize) -> &str {
    row.cells.get(idx).map(String::as_str).unwrap_or("")
}

fn silo_mem_text(raw: &str) -> String {
    match raw.parse::<u64>() {
        Ok(bytes) => procfs::format_bytes(bytes),
        Err(_) => String::from(raw),
    }
}

impl TaskManager {
    fn proc_autofit_width(&self, divider: usize) -> u32 {
        let mut max_px = win95::text_width(PROC_COLS.get(divider).copied().unwrap_or(""));
        for row in self.procs.iter().take(1024) {
            let text = match divider {
                0 => format!("{}", row.pid),
                1 => row.name.clone(),
                2 => row.state.clone(),
                3 => format!("{}", row.ppid),
                4 => match row.mem_kb {
                    Some(kb) => procfs::format_bytes(kb.saturating_mul(1024)),
                    None => String::from("n/a"),
                },
                _ => String::new(),
            };
            max_px = max_px.max(3u32.saturating_add(win95::text_width(&text)));
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }

    fn silo_autofit_width(&self, divider: usize) -> u32 {
        let labels = self.services_labels();
        let label = labels.get(divider).copied().unwrap_or("");
        let mut max_px = win95::text_width(label);
        for row in self.silos.rows.iter().take(1024) {
            let raw = silo_cell(row, divider);
            let text = if label.to_ascii_lowercase().contains("mem") {
                silo_mem_text(raw)
            } else {
                String::from(raw)
            };
            max_px = max_px.max(3u32.saturating_add(win95::text_width(&text)));
        }
        columns::auto_fit_width(max_px, 12, columns::MIN_COLUMN_W, columns::MAX_COLUMN_W)
    }

    fn refresh(&mut self) {
        self.refresh_processes();
        self.refresh_memory();
        self.refresh_cpu();
        self.refresh_silos();
    }

    fn refresh_processes(&mut self) {
        self.procs.clear();
        self.proc_error = None;
        match vfs::read_dir("/proc") {
            Err(e) => {
                self.proc_error = Some(format!("/proc unreadable: {:?}", e));
            }
            Ok(entries) => {
                let mut pids = Vec::new();
                for entry in entries {
                    if pids.len() >= MAX_PROCS {
                        break;
                    }
                    if let Ok(pid) = entry.name.parse::<u32>() {
                        pids.push(pid);
                    }
                }
                pids.sort_unstable();
                for pid in pids {
                    let path = format!("/proc/{}/status", pid);
                    let Ok(bytes) = vfs::read_file(&path, 4096) else {
                        continue;
                    };
                    let text = String::from_utf8_lossy(&bytes);
                    if let Some(st) = procfs::parse_process_status(&text) {
                        self.procs.push(from_status(st));
                    }
                }
                self.procs.sort_by_key(|p| p.pid);
                if self.procs.is_empty() && self.proc_error.is_none() {
                    self.proc_error = Some(String::from("No readable process status in /proc"));
                }
            }
        }
        if let Some(sel) = self.selected_proc {
            if self.procs.is_empty() {
                self.selected_proc = None;
            } else if sel >= self.procs.len() {
                self.selected_proc = Some(self.procs.len() - 1);
            }
        }
    }

    fn refresh_memory(&mut self) {
        match vfs::read_file("/proc/meminfo", 4096) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                match procfs::parse_meminfo(&text) {
                    Some(info) => {
                        self.mem = Some(info);
                        self.mem_error = None;
                        let used = info.total_kb.saturating_sub(info.available_kb);
                        push_history(self, used);
                    }
                    None => {
                        self.mem = None;
                        self.mem_error = Some(String::from("/proc/meminfo format not recognized"));
                    }
                }
            }
            Err(e) => {
                self.mem = None;
                self.mem_error = Some(format!("/proc/meminfo unavailable: {:?}", e));
            }
        }
    }

    fn refresh_cpu(&mut self) {
        self.version = None;
        self.cpu_model = None;
        self.cpu_vendor = None;
        self.cpu_cores = 0;
        self.cpu_error = false;
        if let Ok(bytes) = vfs::read_file("/proc/version", 4096) {
            let text = String::from_utf8_lossy(&bytes);
            let line = text.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                self.version = Some(clip_chars(line, 180));
            }
        }
        match vfs::read_file("/proc/cpuinfo", 4096) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let (cores, model, vendor) = parse_cpuinfo(&text);
                self.cpu_cores = cores;
                self.cpu_model = model;
                self.cpu_vendor = vendor;
                if cores == 0 && self.cpu_model.is_none() {
                    self.cpu_error = true;
                }
            }
            Err(_) => {
                self.cpu_error = true;
            }
        }
    }

    fn refresh_silos(&mut self) {
        let parsed = match vfs::read_file("/proc/silos", 8192) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                parse_silos(&text)
            }
            Err(e) => Silos {
                columns: Vec::new(),
                rows: Vec::new(),
                error: Some(format!("/proc/silos unavailable: {:?}", e)),
            },
        };
        self.silos = parsed;
        if let Some(sel) = self.selected_silo {
            if self.silos.rows.is_empty() {
                self.selected_silo = None;
            } else if sel >= self.silos.rows.len() {
                self.selected_silo = Some(self.silos.rows.len() - 1);
            }
        }
    }

    fn services_labels(&self) -> Vec<&str> {
        if self.silos.columns.is_empty() {
            SILO_COLS.to_vec()
        } else {
            self.silos
                .columns
                .iter()
                .take(MAX_SILO_CELLS)
                .map(String::as_str)
                .collect()
        }
    }

    fn services_weights(&self) -> Vec<u32> {
        if self.silos.columns.is_empty() {
            SILO_FALLBACK_WEIGHTS.to_vec()
        } else {
            self.silos
                .columns
                .iter()
                .take(MAX_SILO_CELLS)
                .map(|name| silo_column_weight(name))
                .collect()
        }
    }

    fn tab_count(&self) -> usize {
        match self.tab {
            0 => self.procs.len(),
            2 => self.silos.rows.len(),
            _ => 0,
        }
    }

    fn active_selection(&self) -> Option<usize> {
        match self.tab {
            0 => self.selected_proc,
            2 => self.selected_silo,
            _ => None,
        }
    }

    fn set_active_selection(&mut self, value: Option<usize>) {
        match self.tab {
            0 => self.selected_proc = value,
            2 => self.selected_silo = value,
            _ => {}
        }
    }

    fn active_scroll(&self) -> usize {
        match self.tab {
            0 => self.scroll_proc,
            2 => self.scroll_silo,
            _ => 0,
        }
    }

    fn set_active_scroll(&mut self, value: usize) {
        match self.tab {
            0 => self.scroll_proc = value,
            2 => self.scroll_silo = value,
            _ => {}
        }
    }

    fn paint_procs(&self, canvas: &mut Canvas, content: Rect) {
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let info = format!(
            "{} processes - read-only (end-task requires a kernel signal API)",
            self.procs.len()
        );
        let line_y = content.y + INFO_Y;
        let info_text = self.proc_error.as_deref().unwrap_or(&info);
        win95::draw_text_aa(
            canvas,
            content.x + MARGIN,
            line_y,
            info_text,
            win95::WINDOW_TEXT,
            content,
        );

        let view = table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS);
        let area = view.area;
        let track = view.track;
        let visible = view.visible;
        let cols = view.widths;
        let content_w = columns::content_width(&cols);
        let scroll_x = self
            .proc_cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, area.w)) as i32;
        self.paint_table_header(
            canvas,
            content,
            area.x,
            area.w,
            scroll_x,
            &cols,
            &PROC_COLS,
            self.proc_cols.highlighted(),
        );
        let count = self.procs.len();
        let scroll = if visible == 0 {
            0
        } else {
            self.scroll_proc.min(count.saturating_sub(visible))
        };
        if visible > 0 && track.h >= 34 && count > 0 {
            win95::paint_scrollbar(
                canvas,
                on(content, track),
                palette,
                scroll as i32,
                0,
                count as i32,
                visible as i32,
            );
        }
        let viewport = on(content, area);
        for vi in 0..visible {
            let idx = scroll + vi;
            if idx >= count {
                break;
            }
            let row = &self.procs[idx];
            let local = Rect {
                x: area.x,
                y: area.y + vi as i32 * ROW_H,
                w: area.w,
                h: ROW_H as u32,
            };
            let selected = self.selected_proc == Some(idx);
            let surf = on(content, local);
            win95::paint_list_row(canvas, surf, selected, false, true);
            let color = if selected {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let mem = match row.mem_kb {
                Some(kb) => procfs::format_bytes(kb.saturating_mul(1024)),
                None => String::from("n/a"),
            };
            let pid = format!("{}", row.pid);
            let ppid = format!("{}", row.ppid);
            paint_cells(
                canvas,
                surf,
                &cols,
                &[
                    pid.as_str(),
                    row.name.as_str(),
                    row.state.as_str(),
                    ppid.as_str(),
                    mem.as_str(),
                ],
                color,
                scroll_x,
                viewport,
            );
        }
        if let Some(i) = self.proc_cols.highlighted() {
            let mut edge = area.x as i64;
            for w in cols.iter().take(i + 1) {
                edge += *w as i64;
            }
            win95::paint_column_guide(
                canvas,
                viewport,
                content.x + edge as i32 - scroll_x,
                win95::SELECTION,
            );
        }
        if let Some(hs) = view.hscroll {
            let track = on(content, hs);
            win95::paint_scrollbar_h(
                canvas,
                track,
                palette,
                scroll_x,
                0,
                content_w.min(i32::MAX as u32) as i32,
                area.w.min(i32::MAX as u32) as i32,
            );
        }

        let details = details_rect(width, height);
        let dsurf = on(content, details);
        win95::paint_status_panel(canvas, dsurf);
        let clip = shrink_rect(dsurf, 6, 4);
        let mut y = clip.y;
        if let Some(err) = &self.proc_error {
            draw_wrapped(
                canvas,
                clip,
                clip.x,
                y,
                clip.w as i32,
                4,
                err,
                win95::WINDOW_TEXT,
            );
        } else if let Some(sel) = self.selected_proc.and_then(|i| self.procs.get(i)) {
            let mem = match sel.mem_kb {
                Some(kb) => procfs::format_bytes(kb.saturating_mul(1024)),
                None => String::from("n/a"),
            };
            let head = format!("PID {}  PPID {}  State: {}", sel.pid, sel.ppid, sel.state);
            win95::draw_text_aa(canvas, clip.x, y, &head, win95::WINDOW_TEXT, clip);
            y += LINE_H;
            let second = format!("Name: {}  Memory: {}", sel.name, mem);
            win95::draw_text_aa(canvas, clip.x, y, &second, win95::WINDOW_TEXT, clip);
            y += LINE_H;
            let third = format!("/proc/{}/status", sel.pid);
            win95::draw_text_aa(canvas, clip.x, y, &third, win95::DISABLED, clip);
            y += LINE_H;
            if y + LINE_H <= clip.y + clip.h as i32 {
                win95::draw_text_aa(
                    canvas,
                    clip.x,
                    y,
                    "End task is disabled: kernel signal API not wired to Lucarne.",
                    win95::DISABLED,
                    clip,
                );
            }
        } else {
            win95::draw_text_aa(
                canvas,
                clip.x,
                y,
                "Select a process row to see details.",
                win95::DISABLED,
                clip,
            );
        }
    }

    fn paint_perf(&self, canvas: &mut Canvas, content: Rect) {
        let palette = &win95::WIN95_PALETTE;
        let x0 = content.x + 10;
        let right = content.x + content.w as i32 - 10;
        let bar_w = (right - x0).max(20) as u32;
        let y0 = content.y + 36;
        win95::draw_text_aa_bold(canvas, x0, y0, "Memory", win95::WINDOW_TEXT, content);

        let next_y;
        if let Some(info) = self.mem {
            let total_bytes = info.total_kb.saturating_mul(1024);
            let used_kb = info.total_kb.saturating_sub(info.available_kb);
            let used_bytes = used_kb.saturating_mul(1024);
            let free_bytes = info.free_kb.saturating_mul(1024);
            let avail_bytes = info.available_kb.saturating_mul(1024);
            let used_pct = procfs::percent(used_kb, info.total_kb);
            let free_pct = procfs::percent(info.free_kb, info.total_kb);
            let total_line = format!("Total: {}", procfs::format_bytes(total_bytes));
            win95::draw_text_aa(
                canvas,
                x0,
                y0 + 20,
                &total_line,
                win95::WINDOW_TEXT,
                content,
            );
            let used_line = format!("Used: {} ({}%)", procfs::format_bytes(used_bytes), used_pct);
            win95::draw_text_aa(canvas, x0, y0 + 38, &used_line, win95::WINDOW_TEXT, content);
            let used_bar = Rect {
                x: x0,
                y: y0 + 56,
                w: bar_w,
                h: 18,
            };
            win95::paint_progressbar(canvas, used_bar, palette, 0, 100, used_pct as i32, None);
            let free_line = format!("Free: {} ({}%)", procfs::format_bytes(free_bytes), free_pct);
            win95::draw_text_aa(canvas, x0, y0 + 78, &free_line, win95::WINDOW_TEXT, content);
            let free_bar = Rect {
                x: x0,
                y: y0 + 96,
                w: bar_w,
                h: 18,
            };
            win95::paint_progressbar(canvas, free_bar, palette, 0, 100, free_pct as i32, None);
            let avail_line = format!("Available: {}", procfs::format_bytes(avail_bytes));
            win95::draw_text_aa(
                canvas,
                x0,
                y0 + 118,
                &avail_line,
                win95::WINDOW_TEXT,
                content,
            );
            let graph_title = "Memory used history (last 48 samples, 2s refresh)";
            win95::draw_text_aa(
                canvas,
                x0,
                y0 + 140,
                graph_title,
                win95::WINDOW_TEXT,
                content,
            );
            let graph_h = content.h.saturating_sub(36 + 158 + 92).clamp(28, 90);
            let graph = Rect {
                x: x0,
                y: y0 + 158,
                w: bar_w,
                h: graph_h,
            };
            self.paint_history(canvas, content, graph, info.total_kb);
            next_y = graph.y + graph.h as i32 + 12;
        } else {
            let msg = self
                .mem_error
                .as_deref()
                .unwrap_or("/proc/meminfo unavailable");
            win95::draw_text_aa(canvas, x0, y0 + 22, msg, win95::WINDOW_TEXT, content);
            next_y = y0 + 48;
        }

        let mut y = next_y;
        match &self.version {
            Some(v) => {
                win95::draw_text_aa(canvas, x0, y, v, win95::WINDOW_TEXT, content);
            }
            None => {
                win95::draw_text_aa(
                    canvas,
                    x0,
                    y,
                    "/proc/version unavailable",
                    win95::DISABLED,
                    content,
                );
            }
        }
        y += LINE_H;
        if self.cpu_error && self.cpu_model.is_none() && self.cpu_cores == 0 {
            win95::draw_text_aa(
                canvas,
                x0,
                y,
                "/proc/cpuinfo unavailable",
                win95::DISABLED,
                content,
            );
            y += LINE_H;
        } else {
            let model = self
                .cpu_model
                .as_deref()
                .or(self.cpu_vendor.as_deref())
                .unwrap_or("unknown model");
            let cpu_line = format!("CPU: {}", model);
            win95::draw_text_aa(canvas, x0, y, &cpu_line, win95::WINDOW_TEXT, content);
            y += LINE_H;
            if let Some(vendor) = &self.cpu_vendor {
                let vendor_line = format!("Vendor: {}", vendor);
                win95::draw_text_aa(canvas, x0, y, &vendor_line, win95::WINDOW_TEXT, content);
                y += LINE_H;
            }
            let cores_line = if self.cpu_cores > 0 {
                format!("Logical CPUs: {}", self.cpu_cores)
            } else {
                String::from("Logical CPU count not exposed")
            };
            win95::draw_text_aa(canvas, x0, y, &cores_line, win95::WINDOW_TEXT, content);
            y += LINE_H;
        }
        win95::draw_text_aa(
            canvas,
            x0,
            y,
            "CPU load, disk and network activity are not exposed by /proc.",
            win95::DISABLED,
            content,
        );
    }

    fn paint_history(&self, canvas: &mut Canvas, clip: Rect, rect: Rect, total_kb: u64) {
        fill_clipped(canvas, clip, rect, win95::FIELD);
        stroke_clipped(canvas, clip, rect, win95::SHADOW);
        if total_kb == 0 || self.hist_len == 0 || rect.w < 8 || rect.h < 8 {
            return;
        }
        let inner = Rect {
            x: rect.x + 2,
            y: rect.y + 2,
            w: rect.w.saturating_sub(4),
            h: rect.h.saturating_sub(4),
        };
        let inner_w = inner.w as i64;
        let inner_h = inner.h as i64;
        for i in 0..self.hist_len {
            let idx = if self.hist_len >= HISTORY_LEN {
                (self.hist_pos + i) % HISTORY_LEN
            } else {
                i
            };
            let slot = HISTORY_LEN - self.hist_len + i;
            let bx = inner.x as i64 + slot as i64 * inner_w / HISTORY_LEN as i64;
            let bw = ((inner_w / HISTORY_LEN as i64) - 1).max(1) as u32;
            let used = self.history[idx].min(total_kb);
            let bh = (inner_h as u64 * used / total_kb) as i64;
            if bh > 0 {
                let bar = Rect {
                    x: bx as i32,
                    y: (inner.y as i64 + inner_h - bh) as i32,
                    w: bw,
                    h: bh as u32,
                };
                fill_clipped(canvas, clip, bar, win95::SELECTION);
            }
        }
    }

    fn paint_services(&self, canvas: &mut Canvas, content: Rect) {
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let info = format!("{} silos in /proc/silos", self.silos.rows.len());
        let line_y = content.y + INFO_Y;
        let info_text = self.silos.error.as_deref().unwrap_or(&info);
        win95::draw_text_aa(
            canvas,
            content.x + MARGIN,
            line_y,
            info_text,
            win95::WINDOW_TEXT,
            content,
        );

        let labels = self.services_labels();
        let weights = self.services_weights();
        let view = table_geom(width, height, &self.silo_cols, &weights);
        let area = view.area;
        let track = view.track;
        let visible = view.visible;
        let cols = view.widths;
        let content_w = columns::content_width(&cols);
        let scroll_x = self
            .silo_cols
            .scroll_x()
            .min(columns::max_scroll_content(content_w, area.w)) as i32;
        self.paint_table_header(
            canvas,
            content,
            area.x,
            area.w,
            scroll_x,
            &cols,
            &labels,
            self.silo_cols.highlighted(),
        );
        let count = self.silos.rows.len();
        let scroll = if visible == 0 {
            0
        } else {
            self.scroll_silo.min(count.saturating_sub(visible))
        };
        if visible > 0 && track.h >= 34 && count > 0 {
            win95::paint_scrollbar(
                canvas,
                on(content, track),
                palette,
                scroll as i32,
                0,
                count as i32,
                visible as i32,
            );
        }
        let viewport = on(content, area);
        for vi in 0..visible {
            let idx = scroll + vi;
            let Some(row) = self.silos.rows.get(idx) else {
                break;
            };
            let local = Rect {
                x: area.x,
                y: area.y + vi as i32 * ROW_H,
                w: area.w,
                h: ROW_H as u32,
            };
            let selected = self.selected_silo == Some(idx);
            let surf = on(content, local);
            win95::paint_list_row(canvas, surf, selected, false, true);
            let color = if selected {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let cells_owned: Vec<String> = labels
                .iter()
                .enumerate()
                .map(|(ci, label)| {
                    let raw = silo_cell(row, ci);
                    if label.to_ascii_lowercase().contains("mem") {
                        silo_mem_text(raw)
                    } else {
                        String::from(raw)
                    }
                })
                .collect();
            let cells: Vec<&str> = cells_owned.iter().map(String::as_str).collect();
            paint_cells(canvas, surf, &cols, &cells, color, scroll_x, viewport);
        }
        if let Some(i) = self.silo_cols.highlighted() {
            let mut edge = area.x as i64;
            for w in cols.iter().take(i + 1) {
                edge += *w as i64;
            }
            win95::paint_column_guide(
                canvas,
                viewport,
                content.x + edge as i32 - scroll_x,
                win95::SELECTION,
            );
        }
        if let Some(hs) = view.hscroll {
            let track = on(content, hs);
            win95::paint_scrollbar_h(
                canvas,
                track,
                palette,
                scroll_x,
                0,
                content_w.min(i32::MAX as u32) as i32,
                area.w.min(i32::MAX as u32) as i32,
            );
        }

        let details = details_rect(width, height);
        let dsurf = on(content, details);
        win95::paint_status_panel(canvas, dsurf);
        let clip = shrink_rect(dsurf, 6, 4);
        if let Some(err) = &self.silos.error {
            draw_wrapped(
                canvas,
                clip,
                clip.x,
                clip.y,
                clip.w as i32,
                4,
                err,
                win95::WINDOW_TEXT,
            );
        } else if let Some(row) = self.selected_silo.and_then(|i| self.silos.rows.get(i)) {
            let mut line = String::new();
            for (i, cell) in row.cells.iter().enumerate() {
                let col = self
                    .silos
                    .columns
                    .get(i)
                    .map(String::as_str)
                    .unwrap_or("col");
                if !line.is_empty() {
                    line.push_str("  |  ");
                }
                line.push_str(col);
                line.push_str(": ");
                line.push_str(cell);
            }
            draw_wrapped(
                canvas,
                clip,
                clip.x,
                clip.y,
                clip.w as i32,
                5,
                &line,
                win95::WINDOW_TEXT,
            );
        } else {
            win95::draw_text_aa(
                canvas,
                clip.x,
                clip.y,
                "Select a silo row to see all columns.",
                win95::DISABLED,
                clip,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_table_header(
        &self,
        canvas: &mut Canvas,
        content: Rect,
        x: i32,
        viewport_w: u32,
        scroll_x: i32,
        cols: &[u32],
        labels: &[&str],
        highlighted: Option<usize>,
    ) {
        let clip = on(
            content,
            Rect {
                x,
                y: HEADER_Y,
                w: viewport_w,
                h: HEADER_H,
            },
        );
        let mut cx = x;
        for (i, &width) in cols.iter().enumerate() {
            let cell_local = Rect {
                x: cx - scroll_x,
                y: HEADER_Y,
                w: width,
                h: HEADER_H,
            };
            let surf = on(content, cell_local);
            win95::paint_header_cell_clipped(
                canvas,
                surf,
                clip,
                labels.get(i).copied().unwrap_or(""),
                false,
            );
            cx += width as i32;
        }
        let mut div_x = clip.x as i64;
        for (i, &width) in cols.iter().enumerate().take(cols.len().saturating_sub(1)) {
            div_x += width as i64;
            win95::paint_header_divider(
                canvas,
                clip,
                div_x as i32 - scroll_x,
                highlighted == Some(i),
            );
        }
    }
}

impl App for TaskManager {
    fn paint(&self, canvas: &mut Canvas, content: Rect, _env: &AppEnv) {
        let width = content.w;
        for (i, label) in TAB_LABELS.iter().enumerate() {
            let r = tab_rect(i, width);
            win95::paint_tab(canvas, on(content, r), label, self.tab == i);
        }
        let rr = on(content, refresh_rect(width));
        win95::paint_button_labeled(
            canvas,
            rr,
            &win95::WIN95_PALETTE,
            "Refresh",
            false,
            false,
            true,
            false,
        );
        match self.tab {
            0 => self.paint_procs(canvas, content),
            1 => self.paint_perf(canvas, content),
            _ => self.paint_services(canvas, content),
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
        let width = env.content.w;
        let height = env.content.h;
        for i in 0..3 {
            if in_rect(tab_rect(i, width), local_x, local_y) {
                if self.tab == i {
                    return false;
                }
                self.proc_cols.reset_interaction();
                self.silo_cols.reset_interaction();
                self.tab = i;
                return true;
            }
        }
        if in_rect(refresh_rect(width), local_x, local_y) {
            self.refresh();
            self.last_refresh_ns = env.now_ns;
            return true;
        }
        if self.tab != 0 && self.tab != 2 {
            return false;
        }
        let view = if self.tab == 0 {
            table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS)
        } else {
            let weights = self.services_weights();
            table_geom(width, height, &self.silo_cols, &weights)
        };
        let area = view.area;
        let visible = view.visible;
        let header = table_header_rect(width, height);
        let content_w = columns::content_width(&view.widths);
        let scroll_x = if self.tab == 0 {
            self.proc_cols.scroll_x()
        } else {
            self.silo_cols.scroll_x()
        }
        .min(columns::max_scroll_content(content_w, area.w)) as i32;
        if in_rect(header, local_x, local_y) || in_rect(area, local_x, local_y) {
            let pressed = if self.tab == 0 {
                self.proc_cols.press(
                    area.w,
                    &PROC_WEIGHTS,
                    columns::MIN_COLUMN_W,
                    header.x - scroll_x,
                    local_x,
                    env.now_ns,
                )
            } else {
                let weights = self.services_weights();
                self.silo_cols.press(
                    area.w,
                    &weights,
                    columns::MIN_COLUMN_W,
                    header.x - scroll_x,
                    local_x,
                    env.now_ns,
                )
            };
            match pressed {
                ColumnPress::None => {}
                ColumnPress::Drag(_) => return true,
                ColumnPress::AutoFit(i) => {
                    if self.tab == 0 {
                        let w = self.proc_autofit_width(i);
                        self.proc_cols.set_width(
                            i,
                            w,
                            area.w,
                            &PROC_WEIGHTS,
                            columns::MIN_COLUMN_W,
                        );
                    } else {
                        let weights = self.services_weights();
                        let w = self.silo_autofit_width(i);
                        self.silo_cols
                            .set_width(i, w, area.w, &weights, columns::MIN_COLUMN_W);
                    }
                    return true;
                }
            }
        }
        if let Some(hs) = view.hscroll {
            if in_rect(hs, local_x, local_y) {
                return if self.tab == 0 {
                    self.proc_cols.hbar_press(hs, local_x, content_w, area.w)
                } else {
                    self.silo_cols.hbar_press(hs, local_x, content_w, area.w)
                };
            }
        }
        if visible == 0 || !in_rect(area, local_x, local_y) {
            return false;
        }
        let count = self.tab_count();
        if count == 0 {
            return false;
        }
        let scroll = self.active_scroll().min(count.saturating_sub(visible));
        let row = scroll + ((local_y - area.y) as usize) / ROW_H as usize;
        if row >= count {
            return false;
        }
        if self.active_selection() == Some(row) {
            return false;
        }
        self.set_active_selection(Some(row));
        let scroll = selection::clamp_scroll(self.active_scroll(), Some(row), visible, count);
        self.set_active_scroll(scroll);
        true
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if self.tab != 0 && self.tab != 2 {
            return false;
        }
        let width = env.content.w;
        let height = env.content.h;
        let view = if self.tab == 0 {
            table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS)
        } else {
            let weights = self.services_weights();
            table_geom(width, height, &self.silo_cols, &weights)
        };
        let area = view.area;
        let header = table_header_rect(width, height);
        let content_w = columns::content_width(&view.widths);
        let in_table = in_rect(header, local_x, local_y) || in_rect(area, local_x, local_y);
        if self.tab == 0 {
            if self.proc_cols.dragging() {
                return self.proc_cols.motion(
                    area.w,
                    &PROC_WEIGHTS,
                    columns::MIN_COLUMN_W,
                    local_x,
                );
            }
            if self.proc_cols.hbar_dragging() {
                if let Some(hs) = view.hscroll {
                    return self.proc_cols.hbar_motion(hs, local_x, content_w, area.w);
                }
                return false;
            }
            let scroll_x =
                self.proc_cols
                    .scroll_x()
                    .min(columns::max_scroll_content(content_w, area.w)) as i32;
            self.proc_cols.hover_update(
                area.w,
                &PROC_WEIGHTS,
                columns::MIN_COLUMN_W,
                header.x - scroll_x,
                local_x,
                in_table,
            )
        } else {
            let weights = self.services_weights();
            if self.silo_cols.dragging() {
                return self
                    .silo_cols
                    .motion(area.w, &weights, columns::MIN_COLUMN_W, local_x);
            }
            if self.silo_cols.hbar_dragging() {
                if let Some(hs) = view.hscroll {
                    return self.silo_cols.hbar_motion(hs, local_x, content_w, area.w);
                }
                return false;
            }
            let scroll_x =
                self.silo_cols
                    .scroll_x()
                    .min(columns::max_scroll_content(content_w, area.w)) as i32;
            self.silo_cols.hover_update(
                area.w,
                &weights,
                columns::MIN_COLUMN_W,
                header.x - scroll_x,
                local_x,
                in_table,
            )
        }
    }

    fn pointer_release(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let proc_changed = self.proc_cols.release();
        let silo_changed = self.silo_cols.release();
        if proc_changed || silo_changed {
            self.proc_cols.save_widths();
            self.silo_cols.save_widths();
        }
        proc_changed || silo_changed
    }

    fn cursor_at(&self, local_x: i32, local_y: i32, env: &AppEnv) -> Option<u32> {
        if self.tab == 0 && (self.proc_cols.dragging() || self.proc_cols.hbar_dragging()) {
            return Some(CURSOR_SHAPE_RESIZE_H);
        }
        if self.tab == 2 && (self.silo_cols.dragging() || self.silo_cols.hbar_dragging()) {
            return Some(CURSOR_SHAPE_RESIZE_H);
        }
        if self.tab != 0 && self.tab != 2 {
            return None;
        }
        let width = env.content.w;
        let height = env.content.h;
        let view = if self.tab == 0 {
            table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS)
        } else {
            let weights = self.services_weights();
            table_geom(width, height, &self.silo_cols, &weights)
        };
        let area = view.area;
        let header = table_header_rect(width, height);
        if !(in_rect(header, local_x, local_y) || in_rect(area, local_x, local_y)) {
            return None;
        }
        let content_w = columns::content_width(&view.widths);
        let scroll_x = if self.tab == 0 {
            self.proc_cols.scroll_x()
        } else {
            self.silo_cols.scroll_x()
        }
        .min(columns::max_scroll_content(content_w, area.w)) as i32;
        columns::hit_divider(
            &view.widths,
            header.x - scroll_x,
            local_x,
            columns::COLUMN_GRIP_TOLERANCE,
        )
        .map(|_| CURSOR_SHAPE_RESIZE_H)
    }

    fn pointer_axis(
        &mut self,
        local_x: i32,
        local_y: i32,
        delta: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if delta == 0 || (self.tab != 0 && self.tab != 2) {
            return false;
        }
        let width = env.content.w;
        let height = env.content.h;
        let view = if self.tab == 0 {
            table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS)
        } else {
            let weights = self.services_weights();
            table_geom(width, height, &self.silo_cols, &weights)
        };
        let area = view.area;
        let visible = view.visible;
        if env.shift {
            let content_w = columns::content_width(&view.widths);
            let dx = if delta > 0 { -32 } else { 32 };
            return if self.tab == 0 {
                self.proc_cols.scroll_by(dx, content_w, area.w)
            } else {
                self.silo_cols.scroll_by(dx, content_w, area.w)
            };
        }
        if visible == 0 || !in_rect(area, local_x, local_y) {
            return false;
        }
        let count = self.tab_count();
        if count <= visible {
            return false;
        }
        let max_scroll = count - visible;
        let step = if delta > 0 { -3 } else { 3 };
        let current = self.active_scroll();
        let next = (current as i32 + step).clamp(0, max_scroll as i32) as usize;
        if next == current {
            return false;
        }
        self.set_active_scroll(next);
        true
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        match key.code {
            KEY_TAB => {
                let next = if key.shift {
                    (self.tab + 2) % 3
                } else {
                    (self.tab + 1) % 3
                };
                if next == self.tab {
                    return false;
                }
                self.tab = next;
                return true;
            }
            KEY_F5 => {
                self.refresh();
                self.last_refresh_ns = env.now_ns;
                return true;
            }
            KEY_LEFT => {
                let next = (self.tab + 2) % 3;
                if next == self.tab {
                    return false;
                }
                self.tab = next;
                return true;
            }
            KEY_RIGHT => {
                let next = (self.tab + 1) % 3;
                if next == self.tab {
                    return false;
                }
                self.tab = next;
                return true;
            }
            _ => {}
        }
        if self.tab != 0 && self.tab != 2 {
            return false;
        }
        let count = self.tab_count();
        if count == 0 {
            return false;
        }
        let view = if self.tab == 0 {
            table_geom(env.content.w, env.content.h, &self.proc_cols, &PROC_WEIGHTS)
        } else {
            let weights = self.services_weights();
            table_geom(env.content.w, env.content.h, &self.silo_cols, &weights)
        };
        let visible = view.visible;
        if visible == 0 {
            return false;
        }
        let old_selected = self.active_selection();
        let old_scroll = self.active_scroll();
        let next = match key.code {
            KEY_UP => selection::move_selection(old_selected, count, -1),
            KEY_DOWN => selection::move_selection(old_selected, count, 1),
            KEY_HOME => Some(0),
            KEY_END => Some(count - 1),
            KEY_PGUP => selection::move_selection(
                old_selected,
                count,
                -(selection::page_delta(visible) as i32),
            ),
            KEY_PGDN => selection::move_selection(
                old_selected,
                count,
                selection::page_delta(visible) as i32,
            ),
            _ => return false,
        };
        let next = next.map(|i| i.min(count - 1));
        let scroll = selection::clamp_scroll(old_scroll, next, visible, count);
        if next == old_selected && scroll == old_scroll {
            return false;
        }
        self.set_active_selection(next);
        self.set_active_scroll(scroll);
        true
    }

    fn tick(&mut self, env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        if self.last_refresh_ns == 0 {
            self.last_refresh_ns = env.now_ns.max(1);
            return false;
        }
        if env.now_ns.saturating_sub(self.last_refresh_ns) >= REFRESH_NS {
            self.last_refresh_ns = env.now_ns;
            self.refresh();
            return true;
        }
        let mut changed = false;
        let width = env.content.w;
        let height = env.content.h;
        let proc_view = table_geom(width, height, &self.proc_cols, &PROC_WEIGHTS);
        if self
            .proc_cols
            .clamp_scroll(columns::content_width(&proc_view.widths), proc_view.area.w)
        {
            changed = true;
        }
        let weights = self.services_weights();
        let silo_view = table_geom(width, height, &self.silo_cols, &weights);
        if self
            .silo_cols
            .clamp_scroll(columns::content_width(&silo_view.widths), silo_view.area.w)
        {
            changed = true;
        }
        changed
    }
}

fn tab_width(width: u32) -> u32 {
    let avail = width.saturating_sub((2 * MARGIN) as u32 + 82 + 4);
    (avail / 3).clamp(40, 108)
}

fn tab_rect(i: usize, width: u32) -> Rect {
    let tw = tab_width(width);
    Rect {
        x: MARGIN + i as i32 * (tw as i32 + 2),
        y: TAB_Y,
        w: tw,
        h: TAB_H,
    }
}

fn refresh_rect(width: u32) -> Rect {
    Rect {
        x: width as i32 - MARGIN - 76,
        y: TAB_Y,
        w: 76,
        h: 24,
    }
}

fn details_rect(width: u32, height: u32) -> Rect {
    let dh = if height >= 300 { 76 } else { 54 };
    let y = (height as i32 - dh as i32 - MARGIN).max(ROWS_Y + ROW_H + 4);
    Rect {
        x: MARGIN,
        y,
        w: width.saturating_sub((2 * MARGIN) as u32),
        h: dh,
    }
}

struct TableGeom {
    area: Rect,
    track: Rect,
    visible: usize,
    hscroll: Option<Rect>,
    widths: Vec<u32>,
}

fn table_geom(width: u32, height: u32, cols: &ColumnState, weights: &[u32]) -> TableGeom {
    let (base_area, base_track, _) = rows_area(width, height);
    let mut widths = vec![0u32; weights.len()];
    cols.fitted_into(base_area.w, weights, columns::MIN_COLUMN_W, &mut widths);
    let content_w = columns::content_width(&widths);
    let hscroll_on = content_w > base_area.w && base_area.w > 0 && base_area.h > ROW_H as u32;
    let area = if hscroll_on {
        Rect {
            h: base_area.h - ROW_H as u32,
            ..base_area
        }
    } else {
        base_area
    };
    let visible = if area.h >= ROW_H as u32 {
        (area.h as i32 / ROW_H) as usize
    } else {
        0
    };
    let track = Rect {
        h: area.h,
        ..base_track
    };
    let hscroll = if hscroll_on {
        Some(Rect {
            x: area.x,
            y: area.y + area.h as i32,
            w: area.w,
            h: ROW_H as u32,
        })
    } else {
        None
    };
    TableGeom {
        area,
        track,
        visible,
        hscroll,
        widths,
    }
}

fn rows_area(width: u32, height: u32) -> (Rect, Rect, usize) {
    let details = details_rect(width, height);
    let bottom = details.y - MARGIN;
    let h = (bottom - ROWS_Y).max(0) as u32;
    let w = width.saturating_sub((2 * MARGIN) as u32 + 20);
    let area = Rect {
        x: MARGIN,
        y: ROWS_Y,
        w,
        h,
    };
    let track = Rect {
        x: width as i32 - MARGIN - 16,
        y: ROWS_Y,
        w: 16,
        h,
    };
    let visible = if h >= ROW_H as u32 {
        (h as i32 / ROW_H) as usize
    } else {
        0
    };
    (area, track, visible)
}

fn table_header_rect(width: u32, height: u32) -> Rect {
    let (area, _, _) = rows_area(width, height);
    Rect {
        x: area.x,
        y: HEADER_Y,
        w: area.w,
        h: HEADER_H,
    }
}

fn paint_cells(
    canvas: &mut Canvas,
    row: Rect,
    cols: &[u32],
    cells: &[&str],
    color: u32,
    scroll_x: i32,
    viewport: Rect,
) {
    let line_h = win95::font_line_height() as i32;
    let ty = row.y + ((row.h as i32 - line_h) / 2).max(0);
    let mut cx = row.x - scroll_x;
    for (i, &width) in cols.iter().enumerate() {
        if width >= 6 {
            let cell = Rect {
                x: cx,
                y: row.y,
                w: width,
                h: row.h,
            };
            let clip = intersect_rect(cell, viewport);
            if clip.w > 0 {
                if let Some(text) = cells.get(i) {
                    win95::draw_text_aa(canvas, cell.x + 3, ty, text, color, clip);
                }
            }
        }
        cx += width as i32;
    }
}

fn intersect_rect(a: Rect, b: Rect) -> Rect {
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
        x: x0 as i32,
        y: y0 as i32,
        w: (x1 - x0) as u32,
        h: (y1 - y0) as u32,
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

fn stroke_clipped(canvas: &mut Canvas, clip: Rect, rect: Rect, color: u32) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: rect.w,
            h: 1,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y + rect.h as i32 - 1,
            w: rect.w,
            h: 1,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: 1,
            h: rect.h,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x + rect.w as i32 - 1,
            y: rect.y,
            w: 1,
            h: rect.h,
        },
        color,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_wrapped(
    canvas: &mut Canvas,
    clip: Rect,
    x: i32,
    y: i32,
    max_w: i32,
    max_lines: usize,
    text: &str,
    color: u32,
) {
    if max_w <= 0 || max_lines == 0 {
        return;
    }
    let line_h = win95::font_line_height() as i32;
    let mut line = String::new();
    let mut cy = y;
    let mut lines = 0usize;
    for ch in text.chars() {
        if ch == '\n' {
            win95::draw_text_aa(canvas, x, cy, &line, color, clip);
            lines += 1;
            if lines >= max_lines {
                return;
            }
            cy += line_h;
            line.clear();
            continue;
        }
        let c = if ch.is_ascii_graphic() || ch == ' ' {
            ch
        } else {
            '?'
        };
        line.push(c);
        if win95::text_width(&line) > max_w as u32 && line.chars().count() > 1 {
            line.pop();
            win95::draw_text_aa(canvas, x, cy, &line, color, clip);
            lines += 1;
            if lines >= max_lines {
                return;
            }
            cy += line_h;
            line.clear();
            line.push(c);
        }
    }
    if !line.is_empty() && lines < max_lines {
        win95::draw_text_aa(canvas, x, cy, &line, color, clip);
    }
}
