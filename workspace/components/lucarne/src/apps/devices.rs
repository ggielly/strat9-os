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
//! Device Manager: read-only inventory from /proc and /dev.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::{
    procfs::{format_bytes, parse_meminfo, MemInfo},
    selection::{clamp_scroll, move_selection, page_delta},
};
use lucarne_theme::{
    serenity::{FrameStyle, Rect},
    win95,
};

use super::{App, AppAction, AppEnv, KeyEvent};
use crate::{desktop::Canvas, vfs};

const CPUINFO_CAP: usize = 4096;
const MEMINFO_CAP: usize = 2048;
const VERSION_CAP: usize = 512;
const SILOS_CAP: usize = 8192;
const DEV_LIMIT: usize = 64;
const SILO_LIMIT: usize = 64;
const ROW_H: u32 = 18;
const SCROLL_W: u32 = 14;
const CATEGORIES: [&str; 4] = ["System", "Kernel", "Character devices", "Services / Silos"];

/// Create the Device Manager application state.
pub fn new() -> Box<dyn App> {
    Box::new(DevicesApp {
        data: load_data(),
        selected: Some(0),
        scroll: 0,
        expanded: [true, true, false, false],
    })
}

struct CpuSummary {
    model: String,
    vendor: String,
    cores: usize,
    error: Option<String>,
}

struct DevEntry {
    name: String,
    is_dir: bool,
    is_link: bool,
}

struct SiloRow {
    id: String,
    state: String,
    name: String,
    tasks: String,
    mem: String,
}

struct DeviceData {
    cpu: CpuSummary,
    mem: Option<MemInfo>,
    mem_err: Option<String>,
    version: Option<String>,
    version_err: Option<String>,
    dev: Vec<DevEntry>,
    dev_total: usize,
    dev_err: Option<String>,
    silos: Vec<SiloRow>,
    silo_total: usize,
    silo_err: Option<String>,
}

struct DevicesApp {
    data: DeviceData,
    selected: Option<usize>,
    scroll: usize,
    expanded: [bool; 4],
}

#[derive(Clone, Copy)]
enum Node {
    Category(usize),
    Cpu,
    Memory,
    Version,
    Dev(usize),
    Silo(usize),
}

struct Layout {
    refresh: Rect,
    info: Rect,
    left: Rect,
    right: Rect,
    note: Rect,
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
    let refresh = make_rect(left, content.y + 5, 72, 22);
    let info = make_rect(left + 78, content.y + 5, width.saturating_sub(78), 22);
    let note_h = 30u32;
    let note_y = content.y + content.h as i32 - 4 - note_h as i32;
    let note = make_rect(left, note_y, width, note_h);
    let main_y = content.y + 5 + 22 + 5;
    let main_h = (note_y - 4 - main_y).max(0) as u32;
    let gap = 6u32;
    let left_w = (width * 42 / 100).max(90).min(width.saturating_sub(gap));
    let left_rect = make_rect(left, main_y, left_w, main_h);
    let right_rect = make_rect(
        left + left_w as i32 + gap as i32,
        main_y,
        width.saturating_sub(left_w + gap),
        main_h,
    );
    Layout {
        refresh,
        info,
        left: left_rect,
        right: right_rect,
        note,
    }
}

fn visible_rows(left: Rect) -> usize {
    ((left.h.saturating_sub(4) / ROW_H) as usize).max(1)
}

fn read_text(path: &str, cap: usize) -> Result<String, String> {
    match vfs::read_file(path, cap) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        Err(e) => Err(format!("{:?}", e)),
    }
}

fn parse_cpu(raw: &str) -> CpuSummary {
    let mut model = String::new();
    let mut vendor = String::new();
    let mut cores = 0usize;
    let mut cpu_cores_field: Option<usize> = None;
    for line in raw.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "processor" => cores += 1,
            "model name" | "Processor" | "Hardware" => {
                if model.is_empty() && !value.is_empty() {
                    model = String::from(value);
                }
            }
            "vendor_id" => {
                if vendor.is_empty() && !value.is_empty() {
                    vendor = String::from(value);
                }
            }
            "cpu cores" => {
                if cpu_cores_field.is_none() {
                    cpu_cores_field = value.parse::<usize>().ok();
                }
            }
            _ => {}
        }
    }
    if cores == 0 {
        cores = cpu_cores_field.unwrap_or(0);
    }
    if model.is_empty() && cores == 0 && vendor.is_empty() {
        return CpuSummary {
            model: String::from("unavailable"),
            vendor: String::from("unavailable"),
            cores: 0,
            error: Some(String::from("no CPU fields in /proc/cpuinfo")),
        };
    }
    if model.is_empty() {
        model = String::from("unknown");
    }
    if vendor.is_empty() {
        vendor = String::from("unknown");
    }
    CpuSummary {
        model,
        vendor,
        cores,
        error: None,
    }
}

fn parse_silos(raw: &str) -> (Vec<SiloRow>, usize, Option<String>) {
    let mut idx_id = 0usize;
    let mut idx_state = 1usize;
    let mut idx_tasks = 2usize;
    let mut idx_mem = 3usize;
    let mut idx_label = 9usize;
    let mut idx_name = 10usize;
    let mut lines = raw.lines().peekable();
    if let Some(first) = lines.peek().copied() {
        let cols: Vec<&str> = first.split('\t').map(|c| c.trim()).collect();
        if cols.iter().any(|c| *c == "id") {
            for (i, c) in cols.iter().enumerate() {
                match *c {
                    "id" => idx_id = i,
                    "state" => idx_state = i,
                    "tasks" => idx_tasks = i,
                    "mem_used" | "mem" => idx_mem = i,
                    "label" => idx_label = i,
                    "name" => idx_name = i,
                    _ => {}
                }
            }
            let _ = lines.next();
        }
    }
    let mut rows = Vec::new();
    let mut total = 0usize;
    let max_idx = idx_id
        .max(idx_state)
        .max(idx_tasks)
        .max(idx_mem)
        .max(idx_label)
        .max(idx_name);
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').map(|c| c.trim()).collect();
        if cols.len() <= max_idx {
            continue;
        }
        let id = cols[idx_id];
        if id.is_empty() {
            continue;
        }
        total += 1;
        if rows.len() >= SILO_LIMIT {
            continue;
        }
        let name_raw = cols[idx_name];
        let label = cols[idx_label];
        let name = if name_raw.is_empty() || name_raw == "-" {
            if label.is_empty() || label == "-" {
                String::from("(unnamed)")
            } else {
                String::from(label)
            }
        } else {
            String::from(name_raw)
        };
        let mem = cols[idx_mem]
            .parse::<u64>()
            .map(format_bytes)
            .unwrap_or_else(|_| String::from(cols[idx_mem]));
        rows.push(SiloRow {
            id: String::from(id),
            state: String::from(cols[idx_state]),
            name,
            tasks: String::from(cols[idx_tasks]),
            mem,
        });
    }
    let err = if total == 0 && !raw.trim().is_empty() {
        Some(String::from("no parsable silo rows in /proc/silos"))
    } else {
        None
    };
    (rows, total, err)
}

fn load_data() -> DeviceData {
    let cpu = match read_text("/proc/cpuinfo", CPUINFO_CAP) {
        Ok(raw) => parse_cpu(&raw),
        Err(e) => CpuSummary {
            model: String::from("unavailable"),
            vendor: String::from("unavailable"),
            cores: 0,
            error: Some(e),
        },
    };
    let (mem, mem_err) = match read_text("/proc/meminfo", MEMINFO_CAP) {
        Ok(raw) => match parse_meminfo(&raw) {
            Some(info) => (Some(info), None),
            None => (None, Some(String::from("unparsable /proc/meminfo"))),
        },
        Err(e) => (None, Some(e)),
    };
    let (version, version_err) = match read_text("/proc/version", VERSION_CAP) {
        Ok(raw) => {
            let line = raw.lines().next().unwrap_or("").trim();
            if line.is_empty() {
                (None, Some(String::from("empty /proc/version")))
            } else {
                let mut s = String::from(line);
                if s.chars().count() > 200 {
                    s = s.chars().take(200).collect();
                }
                (Some(s), None)
            }
        }
        Err(e) => (None, Some(e)),
    };
    let (dev, dev_total, dev_err) = match vfs::read_dir("/dev") {
        Ok(entries) => {
            let total = entries.len();
            let list = entries
                .into_iter()
                .take(DEV_LIMIT)
                .map(|e| DevEntry {
                    name: e.name,
                    is_dir: e.is_dir,
                    is_link: e.is_link,
                })
                .collect();
            (list, total, None)
        }
        Err(e) => (Vec::new(), 0, Some(format!("{:?}", e))),
    };
    let (silos, silo_total, silo_err) = match read_text("/proc/silos", SILOS_CAP) {
        Ok(raw) => parse_silos(&raw),
        Err(e) => (Vec::new(), 0, Some(e)),
    };
    DeviceData {
        cpu,
        mem,
        mem_err,
        version,
        version_err,
        dev,
        dev_total,
        dev_err,
        silos,
        silo_total,
        silo_err,
    }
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

impl DevicesApp {
    fn row_count(&self) -> usize {
        let mut n = CATEGORIES.len();
        if self.expanded[0] {
            n += 2;
        }
        if self.expanded[1] {
            n += 1;
        }
        if self.expanded[2] {
            n += self.data.dev.len();
        }
        if self.expanded[3] {
            n += self.data.silos.len();
        }
        n
    }

    fn child_count(&self, cat: usize) -> usize {
        match cat {
            0 => 2,
            1 => 1,
            2 => self.data.dev.len(),
            3 => self.data.silos.len(),
            _ => 0,
        }
    }

    fn child_node(&self, cat: usize, child: usize) -> Option<Node> {
        match cat {
            0 => match child {
                0 => Some(Node::Cpu),
                1 => Some(Node::Memory),
                _ => None,
            },
            1 => (child == 0).then_some(Node::Version),
            2 => (child < self.data.dev.len()).then_some(Node::Dev(child)),
            3 => (child < self.data.silos.len()).then_some(Node::Silo(child)),
            _ => None,
        }
    }

    fn node_at(&self, index: usize) -> Option<Node> {
        let mut rem = index;
        for cat in 0..CATEGORIES.len() {
            if rem == 0 {
                return Some(Node::Category(cat));
            }
            rem -= 1;
            if self.expanded[cat] {
                let children = self.child_count(cat);
                if rem < children {
                    return self.child_node(cat, rem);
                }
                rem -= children;
            }
        }
        None
    }

    fn category_row_index(&self, target: usize) -> Option<usize> {
        let mut base = 0usize;
        for cat in 0..CATEGORIES.len() {
            if cat == target {
                return Some(base);
            }
            base += 1;
            if self.expanded[cat] {
                base += self.child_count(cat);
            }
        }
        None
    }

    fn clamp_state(&mut self, content: Rect) {
        let count = self.row_count();
        if count == 0 {
            self.selected = None;
            self.scroll = 0;
            return;
        }
        self.selected = Some(self.selected.unwrap_or(0).min(count - 1));
        let lay = layout(content);
        let visible = visible_rows(lay.left);
        self.scroll = clamp_scroll(self.scroll, self.selected, visible, count);
    }

    fn details_lines(&self, node: Node, width: u32) -> Vec<String> {
        let mut logical: Vec<String> = Vec::new();
        let data = &self.data;
        match node {
            Node::Category(0) => {
                logical.push(String::from("System"));
                if let Some(e) = &data.cpu.error {
                    logical.push(format!("CPU: unavailable ({})", e));
                } else {
                    logical.push(format!("CPU: {}", data.cpu.model));
                    logical.push(format!("Vendor: {}", data.cpu.vendor));
                    logical.push(format!("Logical cores: {}", data.cpu.cores));
                }
                match &data.mem {
                    Some(m) => {
                        logical.push(format!(
                            "Memory total: {}",
                            format_bytes(m.total_kb.saturating_mul(1024))
                        ));
                        logical.push(format!(
                            "Memory free: {}",
                            format_bytes(m.free_kb.saturating_mul(1024))
                        ));
                    }
                    None => logical.push(format!(
                        "Memory: unavailable ({})",
                        data.mem_err.as_deref().unwrap_or("unknown error")
                    )),
                }
            }
            Node::Cpu => {
                logical.push(String::from("CPU"));
                if let Some(e) = &data.cpu.error {
                    logical.push(format!("Unavailable: {}", e));
                } else {
                    logical.push(format!("Model: {}", data.cpu.model));
                    logical.push(format!("Vendor: {}", data.cpu.vendor));
                    logical.push(format!("Logical cores: {}", data.cpu.cores));
                    logical.push(String::from("Source: /proc/cpuinfo"));
                }
            }
            Node::Memory => {
                logical.push(String::from("Memory"));
                match &data.mem {
                    Some(m) => {
                        logical.push(format!(
                            "Total: {} KiB ({})",
                            m.total_kb,
                            format_bytes(m.total_kb.saturating_mul(1024))
                        ));
                        logical.push(format!(
                            "Free: {} KiB ({})",
                            m.free_kb,
                            format_bytes(m.free_kb.saturating_mul(1024))
                        ));
                        logical.push(format!(
                            "Available: {} KiB ({})",
                            m.available_kb,
                            format_bytes(m.available_kb.saturating_mul(1024))
                        ));
                        logical.push(String::from("Source: /proc/meminfo"));
                    }
                    None => logical.push(format!(
                        "Unavailable: {}",
                        data.mem_err.as_deref().unwrap_or("unknown error")
                    )),
                }
            }
            Node::Category(1) => {
                logical.push(String::from("Kernel"));
                match &data.version {
                    Some(v) => logical.push(v.clone()),
                    None => logical.push(format!(
                        "Unavailable: {}",
                        data.version_err.as_deref().unwrap_or("unknown error")
                    )),
                }
            }
            Node::Version => {
                logical.push(String::from("Kernel version"));
                match &data.version {
                    Some(v) => {
                        logical.push(v.clone());
                        logical.push(String::from("Source: /proc/version"));
                    }
                    None => logical.push(format!(
                        "Unavailable: {}",
                        data.version_err.as_deref().unwrap_or("unknown error")
                    )),
                }
            }
            Node::Category(2) => {
                logical.push(String::from("Character devices"));
                if let Some(e) = &data.dev_err {
                    logical.push(format!("Unavailable: {}", e));
                } else {
                    logical.push(format!("Entries in /dev: {}", data.dev_total));
                    if data.dev_total > data.dev.len() {
                        logical.push(format!(
                            "Showing first {} of {} entries",
                            data.dev.len(),
                            data.dev_total
                        ));
                    }
                }
            }
            Node::Dev(i) => {
                logical.push(String::from("Device"));
                if let Some(d) = data.dev.get(i) {
                    logical.push(format!("Path: /dev/{}", d.name));
                    let kind = if d.is_dir {
                        "directory"
                    } else if d.is_link {
                        "symbolic link"
                    } else {
                        "file / device node"
                    };
                    logical.push(format!("Type: {}", kind));
                    logical.push(String::from("Source: /dev listing"));
                }
            }
            Node::Category(3) => {
                logical.push(String::from("Services / Silos"));
                if let Some(e) = &data.silo_err {
                    logical.push(format!("Unavailable: {}", e));
                } else {
                    logical.push(format!("Silos: {}", data.silo_total));
                    if data.silo_total > data.silos.len() {
                        logical.push(format!(
                            "Showing first {} of {} rows",
                            data.silos.len(),
                            data.silo_total
                        ));
                    }
                    logical.push(String::from("Source: /proc/silos"));
                }
            }
            Node::Silo(i) => {
                logical.push(String::from("Service / Silo"));
                if let Some(s) = data.silos.get(i) {
                    logical.push(format!("ID: {}", s.id));
                    logical.push(format!("Name: {}", s.name));
                    logical.push(format!("State: {}", s.state));
                    logical.push(format!("Tasks: {}", s.tasks));
                    logical.push(format!("Memory: {}", s.mem));
                    logical.push(String::from("Source: /proc/silos"));
                }
            }
            Node::Category(_) => {}
        }
        let mut out = Vec::new();
        for line in logical {
            for wrapped in wrap_text(&line, width, 24usize.saturating_sub(out.len())) {
                if out.len() >= 24 {
                    break;
                }
                out.push(wrapped);
            }
            if out.len() >= 24 {
                break;
            }
        }
        out
    }
}

impl App for DevicesApp {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let pal = &win95::WIN95_PALETTE;
        let lay = layout(content);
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
            lay.info.x,
            lay.info.y + 4,
            "Real data from /proc and /dev",
            win95::WINDOW_TEXT,
            lay.info,
        );

        win95::paint_list_row(canvas, lay.left, false, false, true);
        win95::paint_frame(canvas, lay.left, pal, FrameStyle::SunkenBox);
        win95::paint_list_row(canvas, lay.right, false, false, true);
        win95::paint_frame(canvas, lay.right, pal, FrameStyle::SunkenBox);

        let count = self.row_count();
        let visible = visible_rows(lay.left);
        let sel = if count == 0 {
            None
        } else {
            Some(self.selected.unwrap_or(0).min(count - 1))
        };
        let scroll = clamp_scroll(self.scroll, sel, visible, count);
        let bar = if count > visible && lay.left.h > 32 {
            Some(make_rect(
                lay.left.x + lay.left.w as i32 - SCROLL_W as i32,
                lay.left.y + 2,
                SCROLL_W,
                lay.left.h.saturating_sub(4),
            ))
        } else {
            None
        };
        let row_w = lay
            .left
            .w
            .saturating_sub(4 + if bar.is_some() { SCROLL_W } else { 0 });
        for row in 0..visible {
            let idx = scroll + row;
            let Some(node) = self.node_at(idx) else {
                break;
            };
            let ry = lay.left.y + 2 + row as i32 * ROW_H as i32;
            if ry + ROW_H as i32 > lay.left.y + lay.left.h as i32 {
                break;
            }
            let row_rect = make_rect(lay.left.x + 2, ry, row_w, ROW_H);
            let is_sel = sel == Some(idx);
            win95::paint_list_row(canvas, row_rect, is_sel, false, true);
            let color = if is_sel {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let clip = make_rect(row_rect.x + 2, ry, row_rect.w.saturating_sub(4), ROW_H);
            match node {
                Node::Category(cat) => {
                    let mark = if self.expanded[cat] { "[-] " } else { "[+] " };
                    let label = format!("{}{}", mark, CATEGORIES[cat]);
                    win95::draw_text_aa(canvas, clip.x, ry + 1, &label, color, clip);
                }
                Node::Cpu => win95::draw_text_aa(canvas, clip.x + 14, ry + 1, "CPU", color, clip),
                Node::Memory => {
                    win95::draw_text_aa(canvas, clip.x + 14, ry + 1, "Memory", color, clip)
                }
                Node::Version => {
                    win95::draw_text_aa(canvas, clip.x + 14, ry + 1, "Kernel version", color, clip)
                }
                Node::Dev(i) => {
                    if let Some(d) = self.data.dev.get(i) {
                        let label = format!("dev/{}", d.name);
                        win95::draw_text_aa(canvas, clip.x + 14, ry + 1, &label, color, clip);
                    }
                }
                Node::Silo(i) => {
                    if let Some(s) = self.data.silos.get(i) {
                        let label = format!("#{} {} ({})", s.id, s.name, s.state);
                        win95::draw_text_aa(canvas, clip.x + 14, ry + 1, &label, color, clip);
                    }
                }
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

        let detail_clip = make_rect(
            lay.right.x + 6,
            lay.right.y + 4,
            lay.right.w.saturating_sub(12),
            lay.right.h.saturating_sub(8),
        );
        if let Some(node) = sel.and_then(|i| self.node_at(i)) {
            let lines = self.details_lines(node, detail_clip.w);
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
        }

        let note_lines = wrap_text(
            "Hardware enumeration beyond /proc and /dev is not exposed",
            lay.note.w,
            2,
        );
        let lh = win95::font_line_height() as i32 + 2;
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
        _out: &mut Vec<AppAction>,
    ) -> bool {
        let lay = layout(env.content);
        if hit(lay.refresh, x, y) {
            self.data = load_data();
            self.clamp_state(env.content);
            return true;
        }
        let count = self.row_count();
        let visible = visible_rows(lay.left);
        let sel = if count == 0 {
            None
        } else {
            Some(self.selected.unwrap_or(0).min(count - 1))
        };
        if count > visible && lay.left.h > 32 {
            let track = make_rect(
                lay.left.x + lay.left.w as i32 - SCROLL_W as i32,
                lay.left.y + 2,
                SCROLL_W,
                lay.left.h.saturating_sub(4),
            );
            if hit(track, x, y) {
                let page = page_delta(visible);
                let cur = clamp_scroll(self.scroll, sel, visible, count);
                let next = if y < track.y + 16 {
                    cur.saturating_sub(1)
                } else if y >= track.y + track.h as i32 - 16 {
                    cur.saturating_add(1)
                } else if y < track.y + track.h as i32 / 2 {
                    cur.saturating_sub(page)
                } else {
                    cur.saturating_add(page)
                };
                let next = clamp_scroll(next, sel, visible, count);
                if next != self.scroll {
                    self.scroll = next;
                    return true;
                }
                return false;
            }
        }
        if hit(lay.left, x, y) && count > 0 {
            let ry = y - (lay.left.y + 2);
            if ry >= 0 {
                let row = (ry / ROW_H as i32) as usize;
                let idx = clamp_scroll(self.scroll, sel, visible, count) + row;
                if row < visible && idx < count {
                    if let Some(Node::Category(cat)) = self.node_at(idx) {
                        self.selected = Some(idx);
                        self.expanded[cat] = !self.expanded[cat];
                    } else {
                        self.selected = Some(idx);
                    }
                    self.clamp_state(env.content);
                    return true;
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
        let count = self.row_count();
        let visible = visible_rows(lay.left);
        let sel = if count == 0 {
            None
        } else {
            Some(self.selected.unwrap_or(0).min(count - 1))
        };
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
        let count = self.row_count();
        if count == 0 {
            return false;
        }
        let lay = layout(env.content);
        let visible = visible_rows(lay.left);
        let sel = Some(self.selected.unwrap_or(0).min(count - 1));
        let node = sel.and_then(|i| self.node_at(i));
        match key.code {
            0x150 | 0x148 => {
                let delta = if key.code == 0x150 { 1 } else { -1 };
                self.selected = move_selection(sel, count, delta);
            }
            0x149 => {
                self.selected = move_selection(sel, count, -(page_delta(visible) as i32));
            }
            0x151 => {
                self.selected = move_selection(sel, count, page_delta(visible) as i32);
            }
            0x147 => self.selected = Some(0),
            0x14F => self.selected = Some(count - 1),
            0x14B => {
                if let Some(Node::Category(cat)) = node {
                    self.expanded[cat] = false;
                }
            }
            0x14D => {
                if let Some(Node::Category(cat)) = node {
                    self.expanded[cat] = true;
                }
            }
            0x1C | 0x39 => {
                if let Some(Node::Category(cat)) = node {
                    self.expanded[cat] = !self.expanded[cat];
                    if let Some(cat_idx) = self.category_row_index(cat) {
                        self.selected = Some(cat_idx);
                    }
                } else {
                    return false;
                }
            }
            _ => return false,
        }
        self.clamp_state(env.content);
        true
    }
}
