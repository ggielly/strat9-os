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
//! Settings application: category cards and configuration/system pages.

use alloc::{boxed::Box, format, string::String, vec::Vec};
use lucarne_core::{
    path,
    procfs::{self, MemInfo},
    selection,
};
use lucarne_theme::{
    serenity::{Rect, Target},
    win95,
};
use strat9_syscall::{call, data::TimeSpec, CLOCK_REALTIME};

use super::{meta, App, AppAction, AppEnv, ConfigChange, KeyEvent, WinKind};
use crate::{
    desktop::{Canvas, ThemeKind},
    vfs,
};

const BODY_Y: i32 = 36;
const KEY_ESC: u16 = 0x01;
const KEY_ENTER: u16 = 0x1C;
const KEY_HOME: u16 = 0x147;
const KEY_UP: u16 = 0x148;
const KEY_PGUP: u16 = 0x149;
const KEY_LEFT: u16 = 0x14B;
const KEY_RIGHT: u16 = 0x14D;
const KEY_END: u16 = 0x14F;
const KEY_DOWN: u16 = 0x150;
const KEY_PGDN: u16 = 0x151;
const APP_ROW_H: i32 = 24;
const MAX_RAM_WALK: usize = 1024;
const MAX_RAM_DEPTH: u32 = 4;
const LINE_H: i32 = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Display,
    Personalization,
    PowerStorage,
    Network,
    Devices,
    Apps,
    TimeDate,
    Sound,
    Bluetooth,
    Security,
    Updates,
    Maintenance,
    About,
}

struct Category {
    page: Page,
    title: &'static str,
    icon: win95::WindowIcon,
}

const CATEGORIES: [Category; 13] = [
    Category {
        page: Page::Display,
        title: "Display",
        icon: win95::WindowIcon::ImageViewer,
    },
    Category {
        page: Page::Personalization,
        title: "Personalization",
        icon: win95::WindowIcon::Settings,
    },
    Category {
        page: Page::PowerStorage,
        title: "Power & Storage",
        icon: win95::WindowIcon::Drive,
    },
    Category {
        page: Page::Network,
        title: "Network",
        icon: win95::WindowIcon::Generic,
    },
    Category {
        page: Page::Devices,
        title: "Devices",
        icon: win95::WindowIcon::DeviceManager,
    },
    Category {
        page: Page::Apps,
        title: "Apps",
        icon: win95::WindowIcon::Folder,
    },
    Category {
        page: Page::TimeDate,
        title: "Time & Date",
        icon: win95::WindowIcon::EventViewer,
    },
    Category {
        page: Page::Sound,
        title: "Sound",
        icon: win95::WindowIcon::MediaPlayer,
    },
    Category {
        page: Page::Bluetooth,
        title: "Bluetooth",
        icon: win95::WindowIcon::Generic,
    },
    Category {
        page: Page::Security,
        title: "Security",
        icon: win95::WindowIcon::Help,
    },
    Category {
        page: Page::Updates,
        title: "Updates",
        icon: win95::WindowIcon::Generic,
    },
    Category {
        page: Page::Maintenance,
        title: "Maintenance",
        icon: win95::WindowIcon::Maintenance,
    },
    Category {
        page: Page::About,
        title: "About",
        icon: win95::WindowIcon::Help,
    },
];

const ALL_APPS: [WinKind; 21] = [
    WinKind::Terminal,
    WinKind::Widgets,
    WinKind::Files,
    WinKind::RecycleBin,
    WinKind::Notepad,
    WinKind::Calculator,
    WinKind::Search,
    WinKind::TaskManager,
    WinKind::Settings,
    WinKind::ImageViewer,
    WinKind::MediaPlayer,
    WinKind::DiskMap,
    WinKind::Shortcuts,
    WinKind::Notifications,
    WinKind::DeviceManager,
    WinKind::EventViewer,
    WinKind::DiskManagement,
    WinKind::ConfigEditor,
    WinKind::Maintenance,
    WinKind::Help,
    WinKind::Resolution,
];

struct RamStats {
    files: u64,
    bytes: u64,
    truncated: bool,
}

pub struct Settings {
    page: Option<Page>,
    home_selected: Option<usize>,
    home_hover: Option<usize>,
    home_scroll: u32,
    page_scroll: u32,
    apps_selected: Option<usize>,
    apps_scroll: usize,
    mem: Option<MemInfo>,
    mem_error: Option<String>,
    version: Option<String>,
    cpu_model: Option<String>,
    cpu_vendor: Option<String>,
    cpu_cores: u32,
    cpu_error: bool,
    ram: Option<RamStats>,
    ram_error: Option<String>,
    net_services: Vec<String>,
    net_error: Option<String>,
}

/// Create the Settings application state.
pub fn new() -> Box<dyn App> {
    let mut app = Settings {
        page: None,
        home_selected: Some(0),
        home_hover: None,
        home_scroll: 0,
        page_scroll: 0,
        apps_selected: Some(0),
        apps_scroll: 0,
        mem: None,
        mem_error: None,
        version: None,
        cpu_model: None,
        cpu_vendor: None,
        cpu_cores: 0,
        cpu_error: false,
        ram: None,
        ram_error: None,
        net_services: Vec::new(),
        net_error: None,
    };
    app.refresh_system();
    Box::new(app)
}

fn clip_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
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

impl Settings {
    fn refresh_system(&mut self) {
        self.mem = None;
        self.mem_error = None;
        match vfs::read_file("/proc/meminfo", 4096) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                match procfs::parse_meminfo(&text) {
                    Some(info) => self.mem = Some(info),
                    None => {
                        self.mem_error = Some(String::from("/proc/meminfo format not recognized"))
                    }
                }
            }
            Err(e) => self.mem_error = Some(format!("/proc/meminfo unavailable: {:?}", e)),
        }
        self.version = None;
        if let Ok(bytes) = vfs::read_file("/proc/version", 4096) {
            let text = String::from_utf8_lossy(&bytes);
            let line = text.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                self.version = Some(clip_chars(line, 180));
            }
        }
        self.cpu_model = None;
        self.cpu_vendor = None;
        self.cpu_cores = 0;
        self.cpu_error = false;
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
            Err(_) => self.cpu_error = true,
        }
    }

    fn refresh_ram(&mut self) {
        let mut files = 0u64;
        let mut bytes = 0u64;
        let mut truncated = false;
        let mut error: Option<String> = None;
        let mut visited = 0usize;
        let mut stack: Vec<(String, u32)> = Vec::new();
        stack.push((String::from("/ram"), 0));
        let mut root_ok = false;
        while let Some((dir, depth)) = stack.pop() {
            if visited >= MAX_RAM_WALK {
                truncated = true;
                break;
            }
            match vfs::read_dir(&dir) {
                Err(e) => {
                    if depth == 0 {
                        error = Some(format!("/ram unreadable: {:?}", e));
                    }
                }
                Ok(entries) => {
                    if depth == 0 {
                        root_ok = true;
                    }
                    for entry in entries {
                        if visited >= MAX_RAM_WALK {
                            truncated = true;
                            break;
                        }
                        visited += 1;
                        let child = path::join(&dir, &entry.name);
                        if entry.is_dir {
                            if depth < MAX_RAM_DEPTH && !entry.is_link {
                                stack.push((child, depth + 1));
                            }
                        } else {
                            files = files.saturating_add(1);
                            if let Ok(st) = vfs::stat(&child) {
                                bytes = bytes.saturating_add(st.st_size);
                            }
                        }
                    }
                }
            }
        }
        if error.is_none() && !root_ok {
            error = Some(String::from("/ram unreadable"));
        }
        if let Some(err) = error {
            self.ram = None;
            self.ram_error = Some(err);
        } else {
            self.ram = Some(RamStats {
                files,
                bytes,
                truncated,
            });
            self.ram_error = None;
        }
    }

    fn refresh_network(&mut self) {
        self.net_services.clear();
        self.net_error = None;
        let bytes = match vfs::read_file("/proc/silos", 8192) {
            Ok(bytes) => bytes,
            Err(e) => {
                self.net_error = Some(format!("/proc/silos unavailable: {:?}", e));
                return;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut lines = text.lines().filter(|l| !l.trim().is_empty());
        let Some(header) = lines.next() else {
            self.net_error = Some(String::from("/proc/silos unavailable"));
            return;
        };
        let columns: Vec<&str> = header.split('\t').take(16).collect();
        let find = |name: &str, default: usize| {
            columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(name))
                .unwrap_or(default)
        };
        let name_idx = find("name", 10);
        let state_idx = find("state", 1);
        let tasks_idx = find("tasks", 2);
        for line in lines {
            if self.net_services.len() >= 16 {
                break;
            }
            let cells: Vec<&str> = line.split('\t').take(16).collect();
            let name = cells.get(name_idx).copied().unwrap_or("").trim();
            let lower_match = name.to_ascii_lowercase();
            if !(lower_match.contains("net")
                || lower_match.contains("web")
                || lower_match.contains("bt")
                || lower_match.contains("telnet"))
            {
                continue;
            }
            let state = cells.get(state_idx).copied().unwrap_or("-").trim();
            let tasks = cells.get(tasks_idx).copied().unwrap_or("-").trim();
            self.net_services.push(format!(
                "{} (state {}, tasks {})",
                clip_chars(name, 48),
                clip_chars(state, 24),
                clip_chars(tasks, 12)
            ));
        }
    }

    fn open_page(&mut self, page: Page) {
        self.page = Some(page);
        self.page_scroll = 0;
        self.home_hover = None;
        match page {
            Page::PowerStorage => {
                self.refresh_system();
                self.refresh_ram();
            }
            Page::Devices | Page::About => self.refresh_system(),
            Page::Network => self.refresh_network(),
            Page::Apps => {
                self.apps_selected = Some(self.apps_selected.unwrap_or(0).min(ALL_APPS.len() - 1));
                self.apps_scroll = 0;
            }
            _ => {}
        }
    }

    fn go_home(&mut self) {
        self.page = None;
        self.page_scroll = 0;
        self.home_hover = None;
    }

    fn page_content_height(&self, page: Page) -> u32 {
        match page {
            Page::Display => 190,
            Page::Personalization => 190,
            Page::PowerStorage => 300,
            Page::Network => 140 + (self.net_services.len() as u32) * LINE_H as u32,
            Page::Devices => 180,
            Page::Apps => 0,
            Page::TimeDate => 180,
            Page::Sound | Page::Bluetooth | Page::Security | Page::Updates => 170,
            Page::Maintenance => 160,
            Page::About => 390,
        }
    }

    fn page_max_scroll(&self, page: Page, height: u32) -> u32 {
        let body_h = height.saturating_sub(BODY_Y as u32 + 4);
        self.page_content_height(page).saturating_sub(body_h)
    }

    fn paint_home(&self, canvas: &mut Canvas, content: Rect) {
        let width = content.w;
        let height = content.h;
        let scroll = self.home_scroll.min(home_max_scroll(width, height));
        for (i, cat) in CATEGORIES.iter().enumerate() {
            let local = home_card_rect(i, width, scroll);
            if !fully_in_content(local, width, height) {
                continue;
            }
            let surf = on(content, local);
            let selected = self.home_selected == Some(i);
            let hovered = self.home_hover == Some(i);
            win95::paint_card(canvas, surf, hovered || selected);
            if selected {
                stroke_clipped(canvas, content, surf, win95::SELECTION, 2);
            }
            win95::paint_icon32(
                canvas,
                surf.x + (surf.w as i32 - 32) / 2,
                surf.y + 9,
                cat.icon,
            );
            let tw = win95::text_width(cat.title) as i32;
            let tx = surf.x + (surf.w as i32 - tw) / 2;
            win95::draw_text_aa_bold(canvas, tx, surf.y + 49, cat.title, win95::WINDOW_TEXT, surf);
        }
    }

    fn paint_page(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        let Some(page) = self.page else {
            return;
        };
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let back = on(content, BACK_RECT);
        win95::paint_button_labeled(canvas, back, palette, "Back", false, false, true, false);
        let title = page_title(page);
        win95::draw_text_aa_bold(
            canvas,
            content.x + 82,
            content.y + 10,
            title,
            win95::WINDOW_TEXT,
            content,
        );
        let clip = body_clip(content);
        let scroll = self.page_scroll.min(self.page_max_scroll(page, height));
        let top = BODY_Y - scroll as i32;
        match page {
            Page::Display => self.paint_display(canvas, content, clip, top, env),
            Page::Personalization => self.paint_personalization(canvas, content, clip, top, env),
            Page::PowerStorage => self.paint_power(canvas, content, clip, top),
            Page::Network => self.paint_network(canvas, content, clip, top),
            Page::Devices => self.paint_devices(canvas, content, clip, top),
            Page::Apps => self.paint_apps(canvas, content),
            Page::TimeDate => self.paint_time(canvas, content, clip, top, env),
            Page::Sound | Page::Bluetooth | Page::Security | Page::Updates => {
                self.paint_unavailable(canvas, content, clip, top, page)
            }
            Page::Maintenance => self.paint_maintenance(canvas, content, clip, top),
            Page::About => self.paint_about(canvas, content, clip, top),
        }
    }

    fn paint_display(
        &self,
        canvas: &mut Canvas,
        content: Rect,
        clip: Rect,
        top: i32,
        env: &AppEnv,
    ) {
        let x = content.x + 16;
        let mut y = content.y + top + 10;
        let palette = &win95::WIN95_PALETTE;
        let res = format!("Output resolution: {} x {}", env.output_w, env.output_h);
        win95::draw_text_aa(canvas, x, y, &res, win95::WINDOW_TEXT, clip);
        y += LINE_H + 6;
        let theme_text = format!("Theme: {}", env.theme.label());
        win95::draw_text_aa_bold(canvas, x, y, &theme_text, win95::WINDOW_TEXT, clip);
        y = content.y + top + DISPLAY_THEME_HINT_Y;
        win95::draw_text_aa(
            canvas,
            x,
            y,
            "Select a desktop theme (click or Up/Down, applies immediately):",
            win95::DISABLED,
            clip,
        );
        for i in 0..ThemeKind::ALL.len() {
            let local = display_theme_row_rect(i, content.w, top);
            if !fully_in_body(local, content.w, content.h) {
                continue;
            }
            let surf = on(content, local);
            let current = env.theme == ThemeKind::ALL[i];
            win95::paint_list_row(canvas, surf, current, false, true);
            let radio = Rect {
                x: surf.x + 6,
                y: surf.y + (surf.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            win95::paint_radio_button(canvas, radio, palette, current, false);
            let text_color = if current {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            let ty = surf.y + ((surf.h as i32 - win95::font_line_height() as i32) / 2);
            win95::draw_text_aa(
                canvas,
                surf.x + 28,
                ty,
                ThemeKind::ALL[i].label(),
                text_color,
                surf,
            );
        }
    }

    fn paint_personalization(
        &self,
        canvas: &mut Canvas,
        content: Rect,
        clip: Rect,
        top: i32,
        env: &AppEnv,
    ) {
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let labels = ["Desktop icons", "24-hour clock", "Toast notifications"];
        let values = [
            env.config.show_desktop_icons,
            env.config.clock_24h,
            env.config.toasts,
        ];
        for i in 0..3 {
            let local = personalization_row_rect(i, width, top);
            let label = format!("{}: {}", labels[i], if values[i] { "On" } else { "Off" });
            if fully_in_body(local, width, height) {
                let cb = Rect {
                    x: local.x + 8,
                    y: local.y + 8,
                    w: 16,
                    h: 16,
                };
                win95::paint_check_box(canvas, on(content, cb), palette, true, values[i], false);
            }
            win95::draw_text_aa(
                canvas,
                content.x + local.x + 34,
                content.y + local.y + 9,
                &label,
                win95::WINDOW_TEXT,
                clip,
            );
        }
        let note_y = content.y + top + 3 * 36 + 14;
        draw_wrapped(
            canvas,
            clip,
            content.x + 16,
            note_y,
            (content.x + content.w as i32 - 16 - (content.x + 16)).max(40),
            4,
            "Toggles update the shell configuration immediately, including the panel clock format. Taskbar entries share the width dynamically (up to 20) and the Start menu scrolls on short screens.",
            win95::DISABLED,
        );
    }

    fn paint_mem_bars(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) -> i32 {
        let palette = &win95::WIN95_PALETTE;
        let width = content.w;
        let height = content.h;
        let x0 = content.x + 16;
        let bar_w = content.w.saturating_sub(32);
        let mut y = content.y + top + 8;
        win95::draw_text_aa_bold(canvas, x0, y, "Memory", win95::WINDOW_TEXT, clip);
        y += 22;
        if let Some(info) = self.mem {
            let total_bytes = info.total_kb.saturating_mul(1024);
            let used_kb = info.total_kb.saturating_sub(info.available_kb);
            let used_bytes = used_kb.saturating_mul(1024);
            let free_bytes = info.free_kb.saturating_mul(1024);
            let used_pct = procfs::percent(used_kb, info.total_kb);
            let free_pct = procfs::percent(info.free_kb, info.total_kb);
            let total_line = format!("Total: {}", procfs::format_bytes(total_bytes));
            win95::draw_text_aa(canvas, x0, y, &total_line, win95::WINDOW_TEXT, clip);
            y += LINE_H + 2;
            let used_line = format!("Used: {} ({}%)", procfs::format_bytes(used_bytes), used_pct);
            win95::draw_text_aa(canvas, x0, y, &used_line, win95::WINDOW_TEXT, clip);
            y += LINE_H + 2;
            let used_bar_local = Rect {
                x: 16,
                y: y - content.y,
                w: bar_w,
                h: 18,
            };
            if fully_in_body(used_bar_local, width, height) {
                win95::paint_progressbar(
                    canvas,
                    on(content, used_bar_local),
                    palette,
                    0,
                    100,
                    used_pct as i32,
                    None,
                );
            }
            y += 24;
            let free_line = format!("Free: {} ({}%)", procfs::format_bytes(free_bytes), free_pct);
            win95::draw_text_aa(canvas, x0, y, &free_line, win95::WINDOW_TEXT, clip);
            y += LINE_H + 2;
            let free_bar_local = Rect {
                x: 16,
                y: y - content.y,
                w: bar_w,
                h: 18,
            };
            if fully_in_body(free_bar_local, width, height) {
                win95::paint_progressbar(
                    canvas,
                    on(content, free_bar_local),
                    palette,
                    0,
                    100,
                    free_pct as i32,
                    None,
                );
            }
            y += 26;
        } else {
            let msg = self
                .mem_error
                .as_deref()
                .unwrap_or("/proc/meminfo unavailable");
            win95::draw_text_aa(canvas, x0, y, msg, win95::WINDOW_TEXT, clip);
            y += LINE_H + 8;
        }
        y
    }

    fn paint_power(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) {
        let x0 = content.x + 16;
        let mut y = self.paint_mem_bars(canvas, content, clip, top);
        y += 4;
        win95::draw_text_aa_bold(
            canvas,
            x0,
            y,
            "RAM filesystem (/ram)",
            win95::WINDOW_TEXT,
            clip,
        );
        y += 22;
        if let Some(ram) = &self.ram {
            let files_line = format!("Files: {}", ram.files);
            win95::draw_text_aa(canvas, x0, y, &files_line, win95::WINDOW_TEXT, clip);
            y += LINE_H;
            let size_line = format!("Total size: {}", procfs::format_bytes(ram.bytes));
            win95::draw_text_aa(canvas, x0, y, &size_line, win95::WINDOW_TEXT, clip);
            y += LINE_H;
            if ram.truncated {
                win95::draw_text_aa(
                    canvas,
                    x0,
                    y,
                    "Walk truncated at bounded entry/depth limits.",
                    win95::DISABLED,
                    clip,
                );
                y += LINE_H;
            }
        } else {
            let msg = self.ram_error.as_deref().unwrap_or("/ram unreadable");
            win95::draw_text_aa(canvas, x0, y, msg, win95::WINDOW_TEXT, clip);
            y += LINE_H;
        }
        y += 8;
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            (content.x + content.w as i32 - 16 - x0).max(40),
            3,
            "Storage capacity/statvfs is not exposed to Lucarne.",
            win95::DISABLED,
        );
    }

    fn paint_network(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) {
        let x0 = content.x + 16;
        let mut y = content.y + top + 10;
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            (content.x + content.w as i32 - 16 - x0).max(40),
            3,
            "Network configuration is not exposed to Lucarne; see system services.",
            win95::WINDOW_TEXT,
        );
        y += 3 * LINE_H + 8;
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            (content.x + content.w as i32 - 16 - x0).max(40),
            2,
            "No adapters, addresses, DNS or Wi-Fi controls are available here.",
            win95::DISABLED,
        );
        y += 2 * LINE_H + 10;
        win95::draw_text_aa_bold(
            canvas,
            x0,
            y,
            "Network-related services (/proc/silos)",
            win95::WINDOW_TEXT,
            clip,
        );
        y += LINE_H + 6;
        if let Some(err) = &self.net_error {
            draw_wrapped(
                canvas,
                clip,
                x0,
                y,
                (content.x + content.w as i32 - 16 - x0).max(40),
                2,
                err,
                win95::DISABLED,
            );
        } else if self.net_services.is_empty() {
            win95::draw_text_aa(
                canvas,
                x0,
                y,
                "No network-related silos are listed.",
                win95::DISABLED,
                clip,
            );
        } else {
            for service in &self.net_services {
                win95::draw_text_aa(canvas, x0, y, service, win95::WINDOW_TEXT, clip);
                y += LINE_H;
            }
        }
    }

    fn paint_devices(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) {
        let x0 = content.x + 16;
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let mut y = content.y + top + 10;
        let model = self
            .cpu_model
            .as_deref()
            .or(self.cpu_vendor.as_deref())
            .unwrap_or("unavailable");
        let model_line = format!("CPU model: {}", model);
        win95::draw_text_aa(canvas, x0, y, &model_line, win95::WINDOW_TEXT, clip);
        y += LINE_H + 4;
        if let Some(vendor) = &self.cpu_vendor {
            let vendor_line = format!("CPU vendor: {}", vendor);
            win95::draw_text_aa(canvas, x0, y, &vendor_line, win95::WINDOW_TEXT, clip);
            y += LINE_H + 4;
        }
        let cores_line = if self.cpu_cores > 0 {
            format!("Logical CPUs: {}", self.cpu_cores)
        } else {
            String::from("Logical CPU count not exposed")
        };
        win95::draw_text_aa(canvas, x0, y, &cores_line, win95::WINDOW_TEXT, clip);
        y += LINE_H + 6;
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            (content.x + content.w as i32 - 16 - x0).max(40),
            3,
            "Input devices: keyboard and pointer events are routed by the desktop; no input-device enumeration API is exposed.",
            win95::DISABLED,
        );
        y += 3 * LINE_H + 10;
        let btn_local = Rect {
            x: 16,
            y: y - content.y,
            w: 190.min(width.saturating_sub(32)),
            h: 26,
        };
        if fully_in_body(btn_local, width, height) {
            win95::paint_button_labeled(
                canvas,
                on(content, btn_local),
                palette,
                "Open Device Manager",
                false,
                false,
                true,
                false,
            );
        }
    }

    fn apps_area(width: u32, height: u32) -> (Rect, Rect, usize) {
        let y = BODY_Y + 4;
        let h = height.saturating_sub(y as u32 + 8);
        let area = Rect {
            x: 8,
            y,
            w: width.saturating_sub(16 + 18),
            h,
        };
        let track = Rect {
            x: width as i32 - 8 - 16,
            y,
            w: 16,
            h,
        };
        let visible = if h >= APP_ROW_H as u32 {
            (h as i32 / APP_ROW_H) as usize
        } else {
            0
        };
        (area, track, visible)
    }

    fn paint_apps(&self, canvas: &mut Canvas, content: Rect) {
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let (area, track, visible) = Self::apps_area(width, height);
        if visible == 0 {
            return;
        }
        let count = ALL_APPS.len();
        let scroll = self.apps_scroll.min(count.saturating_sub(visible));
        if track.h >= 34 && count > 0 {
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
        for vi in 0..visible {
            let idx = scroll + vi;
            let Some(&kind) = ALL_APPS.get(idx) else {
                break;
            };
            let m = meta(kind);
            let local = Rect {
                x: area.x,
                y: area.y + vi as i32 * APP_ROW_H,
                w: area.w,
                h: APP_ROW_H as u32,
            };
            let surf = on(content, local);
            let selected = self.apps_selected == Some(idx);
            win95::paint_list_row(canvas, surf, selected, false, true);
            let color = if selected {
                win95::SELECTION_TEXT
            } else {
                win95::WINDOW_TEXT
            };
            win95::paint_icon16(canvas, surf.x + 4, surf.y + 4, m.icon);
            let ty = surf.y + ((surf.h as i32 - win95::font_line_height() as i32) / 2).max(0);
            win95::draw_text_aa(canvas, surf.x + 26, ty, m.title, color, surf);
        }
    }

    fn paint_time(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32, env: &AppEnv) {
        let x0 = content.x + 16;
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let mut y = content.y + top + 10;
        win95::draw_text_aa_bold(
            canvas,
            x0,
            y,
            "Current UTC date and time",
            win95::WINDOW_TEXT,
            clip,
        );
        y += 24;
        match current_utc() {
            Some(text) => {
                win95::draw_text_aa(canvas, x0, y, &text, win95::WINDOW_TEXT, clip);
            }
            None => {
                win95::draw_text_aa(
                    canvas,
                    x0,
                    y,
                    "System clock unavailable (clock_gettime failed).",
                    win95::WINDOW_TEXT,
                    clip,
                );
            }
        }
        y += LINE_H + 6;
        win95::draw_text_aa(
            canvas,
            x0,
            y,
            "Timezone: UTC (no local timezone configured)",
            win95::WINDOW_TEXT,
            clip,
        );
        y += LINE_H + 14;
        let state = if env.config.clock_24h { "On" } else { "Off" };
        let label = format!("24-hour clock: {}", state);
        let btn_local = Rect {
            x: 16,
            y: y - content.y,
            w: 190.min(width.saturating_sub(32)),
            h: 26,
        };
        if fully_in_body(btn_local, width, height) {
            win95::paint_button_labeled(
                canvas,
                on(content, btn_local),
                palette,
                &label,
                false,
                false,
                true,
                false,
            );
        }
    }

    fn paint_unavailable(
        &self,
        canvas: &mut Canvas,
        content: Rect,
        clip: Rect,
        top: i32,
        page: Page,
    ) {
        let x0 = content.x + 16;
        let y = content.y + top + 10;
        let message = match page {
            Page::Sound => {
                "Not available: no audio device or audio API is exposed to Lucarne. Volume controls and media playback are unavailable."
            }
            Page::Bluetooth => {
                "Not available: no Bluetooth stack or device API is exposed to Lucarne."
            }
            Page::Security => {
                "Not available: no account, permission or security policy API is exposed to Lucarne."
            }
            _ => {
                "Not available: no update service is exposed to Lucarne; system updates are applied with the system image."
            }
        };
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            (content.x + content.w as i32 - 16 - x0).max(40),
            6,
            message,
            win95::WINDOW_TEXT,
        );
    }

    fn paint_maintenance(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) {
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let labels = ["Open Maintenance", "Open Event Viewer", "Open Task Manager"];
        for (i, label) in labels.iter().enumerate() {
            let local = maintenance_button_rect(i, width, top);
            if fully_in_body(local, width, height) {
                win95::paint_button_labeled(
                    canvas,
                    on(content, local),
                    palette,
                    label,
                    false,
                    false,
                    true,
                    false,
                );
            } else {
                win95::draw_text_aa(
                    canvas,
                    content.x + local.x + 6,
                    content.y + local.y + 6,
                    label,
                    win95::DISABLED,
                    clip,
                );
            }
        }
    }

    fn paint_about(&self, canvas: &mut Canvas, content: Rect, clip: Rect, top: i32) {
        let x0 = content.x + 16;
        let width = content.w;
        let height = content.h;
        let palette = &win95::WIN95_PALETTE;
        let wrap_w = (content.x + content.w as i32 - 16 - x0).max(40);
        let mut y = content.y + top + 10;
        win95::draw_text_aa_bold(
            canvas,
            x0,
            y,
            "Lucarne desktop 0.1.0",
            win95::WINDOW_TEXT,
            clip,
        );
        y += 22;
        win95::draw_text_aa(
            canvas,
            x0,
            y,
            "License: GPL-3.0-or-later",
            win95::WINDOW_TEXT,
            clip,
        );
        y += LINE_H + 4;
        let kernel = match &self.version {
            Some(v) => format!("Kernel: {}", v),
            None => String::from("Kernel: /proc/version unavailable"),
        };
        draw_wrapped(canvas, clip, x0, y, wrap_w, 2, &kernel, win95::WINDOW_TEXT);
        y += 2 * LINE_H + 2;
        let mem_line = match self.mem {
            Some(info) => format!(
                "Memory: {} total, {} available",
                procfs::format_bytes(info.total_kb.saturating_mul(1024)),
                procfs::format_bytes(info.available_kb.saturating_mul(1024))
            ),
            None => String::from("Memory: /proc/meminfo unavailable"),
        };
        win95::draw_text_aa(canvas, x0, y, &mem_line, win95::WINDOW_TEXT, clip);
        y += LINE_H + 2;
        let model = self
            .cpu_model
            .as_deref()
            .or(self.cpu_vendor.as_deref())
            .unwrap_or("unknown model");
        let cpu_line = if self.cpu_cores > 0 {
            format!("CPU: {} ({} logical CPUs)", model, self.cpu_cores)
        } else {
            format!("CPU: {} (core count not exposed)", model)
        };
        draw_wrapped(
            canvas,
            clip,
            x0,
            y,
            wrap_w,
            2,
            &cpu_line,
            win95::WINDOW_TEXT,
        );
        y += 2 * LINE_H + 6;
        win95::draw_text_aa_bold(canvas, x0, y, "Limits", win95::WINDOW_TEXT, clip);
        y += LINE_H + 4;
        for note in [
            "End-task/process termination needs a kernel signal API not wired to Lucarne.",
            "No audio, Bluetooth, network configuration, security policy or update service is exposed.",
            "Storage capacity/statvfs is not exposed; Disk Map only walks VFS sizes.",
            "Desktop shortcut bindings are fixed; rebinding is not available.",
        ] {
            draw_wrapped(canvas, clip, x0, y, wrap_w, 2, note, win95::DISABLED);
            y += 2 * LINE_H + 2;
        }
        y += 4;
        let btn_local = Rect {
            x: 16,
            y: y - content.y,
            w: 90.min(width.saturating_sub(32)),
            h: 26,
        };
        if fully_in_body(btn_local, width, height) {
            win95::paint_button_labeled(
                canvas,
                on(content, btn_local),
                palette,
                "Refresh",
                false,
                false,
                true,
                false,
            );
        }
    }
}

impl App for Settings {
    fn paint(&self, canvas: &mut Canvas, content: Rect, env: &AppEnv) {
        if self.page.is_none() {
            self.paint_home(canvas, content);
        } else {
            self.paint_page(canvas, content, env);
        }
    }

    fn pointer_motion(
        &mut self,
        local_x: i32,
        local_y: i32,
        env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        if self.page.is_some() {
            if self.home_hover.is_some() {
                self.home_hover = None;
                return true;
            }
            return false;
        }
        let width = env.content.w;
        let height = env.content.h;
        let scroll = self.home_scroll.min(home_max_scroll(width, height));
        let hit = home_card_at(local_x, local_y, width, height, scroll);
        if hit == self.home_hover {
            return false;
        }
        self.home_hover = hit;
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
        if self.page.is_none() {
            let width = env.content.w;
            let height = env.content.h;
            let scroll = self.home_scroll.min(home_max_scroll(width, height));
            if let Some(idx) = home_card_at(local_x, local_y, width, height, scroll) {
                self.home_selected = Some(idx);
                let page = CATEGORIES[idx].page;
                self.open_page(page);
                return true;
            }
            return false;
        }
        let page = self.page.unwrap();
        let width = env.content.w;
        let height = env.content.h;
        if in_rect(BACK_RECT, local_x, local_y) {
            self.go_home();
            return true;
        }
        let scroll = self.page_scroll.min(self.page_max_scroll(page, height));
        let top = BODY_Y - scroll as i32;
        match page {
            Page::Display => {
                for i in 0..ThemeKind::ALL.len() {
                    let row = display_theme_row_rect(i, width, top);
                    if fully_in_body(row, width, height) && in_rect(row, local_x, local_y) {
                        out.push(AppAction::SetConfig(ConfigChange::SetTheme(
                            ThemeKind::ALL[i],
                        )));
                        return true;
                    }
                }
            }
            Page::Personalization => {
                for i in 0..3 {
                    let row = personalization_row_rect(i, width, top);
                    if fully_in_body(row, width, height) && in_rect(row, local_x, local_y) {
                        let change = match i {
                            0 => ConfigChange::ToggleDesktopIcons,
                            1 => ConfigChange::ToggleClock24h,
                            _ => ConfigChange::ToggleToasts,
                        };
                        out.push(AppAction::SetConfig(change));
                        return true;
                    }
                }
            }
            Page::Devices => {
                let btn_y = device_button_top(self, top);
                let btn = Rect {
                    x: 16,
                    y: btn_y,
                    w: 190.min(width.saturating_sub(32)),
                    h: 26,
                };
                if fully_in_body(btn, width, height) && in_rect(btn, local_x, local_y) {
                    out.push(AppAction::OpenApp(WinKind::DeviceManager));
                    return true;
                }
            }
            Page::Apps => {
                let (area, _, visible) = Self::apps_area(width, height);
                if visible > 0 && in_rect(area, local_x, local_y) {
                    let count = ALL_APPS.len();
                    let scroll = self.apps_scroll.min(count.saturating_sub(visible));
                    let row = scroll + ((local_y - area.y) as usize) / APP_ROW_H as usize;
                    if row < count {
                        self.apps_selected = Some(row);
                        out.push(AppAction::OpenApp(ALL_APPS[row]));
                        return true;
                    }
                }
            }
            Page::TimeDate => {
                let btn = time_button_rect(top, width, height);
                if fully_in_body(btn, width, height) && in_rect(btn, local_x, local_y) {
                    out.push(AppAction::SetConfig(ConfigChange::ToggleClock24h));
                    return true;
                }
            }
            Page::Maintenance => {
                for i in 0..3 {
                    let btn = maintenance_button_rect(i, width, top);
                    if fully_in_body(btn, width, height) && in_rect(btn, local_x, local_y) {
                        let kind = match i {
                            0 => WinKind::Maintenance,
                            1 => WinKind::EventViewer,
                            _ => WinKind::TaskManager,
                        };
                        out.push(AppAction::OpenApp(kind));
                        return true;
                    }
                }
            }
            Page::About => {
                let btn = about_button_rect(self, top, width);
                if fully_in_body(btn, width, height) && in_rect(btn, local_x, local_y) {
                    self.refresh_system();
                    return true;
                }
            }
            _ => {}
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
        if delta == 0 {
            return false;
        }
        let width = env.content.w;
        let height = env.content.h;
        let step = if delta > 0 { -1 } else { 1 };
        if self.page.is_none() {
            let max_scroll = home_max_scroll(width, height);
            if max_scroll == 0 {
                return false;
            }
            let scroll = self.home_scroll.min(max_scroll);
            let next = (scroll as i32 + step * 86).clamp(0, max_scroll as i32) as u32;
            if next == scroll {
                return false;
            }
            self.home_scroll = next;
            return true;
        }
        let page = self.page.unwrap();
        if page == Page::Apps {
            let (area, _, visible) = Self::apps_area(width, height);
            if visible == 0 || !in_rect(area, local_x, local_y) {
                return false;
            }
            let count = ALL_APPS.len();
            if count <= visible {
                return false;
            }
            let max_scroll = count - visible;
            let current = self.apps_scroll.min(max_scroll);
            let next = (current as i32 + step * 3).clamp(0, max_scroll as i32) as usize;
            if next == current {
                return false;
            }
            self.apps_scroll = next;
            return true;
        }
        if local_y < BODY_Y {
            return false;
        }
        let max_scroll = self.page_max_scroll(page, height);
        if max_scroll == 0 {
            return false;
        }
        let scroll = self.page_scroll.min(max_scroll);
        let next = (scroll as i32 + step * 48).clamp(0, max_scroll as i32) as u32;
        if next == scroll {
            return false;
        }
        self.page_scroll = next;
        true
    }

    fn key(&mut self, key: KeyEvent, env: &AppEnv, out: &mut Vec<AppAction>) -> bool {
        if !key.pressed {
            return false;
        }
        if self.page.is_none() {
            let width = env.content.w;
            let height = env.content.h;
            let cols = home_cols(width);
            let count = CATEGORIES.len();
            match key.code {
                KEY_LEFT | KEY_RIGHT | KEY_UP | KEY_DOWN => {
                    let cur = match self.home_selected {
                        Some(idx) => idx as i32,
                        None => {
                            self.home_selected = Some(0);
                            return true;
                        }
                    };
                    let next = match key.code {
                        KEY_LEFT => (cur - 1).max(0),
                        KEY_RIGHT => (cur + 1).min(count as i32 - 1),
                        KEY_UP => (cur - cols as i32).max(0),
                        _ => (cur + cols as i32).min(count as i32 - 1),
                    } as usize;
                    self.home_selected = Some(next);
                    let card = home_card_rect(next, width, 0);
                    let max_scroll = home_max_scroll(width, height);
                    let mut scroll = self.home_scroll.min(max_scroll);
                    if card.y < scroll as i32 {
                        scroll = card.y.max(0) as u32;
                    } else if card.y + card.h as i32 > height as i32 + scroll as i32 {
                        let target = (card.y + card.h as i32 - height as i32).max(0) as u32;
                        scroll = target.min(max_scroll);
                    }
                    self.home_scroll = scroll.min(max_scroll);
                    return true;
                }
                KEY_HOME => {
                    self.home_selected = Some(0);
                    self.home_scroll = 0;
                    return true;
                }
                KEY_END => {
                    self.home_selected = Some(count - 1);
                    let card = home_card_rect(count - 1, width, 0);
                    let max_scroll = home_max_scroll(width, height);
                    let target = (card.y + card.h as i32 - height as i32).max(0) as u32;
                    self.home_scroll = target.min(max_scroll);
                    return true;
                }
                KEY_ENTER => {
                    if let Some(idx) = self.home_selected {
                        if let Some(cat) = CATEGORIES.get(idx) {
                            self.open_page(cat.page);
                            return true;
                        }
                    }
                }
                _ => {}
            }
            return false;
        }
        let page = self.page.unwrap();
        if key.code == KEY_ESC {
            self.go_home();
            return true;
        }
        if page == Page::Display {
            let current = ThemeKind::ALL
                .iter()
                .position(|&theme| theme == env.theme)
                .unwrap_or(0);
            let count = ThemeKind::ALL.len();
            let next = match key.code {
                KEY_UP | KEY_LEFT => Some((current + count - 1) % count),
                KEY_DOWN | KEY_RIGHT => Some((current + 1) % count),
                KEY_HOME => Some(0),
                KEY_END => Some(count - 1),
                _ => None,
            };
            if let Some(next) = next {
                if next != current {
                    out.push(AppAction::SetConfig(ConfigChange::SetTheme(
                        ThemeKind::ALL[next],
                    )));
                    return true;
                }
            }
        }
        if page == Page::Apps {
            let width = env.content.w;
            let height = env.content.h;
            let (_, _, visible) = Self::apps_area(width, height);
            if visible == 0 {
                return false;
            }
            let count = ALL_APPS.len();
            let old_selected = self.apps_selected;
            let old_scroll = self.apps_scroll;
            match key.code {
                KEY_UP | KEY_DOWN | KEY_HOME | KEY_END | KEY_PGUP | KEY_PGDN => {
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
                        _ => selection::move_selection(
                            old_selected,
                            count,
                            selection::page_delta(visible) as i32,
                        ),
                    }
                    .map(|i| i.min(count - 1));
                    let scroll = selection::clamp_scroll(old_scroll, next, visible, count);
                    if next == old_selected && scroll == old_scroll {
                        return false;
                    }
                    self.apps_selected = next;
                    self.apps_scroll = scroll;
                    return true;
                }
                KEY_ENTER => {
                    let sel = self.apps_selected.unwrap_or(0).min(count - 1);
                    self.apps_selected = Some(sel);
                    out.push(AppAction::OpenApp(ALL_APPS[sel]));
                    return true;
                }
                _ => {}
            }
        }
        false
    }
}

const BACK_RECT: Rect = Rect {
    x: 8,
    y: 6,
    w: 64,
    h: 22,
};

fn page_title(page: Page) -> &'static str {
    match page {
        Page::Display => "Display",
        Page::Personalization => "Personalization",
        Page::PowerStorage => "Power & Storage",
        Page::Network => "Network",
        Page::Devices => "Devices",
        Page::Apps => "Apps",
        Page::TimeDate => "Time & Date",
        Page::Sound => "Sound",
        Page::Bluetooth => "Bluetooth",
        Page::Security => "Security",
        Page::Updates => "Updates",
        Page::Maintenance => "Maintenance",
        Page::About => "About",
    }
}

fn home_cols(width: u32) -> usize {
    if width >= 600 {
        4
    } else if width >= 440 {
        3
    } else {
        2
    }
}

fn home_layout(width: u32) -> (u32, u32, u32, u32) {
    // margin, gap, card_w, card_h
    let margin = 12u32;
    let gap = 8u32;
    let cols = home_cols(width) as u32;
    let card_w = width.saturating_sub(2 * margin + (cols - 1) * gap) / cols;
    (margin, gap, card_w, 78)
}

fn home_total_height(width: u32, count: usize) -> u32 {
    let (margin, gap, _, card_h) = home_layout(width);
    let cols = home_cols(width);
    let rows = count.div_ceil(cols);
    margin * 2 + rows as u32 * card_h + (rows as u32).saturating_sub(1) * gap
}

fn home_max_scroll(width: u32, height: u32) -> u32 {
    home_total_height(width, CATEGORIES.len()).saturating_sub(height)
}

fn home_card_rect(idx: usize, width: u32, scroll: u32) -> Rect {
    let (margin, gap, card_w, card_h) = home_layout(width);
    let cols = home_cols(width);
    let row = idx / cols;
    let col = idx % cols;
    Rect {
        x: (margin + col as u32 * (card_w + gap)) as i32,
        y: (margin + row as u32 * (card_h + gap)) as i32 - scroll as i32,
        w: card_w,
        h: card_h,
    }
}

fn home_card_at(x: i32, y: i32, width: u32, height: u32, scroll: u32) -> Option<usize> {
    for i in 0..CATEGORIES.len() {
        let r = home_card_rect(i, width, scroll);
        if fully_in_content(r, width, height) && in_rect(r, x, y) {
            return Some(i);
        }
    }
    None
}

const DISPLAY_THEME_HINT_Y: i32 = 10 + LINE_H + 6 + LINE_H + 8;
const DISPLAY_THEME_ROW_H: u32 = 24;
const DISPLAY_THEME_ROW_STEP: i32 = 30;

fn display_theme_row_rect(i: usize, width: u32, top: i32) -> Rect {
    Rect {
        x: 16,
        y: top + DISPLAY_THEME_HINT_Y + LINE_H + 4 + i as i32 * DISPLAY_THEME_ROW_STEP,
        w: 260.min(width.saturating_sub(32)),
        h: DISPLAY_THEME_ROW_H,
    }
}

fn personalization_row_rect(i: usize, width: u32, top: i32) -> Rect {
    Rect {
        x: 12,
        y: top + 6 + i as i32 * 36,
        w: width.saturating_sub(24),
        h: 32,
    }
}

fn device_button_top(settings: &Settings, top: i32) -> i32 {
    let mut y = top + 10;
    y += LINE_H + 4;
    if settings.cpu_vendor.is_some() {
        y += LINE_H + 4;
    }
    y += LINE_H + 6;
    y += 3 * LINE_H + 10;
    y
}

fn time_button_rect(top: i32, width: u32, _height: u32) -> Rect {
    let y = top + 10 + 24 + LINE_H + 6 + LINE_H + 14;
    Rect {
        x: 16,
        y,
        w: 190.min(width.saturating_sub(32)),
        h: 26,
    }
}

fn maintenance_button_rect(i: usize, width: u32, top: i32) -> Rect {
    Rect {
        x: 16,
        y: top + 12 + i as i32 * 34,
        w: 200.min(width.saturating_sub(32)),
        h: 28,
    }
}

fn about_button_rect(_settings: &Settings, top: i32, width: u32) -> Rect {
    let mut y = top + 10;
    y += 22 + LINE_H + 4 + 2 * LINE_H + 2 + LINE_H + 2 + 2 * LINE_H + 6 + LINE_H + 4;
    for _ in 0..4 {
        y += 2 * LINE_H + 2;
    }
    y += 4;
    Rect {
        x: 16,
        y,
        w: 90.min(width.saturating_sub(32)),
        h: 26,
    }
}

fn current_utc() -> Option<String> {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(CLOCK_REALTIME, &mut ts).is_err() || ts.tv_sec < 0 {
        return None;
    }
    Some(format_utc(ts.tv_sec))
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn format_utc(sec: i64) -> String {
    let days = sec.div_euclid(86_400);
    let rem = sec.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        year, month, day, hour, minute, second
    )
}

fn on(content: Rect, local: Rect) -> Rect {
    Rect {
        x: content.x + local.x,
        y: content.y + local.y,
        w: local.w,
        h: local.h,
    }
}

fn body_clip(content: Rect) -> Rect {
    Rect {
        x: content.x,
        y: content.y + BODY_Y,
        w: content.w,
        h: content.h.saturating_sub(BODY_Y as u32),
    }
}

fn in_rect(r: Rect, x: i32, y: i32) -> bool {
    x >= r.x && y >= r.y && x < r.x + r.w as i32 && y < r.y + r.h as i32
}

fn fully_in_content(local: Rect, width: u32, height: u32) -> bool {
    local.x >= 0
        && local.y >= 0
        && local.x + local.w as i32 <= width as i32
        && local.y + local.h as i32 <= height as i32
}

fn fully_in_body(local: Rect, width: u32, height: u32) -> bool {
    local.x >= 0
        && local.y >= BODY_Y
        && local.x + local.w as i32 <= width as i32
        && local.y + local.h as i32 <= height as i32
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

fn stroke_clipped(canvas: &mut Canvas, clip: Rect, rect: Rect, color: u32, thickness: u32) {
    if rect.w < 2 || rect.h < 2 {
        return;
    }
    let t = thickness.max(1).min(rect.w.min(rect.h));
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: rect.w,
            h: t,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y + rect.h as i32 - t as i32,
            w: rect.w,
            h: t,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x,
            y: rect.y,
            w: t,
            h: rect.h,
        },
        color,
    );
    fill_clipped(
        canvas,
        clip,
        Rect {
            x: rect.x + rect.w as i32 - t as i32,
            y: rect.y,
            w: t,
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
