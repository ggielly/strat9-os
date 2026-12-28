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

//! In-process window desktop for Lucarne.
//!
//! The Vasistas session only owns ONE full-screen surface: the per-session
//! pixel quota is 8 MiB and a 1600x600 XRGB buffer is already 3.84 MB, so two
//! ping-pong buffers take 7.68 MB and a second surface does not fit. Every
//! window is therefore a rectangle painted into the desktop surface, in
//! z-order, instead of a compositor surface.
//!
//! This module owns window state (placement, z-order, focus, drag/resize,
//! minimize/maximize) and the full-frame painter. `main.rs` stays the event
//! loop; it feeds pointer/text input here and commits the damage returned.

use alloc::{boxed::Box, format, string::String, vec::Vec};

use lucarne_core::resize::{self, ResizeEdges};
use lucarne_theme::{
    cde, serenity,
    serenity::{Metrics, Rect as ThemeRect, Target as ThemeTarget},
    win95, Cde, MenuItem, PanelEntry, Serenity, Theme, Win95,
};
use strat9_syscall::{call, data::TimeSpec, CLOCK_MONOTONIC, CLOCK_REALTIME};
use terminal_core::TerminalCore;
use vasistas_protocol::{Rect, CURSOR_SHAPE_DEFAULT, CURSOR_SHAPE_MOVE};

use crate::{
    apps::{
        self, App, AppAction, AppEnv, ConfigChange, EventRecord, MenuAction, Notification,
        ShellConfig, TrashItem,
    },
    renderer::{self, CELL_H, CELL_W},
    vfs,
};

pub use crate::apps::WinKind;

/// Terminal grid size in cells.
pub const COLS: usize = 80;
pub const ROWS: usize = 25;

/// Terminal content area in pixels (independent of the frame).
pub const CONTENT_W: u32 = (COLS * CELL_W) as u32;
pub const CONTENT_H: u32 = (ROWS * CELL_H) as u32;

pub const DEFAULT_FG: u32 = 0xE2E8F0;
pub const DEFAULT_BG: u32 = 0x12161E;

/// Drop shadow / bevel margin included in a window's damage rect.
const SHADOW: i32 = 6;
/// Double-click window for launching desktop icons and title bars, in
/// nanoseconds (500 ms).
const DOUBLE_CLICK_NS: u64 = 500_000_000;
/// Cascade step and base origin for new windows.
const CASCADE_BASE: i32 = 48;
const CASCADE_STEP: i32 = 24;

/// Bounds of the in-memory shell histories.
const MAX_NOTIFICATIONS: usize = 32;
const MAX_EVENTS: usize = 64;
const MAX_TRASH: usize = 128;
/// Toast lifetime, in nanoseconds (4 s).
const TOAST_NS: u64 = 4_000_000_000;
/// Physical directory backing the logical recycle bin.
const TRASH_DIR: &str = "/ram/.trash";

/// Popup context-menu widths.
const CONTEXT_DESKTOP_W: u32 = 176;
const CONTEXT_WINDOW_W: u32 = 140;

/// Desktop look. `Theme` is not object-safe (generic draw methods), so the
/// theme is selected by this enum and dispatched with `match`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThemeKind {
    Serenity,
    Cde,
    Win95,
}

impl ThemeKind {
    /// Every selectable desktop look, in selector order.
    pub const ALL: [ThemeKind; 3] = [ThemeKind::Win95, ThemeKind::Serenity, ThemeKind::Cde];

    /// Human-readable name shown in Settings and shell events.
    pub fn label(self) -> &'static str {
        match self {
            ThemeKind::Serenity => "Serenity Classic",
            ThemeKind::Cde => "CDE Motif",
            ThemeKind::Win95 => "Windows 95",
        }
    }
}

/// Number of virtual desktops. Must equal `win95::DESKTOPS`.
const DESKTOPS: usize = win95::DESKTOPS;

/// Desktop wallpaper mode (SerenityOS `WallpaperMode`).
const WALLPAPER_MODE: serenity::WallpaperMode = serenity::WallpaperMode::Tile;

/// Frame metrics of `theme`.
fn metrics(theme: ThemeKind) -> Metrics {
    match theme {
        ThemeKind::Serenity => Serenity.metrics(),
        ThemeKind::Cde => Cde.metrics(),
        ThemeKind::Win95 => Win95.metrics(),
    }
}

/// Height of the bottom panel/taskbar for `theme`.
pub fn panel_h(theme: ThemeKind) -> u32 {
    match theme {
        ThemeKind::Serenity => Serenity.panel_height(),
        ThemeKind::Cde => Cde.panel_height(),
        ThemeKind::Win95 => Win95.panel_height(),
    }
}

/// Shadow extent for `theme`: Win95's soft drop shadow reaches further than
/// the simple bevel margin, so its damage rect is larger.
fn shadow_margin(theme: ThemeKind) -> i32 {
    match theme {
        ThemeKind::Win95 => win95::SHADOW_MARGIN,
        ThemeKind::Serenity | ThemeKind::Cde => SHADOW,
    }
}

/// Launcher rect of `theme`'s panel, if it has one.
fn panel_launcher_rect(theme: ThemeKind, screen: ThemeRect) -> Option<ThemeRect> {
    match theme {
        ThemeKind::Serenity => Serenity.panel_launcher_rect(screen),
        ThemeKind::Cde => Cde.panel_launcher_rect(screen),
        ThemeKind::Win95 => Win95.panel_launcher_rect(screen),
    }
}

/// Width reserved at the right edge of `theme`'s panel for the clock zone.
fn clock_zone_width(theme: ThemeKind, clock: Option<&str>) -> u32 {
    match theme {
        ThemeKind::Serenity => Serenity.clock_zone_width(clock),
        ThemeKind::Cde => Cde.clock_zone_width(clock),
        ThemeKind::Win95 => Win95.clock_zone_width(clock),
    }
}

/// Entry rect of `theme`'s panel, if it lists windows.
fn panel_entry_rect(
    theme: ThemeKind,
    screen: ThemeRect,
    count: usize,
    index: usize,
) -> Option<ThemeRect> {
    match theme {
        ThemeKind::Serenity => Serenity.panel_entry_rect(screen, count, index),
        ThemeKind::Cde => Cde.panel_entry_rect(screen, count, index),
        ThemeKind::Win95 => Win95.panel_entry_rect(screen, count, index),
    }
}

/// Height of one switcher-overlay row for `theme`.
fn overlay_row_height(theme: ThemeKind) -> u32 {
    match theme {
        ThemeKind::Serenity => Serenity.overlay_row_height(),
        ThemeKind::Cde => Cde.overlay_row_height(),
        ThemeKind::Win95 => Win95.overlay_row_height(),
    }
}

/// Extra pixel that Serenity's `content_rect` reserves under the title bar.
fn content_extra(theme: ThemeKind) -> u32 {
    match theme {
        ThemeKind::Serenity => 1,
        ThemeKind::Cde | ThemeKind::Win95 => 0,
    }
}

/// Height of the menu row under the title bar.
fn menubar_h(theme: ThemeKind) -> u32 {
    match theme {
        ThemeKind::Serenity => Serenity.menubar_height(),
        ThemeKind::Cde => Cde.menubar_height(),
        ThemeKind::Win95 => Win95.menubar_height(),
    }
}

/// Outer resize edge-grab margin of `theme`.
fn resize_margin(theme: ThemeKind) -> i32 {
    match theme {
        ThemeKind::Serenity => Serenity.resize_margin(),
        ThemeKind::Cde => Cde.resize_margin(),
        ThemeKind::Win95 => Win95.resize_margin(),
    }
}

/// Bottom-right resize grip size of `theme`.
fn resize_grip(theme: ThemeKind) -> i32 {
    match theme {
        ThemeKind::Serenity => Serenity.resize_grip(),
        ThemeKind::Cde => Cde.resize_grip(),
        ThemeKind::Win95 => Win95.resize_grip(),
    }
}

/// Painted width of a popup menu in `theme`.
fn theme_menu_width(theme: ThemeKind, items: &[MenuItem]) -> u32 {
    match theme {
        ThemeKind::Serenity => Serenity.menu_width(items),
        ThemeKind::Cde => Cde.menu_width(items),
        ThemeKind::Win95 => Win95.menu_width(items),
    }
}

/// Painted top-level menu label rect in `theme`.
fn theme_menubar_label_rect(
    theme: ThemeKind,
    frame: ThemeRect,
    labels: &[&str],
    index: usize,
) -> Option<ThemeRect> {
    match theme {
        ThemeKind::Serenity => Serenity.menubar_label_rect(frame, labels, index),
        ThemeKind::Cde => Cde.menubar_label_rect(frame, labels, index),
        ThemeKind::Win95 => Win95.menubar_label_rect(frame, labels, index),
    }
}

/// Top-level menu label index under `(px, py)` in `theme`.
fn theme_menubar_label_at(
    theme: ThemeKind,
    frame: ThemeRect,
    labels: &[&str],
    px: i32,
    py: i32,
) -> Option<usize> {
    match theme {
        ThemeKind::Serenity => Serenity.menubar_label_at(frame, labels, px, py),
        ThemeKind::Cde => Cde.menubar_label_at(frame, labels, px, py),
        ThemeKind::Win95 => Win95.menubar_label_at(frame, labels, px, py),
    }
}

/// One window, drawn in-process into the desktop surface.
struct Win {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    kind: WinKind,
    minimized: bool,
    maximized: bool,
    /// Frame rect remembered across maximize.
    restore: Option<(i32, i32, u32, u32)>,
    /// Application state for app windows (None for terminal/widgets).
    app: Option<Box<dyn App>>,
}

impl Win {
    fn new(x: i32, y: i32, w: u32, h: u32, kind: WinKind) -> Self {
        Self {
            x,
            y,
            w,
            h,
            kind,
            minimized: false,
            maximized: false,
            restore: None,
            app: apps::create(kind),
        }
    }

    fn title_str(&self) -> &'static str {
        apps::meta(self.kind).title
    }

    fn frame(&self) -> ThemeRect {
        ThemeRect {
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
        }
    }

    fn content(&self, theme: ThemeKind) -> ThemeRect {
        match theme {
            ThemeKind::Serenity => {
                let mut c = serenity::content_rect(self.frame(), metrics(theme));
                // The menu row sits between the title bar and the content.
                c.y += menubar_h(theme) as i32;
                c.h = c.h.saturating_sub(menubar_h(theme));
                c
            }
            ThemeKind::Cde => {
                let b = cde::BORDER;
                ThemeRect {
                    x: self.x + b as i32,
                    y: self.y + b as i32 + cde::TITLE_H as i32,
                    w: self.w.saturating_sub(2 * b),
                    h: self.h.saturating_sub(2 * b).saturating_sub(cde::TITLE_H),
                }
            }
            ThemeKind::Win95 => win95::content_rect(self.frame()),
        }
    }

    /// Frame rect grown by the drop shadow, in surface coordinates.
    fn damage_rect(&self, theme: ThemeKind) -> Rect {
        let s = shadow_margin(theme);
        Rect {
            x: self.x - s,
            y: self.y - s,
            w: self.w + 2 * s as u32,
            h: self.h + 2 * s as u32,
        }
    }
}

/// Start-menu row constructors (desktop-owned, all enabled).
const fn app_item(label: &'static str, icon: win95::WindowIcon) -> win95::StartMenuEntry {
    win95::StartMenuEntry {
        label,
        icon,
        enabled: true,
        separator: false,
    }
}

const fn sep_item() -> win95::StartMenuEntry {
    win95::StartMenuEntry {
        label: "",
        icon: win95::WindowIcon::Generic,
        enabled: false,
        separator: true,
    }
}

/// Every application, grouped and launchable from the Start menu.
static START_MENU_ENTRIES: [win95::StartMenuEntry; 26] = [
    app_item("Terminal", win95::WindowIcon::Terminal),
    app_item("Files", win95::WindowIcon::FileManager),
    app_item("Notepad", win95::WindowIcon::Notepad),
    app_item("Calculator", win95::WindowIcon::Calculator),
    app_item("Search", win95::WindowIcon::Search),
    sep_item(),
    app_item("Image Viewer", win95::WindowIcon::ImageViewer),
    app_item("Media Player", win95::WindowIcon::MediaPlayer),
    app_item("Disk Map", win95::WindowIcon::DiskMap),
    sep_item(),
    app_item("Settings", win95::WindowIcon::Settings),
    app_item("Task Manager", win95::WindowIcon::TaskManager),
    app_item("Shortcuts", win95::WindowIcon::Shortcuts),
    app_item("Notifications", win95::WindowIcon::Notifications),
    sep_item(),
    app_item("Device Manager", win95::WindowIcon::DeviceManager),
    app_item("Event Viewer", win95::WindowIcon::EventViewer),
    app_item("Disk Management", win95::WindowIcon::DiskManagement),
    app_item("Config Editor", win95::WindowIcon::ConfigEditor),
    app_item("Maintenance", win95::WindowIcon::Maintenance),
    sep_item(),
    app_item("Recycle Bin", win95::WindowIcon::RecycleBin),
    app_item("Widgets", win95::WindowIcon::Generic),
    app_item("Help", win95::WindowIcon::Help),
    sep_item(),
    app_item("Log Off...", win95::WindowIcon::Generic),
];

/// Map a Start-menu label onto its window kind.
fn kind_for_label(label: &str) -> Option<WinKind> {
    Some(match label {
        "Terminal" => WinKind::Terminal,
        "Files" => WinKind::Files,
        "Notepad" => WinKind::Notepad,
        "Calculator" => WinKind::Calculator,
        "Search" => WinKind::Search,
        "Image Viewer" => WinKind::ImageViewer,
        "Media Player" => WinKind::MediaPlayer,
        "Disk Map" => WinKind::DiskMap,
        "Settings" => WinKind::Settings,
        "Task Manager" => WinKind::TaskManager,
        "Shortcuts" => WinKind::Shortcuts,
        "Notifications" => WinKind::Notifications,
        "Device Manager" => WinKind::DeviceManager,
        "Event Viewer" => WinKind::EventViewer,
        "Disk Management" => WinKind::DiskManagement,
        "Config Editor" => WinKind::ConfigEditor,
        "Maintenance" => WinKind::Maintenance,
        "Recycle Bin" => WinKind::RecycleBin,
        "Widgets" => WinKind::Widgets,
        "Help" => WinKind::Help,
        _ => return None,
    })
}

/// Next/previous enabled, non-separator start-menu item from `from` by
/// `step` enabled rows (negative = up).
fn start_menu_step(from: Option<usize>, step: isize) -> Option<usize> {
    let len = START_MENU_ENTRIES.len();
    if len == 0 || step == 0 {
        return from.filter(|&i| {
            START_MENU_ENTRIES
                .get(i)
                .is_some_and(|e| e.enabled && !e.separator)
        });
    }
    let enabled = |i: usize| {
        START_MENU_ENTRIES
            .get(i)
            .is_some_and(|e| e.enabled && !e.separator)
    };
    let dir = if step > 0 { 1isize } else { -1isize };
    let mut remaining = step.unsigned_abs();
    let mut cur = match from {
        Some(i) => i as isize,
        None => {
            if dir > 0 {
                -1
            } else {
                len as isize
            }
        }
    };
    while remaining > 0 {
        cur += dir;
        if cur < 0 || cur >= len as isize {
            break;
        }
        if enabled(cur as usize) {
            remaining -= 1;
            if remaining == 0 {
                return Some(cur as usize);
            }
        }
    }
    None
}

/// Window launched by desktop icon `index` (the six theme icons).
fn desktop_icon_kind(index: usize) -> Option<WinKind> {
    let (_, name) = *win95::DESKTOP_ICONS.get(index)?;
    Some(match name {
        "Terminal" => WinKind::Terminal,
        "Files" => WinKind::Files,
        "Trash" => WinKind::RecycleBin,
        "Settings" => WinKind::Settings,
        "Help" => WinKind::Help,
        "Generic" => WinKind::Notepad,
        _ => return None,
    })
}

/// Kind of context menu currently open.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ContextKind {
    Desktop,
    WindowTitle(usize),
}

/// Open popup context menu: its item slice, anchor and owning target.
#[derive(Clone, Copy)]
struct ContextMenu {
    kind: ContextKind,
    items: &'static [MenuItem],
    x: i32,
    y: i32,
}

const DESKTOP_MENU: [MenuItem; 12] = [
    MenuItem {
        label: "Open Files",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Open Settings",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Screen Resolution",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Open Terminal",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Cascade Windows",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Minimize All",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Toggle Desktop Icons",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Refresh",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Log Off...",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const WINDOW_MENU: [MenuItem; 6] = [
    MenuItem {
        label: "Restore",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Minimize",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Maximize",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Close",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Log Off...",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const WINDOW_MENU_MAX: [MenuItem; 6] = [
    MenuItem {
        label: "Restore",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Minimize",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Maximize",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Close",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Log Off...",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
];

/// Convert a theme rect into a protocol/damage rect.
fn vrect(r: ThemeRect) -> Rect {
    Rect {
        x: r.x,
        y: r.y,
        w: r.w,
        h: r.h,
    }
}

/// Wall-clock seconds (`CLOCK_REALTIME`), 0 when the clock is unreadable.
fn realtime_sec() -> i64 {
    let mut ts = TimeSpec::zero();
    match call::clock_gettime(CLOCK_REALTIME, &mut ts) {
        Ok(_) => ts.tv_sec,
        Err(_) => 0,
    }
}

/// Monotonic time in nanoseconds, or 0 when unreadable.
fn monotonic_ns() -> u64 {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(CLOCK_MONOTONIC, &mut ts).is_err() || ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.clamp(0, 999_999_999) as u64)
}

/// Clip a string to `max` bytes on a UTF-8 boundary, appending `...`.
fn clip_text(text: &str, max: usize) -> String {
    if text.len() <= max {
        return String::from(text);
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::from(&text[..end]);
    out.push_str("...");
    out
}

/// Longest prefix of `text` whose painted width fits in `max_px`.
fn clip_to_width(text: &str, max_px: u32) -> String {
    if win95::text_width(text) <= max_px {
        return String::from(text);
    }
    let mut end = text.len();
    while end > 0 {
        end -= 1;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        if win95::text_width(&text[..end]) <= max_px {
            return String::from(&text[..end]);
        }
    }
    String::new()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DragKind {
    Move,
    Resize,
}

#[derive(Clone, Copy)]
struct Drag {
    index: usize,
    off_x: i32,
    off_y: i32,
    kind: DragKind,
    edges: ResizeEdges,
    start_frame: ThemeRect,
    start_px: i32,
    start_py: i32,
}

/// Open menubar dropdown for a focused window's top-level menu.
#[derive(Clone, Copy)]
struct Dropdown {
    win: usize,
    menu: usize,
    items: &'static [MenuItem],
    label_rect: ThemeRect,
    rect: Option<ThemeRect>,
    hover: Option<usize>,
    keyboard: bool,
}

/// Open window-switcher overlay. `selected` indexes the z-order list painted by
/// `paint_frame` (topmost window first), not `wins`.
#[derive(Clone, Copy)]
struct Overlay {
    selected: usize,
}

/// One virtual desktop: its own windows in z-order (last = top).
pub struct Workspace {
    wins: Vec<Win>,
}

/// Index of the topmost non-minimized window of `ws`: the focus a desktop
/// gets when it becomes active or loses its focused window.
fn top_visible(ws: &Workspace) -> Option<usize> {
    ws.wins.iter().rposition(|w| !w.minimized)
}

pub struct Desktop {
    workspaces: [Workspace; DESKTOPS],
    active_workspace: usize,
    focus: Option<usize>,
    drag: Option<Drag>,
    overlay: Option<Overlay>,
    /// True while the overlay was opened with Alt+Tab (Alt release activates).
    overlay_alt: bool,
    /// Start menu open/closed, hovered item (global index; also used by the
    /// context menu while it is open) and bounded scroll offset.
    start_menu: bool,
    menu_hover: Option<usize>,
    start_menu_scroll: usize,
    context_menu: Option<ContextMenu>,
    dropdown: Option<Dropdown>,
    /// Selected desktop icon and the last click time (double-click detection).
    selected_icon: Option<usize>,
    last_click_ns: u64,
    /// Last title-bar click (window index, timestamp) for double-click.
    last_title_click: Option<(usize, u64)>,
    /// Last pointer position and the app whose content captured the press.
    pointer_x: i32,
    pointer_y: i32,
    app_pointer_button: Option<u8>,
    /// Modifier state decoded from KEY records.
    shift: bool,
    ctrl: bool,
    alt: bool,
    /// Shell-wide state shared with applications.
    config: ShellConfig,
    notifications: Vec<Notification>,
    events: Vec<EventRecord>,
    trash: Vec<TrashItem>,
    /// Active toast text and its show timestamp (nanoseconds).
    toast: Option<(String, u64)>,
    /// Last known monotonic timestamp for `AppEnv::now_ns`.
    now_ns: u64,
    screen_w: u32,
    screen_h: u32,
    /// Runtime-selected desktop look.
    theme: ThemeKind,
    /// Set by any logout entry point; `main` swaps back to the login screen.
    logout_requested: bool,
    /// Pending screen-resolution request from the Resolution app.
    output_request: Option<(u32, u32)>,
}

pub use lucarne_core::geom::{panel_entry_count, point_in, Damage, PANEL_MAX_ENTRIES};

fn frame_size(theme: ThemeKind, content_w: u32, content_h: u32) -> (u32, u32) {
    let m = metrics(theme);
    (
        content_w + 2 * m.border,
        content_h + 2 * m.border + m.title_h + content_extra(theme) + menubar_h(theme),
    )
}

fn min_frame(theme: ThemeKind, kind: WinKind) -> (u32, u32) {
    let m = apps::meta(kind);
    frame_size(theme, m.min_content.0, m.min_content.1)
}

fn open_content(kind: WinKind) -> (u32, u32) {
    apps::meta(kind).open_content
}

/// CDE panel icon name -> launchable window kind.
fn kind_for_icon(name: &str) -> WinKind {
    match name {
        "Terminal" => WinKind::Terminal,
        "Home" | "Files" | "Applications" => WinKind::Files,
        "Calculator" => WinKind::Calculator,
        "Help" => WinKind::Help,
        "Trash" => WinKind::RecycleBin,
        "Style" => WinKind::Settings,
        "Calendar" => WinKind::Notifications,
        "Mail" => WinKind::Notepad,
        "Paint" => WinKind::ImageViewer,
        "Printer" => WinKind::DeviceManager,
        _ => WinKind::Widgets,
    }
}

impl Desktop {
    pub fn new(screen_w: u32, screen_h: u32) -> Self {
        Self::new_with_theme(screen_w, screen_h, ThemeKind::Win95)
    }

    pub fn new_with_theme(screen_w: u32, screen_h: u32, theme: ThemeKind) -> Self {
        let name = match theme {
            ThemeKind::Serenity => "serenity",
            ThemeKind::Cde => "cde",
            ThemeKind::Win95 => "win95",
        };
        crate::logf(format_args!("[lucarne] desktop theme {}\n", name));
        Self {
            workspaces: core::array::from_fn(|_| Workspace { wins: Vec::new() }),
            active_workspace: 0,
            focus: None,
            drag: None,
            overlay: None,
            overlay_alt: false,
            start_menu: false,
            menu_hover: None,
            start_menu_scroll: 0,
            context_menu: None,
            dropdown: None,
            selected_icon: None,
            last_click_ns: 0,
            last_title_click: None,
            pointer_x: 0,
            pointer_y: 0,
            app_pointer_button: None,
            shift: false,
            ctrl: false,
            alt: false,
            config: ShellConfig::default(),
            notifications: Vec::new(),
            events: Vec::new(),
            trash: Vec::new(),
            toast: None,
            now_ns: 0,
            screen_w,
            screen_h,
            theme,
            logout_requested: false,
            output_request: None,
        }
    }

    /// Open `kind` as the only window of a fresh desktop, maximized.
    pub fn launch_interface(&mut self, kind: WinKind) -> Damage {
        let mut dmg = self.open(kind);
        let ws = self.active_workspace;
        if let Some(index) = self.workspaces[ws]
            .wins
            .iter()
            .rposition(|w| w.kind == kind)
        {
            self.maximize(index, &mut dmg);
        }
        dmg
    }

    /// True once after a logout entry point requested leaving the desktop.
    pub fn take_logout(&mut self) -> bool {
        core::mem::replace(&mut self.logout_requested, false)
    }

    fn request_logout(&mut self, dmg: &mut Damage) {
        self.logout_requested = true;
        self.start_menu = false;
        self.start_menu_scroll = 0;
        self.context_menu = None;
        self.dropdown = None;
        self.menu_hover = None;
        self.drag = None;
        self.overlay = None;
        self.overlay_alt = false;
        self.record_event("shell", String::from("log off"));
        dmg.set_full();
    }

    /// Rect of the permanently visible taskbar "Log Off" button, left of the
    /// taskbar clock zone and clear of the window entries.
    fn logoff_rect(&self) -> ThemeRect {
        let ph = panel_h(self.theme);
        let h = 20.min(ph.saturating_sub(4)).max(1);
        let w = lucarne_theme::PANEL_LOGOFF_W
            .min(self.screen_w.saturating_sub(8))
            .max(1);
        let clock_w = clock_zone_width(self.theme, None);
        let right = self.screen_w.saturating_sub(clock_w).saturating_sub(4);
        let x = right.saturating_sub(w) as i32;
        let y = self.screen_h.saturating_sub(ph) as i32 + (ph.saturating_sub(h) / 2) as i32;
        ThemeRect { x, y, w, h }
    }

    /// Current clock format preference (used by the main loop).
    pub fn clock_24h(&self) -> bool {
        self.config.clock_24h
    }

    fn damage(&self) -> Damage {
        Damage::new(self.screen_w, self.screen_h)
    }

    /// Full-screen rect, in theme coordinates.
    fn screen(&self) -> ThemeRect {
        ThemeRect {
            x: 0,
            y: 0,
            w: self.screen_w,
            h: self.screen_h,
        }
    }
    /// Work area: the screen minus the bottom panel/taskbar.
    fn work_area(&self) -> ThemeRect {
        ThemeRect {
            x: 0,
            y: 0,
            w: self.screen_w,
            h: self.screen_h.saturating_sub(panel_h(self.theme)),
        }
    }

    /// Bottom panel/taskbar rect, in surface coordinates.
    fn panel_rect(&self) -> Rect {
        Rect {
            x: 0,
            y: self.screen_h.saturating_sub(panel_h(self.theme)) as i32,
            w: self.screen_w,
            h: panel_h(self.theme),
        }
    }

    /// Damage rect of the open start menu, grown by the shadow extent.
    fn start_menu_damage_rect(&self, menu: ThemeRect) -> Rect {
        let s = shadow_margin(self.theme);
        Rect {
            x: menu.x - s,
            y: menu.y - s,
            w: menu.w + 2 * s as u32,
            h: menu.h + 2 * s as u32,
        }
    }

    /// Damage rect of one desktop icon (icon + label + tint).
    fn icon_damage_rect(&self, index: usize) -> Rect {
        let Some(r) = win95::desktop_icon_rect(index) else {
            return Rect::default();
        };
        Rect {
            x: r.x - 2,
            y: r.y - 2,
            w: r.w + 4,
            h: r.h + 4,
        }
    }

    /// True when a popup (start menu, context menu or switcher overlay) is
    /// open. Partial repaints (the cursor blink) must be suppressed while it
    /// is.
    pub fn popup_open(&self) -> bool {
        self.start_menu
            || self.context_menu.is_some()
            || self.dropdown.is_some()
            || self.overlay.is_some()
    }

    /// Close the start menu (Escape, or clicking outside / on Start again).
    pub fn close_start_menu(&mut self) -> Damage {
        let mut dmg = self.damage();
        if self.start_menu {
            let menu = self.start_menu_layout().map(|(menu, _, _)| menu);
            self.start_menu = false;
            self.menu_hover = None;
            self.start_menu_scroll = 0;
            if let Some(menu) = menu {
                dmg.add(self.start_menu_damage_rect(menu));
            }
        }
        dmg
    }

    /// Maximum height of the Start menu above the taskbar, leaving an 8 px
    /// top margin so short screens never clip it.
    fn start_menu_max_height(&self) -> u32 {
        self.screen_h
            .saturating_sub(panel_h(self.theme))
            .saturating_sub(8)
    }

    /// Visible global entry range `(start, end)` for the current scroll.
    fn start_menu_range(&self) -> (usize, usize) {
        win95::start_menu_visible_range(
            &START_MENU_ENTRIES,
            self.start_menu_max_height(),
            self.start_menu_scroll,
        )
    }

    /// Current start-menu geometry: rect, visible slice, and global offset.
    fn start_menu_layout(&self) -> Option<(ThemeRect, &'static [win95::StartMenuEntry], usize)> {
        let (start, end) = self.start_menu_range();
        if start >= end {
            return None;
        }
        let slice = &START_MENU_ENTRIES[start..end];
        let menu = win95::start_menu_rect(self.screen(), slice)?;
        Some((menu, slice, start))
    }

    /// Clamp the start-menu scroll to its bounded maximum.
    fn clamp_start_menu_scroll(&mut self) {
        let max = win95::start_menu_max_scroll(&START_MENU_ENTRIES, self.start_menu_max_height());
        self.start_menu_scroll = self.start_menu_scroll.min(max);
    }

    /// Activate enabled start-menu entry `index` (global index).
    fn activate_start_menu_item(&mut self, index: usize, dmg: &mut Damage) {
        let Some(entry) = START_MENU_ENTRIES.get(index) else {
            return;
        };
        if entry.separator || !entry.enabled {
            return;
        }
        if entry.label == "Log Off..." {
            self.request_logout(dmg);
            return;
        }
        if let Some(kind) = kind_for_label(entry.label) {
            let closed = self.close_start_menu();
            dmg.merge(closed);
            let opened = self.open(kind);
            dmg.merge(opened);
        }
    }

    /// Move the start-menu hover/scroll with the keyboard.
    fn start_menu_key(&mut self, code: u16, dmg: &mut Damage) {
        let entries = &START_MENU_ENTRIES;
        let max_h = self.start_menu_max_height();
        let old_menu = self.start_menu_layout().map(|(menu, _, _)| menu);
        let (range_start, range_end) = self.start_menu_range();
        let page = range_end.saturating_sub(range_start).max(1);
        let mut new_hover = self.menu_hover;
        let mut force_home = false;
        let mut force_end = false;
        match code {
            0x148 => new_hover = start_menu_step(new_hover, -1),
            0x150 => new_hover = start_menu_step(new_hover, 1),
            0x149 | 0x151 => {
                let dir = if code == 0x149 { -1 } else { 1 };
                let mut hover = new_hover;
                if hover.is_none() {
                    hover = start_menu_step(None, dir);
                }
                for _ in 0..page {
                    match start_menu_step(hover, dir) {
                        Some(next) => hover = Some(next),
                        None => break,
                    }
                }
                new_hover = hover;
            }
            0x147 => {
                new_hover = start_menu_step(None, 1);
                force_home = true;
            }
            0x14F => {
                new_hover = start_menu_step(None, -1);
                force_end = true;
            }
            0x1C => {
                let enabled = |i: usize| entries.get(i).is_some_and(|e| e.enabled && !e.separator);
                let target = self
                    .menu_hover
                    .filter(|&i| enabled(i))
                    .or_else(|| (range_start..range_end).find(|&i| enabled(i)));
                if let Some(index) = target {
                    self.activate_start_menu_item(index, dmg);
                    return;
                }
                return;
            }
            _ => return,
        }
        if new_hover != self.menu_hover {
            self.menu_hover = new_hover;
        }
        if let Some(hover) = new_hover {
            if force_home {
                self.start_menu_scroll = 0;
            } else if force_end {
                self.start_menu_scroll = win95::start_menu_max_scroll(entries, max_h);
            } else {
                self.start_menu_scroll = win95::start_menu_scroll_for_index(entries, max_h, hover);
            }
        }
        self.clamp_start_menu_scroll();
        if let Some(menu) = old_menu {
            dmg.add(self.start_menu_damage_rect(menu));
        }
        if let Some((menu, _, _)) = self.start_menu_layout() {
            dmg.add(self.start_menu_damage_rect(menu));
        }
    }

    /// Append a bounded event to the in-memory event log.
    fn record_event(&mut self, source: &'static str, message: String) {
        if self.events.len() >= MAX_EVENTS {
            self.events.remove(0);
        }
        self.events.push(EventRecord {
            time_sec: realtime_sec(),
            source,
            message: clip_text(&message, 240),
        });
    }

    /// Push a notification (bounded), show a toast when enabled, and record it.
    fn notify(&mut self, title: String, body: String) {
        let event_message = format!("{}: {}", title, body);
        if self.notifications.len() >= MAX_NOTIFICATIONS {
            self.notifications.remove(0);
        }
        let toast_text = if body.is_empty() {
            title.clone()
        } else {
            format!("{}: {}", title, body)
        };
        self.notifications.push(Notification {
            title: clip_text(&title, 80),
            body: clip_text(&body, 512),
            time_sec: realtime_sec(),
        });
        if self.config.toasts {
            self.toast = Some((clip_text(&toast_text, 512), monotonic_ns()));
        }
        self.record_event("notification", event_message);
    }

    /// Screen-space rect and item slice of the open context menu.
    fn context_menu_rect(&self, menu: ContextMenu) -> Option<ThemeRect> {
        let width = match menu.kind {
            ContextKind::Desktop => CONTEXT_DESKTOP_W,
            ContextKind::WindowTitle(_) => CONTEXT_WINDOW_W,
        };
        win95::menu_rect(menu.x, menu.y, width, menu.items, self.screen())
    }

    /// Open a context menu at `(x, y)`, closing other shell popups.
    fn open_context_menu(
        &mut self,
        kind: ContextKind,
        items: &'static [MenuItem],
        x: i32,
        y: i32,
        dmg: &mut Damage,
    ) {
        self.start_menu = false;
        self.start_menu_scroll = 0;
        self.menu_hover = None;
        self.dropdown = None;
        self.context_menu = Some(ContextMenu { kind, items, x, y });
        dmg.set_full();
    }

    /// Close the context menu if open; returns true when one was open.
    fn close_context_menu(&mut self, dmg: &mut Damage) -> bool {
        if self.context_menu.take().is_some() {
            self.menu_hover = None;
            dmg.set_full();
            true
        } else {
            false
        }
    }

    /// Top-level menu label under `(px, py)` on window `win`.
    fn menubar_label_for_window(&self, win: usize, px: i32, py: i32) -> Option<usize> {
        let ws = self.active_workspace;
        let w = self.workspaces[ws].wins.get(win)?;
        let labels = apps::meta(w.kind).menus;
        theme_menubar_label_at(self.theme, w.frame(), labels, px, py)
    }

    /// Open (or switch) the menubar dropdown for window `win`'s top-level
    /// menu `menu`, closing every other shell popup.
    fn open_dropdown(&mut self, win: usize, menu: usize, dmg: &mut Damage) {
        let ws = self.active_workspace;
        let Some(w) = self.workspaces[ws].wins.get(win) else {
            return;
        };
        let kind = w.kind;
        let frame = w.frame();
        let labels = apps::meta(kind).menus;
        let Some(&label) = labels.get(menu) else {
            return;
        };
        let items = apps::menu_items_for(kind, label);
        if items.is_empty() {
            return;
        }
        let Some(label_rect) = theme_menubar_label_rect(self.theme, frame, labels, menu) else {
            return;
        };
        let width = theme_menu_width(self.theme, items);
        let anchor_x = label_rect.x;
        let anchor_y = label_rect.y + label_rect.h as i32;
        let rect = lucarne_theme::menu_rect(anchor_x, anchor_y, width, items, self.work_area());
        self.start_menu = false;
        self.start_menu_scroll = 0;
        self.menu_hover = None;
        self.context_menu = None;
        self.overlay = None;
        self.overlay_alt = false;
        self.drag = None;
        self.last_title_click = None;
        self.dropdown = Some(Dropdown {
            win,
            menu,
            items,
            label_rect,
            rect,
            hover: None,
            keyboard: false,
        });
        dmg.set_full();
    }

    /// Close the dropdown if open; returns true when one was open.
    fn close_dropdown(&mut self, dmg: &mut Damage) -> bool {
        if self.dropdown.take().is_some() {
            dmg.set_full();
            true
        } else {
            false
        }
    }

    /// Execute dropdown item `item_idx` of `win`'s top-level menu `menu`.
    fn dispatch_menu_item(&mut self, win: usize, menu: usize, item_idx: usize, dmg: &mut Damage) {
        let ws = self.active_workspace;
        let Some(w) = self.workspaces[ws].wins.get(win) else {
            return;
        };
        let kind = w.kind;
        let labels = apps::meta(kind).menus;
        let Some(&menu_label) = labels.get(menu) else {
            return;
        };
        let items: &'static [MenuItem] = apps::menu_items_for(kind, menu_label);
        let Some(item) = items.get(item_idx) else {
            return;
        };
        if item.separator || !item.enabled {
            return;
        }
        let item_label = item.label;
        let app_handles = self.workspaces[ws]
            .wins
            .get(win)
            .is_some_and(|w| w.app.is_some());
        let handled = if app_handles {
            self.deliver_to_app(win, dmg, |app, env, out| {
                app.menu_command(menu_label, item_label, env, out)
            })
        } else {
            false
        };
        if !handled {
            if let Some(action) = apps::menu_action_for(kind, menu_label, item_label) {
                self.run_menu_action(action, dmg);
            }
        }
        dmg.set_full();
    }

    /// Execute one generic shell menu action.
    fn run_menu_action(&mut self, action: MenuAction, dmg: &mut Damage) {
        match action {
            MenuAction::CloseWindow => {
                if let Some(index) = self.focus {
                    self.close(index, dmg);
                }
            }
            MenuAction::Minimize => {
                if let Some(index) = self.focus {
                    self.minimize(index, dmg);
                }
            }
            MenuAction::MaximizeRestore => {
                if let Some(index) = self.focus {
                    self.maximize(index, dmg);
                }
            }
            MenuAction::LogOff => self.request_logout(dmg),
            MenuAction::OpenApp(kind) => {
                let opened = self.open(kind);
                dmg.merge(opened);
            }
            MenuAction::Help => {
                let opened = self.open(WinKind::Help);
                dmg.merge(opened);
            }
            MenuAction::Shortcuts => {
                let opened = self.open(WinKind::Shortcuts);
                dmg.merge(opened);
            }
            MenuAction::About => {
                self.record_event("shell", String::from("about lucarne"));
            }
        }
        dmg.set_full();
    }

    /// Handle a click while a dropdown is open. Inside on an enabled item
    /// executes and closes; inside elsewhere is swallowed; a click on the
    /// active label closes and on a sibling label switches menus; anywhere
    /// else closes and is swallowed.
    fn press_dropdown(&mut self, px: i32, py: i32, button: u8, dmg: &mut Damage) -> bool {
        let Some(dd) = self.dropdown else {
            return false;
        };
        if button == 0 {
            if let Some(rect) = dd.rect {
                if point_in(rect, px, py) {
                    if let Some(item_idx) = lucarne_theme::menu_item_at(rect, dd.items, px, py) {
                        self.dropdown = None;
                        self.menu_hover = None;
                        dmg.set_full();
                        self.dispatch_menu_item(dd.win, dd.menu, item_idx, dmg);
                    }
                    return true;
                }
            }
            if point_in(dd.label_rect, px, py) {
                self.close_dropdown(dmg);
                return true;
            }
            if let Some(label_idx) = self.menubar_label_for_window(dd.win, px, py) {
                if label_idx == dd.menu {
                    self.close_dropdown(dmg);
                } else {
                    self.open_dropdown(dd.win, label_idx, dmg);
                }
                return true;
            }
        }
        self.close_dropdown(dmg);
        true
    }

    /// Keyboard navigation while a dropdown is open. Returns true when the
    /// key was consumed by the menu.
    fn dropdown_key(&mut self, code: u16, dmg: &mut Damage) -> bool {
        let Some(dd) = self.dropdown else {
            return false;
        };
        match code {
            0x148 | 0x150 | 0x147 | 0x14F => {
                let next = match code {
                    0x148 => lucarne_theme::menu_next_enabled(dd.items, dd.hover, -1),
                    0x150 => lucarne_theme::menu_next_enabled(dd.items, dd.hover, 1),
                    0x147 => lucarne_theme::menu_next_enabled(dd.items, None, 1),
                    _ => lucarne_theme::menu_next_enabled(dd.items, None, -1),
                }
                .or(dd.hover);
                if let Some(d) = self.dropdown.as_mut() {
                    if d.hover != next || !d.keyboard {
                        d.hover = next;
                        d.keyboard = true;
                        dmg.set_full();
                    }
                }
                true
            }
            0x14B | 0x14D => {
                let ws = self.active_workspace;
                let Some(w) = self.workspaces[ws].wins.get(dd.win) else {
                    return true;
                };
                let labels = apps::meta(w.kind).menus;
                if labels.is_empty() {
                    return true;
                }
                let n = labels.len();
                let next = if code == 0x14B {
                    (dd.menu + n - 1) % n
                } else {
                    (dd.menu + 1) % n
                };
                if next != dd.menu {
                    self.open_dropdown(dd.win, next, dmg);
                }
                true
            }
            0x1C => {
                if let Some(hover) = dd.hover {
                    if dd
                        .items
                        .get(hover)
                        .is_some_and(|item| item.enabled && !item.separator)
                    {
                        self.dropdown = None;
                        self.menu_hover = None;
                        dmg.set_full();
                        self.dispatch_menu_item(dd.win, dd.menu, hover, dmg);
                    }
                }
                true
            }
            _ => false,
        }
    }

    fn clamp_x(&self, x: i32, w: u32) -> i32 {
        let max = (self.screen_w.saturating_sub(w)) as i32;
        x.clamp(0, max.max(0))
    }

    fn clamp_y(&self, y: i32, h: u32) -> i32 {
        let max = (self
            .screen_h
            .saturating_sub(panel_h(self.theme))
            .saturating_sub(h)) as i32;
        y.clamp(0, max.max(0))
    }

    /// Overlay geometry: 360 px wide, one `overlay_row_height(self.theme)` row per window
    /// plus 12 px of padding, centred and clamped inside the screen.
    fn overlay_rect(&self) -> ThemeRect {
        let count = self.workspaces[self.active_workspace].wins.len().min(8) as u32;
        let w = 360u32.min(self.screen_w);
        let h = (overlay_row_height(self.theme) * count + 12).min(self.screen_h);
        ThemeRect {
            x: self.screen_w.saturating_sub(w) as i32 / 2,
            y: self.screen_h.saturating_sub(h) as i32 / 2,
            w,
            h,
        }
    }

    /// Open the switcher, selecting the focused window in z-order (topmost
    /// first). `paint_frame` builds the title list; only the index is state.
    fn open_overlay(&mut self) {
        let len = self.workspaces[self.active_workspace].wins.len();
        let selected = match self.focus {
            Some(focus) => len.saturating_sub(1).saturating_sub(focus),
            None => 0,
        };
        self.dropdown = None;
        self.overlay = Some(Overlay { selected });
    }

    /// Row index at `py` in the open overlay, if it lands on an item.
    fn overlay_row_at(&self, rect: ThemeRect, py: i32) -> Option<usize> {
        let rel = py - (rect.y + 6);
        if rel < 0 {
            return None;
        }
        let row = (rel / overlay_row_height(self.theme) as i32) as usize;
        if row >= self.workspaces[self.active_workspace].wins.len().min(8) {
            return None;
        }
        let bottom = rect.y + 6 + (row as i32 + 1) * overlay_row_height(self.theme) as i32;
        if py < bottom {
            Some(row)
        } else {
            None
        }
    }

    /// Open a window of `kind`, or restore/raise/focus the existing one (on
    /// whichever desktop it lives, switching to it first).
    pub fn open(&mut self, kind: WinKind) -> Damage {
        // Search the active desktop first, then the others.
        let mut found = None;
        for (wi, ws) in self.workspaces.iter().enumerate() {
            if let Some(index) = ws.wins.iter().position(|w| w.kind == kind) {
                if wi == self.active_workspace {
                    found = Some((wi, index));
                    break;
                }
                if found.is_none() {
                    found = Some((wi, index));
                }
            }
        }
        if let Some((wi, index)) = found {
            let mut dmg = self.damage();
            if wi != self.active_workspace {
                self.switch_workspace_inner(wi);
                // The whole desktop changed: every pixel must be recommitted.
                dmg.set_full();
            }
            if self.workspaces[wi].wins[index].minimized {
                self.workspaces[wi].wins[index].minimized = false;
                dmg.set_full();
            }
            let (raised, _) = self.focus_and_raise(index);
            dmg.merge(raised);
            return dmg;
        }

        let ws = self.active_workspace;
        let (cw, ch) = open_content(kind);
        let (w, h) = frame_size(self.theme, cw, ch);
        let step = CASCADE_BASE + CASCADE_STEP * self.workspaces[ws].wins.len() as i32;
        let x = self.clamp_x(step, w);
        let y = self.clamp_y(step, h);
        self.workspaces[ws].wins.push(Win::new(x, y, w, h, kind));
        self.focus = Some(self.workspaces[ws].wins.len() - 1);
        self.record_event("desktop", format!("open {}", apps::meta(kind).title));

        let mut dmg = self.damage();
        dmg.set_full();
        dmg
    }

    /// Switch to virtual desktop `index`, hiding every other desktop's windows.
    /// The hidden windows stay in their own workspace list; damage is full.
    pub fn switch_workspace(&mut self, index: usize) -> Damage {
        let mut dmg = self.damage();
        if index >= DESKTOPS || index == self.active_workspace {
            return dmg;
        }
        // Cancel any captured app press (column drag) on the old desktop so
        // the app does not keep a stale drag when it is shown again.
        if let Some(button) = self.app_pointer_button.take() {
            let px = self.pointer_x;
            let py = self.pointer_y;
            self.deliver_to_focused(&mut dmg, |app, env, out| {
                app.pointer_release(px - env.content.x, py - env.content.y, button, env, out)
            });
        }
        self.switch_workspace_inner(index);
        dmg.set_full();
        dmg
    }

    fn switch_workspace_inner(&mut self, index: usize) {
        self.active_workspace = index;
        self.drag = None;
        self.overlay = None;
        self.overlay_alt = false;
        self.start_menu = false;
        self.start_menu_scroll = 0;
        self.context_menu = None;
        self.dropdown = None;
        self.menu_hover = None;
        self.app_pointer_button = None;
        // Focus the topmost visible window of the newly active desktop, if
        // any: a minimized top window must not take the keyboard.
        self.focus = top_visible(&self.workspaces[index]);
    }

    /// Raise `index` to the top and focus it. Returns the damage and its new
    /// index (it may move).
    fn focus_and_raise(&mut self, index: usize) -> (Damage, usize) {
        let ws = self.active_workspace;
        let mut dmg = self.damage();
        if index >= self.workspaces[ws].wins.len() {
            return (dmg, index);
        }
        let is_top = index + 1 == self.workspaces[ws].wins.len();
        if self.focus == Some(index) && is_top {
            return (dmg, index);
        }
        // The focus moved: the taskbar's active-entry highlight changes too.
        dmg.add(self.panel_rect());
        if let Some(old) = self.focus {
            if old != index {
                if let Some(win) = self.workspaces[ws].wins.get(old) {
                    if !win.minimized {
                        dmg.add(win.damage_rect(self.theme));
                    }
                }
            }
        }
        dmg.add(self.workspaces[ws].wins[index].damage_rect(self.theme));
        let new_index = if is_top {
            index
        } else {
            let win = self.workspaces[ws].wins.remove(index);
            self.workspaces[ws].wins.push(win);
            self.workspaces[ws].wins.len() - 1
        };
        self.focus = Some(new_index);
        (dmg, new_index)
    }

    fn window_at(&self, px: i32, py: i32) -> Option<usize> {
        let ws = self.active_workspace;
        self.workspaces[ws]
            .wins
            .iter()
            .enumerate()
            .rev()
            .find(|(_, w)| !w.minimized && point_in(w.frame(), px, py))
            .map(|(i, _)| i)
    }

    fn close(&mut self, index: usize, dmg: &mut Damage) {
        let ws = self.active_workspace;
        if index >= self.workspaces[ws].wins.len() {
            return;
        }
        let win = self.workspaces[ws].wins.remove(index);
        let title = win.title_str();
        dmg.add(win.damage_rect(self.theme));
        // The taskbar entry disappears and the following entries shift left.
        dmg.add(self.panel_rect());
        if self.focus == Some(index) {
            // Closing the focused window hands the focus to the topmost
            // remaining visible window, like a real desktop manager.
            self.focus = top_visible(&self.workspaces[ws]);
        } else if let Some(f) = self.focus {
            if f > index {
                self.focus = Some(f - 1);
            }
        }
        if self.context_menu.is_some() {
            self.context_menu = None;
            self.menu_hover = None;
        }
        self.dropdown = None;
        self.app_pointer_button = None;
        self.last_title_click = None;
        self.drag = None;
        self.record_event("desktop", format!("close {}", title));
    }

    /// Release any app pointer capture (column/scrollbar drag) so a window
    /// state change cannot leave a stale drag behind.
    fn cancel_app_capture(&mut self, dmg: &mut Damage) {
        if let Some(button) = self.app_pointer_button.take() {
            let px = self.pointer_x;
            let py = self.pointer_y;
            self.deliver_to_focused(dmg, |app, env, out| {
                app.pointer_release(px - env.content.x, py - env.content.y, button, env, out)
            });
        }
    }

    fn minimize(&mut self, index: usize, dmg: &mut Damage) {
        self.cancel_app_capture(dmg);
        let ws = self.active_workspace;
        if let Some(win) = self.workspaces[ws].wins.get_mut(index) {
            win.minimized = true;
        }
        if self.focus == Some(index) {
            // Focus falls to the topmost window still visible, not to nothing.
            self.focus = top_visible(&self.workspaces[ws]);
        }
        self.drag = None;
        self.dropdown = None;
        // The window vanished and whatever it covered (panel included) must
        // be fully repainted.
        dmg.set_full();
    }

    fn maximize(&mut self, index: usize, dmg: &mut Damage) {
        self.cancel_app_capture(dmg);
        let ws = self.active_workspace;
        if index >= self.workspaces[ws].wins.len() {
            return;
        }
        self.drag = None;
        self.dropdown = None;
        self.last_title_click = None;
        self.app_pointer_button = None;
        let old = self.workspaces[ws].wins[index].damage_rect(self.theme);
        {
            let win = &mut self.workspaces[ws].wins[index];
            if win.maximized {
                if let Some((x, y, w, h)) = win.restore.take() {
                    win.x = x;
                    win.y = y;
                    win.w = w;
                    win.h = h;
                }
                win.maximized = false;
            } else {
                win.restore = Some((win.x, win.y, win.w, win.h));
                win.x = 0;
                win.y = 0;
                win.w = self.screen_w;
                win.h = self.screen_h.saturating_sub(panel_h(self.theme));
                win.maximized = true;
            }
        }
        let new = self.workspaces[ws].wins[index].damage_rect(self.theme);
        dmg.add(old);
        dmg.add(new);
    }

    /// CDE system-button rect by index (0 = minimize, 1 = maximize,
    /// 2 = close), matching `cde::draw_window`'s layout.
    fn cde_button(&self, index: usize, which: i32) -> ThemeRect {
        let ws = self.active_workspace;
        let Some(win) = self.workspaces[ws].wins.get(index) else {
            return ThemeRect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            };
        };
        let (cx, cy, w, h) = cde::close_button_rect(win.x, win.y, win.w);
        let step = (cde::SYS_BTN + cde::SYS_GAP) as i32;
        ThemeRect {
            x: cx - (2 - which) * step,
            y: cy,
            w,
            h,
        }
    }

    /// Pointer shape (`CURSOR_SHAPE_*`) that should be shown at surface
    /// coordinates `(px, py)`.
    ///
    /// Priority: active window resize drag, then outer window resize
    /// edges/corner grip (topmost non-minimized window, non-maximized), then
    /// the focused app's own divider hit/drag, else the default arrow. Menus
    /// and popups always report the default shape.
    pub fn cursor_shape(&self, px: i32, py: i32) -> u32 {
        if let Some(drag) = self.drag {
            return match drag.kind {
                DragKind::Resize => resize::cursor_for_edges(drag.edges)
                    .map_or(CURSOR_SHAPE_DEFAULT, |c| c.shape_id() as u32),
                DragKind::Move => CURSOR_SHAPE_MOVE,
            };
        }
        if self.popup_open() {
            return CURSOR_SHAPE_DEFAULT;
        }
        let panel_y = self.screen_h.saturating_sub(panel_h(self.theme)) as i32;
        if py >= panel_y {
            return CURSOR_SHAPE_DEFAULT;
        }
        let ws = self.active_workspace;
        for win in self.workspaces[ws].wins.iter().rev() {
            if win.minimized {
                continue;
            }
            let frame = win.frame();
            if win.maximized {
                if point_in(frame, px, py) {
                    break;
                }
                continue;
            }
            let margin = resize_margin(self.theme);
            let mut edges = resize::hit_edges(frame, px, py, margin);
            if edges.empty() {
                let grip_size = resize_grip(self.theme).max(0) as u32;
                let grip = ThemeRect {
                    x: frame.x + frame.w as i32 - grip_size as i32,
                    y: frame.y + frame.h as i32 - grip_size as i32,
                    w: grip_size,
                    h: grip_size,
                };
                if point_in(grip, px, py) {
                    edges = ResizeEdges::SE;
                }
            }
            if !edges.empty() {
                return resize::cursor_for_edges(edges)
                    .map_or(CURSOR_SHAPE_DEFAULT, |c| c.shape_id() as u32);
            }
            if point_in(frame, px, py) {
                break;
            }
        }
        if let Some(shape) = self.focused_app_cursor(px, py) {
            return shape;
        }
        CURSOR_SHAPE_DEFAULT
    }

    /// Ask the focused app for its pointer shape. Hover queries are ignored
    /// when another window covers the focused window at `(px, py)`; while a
    /// button press is captured (column drag), the app is queried even when
    /// the pointer left its content.
    fn focused_app_cursor(&self, px: i32, py: i32) -> Option<u32> {
        let ws = self.active_workspace;
        let index = self.focus?;
        let win = self.workspaces[ws].wins.get(index)?;
        if win.minimized {
            return None;
        }
        let app = win.app.as_deref()?;
        let content = win.content(self.theme);
        let over = point_in(content, px, py) && self.window_at(px, py) == Some(index);
        if !over && self.app_pointer_button.is_none() {
            return None;
        }
        let env = AppEnv {
            now_ns: self.now_ns,
            content,
            output_w: self.screen_w,
            output_h: self.screen_h,
            config: &self.config,
            theme: self.theme,
            notifications: &self.notifications,
            events: &self.events,
            trash: &self.trash,
            shift: self.shift,
            ctrl: self.ctrl,
            alt: self.alt,
        };
        app.cursor_at(px - content.x, py - content.y, &env)
    }

    /// Handle a pointer button press at surface coordinates. `button` is 0
    /// (left), 1 (right) or 2 (middle); `now_ns` is the event timestamp used
    /// for double-click detection on desktop icons and title bars.
    ///
    /// Like Windows 95's menu capture, a click outside an open start or
    /// context menu only closes it: the click is consumed and not passed to
    /// what was under it.
    pub fn pointer_press(&mut self, px: i32, py: i32, button: u8, now_ns: u64) -> Damage {
        self.pointer_x = px;
        self.pointer_y = py;
        self.now_ns = now_ns;
        self.app_pointer_button = None;
        let mut dmg = self.damage();

        // The switcher overlay is above everything: a row activates its
        // window, a click outside closes it.
        if self.overlay.is_some() {
            let rect = self.overlay_rect();
            if point_in(rect, px, py) {
                if button == 0 {
                    if let Some(row) = self.overlay_row_at(rect, py) {
                        let ws = self.active_workspace;
                        let index = self.workspaces[ws].wins.len() - 1 - row;
                        self.overlay = None;
                        self.overlay_alt = false;
                        self.workspaces[ws].wins[index].minimized = false;
                        let (raised, _) = self.focus_and_raise(index);
                        dmg.merge(raised);
                        dmg.set_full();
                    }
                }
                return dmg;
            }
            self.overlay = None;
            self.overlay_alt = false;
            dmg.set_full();
            return dmg;
        }

        // The start menu (when open) sits above the panel: a click on an
        // enabled entry launches it, a click anywhere else closes the menu.
        if self.press_start_menu(px, py, button, &mut dmg) {
            return dmg;
        }

        // Context menu capture: an enabled item executes, anything else only
        // closes the menu and is swallowed.
        if self.press_context_menu(px, py, &mut dmg) {
            return dmg;
        }

        // Dropdown menu capture: its click is consumed before the panel or
        // any window sees it.
        if self.press_dropdown(px, py, button, &mut dmg) {
            return dmg;
        }

        // The panel/taskbar is above every window and never occluded.
        let panel_y = self.screen_h.saturating_sub(panel_h(self.theme)) as i32;
        if py >= panel_y {
            if button != 0 {
                return dmg;
            }
            let screen = ThemeRect {
                x: 0,
                y: 0,
                w: self.screen_w,
                h: self.screen_h,
            };
            let panel = Rect {
                x: 0,
                y: panel_y,
                w: self.screen_w,
                h: panel_h(self.theme),
            };

            if point_in(self.logoff_rect(), px, py) {
                self.request_logout(&mut dmg);
                return dmg;
            }

            if let Some(launcher) = panel_launcher_rect(self.theme, screen) {
                if point_in(launcher, px, py) {
                    if self.theme == ThemeKind::Win95 {
                        // Start button: toggle the start menu.
                        if self.start_menu {
                            let closed = self.close_start_menu();
                            dmg.merge(closed);
                            dmg.set_full();
                        } else {
                            self.start_menu = true;
                            self.menu_hover = None;
                            self.start_menu_scroll = 0;
                            if let Some((menu, _, _)) = self.start_menu_layout() {
                                dmg.add(self.start_menu_damage_rect(menu));
                            }
                        }
                        return dmg;
                    }
                    let mut opened = self.open(WinKind::Terminal);
                    opened.add(panel);
                    return opened;
                }
            }

            // Win95: the four virtual-desktop buttons switch desktops.
            if self.theme == ThemeKind::Win95 {
                for i in 0..DESKTOPS {
                    if let Some(button_rect) = win95::desktop_button_rect(screen, i) {
                        if point_in(button_rect, px, py) {
                            return self.switch_workspace(i);
                        }
                    }
                }
            }

            if self.theme == ThemeKind::Cde {
                if let Some(icon) = cde::front_panel_icon_at(self.screen_h, px, py) {
                    return self.open(kind_for_icon(icon.name));
                }
            }

            let ws = self.active_workspace;
            let count = panel_entry_count(self.workspaces[ws].wins.len());
            for index in 0..count {
                let Some(entry) = panel_entry_rect(self.theme, screen, count, index) else {
                    continue;
                };
                if !point_in(entry, px, py) {
                    continue;
                }
                if self.workspaces[ws].wins[index].minimized {
                    self.workspaces[ws].wins[index].minimized = false;
                    dmg.set_full();
                    let (raised, _) = self.focus_and_raise(index);
                    dmg.merge(raised);
                } else if self.focus == Some(index) {
                    self.minimize(index, &mut dmg);
                } else {
                    let (raised, _) = self.focus_and_raise(index);
                    dmg.merge(raised);
                    // The active-entry highlight moved: repaint the panel too.
                    dmg.add(panel);
                }
                return dmg;
            }
            // Empty area of the panel (not launcher, not an entry): open the
            // window switcher.
            self.open_overlay();
            dmg.set_full();
            return dmg;
        }

        let Some(index) = self.window_at(px, py) else {
            if self.theme == ThemeKind::Cde && button == 0 {
                if let Some(icon) = cde::desktop_icon_at(px, py) {
                    return self.open(kind_for_icon(icon.name));
                }
            }
            // Win95: desktop icons single click selects, double click
            // launches; right click on empty desktop opens the shell menu.
            if self.theme == ThemeKind::Win95 && self.config.show_desktop_icons {
                if let Some(icon) = win95::desktop_icon_at(px, py, self.screen_h) {
                    if button == 0 {
                        let is_double = self.selected_icon == Some(icon)
                            && now_ns.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS;
                        if is_double {
                            self.last_click_ns = 0;
                            if let Some(kind) = desktop_icon_kind(icon) {
                                return self.open(kind);
                            }
                        }
                        self.select_desktop_icon(icon, now_ns, &mut dmg);
                        return dmg;
                    }
                    if button == 1 {
                        self.select_desktop_icon(icon, 0, &mut dmg);
                        return dmg;
                    }
                }
            }
            if button == 1 {
                self.clear_desktop_selection(&mut dmg);
                self.open_context_menu(ContextKind::Desktop, &DESKTOP_MENU, px, py, &mut dmg);
                return dmg;
            }
            self.clear_desktop_selection(&mut dmg);
            return dmg;
        };

        let (raised, index) = self.focus_and_raise(index);
        dmg.merge(raised);

        let ws = self.active_workspace;
        let (frame, content, grip, has_app, kind, maximized) = {
            let Some(win) = self.workspaces[ws].wins.get(index) else {
                return dmg;
            };
            let frame = win.frame();
            let content = win.content(self.theme);
            let grip_size = resize_grip(self.theme).max(0) as u32;
            let grip = ThemeRect {
                x: frame.x + frame.w as i32 - grip_size as i32,
                y: frame.y + frame.h as i32 - grip_size as i32,
                w: grip_size,
                h: grip_size,
            };
            (
                frame,
                content,
                grip,
                win.app.is_some(),
                win.kind,
                win.maximized,
            )
        };
        let title_hit = self.titlebar_hit(frame, px, py);
        let last_title = self.last_title_click.take();

        if button == 0 {
            match self.theme {
                ThemeKind::Serenity => {
                    let m = metrics(self.theme);
                    if serenity::hit_button(frame, m, serenity::ButtonKind::Close, px, py) {
                        self.close(index, &mut dmg);
                        return dmg;
                    } else if serenity::hit_button(frame, m, serenity::ButtonKind::Maximize, px, py)
                    {
                        self.maximize(index, &mut dmg);
                        return dmg;
                    } else if serenity::hit_button(frame, m, serenity::ButtonKind::Minimize, px, py)
                    {
                        self.minimize(index, &mut dmg);
                        return dmg;
                    }
                }
                ThemeKind::Cde => {
                    if point_in(self.cde_button(index, 2), px, py) {
                        self.close(index, &mut dmg);
                        return dmg;
                    } else if point_in(self.cde_button(index, 1), px, py) {
                        self.maximize(index, &mut dmg);
                        return dmg;
                    } else if point_in(self.cde_button(index, 0), px, py) {
                        self.minimize(index, &mut dmg);
                        return dmg;
                    }
                }
                ThemeKind::Win95 => {
                    if win95::hit_button(frame, serenity::ButtonKind::Close, px, py) {
                        self.close(index, &mut dmg);
                        return dmg;
                    } else if win95::hit_button(frame, serenity::ButtonKind::Maximize, px, py) {
                        self.maximize(index, &mut dmg);
                        return dmg;
                    } else if win95::hit_button(frame, serenity::ButtonKind::Minimize, px, py) {
                        self.minimize(index, &mut dmg);
                        return dmg;
                    }
                }
            }
        }

        if button == 1 {
            if title_hit {
                let maximized = self.workspaces[ws]
                    .wins
                    .get(index)
                    .is_some_and(|w| w.maximized);
                let items: &'static [MenuItem] = if maximized {
                    &WINDOW_MENU_MAX
                } else {
                    &WINDOW_MENU
                };
                self.open_context_menu(ContextKind::WindowTitle(index), items, px, py, &mut dmg);
                return dmg;
            }
            if point_in(content, px, py) {
                self.deliver_to_app(index, &mut dmg, |app, env, out| {
                    app.pointer_press(px - env.content.x, py - env.content.y, 1, env, out)
                });
                return dmg;
            }
            return dmg;
        }

        if button == 0 {
            let menus = apps::meta(kind).menus;
            if let Some(menu_idx) = theme_menubar_label_at(self.theme, frame, menus, px, py) {
                self.open_dropdown(index, menu_idx, &mut dmg);
                return dmg;
            }
            if !maximized {
                let margin = resize_margin(self.theme);
                let mut edges = resize::hit_edges(frame, px, py, margin);
                if edges.empty() && point_in(grip, px, py) {
                    edges = ResizeEdges::SE;
                }
                if !edges.empty() {
                    self.start_resize(index, px, py, edges);
                    return dmg;
                }
            }
            if title_hit {
                let is_double = last_title.is_some_and(|(last_index, last_ns)| {
                    last_index == index && now_ns.saturating_sub(last_ns) <= DOUBLE_CLICK_NS
                });
                if is_double {
                    self.maximize(index, &mut dmg);
                } else {
                    self.last_title_click = Some((index, now_ns));
                    self.start_drag(index, px, py, DragKind::Move);
                }
                return dmg;
            }
        }

        if point_in(content, px, py) {
            if has_app {
                self.app_pointer_button = Some(button);
            }
            self.deliver_to_app(index, &mut dmg, |app, env, out| {
                app.pointer_press(px - env.content.x, py - env.content.y, button, env, out)
            });
        }
        dmg
    }

    /// True when `(px, py)` is inside the title bar region of `frame`.
    fn titlebar_hit(&self, frame: ThemeRect, px: i32, py: i32) -> bool {
        match self.theme {
            ThemeKind::Serenity => {
                point_in(serenity::titlebar_rect(frame, metrics(self.theme)), px, py)
            }
            ThemeKind::Cde => {
                point_in(serenity::titlebar_rect(frame, metrics(self.theme)), px, py)
                    || (px >= frame.x + cde::BORDER as i32
                        && px < frame.x + frame.w as i32 - cde::BORDER as i32
                        && py >= frame.y + cde::BORDER as i32
                        && py < frame.y + cde::BORDER as i32 + cde::TITLE_H as i32)
            }
            ThemeKind::Win95 => point_in(win95::titlebar_rect(frame), px, py),
        }
    }

    /// Select desktop icon `icon`, clearing any window focus.
    fn select_desktop_icon(&mut self, icon: usize, now_ns: u64, dmg: &mut Damage) {
        if let Some(old) = self.focus.take() {
            let ws = self.active_workspace;
            if let Some(win) = self.workspaces[ws].wins.get(old) {
                dmg.add(win.damage_rect(self.theme));
            }
            dmg.add(self.panel_rect());
        }
        let old = self.selected_icon.replace(icon);
        self.last_click_ns = now_ns;
        if let Some(o) = old {
            dmg.add(self.icon_damage_rect(o));
        }
        dmg.add(self.icon_damage_rect(icon));
    }

    /// Clear desktop icon selection and window focus.
    fn clear_desktop_selection(&mut self, dmg: &mut Damage) {
        if let Some(old) = self.selected_icon.take() {
            dmg.add(self.icon_damage_rect(old));
        }
        if let Some(old) = self.focus.take() {
            let ws = self.active_workspace;
            if let Some(win) = self.workspaces[ws].wins.get(old) {
                dmg.add(win.damage_rect(self.theme));
            }
            dmg.add(self.panel_rect());
        }
    }

    /// Handle a click while the start menu is open. Returns `true` when the
    /// click was consumed by the menu (launch, close, or a click on a
    /// separator/disabled row).
    fn press_start_menu(&mut self, px: i32, py: i32, button: u8, dmg: &mut Damage) -> bool {
        if !self.start_menu {
            return false;
        }
        let Some((menu, slice, offset)) = self.start_menu_layout() else {
            let closed = self.close_start_menu();
            dmg.merge(closed);
            return true;
        };
        if point_in(menu, px, py) {
            if button == 0 {
                if let Some(local) = win95::start_menu_item_at(menu, slice, px, py) {
                    self.activate_start_menu_item(offset + local, dmg);
                }
            }
            // Banner / separator / disabled row: swallow the click.
            return true;
        }
        // Click outside the menu closes it (and is swallowed).
        let closed = self.close_start_menu();
        dmg.merge(closed);
        true
    }

    /// Handle a click while the context menu is open.
    fn press_context_menu(&mut self, px: i32, py: i32, dmg: &mut Damage) -> bool {
        let Some(menu) = self.context_menu else {
            return false;
        };
        let Some(rect) = self.context_menu_rect(menu) else {
            self.context_menu = None;
            self.menu_hover = None;
            dmg.set_full();
            return true;
        };
        if point_in(rect, px, py) {
            if let Some(item) = win95::menu_item_at(rect, menu.items, px, py) {
                if let Some(entry) = menu.items.get(item) {
                    let label = entry.label;
                    self.context_menu = None;
                    self.menu_hover = None;
                    dmg.set_full();
                    self.run_context_action(menu.kind, label, dmg);
                }
            }
            return true;
        }
        self.context_menu = None;
        self.menu_hover = None;
        dmg.set_full();
        true
    }

    /// Execute one enabled context-menu item.
    fn run_context_action(&mut self, kind: ContextKind, label: &str, dmg: &mut Damage) {
        match kind {
            ContextKind::Desktop => match label {
                "Open Files" => {
                    let opened = self.open(WinKind::Files);
                    dmg.merge(opened);
                }
                "Open Settings" => {
                    let opened = self.open(WinKind::Settings);
                    dmg.merge(opened);
                }
                "Screen Resolution" => {
                    let opened = self.open(WinKind::Resolution);
                    dmg.merge(opened);
                }
                "Open Terminal" => {
                    let opened = self.open(WinKind::Terminal);
                    dmg.merge(opened);
                }
                "Cascade Windows" => self.cascade_windows(dmg),
                "Minimize All" => self.minimize_all(dmg),
                "Toggle Desktop Icons" => {
                    self.config.show_desktop_icons = !self.config.show_desktop_icons;
                    if !self.config.show_desktop_icons {
                        self.selected_icon = None;
                    }
                    let state = if self.config.show_desktop_icons {
                        "on"
                    } else {
                        "off"
                    };
                    self.record_event("config", format!("desktop icons {}", state));
                    dmg.set_full();
                }
                "Refresh" => {
                    self.record_event("shell", String::from("desktop refresh"));
                    dmg.set_full();
                }
                "Log Off..." => self.request_logout(dmg),
                _ => dmg.set_full(),
            },
            ContextKind::WindowTitle(index) => {
                if label == "Log Off..." {
                    self.request_logout(dmg);
                    return;
                }
                if index >= self.workspaces[self.active_workspace].wins.len() {
                    dmg.set_full();
                    return;
                }
                match label {
                    "Restore" => self.maximize(index, dmg),
                    "Minimize" => self.minimize(index, dmg),
                    "Maximize" => {
                        let maximized = self.workspaces[self.active_workspace]
                            .wins
                            .get(index)
                            .is_some_and(|w| w.maximized);
                        if !maximized {
                            self.maximize(index, dmg);
                        }
                    }
                    "Close" => self.close(index, dmg),
                    _ => {}
                }
                dmg.set_full();
            }
        }
    }

    /// Tile every visible window in the active desktop in a cascade.
    fn cascade_windows(&mut self, dmg: &mut Damage) {
        let screen_w = self.screen_w;
        let max_h = self.screen_h.saturating_sub(panel_h(self.theme));
        let ws = self.active_workspace;
        for (i, win) in self.workspaces[ws].wins.iter_mut().enumerate() {
            if win.minimized {
                continue;
            }
            let (cw, ch) = open_content(win.kind);
            let (fw, fh) = frame_size(self.theme, cw, ch);
            let w = fw.min(screen_w).max(1);
            let h = fh.min(max_h).max(1);
            let step = CASCADE_BASE + CASCADE_STEP * i as i32;
            let max_x = screen_w.saturating_sub(w) as i32;
            let max_y = max_h.saturating_sub(h) as i32;
            win.x = step.clamp(0, max_x.max(0));
            win.y = step.clamp(0, max_y.max(0));
            win.w = w;
            win.h = h;
            win.maximized = false;
            win.restore = None;
        }
        dmg.set_full();
    }

    /// Minimize every window of the active desktop.
    fn minimize_all(&mut self, dmg: &mut Damage) {
        let ws = self.active_workspace;
        for win in self.workspaces[ws].wins.iter_mut() {
            win.minimized = true;
        }
        self.focus = None;
        self.drag = None;
        self.dropdown = None;
        self.overlay = None;
        self.overlay_alt = false;
        self.last_title_click = None;
        self.app_pointer_button = None;
        dmg.set_full();
    }

    fn start_drag(&mut self, index: usize, px: i32, py: i32, kind: DragKind) {
        let ws = self.active_workspace;
        let Some(win) = self.workspaces[ws].wins.get(index) else {
            return;
        };
        let (off_x, off_y) = (px - win.x, py - win.y);
        self.drag = Some(Drag {
            index,
            off_x,
            off_y,
            kind,
            edges: ResizeEdges::NONE,
            start_frame: win.frame(),
            start_px: px,
            start_py: py,
        });
    }

    fn start_resize(&mut self, index: usize, px: i32, py: i32, edges: ResizeEdges) {
        let ws = self.active_workspace;
        let Some(win) = self.workspaces[ws].wins.get(index) else {
            return;
        };
        self.dropdown = None;
        self.last_title_click = None;
        self.drag = Some(Drag {
            index,
            off_x: 0,
            off_y: 0,
            kind: DragKind::Resize,
            edges,
            start_frame: win.frame(),
            start_px: px,
            start_py: py,
        });
    }

    /// Absolute pointer motion: move or resize the active drag, update menu
    /// hover highlights, and forward hover motion to the focused app.
    pub fn pointer_motion(&mut self, px: i32, py: i32) -> Damage {
        self.pointer_x = px;
        self.pointer_y = py;
        let mut dmg = self.damage();

        // Start-menu / context-menu hover highlight.
        if self.start_menu {
            let new_hover = self.start_menu_layout().and_then(|(menu, slice, offset)| {
                win95::start_menu_item_at(menu, slice, px, py).map(|local| offset + local)
            });
            if new_hover != self.menu_hover {
                self.menu_hover = new_hover;
                if let Some((menu, _, _)) = self.start_menu_layout() {
                    dmg.add(self.start_menu_damage_rect(menu));
                }
            }
        } else if let Some(menu) = self.context_menu {
            let new_hover = self
                .context_menu_rect(menu)
                .and_then(|rect| lucarne_theme::menu_item_at(rect, menu.items, px, py));
            if new_hover != self.menu_hover {
                self.menu_hover = new_hover;
                dmg.set_full();
            }
        } else if let Some(dd) = self.dropdown {
            if let Some(d) = self.dropdown.as_mut() {
                d.keyboard = false;
            }
            if let Some(label_idx) = self.menubar_label_for_window(dd.win, px, py) {
                if label_idx != dd.menu {
                    self.open_dropdown(dd.win, label_idx, &mut dmg);
                } else if dd.hover.is_some() {
                    if let Some(d) = self.dropdown.as_mut() {
                        d.hover = None;
                    }
                    dmg.set_full();
                }
            } else {
                let new_hover = dd
                    .rect
                    .and_then(|rect| lucarne_theme::menu_item_at(rect, dd.items, px, py));
                if new_hover != dd.hover {
                    if let Some(d) = self.dropdown.as_mut() {
                        d.hover = new_hover;
                    }
                    dmg.set_full();
                }
            }
        }

        if let Some(drag) = self.drag {
            let ws = self.active_workspace;
            if drag.index >= self.workspaces[ws].wins.len() {
                self.drag = None;
                return dmg;
            }
            let old = self.workspaces[ws].wins[drag.index].damage_rect(self.theme);
            match drag.kind {
                DragKind::Move => {
                    let x = self.clamp_x(px - drag.off_x, self.workspaces[ws].wins[drag.index].w);
                    let y = self.clamp_y(py - drag.off_y, self.workspaces[ws].wins[drag.index].h);
                    let win = &mut self.workspaces[ws].wins[drag.index];
                    if win.x == x && win.y == y {
                        return dmg;
                    }
                    win.x = x;
                    win.y = y;
                }
                DragKind::Resize => {
                    if self.workspaces[ws].wins[drag.index].maximized {
                        return dmg;
                    }
                    let kind = self.workspaces[ws].wins[drag.index].kind;
                    let (min_w, min_h) = min_frame(self.theme, kind);
                    let bounds = ThemeRect {
                        x: 0,
                        y: 0,
                        w: self.screen_w,
                        h: self.screen_h.saturating_sub(panel_h(self.theme)),
                    };
                    let dx = px.saturating_sub(drag.start_px);
                    let dy = py.saturating_sub(drag.start_py);
                    let res = resize::apply_resize(
                        drag.start_frame,
                        drag.edges,
                        dx,
                        dy,
                        min_w,
                        min_h,
                        bounds,
                    );
                    let win = &mut self.workspaces[ws].wins[drag.index];
                    if win.x == res.x && win.y == res.y && win.w == res.w && win.h == res.h {
                        return dmg;
                    }
                    win.x = res.x;
                    win.y = res.y;
                    win.w = res.w;
                    win.h = res.h;
                }
            }
            let new = self.workspaces[ws].wins[drag.index].damage_rect(self.theme);
            dmg.add(old);
            dmg.add(new);
            return dmg;
        }

        // Hover motion to the focused app while no popup is capturing the
        // pointer. Delivered even outside the content so hover highlights
        // clear and a captured drag (e.g. a column divider) follows the
        // pointer until release; apps bounds-check their own coordinates.
        if !self.popup_open() {
            if let Some(index) = self.focused_app_index() {
                self.deliver_to_app(index, &mut dmg, |app, env, out| {
                    app.pointer_motion(px - env.content.x, py - env.content.y, env, out)
                });
            }
        }
        dmg
    }

    /// End any drag/resize or app button capture on button release.
    pub fn pointer_release(&mut self) -> Damage {
        let mut dmg = self.damage();
        let had_drag = self.drag.take().is_some();
        let button = self.app_pointer_button.take();
        if !had_drag {
            if let Some(button) = button {
                let px = self.pointer_x;
                let py = self.pointer_y;
                self.deliver_to_focused(&mut dmg, |app, env, out| {
                    app.pointer_release(px - env.content.x, py - env.content.y, button, env, out)
                });
            }
        }
        dmg
    }

    /// Mouse-wheel axis event routed to the focused app when the pointer is
    /// inside its content and no popup captures the pointer.
    pub fn pointer_axis(&mut self, px: i32, py: i32, delta: i32) -> Damage {
        self.pointer_x = px;
        self.pointer_y = py;
        let mut dmg = self.damage();
        if delta == 0 {
            return dmg;
        }
        if self.start_menu {
            let entries = &START_MENU_ENTRIES;
            let max_scroll = win95::start_menu_max_scroll(entries, self.start_menu_max_height());
            let current = self.start_menu_scroll.min(max_scroll);
            let step = if delta > 0 { -3 } else { 3 };
            let next = (current as i32 + step).clamp(0, max_scroll as i32) as usize;
            if next == current {
                return dmg;
            }
            let old = self.start_menu_layout().map(|(menu, _, _)| menu);
            self.start_menu_scroll = next;
            self.menu_hover = None;
            if let Some(menu) = old {
                dmg.add(self.start_menu_damage_rect(menu));
            }
            if let Some((menu, _, _)) = self.start_menu_layout() {
                dmg.add(self.start_menu_damage_rect(menu));
            }
            return dmg;
        }
        if self.popup_open() {
            return dmg;
        }
        if let Some(index) = self.focused_app_index() {
            let content = self.workspaces[self.active_workspace]
                .wins
                .get(index)
                .map(|w| w.content(self.theme));
            if let Some(content) = content {
                if point_in(content, px, py) {
                    self.deliver_to_app(index, &mut dmg, |app, env, out| {
                        app.pointer_axis(px - env.content.x, py - env.content.y, delta, env, out)
                    });
                }
            }
        }
        dmg
    }

    /// Deliver a key event after global shortcuts have been handled.
    pub fn key_event(&mut self, code: u16, pressed: bool) -> Damage {
        match code {
            0x2A | 0x36 => self.shift = pressed,
            0x1D | 0x11D => self.ctrl = pressed,
            0x38 => self.alt = pressed,
            // 0x138 (AltGr, E0 38) is deliberately not treated as Alt.
            _ => {}
        }
        let mut dmg = self.damage();
        let key = crate::apps::KeyEvent {
            code,
            pressed,
            shift: self.shift,
            ctrl: self.ctrl,
            alt: self.alt,
        };

        // Ctrl+Alt+L logs off from any interface.
        if code == 0x26 && pressed && self.ctrl && self.alt {
            self.request_logout(&mut dmg);
            return dmg;
        }

        // Ctrl+Esc toggles the Start menu.
        if code == 0x01 && pressed && self.ctrl {
            if self.start_menu {
                let closed = self.close_start_menu();
                dmg.merge(closed);
                dmg.set_full();
            } else {
                self.context_menu = None;
                self.dropdown = None;
                self.menu_hover = None;
                self.start_menu_scroll = 0;
                self.start_menu = true;
                dmg.set_full();
            }
            return dmg;
        }

        // Alt+Tab cycles the window switcher; repeated Tab advances.
        if code == 0x0F && pressed && (self.alt || self.overlay.is_some()) {
            if self.alt {
                self.overlay_alt = true;
            }
            self.cycle_overlay(&mut dmg);
            return dmg;
        }

        // Releasing Alt activates the Alt+Tab selection.
        if code == 0x38 && !pressed && self.overlay.is_some() && self.overlay_alt {
            self.overlay_alt = false;
            self.activate_overlay(&mut dmg);
            return dmg;
        }

        // Escape closes context menu, dropdown, start menu, overlay, else
        // routes to the app.
        if code == 0x01 && pressed {
            if self.close_context_menu(&mut dmg) {
                return dmg;
            }
            if self.close_dropdown(&mut dmg) {
                return dmg;
            }
            if self.start_menu {
                return self.close_start_menu();
            }
            if self.overlay.is_some() {
                self.overlay = None;
                self.overlay_alt = false;
                dmg.set_full();
                return dmg;
            }
        }

        // F10 opens the focused window's first menubar menu (or closes an
        // open dropdown).
        if code == 0x44 && pressed {
            if self.close_dropdown(&mut dmg) {
                return dmg;
            }
            if self.theme != ThemeKind::Cde {
                if let Some(index) = self.focus {
                    let ws = self.active_workspace;
                    let eligible = self.workspaces[ws]
                        .wins
                        .get(index)
                        .is_some_and(|w| !w.minimized && !apps::meta(w.kind).menus.is_empty());
                    if eligible {
                        self.open_dropdown(index, 0, &mut dmg);
                        return dmg;
                    }
                }
            }
            return dmg;
        }

        // Dropdown keyboard navigation (hover/activate/switch top-level).
        if self.dropdown.is_some() && pressed {
            if self.dropdown_key(code, &mut dmg) {
                return dmg;
            }
        }

        // Start-menu keyboard navigation (scroll/hover, Enter activates).
        if self.start_menu && pressed {
            match code {
                0x148 | 0x150 | 0x149 | 0x151 | 0x147 | 0x14F | 0x1C => {
                    self.start_menu_key(code, &mut dmg);
                    return dmg;
                }
                _ => {}
            }
        }

        // F1 opens Help.
        if code == 0x3B && pressed {
            self.start_menu = false;
            self.start_menu_scroll = 0;
            self.context_menu = None;
            self.dropdown = None;
            self.menu_hover = None;
            self.overlay = None;
            self.overlay_alt = false;
            let opened = self.open(WinKind::Help);
            dmg.merge(opened);
            return dmg;
        }

        if self.popup_open() {
            return dmg;
        }
        if self.focused_app_index().is_some() {
            self.deliver_to_focused(&mut dmg, |app, env, out| app.key(key, env, out));
        }
        dmg
    }

    /// Deliver decoded text (including control bytes) to the focused app.
    pub fn text_input(&mut self, text: &str) -> Damage {
        let mut dmg = self.damage();
        if self.popup_open() {
            return dmg;
        }
        if self.focused_app_index().is_some() {
            self.deliver_to_focused(&mut dmg, |app, env, out| app.text(text, env, out));
        }
        dmg
    }

    /// Periodic tick: expire the toast and tick the focused app.
    /// Take an output-mode request emitted by an app, if any.
    pub fn take_output_request(&mut self) -> Option<(u32, u32)> {
        self.output_request.take()
    }

    /// Feed the result of an output-mode request back to the Resolution app.
    pub fn output_mode_result(&mut self, width: u32, height: u32, result: Result<(), u32>) -> Damage {
        let mut dmg = self.damage();
        let ws = self.active_workspace;
        if let Some(index) = self.workspaces[ws]
            .wins
            .iter()
            .position(|win| win.kind == WinKind::Resolution)
        {
            self.deliver_to_app(index, &mut dmg, |app, _env, _out| {
                app.output_mode_result(width, height, result)
            });
        }
        dmg.set_full();
        dmg
    }

    /// Fit the desktop, windows and work area to a new screen size.
    pub fn resize(&mut self, screen_w: u32, screen_h: u32) -> Damage {
        let mut scratch = self.damage();
        self.cancel_app_capture(&mut scratch);
        self.screen_w = screen_w.max(1);
        self.screen_h = screen_h.max(1);
        self.drag = None;
        self.overlay = None;
        self.overlay_alt = false;
        self.start_menu = false;
        self.menu_hover = None;
        self.start_menu_scroll = 0;
        self.context_menu = None;
        self.dropdown = None;
        self.last_title_click = None;
        self.app_pointer_button = None;
        self.pointer_x = self.pointer_x.clamp(0, (self.screen_w - 1) as i32);
        self.pointer_y = self.pointer_y.clamp(0, (self.screen_h - 1) as i32);
        if let Some(index) = self.selected_icon {
            if !win95::desktop_icon_visible(index, self.screen_h) {
                self.selected_icon = None;
            }
        }
        let work_w = self.screen_w;
        let work_h = self.screen_h.saturating_sub(panel_h(self.theme)).max(1);
        let theme = self.theme;
        for workspace in self.workspaces.iter_mut() {
            for win in workspace.wins.iter_mut() {
                let (min_w, min_h) = min_frame(theme, win.kind);
                let fit = |x: i32, y: i32, w: u32, h: u32| {
                    let w = w.min(work_w).max(min_w.min(work_w)).max(1);
                    let h = h.min(work_h).max(min_h.min(work_h)).max(1);
                    let x = x.clamp(0, work_w.saturating_sub(w) as i32);
                    let y = y.clamp(0, work_h.saturating_sub(h) as i32);
                    (x, y, w, h)
                };
                if win.maximized {
                    win.x = 0;
                    win.y = 0;
                    win.w = work_w;
                    win.h = work_h;
                    if let Some(restore) = win.restore {
                        win.restore = Some(fit(restore.0, restore.1, restore.2, restore.3));
                    }
                } else {
                    let (x, y, w, h) = fit(win.x, win.y, win.w, win.h);
                    win.x = x;
                    win.y = y;
                    win.w = w;
                    win.h = h;
                    if let Some(restore) = win.restore {
                        win.restore = Some(fit(restore.0, restore.1, restore.2, restore.3));
                    }
                }
            }
        }
        let mut dmg = self.damage();
        dmg.set_full();
        dmg
    }

    pub fn tick(&mut self, now_ns: u64) -> Damage {
        self.now_ns = now_ns;
        let mut dmg = self.damage();
        let expired = self
            .toast
            .as_ref()
            .is_some_and(|(_, since)| now_ns.saturating_sub(*since) >= TOAST_NS);
        if expired {
            self.toast = None;
            dmg.set_full();
        }
        if self.focused_app_index().is_some() {
            self.deliver_to_focused(&mut dmg, |app, env, out| app.tick(env, out));
        }
        dmg
    }

    /// Cycle the switcher overlay selection among the visible rows.
    fn cycle_overlay(&mut self, dmg: &mut Damage) {
        let ws = self.active_workspace;
        let rows = self.workspaces[ws].wins.len().min(8);
        if rows == 0 {
            return;
        }
        if self.overlay.is_none() {
            self.open_overlay();
        }
        if let Some(overlay) = self.overlay.as_mut() {
            overlay.selected = (overlay.selected + 1) % rows;
        }
        dmg.set_full();
    }

    /// Activate the window selected in the switcher overlay.
    fn activate_overlay(&mut self, dmg: &mut Damage) {
        let Some(overlay) = self.overlay.take() else {
            return;
        };
        let ws = self.active_workspace;
        let len = self.workspaces[ws].wins.len();
        if len == 0 {
            dmg.set_full();
            return;
        }
        let row = overlay.selected.min(len - 1);
        let index = len - 1 - row;
        self.workspaces[ws].wins[index].minimized = false;
        let (raised, _) = self.focus_and_raise(index);
        dmg.merge(raised);
        dmg.set_full();
        self.drag = None;
    }

    /// Index of the focused app window, when it owns an app state.
    fn focused_app_index(&self) -> Option<usize> {
        let ws = self.active_workspace;
        let index = self.focus?;
        let win = self.workspaces[ws].wins.get(index)?;
        if win.app.is_some() && !win.minimized {
            Some(index)
        } else {
            None
        }
    }

    /// Take the app of window `index`, call `f` with the shell environment,
    /// restore the app, add content damage when `f` reports a change, then
    /// apply any shell actions it emitted.
    fn deliver_to_app<F>(&mut self, index: usize, dmg: &mut Damage, f: F) -> bool
    where
        F: FnOnce(&mut dyn App, &AppEnv<'_>, &mut Vec<AppAction>) -> bool,
    {
        let ws = self.active_workspace;
        let Some(content) = self.workspaces[ws]
            .wins
            .get(index)
            .map(|w| w.content(self.theme))
        else {
            return false;
        };
        let Some(mut app) = self.workspaces[ws].wins[index].app.take() else {
            return false;
        };
        let mut actions = Vec::new();
        let changed = {
            let env = AppEnv {
                now_ns: self.now_ns,
                content,
                output_w: self.screen_w,
                output_h: self.screen_h,
                config: &self.config,
                theme: self.theme,
                notifications: &self.notifications,
                events: &self.events,
                trash: &self.trash,
                shift: self.shift,
                ctrl: self.ctrl,
                alt: self.alt,
            };
            f(app.as_mut(), &env, &mut actions)
        };
        if let Some(win) = self.workspaces[ws].wins.get_mut(index) {
            win.app = Some(app);
        }
        if changed {
            dmg.add(vrect(content));
        }
        self.apply_actions(actions, dmg);
        changed
    }

    /// Deliver an event to the focused app window, if any.
    fn deliver_to_focused<F>(&mut self, dmg: &mut Damage, f: F) -> bool
    where
        F: FnOnce(&mut dyn App, &AppEnv<'_>, &mut Vec<AppAction>) -> bool,
    {
        match self.focused_app_index() {
            Some(index) => self.deliver_to_app(index, dmg, f),
            None => false,
        }
    }

    /// Apply shell actions emitted by an app, in order.
    fn apply_actions(&mut self, actions: Vec<AppAction>, dmg: &mut Damage) {
        for action in actions {
            match action {
                AppAction::OpenApp(kind) => {
                    let opened = self.open(kind);
                    dmg.merge(opened);
                }
                AppAction::OpenFile(path) => self.open_file(&path, dmg),
                AppAction::Close => {
                    if let Some(index) = self.focus {
                        self.close(index, dmg);
                    }
                }
                AppAction::Notify { title, body } => {
                    self.notify(title, body);
                    dmg.set_full();
                }
                AppAction::SetConfig(change) => {
                    match change {
                        ConfigChange::ToggleDesktopIcons => {
                            self.config.show_desktop_icons = !self.config.show_desktop_icons;
                            if !self.config.show_desktop_icons {
                                self.selected_icon = None;
                            }
                            let state = if self.config.show_desktop_icons {
                                "on"
                            } else {
                                "off"
                            };
                            self.record_event("config", format!("desktop icons {}", state));
                        }
                        ConfigChange::ToggleClock24h => {
                            self.config.clock_24h = !self.config.clock_24h;
                            let state = if self.config.clock_24h { "on" } else { "off" };
                            self.record_event("config", format!("24-hour clock {}", state));
                        }
                        ConfigChange::ToggleToasts => {
                            self.config.toasts = !self.config.toasts;
                            if !self.config.toasts {
                                self.toast = None;
                            }
                            let state = if self.config.toasts { "on" } else { "off" };
                            self.record_event("config", format!("toasts {}", state));
                        }
                        ConfigChange::SetTheme(theme) => {
                            if self.theme != theme {
                                if let Some(button) = self.app_pointer_button.take() {
                                    let px = self.pointer_x;
                                    let py = self.pointer_y;
                                    self.deliver_to_focused(dmg, |app, env, out| {
                                        app.pointer_release(
                                            px - env.content.x,
                                            py - env.content.y,
                                            button,
                                            env,
                                            out,
                                        )
                                    });
                                }
                                self.theme = theme;
                                self.start_menu_scroll = 0;
                                self.context_menu = None;
                                self.dropdown = None;
                                self.menu_hover = None;
                                self.drag = None;
                                self.last_title_click = None;
                                let closed = self.close_start_menu();
                                dmg.merge(closed);
                                self.record_event("config", format!("theme {}", theme.label()));
                            }
                        }
                    }
                    dmg.set_full();
                }
                AppAction::SetOutputMode { width, height } => {
                    self.output_request = Some((width, height));
                }
                AppAction::TrashPath(path) => self.trash_path(path, dmg),
                AppAction::RestoreTrash(index) => self.restore_trash(index, dmg),
                AppAction::EmptyTrash => self.empty_trash(dmg),
            }
        }
    }

    /// Open a file path in the appropriate app and forward it via `open_path`.
    fn open_file(&mut self, path: &str, dmg: &mut Damage) {
        let target = if vfs::is_dir(path) {
            WinKind::Files
        } else {
            match lucarne_core::path::extension(path) {
                Some(ext) if lucarne_core::path::is_image_extension(ext) => WinKind::ImageViewer,
                Some(ext) if lucarne_core::path::is_text_extension(ext) => WinKind::Notepad,
                _ => WinKind::Notepad,
            }
        };
        let opened = self.open(target);
        dmg.merge(opened);
        let ws = self.active_workspace;
        if let Some(index) = self.workspaces[ws]
            .wins
            .iter()
            .rposition(|w| w.kind == target)
        {
            self.deliver_to_app(index, dmg, |app, env, out| app.open_path(path, env, out));
        }
    }

    /// Move `path` into the recycle bin (`/ram/.trash`), keeping an entry.
    fn trash_path(&mut self, path: String, dmg: &mut Damage) {
        if self.trash.len() >= MAX_TRASH {
            self.notify(
                String::from("Recycle Bin"),
                String::from("Recycle Bin is full"),
            );
            dmg.set_full();
            return;
        }
        let name = String::from(lucarne_core::path::basename(&path));
        let base = if name.is_empty() {
            String::from("item")
        } else {
            name
        };
        let size = vfs::stat(&path).map(|st| st.st_size).unwrap_or(0);
        let _ = vfs::mkdir(TRASH_DIR, vfs::default_dir_mode());
        let mut dest = format!("{}/{}", TRASH_DIR, base);
        let mut n = 1u32;
        while vfs::exists(&dest) && n < 10_000 {
            dest = format!("{}/{}.{}", TRASH_DIR, base, n);
            n += 1;
        }
        if vfs::exists(&dest) {
            self.notify(
                String::from("Recycle Bin"),
                format!("No free name in {} for {}", TRASH_DIR, path),
            );
            dmg.set_full();
            return;
        }
        match vfs::rename(&path, &dest) {
            Ok(()) => {
                let item = TrashItem {
                    name: base,
                    orig_path: path.clone(),
                    trash_path: dest,
                    size,
                };
                let label = item.name.clone();
                self.trash.push(item);
                self.record_event("trash", format!("moved {} to recycle bin", path));
                self.notify(
                    String::from("Recycle Bin"),
                    format!("Moved {} to Recycle Bin", label),
                );
            }
            Err(e) => {
                self.notify(
                    String::from("Recycle Bin"),
                    format!("Cannot move {}: {}", path, e),
                );
            }
        }
        dmg.set_full();
    }

    /// Restore one recycle-bin entry to its original path.
    fn restore_trash(&mut self, index: usize, dmg: &mut Damage) {
        if index >= self.trash.len() {
            self.notify(
                String::from("Recycle Bin"),
                format!("No recycle-bin item {}", index),
            );
            dmg.set_full();
            return;
        }
        let item = self.trash[index].clone();
        match vfs::rename(&item.trash_path, &item.orig_path) {
            Ok(()) => {
                self.trash.remove(index);
                self.record_event("trash", format!("restored {}", item.orig_path));
                self.notify(
                    String::from("Recycle Bin"),
                    format!("Restored {}", item.name),
                );
            }
            Err(e) => {
                self.notify(
                    String::from("Recycle Bin"),
                    format!("Cannot restore {}: {}", item.name, e),
                );
            }
        }
        dmg.set_full();
    }

    /// Delete every recycle-bin entry; failed entries stay listed.
    fn empty_trash(&mut self, dmg: &mut Damage) {
        let items = core::mem::take(&mut self.trash);
        let total = items.len();
        let mut failed = Vec::new();
        let mut last_error: Option<String> = None;
        for item in items {
            if let Err(e) = vfs::unlink(&item.trash_path) {
                last_error = Some(format!("{}: {}", item.name, e));
                failed.push(item);
            }
        }
        let failed_count = failed.len();
        self.trash = failed;
        if total == 0 {
            self.notify(
                String::from("Recycle Bin"),
                String::from("Recycle Bin is empty"),
            );
        } else if failed_count == 0 {
            self.record_event("trash", format!("emptied {} item(s)", total));
            self.notify(
                String::from("Recycle Bin"),
                format!("Empty Recycle Bin: removed {} item(s)", total),
            );
        } else {
            let detail = last_error.unwrap_or_else(|| String::from("unknown error"));
            let msg = format!(
                "{} of {} item(s) could not be removed: {}",
                failed_count, total, detail
            );
            self.record_event("trash", msg.clone());
            self.notify(String::from("Recycle Bin"), msg);
        }
        dmg.set_full();
    }

    pub fn terminal_focused(&self) -> bool {
        match self.focus {
            Some(index) => self.workspaces[self.active_workspace]
                .wins
                .get(index)
                .is_some_and(|w| w.kind == WinKind::Terminal && !w.minimized),
            None => false,
        }
    }

    /// Top-left of the terminal content area, when the terminal is visible.
    pub fn terminal_origin(&self) -> Option<(u32, u32)> {
        let win = self.workspaces[self.active_workspace]
            .wins
            .iter()
            .find(|w| w.kind == WinKind::Terminal)?;
        if win.minimized {
            return None;
        }
        let content = win.content(self.theme);
        Some((content.x.max(0) as u32, content.y.max(0) as u32))
    }
}

/* ------------------------------------------------------------------------- */
/* Painting                                                                  */
/* ------------------------------------------------------------------------- */

/// Clipped XRGB8888 `Target` view over one ping-pong buffer.
pub struct Canvas<'a> {
    px: &'a mut [u8],
    stride: usize,
    w: u32,
    h: u32,
}

impl<'a> Canvas<'a> {
    pub fn new(px: &'a mut [u8], stride: usize, w: u32, h: u32) -> Self {
        Self { px, stride, w, h }
    }
}

impl ThemeTarget for Canvas<'_> {
    fn width(&self) -> u32 {
        self.w
    }

    fn height(&self) -> u32 {
        self.h
    }

    fn put(&mut self, x: u32, y: u32, color: u32) {
        if x >= self.w || y >= self.h {
            return;
        }
        let offset = y as usize * self.stride + x as usize * 4;
        if offset + 4 <= self.px.len() {
            self.px[offset..offset + 4].copy_from_slice(&(color & 0x00FF_FFFF).to_le_bytes());
        }
    }

    /// Whole-row fast path: one bounds check per span and a 4-byte pattern
    /// fill, instead of a `put` (two bounds checks plus a LE copy) per pixel.
    fn fill_span(&mut self, x: u32, y: u32, len: u32, color: u32) {
        if len == 0 || y >= self.h || x >= self.w {
            return;
        }
        let n = len.min(self.w - x) as usize;
        let start = y as usize * self.stride + x as usize * 4;
        let Some(end) = start.checked_add(n * 4) else {
            return;
        };
        if end > self.px.len() {
            return;
        }
        let bytes = (color & 0x00FF_FFFF).to_le_bytes();
        for pixel in self.px[start..end].chunks_exact_mut(4) {
            pixel.copy_from_slice(&bytes);
        }
    }

    fn get(&self, x: u32, y: u32) -> Option<u32> {
        if x >= self.w || y >= self.h {
            return None;
        }
        let offset = y as usize * self.stride + x as usize * 4;
        if offset + 4 <= self.px.len() {
            let bytes = [
                self.px[offset],
                self.px[offset + 1],
                self.px[offset + 2],
                self.px[offset + 3],
            ];
            Some(u32::from_le_bytes(bytes) & 0x00FF_FFFF)
        } else {
            None
        }
    }
}

fn fill<T: ThemeTarget + ?Sized>(t: &mut T, rect: ThemeRect, color: u32) {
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

fn paint_window(
    desktop: &Desktop,
    canvas: &mut Canvas,
    win: &Win,
    term: &TerminalCore,
    focused: bool,
    cursor_on: bool,
    active_menu: Option<usize>,
) {
    let frame = win.frame();
    let title = win.title_str();
    let m = apps::meta(win.kind);
    match desktop.theme {
        ThemeKind::Serenity => {
            Serenity.paint_window_frame(canvas, frame, title, focused);
            for (kind, rect) in serenity::button_rects(frame, metrics(desktop.theme)) {
                Serenity.paint_title_button(canvas, rect, kind, false, false);
            }
            Serenity.paint_menubar_active(canvas, frame, m.menus, active_menu);
            let metrics = metrics(desktop.theme);
            let tb = serenity::titlebar_rect(frame, metrics);
            let icon_rect = ThemeRect {
                x: frame.x + metrics.border as i32 + 2,
                y: tb.y + (tb.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            let icon = match win.kind {
                WinKind::Terminal => serenity::WindowIcon::Terminal,
                WinKind::Files => serenity::WindowIcon::FileManager,
                _ => serenity::WindowIcon::Generic,
            };
            Serenity.paint_window_icon(canvas, icon_rect, icon);
        }
        ThemeKind::Cde => Cde.paint_window_frame(canvas, frame, title, focused),
        ThemeKind::Win95 => {
            // Soft drop shadow under the window, blended over the backdrop.
            win95::paint_drop_shadow(
                canvas,
                frame,
                ThemeRect {
                    x: 0,
                    y: 0,
                    w: canvas.width(),
                    h: canvas.height(),
                },
            );
            Win95.paint_window_frame(canvas, frame, title, focused);
            for (kind, rect) in win95::button_rects(frame) {
                Win95.paint_title_button(canvas, rect, kind, false, false);
            }
            Win95.paint_menubar_active(canvas, frame, m.menus, active_menu);
            let tb = win95::titlebar_rect(frame);
            let icon_rect = ThemeRect {
                x: frame.x + win95::BORDER as i32 + 2,
                y: tb.y + (tb.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            win95::paint_window_icon(canvas, icon_rect, m.icon);
        }
    }

    let content = win.content(desktop.theme);
    if desktop.theme == ThemeKind::Serenity {
        let bg = match win.kind {
            WinKind::Terminal => DEFAULT_BG,
            _ => Serenity.palette().base,
        };
        fill(canvas, content, bg);
    } else if desktop.theme == ThemeKind::Win95 {
        let bg = match win.kind {
            WinKind::Terminal => DEFAULT_BG,
            _ => win95::FACE,
        };
        fill(canvas, content, bg);
    }
    if win.kind == WinKind::Terminal {
        renderer::render_screen(
            canvas,
            term,
            cursor_on && focused,
            (content.x.max(0) as u32, content.y.max(0) as u32),
        );
    } else if win.kind == WinKind::Widgets {
        match desktop.theme {
            ThemeKind::Serenity => paint_widgets(canvas, content),
            ThemeKind::Win95 => paint_win95_widgets(canvas, content),
            ThemeKind::Cde => {}
        }
    } else if let Some(app) = win.app.as_deref() {
        let env = AppEnv {
            now_ns: desktop.now_ns,
            content,
            output_w: desktop.screen_w,
            output_h: desktop.screen_h,
            config: &desktop.config,
            theme: desktop.theme,
            notifications: &desktop.notifications,
            events: &desktop.events,
            trash: &desktop.trash,
            shift: desktop.shift,
            ctrl: desktop.ctrl,
            alt: desktop.alt,
        };
        app.paint(canvas, content, &env);
    }
}

/// SerenityOS widget gallery: every `ClassicStylePainter` primitive laid out
/// from `content` without allocation.
fn paint_widgets(canvas: &mut Canvas, content: ThemeRect) {
    let pal = Serenity.palette();
    serenity::paint_frame(canvas, content, pal, serenity::FrameStyle::SunkenBox);

    let inner = ThemeRect {
        x: content.x + 8,
        y: content.y + 8,
        w: content.w.saturating_sub(16),
        h: content.h.saturating_sub(16),
    };
    let bw = 64u32;
    let gap = 6i32;
    let variants = [
        (false, false, true, false),  // enabled
        (false, true, true, false),   // hovered
        (true, false, true, false),   // pressed
        (false, false, true, true),   // focused
        (false, false, false, false), // disabled
    ];
    for (i, &(pressed, hovered, enabled, focused)) in variants.iter().enumerate() {
        let rect = ThemeRect {
            x: inner.x + i as i32 * (bw as i32 + gap),
            y: inner.y,
            w: bw,
            h: 22,
        };
        serenity::paint_button(canvas, rect, pal, pressed, hovered, enabled, focused);
    }

    serenity::paint_progressbar(
        canvas,
        ThemeRect {
            x: inner.x,
            y: inner.y + 34,
            w: inner.w,
            h: 18,
        },
        pal,
        0,
        100,
        40,
        Some("40%"),
    );

    let box_rect = ThemeRect {
        x: inner.x,
        y: inner.y + 64,
        w: 16,
        h: 16,
    };
    serenity::paint_check_box(canvas, box_rect, pal, true, true, false);
    serenity::paint_check_box(
        canvas,
        ThemeRect {
            x: inner.x + 40,
            ..box_rect
        },
        pal,
        true,
        false,
        false,
    );

    let radio_rect = ThemeRect {
        x: inner.x + 120,
        y: inner.y + 64,
        w: 12,
        h: 12,
    };
    serenity::paint_radio_button(canvas, radio_rect, pal, true, false);
    serenity::paint_radio_button(
        canvas,
        ThemeRect {
            x: inner.x + 144,
            ..radio_rect
        },
        pal,
        false,
        false,
    );

    serenity::paint_text_field(
        canvas,
        ThemeRect {
            x: inner.x,
            y: inner.y + 96,
            w: inner.w,
            h: 22,
        },
        pal,
        "lucarne",
        3,
    );
}

/// Win95 widget gallery: every `win95` primitive laid out from `content`.
fn paint_win95_widgets(canvas: &mut Canvas, content: ThemeRect) {
    let pal = Win95.palette();
    win95::paint_frame(canvas, content, pal, serenity::FrameStyle::SunkenBox);

    let inner = ThemeRect {
        x: content.x + 8,
        y: content.y + 8,
        w: content.w.saturating_sub(16),
        h: content.h.saturating_sub(16),
    };
    // Five buttons must fit inside `inner` even at the minimum window width.
    let gap = 6i32;
    let bw = ((inner.w as i32 - 4 * gap) / 5).clamp(16, 64) as u32;
    let variants = [
        (false, false, true, false),  // enabled
        (false, true, true, false),   // hovered
        (true, false, true, false),   // pressed
        (false, false, true, true),   // focused
        (false, false, false, false), // disabled
    ];
    for (i, &(pressed, hovered, enabled, focused)) in variants.iter().enumerate() {
        let rect = ThemeRect {
            x: inner.x + i as i32 * (bw as i32 + gap),
            y: inner.y,
            w: bw,
            h: 22,
        };
        win95::paint_button(canvas, rect, pal, pressed, hovered, enabled, focused);
    }

    win95::paint_progressbar(
        canvas,
        ThemeRect {
            x: inner.x,
            y: inner.y + 34,
            w: inner.w,
            h: 18,
        },
        pal,
        0,
        100,
        40,
        Some("40%"),
    );

    let box_rect = ThemeRect {
        x: inner.x,
        y: inner.y + 64,
        w: 16,
        h: 16,
    };
    win95::paint_check_box(canvas, box_rect, pal, true, true, false);
    win95::paint_check_box(
        canvas,
        ThemeRect {
            x: inner.x + 40,
            ..box_rect
        },
        pal,
        true,
        false,
        false,
    );

    let radio_rect = ThemeRect {
        x: inner.x + 120,
        y: inner.y + 64,
        w: 12,
        h: 12,
    };
    win95::paint_radio_button(canvas, radio_rect, pal, true, false);
    win95::paint_radio_button(
        canvas,
        ThemeRect {
            x: inner.x + 156,
            ..radio_rect
        },
        pal,
        false,
        false,
    );

    win95::paint_text_field(
        canvas,
        ThemeRect {
            x: inner.x,
            y: inner.y + 96,
            w: inner.w.saturating_sub(24),
            h: 22,
        },
        pal,
        "lucarne",
        3,
    );

    win95::paint_scrollbar(
        canvas,
        ThemeRect {
            x: inner.x + inner.w as i32 - 20,
            y: inner.y + 130,
            w: 16,
            h: 80,
        },
        pal,
        0,
        0,
        100,
        20,
    );

    win95::paint_tooltip(
        canvas,
        ThemeRect {
            x: inner.x + 8,
            y: inner.y + 140,
            w: 96,
            h: 20,
        },
        "tooltip",
    );
}

/// Paint a popup/dropdown menu in the active theme's look.
fn paint_theme_menu(
    canvas: &mut Canvas,
    theme: ThemeKind,
    rect: ThemeRect,
    items: &[MenuItem],
    hover: Option<usize>,
) {
    match theme {
        ThemeKind::Serenity => Serenity.paint_menu(canvas, rect, items, hover),
        ThemeKind::Cde => Cde.paint_menu(canvas, rect, items, hover),
        ThemeKind::Win95 => {
            let screen = ThemeRect {
                x: 0,
                y: 0,
                w: canvas.width(),
                h: canvas.height(),
            };
            win95::paint_drop_shadow(canvas, rect, screen);
            win95::paint_menu(canvas, rect, items, hover);
        }
    }
}

/// Full-frame paint: backdrop, desktop icons, windows bottom to top, panel.
pub fn paint_frame(
    desktop: &Desktop,
    canvas: &mut Canvas,
    term: &TerminalCore,
    cursor_on: bool,
    clock: Option<&str>,
) {
    let screen = ThemeRect {
        x: 0,
        y: 0,
        w: canvas.width(),
        h: canvas.height(),
    };
    match desktop.theme {
        ThemeKind::Serenity => Serenity.paint_desktop(
            canvas,
            screen,
            Some((serenity::SERENITY_TILE_WALLPAPER, WALLPAPER_MODE)),
        ),
        ThemeKind::Cde => {
            // CDE ignores the wallpaper argument; its backdrop is the look.
            Cde.paint_desktop(canvas, screen, None);
            cde::draw_desktop_icons(canvas);
        }
        ThemeKind::Win95 => {
            // Win95 ignores the wallpaper argument; the gradient backdrop is
            // the look. Desktop icons are a separate pass, like CDE.
            Win95.paint_desktop(canvas, screen, None);
            if desktop.config.show_desktop_icons {
                win95::draw_desktop_icons(canvas, desktop.selected_icon);
            }
        }
    }

    for (index, win) in desktop.workspaces[desktop.active_workspace]
        .wins
        .iter()
        .enumerate()
    {
        if win.minimized {
            continue;
        }
        let focused = desktop.focus == Some(index);
        let active_menu = desktop
            .dropdown
            .filter(|dd| dd.win == index)
            .map(|dd| dd.menu);
        paint_window(desktop, canvas, win, term, focused, cursor_on, active_menu);
    }

    // The panel lists up to PANEL_MAX_ENTRIES (20) windows of the active
    // desktop in z-order, minimized ones included.
    let blank = PanelEntry {
        title: "",
        active: false,
        minimized: false,
    };
    let mut entries = [blank; PANEL_MAX_ENTRIES];
    let mut count = 0;
    for (index, win) in desktop.workspaces[desktop.active_workspace]
        .wins
        .iter()
        .enumerate()
    {
        if count == entries.len() {
            break;
        }
        entries[count] = PanelEntry {
            title: win.title_str(),
            active: desktop.focus == Some(index),
            minimized: win.minimized,
        };
        count += 1;
    }
    let entries = &entries[..count];

    match desktop.theme {
        ThemeKind::Serenity => {
            Serenity.paint_panel(canvas, screen, entries, clock, desktop.active_workspace)
        }
        ThemeKind::Cde => Cde.paint_panel(canvas, screen, entries, clock, desktop.active_workspace),
        ThemeKind::Win95 => {
            Win95.paint_panel(canvas, screen, entries, clock, desktop.active_workspace)
        }
    }

    // Permanently visible logout button over the panel, left of the clock.
    win95::paint_button_labeled(
        canvas,
        desktop.logoff_rect(),
        Win95.palette(),
        "Log Off",
        false,
        false,
        true,
        false,
    );

    // Context menu popup: above windows/panel, below the start menu and toast.
    if let Some(menu) = desktop.context_menu {
        if let Some(rect) = desktop.context_menu_rect(menu) {
            paint_theme_menu(canvas, desktop.theme, rect, menu.items, desktop.menu_hover);
        }
    }

    // Window menubar dropdown: same layer as context menus, above windows
    // and panel, below the start menu and switcher overlay.
    if let Some(dd) = desktop.dropdown {
        if let Some(rect) = dd.rect {
            paint_theme_menu(canvas, desktop.theme, rect, dd.items, dd.hover);
        }
    }

    // Start menu popup: shadow first (so the body overwrites the interior),
    // then the visible bounded slice, above the panel and every window.
    if desktop.start_menu {
        if let Some((menu, slice, offset)) = desktop.start_menu_layout() {
            win95::paint_drop_shadow(canvas, menu, screen);
            let hover_local = desktop
                .menu_hover
                .and_then(|hover| hover.checked_sub(offset))
                .filter(|&local| local < slice.len());
            win95::paint_start_menu(canvas, menu, slice, hover_local);
            if slice.len() < START_MENU_ENTRIES.len() {
                win95::paint_scrollbar(
                    canvas,
                    win95::start_menu_scrollbar_rect(menu),
                    Win95.palette(),
                    desktop.start_menu_scroll as i32,
                    0,
                    START_MENU_ENTRIES.len() as i32,
                    slice.len() as i32,
                );
            }
        }
    }

    // Toast: bottom-right above the taskbar, text clipped to its width.
    if let Some((ref text, _)) = desktop.toast {
        let max_w = desktop.screen_w.saturating_sub(16).clamp(64, 280);
        let tw = win95::text_width(text);
        let w = (tw + 12).clamp(64, max_w);
        let clipped = clip_to_width(text, w.saturating_sub(6));
        let h = 22u32;
        let bottom = desktop
            .screen_h
            .saturating_sub(panel_h(desktop.theme))
            .saturating_sub(8);
        let rect = ThemeRect {
            x: desktop.screen_w.saturating_sub(w + 8) as i32,
            y: bottom.saturating_sub(h) as i32,
            w,
            h,
        };
        win95::paint_drop_shadow(canvas, rect, screen);
        win95::paint_tooltip(canvas, rect, &clipped);
    }

    // The switcher is painted last, above the panel and every window. Its
    // titles are gathered here (topmost first) because `paint_frame` already
    // holds `&Desktop`; the state only stores the selection index.
    if let Some(overlay) = desktop.overlay {
        let mut titles: [&str; 8] = [""; 8];
        let mut count = 0;
        for win in desktop.workspaces[desktop.active_workspace]
            .wins
            .iter()
            .rev()
        {
            if count == titles.len() {
                break;
            }
            titles[count] = win.title_str();
            count += 1;
        }
        let rect = desktop.overlay_rect();
        match desktop.theme {
            ThemeKind::Serenity => {
                Serenity.paint_overlay(canvas, rect, &titles[..count], overlay.selected)
            }
            ThemeKind::Cde => Cde.paint_overlay(canvas, rect, &titles[..count], overlay.selected),
            ThemeKind::Win95 => {
                Win95.paint_overlay(canvas, rect, &titles[..count], overlay.selected)
            }
        }
    }
}
