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
//! In-process application framework and shell-wide state types.
//!
//! Every application is an `App` trait object owned by its window in
//! `desktop.rs`; the desktop forwards input in window-content-local
//! coordinates and dispatches the actions returned by apps. Application
//! modules are deliberately isolated: each file owns one app's state,
//! painting and input handling without touching shared shell files.
//!
//! Input coordinate convention: `local_x`/`local_y` are relative to the
//! window content rectangle's top-left corner. `paint` receives `content` in
//! surface coordinates and draws through the clipped `Canvas`.
//!
//! `text()` receives UTF-8 `TEXT` records, including `\n`, `\t`, 0x08
//! backspace and `Ctrl`-letter control bytes. `key()` receives every `KEY`
//! press/release scancode (set 1; E0-extended keys carry the 0x100 bit:
//! arrows 0x14B/0x14D/0x148/0x150, Delete 0x153, Home 0x147, End 0x14F,
//! PgUp 0x149, PgDn 0x151, Enter 0x1C, Backspace 0x0E, Tab 0x0F, Escape
//! 0x01) plus the modifier state. Applications must not handle Enter or
//! Backspace twice when they already handle them in `text()`.

use alloc::{boxed::Box, string::String, vec, vec::Vec};
use lucarne_core::columns::{self, COLUMN_GRIP_TOLERANCE};
use lucarne_theme::{serenity::Rect as ThemeRect, win95, MenuItem};

use crate::desktop::{Canvas, ThemeKind};

mod calculator;
mod configedit;
mod devices;
mod diskmap;
mod disks;
mod events;
mod files;
mod help;
mod imageviewer;
mod maintenance;
mod notepad;
mod notifications;
mod player;
mod recycle;
mod resolution;
mod search;
mod settings;
mod shortcuts;
mod taskmgr;

/// Window kinds managed by the desktop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WinKind {
    Terminal,
    Widgets,
    Files,
    RecycleBin,
    Notepad,
    Calculator,
    Search,
    TaskManager,
    Settings,
    ImageViewer,
    MediaPlayer,
    DiskMap,
    Shortcuts,
    Notifications,
    DeviceManager,
    EventViewer,
    DiskManagement,
    ConfigEditor,
    Maintenance,
    Help,
    Resolution,
}

impl WinKind {
    /// Exhaustive, fixed list of every application interface.
    pub const ALL: [WinKind; 21] = [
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
}

/// Static metadata of one application window.
#[derive(Clone, Copy, Debug)]
pub struct AppMeta {
    pub title: &'static str,
    pub icon: win95::WindowIcon,
    /// Content size when the window first opens.
    pub open_content: (u32, u32),
    /// Minimum content size when the window is resized.
    pub min_content: (u32, u32),
    /// Menu-bar labels drawn under the title bar.
    pub menus: &'static [&'static str],
}

const MENUS_DEFAULT: &[&str] = &["File", "View", "Help"];
const MENUS_EDIT: &[&str] = &["File", "Edit", "View", "Help"];
const MENUS_NOTE: &[&str] = &["File", "Edit", "Format", "Help"];
const MENUS_TASK: &[&str] = &["File", "Options", "View", "Help"];
const MENUS_PLAY: &[&str] = &["File", "View", "Play", "Help"];

/// Metadata (title, icon, sizes, menus) for `kind`.
pub fn meta(kind: WinKind) -> AppMeta {
    match kind {
        WinKind::Terminal => AppMeta {
            title: "Terminal",
            icon: win95::WindowIcon::Terminal,
            open_content: (crate::desktop::CONTENT_W, crate::desktop::CONTENT_H),
            min_content: (crate::desktop::CONTENT_W, crate::desktop::CONTENT_H),
            menus: MENUS_EDIT,
        },
        WinKind::Widgets => AppMeta {
            title: "Widgets",
            icon: win95::WindowIcon::Generic,
            open_content: (360, 240),
            min_content: (320, 200),
            menus: MENUS_EDIT,
        },
        WinKind::Files => AppMeta {
            title: "Files",
            icon: win95::WindowIcon::FileManager,
            open_content: (640, 420),
            min_content: (360, 220),
            menus: MENUS_EDIT,
        },
        WinKind::RecycleBin => AppMeta {
            title: "Recycle Bin",
            icon: win95::WindowIcon::RecycleBin,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::Notepad => AppMeta {
            title: "Notepad",
            icon: win95::WindowIcon::Notepad,
            open_content: (520, 380),
            min_content: (300, 200),
            menus: MENUS_NOTE,
        },
        WinKind::Calculator => AppMeta {
            title: "Calculator",
            icon: win95::WindowIcon::Calculator,
            open_content: (320, 360),
            min_content: (280, 260),
            menus: MENUS_DEFAULT,
        },
        WinKind::Search => AppMeta {
            title: "Search",
            icon: win95::WindowIcon::Search,
            open_content: (480, 360),
            min_content: (320, 200),
            menus: MENUS_EDIT,
        },
        WinKind::TaskManager => AppMeta {
            title: "Task Manager",
            icon: win95::WindowIcon::TaskManager,
            open_content: (560, 380),
            min_content: (360, 220),
            menus: MENUS_TASK,
        },
        WinKind::Settings => AppMeta {
            title: "Settings",
            icon: win95::WindowIcon::Settings,
            open_content: (640, 420),
            min_content: (360, 220),
            menus: MENUS_DEFAULT,
        },
        WinKind::ImageViewer => AppMeta {
            title: "Image Viewer",
            icon: win95::WindowIcon::ImageViewer,
            open_content: (480, 340),
            min_content: (320, 200),
            menus: MENUS_DEFAULT,
        },
        WinKind::MediaPlayer => AppMeta {
            title: "Media Player",
            icon: win95::WindowIcon::MediaPlayer,
            open_content: (520, 340),
            min_content: (320, 200),
            menus: MENUS_PLAY,
        },
        WinKind::DiskMap => AppMeta {
            title: "Disk Map",
            icon: win95::WindowIcon::DiskMap,
            open_content: (600, 400),
            min_content: (360, 240),
            menus: MENUS_DEFAULT,
        },
        WinKind::Shortcuts => AppMeta {
            title: "Shortcuts",
            icon: win95::WindowIcon::Shortcuts,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_EDIT,
        },
        WinKind::Notifications => AppMeta {
            title: "Notifications",
            icon: win95::WindowIcon::Notifications,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::DeviceManager => AppMeta {
            title: "Device Manager",
            icon: win95::WindowIcon::DeviceManager,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::EventViewer => AppMeta {
            title: "Event Viewer",
            icon: win95::WindowIcon::EventViewer,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::DiskManagement => AppMeta {
            title: "Disk Management",
            icon: win95::WindowIcon::DiskManagement,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::ConfigEditor => AppMeta {
            title: "Config Editor",
            icon: win95::WindowIcon::ConfigEditor,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_EDIT,
        },
        WinKind::Maintenance => AppMeta {
            title: "Maintenance",
            icon: win95::WindowIcon::Maintenance,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
        WinKind::Resolution => AppMeta {
            title: "Screen Resolution",
            icon: win95::WindowIcon::Settings,
            open_content: (480, 320),
            min_content: (360, 260),
            menus: MENUS_DEFAULT,
        },
        WinKind::Help => AppMeta {
            title: "Help",
            icon: win95::WindowIcon::Help,
            open_content: (480, 360),
            min_content: (280, 180),
            menus: MENUS_DEFAULT,
        },
    }
}

/// One shell menu action dispatched from a window menubar dropdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuAction {
    CloseWindow,
    Minimize,
    MaximizeRestore,
    LogOff,
    OpenApp(WinKind),
    Help,
    Shortcuts,
    About,
}

const MENU_FILE: [MenuItem; 3] = [
    MenuItem {
        label: "Close Window",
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
        shortcut: "Ctrl+Alt+L",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const MENU_EDIT: [MenuItem; 5] = [
    MenuItem {
        label: "Undo",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Cut",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Copy",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Paste",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Select All",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
];

const MENU_VIEW: [MenuItem; 4] = [
    MenuItem {
        label: "Maximize / Restore",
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
        label: "",
        shortcut: "",
        enabled: false,
        separator: true,
        checked: false,
    },
    MenuItem {
        label: "Close Window",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const MENU_HELP: [MenuItem; 4] = [
    MenuItem {
        label: "Help",
        shortcut: "F1",
        enabled: true,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Shortcuts",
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
        label: "About Lucarne",
        shortcut: "",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const MENU_FORMAT: [MenuItem; 2] = [
    MenuItem {
        label: "Word Wrap",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Font...",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
];

const MENU_OPTIONS: [MenuItem; 3] = [
    MenuItem {
        label: "Settings...",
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
        shortcut: "Ctrl+Alt+L",
        enabled: true,
        separator: false,
        checked: false,
    },
];

const MENU_PLAY: [MenuItem; 5] = [
    MenuItem {
        label: "Open Media Player",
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
        label: "Play/Pause",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Stop",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
    MenuItem {
        label: "Next Track",
        shortcut: "",
        enabled: false,
        separator: false,
        checked: false,
    },
];

/// Dropdown items for top-level menu `label` of a `kind` window. Unknown or
/// inapplicable labels return an empty slice (honest unavailable).
pub fn menu_items_for(kind: WinKind, label: &'static str) -> &'static [MenuItem] {
    if !meta(kind).menus.iter().any(|&m| m == label) {
        return &[];
    }
    match label {
        "File" => &MENU_FILE,
        "Edit" => &MENU_EDIT,
        "View" => &MENU_VIEW,
        "Help" => &MENU_HELP,
        "Format" => &MENU_FORMAT,
        "Options" => &MENU_OPTIONS,
        "Play" => &MENU_PLAY,
        _ => &[],
    }
}

/// Map an enabled dropdown item onto the shell action it executes.
pub fn menu_action_for(kind: WinKind, menu: &str, item: &str) -> Option<MenuAction> {
    if !meta(kind).menus.iter().any(|&m| m == menu) {
        return None;
    }
    match (menu, item) {
        ("File", "Close Window") => Some(MenuAction::CloseWindow),
        ("File", "Log Off...") => Some(MenuAction::LogOff),
        ("View", "Maximize / Restore") => Some(MenuAction::MaximizeRestore),
        ("View", "Minimize") => Some(MenuAction::Minimize),
        ("View", "Close Window") => Some(MenuAction::CloseWindow),
        ("Help", "Help") => Some(MenuAction::Help),
        ("Help", "Shortcuts") => Some(MenuAction::Shortcuts),
        ("Help", "About Lucarne") => Some(MenuAction::About),
        ("Options", "Settings...") => Some(MenuAction::OpenApp(WinKind::Settings)),
        ("Options", "Log Off...") => Some(MenuAction::LogOff),
        ("Play", "Open Media Player") => Some(MenuAction::OpenApp(WinKind::MediaPlayer)),
        _ => None,
    }
}

/// One decoded key press or release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyEvent {
    pub code: u16,
    pub pressed: bool,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

/// Shell-global options shared with apps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShellConfig {
    pub show_desktop_icons: bool,
    pub clock_24h: bool,
    pub toasts: bool,
}

impl Default for ShellConfig {
    fn default() -> Self {
        Self {
            show_desktop_icons: true,
            clock_24h: true,
            toasts: true,
        }
    }
}

/// One notification entry kept by the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub title: String,
    pub body: String,
    pub time_sec: i64,
}

/// One shell event recorded for the Event Viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventRecord {
    pub time_sec: i64,
    pub source: &'static str,
    pub message: String,
}

/// One logical recycle-bin entry backed by a physical `/ram` move.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrashItem {
    pub name: String,
    pub orig_path: String,
    pub trash_path: String,
    pub size: u64,
}

/// Per-paint and per-input environment handed to an app.
#[allow(dead_code)] // Shell fields consumed by app implementations in M2+.
pub struct AppEnv<'a> {
    pub now_ns: u64,
    pub content: ThemeRect,
    pub output_w: u32,
    pub output_h: u32,
    pub config: &'a ShellConfig,
    /// Desktop look currently in effect (changes immediately on SetTheme).
    pub theme: ThemeKind,
    pub notifications: &'a [Notification],
    pub events: &'a [EventRecord],
    pub trash: &'a [TrashItem],
    /// Current keyboard modifiers (Shift + wheel scrolls tables horizontally).
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

/// Outcome of pressing the pointer on a table header/body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ColumnPress {
    None,
    Drag(usize),
    AutoFit(usize),
}

/// Resizable column store shared by the table applications.
///
/// Widths are lazily initialized from proportional `default_widths` the first
/// time they are fitted or hit-tested, then re-fitted to the current table
/// width on every paint/input so a window resize preserves the user's prefix
/// widths and keeps the last column filling the remainder. Only one divider
/// drag is active at a time; the pointer x is remembered in the same
/// coordinate space the caller passes to [`ColumnState::press`] and
/// [`ColumnState::motion`].
#[derive(Default)]
pub(crate) struct ColumnState {
    widths: Vec<u32>,
    drag: Option<usize>,
    drag_last_x: i32,
    hover: Option<usize>,
    scroll_x: u32,
    h_drag: Option<i32>,
    last_divider_click: Option<(usize, u64)>,
    key: Option<&'static str>,
    loaded: bool,
}

const DIVIDER_DOUBLE_CLICK_NS: u64 = 500_000_000;

impl ColumnState {
    /// Create a column state persisted under `key` (loaded on first layout
    /// or input, saved after drag release/auto-fit/reset).
    pub fn with_key(key: &'static str) -> Self {
        Self {
            key: Some(key),
            ..Self::default()
        }
    }

    fn ready(&self, n: usize) -> bool {
        self.widths.len() == n && self.widths.iter().any(|&w| w != 0)
    }

    /// Initialize or re-fit the stored widths for `weights.len()` columns.
    fn ensure(&mut self, total_w: u32, weights: &[u32], min_w: u32) {
        let n = weights.len();
        if !self.loaded {
            self.loaded = true;
            if let Some(key) = self.key {
                if let Some(loaded) = crate::prefs::load_columns(key) {
                    if !loaded.is_empty() && loaded.iter().any(|&w| w != 0) {
                        self.widths = loaded;
                    }
                }
            }
        }
        if n == 0 {
            self.widths.clear();
            self.drag = None;
            self.hover = None;
            self.h_drag = None;
            return;
        }
        if self.widths.len() != n {
            self.widths = vec![0u32; n];
            self.drag = None;
            self.hover = None;
            self.h_drag = None;
            self.last_divider_click = None;
        }
        if self.widths.iter().all(|&w| w == 0) {
            columns::default_widths(&mut self.widths, total_w, weights, min_w);
        } else {
            columns::fit_columns(&mut self.widths, total_w, min_w);
        }
    }

    /// Persist the current widths, if this table has a preference key.
    pub fn save_widths(&self) {
        if let Some(key) = self.key {
            if !self.widths.is_empty() && self.widths.iter().any(|&w| w != 0) {
                crate::prefs::save_columns(key, &self.widths);
            }
        }
    }

    /// Replace a column width (auto-fit), re-fit the table and persist.
    pub fn set_width(
        &mut self,
        index: usize,
        width: u32,
        total_w: u32,
        weights: &[u32],
        min_w: u32,
    ) -> bool {
        self.ensure(total_w, weights, min_w);
        if index >= self.widths.len() {
            return false;
        }
        let value = width.clamp(min_w.min(columns::MAX_COLUMN_W), columns::MAX_COLUMN_W);
        let changed = self.widths[index] != value;
        self.widths[index] = value;
        columns::fit_columns(&mut self.widths, total_w, min_w);
        self.drag = None;
        self.save_widths();
        changed
    }

    /// Write the fitted widths for `total_w` into `out` without mutating the
    /// stored state (safe to call from `&self` paint methods).
    pub fn fitted_into(&self, total_w: u32, weights: &[u32], min_w: u32, out: &mut [u32]) {
        let n = out.len().min(weights.len());
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = self.widths.get(i).copied().unwrap_or(0);
        }
        for slot in out.iter_mut().skip(n) {
            *slot = 0;
        }
        if n == 0 {
            return;
        }
        if self.ready(n) {
            columns::fit_columns(&mut out[..n], total_w, min_w);
        } else {
            columns::default_widths(&mut out[..n], total_w, &weights[..n], min_w);
        }
    }

    /// Press on a divider at `px` (first column starts at `x0`). A second
    /// press on the same divider within 500 ms requests an auto-fit instead
    /// of starting a drag.
    pub fn press(
        &mut self,
        total_w: u32,
        weights: &[u32],
        min_w: u32,
        x0: i32,
        px: i32,
        now_ns: u64,
    ) -> ColumnPress {
        self.ensure(total_w, weights, min_w);
        let Some(i) = columns::hit_divider(&self.widths, x0, px, COLUMN_GRIP_TOLERANCE) else {
            return ColumnPress::None;
        };
        let is_double = self.last_divider_click.is_some_and(|(last, at)| {
            last == i && now_ns.saturating_sub(at) <= DIVIDER_DOUBLE_CLICK_NS
        });
        if is_double {
            self.last_divider_click = None;
            self.drag = None;
            self.hover = Some(i);
            return ColumnPress::AutoFit(i);
        }
        self.last_divider_click = Some((i, now_ns));
        self.drag = Some(i);
        self.drag_last_x = px;
        self.hover = Some(i);
        ColumnPress::Drag(i)
    }

    /// Continue an active divider drag to `px`. Returns true when a width
    /// changed.
    pub fn motion(&mut self, total_w: u32, weights: &[u32], min_w: u32, px: i32) -> bool {
        let Some(i) = self.drag else {
            return false;
        };
        if self.widths.len() != weights.len() {
            self.drag = None;
            return false;
        }
        let delta = px.saturating_sub(self.drag_last_x);
        self.drag_last_x = px;
        if delta == 0 {
            return false;
        }
        let changed = columns::drag_divider(&mut self.widths, i, delta, total_w, min_w);
        if changed {
            self.last_divider_click = None;
        }
        changed
    }

    /// Update the hovered divider while no drag is active; returns true when
    /// the highlighted divider changed (for a hover repaint). `over_table`
    /// is true over the header or table body (full-height dividers).
    pub fn hover_update(
        &mut self,
        total_w: u32,
        weights: &[u32],
        min_w: u32,
        x0: i32,
        px: i32,
        over_table: bool,
    ) -> bool {
        if self.drag.is_some() || self.h_drag.is_some() {
            return false;
        }
        self.ensure(total_w, weights, min_w);
        let next = if over_table {
            columns::hit_divider(&self.widths, x0, px, COLUMN_GRIP_TOLERANCE)
        } else {
            None
        };
        if next != self.hover {
            self.hover = next;
            true
        } else {
            false
        }
    }

    pub fn release(&mut self) -> bool {
        let drag = self.drag.take().is_some();
        let h_drag = self.h_drag.take().is_some();
        drag || h_drag
    }

    pub fn dragging(&self) -> bool {
        self.drag.is_some()
    }

    pub fn hbar_dragging(&self) -> bool {
        self.h_drag.is_some()
    }

    /// Divider to highlight in the header: active drag wins over hover.
    pub fn highlighted(&self) -> Option<usize> {
        self.drag.or(self.hover)
    }

    /// Drop any active drag/hover highlight (e.g. tab switch).
    pub fn reset_interaction(&mut self) {
        self.drag = None;
        self.hover = None;
        self.h_drag = None;
        self.last_divider_click = None;
    }

    pub fn scroll_x(&self) -> u32 {
        self.scroll_x
    }

    /// Clamp the stored horizontal scroll offset to `content_w`/`viewport_w`
    /// (e.g. after a window resize). Returns true when it changed.
    pub fn clamp_scroll(&mut self, content_w: u32, viewport_w: u32) -> bool {
        let max = columns::max_scroll_content(content_w, viewport_w);
        let next = self.scroll_x.min(max);
        if next != self.scroll_x {
            self.scroll_x = next;
            true
        } else {
            false
        }
    }

    /// Scroll horizontally by `dx` pixels (positive scrolls right).
    pub fn scroll_by(&mut self, dx: i32, content_w: u32, viewport_w: u32) -> bool {
        let max = columns::max_scroll_content(content_w, viewport_w);
        let cur = self.scroll_x.min(max);
        let next = if dx < 0 {
            cur.saturating_sub(dx.unsigned_abs())
        } else {
            cur.saturating_add(dx as u32)
        }
        .min(max);
        if next != self.scroll_x {
            self.scroll_x = next;
            true
        } else {
            false
        }
    }

    /// Handle a press on the horizontal scrollbar track: arrows step 32 px,
    /// track pages half a viewport, thumb starts a drag. Returns true when
    /// the event was consumed (including starting a thumb drag).
    pub fn hbar_press(
        &mut self,
        track: ThemeRect,
        px: i32,
        content_w: u32,
        viewport_w: u32,
    ) -> bool {
        if content_w <= viewport_w || track.w < 32 || track.h == 0 {
            return false;
        }
        self.clamp_scroll(content_w, viewport_w);
        let inner_x = track.x + 16;
        let right_x = track.x + track.w as i32 - 16;
        if px < inner_x {
            let _ = self.scroll_by(-32, content_w, viewport_w);
            return true;
        }
        if px >= right_x {
            let _ = self.scroll_by(32, content_w, viewport_w);
            return true;
        }
        let (offset, thumb_w) =
            columns::scrollbar_h_thumb(track.w, content_w, viewport_w, self.scroll_x);
        let thumb_x = inner_x + offset;
        if px >= thumb_x && px < thumb_x + thumb_w as i32 {
            self.h_drag = Some(px - thumb_x);
            return true;
        }
        let page = ((viewport_w / 2).max(32)) as i32;
        if px < thumb_x {
            let _ = self.scroll_by(-page, content_w, viewport_w);
        } else {
            let _ = self.scroll_by(page, content_w, viewport_w);
        }
        true
    }

    /// Drag the horizontal scrollbar thumb to `px`. Returns true when the
    /// scroll offset changed.
    pub fn hbar_motion(
        &mut self,
        track: ThemeRect,
        px: i32,
        content_w: u32,
        viewport_w: u32,
    ) -> bool {
        let Some(offset_in_thumb) = self.h_drag else {
            return false;
        };
        let inner_w = track.w.saturating_sub(32);
        if inner_w == 0 {
            return false;
        }
        let max_scroll = columns::max_scroll_content(content_w, viewport_w);
        if max_scroll == 0 {
            let changed = self.scroll_x != 0;
            self.scroll_x = 0;
            return changed;
        }
        let (_, thumb_w) =
            columns::scrollbar_h_thumb(track.w, content_w, viewport_w, self.scroll_x);
        let inner_x = track.x + 16;
        let desired = (px - offset_in_thumb - inner_x) as i64;
        let denom = inner_w as i64 - thumb_w as i64;
        let scroll = if denom <= 0 {
            0
        } else {
            desired.clamp(0, denom) * max_scroll as i64 / denom
        };
        let next = scroll.clamp(0, max_scroll as i64) as u32;
        if next != self.scroll_x {
            self.scroll_x = next;
            true
        } else {
            false
        }
    }
}

/// Shell-level configuration mutations requested by an app.
#[allow(dead_code)] // Requested by app implementations in M2+.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigChange {
    ToggleDesktopIcons,
    ToggleClock24h,
    ToggleToasts,
    SetTheme(ThemeKind),
}

/// Shell actions an app may request from the desktop.
#[allow(dead_code)] // Shell surface consumed by app implementations in M2+.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    OpenApp(WinKind),
    OpenFile(String),
    Close,
    Notify { title: String, body: String },
    SetConfig(ConfigChange),
    TrashPath(String),
    RestoreTrash(usize),
    EmptyTrash,
    SetOutputMode { width: u32, height: u32 },
}

/// One in-process application window's state and input handlers.
pub trait App {
    /// Paint the app inside `content` (surface coordinates, already filled
    /// with the theme content background by the desktop).
    fn paint(&self, canvas: &mut Canvas, content: ThemeRect, env: &AppEnv);

    /// Pointer button press inside the app content. Return true when the app
    /// state changed and its content must be repainted.
    fn pointer_press(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        false
    }

    /// Pointer button release for a previously delivered press.
    fn pointer_release(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _button: u8,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        false
    }

    /// Pointer motion over the app content (hover, drag).
    fn pointer_motion(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        false
    }

    /// Mouse-wheel axis event over the app content.
    fn pointer_axis(
        &mut self,
        _local_x: i32,
        _local_y: i32,
        _delta: i32,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        false
    }

    /// Raw key press/release (see the module docs for scancode conventions).
    fn key(&mut self, _key: KeyEvent, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        false
    }

    /// Decoded UTF-8 text and control bytes.
    fn text(&mut self, _text: &str, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        false
    }

    /// Periodic tick (at most one per recv timeout).
    fn tick(&mut self, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        false
    }

    /// Open a path or perform the app-specific open action.
    fn open_path(&mut self, _path: &str, _env: &AppEnv, _out: &mut Vec<AppAction>) -> bool {
        false
    }

    /// Pointer shape (protocol `CURSOR_SHAPE_*` value) for the pointer at
    /// content-local `(local_x, local_y)`. `env.content` is the content rect
    /// in surface coordinates; coordinates stay content-local and may fall
    /// outside the rect while a drag is captured. Returns `Some` over a
    /// resizable column divider or while dragging one.
    fn cursor_at(&self, _local_x: i32, _local_y: i32, _env: &AppEnv) -> Option<u32> {
        None
    }

    /// Optional application-specific menu command. Return true when the app
    /// handled the item itself; the desktop otherwise applies generic shell
    /// actions. Defaults to false so existing apps are unaffected.
    /// Result of an output-mode request emitted by this app.
    fn output_mode_result(&mut self, _width: u32, _height: u32, _result: Result<(), u32>) -> bool {
        false
    }

    fn menu_command(
        &mut self,
        _menu: &'static str,
        _item: &'static str,
        _env: &AppEnv,
        _out: &mut Vec<AppAction>,
    ) -> bool {
        false
    }
}

/// Create the owned state for `kind`, or `None` for terminal/widget windows
/// that the desktop special-cases.
pub fn create(kind: WinKind) -> Option<Box<dyn App>> {
    Some(match kind {
        WinKind::Terminal | WinKind::Widgets => return None,
        WinKind::Files => files::new(),
        WinKind::RecycleBin => recycle::new(),
        WinKind::Notepad => notepad::new(),
        WinKind::Calculator => calculator::new(),
        WinKind::Search => search::new(),
        WinKind::TaskManager => taskmgr::new(),
        WinKind::Settings => settings::new(),
        WinKind::ImageViewer => imageviewer::new(),
        WinKind::MediaPlayer => player::new(),
        WinKind::DiskMap => diskmap::new(),
        WinKind::Shortcuts => shortcuts::new(),
        WinKind::Notifications => notifications::new(),
        WinKind::DeviceManager => devices::new(),
        WinKind::EventViewer => events::new(),
        WinKind::DiskManagement => disks::new(),
        WinKind::ConfigEditor => configedit::new(),
        WinKind::Maintenance => maintenance::new(),
        WinKind::Resolution => resolution::new(),
        WinKind::Help => help::new(),
    })
}
