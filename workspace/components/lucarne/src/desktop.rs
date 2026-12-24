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

use alloc::vec::Vec;

use lucarne_theme::{
    cde, serenity,
    serenity::{Metrics, Rect as ThemeRect, Target as ThemeTarget},
    win95, Cde, PanelEntry, Serenity, Theme, Win95,
};
use terminal_core::TerminalCore;
use vasistas_protocol::Rect;

use crate::renderer::{self, CELL_H, CELL_W};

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
/// Double-click window for launching desktop icons, in nanoseconds (500 ms).
const DOUBLE_CLICK_NS: u64 = 500_000_000;
/// Bottom-right resize grip, in pixels.
const GRIP: i32 = 12;
/// Minimum demo content size.
const DEMO_MIN_W: u32 = 320;
const DEMO_MIN_H: u32 = 200;
/// Demo window content size when opened.
const DEMO_OPEN_W: u32 = 360;
const DEMO_OPEN_H: u32 = 240;
/// Cascade step and base origin for new windows.
const CASCADE_BASE: i32 = 48;
const CASCADE_STEP: i32 = 24;

/// Desktop look. Build-time switch: `Theme` is not object-safe (generic draw
/// methods), so the theme is selected by this enum and dispatched with `match`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeKind {
    Serenity,
    Cde,
    Win95,
}

const THEME: ThemeKind = ThemeKind::Win95;

/// Number of virtual desktops. Must equal `win95::DESKTOPS`.
const DESKTOPS: usize = win95::DESKTOPS;

/// Desktop wallpaper mode (SerenityOS `WallpaperMode`). Build-time switch,
/// like `THEME`.
const WALLPAPER_MODE: serenity::WallpaperMode = serenity::WallpaperMode::Tile;

/// Frame metrics of the selected theme.
fn metrics() -> Metrics {
    match THEME {
        ThemeKind::Serenity => Serenity.metrics(),
        ThemeKind::Cde => Cde.metrics(),
        ThemeKind::Win95 => Win95.metrics(),
    }
}

/// Height of the bottom panel/taskbar for the selected theme.
pub fn panel_h() -> u32 {
    match THEME {
        ThemeKind::Serenity => Serenity.panel_height(),
        ThemeKind::Cde => Cde.panel_height(),
        ThemeKind::Win95 => Win95.panel_height(),
    }
}

/// Shadow extent for the active theme: Win95's soft drop shadow reaches
/// further than the simple bevel margin, so its damage rect is larger.
fn shadow_margin() -> i32 {
    match THEME {
        ThemeKind::Win95 => win95::SHADOW_MARGIN,
        ThemeKind::Serenity | ThemeKind::Cde => SHADOW,
    }
}

/// Launcher rect of the selected theme's panel, if it has one.
fn panel_launcher_rect(screen: ThemeRect) -> Option<ThemeRect> {
    match THEME {
        ThemeKind::Serenity => Serenity.panel_launcher_rect(screen),
        ThemeKind::Cde => Cde.panel_launcher_rect(screen),
        ThemeKind::Win95 => Win95.panel_launcher_rect(screen),
    }
}

/// Entry rect of the selected theme's panel, if it lists windows.
fn panel_entry_rect(screen: ThemeRect, count: usize, index: usize) -> Option<ThemeRect> {
    match THEME {
        ThemeKind::Serenity => Serenity.panel_entry_rect(screen, count, index),
        ThemeKind::Cde => Cde.panel_entry_rect(screen, count, index),
        ThemeKind::Win95 => Win95.panel_entry_rect(screen, count, index),
    }
}

/// Height of one switcher-overlay row for the selected theme.
fn overlay_row_height() -> u32 {
    match THEME {
        ThemeKind::Serenity => Serenity.overlay_row_height(),
        ThemeKind::Cde => Cde.overlay_row_height(),
        ThemeKind::Win95 => Win95.overlay_row_height(),
    }
}

/// Extra pixel that Serenity's `content_rect` reserves under the title bar.
fn content_extra() -> u32 {
    match THEME {
        ThemeKind::Serenity => 1,
        ThemeKind::Cde | ThemeKind::Win95 => 0,
    }
}

/// Height of the menu row under the title bar.
fn menubar_h() -> u32 {
    match THEME {
        ThemeKind::Serenity => Serenity.menubar_height(),
        ThemeKind::Cde => Cde.menubar_height(),
        ThemeKind::Win95 => Win95.menubar_height(),
    }
}

/// Menu labels drawn under the title bar.
const MENU_LABELS: [&str; 4] = ["File", "Edit", "View", "Help"];

/// One window, drawn in-process into the desktop surface.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WinKind {
    Terminal,
    Demo(&'static str),
    /// SerenityOS widget gallery drawn with the theme primitives.
    Widgets,
}

/// Z-order is the `wins` order: last is top.
#[derive(Clone, Copy, Debug)]
struct Win {
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    /// Owned by the window; all titles are literals, so no buffer to truncate.
    title: &'static str,
    kind: WinKind,
    minimized: bool,
    maximized: bool,
    /// Frame rect remembered across maximize.
    restore: Option<(i32, i32, u32, u32)>,
}

impl Win {
    fn new(x: i32, y: i32, w: u32, h: u32, kind: WinKind, title: &'static str) -> Self {
        Self {
            x,
            y,
            w,
            h,
            title,
            kind,
            minimized: false,
            maximized: false,
            restore: None,
        }
    }

    fn title_str(&self) -> &'static str {
        self.title
    }

    fn frame(&self) -> ThemeRect {
        ThemeRect {
            x: self.x,
            y: self.y,
            w: self.w,
            h: self.h,
        }
    }

    fn content(&self) -> ThemeRect {
        match THEME {
            ThemeKind::Serenity => {
                let mut c = serenity::content_rect(self.frame(), metrics());
                // The menu row sits between the title bar and the content.
                c.y += menubar_h() as i32;
                c.h = c.h.saturating_sub(menubar_h());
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
    fn damage_rect(&self) -> Rect {
        let s = shadow_margin();
        Rect {
            x: self.x - s,
            y: self.y - s,
            w: self.w + 2 * s as u32,
            h: self.h + 2 * s as u32,
        }
    }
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
    /// Start menu open/closed and the hovered item index.
    start_menu: bool,
    menu_hover: Option<usize>,
    /// Selected desktop icon and the last click time (double-click detection).
    selected_icon: Option<usize>,
    last_click_ns: u64,
    screen_w: u32,
    screen_h: u32,
}

pub use lucarne_core::geom::{panel_entry_count, point_in, Damage, PANEL_MAX_ENTRIES};

fn frame_size(content_w: u32, content_h: u32) -> (u32, u32) {
    let m = metrics();
    (
        content_w + 2 * m.border,
        content_h + 2 * m.border + m.title_h + content_extra() + menubar_h(),
    )
}

fn min_frame(kind: WinKind) -> (u32, u32) {
    match kind {
        // The grid is a single 80x25 instance shared by the terminal window;
        // the frame may never be smaller than the grid it renders.
        WinKind::Terminal => frame_size(CONTENT_W, CONTENT_H),
        WinKind::Demo(_) | WinKind::Widgets => frame_size(DEMO_MIN_W, DEMO_MIN_H),
    }
}

fn open_content(kind: WinKind) -> (u32, u32) {
    match kind {
        WinKind::Terminal => (CONTENT_W, CONTENT_H),
        WinKind::Demo(_) | WinKind::Widgets => (DEMO_OPEN_W, DEMO_OPEN_H),
    }
}

/// Map a CDE icon name onto the window it opens.
fn kind_for_icon(name: &'static str) -> WinKind {
    if name == "Terminal" {
        WinKind::Terminal
    } else {
        WinKind::Demo(name)
    }
}

/// Window launched by a named entry: `Widgets` is its own gallery, `Terminal`
/// the terminal, anything else a demo window titled the same.
fn kind_for(name: &'static str) -> WinKind {
    match name {
        "Widgets" => WinKind::Widgets,
        "Terminal" => WinKind::Terminal,
        other => WinKind::Demo(other),
    }
}

/// Start-menu entry names, in `win95::START_MENU_ENTRIES` order (the first
/// three are the enabled ones).
const START_MENU_NAMES: [&str; 3] = ["Terminal", "Demo", "Widgets"];
/// Desktop icon names, in `win95::DESKTOP_ICONS` order.
const DESKTOP_ICON_NAMES: [&str; 6] = ["Terminal", "Files", "Trash", "Settings", "Help", "Generic"];

/// Window launched by start-menu item `index`, or `None`.
fn start_menu_kind(index: usize) -> Option<(WinKind, &'static str)> {
    let name = *START_MENU_NAMES.get(index)?;
    Some((kind_for(name), name))
}

/// Window launched by desktop icon `index`, or `None`.
fn desktop_icon_kind(index: usize) -> Option<(WinKind, &'static str)> {
    let name = *DESKTOP_ICON_NAMES.get(index)?;
    Some((kind_for(name), name))
}

impl Desktop {
    pub fn new(screen_w: u32, screen_h: u32) -> Self {
        crate::logf(format_args!("[lucarne] gradient backdrop (win95)\n"));
        Self {
            workspaces: core::array::from_fn(|_| Workspace { wins: Vec::new() }),
            active_workspace: 0,
            focus: None,
            drag: None,
            overlay: None,
            start_menu: false,
            menu_hover: None,
            selected_icon: None,
            last_click_ns: 0,
            screen_w,
            screen_h,
        }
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

    /// Bottom panel/taskbar rect, in surface coordinates.
    fn panel_rect(&self) -> Rect {
        Rect {
            x: 0,
            y: self.screen_h.saturating_sub(panel_h()) as i32,
            w: self.screen_w,
            h: panel_h(),
        }
    }

    /// Damage rect of the open start menu, grown by the shadow extent.
    fn start_menu_damage_rect(&self, menu: ThemeRect) -> Rect {
        let s = shadow_margin();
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

    /// True when a popup (start menu or switcher overlay) is open. Partial
    /// repaints (the cursor blink) must be suppressed while it is.
    pub fn popup_open(&self) -> bool {
        self.start_menu || self.overlay.is_some()
    }

    /// Close the start menu (Escape, or clicking outside / on Start again).
    pub fn close_start_menu(&mut self) -> Damage {
        let mut dmg = self.damage();
        if self.start_menu {
            self.start_menu = false;
            self.menu_hover = None;
            if let Some(menu) = win95::start_menu_rect(self.screen(), &win95::START_MENU_ENTRIES) {
                dmg.add(self.start_menu_damage_rect(menu));
            }
        }
        dmg
    }

    fn clamp_x(&self, x: i32, w: u32) -> i32 {
        let max = (self.screen_w.saturating_sub(w)) as i32;
        x.clamp(0, max.max(0))
    }

    fn clamp_y(&self, y: i32, h: u32) -> i32 {
        let max = (self.screen_h.saturating_sub(panel_h()).saturating_sub(h)) as i32;
        y.clamp(0, max.max(0))
    }

    /// Overlay geometry: 360 px wide, one `overlay_row_height()` row per window
    /// plus 12 px of padding, centred and clamped inside the screen.
    fn overlay_rect(&self) -> ThemeRect {
        let count = self.workspaces[self.active_workspace].wins.len().min(8) as u32;
        let w = 360u32.min(self.screen_w);
        let h = (overlay_row_height() * count + 12).min(self.screen_h);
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
        self.overlay = Some(Overlay { selected });
    }

    /// Row index at `py` in the open overlay, if it lands on an item.
    fn overlay_row_at(&self, rect: ThemeRect, py: i32) -> Option<usize> {
        let rel = py - (rect.y + 6);
        if rel < 0 {
            return None;
        }
        let row = (rel / overlay_row_height() as i32) as usize;
        if row >= self.workspaces[self.active_workspace].wins.len().min(8) {
            return None;
        }
        let bottom = rect.y + 6 + (row as i32 + 1) * overlay_row_height() as i32;
        if py < bottom {
            Some(row)
        } else {
            None
        }
    }

    /// Open a window of `kind`, or restore/raise/focus the existing one (on
    /// whichever desktop it lives, switching to it first).
    pub fn open(&mut self, kind: WinKind, title: &'static str) -> Damage {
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
        let (w, h) = frame_size(cw, ch);
        let step = CASCADE_BASE + CASCADE_STEP * self.workspaces[ws].wins.len() as i32;
        let x = self.clamp_x(step, w);
        let y = self.clamp_y(step, h);
        self.workspaces[ws]
            .wins
            .push(Win::new(x, y, w, h, kind, title));
        self.focus = Some(self.workspaces[ws].wins.len() - 1);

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
        self.switch_workspace_inner(index);
        dmg.set_full();
        dmg
    }

    fn switch_workspace_inner(&mut self, index: usize) {
        self.active_workspace = index;
        self.drag = None;
        self.overlay = None;
        self.start_menu = false;
        self.menu_hover = None;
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
                        dmg.add(win.damage_rect());
                    }
                }
            }
        }
        dmg.add(self.workspaces[ws].wins[index].damage_rect());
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
        dmg.add(win.damage_rect());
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
        self.drag = None;
    }

    fn minimize(&mut self, index: usize, dmg: &mut Damage) {
        let ws = self.active_workspace;
        if let Some(win) = self.workspaces[ws].wins.get_mut(index) {
            win.minimized = true;
        }
        if self.focus == Some(index) {
            // Focus falls to the topmost window still visible, not to nothing.
            self.focus = top_visible(&self.workspaces[ws]);
        }
        self.drag = None;
        // The window vanished and whatever it covered (panel included) must
        // be fully repainted.
        dmg.set_full();
    }

    fn maximize(&mut self, index: usize, dmg: &mut Damage) {
        let ws = self.active_workspace;
        if index >= self.workspaces[ws].wins.len() {
            return;
        }
        let old = self.workspaces[ws].wins[index].damage_rect();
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
                win.h = self.screen_h.saturating_sub(panel_h());
                win.maximized = true;
            }
        }
        let new = self.workspaces[ws].wins[index].damage_rect();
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

    /// Handle a primary-button press at surface coordinates. `now_ns` is the
    /// event timestamp, used for double-click detection on desktop icons.
    ///
    /// Like Windows 95's menu capture, a click outside an open start menu
    /// only closes it: the click is consumed and not passed to what was under
    /// it.
    pub fn pointer_press(&mut self, px: i32, py: i32, now_ns: u64) -> Damage {
        let mut dmg = self.damage();

        // The switcher overlay is above everything: a row activates its
        // window, a click outside closes it.
        if self.overlay.is_some() {
            let rect = self.overlay_rect();
            if point_in(rect, px, py) {
                if let Some(row) = self.overlay_row_at(rect, py) {
                    let ws = self.active_workspace;
                    let index = self.workspaces[ws].wins.len() - 1 - row;
                    self.overlay = None;
                    self.workspaces[ws].wins[index].minimized = false;
                    let (raised, _) = self.focus_and_raise(index);
                    dmg.merge(raised);
                    dmg.set_full();
                }
                return dmg;
            }
            self.overlay = None;
            dmg.set_full();
            return dmg;
        }

        // The start menu (when open) sits above the panel: a click on an
        // enabled entry launches it, a click anywhere else closes the menu.
        if self.press_start_menu(px, py, &mut dmg) {
            return dmg;
        }

        // The panel/taskbar is above every window and never occluded.
        let panel_y = self.screen_h.saturating_sub(panel_h()) as i32;
        if py >= panel_y {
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
                h: panel_h(),
            };

            if let Some(launcher) = panel_launcher_rect(screen) {
                if point_in(launcher, px, py) {
                    if THEME == ThemeKind::Win95 {
                        // Start button: toggle the start menu.
                        self.start_menu = !self.start_menu;
                        self.menu_hover = None;
                        if let Some(menu) =
                            win95::start_menu_rect(screen, &win95::START_MENU_ENTRIES)
                        {
                            dmg.add(self.start_menu_damage_rect(menu));
                        }
                        return dmg;
                    }
                    let mut opened = self.open(WinKind::Terminal, "Terminal");
                    opened.add(panel);
                    return opened;
                }
            }

            // Win95: the four virtual-desktop buttons switch desktops.
            if THEME == ThemeKind::Win95 {
                for i in 0..DESKTOPS {
                    if let Some(button) = win95::desktop_button_rect(screen, i) {
                        if point_in(button, px, py) {
                            return self.switch_workspace(i);
                        }
                    }
                }
            }

            if THEME == ThemeKind::Cde {
                if let Some(icon) = cde::front_panel_icon_at(self.screen_h, px, py) {
                    return self.open(kind_for_icon(icon.name), icon.name);
                }
                // CDE has no entries: the empty panel area toggles the
                // switcher (icons above keep priority).
                self.open_overlay();
                dmg.set_full();
                return dmg;
            }

            let ws = self.active_workspace;
            let count = panel_entry_count(self.workspaces[ws].wins.len());
            for index in 0..count {
                let Some(entry) = panel_entry_rect(screen, count, index) else {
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
            if THEME == ThemeKind::Cde {
                if let Some(icon) = cde::desktop_icon_at(px, py) {
                    return self.open(kind_for_icon(icon.name), icon.name);
                }
            }
            // Win95: desktop icons: single click selects, double click
            // launches, and clicking the empty desktop deselects.
            if THEME == ThemeKind::Win95 {
                if let Some(icon) = win95::desktop_icon_at(px, py, self.screen_h) {
                    let is_double = self.selected_icon == Some(icon)
                        && now_ns.saturating_sub(self.last_click_ns) <= DOUBLE_CLICK_NS;
                    if is_double {
                        self.last_click_ns = 0;
                        if let Some((kind, title)) = desktop_icon_kind(icon) {
                            return self.open(kind, title);
                        }
                    }
                    // Selecting an icon takes the keyboard away from the window.
                    if let Some(old) = self.focus.take() {
                        if let Some(win) = self.workspaces[self.active_workspace].wins.get(old) {
                            dmg.add(win.damage_rect());
                        }
                        dmg.add(self.panel_rect());
                    }
                    let old = self.selected_icon;
                    self.selected_icon = Some(icon);
                    self.last_click_ns = now_ns;
                    if let Some(o) = old {
                        dmg.add(self.icon_damage_rect(o));
                    }
                    dmg.add(self.icon_damage_rect(icon));
                    return dmg;
                }
                if let Some(old) = self.selected_icon.take() {
                    dmg.add(self.icon_damage_rect(old));
                }
            }
            if let Some(old) = self.focus.take() {
                let ws = self.active_workspace;
                if let Some(win) = self.workspaces[ws].wins.get(old) {
                    dmg.add(win.damage_rect());
                }
                // The taskbar's active-entry highlight is cleared too.
                dmg.add(self.panel_rect());
            }
            return dmg;
        };

        let (raised, index) = self.focus_and_raise(index);
        dmg.merge(raised);

        let ws = self.active_workspace;
        let Some(win) = self.workspaces[ws].wins.get(index) else {
            return dmg;
        };
        let frame = win.frame();
        let grip = ThemeRect {
            x: frame.x + frame.w as i32 - GRIP,
            y: frame.y + frame.h as i32 - GRIP,
            w: GRIP as u32,
            h: GRIP as u32,
        };

        match THEME {
            ThemeKind::Serenity => {
                let m = metrics();
                if serenity::hit_button(frame, m, serenity::ButtonKind::Close, px, py) {
                    self.close(index, &mut dmg);
                } else if serenity::hit_button(frame, m, serenity::ButtonKind::Maximize, px, py) {
                    self.maximize(index, &mut dmg);
                } else if serenity::hit_button(frame, m, serenity::ButtonKind::Minimize, px, py) {
                    self.minimize(index, &mut dmg);
                } else if point_in(serenity::titlebar_rect(frame, m), px, py) {
                    self.start_drag(index, px, py, DragKind::Move);
                } else if point_in(grip, px, py) {
                    self.start_drag(index, px, py, DragKind::Resize);
                }
            }
            ThemeKind::Cde => {
                if point_in(self.cde_button(index, 2), px, py) {
                    self.close(index, &mut dmg);
                } else if point_in(self.cde_button(index, 1), px, py) {
                    self.maximize(index, &mut dmg);
                } else if point_in(self.cde_button(index, 0), px, py) {
                    self.minimize(index, &mut dmg);
                } else if point_in(serenity::titlebar_rect(frame, metrics()), px, py)
                    || (px >= frame.x + cde::BORDER as i32
                        && px < frame.x + frame.w as i32 - cde::BORDER as i32
                        && py >= frame.y + cde::BORDER as i32
                        && py < frame.y + cde::BORDER as i32 + cde::TITLE_H as i32)
                {
                    self.start_drag(index, px, py, DragKind::Move);
                } else if point_in(grip, px, py) {
                    self.start_drag(index, px, py, DragKind::Resize);
                }
            }
            ThemeKind::Win95 => {
                if win95::hit_button(frame, serenity::ButtonKind::Close, px, py) {
                    self.close(index, &mut dmg);
                } else if win95::hit_button(frame, serenity::ButtonKind::Maximize, px, py) {
                    self.maximize(index, &mut dmg);
                } else if win95::hit_button(frame, serenity::ButtonKind::Minimize, px, py) {
                    self.minimize(index, &mut dmg);
                } else if point_in(win95::titlebar_rect(frame), px, py) {
                    self.start_drag(index, px, py, DragKind::Move);
                } else if point_in(grip, px, py) {
                    self.start_drag(index, px, py, DragKind::Resize);
                }
            }
        }
        dmg
    }

    /// Handle a click while the start menu is open. Returns `true` when the
    /// click was consumed by the menu (launch, close, or a click on a
    /// separator/disabled row).
    fn press_start_menu(&mut self, px: i32, py: i32, dmg: &mut Damage) -> bool {
        if !self.start_menu {
            return false;
        }
        let screen = self.screen();
        let Some(menu) = win95::start_menu_rect(screen, &win95::START_MENU_ENTRIES) else {
            return false;
        };
        if point_in(menu, px, py) {
            if let Some(item) = win95::start_menu_item_at(menu, &win95::START_MENU_ENTRIES, px, py)
            {
                if let Some((kind, title)) = start_menu_kind(item) {
                    self.start_menu = false;
                    self.menu_hover = None;
                    dmg.add(self.start_menu_damage_rect(menu));
                    let opened = self.open(kind, title);
                    dmg.merge(opened);
                }
            }
            // Banner / separator / disabled row: swallow the click.
            return true;
        }
        // Click outside the menu closes it (and is swallowed).
        self.start_menu = false;
        self.menu_hover = None;
        dmg.add(self.start_menu_damage_rect(menu));
        true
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
        });
    }

    /// Absolute pointer motion: move or resize the active drag, if any, and
    /// update the start-menu hover highlight.
    pub fn pointer_motion(&mut self, px: i32, py: i32) -> Damage {
        let mut dmg = self.damage();

        // Start-menu hover highlight.
        if self.start_menu {
            let screen = self.screen();
            let new_hover = win95::start_menu_rect(screen, &win95::START_MENU_ENTRIES)
                .and_then(|m| win95::start_menu_item_at(m, &win95::START_MENU_ENTRIES, px, py));
            if new_hover != self.menu_hover {
                self.menu_hover = new_hover;
                if let Some(menu) = win95::start_menu_rect(screen, &win95::START_MENU_ENTRIES) {
                    dmg.add(self.start_menu_damage_rect(menu));
                }
            }
        }

        let Some(drag) = self.drag else {
            return dmg;
        };
        let ws = self.active_workspace;
        if drag.index >= self.workspaces[ws].wins.len() {
            self.drag = None;
            return dmg;
        }
        let old = self.workspaces[ws].wins[drag.index].damage_rect();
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
                let win = &mut self.workspaces[ws].wins[drag.index];
                if win.maximized {
                    return dmg;
                }
                let (min_w, min_h) = min_frame(win.kind);
                let max_w = self.screen_w.saturating_sub(win.x.max(0) as u32).max(min_w);
                let max_h = self
                    .screen_h
                    .saturating_sub(panel_h())
                    .saturating_sub(win.y.max(0) as u32)
                    .max(min_h);
                let w = (px - win.x).clamp(min_w as i32, max_w as i32) as u32;
                let h = (py - win.y).clamp(min_h as i32, max_h as i32) as u32;
                if win.w == w && win.h == h {
                    return dmg;
                }
                win.w = w;
                win.h = h;
            }
        }
        let new = self.workspaces[ws].wins[drag.index].damage_rect();
        dmg.add(old);
        dmg.add(new);
        dmg
    }

    /// End any drag/resize on button release.
    pub fn pointer_release(&mut self) -> Damage {
        self.drag = None;
        self.damage()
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
        let content = win.content();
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
    canvas: &mut Canvas,
    win: &Win,
    term: &TerminalCore,
    focused: bool,
    cursor_on: bool,
) {
    let frame = win.frame();
    let title = win.title_str();
    match THEME {
        ThemeKind::Serenity => {
            Serenity.paint_window_frame(canvas, frame, title, focused);
            for (kind, rect) in serenity::button_rects(frame, metrics()) {
                Serenity.paint_title_button(canvas, rect, kind, false, false);
            }
            Serenity.paint_menubar(canvas, frame, &MENU_LABELS);
            let m = metrics();
            let tb = serenity::titlebar_rect(frame, m);
            let icon_rect = ThemeRect {
                x: frame.x + m.border as i32 + 2,
                y: tb.y + (tb.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            let icon = match win.kind {
                WinKind::Terminal => serenity::WindowIcon::Terminal,
                WinKind::Widgets => serenity::WindowIcon::Generic,
                WinKind::Demo("Files") => serenity::WindowIcon::FileManager,
                WinKind::Demo(_) => serenity::WindowIcon::Generic,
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
            Win95.paint_menubar(canvas, frame, &MENU_LABELS);
            let tb = win95::titlebar_rect(frame);
            let icon_rect = ThemeRect {
                x: frame.x + win95::BORDER as i32 + 2,
                y: tb.y + (tb.h as i32 - 16) / 2,
                w: 16,
                h: 16,
            };
            let icon = match win.kind {
                WinKind::Terminal => serenity::WindowIcon::Terminal,
                WinKind::Widgets => serenity::WindowIcon::Generic,
                WinKind::Demo("Files") => serenity::WindowIcon::FileManager,
                WinKind::Demo(_) => serenity::WindowIcon::Generic,
            };
            Win95.paint_window_icon(canvas, icon_rect, icon);
        }
    }

    let content = win.content();
    if THEME == ThemeKind::Serenity {
        let bg = match win.kind {
            WinKind::Terminal => DEFAULT_BG,
            WinKind::Demo(_) | WinKind::Widgets => Serenity.palette().base,
        };
        fill(canvas, content, bg);
    } else if THEME == ThemeKind::Win95 {
        let bg = match win.kind {
            WinKind::Terminal => DEFAULT_BG,
            WinKind::Demo(_) | WinKind::Widgets => win95::FACE,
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
        match THEME {
            ThemeKind::Serenity => paint_widgets(canvas, content),
            ThemeKind::Win95 => paint_win95_widgets(canvas, content),
            ThemeKind::Cde => {}
        }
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
    match THEME {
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
            win95::draw_desktop_icons(canvas, desktop.selected_icon);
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
        paint_window(canvas, win, term, focused, cursor_on);
    }

    // The panel lists up to five windows of the active desktop in z-order,
    // minimized ones included.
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

    match THEME {
        ThemeKind::Serenity => {
            Serenity.paint_panel(canvas, screen, entries, clock, desktop.active_workspace)
        }
        ThemeKind::Cde => Cde.paint_panel(canvas, screen, entries, clock, desktop.active_workspace),
        ThemeKind::Win95 => {
            Win95.paint_panel(canvas, screen, entries, clock, desktop.active_workspace)
        }
    }

    // Start menu popup: shadow first (so the body overwrites the interior),
    // then the menu, above the panel and every window.
    if desktop.start_menu {
        if let Some(menu) = win95::start_menu_rect(screen, &win95::START_MENU_ENTRIES) {
            win95::paint_drop_shadow(canvas, menu, screen);
            win95::paint_start_menu(canvas, menu, &win95::START_MENU_ENTRIES, desktop.menu_hover);
        }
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
        match THEME {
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
