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

//! Desktop themes for the Lucarne desktop.
//!
//! A theme is **desktop policy**: Lucarne and its applications select one and
//! paint their own chrome with it. `vasistas` and `vasistas-backend` never link
//! this crate : the compositor/backend remains a bounded shared-pixel and DMG2
//! encoder (§2.1 of `docs/GUI_AUDIT_2026-11.md`). The crate is dependency-free,
//! `no_std` and allocation-free: a theme draws into any clipped pixel target.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod cde;
pub mod cde_assets;
pub mod cursor_assets;
pub mod serenity;
mod text;
pub mod win95;
pub mod win95_assets;

/// Painted width of the permanent taskbar Log Off button.
pub const PANEL_LOGOFF_W: u32 = 76;
/// Right inset/gap between the Log Off button and the window entries.
pub const PANEL_LOGOFF_GAP: u32 = 8;

/// One window entry shown in a theme's bottom panel.
#[derive(Clone, Copy, Debug)]
pub struct PanelEntry<'a> {
    pub title: &'a str,
    pub active: bool,
    pub minimized: bool,
}

/// One row of a theme popup/dropdown menu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MenuItem {
    pub label: &'static str,
    pub shortcut: &'static str,
    pub enabled: bool,
    pub separator: bool,
    pub checked: bool,
}

/// Height of a normal popup-menu row.
pub const MENU_ROW_H: u32 = 20;
/// Height of a separator row.
pub const MENU_SEP_H: u32 = 8;
/// Padding around the menu rows.
pub const MENU_PAD: u32 = 2;
/// Check-mark / gutter column width before the label.
pub const MENU_CHECK_W: u32 = 18;
/// Eight-row check mark, one bit per column.
pub const MENU_CHECK_MARK: [u8; 8] = [0x00, 0x00, 0x00, 0x01, 0x03, 0x06, 0x0C, 0x00];

/// `MENU_ROW_H` or `MENU_SEP_H` for one item.
pub fn menu_item_height(item: &MenuItem) -> u32 {
    if item.separator {
        MENU_SEP_H
    } else {
        MENU_ROW_H
    }
}

/// Total height of a popup menu for `items`, including its 2 px padding.
pub fn menu_height(items: &[MenuItem]) -> u32 {
    items.iter().fold(2 * MENU_PAD, |acc, item| {
        acc.saturating_add(menu_item_height(item))
    })
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Place a popup menu near `(anchor_x, anchor_y)` so it is fully inside
/// `screen`, shifting left and/or up when it would overflow. Returns `None`
/// when the menu cannot fit (zero width or larger than the screen).
pub fn menu_rect(
    anchor_x: i32,
    anchor_y: i32,
    width: u32,
    items: &[MenuItem],
    screen: serenity::Rect,
) -> Option<serenity::Rect> {
    let h = menu_height(items);
    if width == 0 || screen.w == 0 || screen.h == 0 || width > screen.w || h > screen.h {
        return None;
    }
    let sx0 = screen.x as i64;
    let sy0 = screen.y as i64;
    let sx1 = sx0 + screen.w as i64;
    let sy1 = sy0 + screen.h as i64;
    let mut x = anchor_x as i64;
    let mut y = anchor_y as i64;
    if x + width as i64 > sx1 {
        x = sx1 - width as i64;
    }
    if y + h as i64 > sy1 {
        y = sy1 - h as i64;
    }
    if x < sx0 {
        x = sx0;
    }
    if y < sy0 {
        y = sy0;
    }
    Some(serenity::Rect {
        x: clamp_i32(x),
        y: clamp_i32(y),
        w: width,
        h,
    })
}

/// Padded row rect of item `index` inside `menu`.
pub fn menu_item_rect(
    menu: serenity::Rect,
    items: &[MenuItem],
    index: usize,
) -> Option<serenity::Rect> {
    if index >= items.len() {
        return None;
    }
    let mut y = menu.y as i64 + MENU_PAD as i64;
    for item in &items[..index] {
        y = y.saturating_add(menu_item_height(item) as i64);
    }
    Some(serenity::Rect {
        x: clamp_i32(menu.x as i64 + MENU_PAD as i64),
        y: clamp_i32(y),
        w: menu.w.saturating_sub(2 * MENU_PAD),
        h: menu_item_height(&items[index]),
    })
}

/// Enabled, non-separator item index under `(px, py)`, or `None`. Separators
/// and disabled rows are transparent to hit-testing.
pub fn menu_item_at(rect: serenity::Rect, items: &[MenuItem], px: i32, py: i32) -> Option<usize> {
    if rect.w == 0 || rect.h == 0 {
        return None;
    }
    let menu_bottom = rect.y as i64 + rect.h as i64;
    for (i, item) in items.iter().enumerate() {
        if item.separator || !item.enabled {
            continue;
        }
        let Some(r) = menu_item_rect(rect, items, i) else {
            continue;
        };
        if r.y as i64 + r.h as i64 > menu_bottom {
            continue;
        }
        let inside = (px as i64) >= r.x as i64
            && (py as i64) >= r.y as i64
            && (px as i64) < r.x as i64 + r.w as i64
            && (py as i64) < r.y as i64 + r.h as i64;
        if inside {
            return Some(i);
        }
    }
    None
}

/// Move to the next/previous enabled, non-separator item from `from` by
/// `step` rows (negative = up). `None` starts before the first item in the
/// direction of travel.
pub fn menu_next_enabled(items: &[MenuItem], from: Option<usize>, step: isize) -> Option<usize> {
    let len = items.len();
    let enabled = |i: usize| {
        items
            .get(i)
            .is_some_and(|item| item.enabled && !item.separator)
    };
    if len == 0 {
        return None;
    }
    if step == 0 {
        return from.filter(|&i| enabled(i));
    }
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

/// A desktop theme. One implementation per look (`serenity`, `cde`).
pub trait Theme {
    fn metrics(&self) -> serenity::Metrics;
    fn palette(&self) -> &'static serenity::Palette;
    /// Paint the backdrop. `wallpaper` is an optional image and its mode;
    /// themes that treat the backdrop as part of their identity ignore it.
    fn paint_desktop<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        wallpaper: Option<(serenity::Image, serenity::WallpaperMode)>,
    );
    fn paint_window_frame<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        title: &str,
        active: bool,
    );
    fn paint_title_button<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        kind: serenity::ButtonKind,
        pressed: bool,
        hovered: bool,
    );

    /// Height of the bottom panel this theme draws.
    fn panel_height(&self) -> u32;

    /// Launcher button rect, or `None` when the theme has no launcher.
    fn panel_launcher_rect(&self, screen: serenity::Rect) -> Option<serenity::Rect>;

    /// Width reserved on the right edge of the panel for the clock zone
    /// (including padding and separator), enough for the longest 12h/24h
    /// clock string so entries and the Log Off button never overlap it.
    fn clock_zone_width(&self, clock: Option<&str>) -> u32;

    /// Rect of entry `index` among `count`, or `None` when the theme does not
    /// list windows (CDE keeps its icon panel).
    fn panel_entry_rect(
        &self,
        screen: serenity::Rect,
        count: usize,
        index: usize,
    ) -> Option<serenity::Rect>;

    /// Paint the whole panel: background, launcher, entries, and (Serenity)
    /// the window titles, truncated to the entry width. `active_desktop` is
    /// the active virtual desktop (themes without desktops ignore it).
    fn paint_panel<T: serenity::Target>(
        &self,
        t: &mut T,
        screen: serenity::Rect,
        entries: &[PanelEntry<'_>],
        clock: Option<&str>,
        active_desktop: usize,
    );

    /// Height of the menu row under the title bar; 0 for themes without one.
    fn menubar_height(&self) -> u32;

    /// Paint the menu row of `frame` (`["File", "Edit", …]`).
    fn paint_menubar<T: serenity::Target>(&self, t: &mut T, frame: serenity::Rect, labels: &[&str]);

    /// Paint the menu row, highlighting the active top-level menu label.
    fn paint_menubar_active<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
        active: Option<usize>,
    );

    /// Menu-row rect of a frame, or `None` for themes without a menu row.
    fn menubar_rect(&self, frame: serenity::Rect) -> Option<serenity::Rect>;

    /// Painted label rect of top-level menu `index`.
    fn menubar_label_rect(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        index: usize,
    ) -> Option<serenity::Rect>;

    /// Top-level menu label index under `(px, py)`, matching `paint_menubar`.
    fn menubar_label_at(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        px: i32,
        py: i32,
    ) -> Option<usize>;

    /// Painted width for a popup/dropdown menu containing `items`.
    fn menu_width(&self, items: &[MenuItem]) -> u32;

    /// Paint a popup/dropdown menu (body, bevel, check/disabled/shortcut).
    fn paint_menu<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[MenuItem],
        hover: Option<usize>,
    );

    /// Outer edge-grab margin for resizing, in pixels.
    fn resize_margin(&self) -> i32;

    /// Bottom-right resize grip size, in pixels.
    fn resize_grip(&self) -> i32;

    /// Paint a window icon inside `rect`.
    fn paint_window_icon<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        icon: serenity::WindowIcon,
    );

    /// Height of one overlay row, in pixels (theme metric).
    fn overlay_row_height(&self) -> u32;

    /// Paint the switcher overlay: a framed box at `rect` listing `items`,
    /// with `selected` highlighted. `selected >= items.len()` means none.
    fn paint_overlay<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[&str],
        selected: usize,
    );
}

/// The ported SerenityOS *Default* (Classic) theme.
#[derive(Clone, Copy, Default)]
pub struct Serenity;

impl Theme for Serenity {
    fn metrics(&self) -> serenity::Metrics {
        serenity::DEFAULT_METRICS
    }

    fn palette(&self) -> &'static serenity::Palette {
        &serenity::DEFAULT_PALETTE
    }

    fn paint_desktop<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        wallpaper: Option<(serenity::Image, serenity::WallpaperMode)>,
    ) {
        match wallpaper {
            Some((image, mode)) => {
                // Clear first: Center/Stretch/Fill do not necessarily cover the
                // whole rect, and an uncovered pixel must show the desktop
                // colour, never the previous frame (SerenityOS paints the
                // wallpaper over a cleared screen).
                serenity::paint_desktop(t, rect);
                serenity::paint_wallpaper(t, rect, image, mode);
            }
            None => serenity::paint_desktop(t, rect),
        }
    }

    fn paint_window_frame<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        title: &str,
        active: bool,
    ) {
        serenity::paint_window_frame(t, frame, title, active, serenity::DEFAULT_METRICS);
    }

    fn paint_title_button<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        kind: serenity::ButtonKind,
        pressed: bool,
        hovered: bool,
    ) {
        serenity::paint_title_button(t, rect, kind, pressed, hovered);
    }

    fn panel_height(&self) -> u32 {
        serenity::TASKBAR_H
    }

    fn panel_launcher_rect(&self, screen: serenity::Rect) -> Option<serenity::Rect> {
        serenity::panel_launcher_rect(screen)
    }

    fn clock_zone_width(&self, clock: Option<&str>) -> u32 {
        serenity::clock_zone_width(clock)
    }

    fn panel_entry_rect(
        &self,
        screen: serenity::Rect,
        count: usize,
        index: usize,
    ) -> Option<serenity::Rect> {
        serenity::panel_entry_rect(screen, count, index)
    }

    fn paint_panel<T: serenity::Target>(
        &self,
        t: &mut T,
        screen: serenity::Rect,
        entries: &[PanelEntry<'_>],
        clock: Option<&str>,
        _active_desktop: usize,
    ) {
        serenity::paint_panel(t, screen, entries, clock);
    }

    fn menubar_height(&self) -> u32 {
        serenity::menubar_height()
    }

    fn paint_menubar<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
    ) {
        serenity::paint_menubar(t, frame, labels, &serenity::DEFAULT_PALETTE);
    }

    fn paint_menubar_active<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
        active: Option<usize>,
    ) {
        serenity::paint_menubar_active(t, frame, labels, active, &serenity::DEFAULT_PALETTE);
    }

    fn menubar_rect(&self, frame: serenity::Rect) -> Option<serenity::Rect> {
        serenity::menubar_rect(frame)
    }

    fn menubar_label_rect(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        index: usize,
    ) -> Option<serenity::Rect> {
        serenity::menubar_label_rect(frame, labels, index)
    }

    fn menubar_label_at(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        px: i32,
        py: i32,
    ) -> Option<usize> {
        serenity::menubar_label_at(frame, labels, px, py)
    }

    fn menu_width(&self, items: &[MenuItem]) -> u32 {
        serenity::menu_width(items)
    }

    fn paint_menu<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[MenuItem],
        hover: Option<usize>,
    ) {
        serenity::paint_menu(t, rect, items, hover);
    }

    fn resize_margin(&self) -> i32 {
        6
    }

    fn resize_grip(&self) -> i32 {
        12
    }

    fn paint_window_icon<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        icon: serenity::WindowIcon,
    ) {
        serenity::paint_window_icon(t, rect, icon);
    }

    fn overlay_row_height(&self) -> u32 {
        serenity::OVERLAY_ROW_H
    }

    fn paint_overlay<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[&str],
        selected: usize,
    ) {
        serenity::paint_overlay(t, rect, items, selected);
    }
}

/// `0x00RRGGBB` palette of the CDE / Motif look.
pub const CDE_PALETTE: serenity::Palette = serenity::Palette {
    desktop: cde::DESKTOP,
    window: cde::BASE,
    button: cde::BASE,
    base: cde::CLIENT_LIGHT,
    threed_highlight: cde::LIGHT,
    threed_shadow1: cde::DARK,
    threed_shadow2: cde::DARKER,
    active_border1: cde::TITLE_ACTIVE,
    active_border2: cde::TITLE_ACTIVE,
    active_title: cde::TEXT_ACTIVE,
    active_title_shadow: cde::TEXT_INACTIVE,
    active_title_stripes: cde::TITLE_ACTIVE,
    inactive_border1: cde::TITLE_INACTIVE,
    inactive_border2: cde::TITLE_INACTIVE,
    inactive_title: cde::TEXT_INACTIVE,
    inactive_title_shadow: cde::TEXT_INACTIVE,
    inactive_title_stripes: cde::TITLE_INACTIVE,
    hover_highlight: cde::LIGHT,
    base_text: cde::BLACK,
};

/// CDE / Motif metrics: 5 px resize border, 22 px title bar, 16 px buttons.
pub const CDE_METRICS: serenity::Metrics = serenity::Metrics {
    border: cde::BORDER,
    title_h: cde::TITLE_H,
    button: cde::SYS_BTN,
};

/// The CDE / Motif look (ported from the AIX X11.Dt).
#[derive(Clone, Copy, Default)]
pub struct Cde;

impl Theme for Cde {
    fn metrics(&self) -> serenity::Metrics {
        CDE_METRICS
    }

    fn palette(&self) -> &'static serenity::Palette {
        &CDE_PALETTE
    }

    fn paint_desktop<T: serenity::Target>(
        &self,
        t: &mut T,
        _rect: serenity::Rect,
        _wallpaper: Option<(serenity::Image, serenity::WallpaperMode)>,
    ) {
        // The CDE CobbleRound backdrop is part of the CDE look, not a user
        // wallpaper, so the parameter is deliberately ignored.
        // The CDE backdrop is tiled over the whole target, not just `rect`.
        cde::draw_backdrop(t);
    }

    fn paint_window_frame<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        title: &str,
        active: bool,
    ) {
        cde::draw_window(
            t,
            frame.x,
            frame.y,
            frame.w,
            frame.h,
            title,
            active,
            cde::CLIENT_LIGHT,
        );
    }

    fn paint_title_button<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        kind: serenity::ButtonKind,
        _pressed: bool,
        _hovered: bool,
    ) {
        // CDE has no distinct window-menu glyph; the three system buttons map
        // straight onto close / maximize / minimize.
        let glyph = match kind {
            serenity::ButtonKind::Close => b'X',
            serenity::ButtonKind::Maximize => b'[',
            serenity::ButtonKind::Minimize => b'-',
        };
        cde::system_button(t, rect.x, rect.y, glyph);
    }

    fn panel_height(&self) -> u32 {
        cde::PANEL_H
    }

    fn panel_launcher_rect(&self, _screen: serenity::Rect) -> Option<serenity::Rect> {
        None
    }

    fn clock_zone_width(&self, clock: Option<&str>) -> u32 {
        cde::clock_zone_width(clock)
    }

    fn panel_entry_rect(
        &self,
        screen: serenity::Rect,
        count: usize,
        index: usize,
    ) -> Option<serenity::Rect> {
        cde::panel_entry_rect(screen, count, index)
    }

    fn paint_panel<T: serenity::Target>(
        &self,
        t: &mut T,
        _screen: serenity::Rect,
        entries: &[PanelEntry<'_>],
        clock: Option<&str>,
        active_desktop: usize,
    ) {
        cde::draw_front_panel(t, entries, clock, active_desktop);
    }

    fn menubar_height(&self) -> u32 {
        0
    }

    fn paint_menubar<T: serenity::Target>(
        &self,
        _t: &mut T,
        _frame: serenity::Rect,
        _labels: &[&str],
    ) {
    }

    fn paint_menubar_active<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
        active: Option<usize>,
    ) {
        cde::paint_menubar_active(t, frame, labels, active);
    }

    fn menubar_rect(&self, frame: serenity::Rect) -> Option<serenity::Rect> {
        cde::menubar_rect(frame)
    }

    fn menubar_label_rect(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        index: usize,
    ) -> Option<serenity::Rect> {
        cde::menubar_label_rect(frame, labels, index)
    }

    fn menubar_label_at(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        px: i32,
        py: i32,
    ) -> Option<usize> {
        cde::menubar_label_at(frame, labels, px, py)
    }

    fn menu_width(&self, items: &[MenuItem]) -> u32 {
        cde::menu_width(items)
    }

    fn paint_menu<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[MenuItem],
        hover: Option<usize>,
    ) {
        cde::paint_menu(t, rect, items, hover);
    }

    fn resize_margin(&self) -> i32 {
        6
    }

    fn resize_grip(&self) -> i32 {
        12
    }

    fn paint_window_icon<T: serenity::Target>(
        &self,
        _t: &mut T,
        _rect: serenity::Rect,
        _icon: serenity::WindowIcon,
    ) {
    }

    fn overlay_row_height(&self) -> u32 {
        cde::OVERLAY_ROW_H
    }

    fn paint_overlay<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[&str],
        selected: usize,
    ) {
        cde::paint_overlay(t, rect, items, selected);
    }
}

/// The `Win95` look: a sober Windows-95 desktop with a discreet CDE/Motif
/// touch. Default production theme of Lucarne.
#[derive(Clone, Copy, Default)]
pub struct Win95;

impl Theme for Win95 {
    fn metrics(&self) -> serenity::Metrics {
        win95::WIN95_METRICS
    }

    fn palette(&self) -> &'static serenity::Palette {
        &win95::WIN95_PALETTE
    }

    fn paint_desktop<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        _wallpaper: Option<(serenity::Image, serenity::WallpaperMode)>,
    ) {
        // The gradient backdrop is part of the Win95 look, not a user
        // wallpaper; the argument is deliberately ignored (like CDE's
        // CobbleRound).
        win95::paint_desktop(t, rect);
    }

    fn paint_window_frame<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        title: &str,
        active: bool,
    ) {
        win95::paint_window_frame(t, frame, title, active);
    }

    fn paint_title_button<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        kind: serenity::ButtonKind,
        pressed: bool,
        hovered: bool,
    ) {
        win95::paint_title_button(t, rect, kind, pressed, hovered);
    }

    fn panel_height(&self) -> u32 {
        win95::TASKBAR_H
    }

    fn panel_launcher_rect(&self, screen: serenity::Rect) -> Option<serenity::Rect> {
        win95::start_rect(screen)
    }

    fn clock_zone_width(&self, clock: Option<&str>) -> u32 {
        win95::clock_zone_width(clock)
    }

    fn panel_entry_rect(
        &self,
        screen: serenity::Rect,
        count: usize,
        index: usize,
    ) -> Option<serenity::Rect> {
        win95::panel_entry_rect(screen, count, index)
    }

    fn paint_panel<T: serenity::Target>(
        &self,
        t: &mut T,
        screen: serenity::Rect,
        entries: &[PanelEntry<'_>],
        clock: Option<&str>,
        active_desktop: usize,
    ) {
        win95::paint_panel(t, screen, entries, clock, active_desktop);
    }

    fn menubar_height(&self) -> u32 {
        win95::MENUBAR_H
    }

    fn paint_menubar<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
    ) {
        win95::paint_menubar(t, frame, labels);
    }

    fn paint_menubar_active<T: serenity::Target>(
        &self,
        t: &mut T,
        frame: serenity::Rect,
        labels: &[&str],
        active: Option<usize>,
    ) {
        win95::paint_menubar_active(t, frame, labels, active);
    }

    fn menubar_rect(&self, frame: serenity::Rect) -> Option<serenity::Rect> {
        win95::menubar_rect(frame)
    }

    fn menubar_label_rect(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        index: usize,
    ) -> Option<serenity::Rect> {
        win95::menubar_label_rect(frame, labels, index)
    }

    fn menubar_label_at(
        &self,
        frame: serenity::Rect,
        labels: &[&str],
        px: i32,
        py: i32,
    ) -> Option<usize> {
        win95::menubar_label_at(frame, labels, px, py)
    }

    fn menu_width(&self, items: &[MenuItem]) -> u32 {
        win95::menu_width(items)
    }

    fn paint_menu<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[MenuItem],
        hover: Option<usize>,
    ) {
        win95::paint_menu(t, rect, items, hover);
    }

    fn resize_margin(&self) -> i32 {
        6
    }

    fn resize_grip(&self) -> i32 {
        12
    }

    fn paint_window_icon<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        icon: serenity::WindowIcon,
    ) {
        let icon = match icon {
            serenity::WindowIcon::Terminal => win95::WindowIcon::Terminal,
            serenity::WindowIcon::FileManager => win95::WindowIcon::FileManager,
            serenity::WindowIcon::Generic => win95::WindowIcon::Generic,
        };
        win95::paint_window_icon(t, rect, icon);
    }

    fn overlay_row_height(&self) -> u32 {
        win95::OVERLAY_ROW_H
    }

    fn paint_overlay<T: serenity::Target>(
        &self,
        t: &mut T,
        rect: serenity::Rect,
        items: &[&str],
        selected: usize,
    ) {
        win95::paint_overlay(t, rect, items, selected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serenity::{Rect, Target};
    use std::vec::Vec;

    const SENTINEL: u32 = 0x0012_3456;

    struct Buf {
        w: u32,
        h: u32,
        px: Vec<u32>,
    }

    impl Buf {
        fn new(w: u32, h: u32) -> Self {
            Self {
                w,
                h,
                px: std::vec![SENTINEL; (w * h) as usize],
            }
        }

        fn get(&self, x: u32, y: u32) -> u32 {
            self.px[(y * self.w + x) as usize]
        }
    }

    impl Target for Buf {
        fn width(&self) -> u32 {
            self.w
        }
        fn height(&self) -> u32 {
            self.h
        }
        fn put(&mut self, x: u32, y: u32, color: u32) {
            if x < self.w && y < self.h {
                self.px[(y * self.w + x) as usize] = color;
            }
        }
    }

    fn screen() -> Rect {
        Rect {
            x: 0,
            y: 0,
            w: 1600,
            h: 1200,
        }
    }

    #[test]
    fn serenity_taskbar_entries_reserve_clock_and_logoff_zone() {
        let s = screen();
        for count in [1usize, 8, 20] {
            let mut prev: Option<Rect> = None;
            let mut fitted = 0;
            for i in 0..count {
                let Some(r) = Serenity.panel_entry_rect(s, count, i) else {
                    break;
                };
                assert!(r.w >= 16 && r.w <= 160);
                if let Some(p) = prev {
                    assert!(r.x >= p.x + p.w as i32, "entries overlap");
                }
                let right_limit = 1600
                    - Serenity.clock_zone_width(None) as i32
                    - PANEL_LOGOFF_W as i32
                    - PANEL_LOGOFF_GAP as i32;
                assert!(r.x + r.w as i32 <= right_limit);
                prev = Some(r);
                fitted += 1;
            }
            if count == 20 {
                assert_eq!(fitted, 20, "20 entries must fit on 1600 px");
            } else {
                assert_eq!(fitted, count);
            }
        }
    }

    #[test]
    fn cde_panel_paints_real_clock_and_active_desktop() {
        let mut with_clock = Buf::new(1600, 400);
        Cde.paint_panel(&mut with_clock, screen(), &[], Some("11:05 PM"), 2);
        let mut without_clock = Buf::new(1600, 400);
        Cde.paint_panel(&mut without_clock, screen(), &[], None, 2);
        let mut clock_pixels = 0usize;
        for y in 400 - cde::PANEL_H..400 {
            for x in 1600 - cde::clock_zone_width(None)..1600 {
                if with_clock.get(x, y) != without_clock.get(x, y) {
                    clock_pixels += 1;
                }
            }
        }
        assert!(
            clock_pixels > 0,
            "CDE clock did not paint the passed string"
        );

        let active_rect = cde::panel_entry_rect(screen(), 0, 0);
        assert!(active_rect.is_none());
        let mut desktop_0 = Buf::new(1600, 400);
        Cde.paint_panel(&mut desktop_0, screen(), &[], None, 0);
        let mut desktop_2 = Buf::new(1600, 400);
        Cde.paint_panel(&mut desktop_2, screen(), &[], None, 2);
        let mut differs = 0usize;
        for y in 400 - cde::PANEL_H..400 {
            for x in 0..112 {
                if desktop_0.get(x, y) != desktop_2.get(x, y) {
                    differs += 1;
                }
            }
        }
        assert!(differs > 0, "CDE active desktop highlight did not move");
    }

    #[test]
    fn serenity_entries_stay_inside_the_band() {
        let s = screen();
        let band_y = 1200 - serenity::TASKBAR_H as i32;
        let launcher = Serenity.panel_launcher_rect(s).expect("launcher");
        for count in 1..=5 {
            let mut prev: Option<Rect> = None;
            for i in 0..count {
                let r = Serenity
                    .panel_entry_rect(s, count, i)
                    .expect("entry fits on 1600 px");
                assert!(r.y >= band_y && r.y + r.h as i32 <= 1200);
                assert!(r.x >= launcher.x + launcher.w as i32);
                assert!(r.x + r.w as i32 <= 1600);
                if let Some(p) = prev {
                    assert!(r.x >= p.x + p.w as i32, "entries overlap");
                }
                prev = Some(r);
            }
        }
    }

    #[test]
    fn serenity_paint_panel_covers_band_and_launcher_bevel() {
        let s = screen();
        let mut t = Buf::new(1600, 1200);
        let entries = [PanelEntry {
            title: "Terminal",
            active: true,
            minimized: false,
        }];
        Serenity.paint_panel(&mut t, s, &entries, None, 0);

        for y in (1200 - serenity::TASKBAR_H)..1200 {
            for x in 0..1600 {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }

        let l = Serenity.panel_launcher_rect(s).expect("launcher");
        assert_eq!(
            t.get(l.x as u32, l.y as u32),
            serenity::DEFAULT_PALETTE.threed_highlight
        );
        assert_eq!(
            t.get((l.x + l.w as i32 - 1) as u32, (l.y + l.h as i32 - 1) as u32),
            serenity::DEFAULT_PALETTE.threed_shadow2
        );
    }

    #[test]
    fn cde_panel_has_no_launcher_and_dynamic_entries() {
        let s = screen();
        assert_eq!(Cde.panel_height(), 64);
        assert!(Cde.panel_launcher_rect(s).is_none());
        assert!(Cde.panel_entry_rect(s, 0, 0).is_none());
        assert!(Cde.panel_entry_rect(s, 20, 19).is_some());
        assert!(Cde.panel_entry_rect(s, 20, 20).is_none());
    }

    #[test]
    fn overlay_row_height_is_22_for_both_themes() {
        assert_eq!(Serenity.overlay_row_height(), 22);
        assert_eq!(Cde.overlay_row_height(), 22);
    }

    /// The overlay must cover every pixel of its rect (no stale frame behind).
    fn assert_overlay_covers(theme: &dyn OverlayLike, rect: Rect) {
        let mut t = Buf::new(1600, 1200);
        theme.paint(&mut t, rect, &["Alpha", "Beta"], 0);
        for y in rect.y as u32..(rect.y as u32 + rect.h) {
            for x in rect.x as u32..(rect.x as u32 + rect.w) {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }
    }

    /// The selected row must read a different colour from an unselected one.
    fn assert_selected_differs(theme: &dyn OverlayLike, rect: Rect) {
        let mut t = Buf::new(1600, 1200);
        theme.paint(&mut t, rect, &["Alpha", "Beta"], 0);
        let row_h = theme.row_height();
        let sample_x = (rect.x + rect.w as i32 - 8) as u32;
        let selected_y = (rect.y + 6 + row_h as i32 / 2) as u32;
        let plain_y = (rect.y + 6 + row_h as i32 + row_h as i32 / 2) as u32;
        assert_ne!(
            t.get(sample_x, selected_y),
            t.get(sample_x, plain_y),
            "selected and plain rows look identical"
        );
    }

    trait OverlayLike {
        fn paint(&self, t: &mut Buf, rect: Rect, items: &[&str], selected: usize);
        fn row_height(&self) -> u32;
    }

    impl OverlayLike for Serenity {
        fn paint(&self, t: &mut Buf, rect: Rect, items: &[&str], selected: usize) {
            Serenity.paint_overlay(t, rect, items, selected);
        }
        fn row_height(&self) -> u32 {
            Serenity.overlay_row_height()
        }
    }

    impl OverlayLike for Cde {
        fn paint(&self, t: &mut Buf, rect: Rect, items: &[&str], selected: usize) {
            Cde.paint_overlay(t, rect, items, selected);
        }
        fn row_height(&self) -> u32 {
            Cde.overlay_row_height()
        }
    }

    #[test]
    fn paint_overlay_covers_whole_rect() {
        let rect = Rect {
            x: 100,
            y: 100,
            w: 360,
            h: 56,
        };
        assert_overlay_covers(&Serenity, rect);
        assert_overlay_covers(&Cde, rect);
    }

    #[test]
    fn paint_overlay_marks_the_selected_row() {
        let rect = Rect {
            x: 100,
            y: 100,
            w: 360,
            h: 56,
        };
        assert_selected_differs(&Serenity, rect);
        assert_selected_differs(&Cde, rect);
    }

    #[test]
    fn paint_overlay_clips_offscreen_rects() {
        for rect in [
            Rect {
                x: -50,
                y: -50,
                w: 360,
                h: 56,
            },
            Rect {
                x: 1580,
                y: 1180,
                w: 360,
                h: 56,
            },
        ] {
            let mut t = Buf::new(1600, 1200);
            Serenity.paint_overlay(&mut t, rect, &["Alpha", "Beta"], 1);
            Cde.paint_overlay(&mut t, rect, &["Alpha", "Beta"], 1);
        }
    }

    fn theme_menu_items(checked: bool, shortcut: &'static str) -> [MenuItem; 4] {
        [
            MenuItem {
                label: "Open",
                shortcut,
                enabled: true,
                separator: false,
                checked,
            },
            MenuItem {
                label: "Disabled",
                shortcut: "",
                enabled: false,
                separator: false,
                checked: false,
            },
            MenuItem {
                label: "",
                shortcut: "",
                enabled: true,
                separator: true,
                checked: false,
            },
            MenuItem {
                label: "Quit",
                shortcut: "Ctrl+Q",
                enabled: true,
                separator: false,
                checked: false,
            },
        ]
    }

    fn diff_pixels(a: &Buf, b: &Buf, region: Rect) -> usize {
        let mut n = 0usize;
        let y0 = region.y.max(0) as u32;
        let x0 = region.x.max(0) as u32;
        for y in y0..(region.y + region.h as i32).max(0) as u32 {
            for x in x0..(region.x + region.w as i32).max(0) as u32 {
                if a.get(x, y) != b.get(x, y) {
                    n += 1;
                }
            }
        }
        n
    }

    fn check_theme_menu<T: Theme>(theme: &T) {
        let items = theme_menu_items(true, "F1");
        let width = theme.menu_width(&items);
        assert!(width >= 120, "menu width too small: {width}");
        let screen = Rect {
            x: 0,
            y: 0,
            w: 400,
            h: 300,
        };
        let rect = menu_rect(20, 20, width, &items, screen).expect("menu fits");
        let mut t = Buf::new(400, 300);
        theme.paint_menu(&mut t, rect, &items, Some(0));
        for y in rect.y as u32..(rect.y + rect.h as i32) as u32 {
            for x in rect.x as u32..(rect.x + rect.w as i32) as u32 {
                assert_ne!(t.get(x, y), SENTINEL, "({x},{y}) untouched");
            }
        }

        let row0 = menu_item_rect(rect, &items, 0).expect("row 0");
        let mut plain = Buf::new(400, 300);
        theme.paint_menu(&mut plain, rect, &items, None);
        let hover_region = Rect {
            x: row0.x,
            y: row0.y,
            w: row0.w,
            h: row0.h,
        };
        assert!(
            diff_pixels(&t, &plain, hover_region) > 0,
            "hover did not change any row pixel"
        );

        // Disabled rows ignore hover.
        let row1 = menu_item_rect(rect, &items, 1).expect("row 1");
        let mut disabled_hover = Buf::new(400, 300);
        theme.paint_menu(&mut disabled_hover, rect, &items, Some(1));
        assert_eq!(
            diff_pixels(&disabled_hover, &plain, row1),
            0,
            "disabled row was highlighted"
        );

        // Checked column depends on `checked`.
        let unchecked = theme_menu_items(false, "F1");
        let mut no_check = Buf::new(400, 300);
        theme.paint_menu(&mut no_check, rect, &unchecked, Some(0));
        let check_region = Rect {
            x: row0.x,
            y: row0.y,
            w: MENU_CHECK_W as u32,
            h: row0.h,
        };
        assert!(
            diff_pixels(&t, &no_check, check_region) > 0,
            "check mark not painted"
        );

        // Shortcut column depends on the shortcut string.
        let no_shortcut = theme_menu_items(true, "");
        let mut no_shortcut_t = Buf::new(400, 300);
        theme.paint_menu(&mut no_shortcut_t, rect, &no_shortcut, Some(0));
        let shortcut_region = Rect {
            x: row0.x + row0.w as i32 - 64,
            y: row0.y,
            w: 60,
            h: row0.h,
        };
        assert!(
            diff_pixels(&t, &no_shortcut_t, shortcut_region) > 0,
            "shortcut not painted"
        );
    }

    #[test]
    fn all_themes_paint_menu_rows_checks_and_shortcuts() {
        check_theme_menu(&Serenity);
        check_theme_menu(&Cde);
        check_theme_menu(&Win95);
    }

    #[test]
    fn menu_next_enabled_skips_disabled_and_separators() {
        let items = theme_menu_items(false, "");
        assert_eq!(menu_next_enabled(&items, None, 1), Some(0));
        assert_eq!(menu_next_enabled(&items, Some(0), 1), Some(3));
        assert_eq!(menu_next_enabled(&items, Some(3), 1), None);
        assert_eq!(menu_next_enabled(&items, None, -1), Some(3));
        assert_eq!(menu_next_enabled(&items, Some(3), -1), Some(0));
        assert_eq!(menu_next_enabled(&items, Some(1), 1), Some(3));
        assert_eq!(menu_next_enabled(&[], None, 1), None);
    }

    #[test]
    fn win95_menubar_labels_hit_test_and_active_paint() {
        let frame = Rect {
            x: 100,
            y: 50,
            w: 300,
            h: 200,
        };
        let labels = ["File", "Edit", "View", "Help"];
        let bar = Win95.menubar_rect(frame).expect("menubar");
        let r0 = Win95
            .menubar_label_rect(frame, &labels, 0)
            .expect("label 0");
        assert_eq!(r0.x, bar.x + 8);
        assert_eq!(r0.w, win95::text_width("File") + 12);
        assert_eq!((r0.y, r0.h), (bar.y, bar.h));
        let r1 = Win95
            .menubar_label_rect(frame, &labels, 1)
            .expect("label 1");
        assert_eq!(r1.x, r0.x + win95::text_width("File") as i32 + 12);
        assert_eq!(
            Win95.menubar_label_at(frame, &labels, r0.x + 1, r0.y + 1),
            Some(0)
        );
        assert_eq!(
            Win95.menubar_label_at(frame, &labels, r1.x + 1, r1.y + 1),
            Some(1)
        );
        assert_eq!(
            Win95.menubar_label_at(frame, &labels, bar.x + 1, bar.y + 1),
            None
        );
        assert_eq!(Win95.menubar_label_rect(frame, &labels, 99), None);

        let mut plain = Buf::new(600, 400);
        Win95.paint_menubar(&mut plain, frame, &labels);
        let mut active = Buf::new(600, 400);
        Win95.paint_menubar_active(&mut active, frame, &labels, Some(0));
        assert_ne!(
            plain.get((r0.x + 1) as u32, (r0.y + 1) as u32),
            active.get((r0.x + 1) as u32, (r0.y + 1) as u32)
        );
    }

    #[test]
    fn serenity_menubar_labels_hit_test_and_active_paint() {
        let frame = Rect {
            x: 100,
            y: 50,
            w: 300,
            h: 200,
        };
        let labels = ["File", "Edit", "View", "Help"];
        let bar = Serenity.menubar_rect(frame).expect("menubar");
        let r0 = Serenity
            .menubar_label_rect(frame, &labels, 0)
            .expect("label 0");
        assert_eq!(r0.x, bar.x + 16);
        assert_eq!(r0.w, "File".len() as u32 * 8 + 16);
        let r1 = Serenity
            .menubar_label_rect(frame, &labels, 1)
            .expect("label 1");
        assert_eq!(r1.x, r0.x + "File".len() as i32 * 8 + 16);
        assert_eq!(
            Serenity.menubar_label_at(frame, &labels, r0.x + 1, r0.y + 1),
            Some(0)
        );
        assert_eq!(
            Serenity.menubar_label_at(frame, &labels, r1.x + 1, r1.y + 1),
            Some(1)
        );
        assert_eq!(
            Serenity.menubar_label_at(frame, &labels, bar.x + 1, bar.y + 1),
            None
        );

        let mut plain = Buf::new(600, 400);
        Serenity.paint_menubar(&mut plain, frame, &labels);
        let mut active = Buf::new(600, 400);
        Serenity.paint_menubar_active(&mut active, frame, &labels, Some(0));
        assert_ne!(
            plain.get((r0.x + 1) as u32, (r0.y + 1) as u32),
            active.get((r0.x + 1) as u32, (r0.y + 1) as u32)
        );
    }

    #[test]
    fn cde_has_no_menubar() {
        let frame = Rect {
            x: 0,
            y: 0,
            w: 300,
            h: 200,
        };
        let labels = ["File", "Edit"];
        assert!(Cde.menubar_rect(frame).is_none());
        assert!(Cde.menubar_label_rect(frame, &labels, 0).is_none());
        assert!(Cde.menubar_label_at(frame, &labels, 10, 10).is_none());
        let mut t = Buf::new(400, 300);
        Cde.paint_menubar_active(&mut t, frame, &labels, Some(0));
    }

    #[test]
    fn cursor_assets_have_pixels_and_valid_hotspots() {
        let tables: [&[[u8; 16]; 16]; 14] = [
            &cursor_assets::CURSOR_ARROW,
            &cursor_assets::CURSOR_IBEAM,
            &cursor_assets::CURSOR_WAIT,
            &cursor_assets::CURSOR_HAND,
            &cursor_assets::CURSOR_RESIZE_H,
            &cursor_assets::CURSOR_RESIZE_V,
            &cursor_assets::CURSOR_RESIZE_NWSE,
            &cursor_assets::CURSOR_RESIZE_NESW,
            &cursor_assets::CURSOR_MOVE,
            &cursor_assets::CURSOR_CROSSHAIR,
            &cursor_assets::CURSOR_NOT_ALLOWED,
            &cursor_assets::CURSOR_HELP,
            &cursor_assets::CURSOR_GRAB,
            &cursor_assets::CURSOR_GRABBING,
        ];
        for table in tables {
            assert!(table.iter().flatten().any(|&style| style != 0));
            assert!(table.iter().flatten().all(|&style| style <= 2));
        }
        assert_eq!(cursor_assets::CURSOR_HOTSPOTS.len(), tables.len());
        for &(x, y) in &cursor_assets::CURSOR_HOTSPOTS {
            assert!((0..16).contains(&x) && (0..16).contains(&y));
        }
    }

    #[test]
    fn resize_metrics_are_exposed_by_all_themes() {
        for (margin, grip) in [
            (Serenity.resize_margin(), Serenity.resize_grip()),
            (Cde.resize_margin(), Cde.resize_grip()),
            (Win95.resize_margin(), Win95.resize_grip()),
        ] {
            assert!(margin > 0 && margin <= 12);
            assert!(grip >= margin / 2 && grip <= 32);
        }
    }
}
