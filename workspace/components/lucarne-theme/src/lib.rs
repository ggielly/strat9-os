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
}
