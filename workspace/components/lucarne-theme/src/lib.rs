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
//! this crate — the compositor/backend remains a bounded shared-pixel and DMG2
//! encoder (§2.1 of `docs/GUI_AUDIT_2026-11.md`). The crate is dependency-free,
//! `no_std` and allocation-free: a theme draws into any clipped pixel target.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod cde;
pub mod cde_assets;
pub mod serenity;
mod text;

/// A desktop theme. One implementation per look (`serenity`, `cde`).
pub trait Theme {
    fn metrics(&self) -> serenity::Metrics;
    fn palette(&self) -> &'static serenity::Palette;
    fn paint_desktop<T: serenity::Target>(&self, t: &mut T, rect: serenity::Rect);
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

    fn paint_desktop<T: serenity::Target>(&self, t: &mut T, rect: serenity::Rect) {
        serenity::paint_desktop(t, rect);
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
};

/// CDE / Motif metrics: 5 px resize border, 22 px title bar, 16 px buttons.
pub const CDE_METRICS: serenity::Metrics = serenity::Metrics {
    border: cde::BORDER,
    title_h: cde::TITLE_H,
    button: cde::SYS_BTN,
};

/// The CDE / Motif look (ported from the AIX X11.Dt reverse).
#[derive(Clone, Copy, Default)]
pub struct Cde;

impl Theme for Cde {
    fn metrics(&self) -> serenity::Metrics {
        CDE_METRICS
    }

    fn palette(&self) -> &'static serenity::Palette {
        &CDE_PALETTE
    }

    fn paint_desktop<T: serenity::Target>(&self, t: &mut T, _rect: serenity::Rect) {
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
}
