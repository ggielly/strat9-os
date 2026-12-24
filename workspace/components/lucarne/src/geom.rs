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

//! Rect geometry shared by the window manager and its damage tracking.
//!
//! Every computation is done in `i64` before casting back, so huge or
//! off-screen rects can neither overflow nor panic.

use lucarne_theme::serenity::Rect as ThemeRect;
use vasistas_protocol::Rect;

/// Accumulated damage of one input batch: at most two rects, else full.
#[derive(Debug)]
pub struct Damage {
    pub full: bool,
    pub any: bool,
    pub rects: [Rect; 2],
    pub count: usize,
    w: u32,
    h: u32,
}

impl Damage {
    pub fn new(w: u32, h: u32) -> Self {
        Self {
            full: false,
            any: false,
            rects: [Rect::default(); 2],
            count: 0,
            w,
            h,
        }
    }

    pub fn set_full(&mut self) {
        self.full = true;
        self.any = true;
    }

    pub fn add(&mut self, rect: Rect) {
        if self.full {
            return;
        }
        let x0 = rect.x.max(0) as i64;
        let y0 = rect.y.max(0) as i64;
        let x1 = (rect.x as i64 + rect.w as i64).min(self.w as i64);
        let y1 = (rect.y as i64 + rect.h as i64).min(self.h as i64);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let r = Rect {
            x: x0 as i32,
            y: y0 as i32,
            w: (x1 - x0) as u32,
            h: (y1 - y0) as u32,
        };
        self.any = true;
        if self.count == 0 {
            self.rects[0] = r;
            self.count = 1;
            return;
        }
        for slot in 0..self.count {
            if intersects(self.rects[slot], r) {
                self.rects[slot] = union(self.rects[slot], r);
                return;
            }
        }
        if self.count < self.rects.len() {
            self.rects[self.count] = r;
            self.count += 1;
        } else {
            self.set_full();
        }
    }

    pub fn merge(&mut self, other: Damage) {
        if other.full {
            self.set_full();
            return;
        }
        if !other.any {
            return;
        }
        for slot in 0..other.count {
            self.add(other.rects[slot]);
        }
    }
}

/// Axis-aligned overlap test (touching edges do not intersect).
pub fn intersects(a: Rect, b: Rect) -> bool {
    let (ax, ay) = (a.x as i64, a.y as i64);
    let (aw, ah) = (a.w as i64, a.h as i64);
    let (bx, by) = (b.x as i64, b.y as i64);
    let (bw, bh) = (b.w as i64, b.h as i64);
    ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah
}

/// Smallest rect covering both inputs, saturating at the `Rect` field limits.
pub fn union(a: Rect, b: Rect) -> Rect {
    let x = (a.x as i64).min(b.x as i64);
    let y = (a.y as i64).min(b.y as i64);
    let right = (a.x as i64 + a.w as i64).max(b.x as i64 + b.w as i64);
    let bottom = (a.y as i64 + a.h as i64).max(b.y as i64 + b.h as i64);
    Rect {
        x: x.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        y: y.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
        w: (right - x).clamp(0, u32::MAX as i64) as u32,
        h: (bottom - y).clamp(0, u32::MAX as i64) as u32,
    }
}

/// Point-in-rect test with the same half-open convention as `Damage`.
pub fn point_in(rect: ThemeRect, px: i32, py: i32) -> bool {
    let (x, y) = (rect.x as i64, rect.y as i64);
    let (w, h) = (rect.w as i64, rect.h as i64);
    let (px, py) = (px as i64, py as i64);
    px >= x && py >= y && px < x + w && py < y + h
}

/// Most window entries the taskbar draws (`paint_frame` uses a fixed array of
/// this size). 20 covers every `WinKind`; hit-testing clamps to the same
/// count so an entry that is not painted is never clickable.
pub const PANEL_MAX_ENTRIES: usize = 20;

/// Number of painted taskbar entries for `window_count` windows.
pub fn panel_entry_count(window_count: usize) -> usize {
    window_count.min(PANEL_MAX_ENTRIES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect { x, y, w, h }
    }

    #[test]
    fn add_clips_to_screen_and_sets_any() {
        let mut d = Damage::new(100, 100);
        assert!(!d.any);
        d.add(r(-10, -10, 20, 20));
        assert!(d.any);
        assert_eq!(d.count, 1);
        assert_eq!(d.rects[0], r(0, 0, 10, 10));
        // Fully off-screen: dropped.
        let mut d = Damage::new(100, 100);
        d.add(r(200, 200, 10, 10));
        assert!(!d.any);
        assert_eq!(d.count, 0);
    }

    #[test]
    fn intersecting_rects_merge_into_one() {
        let mut d = Damage::new(100, 100);
        d.add(r(10, 10, 10, 10));
        d.add(r(15, 15, 10, 10));
        assert_eq!(d.count, 1);
        assert_eq!(d.rects[0], r(10, 10, 15, 15));
    }

    #[test]
    fn third_disjoint_rect_falls_back_to_full() {
        let mut d = Damage::new(100, 100);
        d.add(r(10, 10, 10, 10));
        d.add(r(30, 10, 10, 10));
        assert!(!d.full);
        assert_eq!(d.count, 2);
        d.add(r(50, 10, 10, 10));
        assert!(d.full);
    }

    #[test]
    fn merge_of_rejected_damage_stays_empty() {
        // `other` was built for a larger screen: its rect is valid for it but
        // not for `self`, so merging must not claim `any`.
        let mut other = Damage::new(1000, 1000);
        other.add(r(500, 500, 10, 10));
        assert!(other.any);
        let mut d = Damage::new(10, 10);
        d.merge(other);
        assert!(!d.any);
        assert_eq!(d.count, 0);

        // A fully empty damage is a no-op.
        let mut d = Damage::new(10, 10);
        d.merge(Damage::new(10, 10));
        assert!(!d.any);

        // A full damage propagates.
        let mut full = Damage::new(10, 10);
        full.set_full();
        let mut d = Damage::new(10, 10);
        d.merge(full);
        assert!(d.full);
    }

    #[test]
    fn union_and_intersects_do_not_overflow() {
        let a = r(0, 0, 1, 1);
        let b = r(-5, 0, u32::MAX, 1);
        let u = union(a, b);
        assert_eq!(u.x, -5);
        assert_eq!(u.w, u32::MAX);
        assert!(intersects(a, b));
        // Touching edges do not intersect.
        assert!(!intersects(r(0, 0, 10, 10), r(10, 0, 10, 10)));
    }

    #[test]
    fn point_in_handles_large_coordinates() {
        let rect = ThemeRect {
            x: i32::MAX - 5,
            y: 0,
            w: 10,
            h: 10,
        };
        assert!(point_in(rect, i32::MAX, 5));
        assert!(!point_in(rect, i32::MAX - 6, 5));
        // Half-open: the right/bottom edge is excluded.
        let small = ThemeRect {
            x: 0,
            y: 0,
            w: 10,
            h: 10,
        };
        assert!(point_in(small, 9, 9));
        assert!(!point_in(small, 10, 0));
        assert!(!point_in(small, 0, 10));
    }

    #[test]
    fn panel_entry_count_matches_the_painted_array() {
        assert_eq!(panel_entry_count(0), 0);
        assert_eq!(panel_entry_count(3), 3);
        // The taskbar paints at most PANEL_MAX_ENTRIES; anything beyond must
        // not be reachable by a click.
        assert_eq!(PANEL_MAX_ENTRIES, 20);
        assert_eq!(panel_entry_count(19), 19);
        assert_eq!(panel_entry_count(PANEL_MAX_ENTRIES), PANEL_MAX_ENTRIES);
        assert_eq!(panel_entry_count(21), PANEL_MAX_ENTRIES);
    }
}
