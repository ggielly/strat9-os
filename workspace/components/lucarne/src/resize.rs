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

//! Bounded eight-way window resizing geometry.
//!
//! `hit_edges` maps a pointer position onto the outer resize margin of a
//! frame; `apply_resize` applies an anchored resize (Windows/X11 style: the
//! opposite edge stays fixed while the dragged edge follows the pointer),
//! clamped to a minimum frame size and to the work area. All arithmetic is
//! done in `i64` with clamped inputs, so huge drags and degenerate rects can
//! neither overflow nor produce negative dimensions.

use lucarne_theme::serenity::Rect as ThemeRect;

/// Bitmask of the frame edges currently being dragged.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ResizeEdges(u8);

impl ResizeEdges {
    pub const NONE: Self = Self(0);
    pub const N: Self = Self(1 << 0);
    pub const S: Self = Self(1 << 1);
    pub const E: Self = Self(1 << 2);
    pub const W: Self = Self(1 << 3);
    pub const NE: Self = Self(Self::N.0 | Self::E.0);
    pub const NW: Self = Self(Self::N.0 | Self::W.0);
    pub const SE: Self = Self(Self::S.0 | Self::E.0);
    pub const SW: Self = Self(Self::S.0 | Self::W.0);

    /// True when no edge is selected.
    pub const fn empty(self) -> bool {
        self.0 == 0
    }

    /// True when every edge in `other` is present in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Combine two edge sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// True when the set names at least one vertical and one horizontal edge.
    pub const fn is_corner(self) -> bool {
        (self.0 & (Self::N.0 | Self::S.0)) != 0 && (self.0 & (Self::E.0 | Self::W.0)) != 0
    }
}

/// Pointer shape implied by a set of resize edges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ResizeCursor {
    /// East/west edges: horizontal double arrow.
    Horizontal,
    /// North/south edges: vertical double arrow.
    Vertical,
    /// NW or SE corner: NW-SE diagonal double arrow.
    Nwse,
    /// NE or SW corner: NE-SW diagonal double arrow.
    Nesw,
}

impl ResizeCursor {
    /// Protocol `SET_CURSOR_SHAPE` value for this cursor (3..=6, matching
    /// `vasistas_protocol::CURSOR_SHAPE_RESIZE_*` without depending on it).
    pub const fn shape_id(self) -> u8 {
        match self {
            ResizeCursor::Horizontal => 3,
            ResizeCursor::Vertical => 4,
            ResizeCursor::Nwse => 5,
            ResizeCursor::Nesw => 6,
        }
    }
}

/// Map an edge set onto its resize cursor, or `None` when no edge is active.
pub fn cursor_for_edges(edges: ResizeEdges) -> Option<ResizeCursor> {
    let horiz = edges.contains(ResizeEdges::E) || edges.contains(ResizeEdges::W);
    let vert = edges.contains(ResizeEdges::N) || edges.contains(ResizeEdges::S);
    match (horiz, vert) {
        (false, false) => None,
        (true, false) => Some(ResizeCursor::Horizontal),
        (false, true) => Some(ResizeCursor::Vertical),
        (true, true) => {
            if edges.contains(ResizeEdges::NW) || edges.contains(ResizeEdges::SE) {
                Some(ResizeCursor::Nwse)
            } else {
                Some(ResizeCursor::Nesw)
            }
        }
    }
}

fn clamp_i32(v: i64) -> i32 {
    v.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Resize edges under `(px, py)`, using an outer margin straddling the frame
/// border. Returns an empty set outside the expanded frame, for zero-sized
/// frames, or when `margin <= 0`. Corners report both adjacent edges; the
/// effective margin is clamped per axis so the two bands never overlap.
pub fn hit_edges(frame: ThemeRect, px: i32, py: i32, margin: i32) -> ResizeEdges {
    let (fx, fy) = (frame.x as i64, frame.y as i64);
    let (fw, fh) = (frame.w as i64, frame.h as i64);
    if fw <= 0 || fh <= 0 {
        return ResizeEdges::NONE;
    }
    let m = margin.max(0) as i64;
    if m == 0 {
        return ResizeEdges::NONE;
    }
    let (px, py) = (px as i64, py as i64);
    if px < fx - m || px >= fx + fw + m || py < fy - m || py >= fy + fh + m {
        return ResizeEdges::NONE;
    }
    let mx = m.min(fw / 2);
    let my = m.min(fh / 2);
    let mut edges = ResizeEdges::NONE;
    if mx > 0 {
        if px < fx + mx {
            edges = edges.union(ResizeEdges::W);
        } else if px >= fx + fw - mx {
            edges = edges.union(ResizeEdges::E);
        }
    }
    if my > 0 {
        if py < fy + my {
            edges = edges.union(ResizeEdges::N);
        } else if py >= fy + fh - my {
            edges = edges.union(ResizeEdges::S);
        }
    }
    edges
}

fn resize_axis(
    start_lo: i64,
    start_len: i64,
    lo_edge: bool,
    hi_edge: bool,
    delta: i64,
    min_len: i64,
    bound_lo: i64,
    bound_len: i64,
) -> (i64, i64) {
    let blen = bound_len.max(0);
    let bound_hi = bound_lo + blen;
    let m = min_len.clamp(0, blen);
    let start_len = start_len.max(0);
    let start_hi = start_lo + start_len;

    if !lo_edge && !hi_edge {
        let width = start_len.clamp(m, blen);
        let max_lo = (bound_hi - width).max(bound_lo);
        return (start_lo.clamp(bound_lo, max_lo), width);
    }

    let low = if lo_edge { start_lo + delta } else { start_lo };
    let high = if hi_edge { start_hi + delta } else { start_hi };

    if hi_edge && !lo_edge {
        // Right/bottom edge dragged: the left/top edge is the anchor.
        let anchor = start_lo.clamp(bound_lo, (bound_hi - m).max(bound_lo));
        let max_w = (bound_hi - anchor).max(0);
        let width = (high - anchor).max(0).clamp(m.min(max_w), max_w);
        (anchor, width)
    } else if lo_edge && !hi_edge {
        // Left/top edge dragged: the right/bottom edge is the anchor.
        let anchor = start_hi.clamp((bound_lo + m).min(bound_hi), bound_hi);
        let max_w = (anchor - bound_lo).max(0);
        let width = (anchor - low).max(0).clamp(m.min(max_w), max_w);
        (anchor - width, width)
    } else {
        // Both edges selected: translate the interval, then bound it.
        let width = (high - low).max(0).clamp(m, blen);
        let max_lo = (bound_hi - width).max(bound_lo);
        (low.clamp(bound_lo, max_lo), width)
    }
}

/// Apply an anchored resize to `start` for the selected `edges` and pointer
/// delta `(dx, dy)`. The result is always inside `bounds`, at least
/// `(min_w, min_h)` unless the bounds themselves are smaller, and has
/// non-negative dimensions. Huge deltas saturate at the bounds; an empty edge
/// set returns `start` unchanged.
pub fn apply_resize(
    start: ThemeRect,
    edges: ResizeEdges,
    dx: i32,
    dy: i32,
    min_w: u32,
    min_h: u32,
    bounds: ThemeRect,
) -> ThemeRect {
    if edges.empty() {
        return start;
    }
    let (nx, nw) = resize_axis(
        start.x as i64,
        start.w as i64,
        edges.contains(ResizeEdges::W),
        edges.contains(ResizeEdges::E),
        dx as i64,
        min_w as i64,
        bounds.x as i64,
        bounds.w as i64,
    );
    let (ny, nh) = resize_axis(
        start.y as i64,
        start.h as i64,
        edges.contains(ResizeEdges::N),
        edges.contains(ResizeEdges::S),
        dy as i64,
        min_h as i64,
        bounds.y as i64,
        bounds.h as i64,
    );
    ThemeRect {
        x: clamp_i32(nx),
        y: clamp_i32(ny),
        w: nw.clamp(0, u32::MAX as i64) as u32,
        h: nh.clamp(0, u32::MAX as i64) as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(x: i32, y: i32, w: u32, h: u32) -> ThemeRect {
        ThemeRect { x, y, w, h }
    }

    #[test]
    fn cursor_for_edges_maps_edges_and_corners() {
        assert_eq!(cursor_for_edges(ResizeEdges::NONE), None);
        assert_eq!(
            cursor_for_edges(ResizeEdges::W),
            Some(ResizeCursor::Horizontal)
        );
        assert_eq!(
            cursor_for_edges(ResizeEdges::E),
            Some(ResizeCursor::Horizontal)
        );
        assert_eq!(
            cursor_for_edges(ResizeEdges::N),
            Some(ResizeCursor::Vertical)
        );
        assert_eq!(
            cursor_for_edges(ResizeEdges::S),
            Some(ResizeCursor::Vertical)
        );
        assert_eq!(cursor_for_edges(ResizeEdges::NW), Some(ResizeCursor::Nwse));
        assert_eq!(cursor_for_edges(ResizeEdges::SE), Some(ResizeCursor::Nwse));
        assert_eq!(cursor_for_edges(ResizeEdges::NE), Some(ResizeCursor::Nesw));
        assert_eq!(cursor_for_edges(ResizeEdges::SW), Some(ResizeCursor::Nesw));
        // Protocol shape ids 3..=6.
        assert_eq!(ResizeCursor::Horizontal.shape_id(), 3);
        assert_eq!(ResizeCursor::Vertical.shape_id(), 4);
        assert_eq!(ResizeCursor::Nwse.shape_id(), 5);
        assert_eq!(ResizeCursor::Nesw.shape_id(), 6);
    }

    #[test]
    fn edges_combinations_and_predicates() {
        assert!(ResizeEdges::NONE.empty());
        assert!(!ResizeEdges::N.empty());
        let se = ResizeEdges::S.union(ResizeEdges::E);
        assert_eq!(se, ResizeEdges::SE);
        assert!(se.contains(ResizeEdges::S));
        assert!(se.contains(ResizeEdges::E));
        assert!(!se.contains(ResizeEdges::N));
        assert!(se.is_corner());
        assert!(ResizeEdges::NW.is_corner());
        assert!(!ResizeEdges::N.is_corner());
        assert!(!ResizeEdges::E.is_corner());
        assert!(!ResizeEdges::NONE.is_corner());
    }

    #[test]
    fn hit_edges_reports_edges_and_corners() {
        let frame = r(100, 100, 200, 150);
        let m = 6;
        assert_eq!(hit_edges(frame, 102, 150, m), ResizeEdges::W);
        assert_eq!(hit_edges(frame, 298, 150, m), ResizeEdges::E);
        assert_eq!(hit_edges(frame, 200, 102, m), ResizeEdges::N);
        assert_eq!(hit_edges(frame, 200, 248, m), ResizeEdges::S);
        assert_eq!(hit_edges(frame, 102, 102, m), ResizeEdges::NW);
        assert_eq!(hit_edges(frame, 298, 102, m), ResizeEdges::NE);
        assert_eq!(hit_edges(frame, 102, 248, m), ResizeEdges::SW);
        assert_eq!(hit_edges(frame, 298, 248, m), ResizeEdges::SE);
        // Interior center: no edge.
        assert_eq!(hit_edges(frame, 200, 175, m), ResizeEdges::NONE);
        // Just outside the outer margin: nothing.
        assert_eq!(hit_edges(frame, 93, 150, m), ResizeEdges::NONE);
        assert_eq!(hit_edges(frame, 306, 150, m), ResizeEdges::NONE);
    }

    #[test]
    fn hit_edges_handles_degenerate_and_clamped_margin() {
        let tiny = r(10, 10, 4, 4);
        // Huge margin is clamped per axis; the centre still selects both
        // opposing edges only if both fit? A 4 px frame gives 2 px bands.
        let edges = hit_edges(tiny, 11, 11, 1000);
        assert_eq!(edges, ResizeEdges::NW);
        assert_eq!(hit_edges(tiny, 12, 12, 1000), ResizeEdges::SE);
        assert_eq!(hit_edges(tiny, 12, 12, 0), ResizeEdges::NONE);
        assert_eq!(hit_edges(tiny, 12, 12, -5), ResizeEdges::NONE);
        assert_eq!(hit_edges(r(0, 0, 0, 10), 0, 0, 6), ResizeEdges::NONE);
        assert_eq!(hit_edges(r(0, 0, 10, 0), 0, 0, 6), ResizeEdges::NONE);
        // i32 boundary frame does not overflow.
        let edge = r(i32::MAX - 1, i32::MIN, 2, 2);
        assert_eq!(hit_edges(edge, i32::MAX, i32::MIN, 1), ResizeEdges::NE);
    }

    #[test]
    fn east_south_grow_and_shrink_anchor_opposite_edges() {
        let start = r(100, 100, 200, 150);
        let bounds = r(0, 0, 800, 600);
        let e = apply_resize(start, ResizeEdges::E, 50, 0, 100, 80, bounds);
        assert_eq!(e, r(100, 100, 250, 150));
        let e = apply_resize(start, ResizeEdges::E, -50, 0, 100, 80, bounds);
        assert_eq!(e, r(100, 100, 150, 150));
        let s = apply_resize(start, ResizeEdges::S, 0, 40, 100, 80, bounds);
        assert_eq!(s, r(100, 100, 200, 190));
        let se = apply_resize(start, ResizeEdges::SE, 25, -30, 100, 80, bounds);
        assert_eq!(se, r(100, 100, 225, 120));
        // Other edges untouched for single-axis resizes.
        assert_eq!(
            apply_resize(start, ResizeEdges::E, 0, 999, 1, 1, bounds).h,
            150
        );
        assert_eq!(
            apply_resize(start, ResizeEdges::S, 999, 0, 1, 1, bounds).w,
            200
        );
    }

    #[test]
    fn west_north_grow_from_left_top_and_shrink() {
        let start = r(100, 100, 200, 150);
        let bounds = r(0, 0, 800, 600);
        // Expanding from the left keeps the right edge at x = 300.
        let w = apply_resize(start, ResizeEdges::W, -40, 0, 100, 80, bounds);
        assert_eq!(w, r(60, 100, 240, 150));
        assert_eq!(w.x + w.w as i32, 300);
        // Shrinking from the left keeps the right edge too.
        let w = apply_resize(start, ResizeEdges::W, 60, 0, 100, 80, bounds);
        assert_eq!(w, r(160, 100, 140, 150));
        assert_eq!(w.x + w.w as i32, 300);
        // Expanding from the top keeps the bottom edge at y = 250.
        let n = apply_resize(start, ResizeEdges::N, 0, -30, 100, 80, bounds);
        assert_eq!(n, r(100, 70, 200, 180));
        assert_eq!(n.y + n.h as i32, 250);
        // North-west corner moves both.
        let nw = apply_resize(start, ResizeEdges::NW, -20, -10, 100, 80, bounds);
        assert_eq!(nw, r(80, 90, 220, 160));
        assert_eq!(nw.x + nw.w as i32, 300);
        assert_eq!(nw.y + nw.h as i32, 250);
    }

    #[test]
    fn min_size_is_enforced_on_the_dragged_side() {
        let start = r(100, 100, 200, 150);
        let bounds = r(0, 0, 800, 600);
        let e = apply_resize(start, ResizeEdges::E, -500, 0, 120, 90, bounds);
        assert_eq!(e, r(100, 100, 120, 150));
        let w = apply_resize(start, ResizeEdges::W, 500, 0, 120, 90, bounds);
        assert_eq!(w, r(180, 100, 120, 150));
        let s = apply_resize(start, ResizeEdges::S, 0, -500, 120, 90, bounds);
        assert_eq!(s, r(100, 100, 200, 90));
        let n = apply_resize(start, ResizeEdges::N, 0, 500, 120, 90, bounds);
        assert_eq!(n, r(100, 160, 200, 90));
    }

    #[test]
    fn bounds_clamp_all_edges_and_never_overflow_bounds() {
        let start = r(100, 100, 200, 150);
        let bounds = r(0, 0, 400, 300);
        // E cannot pass the right bound (x=400).
        let e = apply_resize(start, ResizeEdges::E, 500, 0, 100, 80, bounds);
        assert_eq!(e, r(100, 100, 300, 150));
        // S cannot pass the bottom bound (y=300).
        let s = apply_resize(start, ResizeEdges::S, 0, 500, 100, 80, bounds);
        assert_eq!(s, r(100, 100, 200, 200));
        // W cannot pass the left bound (x=0), right stays at 300.
        let w = apply_resize(start, ResizeEdges::W, -500, 0, 100, 80, bounds);
        assert_eq!(w, r(0, 100, 300, 150));
        // N cannot pass the top bound (y=0), bottom stays at 250.
        let n = apply_resize(start, ResizeEdges::N, 0, -500, 100, 80, bounds);
        assert_eq!(n, r(100, 0, 200, 250));
        // North-west clamped to the top-left corner.
        let nw = apply_resize(start, ResizeEdges::NW, -500, -500, 100, 80, bounds);
        assert_eq!(nw, r(0, 0, 300, 250));
        // South-east cannot exceed bounds.
        let se = apply_resize(start, ResizeEdges::SE, 500, 500, 100, 80, bounds);
        assert_eq!(se, r(100, 100, 300, 200));
    }

    #[test]
    fn huge_deltas_and_degenerate_bounds_are_safe() {
        let start = r(50, 60, 200, 150);
        let bounds = r(0, 0, 640, 480);
        let se = apply_resize(start, ResizeEdges::SE, i32::MAX, i32::MAX, 100, 80, bounds);
        assert_eq!(se, r(50, 60, 590, 420));
        let nw = apply_resize(start, ResizeEdges::NW, i32::MIN, i32::MIN, 100, 80, bounds);
        assert_eq!(nw, r(0, 0, 250, 210));

        // Empty edges: unchanged even if start is outside bounds.
        let outside = r(-20, -20, 100, 100);
        assert_eq!(
            apply_resize(outside, ResizeEdges::NONE, 10, 10, 50, 50, bounds),
            outside
        );

        // Bounds smaller than the minimum: clamped to bounds, no negative.
        let tiny = r(0, 0, 10, 10);
        let res = apply_resize(start, ResizeEdges::SE, 500, 500, 100, 80, tiny);
        assert_eq!(res, r(0, 0, 10, 10));
        let zero = r(5, 5, 0, 0);
        let res = apply_resize(start, ResizeEdges::NW, -500, -500, 100, 80, zero);
        assert_eq!((res.x, res.y, res.w, res.h), (5, 5, 0, 0));

        // Zero-sized start expanded from a corner.
        let zero_start = r(10, 10, 0, 0);
        let res = apply_resize(zero_start, ResizeEdges::E, 100, 0, 50, 80, bounds);
        assert_eq!(res, r(10, 10, 100, 80));
    }

    #[test]
    fn both_opposing_edges_translate_within_bounds() {
        let start = r(100, 100, 200, 150);
        let bounds = r(0, 0, 500, 400);
        let both = ResizeEdges::N.union(ResizeEdges::S);
        let res = apply_resize(start, both, 0, 20, 100, 80, bounds);
        // Both opposing edges move together: a bounded translation.
        assert_eq!(res, r(100, 120, 200, 150));
        let both = ResizeEdges::W.union(ResizeEdges::E);
        let res = apply_resize(start, both, 30, 0, 100, 80, bounds);
        assert_eq!(res, r(130, 100, 200, 150));
    }
}
