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
//! Pure, bounded table-column sizing for resizable window headers.
//!
//! Every function works on a caller-owned `&mut [u32]` slice so both fixed
//! arrays and dynamic `Vec` layouts share the same arithmetic. All sums run
//! in `i64` with clamped inputs: widths never overflow `u32`, never exceed
//! [`MAX_COLUMN_W`], and never drop below the caller minimum. Column widths
//! are independent user values: shrinking a window keeps them and overflows
//! horizontally (for scrolling) instead of collapsing the user's layout.

use alloc::string::String;
use core::fmt::Write;

/// Smallest width a user-resized column may be reduced to.
pub const MIN_COLUMN_W: u32 = 32;

/// Largest width any column may reach (safety bound for arithmetic/memory).
pub const MAX_COLUMN_W: u32 = 4096;

/// Half-width in pixels of the header divider grab zone.
pub const COLUMN_GRIP_TOLERANCE: i32 = 4;

fn weight_at(weights: &[u32], index: usize) -> i64 {
    weights.get(index).copied().unwrap_or(1).max(1) as i64
}

fn clamp_bounds(min_w: u32) -> (i64, i64) {
    let hi = MAX_COLUMN_W as i64;
    let lo = (min_w.min(MAX_COLUMN_W)) as i64;
    (lo, hi)
}

/// Initialize `widths` proportionally to `weights`, with the last column
/// filling any remaining width. Respects `[min_w, MAX_COLUMN_W]`.
pub fn default_widths(widths: &mut [u32], total_w: u32, weights: &[u32], min_w: u32) {
    let n = widths.len();
    if n == 0 {
        return;
    }
    let (min, cap) = clamp_bounds(min_w);
    let total = total_w as i64;
    if n == 1 {
        widths[0] = total.clamp(0, cap) as u32;
        return;
    }
    let sum_weights: i64 = (0..n).map(|i| weight_at(weights, i)).sum();
    let enough_for_min = total >= min.saturating_mul(n as i64);
    let mut allocated = 0i64;
    for i in 0..n - 1 {
        let w = weight_at(weights, i);
        let raw = total.saturating_mul(w) / sum_weights.max(1);
        let remaining_cols = (n - 1 - i) as i64;
        let reserve = if enough_for_min {
            remaining_cols.saturating_mul(min)
        } else {
            0
        };
        let hi = (total - allocated - reserve).max(0).min(cap);
        let lo = if enough_for_min { min } else { 0 };
        let value = if hi >= lo {
            raw.clamp(lo, hi)
        } else {
            hi.max(0)
        };
        widths[i] = value.clamp(0, cap) as u32;
        allocated += value;
    }
    let last = (total - allocated).max(0).min(cap);
    widths[n - 1] = last as u32;
}

/// Fit existing `widths` into `viewport_w` using desktop table semantics:
/// every width is clamped to `[min_w, MAX_COLUMN_W]`; if their sum is below
/// `viewport_w` the last column expands to fill the viewport exactly; if the
/// sum is above `viewport_w` widths are kept and the table overflows
/// horizontally. No user width is shrunk.
pub fn fit_columns(widths: &mut [u32], viewport_w: u32, min_w: u32) {
    let n = widths.len();
    if n == 0 {
        return;
    }
    let (min, cap) = clamp_bounds(min_w);
    let mut sum = 0i64;
    for w in widths.iter_mut() {
        let v = (*w as i64).clamp(min, cap);
        *w = v as u32;
        sum += v;
    }
    let vp = viewport_w as i64;
    if sum < vp {
        let extra = vp - sum;
        let last = (widths[n - 1] as i64 + extra).min(cap);
        widths[n - 1] = last as u32;
    }
}

/// Return the divider index `i` (`0..widths.len() - 1`) whose right edge
/// (the cumulative right edge of column `i`) is nearest to `px` within
/// `tolerance`. Uses `i64` arithmetic so sums cannot overflow; an empty or
/// single-column table has no dividers.
pub fn hit_divider(widths: &[u32], x0: i32, px: i32, tolerance: i32) -> Option<usize> {
    if widths.len() < 2 {
        return None;
    }
    let tol = tolerance.max(0) as i64;
    let px = px as i64;
    let mut edge = x0 as i64;
    let mut best: Option<(usize, i64)> = None;
    for (i, &w) in widths[..widths.len() - 1].iter().enumerate() {
        edge = edge.saturating_add(w as i64);
        let distance = (px - edge).saturating_abs();
        if distance <= tol && best.is_none_or(|(_, d)| distance < d) {
            best = Some((i, distance));
        }
    }
    best.map(|(i, _)| i)
}

/// Drag divider `divider` by `delta` pixels. Only `widths[divider]` changes
/// (clamped to `[min_w, MAX_COLUMN_W]`); when the total becomes smaller than
/// `viewport_w` the last column expands to fill it. Larger totals overflow
/// and scroll. Returns true when any width changed.
pub fn drag_divider(
    widths: &mut [u32],
    divider: usize,
    delta: i32,
    viewport_w: u32,
    min_w: u32,
) -> bool {
    let n = widths.len();
    if n < 2 || divider >= n - 1 {
        return false;
    }
    let (min, cap) = clamp_bounds(min_w);
    let mut changed = false;
    for w in widths.iter_mut() {
        let v = (*w as i64).clamp(min, cap);
        if *w != v as u32 {
            *w = v as u32;
            changed = true;
        }
    }
    let desired = (widths[divider] as i64)
        .saturating_add(delta as i64)
        .clamp(min, cap);
    if widths[divider] as i64 != desired {
        widths[divider] = desired as u32;
        changed = true;
    }
    let sum: i64 = widths.iter().map(|&w| w as i64).sum();
    let vp = viewport_w as i64;
    if sum < vp {
        let last = (widths[n - 1] as i64 + (vp - sum)).min(cap);
        if widths[n - 1] as i64 != last {
            widths[n - 1] = last as u32;
            changed = true;
        }
    }
    changed
}

/// Total width of `widths`, saturating at `u32::MAX`.
pub fn content_width(widths: &[u32]) -> u32 {
    let sum: u64 = widths.iter().fold(0u64, |acc, &w| acc + w as u64);
    sum.min(u32::MAX as u64) as u32
}

/// Maximum horizontal scroll offset for `content_w` inside `viewport_w`.
pub fn max_scroll_content(content_w: u32, viewport_w: u32) -> u32 {
    content_w.saturating_sub(viewport_w)
}

/// Maximum horizontal scroll offset for `widths` inside `viewport_w`.
pub fn max_scroll_x(widths: &[u32], viewport_w: u32) -> u32 {
    max_scroll_content(content_width(widths), viewport_w)
}

/// Clamp a horizontal scroll offset to the table overflow.
pub fn clamp_scroll_x(scroll: u32, widths: &[u32], viewport_w: u32) -> u32 {
    scroll.min(max_scroll_x(widths, viewport_w))
}

/// Geometry of a horizontal scrollbar thumb: `(offset_from_arrow, width)`.
/// The offsets are relative to the inner track (after the 16 px arrows).
pub fn scrollbar_h_thumb(
    track_w: u32,
    content_w: u32,
    viewport_w: u32,
    scroll_x: u32,
) -> (i32, u32) {
    const ARROW: u32 = 16;
    let inner = track_w.saturating_sub(2 * ARROW);
    if inner == 0 {
        return (0, 0);
    }
    if viewport_w == 0 || content_w <= viewport_w {
        return (0, inner);
    }
    let inner_i = inner as i64;
    let content = content_w as i64;
    let page = viewport_w as i64;
    let min_thumb = inner_i.min(8);
    let thumb = (((page as i128 * inner_i as i128) / content as i128) as i64)
        .clamp(min_thumb, inner_i) as u32;
    let range = content - page;
    let denom = (inner_i - thumb as i64).max(0);
    let pos = if denom == 0 || range == 0 {
        0
    } else {
        let a = (scroll_x as i64).clamp(0, range) as i128;
        (a * denom as i128 / range as i128) as i64
    };
    (pos.clamp(0, i32::MAX as i64) as i32, thumb)
}

/// Auto-fit a single column width from its widest content (`max_text_px`
/// plus `padding`), bounded by `[min_w, max_w]` and [`MAX_COLUMN_W`].
pub fn auto_fit_width(max_text_px: u32, padding: u32, min_w: u32, max_w: u32) -> u32 {
    let hi = max_w.min(MAX_COLUMN_W);
    let lo = min_w.min(hi);
    max_text_px.saturating_add(padding).clamp(lo, hi)
}

/// Append `widths` as comma-separated decimal values to `out`.
pub fn format_widths(widths: &[u32], out: &mut String) {
    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}", w);
    }
}

/// Parse comma-separated widths into `out`, returning how many were stored.
/// Malformed entries are skipped; parsing is bounded by `out.len()`.
pub fn parse_widths(text: &str, out: &mut [u32]) -> usize {
    let mut count = 0usize;
    for part in text.split(',') {
        if count >= out.len() {
            break;
        }
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        let mut acc: u32 = 0;
        let mut ok = true;
        for b in t.bytes() {
            if b.is_ascii_digit() {
                acc = acc.saturating_mul(10).saturating_add((b - b'0') as u32);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            out[count] = acc;
            count += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_widths_proportional_and_last_fills() {
        let mut w = [0u32; 3];
        default_widths(&mut w, 400, &[2, 1, 1], 32);
        assert_eq!(w, [200, 100, 100]);
        let mut w = [0u32; 4];
        default_widths(&mut w, 501, &[1, 1, 1, 1], 32);
        assert_eq!(w, [125, 125, 125, 126]);
        let mut w = [0u32; 2];
        default_widths(&mut w, 100, &[1, 1], 32);
        assert_eq!(w, [50, 50]);
        let mut w = [0u32; 1];
        default_widths(&mut w, 77, &[5], 32);
        assert_eq!(w, [77]);
        default_widths(&mut [], 100, &[1], 32);
    }

    #[test]
    fn default_widths_respects_min_and_never_overflows() {
        let mut w = [0u32; 3];
        default_widths(&mut w, 180, &[10, 1, 1], 32);
        assert_eq!(w, [116, 32, 32]);
        let mut w = [0u32; 3];
        default_widths(&mut w, 60, &[1, 1, 1], 32);
        assert_eq!(w, [20, 20, 20]);
        let mut w = [0u32; 3];
        default_widths(&mut w, 0, &[1, 1, 1], 32);
        assert_eq!(w, [0, 0, 0]);
        let mut w = [0u32; 3];
        default_widths(&mut w, 90, &[0, 0, 0], 32);
        assert_eq!(w, [30, 30, 30]);
        let mut w = [0u32; 3];
        default_widths(&mut w, u32::MAX, &[u32::MAX, u32::MAX, u32::MAX], 32);
        assert_eq!(w, [MAX_COLUMN_W; 3]);
        let mut w = [0u32; 1];
        default_widths(&mut w, u32::MAX, &[1], 32);
        assert_eq!(w, [MAX_COLUMN_W]);
    }

    #[test]
    fn fit_columns_expands_last_and_keeps_overflow() {
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 400, 32);
        assert_eq!(w, [120, 80, 200]);
        // Shrinking below the sum keeps widths: overflow for scrolling.
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 260, 32);
        assert_eq!(w, [120, 80, 60]);
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 220, 32);
        assert_eq!(w, [120, 80, 60]);
        // Grow refits last column without touching prefix.
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 600, 32);
        assert_eq!(w, [120, 80, 400]);
    }

    #[test]
    fn fit_columns_clamps_individual_bounds() {
        let mut w = [10, 90, 3];
        fit_columns(&mut w, 300, 32);
        assert_eq!(w, [32, 90, 178]);
        let mut w = [5000, 10, 80];
        fit_columns(&mut w, 300, 32);
        assert_eq!(w, [MAX_COLUMN_W, 32, 80]);
        let mut w = [40];
        fit_columns(&mut w, 90, 32);
        assert_eq!(w, [90]);
        let mut w = [500];
        fit_columns(&mut w, 90, 32);
        assert_eq!(w, [500]);
        let mut w = [500, 500, 500];
        fit_columns(&mut w, 0, 32);
        assert_eq!(w, [500, 500, 500]);
        let mut w = [500];
        fit_columns(&mut w, 0, 32);
        assert_eq!(w, [500]);
        // Idempotent when already stable.
        let snapshot = w;
        fit_columns(&mut w, 0, 32);
        assert_eq!(w, snapshot);
        // Last column never exceeds MAX_COLUMN_W even for huge viewport.
        let mut w = [100, 100];
        fit_columns(&mut w, u32::MAX, 32);
        assert_eq!(w, [100, MAX_COLUMN_W]);
    }

    #[test]
    fn hit_divider_zones_and_tolerance() {
        let widths = [100, 50, 30];
        let x0 = 20;
        assert_eq!(hit_divider(&widths, x0, 120, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 116, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 124, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 115, 4), None);
        assert_eq!(hit_divider(&widths, x0, 125, 4), None);
        assert_eq!(hit_divider(&widths, x0, 170, 4), Some(1));
        assert_eq!(hit_divider(&widths, x0, 174, 4), Some(1));
        assert_eq!(hit_divider(&widths, x0, 200, 4), None);
        let narrow = [10, 10, 10];
        assert_eq!(hit_divider(&narrow, 0, 11, 4), Some(0));
        assert_eq!(hit_divider(&narrow, 0, 19, 4), Some(1));
        assert_eq!(hit_divider(&widths, x0, 120, 0), Some(0));
        assert_eq!(hit_divider(&widths, x0, 121, 0), None);
        assert_eq!(hit_divider(&widths, x0, 120, -3), Some(0));
        // Negative origin (horizontal scroll) still works.
        assert_eq!(hit_divider(&widths, x0 - 60, 60, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0 - 60, 110, 4), Some(1));
    }

    #[test]
    fn hit_divider_degenerate_and_overflow_safe() {
        assert_eq!(hit_divider(&[], 0, 0, 4), None);
        assert_eq!(hit_divider(&[100], 0, 100, 4), None);
        let huge = [u32::MAX, u32::MAX, u32::MAX];
        assert_eq!(hit_divider(&huge, i32::MAX, i32::MAX, i32::MAX), None);
        assert_eq!(hit_divider(&huge, i32::MIN, i32::MAX - 10, 1), None);
        assert_eq!(hit_divider(&huge, i32::MIN, i32::MAX, 1), Some(0));
        let small = [1, 1, 1];
        assert_eq!(hit_divider(&small, i32::MAX - 1, i32::MAX, 1), Some(0));
    }

    #[test]
    fn drag_divider_moves_independent_width_and_fills_viewport() {
        let mut w = [100, 100, 100];
        // Growing creates overflow; last column is not shrunk.
        assert!(drag_divider(&mut w, 0, 20, 300, 32));
        assert_eq!(w, [120, 100, 100]);
        // Shrinking below viewport expands last to fill.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, -30, 300, 32));
        assert_eq!(w, [70, 100, 130]);
        // Dragging last divider adjusts only column 1; overflow allowed.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 1, 40, 300, 32));
        assert_eq!(w, [100, 140, 100]);
        // Small shrink of last divider expands last back to viewport.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 1, -40, 300, 32));
        assert_eq!(w, [100, 60, 140]);
        // No-op delta returns false once fitted.
        let mut w = [100, 100, 100];
        assert!(!drag_divider(&mut w, 0, 0, 300, 32));
    }

    #[test]
    fn drag_divider_clamps_min_and_max_and_overflow() {
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, -1000, 300, 32));
        assert_eq!(w, [32, 100, 168]);
        // Drag beyond right edge creates overflow rather than shrinking peers.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, 1000, 300, 32));
        assert_eq!(w, [1100, 100, 100]);
        assert_eq!(content_width(&w), 1300);
        // Last divider can shrink its left column to min; last still valid.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 1, -1000, 300, 32));
        assert_eq!(w, [100, 32, 168]);
        // Huge deltas saturate without overflow.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, i32::MAX, 300, 32));
        assert_eq!(w, [MAX_COLUMN_W, 100, 100]);
        assert!(drag_divider(&mut w, 0, i32::MIN, 300, 32));
        assert_eq!(w, [32, 100, 168]);
        // Invalid divider or single column: no change.
        let mut w = [100, 100, 100];
        assert!(!drag_divider(&mut w, 2, 20, 300, 32));
        assert!(!drag_divider(&mut w, 99, 20, 300, 32));
        let mut one = [100];
        assert!(!drag_divider(&mut one, 0, 20, 300, 32));
        assert_eq!(one, [100]);
        assert!(!drag_divider(&mut [], 0, 10, 0, 32));
        // Degenerate zero widths still clamp to minimum.
        let mut z = [0, 0, 0];
        assert!(drag_divider(&mut z, 0, 10, 0, 32));
        assert_eq!(z, [42, 32, 32]);
    }

    #[test]
    fn content_and_horizontal_scroll_helpers() {
        let w = [120, 80, 200];
        assert_eq!(content_width(&w), 400);
        assert_eq!(max_scroll_x(&w, 300), 100);
        assert_eq!(max_scroll_x(&w, 400), 0);
        assert_eq!(max_scroll_x(&w, 600), 0);
        assert_eq!(clamp_scroll_x(150, &w, 300), 100);
        assert_eq!(clamp_scroll_x(40, &w, 300), 40);
        assert_eq!(clamp_scroll_x(40, &w, 600), 0);
        assert_eq!(content_width(&[u32::MAX, u32::MAX]), u32::MAX);
        assert_eq!(max_scroll_x(&[u32::MAX, u32::MAX], 10), u32::MAX - 10);
    }

    #[test]
    fn horizontal_scrollbar_thumb_geometry() {
        // Degenerate / no overflow: thumb fills inner track.
        assert_eq!(scrollbar_h_thumb(32, 100, 100, 0), (0, 0));
        assert_eq!(scrollbar_h_thumb(40, 100, 100, 0), (0, 8));
        assert_eq!(scrollbar_h_thumb(132, 100, 100, 0), (0, 100));
        // Overflow: half page -> half thumb at start.
        let (off, tw) = scrollbar_h_thumb(132, 200, 100, 0);
        assert_eq!((off, tw), (0, 50));
        let (off, tw) = scrollbar_h_thumb(132, 200, 100, 50);
        assert_eq!((off, tw), (25, 50));
        let (off, tw) = scrollbar_h_thumb(132, 200, 100, 100);
        assert_eq!((off, tw), (50, 50));
        // Out-of-range scroll clamps.
        let (off, _) = scrollbar_h_thumb(132, 200, 100, 9999);
        assert_eq!(off, 50);
        // Tiny page keeps the minimum 8 px thumb.
        let (_, tw) = scrollbar_h_thumb(132, 100_000, 10, 0);
        assert_eq!(tw, 8);
        // Zero width track is safe.
        assert_eq!(scrollbar_h_thumb(0, 200, 100, 0), (0, 0));
        assert_eq!(
            scrollbar_h_thumb(u32::MAX, u32::MAX, 1, u32::MAX),
            (i32::MAX, 8)
        );
    }

    #[test]
    fn auto_fit_width_bounds_and_saturation() {
        assert_eq!(auto_fit_width(50, 12, 32, 400), 62);
        assert_eq!(auto_fit_width(10, 12, 32, 400), 32);
        assert_eq!(auto_fit_width(9000, 12, 32, 400), 400);
        assert_eq!(auto_fit_width(9000, 12, 32, 100_000), MAX_COLUMN_W);
        assert_eq!(auto_fit_width(u32::MAX, 12, 32, MAX_COLUMN_W), MAX_COLUMN_W);
        // Inverted bounds cannot panic.
        assert_eq!(auto_fit_width(100, 12, 200, 100), 100);
    }

    #[test]
    fn width_serialization_roundtrip_and_malformed() {
        let mut s = String::new();
        format_widths(&[120, 32, 4096], &mut s);
        assert_eq!(s, "120,32,4096");
        let mut out = [0u32; 4];
        assert_eq!(parse_widths(&s, &mut out), 3);
        assert_eq!(&out[..3], &[120, 32, 4096]);
        // Bounded by output length.
        let mut two = [0u32; 2];
        assert_eq!(parse_widths("1,2,3,4", &mut two), 2);
        assert_eq!(two, [1, 2]);
        // Whitespace, empty fields and malformed entries are skipped.
        let mut out = [9u32; 4];
        assert_eq!(parse_widths(" 10 , , x ,20, 30 ", &mut out), 3);
        assert_eq!(&out[..3], &[10, 20, 30]);
        // Saturation and non-digit rejection.
        let mut out = [0u32; 1];
        assert_eq!(parse_widths("99999999999999999999", &mut out), 1);
        assert_eq!(out[0], u32::MAX);
        let mut out = [0u32; 1];
        assert_eq!(parse_widths("-5,12x", &mut out), 0);
        assert_eq!(parse_widths("", &mut out), 0);
        assert_eq!(parse_widths("1", &mut []), 0);
    }
}
