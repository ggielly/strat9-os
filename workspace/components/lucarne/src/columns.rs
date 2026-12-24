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
//! in `i64` with clamped inputs: widths never overflow `u32`, the prefix
//! never exceeds `total_w`, and the last column always absorbs the
//! remaining width. A zero total width degenerates to all-zero widths.

/// Smallest width a user-resized column may be reduced to.
pub const MIN_COLUMN_W: u32 = 32;

/// Half-width in pixels of the header divider grab zone.
pub const COLUMN_GRIP_TOLERANCE: i32 = 4;

fn weight_at(weights: &[u32], index: usize) -> i64 {
    weights.get(index).copied().unwrap_or(1).max(1) as i64
}

/// Initialize `widths` proportionally to `weights`, with the last column
/// filling the remaining width. Every width is bounded below by `min_w`
/// when `total_w` can afford it; otherwise widths shrink proportionally and
/// never sum past `total_w`.
pub fn default_widths(widths: &mut [u32], total_w: u32, weights: &[u32], min_w: u32) {
    let n = widths.len();
    if n == 0 {
        return;
    }
    let total = total_w as i64;
    let min = min_w as i64;
    if n == 1 {
        widths[0] = total_w;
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
        let hi = (total - allocated - reserve).max(0);
        let lo = if enough_for_min { min } else { 0 };
        let value = if hi >= lo {
            raw.clamp(lo, hi)
        } else {
            hi.max(0)
        };
        widths[i] = value.clamp(0, u32::MAX as i64) as u32;
        allocated += value;
    }
    let last = (total - allocated).max(0);
    widths[n - 1] = last.clamp(0, u32::MAX as i64) as u32;
}

/// Fit existing `widths` into `total_w`: user prefix widths are preserved
/// (clamped to `min_w` and to what leaves room for the following columns)
/// and the last column takes the exact remainder. Returns whether any width
/// changed.
fn fit_columns_inner(widths: &mut [u32], total_w: u32, min_w: u32) -> bool {
    let n = widths.len();
    if n == 0 {
        return false;
    }
    let total = total_w as i64;
    let min = min_w as i64;
    if n == 1 {
        let new = total_w;
        let changed = widths[0] != new;
        widths[0] = new;
        return changed;
    }
    if total <= 0 {
        let mut changed = false;
        for w in widths.iter_mut() {
            if *w != 0 {
                *w = 0;
                changed = true;
            }
        }
        return changed;
    }
    let enough_for_min = total >= min.saturating_mul(n as i64);
    let mut changed = false;
    let mut allocated = 0i64;
    for i in 0..n - 1 {
        let remaining_cols = (n - 1 - i) as i64;
        let reserve = if enough_for_min {
            remaining_cols.saturating_mul(min)
        } else {
            0
        };
        let hi = (total - allocated - reserve).max(0);
        let lo = if enough_for_min { min } else { 0 };
        let old = widths[i] as i64;
        let value = if hi >= lo {
            old.clamp(lo, hi)
        } else {
            hi.max(0)
        };
        let value_u32 = value.clamp(0, u32::MAX as i64) as u32;
        if widths[i] != value_u32 {
            widths[i] = value_u32;
            changed = true;
        }
        allocated += value;
    }
    let last = (total - allocated).max(0).clamp(0, u32::MAX as i64) as u32;
    if widths[n - 1] != last {
        widths[n - 1] = last;
        changed = true;
    }
    changed
}

/// Fit `widths` into `total_w`: keep the user prefix widths, clamp the
/// prefix so the last column keeps at least `min_w` when space allows, and
/// give the last column the exact remaining width. Never overflows or
/// degenerates into a zero total unless `total_w == 0`.
pub fn fit_columns(widths: &mut [u32], total_w: u32, min_w: u32) {
    let _ = fit_columns_inner(widths, total_w, min_w);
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

/// Drag divider `divider` by `delta` pixels. Widths are first fitted to
/// `total_w`; the dragged column is clamped to `[min_w, max]` where `max`
/// leaves `min_w` to the last column, and the last column is recomputed to
/// fill `total_w`. Returns true when any width changed.
pub fn drag_divider(
    widths: &mut [u32],
    divider: usize,
    delta: i32,
    total_w: u32,
    min_w: u32,
) -> bool {
    let n = widths.len();
    if n < 2 || divider >= n - 1 {
        return false;
    }
    let mut changed = fit_columns_inner(widths, total_w, min_w);
    let total = total_w as i64;
    let min = min_w as i64;
    let mut prefix: i64 = 0;
    let mut middle: i64 = 0;
    for (i, &w) in widths.iter().enumerate() {
        if i < divider {
            prefix += w as i64;
        } else if i > divider && i < n - 1 {
            middle += w as i64;
        }
    }
    let max_for_dragged = (total - prefix - middle - min).max(0);
    let min_for_dragged = min.min(max_for_dragged).max(0);
    let desired = (widths[divider] as i64).saturating_add(delta as i64);
    let new_width = if max_for_dragged >= min_for_dragged {
        desired.clamp(min_for_dragged, max_for_dragged)
    } else {
        max_for_dragged
    };
    let new_width_u32 = new_width.clamp(0, u32::MAX as i64) as u32;
    if widths[divider] != new_width_u32 {
        widths[divider] = new_width_u32;
        changed = true;
    }
    let new_last = (total - prefix - middle - new_width)
        .max(0)
        .clamp(0, u32::MAX as i64) as u32;
    if widths[n - 1] != new_last {
        widths[n - 1] = new_last;
        changed = true;
    }
    changed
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
        // Floor division on the prefix, last absorbs the remainder.
        assert_eq!(w.iter().map(|&x| x as u32).sum::<u32>(), 501);
        assert_eq!(w, [125, 125, 125, 126]);
        let mut w = [0u32; 2];
        default_widths(&mut w, 100, &[1, 1], 32);
        assert_eq!(w, [50, 50]);
        // Single column takes everything.
        let mut w = [0u32; 1];
        default_widths(&mut w, 77, &[5], 32);
        assert_eq!(w, [77]);
        // Empty slice is a no-op.
        default_widths(&mut [], 100, &[1], 32);
    }

    #[test]
    fn default_widths_respects_min_and_never_overflows() {
        let mut w = [0u32; 3];
        default_widths(&mut w, 180, &[10, 1, 1], 32);
        assert_eq!(w, [116, 32, 32]);
        // Too narrow for every minimum: proportional, sum exact.
        let mut w = [0u32; 3];
        default_widths(&mut w, 60, &[1, 1, 1], 32);
        assert_eq!(w, [20, 20, 20]);
        let mut w = [0u32; 3];
        default_widths(&mut w, 0, &[1, 1, 1], 32);
        assert_eq!(w, [0, 0, 0]);
        // Zero weights fall back to equal weighting.
        let mut w = [0u32; 3];
        default_widths(&mut w, 90, &[0, 0, 0], 32);
        assert_eq!(w, [30, 30, 30]);
        // Huge total does not overflow u32 fields.
        let mut w = [0u32; 3];
        default_widths(&mut w, u32::MAX, &[u32::MAX, u32::MAX, u32::MAX], 32);
        assert_eq!(w.iter().map(|&x| x as u64).sum::<u64>(), u32::MAX as u64);
    }

    #[test]
    fn fit_columns_keeps_prefix_and_fills_last() {
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 400, 32);
        assert_eq!(w, [120, 80, 200]);
        // Shrink: user prefix preserved, last clamps to min.
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 260, 32);
        assert_eq!(w, [120, 80, 60]);
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 220, 32);
        assert_eq!(w, [120, 68, 32]);
        // Grow refits last column without touching prefix.
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 600, 32);
        assert_eq!(w, [120, 80, 400]);
    }

    #[test]
    fn fit_columns_narrow_and_degenerate() {
        let mut w = [120, 80, 60];
        fit_columns(&mut w, 200, 32);
        assert_eq!(w, [120, 48, 32]);
        // Too narrow for every min: clamp prefix to leave room, last >= 0.
        let mut w = [500, 500, 500];
        fit_columns(&mut w, 60, 32);
        assert_eq!(w, [60, 0, 0]);
        let mut w = [500, 500, 500];
        fit_columns(&mut w, 0, 32);
        assert_eq!(w, [0, 0, 0]);
        let mut w = [500];
        fit_columns(&mut w, 90, 32);
        assert_eq!(w, [90]);
        let mut w = [500, 500, 500];
        fit_columns(&mut w, u32::MAX, 32);
        assert_eq!(w.iter().map(|&x| x as u64).sum::<u64>(), u32::MAX as u64);
        // Repeated fitting is idempotent.
        let snapshot = w;
        fit_columns(&mut w, u32::MAX, 32);
        assert_eq!(w, snapshot);
    }

    #[test]
    fn hit_divider_zones_and_tolerance() {
        let widths = [100, 50, 30];
        let x0 = 20;
        // Edges are at 120 and 170; the last column edge is not a divider.
        assert_eq!(hit_divider(&widths, x0, 120, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 116, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 124, 4), Some(0));
        assert_eq!(hit_divider(&widths, x0, 115, 4), None);
        assert_eq!(hit_divider(&widths, x0, 125, 4), None);
        assert_eq!(hit_divider(&widths, x0, 170, 4), Some(1));
        assert_eq!(hit_divider(&widths, x0, 174, 4), Some(1));
        assert_eq!(hit_divider(&widths, x0, 200, 4), None);
        // Nearest divider wins when tolerance zones overlap.
        let narrow = [10, 10, 10];
        assert_eq!(hit_divider(&narrow, 0, 11, 4), Some(0));
        assert_eq!(hit_divider(&narrow, 0, 19, 4), Some(1));
        // Zero tolerance requires an exact edge hit.
        assert_eq!(hit_divider(&widths, x0, 120, 0), Some(0));
        assert_eq!(hit_divider(&widths, x0, 121, 0), None);
        // Negative tolerance behaves like zero tolerance.
        assert_eq!(hit_divider(&widths, x0, 120, -3), Some(0));
    }

    #[test]
    fn hit_divider_degenerate_and_overflow_safe() {
        assert_eq!(hit_divider(&[], 0, 0, 4), None);
        assert_eq!(hit_divider(&[100], 0, 100, 4), None);
        // No overflow on extreme coordinates and widths.
        let huge = [u32::MAX, u32::MAX, u32::MAX];
        assert_eq!(hit_divider(&huge, i32::MAX, i32::MAX, i32::MAX), None);
        assert_eq!(hit_divider(&huge, i32::MIN, i32::MAX - 10, 1), None);
        assert_eq!(hit_divider(&huge, i32::MIN, i32::MAX, 1), Some(0));
        let small = [1, 1, 1];
        assert_eq!(hit_divider(&small, i32::MAX - 1, i32::MAX, 1), Some(0));
    }

    #[test]
    fn drag_divider_moves_column_and_keeps_last_flex() {
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, 20, 300, 32));
        assert_eq!(w, [120, 100, 80]);
        assert!(drag_divider(&mut w, 0, -30, 300, 32));
        assert_eq!(w, [90, 100, 110]);
        // Dragging the last divider (between column 1 and last) only resizes
        // column 1 and the last one.
        assert!(drag_divider(&mut w, 1, 40, 300, 32));
        assert_eq!(w, [90, 140, 70]);
        // No-op delta returns false.
        assert!(!drag_divider(&mut w, 0, 0, 300, 32));
    }

    #[test]
    fn drag_divider_clamps_min_and_max() {
        let mut w = [100, 100, 100];
        // Drag far left: clamped to min 32, last fills.
        assert!(drag_divider(&mut w, 0, -1000, 300, 32));
        assert_eq!(w, [32, 100, 168]);
        // Drag far right: leaves middle 100 and last min 32.
        assert!(drag_divider(&mut w, 0, 1000, 300, 32));
        assert_eq!(w, [168, 100, 32]);
        // Last divider: cannot crush last column below min.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 1, 1000, 300, 32));
        assert_eq!(w, [100, 168, 32]);
        assert!(drag_divider(&mut w, 1, -1000, 300, 32));
        assert_eq!(w, [100, 32, 168]);
    }

    #[test]
    fn drag_divider_fits_stale_widths_and_handles_invalid() {
        // Widths from a wider layout are fitted to the current total first.
        let mut w = [200, 200, 200];
        assert!(drag_divider(&mut w, 0, 10, 300, 32));
        // Fitted prefix [200, 68, 32]; column 0 is already at its maximum.
        assert_eq!(w, [200, 68, 32]);
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, 10, 300, 32));
        assert_eq!(w, [110, 100, 90]);
        // Invalid divider or single column: no change.
        let mut w = [100, 100, 100];
        assert!(!drag_divider(&mut w, 2, 20, 300, 32));
        assert!(!drag_divider(&mut w, 99, 20, 300, 32));
        let mut one = [100];
        assert!(!drag_divider(&mut one, 0, 20, 300, 32));
        assert_eq!(one, [100]);
        // Huge deltas saturate to bounds without overflow.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, i32::MAX, 300, 32));
        assert_eq!(w, [168, 100, 32]);
        assert!(drag_divider(&mut w, 0, i32::MIN, 300, 32));
        assert_eq!(w, [32, 100, 168]);
        // Degenerate total collapses all widths.
        let mut w = [100, 100, 100];
        assert!(drag_divider(&mut w, 0, 10, 0, 32));
        assert_eq!(w, [0, 0, 0]);
        assert!(!drag_divider(&mut w, 0, 10, 0, 32));
        assert!(!drag_divider(&mut [], 0, 10, 0, 32));
    }
}
