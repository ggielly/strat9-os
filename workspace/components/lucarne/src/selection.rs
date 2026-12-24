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

//! Pure selection and scrolling helpers shared by list views.

/// Moves a selection index by `delta`, clamping to `0..count`.
///
/// With `count == 0` there is nothing to select. From `None`, a negative
/// delta selects the last entry and any other delta selects the first.
pub fn move_selection(selected: Option<usize>, count: usize, delta: i32) -> Option<usize> {
    if count == 0 {
        return None;
    }
    match selected {
        None => Some(if delta < 0 { count - 1 } else { 0 }),
        Some(index) => {
            let last = (count - 1) as i64;
            let next = (index as i64 + delta as i64).clamp(0, last);
            Some(next as usize)
        }
    }
}

/// Adjusts `scroll` so `selected` stays inside the visible window and the
/// window stays within `count` rows.
pub fn clamp_scroll(scroll: usize, selected: Option<usize>, visible: usize, count: usize) -> usize {
    if visible == 0 || count == 0 {
        return 0;
    }
    let max_scroll = count.saturating_sub(visible);
    let mut scroll = scroll.min(max_scroll);
    if let Some(index) = selected {
        let index = index.min(count - 1);
        if index < scroll {
            scroll = index;
        } else if index >= scroll.saturating_add(visible) {
            scroll = index + 1 - visible;
        }
    }
    scroll.min(max_scroll)
}

/// Rows moved by a Page Up / Page Down action.
pub fn page_delta(visible: usize) -> usize {
    visible.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn move_selection_cases() {
        assert_eq!(move_selection(None, 0, 1), None);
        assert_eq!(move_selection(Some(0), 0, 1), None);
        assert_eq!(move_selection(None, 5, 1), Some(0));
        assert_eq!(move_selection(None, 5, 0), Some(0));
        assert_eq!(move_selection(None, 5, -1), Some(4));
        assert_eq!(move_selection(Some(2), 5, 1), Some(3));
        assert_eq!(move_selection(Some(2), 5, -1), Some(1));
        assert_eq!(move_selection(Some(2), 5, 100), Some(4));
        assert_eq!(move_selection(Some(2), 5, -100), Some(0));
        assert_eq!(move_selection(Some(0), 1, 5), Some(0));
        // Out-of-range selected index is clamped instead of wrapping/panicking.
        assert_eq!(move_selection(Some(99), 5, 0), Some(4));
        assert_eq!(move_selection(Some(0), 5, i32::MAX), Some(4));
        assert_eq!(move_selection(Some(4), 5, i32::MIN), Some(0));
    }

    #[test]
    fn clamp_scroll_follows_selection() {
        // Selected below the view scrolls down just enough.
        assert_eq!(clamp_scroll(0, Some(12), 10, 100), 3);
        // Selected above the view scrolls up to it.
        assert_eq!(clamp_scroll(20, Some(5), 10, 100), 5);
        // Already visible: unchanged.
        assert_eq!(clamp_scroll(10, Some(15), 10, 100), 10);
        // Clamped to the maximum scroll; a selected row above follows.
        assert_eq!(clamp_scroll(95, Some(50), 10, 100), 50);
        assert_eq!(clamp_scroll(95, Some(95), 10, 100), 90);
        assert_eq!(clamp_scroll(0, Some(99), 10, 100), 90);
        // Fewer items than visible rows: no scroll.
        assert_eq!(clamp_scroll(5, Some(2), 10, 4), 0);
        assert_eq!(clamp_scroll(0, None, 10, 3), 0);
        // Degenerate counts.
        assert_eq!(clamp_scroll(5, Some(2), 0, 10), 0);
        assert_eq!(clamp_scroll(5, Some(2), 10, 0), 0);
        // No selection just bounds scroll.
        assert_eq!(clamp_scroll(120, None, 10, 100), 90);
    }

    #[test]
    fn page_delta_nonzero() {
        assert_eq!(page_delta(10), 10);
        assert_eq!(page_delta(1), 1);
        assert_eq!(page_delta(0), 1);
    }
}
