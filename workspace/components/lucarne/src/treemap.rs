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

//! Bounded rectangle layout for the disk-usage map.
//!
//! Recursively splits the area along its longer side by weight (slice-and-dice
//! driven by cumulative weights), giving each entry an area proportional to
//! its size while staying deterministic and panic-free on degenerate input.

use alloc::{vec, vec::Vec};

/// Axis-aligned pixel rectangle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tile {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

/// Lays out one tile per input size inside `area`.
///
/// The returned vector always has the same length as `sizes` and stays inside
/// `area`. Zero-sized entries, an empty or zero-area target, and huge weights
/// produce zero-sized tiles instead of panicking.
pub fn layout(sizes: &[u64], area: Tile) -> Vec<Tile> {
    let n = sizes.len();
    let mut out = vec![
        Tile {
            x: area.x,
            y: area.y,
            w: 0,
            h: 0,
        };
        n
    ];
    if n == 0 || area.w == 0 || area.h == 0 {
        return out;
    }
    let mut prefix = Vec::with_capacity(n + 1);
    prefix.push(0u128);
    for &size in sizes {
        let prev = prefix[prefix.len() - 1];
        prefix.push(prev.saturating_add(size as u128));
    }
    let total = prefix[n];
    if total == 0 {
        return out;
    }
    let mut stack = Vec::new();
    stack.push((0usize, n, area));
    while let Some((start, end, rect)) = stack.pop() {
        if end <= start {
            continue;
        }
        if end - start == 1 {
            out[start] = rect;
            continue;
        }
        let range = prefix[end] - prefix[start];
        if range == 0 {
            continue;
        }
        // Split where the cumulative weight crosses half of this range.
        let mut split = end - 1;
        let mut acc = 0u128;
        for (offset, &size) in sizes[start..end - 1].iter().enumerate() {
            acc += size as u128;
            if acc.saturating_mul(2) >= range {
                split = start + offset + 1;
                break;
            }
        }
        let left_weight = prefix[split] - prefix[start];
        if rect.w >= rect.h {
            let left_w = (((rect.w as u128 * left_weight + range / 2) / range) as u32).min(rect.w);
            let left = Tile {
                x: rect.x,
                y: rect.y,
                w: left_w,
                h: rect.h,
            };
            let right = Tile {
                x: add_clamped(rect.x, left_w as i64),
                y: rect.y,
                w: rect.w - left_w,
                h: rect.h,
            };
            stack.push((split, end, right));
            stack.push((start, split, left));
        } else {
            let top_h = (((rect.h as u128 * left_weight + range / 2) / range) as u32).min(rect.h);
            let top = Tile {
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: top_h,
            };
            let bottom = Tile {
                x: rect.x,
                y: add_clamped(rect.y, top_h as i64),
                w: rect.w,
                h: rect.h - top_h,
            };
            stack.push((split, end, bottom));
            stack.push((start, split, top));
        }
    }
    out
}

fn add_clamped(base: i32, delta: i64) -> i32 {
    (base as i64 + delta).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(w: u32, h: u32) -> Tile {
        Tile { x: 10, y: 20, w, h }
    }

    fn contains(outer: Tile, inner: Tile) -> bool {
        let ox0 = outer.x as i64;
        let oy0 = outer.y as i64;
        let ox1 = ox0 + outer.w as i64;
        let oy1 = oy0 + outer.h as i64;
        let ix0 = inner.x as i64;
        let iy0 = inner.y as i64;
        let ix1 = ix0 + inner.w as i64;
        let iy1 = iy0 + inner.h as i64;
        ix0 >= ox0 && iy0 >= oy0 && ix1 <= ox1 && iy1 <= oy1
    }

    #[test]
    fn equal_sizes_fill_rows() {
        let tiles = layout(&[1, 1, 1], area(300, 100));
        assert_eq!(
            tiles,
            vec![
                Tile {
                    x: 10,
                    y: 20,
                    w: 100,
                    h: 100
                },
                Tile {
                    x: 110,
                    y: 20,
                    w: 100,
                    h: 100
                },
                Tile {
                    x: 210,
                    y: 20,
                    w: 100,
                    h: 100
                },
            ]
        );
    }

    #[test]
    fn areas_are_proportional() {
        let tiles = layout(&[1, 2, 3], area(60, 10));
        let areas: Vec<u64> = tiles.iter().map(|t| t.w as u64 * t.h as u64).collect();
        assert_eq!(areas, vec![100, 200, 300]);
        assert_eq!(areas.iter().sum::<u64>(), 600);
        for t in &tiles {
            assert!(contains(area(60, 10), *t), "tile out of bounds: {t:?}");
        }
    }

    #[test]
    fn deterministic_and_within_bounds() {
        let sizes = [5u64, 1, 9, 0, 4, 7, 2, 6];
        let target = Tile {
            x: 3,
            y: 4,
            w: 320,
            h: 200,
        };
        let first = layout(&sizes, target);
        let second = layout(&sizes, target);
        assert_eq!(first, second);
        assert_eq!(first.len(), sizes.len());
        for tile in &first {
            assert!(contains(target, *tile), "tile out of bounds: {tile:?}");
        }
        // The zero-sized entry gets no area; positive entries get some.
        assert_eq!(first[3].w * first[3].h, 0);
        for (i, tile) in first.iter().enumerate() {
            if i != 3 {
                assert!(
                    tile.w > 0 && tile.h > 0,
                    "sized entry has no area: {tile:?}"
                );
            }
        }
        // Sum of tiles stays within one row/column of rounding of the area.
        let total_px: u64 = first.iter().map(|t| t.w as u64 * t.h as u64).sum();
        let target_px = target.w as u64 * target.h as u64;
        assert!(total_px > target_px / 2 && total_px <= target_px);
    }

    #[test]
    fn tall_areas_split_vertically() {
        let tiles = layout(&[1, 1], area(20, 100));
        assert_eq!(tiles[0].w, 20);
        assert_eq!(tiles[0].h, 50);
        assert_eq!(tiles[1].y, 20 + 50);
        assert_eq!(tiles[1].h, 50);
    }

    #[test]
    fn degenerate_inputs_do_not_panic() {
        assert!(layout(&[], area(100, 100)).is_empty());
        let zero_area = layout(&[1, 2], area(0, 100));
        assert_eq!(
            zero_area,
            vec![
                Tile {
                    x: 10,
                    y: 20,
                    w: 0,
                    h: 0
                };
                2
            ]
        );
        let all_zero = layout(&[0, 0, 0], area(100, 100));
        assert_eq!(all_zero.len(), 3);
        assert!(all_zero.iter().all(|t| t.w == 0 && t.h == 0));
        let huge = layout(&[u64::MAX, u64::MAX, 1], area(200, 100));
        assert_eq!(huge.len(), 3);
        for tile in &huge {
            assert!(contains(area(200, 100), *tile));
        }
        let single = layout(&[7], area(30, 40));
        assert_eq!(
            single,
            vec![Tile {
                x: 10,
                y: 20,
                w: 30,
                h: 40
            }]
        );
        // Extreme coordinate cannot overflow.
        let extreme = Tile {
            x: i32::MAX - 1,
            y: i32::MIN + 1,
            w: 100,
            h: 100,
        };
        let tiles = layout(&[1, 1], extreme);
        assert_eq!(tiles.len(), 2);
    }
}
