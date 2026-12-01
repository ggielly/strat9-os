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

//! Bounded disjoint rectangle set.
//!
//! Ported from SerenityOS `Userland/Libraries/LibGfx/DisjointRectSet.h`
//! (BSD-2-Clause). The Serenity set is a heap vector; this port is a fixed
//! `[Rect; N]` so it runs in `no_std`, never allocates and never panics.
//!
//! The stored rectangles are kept **pairwise disjoint**: [`add`] subtracts
//! every existing rectangle from the incoming one and inserts only the
//! uncovered fragments (up to four per overlap, like Serenity's `shatter`).
//! That is exact while the result fits in `N`.
//!
//! # Invariant
//!
//! *The union of the stored rectangles always covers every rectangle that was
//! added*, for the whole lifetime of the set. When the set is full and a new
//! fragment must be inserted, the two stored rectangles whose bounding box
//! grows the least are merged instead of dropping or nuking the whole frame to
//! full screen. The merged bounding box is a **superset** of the two originals,
//! so it may cover clean pixels (overdraw, merged rectangles may even overlap a
//! third one) but never omits a dirty one.
//!
//! All coordinate arithmetic is done in `i64` (and areas in `i128`) before
//! being clamped back into the crate's `Rect` (`i32` origin, `u32` size), so
//! `i32::MIN`/`u32::MAX`-scale inputs cannot panic or overflow.
//!
//! [`add`]: DisjointRects::add

use vasistas_protocol::Rect;

use crate::region::{intersect, is_empty, union};

#[inline]
fn right(rect: Rect) -> i64 {
    rect.x as i64 + rect.w as i64
}

#[inline]
fn bottom(rect: Rect) -> i64 {
    rect.y as i64 + rect.h as i64
}

#[inline]
fn empty_rect() -> Rect {
    Rect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }
}

/// Clamp a coordinate back into the `i32` range without panicking.
#[inline]
fn to_i32(value: i64) -> i32 {
    value.clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// Clamp a size back into the `u32` range without panicking.
#[inline]
fn to_u32(value: i64) -> u32 {
    value.clamp(0, u32::MAX as i64) as u32
}

#[inline]
fn rect_area(rect: Rect) -> i128 {
    rect.w as i128 * rect.h as i128
}

/// Split `src` into the (at most four) disjoint pieces not covered by `cut`.
///
/// Mirrors Serenity's `Rect::shatter`: the bands above/below span the full
/// width, the left/right strips only the rows the cut actually touches.
fn subtract_rect(src: Rect, cut: Rect) -> ([Rect; 4], usize) {
    let mut out = [empty_rect(); 4];
    let overlap = intersect(src, cut);
    if is_empty(overlap) {
        out[0] = src;
        return (out, 1);
    }

    let src_right = right(src);
    let src_bottom = bottom(src);
    let cut_right = right(cut);
    let cut_bottom = bottom(cut);
    let mut count = 0usize;

    // Full-width band above the cut.
    if cut.y as i64 > src.y as i64 {
        out[count] = Rect {
            x: src.x,
            y: src.y,
            w: src.w,
            h: to_u32(cut.y as i64 - src.y as i64),
        };
        count += 1;
    }
    // Full-width band below the cut.
    if cut_bottom < src_bottom {
        out[count] = Rect {
            x: src.x,
            y: to_i32(cut_bottom),
            w: src.w,
            h: to_u32(src_bottom - cut_bottom),
        };
        count += 1;
    }
    // Left and right strips in the rows the cut touches.
    if cut.x as i64 > src.x as i64 {
        out[count] = Rect {
            x: src.x,
            y: overlap.y,
            w: to_u32(cut.x as i64 - src.x as i64),
            h: overlap.h,
        };
        count += 1;
    }
    if cut_right < src_right {
        out[count] = Rect {
            x: to_i32(cut_right),
            y: overlap.y,
            w: to_u32(src_right - cut_right),
            h: overlap.h,
        };
        count += 1;
    }

    (out, count)
}

/// Merge `piece` into the slot whose bounding box grows the least.
///
/// Only used while computing the uncovered fragments when the scratch buffer
/// is already full: it keeps the buffer a superset of the pending pieces
/// (overdraw) instead of dropping one.
fn merge_into_smallest(rects: &mut [Rect], piece: Rect) {
    if rects.is_empty() {
        return;
    }
    let mut best = 0usize;
    let mut best_cost = i128::MAX;
    for (index, rect) in rects.iter().enumerate() {
        let cost = rect_area(union(*rect, piece)) - rect_area(*rect);
        if cost < best_cost {
            best_cost = cost;
            best = index;
        }
    }
    rects[best] = union(rects[best], piece);
}

/// A fixed-capacity set of pairwise-disjoint rectangles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisjointRects<const N: usize> {
    rects: [Rect; N],
    len: usize,
}

impl<const N: usize> Default for DisjointRects<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> DisjointRects<N> {
    /// The empty set.
    #[inline]
    pub const fn new() -> Self {
        Self {
            rects: [Rect {
                x: 0,
                y: 0,
                w: 0,
                h: 0,
            }; N],
            len: 0,
        }
    }

    /// Drop every stored rectangle.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        N
    }

    /// True when no more rectangle can be stored without a merge.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.len == N
    }

    pub fn iter(&self) -> DisjointIter<'_, N> {
        DisjointIter { set: self, idx: 0 }
    }

    /// Insert `rect`, subtracting every existing rectangle first.
    ///
    /// Empty rectangles are ignored. The input is stored as given; this set
    /// does not clamp or validate origins beyond avoiding overflow.
    pub fn add(&mut self, rect: Rect) {
        if N == 0 || is_empty(rect) {
            return;
        }

        // Fragments of `rect` not yet covered by the stored rectangles. They
        // stay pairwise disjoint because we only ever split them.
        let mut pending = [empty_rect(); N];
        pending[0] = rect;
        let mut count = 1usize;

        for index in 0..self.len {
            if count == 0 {
                return;
            }
            let blocker = self.rects[index];
            let mut next = [empty_rect(); N];
            let mut next_count = 0usize;
            for slot in 0..count {
                let fragment = pending[slot];
                if is_empty(intersect(fragment, blocker)) {
                    if next_count < N {
                        next[next_count] = fragment;
                        next_count += 1;
                    } else {
                        merge_into_smallest(&mut next[..next_count], fragment);
                    }
                    continue;
                }
                let (pieces, pieces_count) = subtract_rect(fragment, blocker);
                for &piece in &pieces[..pieces_count] {
                    if is_empty(piece) {
                        continue;
                    }
                    if next_count < N {
                        next[next_count] = piece;
                        next_count += 1;
                    } else {
                        merge_into_smallest(&mut next[..next_count], piece);
                    }
                }
            }
            pending = next;
            count = next_count;
        }

        for slot in 0..count {
            self.insert_piece(pending[slot]);
        }
    }

    /// Insert one piece that is (normally) disjoint from the stored set,
    /// degrading by merging if the set is full.
    fn insert_piece(&mut self, piece: Rect) {
        if is_empty(piece) {
            return;
        }
        if self.len < N {
            self.rects[self.len] = piece;
            self.len += 1;
            return;
        }
        // The set is full.
        if N == 1 {
            self.rects[0] = union(self.rects[0], piece);
            return;
        }
        self.merge_least_growth_pair();
        // `len` is now `N - 1`.
        self.rects[self.len] = piece;
        self.len += 1;
    }

    /// Collapse the two stored rectangles whose union grows the bounding box
    /// the least, freeing one slot while keeping the union a superset.
    fn merge_least_growth_pair(&mut self) {
        debug_assert!(self.len >= 2);
        let mut best_i = 0usize;
        let mut best_j = 1usize;
        let mut best_cost = i128::MAX;
        for i in 0..self.len {
            for j in (i + 1)..self.len {
                let merged = union(self.rects[i], self.rects[j]);
                let cost = rect_area(merged) - rect_area(self.rects[i]) - rect_area(self.rects[j]);
                if cost < best_cost {
                    best_cost = cost;
                    best_i = i;
                    best_j = j;
                }
            }
        }
        let merged = union(self.rects[best_i], self.rects[best_j]);
        let mut out = 0usize;
        for index in 0..self.len {
            if index == best_i || index == best_j {
                continue;
            }
            self.rects[out] = self.rects[index];
            out += 1;
        }
        self.rects[out] = merged;
        out += 1;
        self.len = out;
    }
}

impl<const N: usize> IntoIterator for DisjointRects<N> {
    type Item = Rect;
    type IntoIter = DisjointIntoIter<N>;

    fn into_iter(self) -> Self::IntoIter {
        DisjointIntoIter { set: self, idx: 0 }
    }
}

impl<'a, const N: usize> IntoIterator for &'a DisjointRects<N> {
    type Item = Rect;
    type IntoIter = DisjointIter<'a, N>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct DisjointIter<'a, const N: usize> {
    set: &'a DisjointRects<N>,
    idx: usize,
}

impl<const N: usize> Iterator for DisjointIter<'_, N> {
    type Item = Rect;

    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.set.len {
            let rect = self.set.rects[self.idx];
            self.idx += 1;
            if !is_empty(rect) {
                return Some(rect);
            }
        }
        None
    }
}

pub struct DisjointIntoIter<const N: usize> {
    set: DisjointRects<N>,
    idx: usize,
}

impl<const N: usize> Iterator for DisjointIntoIter<N> {
    type Item = Rect;

    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.set.len {
            let rect = self.set.rects[self.idx];
            self.idx += 1;
            if !is_empty(rect) {
                return Some(rect);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const W: usize = 32;
    const H: usize = 32;

    fn rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect { x, y, w, h }
    }

    /// Pixel coverage of an iterator of rectangles on a `W` x `H` grid.
    fn rasterize<'a>(rects: impl Iterator<Item = Rect>) -> Vec<bool> {
        let mut grid = std::vec![false; W * H];
        for r in rects {
            let x0 = r.x.max(0);
            let y0 = r.y.max(0);
            let x1 = (r.x as i64 + r.w as i64).clamp(0, W as i64) as i32;
            let y1 = (r.y as i64 + r.h as i64).clamp(0, H as i64) as i32;
            for y in y0..y1 {
                for x in x0..x1 {
                    grid[y as usize * W + x as usize] = true;
                }
            }
        }
        grid
    }

    fn union_of(rects: &[Rect]) -> Vec<bool> {
        rasterize(rects.iter().copied())
    }

    /// The superset invariant: every expected pixel must be covered.
    fn assert_covers(actual: &[bool], expected: &[bool]) {
        for (index, covered) in expected.iter().enumerate() {
            if *covered {
                assert!(actual[index], "pixel {index} not covered");
            }
        }
    }

    fn assert_no_overlap<const N: usize>(set: &DisjointRects<N>) {
        let rects: Vec<Rect> = set.iter().collect();
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                assert!(
                    !crate::region::intersects(rects[i], rects[j]),
                    "rect {i} {:?} overlaps rect {j} {:?}",
                    rects[i],
                    rects[j]
                );
            }
        }
    }

    #[test]
    fn disjoint_rects_are_all_kept() {
        let mut set = DisjointRects::<8>::new();
        let added = [
            rect(0, 0, 4, 4),
            rect(16, 0, 4, 4),
            rect(0, 16, 4, 4),
            rect(16, 16, 4, 4),
        ];
        for r in added {
            set.add(r);
        }
        assert_eq!(set.len(), 4);
        assert_no_overlap(&set);
        assert_eq!(rasterize(set.iter()), union_of(&added));
    }

    #[test]
    fn overlapping_two_rects_is_split_exactly() {
        let mut set = DisjointRects::<16>::new();
        let stored = [rect(8, 8, 8, 8), rect(16, 8, 8, 8)];
        for r in stored {
            set.add(r);
        }
        // Straddles both stored rectangles.
        let incoming = rect(10, 10, 12, 4);
        set.add(incoming);
        assert_no_overlap(&set);
        let mut added: Vec<Rect> = stored.to_vec();
        added.push(incoming);
        assert_eq!(rasterize(set.iter()), union_of(&added));
        assert!(set.len() <= 16);
    }

    #[test]
    fn identical_rect_is_idempotent() {
        let mut set = DisjointRects::<8>::new();
        set.add(rect(3, 3, 10, 10));
        let len = set.len();
        set.add(rect(3, 3, 10, 10));
        assert_eq!(set.len(), len);
        assert_no_overlap(&set);
    }

    #[test]
    fn capacity_never_exceeded_and_union_preserved() {
        const N: usize = 4;
        let mut set = DisjointRects::<N>::new();
        let mut added: Vec<Rect> = Vec::new();
        for i in 0..(2 * N) {
            let r = rect(i as i32, 0, 1, 1);
            added.push(r);
            set.add(r);
            assert!(set.len() <= N, "len {} > capacity {}", set.len(), N);
            assert_covers(&rasterize(set.iter()), &union_of(&added));
        }
    }

    #[test]
    fn extreme_coordinates_do_not_panic() {
        let mut set = DisjointRects::<4>::new();
        set.add(rect(i32::MIN, i32::MIN, u32::MAX, u32::MAX));
        // A rect at the far edge; must not panic or wrap into nonsense.
        set.add(rect(i32::MAX, i32::MAX, u32::MAX, u32::MAX));
        for r in set.iter() {
            assert!(r.w > 0 && r.h > 0);
        }

        let mut small = DisjointRects::<4>::new();
        small.add(rect(i32::MIN, i32::MIN, 10, 10));
        // Fully covered: idempotent.
        small.add(rect(i32::MIN, i32::MIN, 5, 5));
        assert_eq!(small.len(), 1);
        // Partial overlap near `i32::MIN` splits cleanly.
        small.add(rect(i32::MIN + 5, i32::MIN + 5, 10, 10));
        assert_no_overlap(&small);
        for r in small.iter() {
            assert!(r.w > 0 && r.h > 0);
        }
    }

    #[test]
    fn randomized_union_and_disjointness() {
        struct Lcg(u64);
        impl Lcg {
            fn next(&mut self) -> u32 {
                self.0 = self
                    .0
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (self.0 >> 33) as u32
            }
            fn range(&mut self, max: u32) -> u32 {
                if max == 0 {
                    0
                } else {
                    self.next() % max
                }
            }
        }

        let mut rng = Lcg(0xD15_10A1);
        let mut set = DisjointRects::<8>::new();
        let mut added: Vec<Rect> = Vec::new();
        for _ in 0..200 {
            let x = rng.range(W as u32);
            let y = rng.range(H as u32);
            let w = 1 + rng.range((W as u32 - x).min(8));
            let h = 1 + rng.range((H as u32 - y).min(8));
            let r = rect(x as i32, y as i32, w, h);
            added.push(r);
            set.add(r);
            assert!(set.len() <= 8);
            // Degradation may overdraw, so only the covering invariant holds.
            assert_covers(&rasterize(set.iter()), &union_of(&added));
        }
    }
}
