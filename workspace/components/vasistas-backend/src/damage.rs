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

//! Coalescing damage sets.
//!
//! The compositor presents many small changes per frame (cursor, several
//! windows, a drag). Sending one `DMG2` per rectangle costs one kernel entry
//! and one virtio transfer each. [`DamageSet`] is a thin wrapper around
//! [`crate::disjoint::DisjointRects`]: it keeps the presented rectangles
//! pairwise disjoint, so a frame of overlapping damage encodes as the exact
//! dirty area instead of one bounding box per overlap.
//!
//! Unlike the previous coalescer, [`DamageSet`] never merges edge-adjacent
//! rectangles and never falls back to a full-screen rectangle. It never
//! allocates and never fails. When it is full, it merges the two stored
//! rectangles whose bounding box grows the least: the union of the stored
//! rectangles always covers every added rectangle, so the result can cover
//! clean pixels (overdraw) but never drops a dirty one.

use vasistas_protocol::Rect;

use crate::{
    disjoint::{DisjointIntoIter, DisjointIter, DisjointRects},
    region::union,
};

/// Default number of rectangles kept without forced merging.
pub const DEFAULT_DAMAGE_CAPACITY: usize = 32;

/// A fixed-capacity set of disjoint damage rectangles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DamageSet<const N: usize = DEFAULT_DAMAGE_CAPACITY> {
    rects: DisjointRects<N>,
}

impl<const N: usize> Default for DamageSet<N> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<const N: usize> DamageSet<N> {
    #[inline]
    pub const fn empty() -> Self {
        Self {
            rects: DisjointRects::new(),
        }
    }

    /// Insert a rectangle. Empty rectangles are ignored.
    ///
    /// Existing rectangles are subtracted first, so the stored set stays
    /// disjoint; the union of the set always covers the new rectangle.
    pub fn include(&mut self, rect: Rect) {
        self.rects.add(rect);
    }

    /// Insert every rectangle of another set.
    pub fn include_set<const M: usize>(&mut self, other: &DamageSet<M>) {
        for rect in other.iter() {
            self.include(rect);
        }
    }

    #[inline]
    pub fn clear(&mut self) {
        self.rects.clear();
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.rects.len()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        N
    }

    /// True when no more rectangle can be stored without a merge.
    #[inline]
    pub fn is_full(&self) -> bool {
        self.rects.is_full()
    }

    pub fn iter(&self) -> DamageIter<'_, N> {
        DamageIter {
            inner: self.rects.iter(),
        }
    }

    /// Bounding box of every rectangle.
    pub fn bounds(&self) -> Rect {
        let mut bounds = Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        };
        for rect in self.iter() {
            bounds = union(bounds, rect);
        }
        bounds
    }

    /// Sum of the rectangle areas. Disjoint rectangles do not double-count.
    /// Saturates instead of overflowing on caller-supplied extreme rectangles.
    pub fn total_area(&self) -> u64 {
        self.iter().fold(0u64, |total, r| {
            total.saturating_add(r.w as u64 * r.h as u64)
        })
    }
}

impl<const N: usize> IntoIterator for DamageSet<N> {
    type Item = Rect;
    type IntoIter = DamageIntoIter<N>;

    fn into_iter(self) -> Self::IntoIter {
        DamageIntoIter {
            inner: self.rects.into_iter(),
        }
    }
}

impl<'a, const N: usize> IntoIterator for &'a DamageSet<N> {
    type Item = Rect;
    type IntoIter = DamageIter<'a, N>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct DamageIter<'a, const N: usize> {
    inner: DisjointIter<'a, N>,
}

impl<const N: usize> Iterator for DamageIter<'_, N> {
    type Item = Rect;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

pub struct DamageIntoIter<const N: usize> {
    inner: DisjointIntoIter<N>,
}

impl<const N: usize> Iterator for DamageIntoIter<N> {
    type Item = Rect;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn rect(x: i32, y: i32, w: u32, h: u32) -> Rect {
        Rect { x, y, w, h }
    }

    #[test]
    fn empty_is_noop() {
        let mut set = DamageSet::<4>::empty();
        set.include(rect(0, 0, 0, 10));
        assert!(set.is_empty());
    }

    #[test]
    fn adjacent_rectangles_stay_disjoint() {
        let mut set = DamageSet::<8>::empty();
        set.include(rect(10, 10, 20, 5));
        set.include(rect(10, 15, 20, 5));
        // A disjoint set does not merge touching rectangles.
        assert_eq!(set.len(), 2);
        assert_eq!(set.bounds(), rect(10, 10, 20, 10));
        assert_eq!(set.total_area(), 200);
    }

    #[test]
    fn distant_rectangles_stay_separate() {
        let mut set = DamageSet::<8>::empty();
        set.include(rect(0, 0, 4, 4));
        set.include(rect(100, 100, 4, 4));
        assert_eq!(set.len(), 2);
        assert_eq!(set.total_area(), 32);
    }

    #[test]
    fn overlapping_rectangles_leave_no_overlap() {
        let mut set = DamageSet::<8>::empty();
        set.include(rect(0, 0, 10, 10));
        set.include(rect(5, 5, 10, 10));
        let rects: Vec<Rect> = set.iter().collect();
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                assert!(!crate::region::intersects(rects[i], rects[j]));
            }
        }
        // The union covers both originals: 10x10 + 10x10 minus the 5x5 overlap.
        assert_eq!(set.total_area(), 175);
        assert_eq!(set.bounds(), rect(0, 0, 15, 15));
    }

    #[test]
    fn full_set_degrades_by_merging_stored() {
        let mut set = DamageSet::<2>::empty();
        set.include(rect(0, 0, 10, 10));
        set.include(rect(100, 0, 10, 10));
        // The set is full; the new rect is disjoint from both.
        set.include(rect(12, 0, 2, 2));
        assert_eq!(set.len(), 2);
        // The two stored rects were merged into their bounding box (110x10),
        // then the new rect was appended. Coverage is a superset, no drop.
        assert_eq!(set.total_area(), 1100 + 4);
        assert_eq!(set.bounds(), rect(0, 0, 110, 10));
    }

    #[test]
    fn total_area_saturates_instead_of_overflowing() {
        let mut set = DamageSet::<4>::empty();
        set.include(rect(0, i32::MIN, u32::MAX, 2_200_000_000));
        set.include(rect(0, 52_516_353, u32::MAX, 2_200_000_000));
        assert_eq!(set.len(), 2);
        assert_eq!(set.total_area(), u64::MAX);
    }

    #[test]
    fn include_set_copies_everything() {
        let mut a = DamageSet::<8>::empty();
        a.include(rect(0, 0, 2, 2));
        let mut b = DamageSet::<8>::empty();
        b.include(rect(10, 10, 2, 2));
        b.include_set(&a);
        assert_eq!(b.len(), 2);
    }
}
