// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use core::ptr::NonNull;

use fbsurface::{
    blend_word, Canvas, Dims, Error, Format, OwnedSurface, Packed, Rect, RectSet, Rgb, ScalarOps,
    Source, View, DEFAULT_SET_CAPACITY,
};

fn unaligned_u32_offset(base: *const u8) -> usize {
    let alignment = core::mem::align_of::<u32>();
    let address = base as usize;
    let offset = 1 + (alignment - address % alignment) % alignment;
    assert_eq!((address + offset) % alignment, 1);
    offset
}

fn words_as_bytes(words: &[u32]) -> &[u8] {
    // SAFETY: `u32` has no padding and every byte is initialized.
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 4) }
}

fn words_as_bytes_mut(words: &mut [u32]) -> &mut [u8] {
    // SAFETY: `u32` has no padding and every byte is initialized.
    unsafe { core::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), words.len() * 4) }
}

fn try_canvas32(
    words: &mut [u32],
    dims: Dims,
    pitch: usize,
    format: Format,
) -> Result<Canvas<'_, ScalarOps>, Error> {
    Canvas::new(words_as_bytes_mut(words), dims, pitch, format)
}

fn canvas32(words: &mut [u32], dims: Dims, pitch: usize, format: Format) -> Canvas<'_, ScalarOps> {
    try_canvas32(words, dims, pitch, format).unwrap()
}

fn xrgb_canvas(words: &mut [u32], w: u32, h: u32) -> Canvas<'_, ScalarOps> {
    canvas32(words, Dims::new(w, h), w as usize * 4, Format::XRGB8888)
}

fn view32(words: &[u32], dims: Dims, pitch: usize, format: Format) -> View<'_> {
    View::new(words_as_bytes(words), dims, pitch, format).unwrap()
}

fn pattern_words(w: u32, h: u32) -> Vec<u32> {
    (0..w * h)
        .map(|i| Packed::raw(0x0102_0300u32.wrapping_add(i)).value())
        .collect()
}

// Dims and Rect geometry.

#[test]
fn dims_zero_and_default() {
    assert_eq!(Dims::ZERO, Dims::new(0, 0));
    assert_eq!(Dims::default(), Dims::ZERO);
    assert!(Dims::ZERO.is_empty());
}

#[test]
fn dims_new_preserves_axes() {
    let dims = Dims::new(7, 11);
    assert_eq!((dims.w, dims.h), (7, 11));
    assert!(!dims.is_empty());
}

#[test]
fn dims_zero_width_is_empty() {
    assert!(Dims::new(0, 9).is_empty());
    assert_eq!(Dims::new(0, 9).area(), 0);
}

#[test]
fn dims_zero_height_is_empty() {
    assert!(Dims::new(9, 0).is_empty());
    assert_eq!(Dims::new(9, 0).area(), 0);
}

#[test]
fn dims_area_is_product() {
    assert_eq!(Dims::new(7, 11).area(), 77);
    assert_eq!(Dims::new(1, 1).area(), 1);
}

#[test]
fn dims_max_area_uses_u64() {
    assert_eq!(
        Dims::new(u32::MAX, u32::MAX).area(),
        u32::MAX as u64 * u32::MAX as u64
    );
}

#[test]
fn rect_default_and_empty() {
    assert_eq!(Rect::default(), Rect::EMPTY);
    assert_eq!(Rect::EMPTY, Rect::new(0, 0, 0, 0));
    assert!(Rect::new(4, 5, 0, 2).is_empty());
    assert!(Rect::new(4, 5, 2, 0).is_empty());
    assert!(!Rect::new(4, 5, 2, 2).is_empty());
}

#[test]
fn rect_new_preserves_fields() {
    let rect = Rect::new(3, 4, 5, 6);
    assert_eq!((rect.x, rect.y, rect.w, rect.h), (3, 4, 5, 6));
}

#[test]
fn rect_right_and_bottom_are_exclusive() {
    let rect = Rect::new(3, 4, 5, 6);
    assert_eq!(rect.right(), 8);
    assert_eq!(rect.bottom(), 10);
}

#[test]
fn rect_edges_saturate() {
    let rect = Rect::new(u32::MAX - 1, u32::MAX - 1, 10, 10);
    assert_eq!(rect.right(), u32::MAX);
    assert_eq!(rect.bottom(), u32::MAX);
}

#[test]
fn rect_area_uses_u64() {
    assert_eq!(Rect::new(1, 2, 3, 4).area(), 12);
    assert_eq!(
        Rect::new(0, 0, u32::MAX, u32::MAX).area(),
        u32::MAX as u64 * u32::MAX as u64
    );
}

#[test]
fn rect_contains_point_inside() {
    let rect = Rect::new(3, 4, 5, 6);
    assert!(rect.contains_point(3, 4));
    assert!(rect.contains_point(7, 9));
    assert!(rect.contains_point(5, 7));
}

#[test]
fn rect_contains_point_excludes_edges() {
    let rect = Rect::new(3, 4, 5, 6);
    assert!(!rect.contains_point(2, 4));
    assert!(!rect.contains_point(3, 3));
    assert!(!rect.contains_point(8, 4));
    assert!(!rect.contains_point(3, 10));
}

#[test]
fn rect_contains_point_rejects_empty() {
    assert!(!Rect::EMPTY.contains_point(0, 0));
    assert!(!Rect::new(0, 0, 0, 4).contains_point(0, 0));
    assert!(!Rect::new(0, 0, 4, 0).contains_point(0, 0));
}

#[test]
fn rect_contains_rect_exact_and_inside() {
    let outer = Rect::new(2, 3, 10, 10);
    assert!(outer.contains_rect(outer));
    assert!(outer.contains_rect(Rect::new(4, 5, 3, 4)));
    assert!(outer.contains_rect(Rect::new(2, 3, 10, 10)));
}

#[test]
fn rect_contains_rect_rejects_empty_other() {
    let outer = Rect::new(2, 3, 10, 10);
    assert!(!outer.contains_rect(Rect::EMPTY));
    assert!(!outer.contains_rect(Rect::new(4, 5, 0, 2)));
    assert!(!outer.contains_rect(Rect::new(4, 5, 2, 0)));
}

#[test]
fn rect_contains_rect_rejects_crossing_edges() {
    let outer = Rect::new(2, 3, 10, 10);
    assert!(!outer.contains_rect(Rect::new(1, 4, 2, 2)));
    assert!(!outer.contains_rect(Rect::new(4, 2, 2, 2)));
    assert!(!outer.contains_rect(Rect::new(10, 4, 3, 2)));
    assert!(!outer.contains_rect(Rect::new(4, 11, 2, 3)));
}

#[test]
fn rect_intersect_identical() {
    let rect = Rect::new(2, 3, 4, 5);
    assert_eq!(rect.intersect(rect), rect);
}

#[test]
fn rect_intersect_overlap_both_axes() {
    let a = Rect::new(0, 0, 10, 10);
    let b = Rect::new(6, 4, 10, 10);
    assert_eq!(a.intersect(b), Rect::new(6, 4, 4, 6));
    assert_eq!(b.intersect(a), Rect::new(6, 4, 4, 6));
}

#[test]
fn rect_intersect_touching_is_empty() {
    let a = Rect::new(0, 0, 10, 10);
    assert_eq!(a.intersect(Rect::new(10, 0, 2, 2)), Rect::EMPTY);
    assert_eq!(a.intersect(Rect::new(0, 10, 2, 2)), Rect::EMPTY);
    assert_eq!(a.intersect(Rect::new(10, 10, 2, 2)), Rect::EMPTY);
}

#[test]
fn rect_intersect_disjoint_is_empty() {
    let a = Rect::new(0, 0, 4, 4);
    assert_eq!(a.intersect(Rect::new(5, 0, 4, 4)), Rect::EMPTY);
    assert_eq!(a.intersect(Rect::new(0, 5, 4, 4)), Rect::EMPTY);
}

#[test]
fn rect_intersect_empty_operands() {
    let rect = Rect::new(1, 2, 3, 4);
    assert_eq!(Rect::EMPTY.intersect(rect), Rect::EMPTY);
    assert_eq!(rect.intersect(Rect::EMPTY), Rect::EMPTY);
    assert_eq!(rect.intersect(Rect::new(0, 0, 0, 8)), Rect::EMPTY);
}

#[test]
fn rect_intersect_is_commutative() {
    let samples = [
        Rect::new(0, 0, 8, 8),
        Rect::new(2, 3, 9, 4),
        Rect::new(20, 20, 2, 2),
        Rect::new(7, 7, 4, 4),
        Rect::EMPTY,
    ];
    for a in samples {
        for b in samples {
            assert_eq!(a.intersect(b), b.intersect(a));
        }
    }
}

#[test]
fn rect_intersect_saturating_edges() {
    let huge = Rect::new(u32::MAX - 1, 0, 10, 10);
    assert_eq!(huge.intersect(Rect::new(0, 0, 10, 10)), Rect::EMPTY);
    assert_eq!(
        huge.intersect(Rect::new(u32::MAX - 2, 0, 10, 10)),
        Rect::new(u32::MAX - 1, 0, 1, 10)
    );
}

#[test]
fn rect_union_bounds() {
    let a = Rect::new(4, 5, 3, 2);
    let b = Rect::new(1, 2, 2, 8);
    assert_eq!(a.union(b), Rect::new(1, 2, 6, 8));
    assert_eq!(b.union(a), Rect::new(1, 2, 6, 8));
}

#[test]
fn rect_union_ignores_empty() {
    let rect = Rect::new(4, 5, 3, 2);
    assert_eq!(rect.union(Rect::EMPTY), rect);
    assert_eq!(Rect::EMPTY.union(rect), rect);
    assert_eq!(Rect::EMPTY.union(Rect::EMPTY), Rect::EMPTY);
}

#[test]
fn rect_union_saturating_edges() {
    let huge = Rect::new(u32::MAX - 1, 0, 10, 10);
    assert_eq!(huge.union(Rect::new(0, 0, 1, 1)).right(), u32::MAX);
    assert_eq!(huge.union(Rect::new(0, 0, 1, 1)).w, u32::MAX);
}

#[test]
fn rect_adjacent_horizontal() {
    let a = Rect::new(2, 3, 4, 5);
    let b = Rect::new(6, 3, 2, 5);
    assert!(a.is_adjacent(b));
    assert!(b.is_adjacent(a));
}

#[test]
fn rect_adjacent_vertical() {
    let a = Rect::new(2, 3, 4, 5);
    let b = Rect::new(2, 8, 4, 2);
    assert!(a.is_adjacent(b));
    assert!(b.is_adjacent(a));
}

#[test]
fn rect_adjacent_rejects_gap_diagonal_overlap() {
    let a = Rect::new(0, 0, 10, 10);
    assert!(!a.is_adjacent(Rect::new(11, 0, 2, 10)));
    assert!(!a.is_adjacent(Rect::new(10, 10, 2, 2)));
    assert!(!a.is_adjacent(Rect::new(5, 0, 10, 10)));
    assert!(!a.is_adjacent(Rect::new(10, 2, 2, 4)));
    assert!(!a.is_adjacent(Rect::EMPTY));
}

#[test]
fn rect_offset_positive_and_negative() {
    let rect = Rect::new(10, 20, 3, 4);
    assert_eq!(rect.offset(5, -7), Rect::new(15, 13, 3, 4));
    assert_eq!(rect.offset(-10, -20), Rect::new(0, 0, 3, 4));
    assert_eq!(rect.offset(-11, -21), Rect::new(0, 0, 3, 4));
}

#[test]
fn rect_offset_extreme_limits() {
    let rect = Rect::new(10, 20, 3, 4);
    assert_eq!(rect.offset(i32::MIN, i32::MIN), Rect::new(0, 0, 3, 4));
    assert_eq!(
        rect.offset(i32::MAX, i32::MAX),
        Rect::new(2_147_483_657, 2_147_483_667, 3, 4)
    );
}

// RectSet capacity, merging and iteration.

#[test]
fn rectset_default_empty_metrics() {
    let set = RectSet::<DEFAULT_SET_CAPACITY>::empty();
    assert!(set.is_empty());
    assert_eq!(set.len(), 0);
    assert_eq!(set.capacity(), DEFAULT_SET_CAPACITY);
    assert_eq!(set.spare(), DEFAULT_SET_CAPACITY);
    assert_eq!(set.bounds(), Rect::EMPTY);
    assert_eq!(set.total_area(), 0);
    assert_eq!(RectSet::<16>::default().len(), 0);
}

#[test]
fn rectset_zero_capacity() {
    let mut set = RectSet::<0>::empty();
    set.include(Rect::new(1, 2, 3, 4));
    assert_eq!(set.capacity(), 0);
    assert_eq!(set.spare(), 0);
    assert!(set.is_empty());
    assert_eq!(set.iter().next(), None);
}

#[test]
fn rectset_one_capacity_overflow() {
    let mut set = RectSet::<1>::empty();
    set.include(Rect::new(0, 0, 2, 2));
    set.include(Rect::new(10, 0, 2, 2));
    assert_eq!(set.len(), 1);
    assert_eq!(set.spare(), 0);
    assert_eq!(set.bounds(), Rect::new(0, 0, 12, 2));
}

#[test]
fn rectset_ignores_empty() {
    let mut set = RectSet::<2>::empty();
    set.include(Rect::EMPTY);
    set.include(Rect::new(0, 0, 0, 2));
    set.include(Rect::new(0, 0, 2, 0));
    assert!(set.is_empty());
}

#[test]
fn rectset_keeps_disjoint() {
    let mut set = RectSet::<4>::empty();
    let a = Rect::new(0, 0, 2, 2);
    let b = Rect::new(10, 10, 3, 3);
    set.include(a);
    set.include(b);
    assert_eq!(set.len(), 2);
    assert!(set.iter().any(|r| r == a));
    assert!(set.iter().any(|r| r == b));
}

#[test]
fn rectset_merges_overlap() {
    let mut set = RectSet::<4>::empty();
    set.include(Rect::new(0, 0, 10, 10));
    set.include(Rect::new(5, 5, 10, 10));
    assert_eq!(set.len(), 1);
    assert_eq!(set.bounds(), Rect::new(0, 0, 15, 15));
}

#[test]
fn rectset_merges_horizontal_adjacency() {
    let mut set = RectSet::<4>::empty();
    set.include(Rect::new(0, 2, 3, 4));
    set.include(Rect::new(3, 2, 5, 4));
    assert_eq!(set.len(), 1);
    assert_eq!(set.bounds(), Rect::new(0, 2, 8, 4));
}

#[test]
fn rectset_merges_vertical_adjacency() {
    let mut set = RectSet::<4>::empty();
    set.include(Rect::new(2, 0, 4, 3));
    set.include(Rect::new(2, 3, 4, 5));
    assert_eq!(set.len(), 1);
    assert_eq!(set.bounds(), Rect::new(2, 0, 4, 8));
}

#[test]
fn rectset_merges_transitively() {
    let mut set = RectSet::<8>::empty();
    set.include(Rect::new(0, 0, 10, 10));
    set.include(Rect::new(30, 0, 10, 10));
    set.include(Rect::new(10, 0, 20, 10));
    assert_eq!(set.len(), 1);
    assert_eq!(set.bounds(), Rect::new(0, 0, 40, 10));
}

#[test]
fn rectset_duplicate_and_contained_do_not_grow() {
    let mut set = RectSet::<4>::empty();
    let outer = Rect::new(0, 0, 10, 10);
    set.include(outer);
    set.include(outer);
    set.include(Rect::new(2, 2, 3, 3));
    assert_eq!(set.len(), 1);
    assert_eq!(set.total_area(), 100);
}

#[test]
fn rectset_capacity_and_spare() {
    let mut set = RectSet::<3>::empty();
    assert_eq!(set.capacity(), 3);
    assert_eq!(set.spare(), 3);
    set.include(Rect::new(0, 0, 1, 1));
    assert_eq!(set.spare(), 2);
    set.include(Rect::new(3, 0, 1, 1));
    assert_eq!(set.spare(), 1);
    set.include(Rect::new(6, 0, 1, 1));
    assert_eq!(set.spare(), 0);
}

#[test]
fn rectset_full_accepts_merge() {
    let mut set = RectSet::<1>::empty();
    set.include(Rect::new(0, 0, 2, 2));
    set.include(Rect::new(2, 0, 2, 2));
    assert_eq!(set.len(), 1);
    assert_eq!(set.bounds(), Rect::new(0, 0, 4, 2));
}

#[test]
fn rectset_overflow_chooses_cheapest() {
    let mut set = RectSet::<2>::empty();
    set.include(Rect::new(0, 0, 10, 10));
    set.include(Rect::new(100, 0, 10, 10));
    set.include(Rect::new(10, 0, 10, 10));
    assert_eq!(set.len(), 2);
    assert!(set.iter().any(|r| r == Rect::new(0, 0, 20, 10)));
    assert!(set.iter().any(|r| r == Rect::new(100, 0, 10, 10)));
}

#[test]
fn rectset_overflow_tie_keeps_first() {
    let mut set = RectSet::<2>::empty();
    set.include(Rect::new(0, 0, 10, 10));
    set.include(Rect::new(100, 0, 10, 10));
    set.include(Rect::new(50, 0, 10, 10));
    assert_eq!(set.len(), 2);
    assert!(set.iter().any(|r| r == Rect::new(0, 0, 60, 10)));
    assert!(set.iter().any(|r| r == Rect::new(100, 0, 10, 10)));
}

#[test]
fn rectset_clear_allows_reuse() {
    let mut set = RectSet::<2>::empty();
    set.include(Rect::new(0, 0, 2, 2));
    set.clear();
    assert!(set.is_empty());
    assert_eq!(set.spare(), 2);
    set.include(Rect::new(5, 5, 1, 1));
    assert_eq!(set.bounds(), Rect::new(5, 5, 1, 1));
}

#[test]
fn rectset_bounds_empty() {
    assert_eq!(RectSet::<4>::empty().bounds(), Rect::EMPTY);
}

#[test]
fn rectset_bounds_disjoint() {
    let mut set = RectSet::<4>::empty();
    set.include(Rect::new(5, 6, 2, 3));
    set.include(Rect::new(20, 30, 4, 5));
    assert_eq!(set.bounds(), Rect::new(5, 6, 19, 29));
}

#[test]
fn rectset_total_area_large() {
    let mut set = RectSet::<1>::empty();
    let area = u32::MAX as u64 * u32::MAX as u64;
    set.include(Rect::new(0, 0, u32::MAX, u32::MAX));
    assert_eq!(set.total_area(), area);
}

#[test]
fn rectset_iterator_exhaustion_is_stable() {
    let mut set = RectSet::<2>::empty();
    set.include(Rect::new(0, 0, 1, 1));
    let mut iter = set.iter();
    assert_eq!(iter.next(), Some(Rect::new(0, 0, 1, 1)));
    assert_eq!(iter.next(), None);
    assert_eq!(iter.next(), None);
}

#[test]
fn rectset_reference_into_iterator() {
    let mut set = RectSet::<3>::empty();
    set.include(Rect::new(0, 0, 1, 1));
    set.include(Rect::new(3, 0, 1, 1));
    let seen: Vec<_> = (&set).into_iter().collect();
    assert_eq!(seen.len(), 2);
    assert!(seen.contains(&Rect::new(0, 0, 1, 1)));
    assert!(seen.contains(&Rect::new(3, 0, 1, 1)));
}

#[test]
fn rectset_owned_into_iterator() {
    let mut set = RectSet::<3>::empty();
    set.include(Rect::new(0, 0, 1, 1));
    set.include(Rect::new(3, 0, 1, 1));
    let seen: Vec<_> = set.into_iter().collect();
    assert_eq!(seen.len(), 2);
    assert!(seen.contains(&Rect::new(0, 0, 1, 1)));
    assert!(seen.contains(&Rect::new(3, 0, 1, 1)));
}

#[test]
fn rectset_include_set_same_capacity() {
    let mut src = RectSet::<3>::empty();
    src.include(Rect::new(0, 0, 1, 1));
    src.include(Rect::new(2, 0, 1, 1));
    let mut dst = RectSet::<3>::empty();
    dst.include_set(&src);
    assert_eq!(dst.len(), 2);
    assert_eq!(dst.total_area(), 2);
}

#[test]
fn rectset_include_set_smaller_capacity() {
    let mut src = RectSet::<3>::empty();
    src.include(Rect::new(0, 0, 1, 1));
    src.include(Rect::new(2, 0, 1, 1));
    src.include(Rect::new(4, 0, 1, 1));
    let mut dst = RectSet::<1>::empty();
    dst.include_set(&src);
    assert_eq!(dst.len(), 1);
    assert_eq!(dst.bounds(), Rect::new(0, 0, 5, 1));
}

#[test]
fn rectset_include_empty_and_zero_capacity() {
    let mut dst = RectSet::<2>::empty();
    dst.include_set(&RectSet::<4>::empty());
    assert!(dst.is_empty());
    let mut zero = RectSet::<0>::empty();
    zero.include(Rect::new(0, 0, 1, 1));
    dst.include_set(&zero);
    assert!(dst.is_empty());
}

#[test]
fn rectset_default_capacity_overflows_by_merging() {
    let mut set = RectSet::<DEFAULT_SET_CAPACITY>::empty();
    for i in 0..DEFAULT_SET_CAPACITY {
        set.include(Rect::new(i as u32 * 3, 0, 1, 1));
    }
    assert_eq!(set.len(), DEFAULT_SET_CAPACITY);
    assert_eq!(set.spare(), 0);
    set.include(Rect::new(100, 0, 1, 1));
    assert_eq!(set.len(), DEFAULT_SET_CAPACITY);
    assert_eq!(set.total_area(), 71);
}

// Format, Packed and Rgb conversions.

#[test]
fn rgb_default_and_constants() {
    assert_eq!(Rgb::default(), Rgb::BLACK);
    assert_eq!(Rgb::BLACK, Rgb::new(0, 0, 0));
    assert_eq!(Rgb::WHITE, Rgb::new(255, 255, 255));
}

#[test]
fn rgb_new_preserves_channels() {
    let rgb = Rgb::new(0x12, 0x34, 0x56);
    assert_eq!((rgb.r, rgb.g, rgb.b), (0x12, 0x34, 0x56));
}

#[test]
fn packed_default_raw_and_value() {
    assert_eq!(Packed::default(), Packed::raw(0));
    assert_eq!(Packed::raw(0xDEAD_BEEF).value(), 0xDEAD_BEEF);
}

#[test]
fn format_default_is_xrgb8888() {
    assert_eq!(Format::default(), Format::XRGB8888);
}

#[test]
fn format_xrgb_metadata() {
    let format = Format::XRGB8888;
    assert_eq!(format.bits_per_pixel(), 32);
    assert_eq!(format.bytes_per_pixel(), 4);
    assert_eq!(format.red_mask(), 0x00FF_0000);
    assert_eq!(format.green_mask(), 0x0000_FF00);
    assert_eq!(format.blue_mask(), 0x0000_00FF);
    assert_eq!(
        (
            format.red_shift(),
            format.green_shift(),
            format.blue_shift()
        ),
        (16, 8, 0)
    );
}

#[test]
fn format_bgrx_metadata() {
    let format = Format::BGRX8888;
    assert_eq!(format.bits_per_pixel(), 32);
    assert_eq!(format.red_mask(), 0x0000_00FF);
    assert_eq!(format.green_mask(), 0x0000_FF00);
    assert_eq!(format.blue_mask(), 0x00FF_0000);
    assert_eq!(
        (
            format.red_shift(),
            format.green_shift(),
            format.blue_shift()
        ),
        (0, 8, 16)
    );
}

#[test]
fn format_rgb888_metadata() {
    let format = Format::RGB888;
    assert_eq!(format.bits_per_pixel(), 24);
    assert_eq!(format.bytes_per_pixel(), 3);
    assert_eq!(format.red_mask(), 0x00FF_0000);
    assert_eq!(format.green_mask(), 0x0000_FF00);
    assert_eq!(format.blue_mask(), 0x0000_00FF);
}

#[test]
fn format_rgb565_metadata() {
    let format = Format::RGB565;
    assert_eq!(format.bits_per_pixel(), 16);
    assert_eq!(format.bytes_per_pixel(), 2);
    assert_eq!(format.red_mask(), 0xF800);
    assert_eq!(format.green_mask(), 0x07E0);
    assert_eq!(format.blue_mask(), 0x001F);
    assert_eq!(
        (
            format.red_shift(),
            format.green_shift(),
            format.blue_shift()
        ),
        (11, 5, 0)
    );
}

#[test]
fn format_custom_accessors() {
    let format = Format::from_masks(24, 0x0000_00FF, 0, 0x0000_FF00, 8, 0x00FF_0000, 16);
    assert_eq!(format.bits_per_pixel(), 24);
    assert_eq!(format.red_mask(), 0x0000_00FF);
    assert_eq!(format.green_shift(), 8);
    assert_eq!(format.blue_mask(), 0x00FF_0000);
    assert_eq!(format.blue_shift(), 16);
    assert!(format.is_valid());
}

#[test]
fn format_bytes_per_pixel() {
    assert_eq!(Format::XRGB8888.bytes_per_pixel(), 4);
    assert_eq!(Format::RGB888.bytes_per_pixel(), 3);
    assert_eq!(Format::RGB565.bytes_per_pixel(), 2);
    assert_eq!(Format::from_masks(0, 0, 0, 0, 0, 0, 0).bytes_per_pixel(), 0);
}

#[test]
fn format_supported_and_valid_builtins() {
    for format in [Format::XRGB8888, Format::BGRX8888, Format::RGB888] {
        assert!(format.is_supported());
        assert!(format.is_valid());
    }
    assert!(Format::RGB565.is_valid());
    assert!(!Format::RGB565.is_supported());
}

#[test]
fn format_xrgb_detection() {
    assert!(Format::XRGB8888.is_xrgb8888());
    assert!(Format::default().is_xrgb8888());
    assert!(!Format::BGRX8888.is_xrgb8888());
    assert!(!Format::RGB888.is_xrgb8888());
    assert!(!Format::from_masks(32, 0x00FF_0000, 8, 0x0000_FF00, 8, 0x0000_00FF, 0).is_xrgb8888());
}

#[test]
fn format_compatible_identity() {
    assert!(Format::XRGB8888.compatible(Format::XRGB8888));
    assert!(Format::RGB888.compatible(Format::RGB888));
    assert!(Format::XRGB8888.compatible(Format::default()));
}

#[test]
fn format_compatible_checks_width_and_shift() {
    assert!(!Format::XRGB8888.compatible(Format::BGRX8888));
    assert!(!Format::XRGB8888.compatible(Format::RGB888));
    let shifted = Format::from_masks(32, 0x00FF_0000, 17, 0x0000_FF00, 8, 0x0000_00FF, 0);
    assert!(!Format::XRGB8888.compatible(shifted));
}

#[test]
fn format_invalid_zero_and_wide_bpp() {
    assert!(!Format::from_masks(0, 0, 0, 0, 0, 0, 0).is_valid());
    assert!(!Format::from_masks(33, 0, 0, 0, 0, 0, 0).is_valid());
}

#[test]
fn format_invalid_mask_above_width() {
    assert!(!Format::from_masks(24, 0xFF00_0000, 16, 0, 0, 0, 0).is_valid());
    assert!(!Format::from_masks(16, 0x0001_0000, 16, 0, 0, 0, 0).is_valid());
}

#[test]
fn format_invalid_overlapping_channels() {
    assert!(!Format::from_masks(32, 0x0000_FF00, 8, 0x0000_0F00, 8, 0, 0).is_valid());
    assert!(!Format::from_masks(32, 0x0000_00FF, 0, 0, 0, 0x0000_00FF, 0).is_valid());
}

#[test]
fn format_invalid_noncontiguous_mask() {
    assert!(!Format::from_masks(32, 0x0000_0500, 8, 0, 0, 0, 0).is_valid());
}

#[test]
fn format_invalid_shift_mismatch_and_range() {
    assert!(!Format::from_masks(32, 0x00FF_0000, 8, 0, 0, 0, 0).is_valid());
    assert!(!Format::from_masks(32, 0, 0, 0, 0, 0, 32).is_valid());
    assert!(!Format::from_masks(32, 0, 0, 0, 0, 0, 40).is_valid());
}

#[test]
fn format_valid_empty_channels_and_top_bit() {
    assert!(Format::from_masks(32, 0, 0, 0, 0, 0, 0).is_valid());
    assert!(Format::from_masks(32, 0x8000_0000, 31, 0, 0, 0, 0).is_valid());
}

#[test]
fn format_pack_xrgb_and_bgrx() {
    let rgb = Rgb::new(0x12, 0x34, 0x56);
    assert_eq!(Format::XRGB8888.pack(rgb).value(), 0xFF12_3456);
    assert_eq!(Format::BGRX8888.pack(rgb).value(), 0xFF56_3412);
}

#[test]
fn format_pack_rgb888_and_rgb565() {
    assert_eq!(Format::RGB888.pack(Rgb::WHITE).value(), 0x00FF_FFFF);
    assert_eq!(Format::RGB565.pack(Rgb::new(255, 0, 0)).value(), 0xF800);
    assert_eq!(Format::RGB565.pack(Rgb::new(0, 255, 0)).value(), 0x07E0);
    assert_eq!(Format::RGB565.pack(Rgb::new(0, 0, 255)).value(), 0x001F);
    assert_eq!(Format::RGB565.pack(Rgb::WHITE).value(), 0xFFFF);
}

#[test]
fn format_pack_black_white_and_rgb_helper() {
    for format in [
        Format::XRGB8888,
        Format::BGRX8888,
        Format::RGB888,
        Format::RGB565,
    ] {
        assert_eq!(format.black(), format.pack(Rgb::BLACK));
        assert_eq!(format.white(), format.pack(Rgb::WHITE));
        assert_eq!(format.rgb(1, 2, 3), format.pack(Rgb::new(1, 2, 3)));
    }
}

#[test]
fn format_pack_narrow_channels_do_not_bleed() {
    let format = Format::RGB565;
    assert_eq!(format.pack(Rgb::new(255, 0, 0)).value(), 0xF800);
    assert_eq!(format.pack(Rgb::new(0, 255, 0)).value(), 0x07E0);
    assert_eq!(format.pack(Rgb::new(0, 0, 255)).value(), 0x001F);
    assert_eq!(format.pack(Rgb::new(0x12, 0x34, 0x56)).value(), 0x9696);
}

#[test]
fn format_unpack_8bit_roundtrip() {
    for format in [Format::XRGB8888, Format::BGRX8888, Format::RGB888] {
        for value in 0..=255u8 {
            let rgb = Rgb::new(value, value.wrapping_add(17), value.wrapping_add(93));
            assert_eq!(format.unpack(format.pack(rgb)), rgb);
        }
    }
}

#[test]
fn format_unpack_ignores_unused_bits() {
    assert_eq!(
        Format::XRGB8888.unpack(Packed::raw(0x0012_3456)),
        Rgb::new(0x12, 0x34, 0x56)
    );
    assert_eq!(
        Format::RGB888.unpack(Packed::raw(0xFF12_3456)),
        Rgb::new(0x12, 0x34, 0x56)
    );
}

#[test]
fn format_unpack_rgb565_scaling() {
    assert_eq!(
        Format::RGB565.unpack(Packed::raw(0xF800)),
        Rgb::new(255, 0, 0)
    );
    assert_eq!(
        Format::RGB565.unpack(Packed::raw(0x07E0)),
        Rgb::new(0, 255, 0)
    );
    assert_eq!(
        Format::RGB565.unpack(Packed::raw(0x001F)),
        Rgb::new(0, 0, 255)
    );
    assert_eq!(
        Format::RGB565.unpack(Packed::raw(0x8410)),
        Rgb::new(132, 130, 132)
    );
}

#[test]
fn format_unpack_empty_channels() {
    let format = Format::from_masks(32, 0, 0, 0x0000_FF00, 8, 0, 0);
    assert_eq!(format.unpack(Packed::raw(0xFFFF_FFFF)), Rgb::new(0, 255, 0));
}

#[test]
fn format_convert_identical_preserves_raw() {
    let pixel = Packed::raw(0xDEAD_BEEF);
    assert_eq!(Format::XRGB8888.convert(Format::XRGB8888, pixel), pixel);
    assert_eq!(Format::RGB888.convert(Format::RGB888, pixel), pixel);
}

#[test]
fn format_convert_xrgb_bgrx_roundtrip() {
    let source = Format::XRGB8888.rgb(0x12, 0x34, 0x56);
    let swapped = Format::XRGB8888.convert(Format::BGRX8888, source);
    assert_eq!(swapped.value(), 0xFF56_3412);
    assert_eq!(Format::BGRX8888.convert(Format::XRGB8888, swapped), source);
}

#[test]
fn format_convert_24_and_32_bpp() {
    let rgb = Rgb::new(0x12, 0x34, 0x56);
    let xrgb = Format::XRGB8888.pack(rgb);
    let rgb888 = Format::XRGB8888.convert(Format::RGB888, xrgb);
    assert_eq!(rgb888.value(), 0x0012_3456);
    assert_eq!(Format::RGB888.convert(Format::XRGB8888, rgb888), xrgb);
}

#[test]
fn format_convert_rgb565_scales_channels() {
    assert_eq!(
        Format::XRGB8888
            .convert(Format::RGB565, Format::XRGB8888.rgb(255, 0, 0))
            .value(),
        0xF800
    );
    assert_eq!(
        Format::XRGB8888
            .convert(Format::RGB565, Format::XRGB8888.rgb(0, 255, 0))
            .value(),
        0x07E0
    );
    assert_eq!(
        Format::XRGB8888
            .convert(Format::RGB565, Format::XRGB8888.rgb(0, 0, 255))
            .value(),
        0x001F
    );
    let white = Format::RGB565.convert(Format::XRGB8888, Packed::raw(0xFFFF));
    assert_eq!(Format::XRGB8888.unpack(white), Rgb::WHITE);
}

#[test]
fn format_convert_custom_layout() {
    let source = Format::RGB888.rgb(0x12, 0x34, 0x56);
    let bgr888 = Format::from_masks(24, 0x0000_00FF, 0, 0x0000_FF00, 8, 0x00FF_0000, 16);
    assert_eq!(Format::RGB888.convert(bgr888, source).value(), 0x0056_3412);
}

// Canvas construction, clipping, pixels, drawing and damage.

#[test]
fn canvas_constructor_accessors() {
    let mut words = [0u32; 4];
    let canvas = xrgb_canvas(&mut words, 2, 2);
    assert_eq!(canvas.dims(), Dims::new(2, 2));
    assert_eq!(canvas.format(), Format::XRGB8888);
    assert_eq!(canvas.pitch(), 8);
    assert_eq!(canvas.bytes_per_pixel(), 4);
    assert_eq!(canvas.bounds(), Rect::new(0, 0, 2, 2));
    assert!(canvas.is_tracking());
    assert!(!canvas.is_write_combining());
}

#[test]
fn canvas_constructor_rejects_empty() {
    let mut bytes = [0u8; 16];
    assert_eq!(
        Canvas::new(&mut bytes, Dims::ZERO, 4, Format::XRGB8888).unwrap_err(),
        Error::EmptySurface
    );
    assert_eq!(
        Canvas::new(&mut bytes, Dims::new(0, 2), 4, Format::XRGB8888).unwrap_err(),
        Error::EmptySurface
    );
}

#[test]
fn canvas_constructor_rejects_unsupported_format() {
    let mut words = [0u32; 4];
    assert_eq!(
        try_canvas32(&mut words, Dims::new(2, 2), 8, Format::RGB565).unwrap_err(),
        Error::UnsupportedFormat { bits_per_pixel: 16 }
    );
}

#[test]
fn canvas_constructor_rejects_invalid_format() {
    let mut words = [0u32; 4];
    let bad = Format::from_masks(32, 0x00FF_0000, 8, 0, 0, 0, 0);
    assert_eq!(
        try_canvas32(&mut words, Dims::new(2, 2), 8, bad).unwrap_err(),
        Error::InvalidFormat
    );
}

#[test]
fn canvas_constructor_rejects_small_pitch() {
    let mut words = [0u32; 4];
    assert_eq!(
        try_canvas32(&mut words, Dims::new(2, 2), 4, Format::XRGB8888).unwrap_err(),
        Error::PitchTooSmall {
            pitch: 4,
            required: 8
        }
    );
}

#[test]
fn canvas_constructor_rejects_small_buffer() {
    let mut words = [0u32; 3];
    assert_eq!(
        try_canvas32(&mut words, Dims::new(2, 2), 8, Format::XRGB8888).unwrap_err(),
        Error::BufferTooSmall {
            len: 12,
            required: 16
        }
    );
}

#[test]
fn canvas_constructor_rejects_unaligned_base() {
    let mut bytes = [0u8; 16];
    let offset = unaligned_u32_offset(bytes.as_ptr());
    assert_eq!(
        Canvas::new(&mut bytes[offset..], Dims::new(1, 1), 4, Format::XRGB8888).unwrap_err(),
        Error::Unaligned
    );
}

#[test]
fn canvas_constructor_rejects_unaligned_pitch() {
    let mut words = [0u32; 4];
    assert_eq!(
        try_canvas32(&mut words, Dims::new(2, 2), 10, Format::XRGB8888).unwrap_err(),
        Error::Unaligned
    );
}

#[test]
fn canvas_constructor_accepts_unaligned_rgb888() {
    // Four bytes of alignment slack plus the six-byte surface.
    let mut bytes = [0u8; 10];
    let offset = unaligned_u32_offset(bytes.as_ptr());
    let canvas = Canvas::new(&mut bytes[offset..], Dims::new(2, 1), 6, Format::RGB888);
    assert!(canvas.is_ok());
}

#[test]
fn canvas_constructor_accepts_padded_rgb888() {
    let mut bytes = [0u8; 16];
    let canvas = Canvas::new(&mut bytes, Dims::new(2, 2), 8, Format::RGB888).unwrap();
    assert_eq!(canvas.pitch(), 8);
    assert_eq!(canvas.bytes_per_pixel(), 3);
}

#[test]
fn canvas_direct_valid_metadata_and_pixels() {
    let mut words = [0u32; 4];
    let base = NonNull::new(words.as_mut_ptr().cast::<u8>()).unwrap();
    {
        let mut canvas =
            unsafe { Canvas::direct(base, Dims::new(2, 2), 8, Format::XRGB8888, false, ScalarOps) }
                .unwrap();
        assert_eq!(canvas.dims(), Dims::new(2, 2));
        assert!(canvas.write_pixel(1, 1, Packed::raw(0x1234_5678)));
        assert_eq!(canvas.read_pixel(1, 1), Some(Packed::raw(0x1234_5678)));
    }
    assert_eq!(words[3], 0x1234_5678);
}

#[test]
fn canvas_direct_rejects_unaligned_base() {
    let mut bytes = [0u8; 16];
    let offset = unaligned_u32_offset(bytes.as_ptr());
    let base = NonNull::new(unsafe { bytes.as_mut_ptr().add(offset) }).unwrap();
    let result =
        unsafe { Canvas::direct(base, Dims::new(1, 1), 4, Format::XRGB8888, false, ScalarOps) };
    assert_eq!(result.unwrap_err(), Error::Unaligned);
}

#[test]
fn canvas_write_combining_toggle_and_fence() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    canvas.set_write_combining(true);
    assert!(canvas.is_write_combining());
    canvas.fence();
    canvas.fill(Format::XRGB8888.white());
    canvas.fence();
    canvas.set_write_combining(false);
    assert!(!canvas.is_write_combining());
    assert_eq!(words, [0xFFFF_FFFF; 4]);
}

#[test]
fn canvas_ops_accessors() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    assert!(format!("{:?}", canvas.ops()).contains("ScalarOps"));
    *canvas.ops_mut() = ScalarOps;
    assert!(format!("{:?}", canvas.ops()).contains("ScalarOps"));
}

#[test]
fn canvas_clip_inside_and_partial() {
    let mut words = [0u32; 6];
    let canvas = xrgb_canvas(&mut words, 3, 2);
    assert_eq!(
        canvas.clip(Rect::new(1, 0, 1, 2)),
        Some(Rect::new(1, 0, 1, 2))
    );
    assert_eq!(
        canvas.clip(Rect::new(2, 1, 5, 5)),
        Some(Rect::new(2, 1, 1, 1))
    );
}

#[test]
fn canvas_clip_empty_and_outside() {
    let mut words = [0u32; 6];
    let canvas = xrgb_canvas(&mut words, 3, 2);
    assert_eq!(canvas.clip(Rect::EMPTY), None);
    assert_eq!(canvas.clip(Rect::new(3, 0, 1, 1)), None);
    assert_eq!(canvas.clip(Rect::new(0, 2, 1, 1)), None);
}

#[test]
fn canvas_read_write_pixel_32bpp() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    assert!(canvas.write_pixel(1, 1, Packed::raw(0xDEAD_BEEF)));
    assert_eq!(canvas.read_pixel(1, 1), Some(Packed::raw(0xDEAD_BEEF)));
    assert_eq!(canvas.dirty().bounds(), Rect::new(1, 1, 1, 1));
    assert_eq!(words[3], 0xDEAD_BEEF);
}

#[test]
fn canvas_read_write_pixel_24bpp() {
    let mut bytes = [0xA5u8; 18];
    {
        let mut canvas = Canvas::new(&mut bytes, Dims::new(2, 2), 8, Format::RGB888).unwrap();
        assert!(canvas.write_pixel(1, 1, Packed::raw(0x0012_3456)));
        assert_eq!(canvas.read_pixel(1, 1), Some(Packed::raw(0x0012_3456)));
    }
    assert_eq!(&bytes[11..14], &[0x56, 0x34, 0x12]);
    assert_eq!(bytes[8], 0xA5);
    assert_eq!(bytes[14], 0xA5);
}

#[test]
fn canvas_pixel_oob_is_noop() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    assert_eq!(canvas.read_pixel(2, 0), None);
    assert_eq!(canvas.read_pixel(0, 2), None);
    assert_eq!(canvas.read_pixel(u32::MAX, u32::MAX), None);
    assert!(!canvas.write_pixel(2, 0, Format::XRGB8888.white()));
    assert!(!canvas.write_pixel(0, 2, Format::XRGB8888.white()));
    assert!(canvas.dirty().is_empty());
    assert_eq!(words, [0; 4]);
}

#[test]
fn canvas_fill_rect_clipped() {
    let mut words = [0u32; 16];
    {
        let mut canvas = xrgb_canvas(&mut words, 4, 4);
        assert_eq!(
            canvas.fill_rect(Rect::new(3, 2, 5, 5), Format::XRGB8888.white()),
            Some(Rect::new(3, 2, 1, 2))
        );
    }
    assert_eq!(words[2 * 4 + 3], 0xFFFF_FFFF);
    assert_eq!(words[3 * 4 + 3], 0xFFFF_FFFF);
    assert_eq!(words[2 * 4 + 2], 0);
}

#[test]
fn canvas_fill_rect_outside_and_empty() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    assert_eq!(
        canvas.fill_rect(Rect::new(2, 0, 1, 1), Format::XRGB8888.white()),
        None
    );
    assert_eq!(
        canvas.fill_rect(Rect::new(0, 2, 1, 1), Format::XRGB8888.white()),
        None
    );
    assert_eq!(
        canvas.fill_rect(Rect::EMPTY, Format::XRGB8888.white()),
        None
    );
    assert!(canvas.dirty().is_empty());
    assert_eq!(words, [0; 4]);
}

#[test]
fn canvas_fill_whole_surface() {
    let mut words = [0u32; 6];
    let mut canvas = xrgb_canvas(&mut words, 3, 2);
    let color = Format::XRGB8888.rgb(1, 2, 3);
    assert_eq!(canvas.fill(color), Rect::new(0, 0, 3, 2));
    assert_eq!(canvas.dirty().bounds(), Rect::new(0, 0, 3, 2));
    assert_eq!(words, [color.value(); 6]);
}

#[test]
fn canvas_fill_rect_24bpp() {
    let mut bytes = [0u8; 18];
    {
        let mut canvas = Canvas::new(&mut bytes, Dims::new(2, 2), 8, Format::RGB888).unwrap();
        assert_eq!(
            canvas.fill_rect(Rect::new(1, 0, 3, 2), Format::RGB888.rgb(0x12, 0x34, 0x56)),
            Some(Rect::new(1, 0, 1, 2))
        );
    }
    assert_eq!(&bytes[3..6], &[0x56, 0x34, 0x12]);
    assert_eq!(&bytes[11..14], &[0x56, 0x34, 0x12]);
    assert_eq!(bytes[0], 0);
    assert_eq!(bytes[6], 0);
}

#[test]
fn canvas_fill_preserves_pitch_padding() {
    let mut words = [0xA5A5_A5A5; 12];
    {
        let mut canvas = canvas32(&mut words, Dims::new(2, 2), 12, Format::XRGB8888);
        canvas.fill_rect(Rect::new(1, 0, 1, 2), Packed::raw(0x1122_3344));
    }
    assert_eq!(words[1], 0x1122_3344);
    assert_eq!(words[4], 0x1122_3344);
    assert_eq!(words[2], 0xA5A5_A5A5);
    assert_eq!(words[5], 0xA5A5_A5A5);
}

#[test]
fn canvas_fill_damage_is_clipped_and_merged() {
    let mut words = [0u32; 8];
    let mut canvas = xrgb_canvas(&mut words, 4, 2);
    canvas.fill_rect(Rect::new(3, 1, 5, 5), Format::XRGB8888.white());
    assert_eq!(canvas.dirty().bounds(), Rect::new(3, 1, 1, 1));
    canvas.fill_rect(Rect::new(2, 1, 1, 1), Format::XRGB8888.white());
    assert_eq!(canvas.dirty().len(), 1);
    assert_eq!(canvas.dirty().bounds(), Rect::new(2, 1, 2, 1));
}

#[test]
fn canvas_tracking_disable_and_enable() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    canvas.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.white());
    assert_eq!(canvas.dirty().len(), 1);
    canvas.set_tracking(false);
    assert!(!canvas.is_tracking());
    assert!(canvas.dirty().is_empty());
    canvas.fill_rect(Rect::new(1, 0, 1, 1), Format::XRGB8888.white());
    assert!(canvas.dirty().is_empty());
    canvas.set_tracking(true);
    canvas.fill_rect(Rect::new(0, 1, 1, 1), Format::XRGB8888.white());
    assert_eq!(canvas.dirty().bounds(), Rect::new(0, 1, 1, 1));
}

#[test]
fn canvas_take_and_clear_dirty() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    canvas.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.white());
    let taken = canvas.take_dirty();
    assert_eq!(taken.len(), 1);
    assert!(canvas.dirty().is_empty());
    canvas.fill_rect(Rect::new(1, 0, 1, 1), Format::XRGB8888.white());
    canvas.clear_dirty();
    assert!(canvas.dirty().is_empty());
}

#[test]
fn canvas_write_combining_fill() {
    let mut words = [0u32; 4];
    let mut canvas = xrgb_canvas(&mut words, 2, 2);
    canvas.set_write_combining(true);
    assert_eq!(
        canvas.fill(Format::XRGB8888.rgb(9, 8, 7)),
        Rect::new(0, 0, 2, 2)
    );
    assert_eq!(words, [Format::XRGB8888.rgb(9, 8, 7).value(); 4]);
}

#[test]
fn canvas_blit_full_contiguous() {
    let src = pattern_words(4, 2);
    let mut dst = [0u32; 8];
    let source = view32(&src, Dims::new(4, 2), 16, Format::XRGB8888);
    {
        let mut canvas = xrgb_canvas(&mut dst, 4, 2);
        assert_eq!(
            canvas
                .blit(Rect::new(0, 0, 4, 2), &source, Rect::new(0, 0, 4, 2))
                .unwrap(),
            Some(Rect::new(0, 0, 4, 2))
        );
    }
    assert_eq!(dst, src.as_slice());
}

#[test]
fn canvas_blit_partial_rows() {
    let src = pattern_words(4, 3);
    let mut dst = [0u32; 12];
    let source = view32(&src, Dims::new(4, 3), 16, Format::XRGB8888);
    {
        let mut canvas = xrgb_canvas(&mut dst, 4, 3);
        assert_eq!(
            canvas
                .blit(Rect::new(1, 0, 2, 2), &source, Rect::new(1, 1, 2, 2))
                .unwrap(),
            Some(Rect::new(1, 0, 2, 2))
        );
    }
    assert_eq!(dst[1], src[5]);
    assert_eq!(dst[2], src[6]);
    assert_eq!(dst[5], src[9]);
    assert_eq!(dst[6], src[10]);
    assert_eq!(dst[0], 0);
    assert_eq!(dst[4], 0);
}

#[test]
fn canvas_blit_destination_clipping_shifts_source() {
    let src = pattern_words(2, 2);
    let mut dst = [0u32; 6];
    let source = view32(&src, Dims::new(2, 2), 8, Format::XRGB8888);
    {
        let mut canvas = xrgb_canvas(&mut dst, 3, 2);
        assert_eq!(
            canvas
                .blit(Rect::new(2, 1, 2, 2), &source, Rect::new(0, 0, 2, 2))
                .unwrap(),
            Some(Rect::new(2, 1, 1, 1))
        );
    }
    assert_eq!(dst[5], src[0]);
    assert_eq!(dst[4], 0);
}

#[test]
fn canvas_blit_source_clipping() {
    let src = pattern_words(3, 3);
    let mut dst = [0u32; 9];
    let source = view32(&src, Dims::new(3, 3), 12, Format::XRGB8888);
    {
        let mut canvas = xrgb_canvas(&mut dst, 3, 3);
        assert_eq!(
            canvas
                .blit(Rect::new(0, 0, 3, 3), &source, Rect::new(2, 2, 4, 4))
                .unwrap(),
            Some(Rect::new(0, 0, 1, 1))
        );
    }
    assert_eq!(dst[0], src[8]);
    assert_eq!(&dst[1..], &[0; 8]);
}

#[test]
fn canvas_blit_requested_min_dimensions() {
    let src = pattern_words(4, 4);
    let mut dst = [0u32; 16];
    let source = view32(&src, Dims::new(4, 4), 16, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 4, 4);
    assert_eq!(
        canvas
            .blit(Rect::new(0, 0, 4, 4), &source, Rect::new(1, 1, 2, 3))
            .unwrap(),
        Some(Rect::new(0, 0, 2, 3))
    );
    assert_eq!(dst[0], src[5]);
    assert_eq!(dst[1], src[6]);
    assert_eq!(dst[5], src[10]);
    assert_eq!(dst[8], src[13]);
}

#[test]
fn canvas_blit_empty_and_outside() {
    let src = pattern_words(2, 2);
    let mut dst = [0u32; 4];
    let source = view32(&src, Dims::new(2, 2), 8, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 2, 2);
    assert_eq!(
        canvas
            .blit(Rect::EMPTY, &source, Rect::new(0, 0, 1, 1))
            .unwrap(),
        None
    );
    assert_eq!(
        canvas
            .blit(Rect::new(0, 0, 1, 1), &source, Rect::EMPTY)
            .unwrap(),
        None
    );
    assert_eq!(
        canvas
            .blit(Rect::new(2, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
            .unwrap(),
        None
    );
    assert_eq!(
        canvas
            .blit(Rect::new(0, 0, 1, 1), &source, Rect::new(2, 0, 1, 1))
            .unwrap(),
        None
    );
    assert!(canvas.dirty().is_empty());
    assert_eq!(dst, [0; 4]);
}

#[test]
fn canvas_blit_format_mismatch() {
    let src = [Format::BGRX8888.white().value()];
    let mut dst = [0u32; 1];
    let source = view32(&src, Dims::new(1, 1), 4, Format::BGRX8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    assert_eq!(
        canvas
            .blit(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
            .unwrap_err(),
        Error::FormatMismatch {
            dst: Format::XRGB8888,
            src: Format::BGRX8888
        }
    );
    assert!(canvas.dirty().is_empty());
}

#[test]
fn canvas_blit_24bpp() {
    let src = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    let mut dst = [0u8; 27];
    let source = View::new(&src, Dims::new(2, 2), 6, Format::RGB888).unwrap();
    {
        let mut canvas = Canvas::new(&mut dst, Dims::new(3, 3), 9, Format::RGB888).unwrap();
        assert_eq!(
            canvas
                .blit(Rect::new(2, 2, 2, 2), &source, Rect::new(0, 0, 2, 2))
                .unwrap(),
            Some(Rect::new(2, 2, 1, 1))
        );
    }
    assert_eq!(&dst[24..27], &src[0..3]);
    assert_eq!(&dst[0..24], &[0; 24]);
}

#[test]
fn canvas_copy_to_origin_clipping() {
    let mut src = pattern_words(2, 2);
    let mut dst = [0u32; 6];
    let source = xrgb_canvas(&mut src, 2, 2);
    let mut dest = xrgb_canvas(&mut dst, 3, 2);
    assert_eq!(
        source.copy_to(&mut dest, (2, 0)).unwrap(),
        Some(Rect::new(2, 0, 1, 2))
    );
    assert_eq!(dst[2], src[0]);
    assert_eq!(dst[5], src[2]);
    assert_eq!(dst[0], 0);
}

#[test]
fn canvas_copy_to_format_mismatch() {
    let mut src = [0u32; 1];
    let mut dst = [0u8; 3];
    let source = xrgb_canvas(&mut src, 1, 1);
    let mut dest = Canvas::new(&mut dst, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    assert_eq!(
        source.copy_to(&mut dest, (0, 0)).unwrap_err(),
        Error::FormatMismatch {
            dst: Format::RGB888,
            src: Format::XRGB8888
        }
    );
}

#[test]
fn canvas_blend_alpha_zero_is_noop() {
    let src = [Format::XRGB8888.white().value()];
    let mut dst = [Packed::raw(0x0011_2233).value()];
    let source = view32(&src, Dims::new(1, 1), 4, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    assert_eq!(
        canvas
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 0)
            .unwrap(),
        None
    );
    assert!(canvas.dirty().is_empty());
    assert_eq!(dst, [0x0011_2233]);
}

#[test]
fn canvas_blend_alpha_255_is_copy() {
    let src = [Format::XRGB8888.rgb(0x12, 0x34, 0x56).value()];
    let mut dst = [0u32; 1];
    let source = view32(&src, Dims::new(1, 1), 4, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    assert_eq!(
        canvas
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 255)
            .unwrap(),
        Some(Rect::new(0, 0, 1, 1))
    );
    assert_eq!(dst, src);
}

#[test]
fn canvas_blend_alpha_half_is_bytewise() {
    let src = [0xFF44_5566];
    let mut dst = [0x0011_2233];
    let source = view32(&src, Dims::new(1, 1), 4, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    canvas
        .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 128)
        .unwrap();
    assert_eq!(dst, [0x802A_3B4C]);
    assert_eq!(dst[0], blend_word(0x0011_2233, 0xFF44_5566, 128, 127));
}

#[test]
fn canvas_blend_24bpp() {
    let src = [0x66u8, 0x55, 0x44];
    let mut dst = [0x33u8, 0x22, 0x11];
    let source = View::new(&src, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    let mut canvas = Canvas::new(&mut dst, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    assert_eq!(
        canvas
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 128)
            .unwrap(),
        Some(Rect::new(0, 0, 1, 1))
    );
    assert_eq!(dst, [0x4C, 0x3B, 0x2A]);
}

#[test]
fn canvas_blend_clipping() {
    let src = pattern_words(2, 2);
    let mut dst = [0u32; 6];
    let source = view32(&src, Dims::new(2, 2), 8, Format::XRGB8888);
    let mut canvas = xrgb_canvas(&mut dst, 3, 2);
    assert_eq!(
        canvas
            .blend_rect(Rect::new(2, 1, 2, 2), &source, Rect::new(0, 0, 2, 2), 255)
            .unwrap(),
        Some(Rect::new(2, 1, 1, 1))
    );
    assert_eq!(dst[5], src[0]);
}

#[test]
fn canvas_blend_format_mismatch() {
    let src = [Format::BGRX8888.white().value()];
    let mut dst = [0u32; 1];
    let source = view32(&src, Dims::new(1, 1), 4, Format::BGRX8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    assert_eq!(
        canvas
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 128)
            .unwrap_err(),
        Error::FormatMismatch {
            dst: Format::XRGB8888,
            src: Format::BGRX8888
        }
    );
    assert_eq!(
        canvas
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 0)
            .unwrap_err(),
        Error::FormatMismatch {
            dst: Format::XRGB8888,
            src: Format::BGRX8888
        }
    );
}

#[test]
fn canvas_convert_bgrx_to_xrgb() {
    let src = [Format::BGRX8888.rgb(0x10, 0x20, 0x30).value()];
    let mut dst = [0u32; 1];
    let source = view32(&src, Dims::new(1, 1), 4, Format::BGRX8888);
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    assert_eq!(
        canvas
            .convert_from(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
            .unwrap(),
        Some(Rect::new(0, 0, 1, 1))
    );
    assert_eq!(dst[0], 0xFF10_2030);
}

#[test]
fn canvas_convert_rgb888_to_xrgb() {
    let src = [0x30u8, 0x20, 0x10];
    let mut dst = [0u32; 1];
    let source = View::new(&src, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    let mut canvas = xrgb_canvas(&mut dst, 1, 1);
    canvas
        .convert_from(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
        .unwrap();
    assert_eq!(
        Format::XRGB8888.unpack(Packed::raw(dst[0])),
        Rgb::new(0x10, 0x20, 0x30)
    );
}

#[test]
fn canvas_convert_xrgb_to_rgb888() {
    let src = [Format::XRGB8888.rgb(0x10, 0x20, 0x30).value()];
    let mut dst = [0u8; 3];
    let source = view32(&src, Dims::new(1, 1), 4, Format::XRGB8888);
    let mut canvas = Canvas::new(&mut dst, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    canvas
        .convert_from(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
        .unwrap();
    assert_eq!(dst, [0x30, 0x20, 0x10]);
}

#[test]
fn canvas_convert_clipped() {
    let src = [
        0x30u8, 0x20, 0x10, 0x60, 0x50, 0x40, 0x90, 0x80, 0x70, 0xC0, 0xB0, 0xA0,
    ];
    let mut dst = [0u32; 9];
    let source = View::new(&src, Dims::new(2, 2), 6, Format::RGB888).unwrap();
    let mut canvas = xrgb_canvas(&mut dst, 3, 3);
    assert_eq!(
        canvas
            .convert_from(Rect::new(2, 2, 2, 2), &source, Rect::new(0, 0, 2, 2))
            .unwrap(),
        Some(Rect::new(2, 2, 1, 1))
    );
    assert_eq!(
        Format::XRGB8888.unpack(Packed::raw(dst[8])),
        Rgb::new(0x10, 0x20, 0x30)
    );
    assert_eq!(dst[7], 0);
}

#[test]
fn canvas_convert_same_format_matches_blit() {
    let src = pattern_words(2, 2);
    let source = view32(&src, Dims::new(2, 2), 8, Format::XRGB8888);
    let mut blit_dst = [0u32; 6];
    let mut convert_dst = [0u32; 6];
    let written = {
        let mut blit = xrgb_canvas(&mut blit_dst, 3, 2);
        let mut convert = xrgb_canvas(&mut convert_dst, 3, 2);
        let a = blit
            .blit(Rect::new(1, 0, 2, 2), &source, Rect::new(0, 0, 2, 2))
            .unwrap();
        let b = convert
            .convert_from(Rect::new(1, 0, 2, 2), &source, Rect::new(0, 0, 2, 2))
            .unwrap();
        assert_eq!(a, b);
        a
    };
    assert_eq!(written, Some(Rect::new(1, 0, 2, 2)));
    assert_eq!(blit_dst, convert_dst);
}

// View and Source behavior.

#[test]
fn view_accessors_and_clip() {
    let words = [0u32; 8];
    let view = view32(&words, Dims::new(2, 2), 12, Format::XRGB8888);
    assert_eq!(view.dims(), Dims::new(2, 2));
    assert_eq!(view.format(), Format::XRGB8888);
    assert_eq!(view.pitch(), 12);
    assert_eq!(view.bytes_per_pixel(), 4);
    assert_eq!(view.bounds(), Rect::new(0, 0, 2, 2));
    assert_eq!(
        view.clip(Rect::new(1, 1, 4, 4)),
        Some(Rect::new(1, 1, 1, 1))
    );
    assert_eq!(view.clip(Rect::new(2, 0, 1, 1)), None);
    assert_eq!(view.clip(Rect::EMPTY), None);
}

#[test]
fn view_reads_32bpp_with_pitch_padding() {
    let words = [
        0x0011_2233,
        0xAAAA_AAAA,
        0xCCCC_CCCC,
        0x0044_5566,
        0xBBBB_BBBB,
        0xDDDD_DDDD,
    ];
    let view = view32(&words, Dims::new(2, 2), 12, Format::XRGB8888);
    assert_eq!(view.read_pixel(0, 0), Some(Packed::raw(0x0011_2233)));
    assert_eq!(view.read_pixel(1, 0), Some(Packed::raw(0xAAAA_AAAA)));
    assert_eq!(view.read_pixel(0, 1), Some(Packed::raw(0x0044_5566)));
    assert_eq!(view.read_pixel(1, 1), Some(Packed::raw(0xBBBB_BBBB)));
}

#[test]
fn view_reads_24bpp_unaligned_with_pitch_padding() {
    // Four bytes of alignment slack plus one four-byte padded row.
    let mut bytes = [0xA5u8; 8];
    let offset = unaligned_u32_offset(bytes.as_ptr());
    bytes[offset..offset + 3].copy_from_slice(&[0x30, 0x20, 0x10]);
    let view = View::new(&bytes[offset..], Dims::new(1, 1), 4, Format::RGB888).unwrap();
    assert_eq!(view.read_pixel(0, 0), Some(Packed::raw(0x0010_2030)));
    assert_eq!(bytes[offset + 3], 0xA5);
}

#[test]
fn view_pixel_oob_returns_none() {
    let words = [0u32; 4];
    let view = view32(&words, Dims::new(2, 2), 8, Format::XRGB8888);
    assert_eq!(view.read_pixel(2, 0), None);
    assert_eq!(view.read_pixel(0, 2), None);
    assert_eq!(view.read_pixel(u32::MAX, u32::MAX), None);
}

#[test]
fn view_rejects_empty_unsupported_and_invalid() {
    let bytes = [0u8; 16];
    assert_eq!(
        View::new(&bytes, Dims::ZERO, 4, Format::XRGB8888).unwrap_err(),
        Error::EmptySurface
    );
    assert_eq!(
        View::new(&bytes, Dims::new(1, 1), 2, Format::RGB565).unwrap_err(),
        Error::UnsupportedFormat { bits_per_pixel: 16 }
    );
    let bad = Format::from_masks(32, 0x00FF_0000, 8, 0, 0, 0, 0);
    assert_eq!(
        View::new(&bytes, Dims::new(1, 1), 4, bad).unwrap_err(),
        Error::InvalidFormat
    );
}

#[test]
fn view_rejects_pitch_buffer_and_overflow() {
    let bytes = [0u8; 16];
    assert_eq!(
        View::new(&bytes, Dims::new(2, 1), 4, Format::XRGB8888).unwrap_err(),
        Error::PitchTooSmall {
            pitch: 4,
            required: 8
        }
    );
    assert_eq!(
        View::new(&bytes, Dims::new(2, 3), 8, Format::XRGB8888).unwrap_err(),
        Error::BufferTooSmall {
            len: 16,
            required: 24
        }
    );
    assert_eq!(
        View::new(&bytes, Dims::new(1, 2), usize::MAX, Format::RGB888).unwrap_err(),
        Error::Overflow
    );
}

#[test]
fn view_rejects_unaligned_32bpp_base() {
    let bytes = [0u8; 8];
    let offset = unaligned_u32_offset(bytes.as_ptr());
    assert_eq!(
        View::new(&bytes[offset..], Dims::new(1, 1), 4, Format::XRGB8888).unwrap_err(),
        Error::Unaligned
    );
}

#[test]
fn view_from_raw_valid_and_invalid() {
    let words = [0x1234_5678u32];
    let base = words.as_ptr().cast::<u8>();
    let view = unsafe { View::from_raw(base, Dims::new(1, 1), 4, Format::XRGB8888) }.unwrap();
    assert_eq!(view.read_pixel(0, 0), Some(Packed::raw(0x1234_5678)));
    let offset = unaligned_u32_offset(base);
    let unaligned =
        unsafe { View::from_raw(base.add(offset), Dims::new(1, 1), 4, Format::XRGB8888) };
    assert_eq!(unaligned.unwrap_err(), Error::Unaligned);
}

#[test]
fn canvas_view_exposes_source_metadata_and_pixels() {
    let mut words = [
        Format::XRGB8888.rgb(1, 2, 3).value(),
        Format::XRGB8888.rgb(4, 5, 6).value(),
    ];
    let canvas = xrgb_canvas(&mut words, 2, 1);
    let view = canvas.view();
    assert_eq!(view.dims(), canvas.dims());
    assert_eq!(view.format(), canvas.format());
    assert_eq!(view.pitch(), canvas.pitch());
    assert_eq!(view.read_pixel(1, 0), Some(Packed::raw(0xFF04_0506)));
    assert_eq!(unsafe { view.read_raw(0, 0) }, 0xFF01_0203);
}

#[test]
fn view_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<View<'static>>();
}

// OwnedSurface persistence and Source behavior.

#[test]
fn owned_new_accessors_and_zeroed_words() {
    let surface = OwnedSurface::new(Dims::new(2, 2), Format::XRGB8888).unwrap();
    assert_eq!(surface.dims(), Dims::new(2, 2));
    assert_eq!(surface.format(), Format::XRGB8888);
    assert_eq!(surface.pitch(), 8);
    assert_eq!(surface.bounds(), Rect::new(0, 0, 2, 2));
    assert_eq!(surface.words(), &[0; 4]);
    assert!(surface.dirty().is_empty());
}

#[test]
fn owned_from_words_preserves_extra_words() {
    let surface = OwnedSurface::from_words(
        vec![1, 2, 3, 4, 5],
        Dims::new(2, 2),
        Format::XRGB8888,
        ScalarOps,
    )
    .unwrap();
    assert_eq!(surface.words(), &[1, 2, 3, 4, 5]);
    assert_eq!(surface.read_pixel(0, 0), Some(Packed::raw(1)));
    assert_eq!(surface.read_pixel(1, 1), Some(Packed::raw(4)));
    assert_eq!(surface.view().dims(), Dims::new(2, 2));
}

#[test]
fn owned_constructor_rejects_bad_inputs() {
    assert_eq!(
        OwnedSurface::new(Dims::ZERO, Format::XRGB8888).unwrap_err(),
        Error::EmptySurface
    );
    assert_eq!(
        OwnedSurface::new(Dims::new(1, 1), Format::RGB888).unwrap_err(),
        Error::UnsupportedFormat { bits_per_pixel: 24 }
    );
    assert_eq!(
        OwnedSurface::new(Dims::new(1, 1), Format::RGB565).unwrap_err(),
        Error::UnsupportedFormat { bits_per_pixel: 16 }
    );
    let bad = Format::from_masks(32, 0x00FF_0000, 8, 0, 0, 0, 0);
    assert_eq!(
        OwnedSurface::new(Dims::new(1, 1), bad).unwrap_err(),
        Error::InvalidFormat
    );
    assert_eq!(
        OwnedSurface::from_words(vec![0; 2], Dims::new(2, 2), Format::XRGB8888, ScalarOps)
            .unwrap_err(),
        Error::BufferTooSmall {
            len: 8,
            required: 16
        }
    );
}

#[test]
fn owned_fill_and_pixel_damage_persist() {
    let mut surface = OwnedSurface::new(Dims::new(3, 2), Format::XRGB8888).unwrap();
    let color = Format::XRGB8888.rgb(1, 2, 3);
    assert_eq!(
        surface.fill_rect(Rect::new(0, 0, 2, 1), color),
        Some(Rect::new(0, 0, 2, 1))
    );
    assert!(surface.write_pixel(2, 0, color));
    assert_eq!(surface.dirty().len(), 1);
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 3, 1));
    assert_eq!(surface.words()[2], color.value());
}

#[test]
fn owned_raw_words_require_explicit_damage() {
    let mut surface = OwnedSurface::new(Dims::new(2, 1), Format::XRGB8888).unwrap();
    surface.words_mut()[0] = 0xFFFF_FFFF;
    assert!(surface.dirty().is_empty());
    surface.mark_dirty(Rect::EMPTY);
    assert!(surface.dirty().is_empty());
    surface.mark_dirty(Rect::new(0, 0, 1, 1));
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 1, 1));
}

#[test]
fn owned_take_and_clear_damage() {
    let mut surface = OwnedSurface::new(Dims::new(2, 1), Format::XRGB8888).unwrap();
    surface.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.white());
    let taken = surface.take_dirty();
    assert_eq!(taken.len(), 1);
    assert!(surface.dirty().is_empty());
    surface.fill_rect(Rect::new(1, 0, 1, 1), Format::XRGB8888.white());
    surface.clear_dirty();
    assert!(surface.dirty().is_empty());
}

#[test]
fn owned_tracking_disable_and_enable() {
    let mut surface = OwnedSurface::new(Dims::new(2, 1), Format::XRGB8888).unwrap();
    surface.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.white());
    surface.set_tracking(false);
    assert!(surface.dirty().is_empty());
    surface.fill_rect(Rect::new(1, 0, 1, 1), Format::XRGB8888.white());
    surface.mark_dirty(Rect::new(0, 0, 1, 1));
    assert!(surface.dirty().is_empty());
    surface.set_tracking(true);
    assert!(surface.write_pixel(0, 0, Format::XRGB8888.white()));
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 1, 1));
}

#[test]
fn owned_draw_merges_damage_and_returns_value() {
    let mut surface = OwnedSurface::new(Dims::new(4, 1), Format::XRGB8888).unwrap();
    let result = surface.draw(|canvas| {
        canvas.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.white());
        canvas.fill_rect(Rect::new(2, 0, 1, 1), Format::XRGB8888.white());
        42
    });
    assert_eq!(result, 42);
    assert_eq!(surface.dirty().len(), 2);
    assert_eq!(surface.dirty().total_area(), 2);
}

#[test]
fn owned_view_and_read_pixel() {
    let mut surface = OwnedSurface::new(Dims::new(2, 1), Format::XRGB8888).unwrap();
    let color = Format::XRGB8888.rgb(7, 8, 9);
    assert!(surface.write_pixel(1, 0, color));
    assert_eq!(surface.view().read_pixel(1, 0), Some(color));
    assert_eq!(surface.read_pixel(1, 0), Some(color));
    assert_eq!(surface.read_pixel(2, 0), None);
    assert_eq!(surface.read_pixel(0, 1), None);
}

#[test]
fn owned_blit_damage_persists() {
    let src = pattern_words(2, 1);
    let source = view32(&src, Dims::new(2, 1), 8, Format::XRGB8888);
    let mut surface = OwnedSurface::new(Dims::new(4, 2), Format::XRGB8888).unwrap();
    surface.fill_rect(Rect::new(0, 1, 1, 1), Format::XRGB8888.white());
    assert_eq!(
        surface
            .blit(Rect::new(1, 0, 2, 1), &source, Rect::new(0, 0, 2, 1))
            .unwrap(),
        Some(Rect::new(1, 0, 2, 1))
    );
    assert_eq!(surface.dirty().len(), 2);
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 3, 2));
    assert_eq!(surface.words()[1], src[0]);
    assert_eq!(surface.words()[2], src[1]);
}

#[test]
fn owned_blend_damage_persists() {
    let src = [Format::XRGB8888.white().value()];
    let source = view32(&src, Dims::new(1, 1), 4, Format::XRGB8888);
    let mut surface = OwnedSurface::new(Dims::new(1, 1), Format::XRGB8888).unwrap();
    surface.fill(Format::XRGB8888.black());
    surface.clear_dirty();
    assert_eq!(
        surface
            .blend_rect(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1), 128)
            .unwrap(),
        Some(Rect::new(0, 0, 1, 1))
    );
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 1, 1));
    assert_eq!(surface.words()[0], 0xFF80_8080);
}

#[test]
fn owned_convert_damage_persists() {
    let src = [0x30u8, 0x20, 0x10];
    let source = View::new(&src, Dims::new(1, 1), 3, Format::RGB888).unwrap();
    let mut surface = OwnedSurface::new(Dims::new(1, 1), Format::XRGB8888).unwrap();
    assert_eq!(
        surface
            .convert_from(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
            .unwrap(),
        Some(Rect::new(0, 0, 1, 1))
    );
    assert_eq!(surface.dirty().bounds(), Rect::new(0, 0, 1, 1));
    assert_eq!(
        Format::XRGB8888.unpack(Packed::raw(surface.words()[0])),
        Rgb::new(0x10, 0x20, 0x30)
    );
}

#[test]
fn owned_format_error_preserves_existing_damage() {
    let src = [Format::BGRX8888.white().value()];
    let source = view32(&src, Dims::new(1, 1), 4, Format::BGRX8888);
    let mut surface = OwnedSurface::new(Dims::new(1, 1), Format::XRGB8888).unwrap();
    surface.fill_rect(Rect::new(0, 0, 1, 1), Format::XRGB8888.black());
    let before = surface.dirty().bounds();
    assert_eq!(
        surface
            .blit(Rect::new(0, 0, 1, 1), &source, Rect::new(0, 0, 1, 1))
            .unwrap_err(),
        Error::FormatMismatch {
            dst: Format::XRGB8888,
            src: Format::BGRX8888
        }
    );
    assert_eq!(surface.dirty().bounds(), before);
}

#[test]
fn owned_surface_is_a_source() {
    let mut source = OwnedSurface::new(Dims::new(2, 1), Format::XRGB8888).unwrap();
    source.write_pixel(0, 0, Format::XRGB8888.rgb(1, 2, 3));
    source.write_pixel(1, 0, Format::XRGB8888.rgb(4, 5, 6));
    let mut dst = [0u32; 2];
    let mut canvas = xrgb_canvas(&mut dst, 2, 1);
    assert_eq!(
        canvas
            .blit(Rect::new(0, 0, 2, 1), &source, Rect::new(0, 0, 2, 1))
            .unwrap(),
        Some(Rect::new(0, 0, 2, 1))
    );
    assert_eq!(dst, source.words());
}

#[test]
fn owned_surface_supports_bgrx() {
    let mut surface = OwnedSurface::new(Dims::new(1, 1), Format::BGRX8888).unwrap();
    let color = Format::BGRX8888.rgb(0x12, 0x34, 0x56);
    assert_eq!(surface.fill(color), Rect::new(0, 0, 1, 1));
    assert_eq!(surface.words()[0], 0xFF56_3412);
    assert_eq!(surface.read_pixel(0, 0), Some(color));
    assert_eq!(Format::BGRX8888.unpack(color), Rgb::new(0x12, 0x34, 0x56));
}
