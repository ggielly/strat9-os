use bootloader_tests::{
    graphics::{Framebuffer, MAX_FRAMEBUFFER_SPAN},
    memory_map::{PhysicalRange, PAGE_SIZE},
};

const CONSOLE_WIDTH: u32 = 1600;
const CONSOLE_HEIGHT: u32 = 1200;

fn framebuffer(width: u32, height: u32, stride: u32) -> Framebuffer {
    Framebuffer {
        width,
        height,
        stride,
        ..Framebuffer::default()
    }
}

fn pixel_framebuffer(width: usize, height: usize, stride: usize) -> Framebuffer {
    Framebuffer::geometry(width, height, stride, true).unwrap()
}

fn assert_framebuffer(actual: Framebuffer, expected: Framebuffer) {
    assert_eq!(
        (
            actual.physical,
            actual.aperture_size,
            actual.width,
            actual.height,
            actual.stride,
            actual.red_shift,
            actual.blue_shift,
        ),
        (
            expected.physical,
            expected.aperture_size,
            expected.width,
            expected.height,
            expected.stride,
            expected.red_shift,
            expected.blue_shift,
        )
    );
}

fn assert_aperture(physical: u64, size: u64, base: u64, allocated: u64) {
    assert_eq!(
        Framebuffer {
            physical,
            aperture_size: size,
            ..Framebuffer::default()
        }
        .aperture(),
        Ok(PhysicalRange {
            base,
            size: allocated,
        })
    );
}

macro_rules! rank_cases {
    ($($name:ident: $width:expr, $height:expr, $stride:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(framebuffer($width, $height, $stride).console_mode_rank(), $expected);
            }
        )*
    };
}

macro_rules! geometry_rejections {
    ($($name:ident: $width:expr, $height:expr, $stride:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert!(Framebuffer::geometry($width, $height, $stride, true).is_none());
            }
        )*
    };
}

macro_rules! geometry_acceptances {
    ($($name:ident: $width:expr, $height:expr, $stride:expr, $rgb:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let result = Framebuffer::geometry($width, $height, $stride, $rgb).unwrap();
                assert_eq!(result.width as usize, $width);
                assert_eq!(result.height as usize, $height);
                assert_eq!(result.stride as usize, $stride * 4);
                assert_eq!(result.red_shift, if $rgb { 0 } else { 16 });
                assert_eq!(result.blue_shift, if $rgb { 16 } else { 0 });
                assert_eq!(result.physical, 0);
                assert_eq!(result.aperture_size, 0);
            }
        )*
    };
}

macro_rules! visible_size_cases {
    ($($name:ident: $width:expr, $height:expr, $stride:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(framebuffer($width, $height, $stride).visible_size(), $expected);
            }
        )*
    };
}

macro_rules! aperture_rejections {
    ($($name:ident: $base:expr, $size:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert!(pixel_framebuffer(4, 2, 4).with_aperture($base, $size).is_none());
            }
        )*
    };
}

macro_rules! aperture_success_cases {
    ($($name:ident: $physical:expr, $size:expr => $base:expr, $allocated:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_aperture($physical, $size, $base, $allocated);
            }
        )*
    };
}

macro_rules! aperture_error_cases {
    ($($name:ident: $physical:expr, $size:expr => $error:literal);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(
                    Framebuffer {
                        physical: $physical,
                        aperture_size: $size,
                        ..Framebuffer::default()
                    }
                    .aperture(),
                    Err($error)
                );
            }
        )*
    };
}

rank_cases! {
    console_rank_default: 0, 0, 0 => (false, u64::MAX);
    console_rank_preferred_mode: CONSOLE_WIDTH, CONSOLE_HEIGHT, CONSOLE_WIDTH => (false, u64::MAX - 1_920_000);
    console_rank_small_mode: 640, 480, 640 => (false, u64::MAX - 307_200);
    console_rank_oversized_mode: 1920, 1080, 1920 => (true, 2_073_600);
    console_rank_width_at_limit: CONSOLE_WIDTH, 600, CONSOLE_WIDTH => (false, u64::MAX - 960_000);
    console_rank_width_above_limit: CONSOLE_WIDTH + 1, 600, CONSOLE_WIDTH + 1 => (true, 960_600);
    console_rank_height_at_limit: 800, CONSOLE_HEIGHT, 800 => (false, u64::MAX - 960_000);
    console_rank_height_above_limit: 800, CONSOLE_HEIGHT + 1, 800 => (true, 960_800);
    console_rank_zero_width: 0, 1000, 100 => (false, u64::MAX);
    console_rank_zero_height: 1000, 0, 100 => (false, u64::MAX);
    console_rank_max_dimensions: u32::MAX, u32::MAX, u32::MAX => (true, u64::from(u32::MAX) * u64::from(u32::MAX));
    console_rank_equal_area: 1601, 1200, 1601 => (true, 1_921_200);
    console_rank_equal_area_transposed: 1200, 1601, 1200 => (true, 1_921_200);
}

#[test]
fn console_rank_ignores_stride_and_aperture() {
    let compact = framebuffer(1024, 768, 1024);
    let padded = Framebuffer {
        stride: 2048,
        physical: 0x1000,
        aperture_size: 64 * 1024 * 1024,
        ..compact
    };
    assert_eq!(compact.console_mode_rank(), padded.console_mode_rank());
}

#[test]
fn console_rank_prefers_larger_standard_area() {
    let preferred = framebuffer(CONSOLE_WIDTH, CONSOLE_HEIGHT, CONSOLE_WIDTH);
    let small = framebuffer(640, 480, 640);
    assert!(preferred.console_mode_rank() < small.console_mode_rank());
}

#[test]
fn console_rank_prefers_smaller_oversized_area() {
    let near = framebuffer(1601, 1200, 1601);
    let large = framebuffer(1920, 1080, 1920);
    assert!(near.console_mode_rank() < large.console_mode_rank());
}

#[test]
fn console_rank_puts_standard_modes_before_oversized_modes() {
    let tiny = framebuffer(1, 1, 1);
    let oversized = framebuffer(1601, 1, 1601);
    assert!(tiny.console_mode_rank() < oversized.console_mode_rank());
}

#[test]
fn console_rank_orders_zero_area_after_positive_standard_area() {
    let zero = framebuffer(0, 100, 100);
    let positive = framebuffer(1, 1, 1);
    assert!(positive.console_mode_rank() < zero.console_mode_rank());
}

geometry_acceptances! {
    geometry_accepts_minimal_rgb: 1, 1, 1, true;
    geometry_accepts_minimal_bgr: 1, 1, 1, false;
    geometry_accepts_padded_stride: 2, 3, 5, true;
    geometry_accepts_preferred_mode: 1600, 1200, 1600, true;
    geometry_accepts_maximum_width_at_span: (MAX_FRAMEBUFFER_SPAN / 4) as usize, 1, (MAX_FRAMEBUFFER_SPAN / 4) as usize, true;
    geometry_accepts_maximum_height_at_span: 1, (MAX_FRAMEBUFFER_SPAN / 4) as usize, 1, true;
    geometry_accepts_square_at_span: 16_384, 16_384, 16_384, false;
}

geometry_rejections! {
    geometry_rejects_zero_width: 0, 1, 1;
    geometry_rejects_zero_height: 1, 0, 1;
    geometry_rejects_zero_stride: 1, 1, 0;
    geometry_rejects_stride_smaller_than_width: 3, 2, 2;
    geometry_rejects_width_above_u32: (u32::MAX as usize) + 1, 1, (u32::MAX as usize) + 1;
    geometry_rejects_height_above_u32: 1, (u32::MAX as usize) + 1, 1;
    geometry_rejects_stride_bytes_above_u32: 1, 1, (u32::MAX as usize) / 4 + 1;
    geometry_rejects_stride_multiplication_overflow: 1, 1, usize::MAX;
    geometry_rejects_maximum_u32_stride: 1, 1, u32::MAX as usize;
    geometry_rejects_width_just_over_span: (MAX_FRAMEBUFFER_SPAN / 4) as usize + 1, 1, (MAX_FRAMEBUFFER_SPAN / 4) as usize + 1;
    geometry_rejects_height_just_over_span: 1, (MAX_FRAMEBUFFER_SPAN / 4) as usize + 1, 1;
    geometry_rejects_padded_stride_over_span: 1, 1, (MAX_FRAMEBUFFER_SPAN / 4) as usize + 1;
    geometry_rejects_square_over_span: 16_385, 16_384, 16_385;
}

#[test]
fn geometry_stores_stride_in_bytes() {
    let result = Framebuffer::geometry(100, 50, 128, true).unwrap();
    assert_eq!(result.stride, 512);
    assert_eq!(result.visible_size(), 512 * 50);
}

#[test]
fn geometry_uses_little_endian_rgb_shifts() {
    let rgb = Framebuffer::geometry(10, 10, 10, true).unwrap();
    assert_eq!((rgb.red_shift, rgb.blue_shift), (0, 16));
}

#[test]
fn geometry_uses_little_endian_bgr_shifts() {
    let bgr = Framebuffer::geometry(10, 10, 10, false).unwrap();
    assert_eq!((bgr.red_shift, bgr.blue_shift), (16, 0));
}

#[test]
fn geometry_accepts_exact_visible_span() {
    let result = Framebuffer::geometry(16_384, 16_384, 16_384, true).unwrap();
    assert_eq!(result.visible_size(), MAX_FRAMEBUFFER_SPAN);
}

#[test]
fn geometry_rejects_one_pixel_row_over_span() {
    assert!(Framebuffer::geometry(1, (MAX_FRAMEBUFFER_SPAN / 4) as usize + 1, 1, true).is_none());
}

visible_size_cases! {
    visible_size_default_is_zero: 0, 0, 0 => 0;
    visible_size_zero_stride: 100, 100, 0 => 0;
    visible_size_zero_height: 100, 0, 100 => 0;
    visible_size_one_pixel: 1, 1, 4 => 4;
    visible_size_padded_row: 100, 50, 512 => 25_600;
    visible_size_exact_span: 16_384, 16_384, 65_536 => MAX_FRAMEBUFFER_SPAN;
    visible_size_large_product: 65_536, 65_536, 262_144 => 17_179_869_184;
    visible_size_max_u32_product: u32::MAX, u32::MAX, u32::MAX => u64::from(u32::MAX) * u64::from(u32::MAX);
}

#[test]
fn visible_size_max_product_does_not_wrap() {
    let value = framebuffer(u32::MAX, u32::MAX, u32::MAX).visible_size();
    assert_eq!(value, (u64::from(u32::MAX)).pow(2));
    assert!(value > u64::from(u32::MAX));
}

#[test]
fn visible_size_matches_checked_u64_reference() {
    for (width, height, stride) in [
        (0, 0, 0),
        (1, 1, 4),
        (1920, 1080, 7680),
        (u32::MAX, u32::MAX, u32::MAX),
    ] {
        let expected = u64::from(stride).checked_mul(u64::from(height)).unwrap();
        assert_eq!(framebuffer(width, height, stride).visible_size(), expected);
    }
}

aperture_rejections! {
    with_aperture_rejects_zero_base: 0, 32;
    with_aperture_rejects_base_mod_one: 1, 32;
    with_aperture_rejects_base_mod_two: 2, 32;
    with_aperture_rejects_base_mod_three: 3, 32;
    with_aperture_rejects_zero_size: 0x1000, 0;
    with_aperture_rejects_size_below_visible: 0x1000, 31;
    with_aperture_rejects_overflowing_base: u64::MAX - 3, 32;
    with_aperture_rejects_oversized_window: 0x1000, MAX_FRAMEBUFFER_SPAN + PAGE_SIZE;
    with_aperture_rejects_unaligned_window_over_limit: 0x1004, MAX_FRAMEBUFFER_SPAN;
}

#[test]
fn with_aperture_accepts_page_aligned_exact_size() {
    let result = pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1000, 32)
        .unwrap();
    assert_eq!(result.physical, 0x1000);
    assert_eq!(result.aperture_size, 32);
    assert_eq!(
        result.aperture(),
        Ok(PhysicalRange {
            base: 0x1000,
            size: PAGE_SIZE
        })
    );
}

#[test]
fn with_aperture_accepts_pixel_aligned_non_page_base() {
    let result = pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1004, 32)
        .unwrap();
    assert_eq!(result.physical, 0x1004);
    assert_eq!(
        result.aperture(),
        Ok(PhysicalRange {
            base: 0x1000,
            size: PAGE_SIZE
        })
    );
}

#[test]
fn with_aperture_accepts_base_four() {
    assert!(pixel_framebuffer(4, 2, 4).with_aperture(4, 32).is_some());
}

#[test]
fn with_aperture_accepts_aperture_larger_than_visible() {
    let result = pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1000, 0x2000)
        .unwrap();
    assert_eq!(result.aperture_size, 0x2000);
    assert_eq!(
        result.aperture(),
        Ok(PhysicalRange {
            base: 0x1000,
            size: 0x2000
        })
    );
}

#[test]
fn with_aperture_preserves_unrounded_aperture_size() {
    let result = pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1004, 33)
        .unwrap();
    assert_eq!(result.aperture_size, 33);
    assert_eq!(result.aperture().unwrap().size, PAGE_SIZE);
}

#[test]
fn with_aperture_rejects_empty_framebuffer() {
    assert!(Framebuffer::default()
        .with_aperture(0x1000, PAGE_SIZE)
        .is_none());
}

#[test]
fn with_aperture_rejects_rounded_page_range_overflow() {
    let base = u64::MAX & !(PAGE_SIZE - 1);
    assert_eq!(base % 4, 0);
    assert!(pixel_framebuffer(4, 2, 4).with_aperture(base, 32).is_none());
}

#[test]
fn with_aperture_rejects_allocation_rounding_overflow() {
    assert!(pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1000, u64::MAX)
        .is_none());
}

#[test]
fn with_aperture_does_not_mutate_source_on_failure() {
    let source = pixel_framebuffer(4, 2, 4);
    assert!(source.with_aperture(1, 32).is_none());
    assert_eq!(source.physical, 0);
    assert_eq!(source.aperture_size, 0);
    assert_eq!(source.visible_size(), 32);
}

#[test]
fn with_aperture_accepts_exact_one_gib_window() {
    let result = pixel_framebuffer(4, 2, 4)
        .with_aperture(0x1000, MAX_FRAMEBUFFER_SPAN)
        .unwrap();
    assert_eq!(result.aperture().unwrap().size, MAX_FRAMEBUFFER_SPAN);
}

aperture_success_cases! {
    aperture_zero_size_is_canonical: u64::MAX, 0 => 0, 0;
    aperture_zero_physical_one_byte: 0, 1 => 0, PAGE_SIZE;
    aperture_aligned_one_byte: 0x1000, 1 => 0x1000, PAGE_SIZE;
    aperture_aligned_last_partial_page_byte: 0x1000, PAGE_SIZE - 1 => 0x1000, PAGE_SIZE;
    aperture_aligned_exact_page: 0x1000, PAGE_SIZE => 0x1000, PAGE_SIZE;
    aperture_aligned_one_over_page: 0x1000, PAGE_SIZE + 1 => 0x1000, 2 * PAGE_SIZE;
    aperture_unaligned_physical_one: 1, 1 => 0, PAGE_SIZE;
    aperture_unaligned_physical_page_end: PAGE_SIZE - 1, 1 => 0, PAGE_SIZE;
    aperture_unaligned_physical_crosses_page: PAGE_SIZE - 1, 2 => 0, 2 * PAGE_SIZE;
    aperture_unaligned_physical_next_page: PAGE_SIZE + 1, 1 => PAGE_SIZE, PAGE_SIZE;
    aperture_exact_one_gib: 0, MAX_FRAMEBUFFER_SPAN => 0, MAX_FRAMEBUFFER_SPAN;
    aperture_exact_one_gib_page_aligned: PAGE_SIZE, MAX_FRAMEBUFFER_SPAN => PAGE_SIZE, MAX_FRAMEBUFFER_SPAN;
}

aperture_error_cases! {
    aperture_rejects_physical_overflow: u64::MAX, 1 => "framebuffer overflow";
    aperture_rejects_allocation_rounding_overflow: 0, u64::MAX => "boot allocation size overflow";
    aperture_rejects_rounded_range_overflow: u64::MAX - PAGE_SIZE + 1, PAGE_SIZE - 1 => "framebuffer page range overflow";
    aperture_rejects_unaligned_over_one_gib: 1, MAX_FRAMEBUFFER_SPAN => "framebuffer exceeds its 1 GiB virtual window";
    aperture_rejects_partial_page_over_one_gib: PAGE_SIZE - 1, MAX_FRAMEBUFFER_SPAN => "framebuffer exceeds its 1 GiB virtual window";
    aperture_rejects_one_page_over_one_gib: PAGE_SIZE, MAX_FRAMEBUFFER_SPAN + PAGE_SIZE => "framebuffer exceeds its 1 GiB virtual window";
}

#[test]
fn aperture_constant_is_exactly_one_gib() {
    assert_eq!(MAX_FRAMEBUFFER_SPAN, 1 << 30);
    assert_eq!(MAX_FRAMEBUFFER_SPAN, 262_144 * PAGE_SIZE);
}

#[test]
fn aperture_rounding_contains_advertised_extent() {
    for (physical, size) in [(0, 1), (1, 1), (4095, 2), (4097, 4097), (0x1234, 0x5678)] {
        let allocated = Framebuffer {
            physical,
            aperture_size: size,
            ..Framebuffer::default()
        }
        .aperture()
        .unwrap();
        assert!(allocated.base <= physical);
        assert!(allocated.base + allocated.size >= physical + size);
    }
}

#[test]
fn aperture_rounding_is_page_aligned() {
    for physical in [0, 1, 4, 4095, 4096, 4097, 0x1234] {
        for size in [1, 2, 4095, 4096, 4097] {
            let allocated = Framebuffer {
                physical,
                aperture_size: size,
                ..Framebuffer::default()
            }
            .aperture()
            .unwrap();
            assert_eq!(allocated.base % PAGE_SIZE, 0);
            assert_eq!(allocated.size % PAGE_SIZE, 0);
        }
    }
}

#[test]
fn aperture_zero_size_ignores_invalid_physical_address() {
    for physical in [0, 1, u64::MAX - 3, u64::MAX] {
        assert_aperture(physical, 0, 0, 0);
    }
}

#[test]
fn aperture_one_gib_limit_is_inclusive() {
    let exact = Framebuffer {
        physical: 0x2000,
        aperture_size: MAX_FRAMEBUFFER_SPAN,
        ..Framebuffer::default()
    }
    .aperture()
    .unwrap();
    assert_eq!(exact.size, MAX_FRAMEBUFFER_SPAN);
}

type Mode = (u32, u32, u32);

const STANDARD_MODES: &[Mode] = &[
    (640, 480, 640),
    (800, 600, 800),
    (1024, 768, 1024),
    (1280, 1024, 1280),
    (1600, 1200, 1600),
];

const OVERSIZED_MODES: &[Mode] = &[
    (3840, 2160, 3840),
    (2560, 1440, 2560),
    (1920, 1080, 1920),
    (1601, 1200, 1601),
];

const MIXED_MODES: &[Mode] = &[
    (3840, 2160, 3840),
    (800, 600, 800),
    (1601, 1200, 1601),
    (1600, 1200, 1600),
    (1920, 1080, 1920),
    (640, 480, 640),
];

fn mode_framebuffer((width, height, stride): Mode) -> Framebuffer {
    Framebuffer::geometry(width as usize, height as usize, stride as usize, true).unwrap()
}

fn sorted_modes(modes: &[Mode]) -> Vec<Mode> {
    let mut result = modes.to_vec();
    result.sort_by_key(|&mode| {
        let fb = mode_framebuffer(mode);
        (fb.console_mode_rank(), mode.0, mode.1, mode.2)
    });
    result
}

#[test]
fn standard_mode_table_prefers_1600x1200() {
    assert_eq!(sorted_modes(STANDARD_MODES)[0], (1600, 1200, 1600));
}

#[test]
fn standard_mode_table_orders_descending_area() {
    assert_eq!(
        sorted_modes(STANDARD_MODES),
        vec![
            (1600, 1200, 1600),
            (1280, 1024, 1280),
            (1024, 768, 1024),
            (800, 600, 800),
            (640, 480, 640),
        ]
    );
}

#[test]
fn oversized_mode_table_orders_ascending_area() {
    assert_eq!(
        sorted_modes(OVERSIZED_MODES),
        vec![
            (1601, 1200, 1601),
            (1920, 1080, 1920),
            (2560, 1440, 2560),
            (3840, 2160, 3840),
        ]
    );
}

#[test]
fn mixed_mode_table_groups_standard_before_oversized() {
    let sorted = sorted_modes(MIXED_MODES);
    assert_eq!(
        sorted,
        vec![
            (1600, 1200, 1600),
            (800, 600, 800),
            (640, 480, 640),
            (1601, 1200, 1601),
            (1920, 1080, 1920),
            (3840, 2160, 3840),
        ]
    );
}

#[test]
fn mode_table_boundaries_are_deterministic() {
    let modes = [
        (1601, 1200, 1601),
        (1600, 1201, 1600),
        (1599, 1200, 1599),
        (1600, 1200, 1600),
    ];
    assert_eq!(
        sorted_modes(&modes),
        vec![
            (1600, 1200, 1600),
            (1599, 1200, 1599),
            (1601, 1200, 1601),
            (1600, 1201, 1600),
        ]
    );
}

#[test]
fn oversized_only_table_selects_smallest_first() {
    assert_eq!(
        sorted_modes(OVERSIZED_MODES).first(),
        Some(&(1601, 1200, 1601))
    );
}

#[test]
fn mode_table_sort_is_independent_of_input_order() {
    let mut reversed = MIXED_MODES.to_vec();
    reversed.reverse();
    assert_eq!(sorted_modes(MIXED_MODES), sorted_modes(&reversed));
}

#[test]
fn mode_table_sort_is_independent_of_rotation() {
    let mut rotated = MIXED_MODES.to_vec();
    rotated.rotate_left(2);
    assert_eq!(sorted_modes(MIXED_MODES), sorted_modes(&rotated));
}

#[test]
fn mode_table_equal_ranks_use_stride_tiebreaker() {
    let modes = [(1600, 1200, 1602), (1600, 1200, 1600), (1600, 1200, 1601)];
    assert_eq!(
        sorted_modes(&modes),
        vec![(1600, 1200, 1600), (1600, 1200, 1601), (1600, 1200, 1602)]
    );
}

#[test]
fn mode_table_preserves_duplicate_modes() {
    let modes = [(800, 600, 800), (1600, 1200, 1600), (800, 600, 800)];
    let sorted = sorted_modes(&modes);
    assert_eq!(sorted.len(), 3);
    assert_eq!(&sorted[1..], &[(800, 600, 800), (800, 600, 800)]);
}

#[test]
fn empty_mode_table_is_deterministic() {
    assert!(sorted_modes(&[]).is_empty());
}

#[test]
fn mode_tables_contain_valid_geometry() {
    for &mode in STANDARD_MODES
        .iter()
        .chain(OVERSIZED_MODES)
        .chain(MIXED_MODES)
    {
        let fb = mode_framebuffer(mode);
        assert!(fb.width >= 1 && fb.height >= 1 && fb.stride >= fb.width * 4);
        assert!(fb.visible_size() <= MAX_FRAMEBUFFER_SPAN);
    }
}

#[test]
fn mode_tables_accept_matching_apertures() {
    for &mode in STANDARD_MODES
        .iter()
        .chain(OVERSIZED_MODES)
        .chain(MIXED_MODES)
    {
        let fb = mode_framebuffer(mode);
        let configured = fb.with_aperture(0x1000, fb.visible_size()).unwrap();
        assert_eq!(configured.aperture().unwrap().size % PAGE_SIZE, 0);
        assert!(configured.aperture().unwrap().size <= MAX_FRAMEBUFFER_SPAN);
    }
}

#[test]
fn sorted_mode_table_keys_are_monotonic() {
    let sorted = sorted_modes(MIXED_MODES);
    for pair in sorted.windows(2) {
        let left = mode_framebuffer(pair[0]).console_mode_rank();
        let right = mode_framebuffer(pair[1]).console_mode_rank();
        assert!(left <= right);
    }
}

#[test]
fn mode_table_sort_is_repeatable() {
    let first = sorted_modes(MIXED_MODES);
    let second = sorted_modes(MIXED_MODES);
    let third = sorted_modes(&first);
    assert_eq!(first, second);
    assert_eq!(first, third);
}

#[test]
fn preferred_mode_table_entry_has_expected_rank() {
    let preferred = mode_framebuffer((1600, 1200, 1600));
    assert_eq!(preferred.console_mode_rank(), (false, u64::MAX - 1_920_000));
    assert_framebuffer(
        preferred,
        Framebuffer {
            width: 1600,
            height: 1200,
            stride: 6400,
            red_shift: 0,
            blue_shift: 16,
            ..Framebuffer::default()
        },
    );
}
