//! Host regressions for the real kernel framebuffer pixel primitives.
//!
//! The mirror includes the production scalar and x86 SSE2 sources verbatim.
//! Every case exercises counts 0..=257; aligned storage plus pixel offsets
//! covers all four 16-byte alignments of a `u32` pointer.

mod framebuffer {
    pub mod generic {
        include!("../../kernel/src/framebuffer/generic.rs");
    }

    // x86_64 mandates SSE2, so no runtime feature probe is needed there.
    #[cfg(target_arch = "x86_64")]
    pub mod x86 {
        pub mod sse2 {
            include!("../../kernel/src/framebuffer/x86/sse2.rs");
        }
    }
}

use framebuffer::generic;

const MAX_COUNT: usize = 257;
const STORAGE_PIXELS: usize = MAX_COUNT + 8;
const STORAGE_BYTES: usize = MAX_COUNT * 3 + 32;
const SENTINEL: u32 = 0xDEAD_BEEF;

type FillFn = unsafe fn(*mut u32, u32, usize);
type BlitFn = unsafe fn(*mut u32, *const u32, usize);
type BlendFn = unsafe fn(*mut u32, *const u32, u8, usize);
type ConvertFn = unsafe fn(*mut u32, *const u8, usize);

#[repr(align(16))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Pixels([u32; STORAGE_PIXELS]);

impl Pixels {
    fn sentinels() -> Self {
        Self([SENTINEL; STORAGE_PIXELS])
    }
}

#[repr(align(16))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Bytes([u8; STORAGE_BYTES]);

fn pattern_pixel(seed: u32, index: usize) -> u32 {
    let mut value = seed ^ (index as u32).wrapping_mul(0x9E37_79B9);
    value ^= value >> 16;
    value = value.wrapping_mul(0x7FEB_352D);
    value ^= value >> 15;
    value.wrapping_mul(0x846C_A68B)
}

fn patterned_pixels(seed: u32) -> Pixels {
    Pixels(std::array::from_fn(|index| pattern_pixel(seed, index)))
}

fn patterned_bytes(seed: u32) -> Bytes {
    Bytes(std::array::from_fn(|index| {
        pattern_pixel(seed ^ 0xA5A5_A5A5, index) as u8
    }))
}

fn assert_pixel_guards(pixels: &Pixels, offset: usize, count: usize, context: &str) {
    for (index, &pixel) in pixels.0.iter().enumerate() {
        if index < offset || index >= offset + count {
            assert_eq!(pixel, SENTINEL, "{context}: guard pixel {index}");
        }
    }
}

fn run_fill(color: u32, offset: usize, count: usize, fill: FillFn) -> Pixels {
    let mut dst = Pixels::sentinels();
    // SAFETY: the aligned allocation has STORAGE_PIXELS elements and the
    // offset/count range stays within it, including when count is zero.
    unsafe { fill(dst.0.as_mut_ptr().add(offset), color, count) };
    dst
}

fn check_fill(color: u32, offset: usize) {
    for count in 0..=MAX_COUNT {
        let expected = run_fill(color, offset, count, generic::fill_generic);
        assert_pixel_guards(&expected, offset, count, "scalar fill");
        assert!(expected.0[offset..offset + count]
            .iter()
            .all(|&pixel| pixel == color));

        #[cfg(target_arch = "x86_64")]
        {
            let actual = run_fill(color, offset, count, framebuffer::x86::sse2::fill_sse2);
            assert_pixel_guards(&actual, offset, count, "SSE2 fill");
            assert_eq!(
                actual.0, expected.0,
                "SSE2 fill differs: color={color:#010x}, offset={offset}, count={count}"
            );
        }
    }
}

fn run_blit(
    src: &Pixels,
    src_offset: usize,
    dst_offset: usize,
    count: usize,
    blit: BlitFn,
) -> Pixels {
    let mut dst = Pixels::sentinels();
    // SAFETY: both ranges are within their aligned allocations and do not overlap.
    unsafe {
        blit(
            dst.0.as_mut_ptr().add(dst_offset),
            src.0.as_ptr().add(src_offset),
            count,
        )
    };
    dst
}

fn check_blit(src_offset: usize, dst_offset: usize) {
    let src = patterned_pixels(0xB117_0A5E);
    for count in 0..=MAX_COUNT {
        let expected = run_blit(&src, src_offset, dst_offset, count, generic::blit_generic);
        assert_pixel_guards(&expected, dst_offset, count, "scalar blit");
        assert_eq!(
            &expected.0[dst_offset..dst_offset + count],
            &src.0[src_offset..src_offset + count]
        );

        #[cfg(target_arch = "x86_64")]
        {
            for (name, blit) in [
                ("SSE2", framebuffer::x86::sse2::blit_sse2 as BlitFn),
                ("qword", framebuffer::x86::sse2::blit_q as BlitFn),
            ] {
                let actual = run_blit(&src, src_offset, dst_offset, count, blit);
                assert_pixel_guards(&actual, dst_offset, count, name);
                assert_eq!(
                    actual.0, expected.0,
                    "{name} blit differs: src_offset={src_offset}, dst_offset={dst_offset}, count={count}"
                );
            }
        }
    }
}

fn run_convert(
    src: &Bytes,
    src_offset: usize,
    dst_offset: usize,
    count: usize,
    convert: ConvertFn,
) -> Pixels {
    let mut dst = Pixels::sentinels();
    // SAFETY: src has count * 3 readable bytes at src_offset and dst has
    // count writable u32s at dst_offset; the allocations do not overlap.
    unsafe {
        convert(
            dst.0.as_mut_ptr().add(dst_offset),
            src.0.as_ptr().add(src_offset),
            count,
        )
    };
    dst
}

fn check_convert(src_offset: usize, dst_offset: usize) {
    let src = patterned_bytes(0xC0FF_EE24);
    let original_src = src;
    for count in 0..=MAX_COUNT {
        let expected = run_convert(
            &src,
            src_offset,
            dst_offset,
            count,
            generic::convert_bgr_to_argb_generic,
        );
        assert_pixel_guards(&expected, dst_offset, count, "scalar convert");
        for index in 0..count {
            let input = src_offset + index * 3;
            let expected_pixel = u32::from(src.0[input])
                | (u32::from(src.0[input + 1]) << 8)
                | (u32::from(src.0[input + 2]) << 16)
                | 0xFF00_0000;
            assert_eq!(expected.0[dst_offset + index], expected_pixel);
        }

        #[cfg(target_arch = "x86_64")]
        {
            let actual = run_convert(
                &src,
                src_offset,
                dst_offset,
                count,
                framebuffer::x86::sse2::convert_bgr_to_argb_sse2,
            );
            assert_pixel_guards(&actual, dst_offset, count, "SSE2 convert");
            assert_eq!(
                actual.0, expected.0,
                "SSE2 convert differs: src_offset={src_offset}, dst_offset={dst_offset}, count={count}"
            );
        }
    }
    assert_eq!(src.0, original_src.0, "conversion modified its source");
}

fn blend_destination(offset: usize, count: usize) -> Pixels {
    let mut dst = Pixels::sentinels();
    for index in offset..offset + count {
        dst.0[index] = pattern_pixel(0xD157_0B1E, index);
    }
    dst
}

fn run_blend(
    dst: Pixels,
    src: &Pixels,
    src_offset: usize,
    dst_offset: usize,
    alpha: u8,
    count: usize,
    blend: BlendFn,
) -> Pixels {
    let mut dst = dst;
    // SAFETY: both ranges are within their aligned allocations and do not overlap.
    unsafe {
        blend(
            dst.0.as_mut_ptr().add(dst_offset),
            src.0.as_ptr().add(src_offset),
            alpha,
            count,
        )
    };
    dst
}

fn assert_blend_matches(actual: &Pixels, expected: &Pixels, alpha: u8, context: &str) {
    if alpha == 0 || alpha == 255 {
        assert_eq!(
            actual.0, expected.0,
            "{context}: endpoint blend must be exact"
        );
        return;
    }

    for (index, (&actual_pixel, &expected_pixel)) in actual.0.iter().zip(&expected.0).enumerate() {
        for shift in [0, 8, 16, 24] {
            let actual_channel = ((actual_pixel >> shift) & 0xFF) as u8;
            let expected_channel = ((expected_pixel >> shift) & 0xFF) as u8;
            assert!(
                actual_channel.abs_diff(expected_channel) <= 1,
                "{context}: pixel {index}, channel shift {shift}: {actual_channel} vs {expected_channel}"
            );
        }
    }
}

fn check_blend(alpha: u8, src_offset: usize, dst_offset: usize) {
    let src = patterned_pixels(0x51A7_E000);
    let original_src = src;
    for count in 0..=MAX_COUNT {
        let expected = run_blend(
            blend_destination(dst_offset, count),
            &src,
            src_offset,
            dst_offset,
            alpha,
            count,
            generic::blend_generic,
        );
        assert_pixel_guards(&expected, dst_offset, count, "scalar blend");

        #[cfg(target_arch = "x86_64")]
        {
            let actual = run_blend(
                blend_destination(dst_offset, count),
                &src,
                src_offset,
                dst_offset,
                alpha,
                count,
                framebuffer::x86::sse2::blend_sse2,
            );
            assert_pixel_guards(&actual, dst_offset, count, "SSE2 blend");
            assert_blend_matches(
                &actual,
                &expected,
                alpha,
                &format!("alpha={alpha}, src_offset={src_offset}, dst_offset={dst_offset}, count={count}"),
            );
        }
    }
    assert_eq!(src.0, original_src.0, "blend modified its source");
}

fn check_fill_nt(offset: usize) {
    for count in 0..=MAX_COUNT {
        let expected = run_fill(0xF081_23A5, offset, count, generic::fill_nt_generic);
        assert_pixel_guards(&expected, offset, count, "scalar NT fill");
        assert!(expected.0[offset..offset + count]
            .iter()
            .all(|&pixel| pixel == 0xF081_23A5));

        #[cfg(target_arch = "x86_64")]
        {
            let actual = run_fill(
                0xF081_23A5,
                offset,
                count,
                framebuffer::x86::sse2::fill_nt_sse2,
            );
            assert_pixel_guards(&actual, offset, count, "SSE2 NT fill");
            assert_eq!(
                actual.0, expected.0,
                "NT fill differs: offset={offset}, count={count}"
            );
        }
    }
}

fn check_blit_nt(src_offset: usize, dst_offset: usize) {
    let src = patterned_pixels(0x4E71_0A5E);
    for count in 0..=MAX_COUNT {
        let expected = run_blit(
            &src,
            src_offset,
            dst_offset,
            count,
            generic::blit_nt_generic,
        );
        assert_pixel_guards(&expected, dst_offset, count, "scalar NT blit");
        assert_eq!(
            &expected.0[dst_offset..dst_offset + count],
            &src.0[src_offset..src_offset + count]
        );

        #[cfg(target_arch = "x86_64")]
        {
            let actual = run_blit(
                &src,
                src_offset,
                dst_offset,
                count,
                framebuffer::x86::sse2::blit_nt_sse2,
            );
            assert_pixel_guards(&actual, dst_offset, count, "SSE2 NT blit");
            assert_eq!(
                actual.0, expected.0,
                "NT blit differs: src_offset={src_offset}, dst_offset={dst_offset}, count={count}"
            );
        }
    }
}

macro_rules! fill_tests {
    ($($name:ident: $color:expr, $offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_fill($color, $offset);
            }
        )+
    };
}

macro_rules! nt_fill_tests {
    ($($name:ident: $offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_fill_nt($offset);
            }
        )+
    };
}

macro_rules! blit_tests {
    ($($name:ident: $src_offset:expr, $dst_offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_blit($src_offset, $dst_offset);
            }
        )+
    };
}

macro_rules! nt_blit_tests {
    ($($name:ident: $src_offset:expr, $dst_offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_blit_nt($src_offset, $dst_offset);
            }
        )+
    };
}

macro_rules! convert_tests {
    ($($name:ident: $src_offset:expr, $dst_offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_convert($src_offset, $dst_offset);
            }
        )+
    };
}

macro_rules! blend_tests {
    ($($name:ident: $alpha:expr, $src_offset:expr, $dst_offset:expr;)+) => {
        $(
            #[test]
            fn $name() {
                check_blend($alpha, $src_offset, $dst_offset);
            }
        )+
    };
}

fill_tests! {
    fill_black_aligned: 0x0000_0000, 0;
    fill_black_offset_1: 0x0000_0000, 1;
    fill_black_offset_2: 0x0000_0000, 2;
    fill_black_offset_3: 0x0000_0000, 3;
    fill_white_aligned: 0xFFFF_FFFF, 0;
    fill_white_offset_1: 0xFFFF_FFFF, 1;
    fill_white_offset_2: 0xFFFF_FFFF, 2;
    fill_white_offset_3: 0xFFFF_FFFF, 3;
    fill_mixed_aligned: 0x1122_3344, 0;
    fill_mixed_offset_1: 0x1122_3344, 1;
    fill_mixed_offset_2: 0x1122_3344, 2;
    fill_mixed_offset_3: 0x1122_3344, 3;
    fill_argb_aligned: 0xFF00_AA55, 0;
    fill_argb_offset_1: 0xFF00_AA55, 1;
    fill_argb_offset_2: 0xFF00_AA55, 2;
    fill_argb_offset_3: 0xFF00_AA55, 3;
}

blit_tests! {
    blit_00: 0, 0;
    blit_01: 0, 1;
    blit_02: 0, 2;
    blit_03: 0, 3;
    blit_10: 1, 0;
    blit_11: 1, 1;
    blit_12: 1, 2;
    blit_13: 1, 3;
    blit_20: 2, 0;
    blit_21: 2, 1;
    blit_22: 2, 2;
    blit_23: 2, 3;
    blit_30: 3, 0;
    blit_31: 3, 1;
    blit_32: 3, 2;
    blit_33: 3, 3;
}

convert_tests! {
    convert_00: 0, 0;
    convert_01: 0, 1;
    convert_02: 0, 2;
    convert_03: 0, 3;
    convert_10: 1, 0;
    convert_11: 1, 1;
    convert_12: 1, 2;
    convert_13: 1, 3;
    convert_70: 7, 0;
    convert_71: 7, 1;
    convert_72: 7, 2;
    convert_73: 7, 3;
    convert_130: 13, 0;
    convert_131: 13, 1;
    convert_132: 13, 2;
    convert_133: 13, 3;
}

blend_tests! {
    blend_alpha_0_aligned: 0, 0, 0;
    blend_alpha_0_unaligned: 0, 3, 1;
    blend_alpha_1_aligned: 1, 0, 0;
    blend_alpha_1_unaligned: 1, 3, 1;
    blend_alpha_64_aligned: 64, 0, 0;
    blend_alpha_64_unaligned: 64, 3, 1;
    blend_alpha_127_aligned: 127, 0, 0;
    blend_alpha_127_unaligned: 127, 3, 1;
    blend_alpha_128_aligned: 128, 0, 0;
    blend_alpha_128_unaligned: 128, 3, 1;
    blend_alpha_192_aligned: 192, 0, 0;
    blend_alpha_192_unaligned: 192, 3, 1;
    blend_alpha_254_aligned: 254, 0, 0;
    blend_alpha_254_unaligned: 254, 3, 1;
    blend_alpha_255_aligned: 255, 0, 0;
    blend_alpha_255_unaligned: 255, 3, 1;
}

nt_fill_tests! {
    fill_nt_aligned: 0;
    fill_nt_offset_1: 1;
    fill_nt_offset_2: 2;
    fill_nt_offset_3: 3;
}

nt_blit_tests! {
    blit_nt_00: 0, 0;
    blit_nt_10: 1, 0;
    blit_nt_03: 0, 3;
    blit_nt_13: 1, 3;
}
