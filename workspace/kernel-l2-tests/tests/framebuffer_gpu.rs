//! Host tests for the real kernel framebuffer CPU backend.
//!
//! The GPU module is included verbatim. Only its `FramebufferOps` dependency
//! is mirrored, using scalar function pointers over small host `Vec` buffers.

// Keep the child module's #[path] relative to this integration-test directory.
#[path = "."]
mod framebuffer {
    pub type FnFill = unsafe fn(dst: *mut u32, color: u32, count: usize);
    pub type FnBlit = unsafe fn(dst: *mut u32, src: *const u32, count: usize);

    #[derive(Clone, Copy)]
    pub struct FramebufferOps {
        pub fill: FnFill,
        pub blit: FnBlit,
    }

    #[path = "../../kernel/src/framebuffer/gpu/mod.rs"]
    pub mod gpu;
}

use framebuffer::gpu::{CpuFramebuffer, GraphicsBackend};

const PADDING: u32 = 0xcccc_cccc;
const COLOR: u32 = 0x1122_3344;

const OPS: framebuffer::FramebufferOps = framebuffer::FramebufferOps {
    fill: scalar_fill,
    blit: scalar_blit,
};

unsafe fn scalar_fill(dst: *mut u32, color: u32, count: usize) {
    for index in 0..count {
        unsafe {
            dst.add(index).write(color);
        }
    }
}

unsafe fn scalar_blit(dst: *mut u32, src: *const u32, count: usize) {
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst, count);
    }
}

struct Surface {
    pixels: Vec<u32>,
    fb: CpuFramebuffer,
}

impl Surface {
    fn new(width: u32, height: u32, stride: u32) -> Self {
        let mut pixels = vec![PADDING; height as usize * stride as usize];
        let fb = CpuFramebuffer {
            buffer: pixels.as_mut_ptr(),
            width,
            height,
            stride,
            ops: OPS,
        };
        Self { pixels, fb }
    }

    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, color: u32) {
        self.fb.fill_rect(x, y, w, h, color);
    }

    fn blit(&mut self, dst_x: u32, dst_y: u32, src: &[u32], src_w: u32, src_h: u32) {
        self.fb.blit(dst_x, dst_y, src, src_w, src_h);
    }

    fn assert_rows(&self, expected: &[&[u32]]) {
        assert_eq!(expected.len(), self.fb.height as usize);
        for (y, row) in expected.iter().enumerate() {
            assert_eq!(row.len(), self.fb.width as usize, "row {y} width");
            let start = y * self.fb.stride as usize;
            let visible_end = start + self.fb.width as usize;
            assert_eq!(&self.pixels[start..visible_end], *row, "row {y}");
            assert!(
                self.pixels[visible_end..start + self.fb.stride as usize]
                    .iter()
                    .all(|&pixel| pixel == PADDING),
                "row {y} stride padding"
            );
        }
    }
}

// fill_rect: normal drawing and clipping.

#[test]
fn fill_rect_writes_requested_pixels() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(1, 1, 2, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, COLOR, COLOR, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_clips_right_edge() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(2, 0, 10, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, COLOR, COLOR],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_clips_bottom_edge() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 1, 4, 10, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[COLOR, COLOR, COLOR, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
    ]);
}

#[test]
fn fill_rect_clips_bottom_right_corner() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(2, 1, 10, 10, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, COLOR, COLOR],
        &[PADDING, PADDING, COLOR, COLOR],
    ]);
}

#[test]
fn fill_rect_starts_at_origin() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, 2, 2, COLOR);
    surface.assert_rows(&[
        &[COLOR, COLOR, PADDING, PADDING],
        &[COLOR, COLOR, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_exact_framebuffer_bounds() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, 4, 3, COLOR);
    surface.assert_rows(&[
        &[COLOR, COLOR, COLOR, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
    ]);
}

#[test]
fn fill_rect_respects_stride_padding() {
    let mut surface = Surface::new(2, 2, 5);
    surface.fill_rect(0, 0, 2, 2, COLOR);
    surface.assert_rows(&[&[COLOR, COLOR], &[COLOR, COLOR]]);
}

#[test]
fn fill_rect_multiple_rows_respects_stride() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(1, 0, 1, 3, COLOR);
    surface.assert_rows(&[
        &[PADDING, COLOR, PADDING, PADDING],
        &[PADDING, COLOR, PADDING, PADDING],
        &[PADDING, COLOR, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_zero_width_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(2, 0, 0, 3, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_zero_height_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(1, 1, 2, 0, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_zero_size_at_origin_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, 0, 0, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_at_right_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(4, 0, 2, 3, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_at_bottom_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 3, 4, 2, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_at_bottom_right_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(4, 3, 2, 2, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_width_reaching_right_edge_exactly() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(2, 0, 2, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, COLOR, COLOR],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_height_reaching_bottom_edge_exactly() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 1, 4, 2, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[COLOR, COLOR, COLOR, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
    ]);
}

#[test]
fn fill_rect_single_bottom_right_pixel() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(3, 2, 1, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, COLOR],
    ]);
}

#[test]
fn fill_rect_max_width_from_origin_clamps() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, u32::MAX, 1, COLOR);
    surface.assert_rows(&[
        &[COLOR, COLOR, COLOR, COLOR],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_max_height_from_origin_clamps() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, 1, u32::MAX, COLOR);
    surface.assert_rows(&[
        &[COLOR, PADDING, PADDING, PADDING],
        &[COLOR, PADDING, PADDING, PADDING],
        &[COLOR, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_x_plus_w_exactly_u32_max_does_not_overflow() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(1, 0, u32::MAX - 1, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, COLOR, COLOR, COLOR],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_y_plus_h_exactly_u32_max_does_not_overflow() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 1, 1, u32::MAX - 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[COLOR, PADDING, PADDING, PADDING],
        &[COLOR, PADDING, PADDING, PADDING],
    ]);
}

// blit: source layout, destination clipping, and stride handling.

#[test]
fn blit_copies_exact_source() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[1, 2, 3, 4, 5, 6], 3, 2);
    surface.assert_rows(&[
        &[1, 2, 3, PADDING],
        &[4, 5, 6, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_clips_right_edge() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(2, 0, &[1, 2, 3, 4, 5, 6], 3, 2);
    surface.assert_rows(&[
        &[PADDING, PADDING, 1, 2],
        &[PADDING, PADDING, 4, 5],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_clips_bottom_edge() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 1, &[1, 2, 3, 4, 5, 6], 2, 3);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[1, 2, PADDING, PADDING],
        &[3, 4, PADDING, PADDING],
    ]);
}

#[test]
fn blit_clips_bottom_right_corner() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(2, 1, &[1, 2, 3, 4, 5, 6, 7, 8, 9], 3, 3);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, 1, 2],
        &[PADDING, PADDING, 4, 5],
    ]);
}

#[test]
fn blit_starts_at_origin() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[7, 8], 2, 1);
    surface.assert_rows(&[
        &[7, 8, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_respects_destination_stride_padding() {
    let mut surface = Surface::new(2, 2, 5);
    surface.blit(0, 0, &[1, 2, 3, 4], 2, 2);
    surface.assert_rows(&[&[1, 2], &[3, 4]]);
}

#[test]
fn blit_uses_source_width_for_row_offsets() {
    let mut surface = Surface::new(5, 2, 7);
    surface.blit(1, 0, &[1, 2, 3, 4, 5, 6], 3, 2);
    surface.assert_rows(&[&[PADDING, 1, 2, 3, PADDING], &[PADDING, 4, 5, 6, PADDING]]);
}

#[test]
fn blit_reads_last_source_row_and_pixel() {
    let mut surface = Surface::new(3, 2, 4);
    surface.blit(0, 0, &[1, 2, 3, 4, 5, 6], 3, 2);
    surface.assert_rows(&[&[1, 2, 3], &[4, 5, 6]]);
}

#[test]
fn blit_zero_source_width_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(1, 0, &[1, 2], 0, 2);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_zero_source_height_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[1, 2], 2, 0);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_both_source_dimensions_zero_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[], 0, 0);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_at_right_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(4, 0, &[1, 2], 2, 1);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_at_bottom_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 3, &[1, 2], 2, 1);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_at_bottom_right_boundary_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(4, 3, &[1, 2], 2, 1);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_exact_destination_bounds() {
    let mut surface = Surface::new(3, 2, 3);
    surface.blit(0, 0, &[1, 2, 3, 4, 5, 6], 3, 2);
    surface.assert_rows(&[&[1, 2, 3], &[4, 5, 6]]);
}

#[test]
fn blit_single_row() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 1, &[1, 2, 3, 4], 4, 1);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[1, 2, 3, 4],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_single_column_multiple_rows() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(2, 0, &[1, 2, 3], 1, 3);
    surface.assert_rows(&[
        &[PADDING, PADDING, 1, PADDING],
        &[PADDING, PADDING, 2, PADDING],
        &[PADDING, PADDING, 3, PADDING],
    ]);
}

#[test]
fn blit_destination_clip_limits_source_rows() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(0, 1, &[1, 2, 3, 4], 2, 2);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[1, 2, PADDING, PADDING],
    ]);
}

#[test]
fn blit_max_source_width_from_origin_clamps() {
    let mut surface = Surface::new(4, 1, 4);
    surface.blit(0, 0, &[1, 2, 3, 4], u32::MAX, 1);
    surface.assert_rows(&[&[1, 2, 3, 4]]);
}

#[test]
fn blit_max_source_height_from_origin_clamps() {
    let mut surface = Surface::new(2, 3, 4);
    surface.blit(0, 0, &[1, 2, 3, 4, 5, 6], 2, u32::MAX);
    surface.assert_rows(&[&[1, 2], &[3, 4], &[5, 6]]);
}

#[test]
fn blit_dst_x_plus_src_w_exactly_u32_max_does_not_overflow() {
    let mut surface = Surface::new(4, 1, 4);
    surface.blit(1, 0, &[1, 2, 3, 4], u32::MAX - 1, 1);
    surface.assert_rows(&[&[PADDING, 1, 2, 3]]);
}

#[test]
fn blit_dst_y_plus_src_h_exactly_u32_max_does_not_overflow() {
    let mut surface = Surface::new(2, 3, 4);
    surface.blit(0, 1, &[1, 2, 3, 4, 5, 6], 2, u32::MAX - 1);
    surface.assert_rows(&[&[PADDING, PADDING], &[1, 2], &[3, 4]]);
}

// blit: short and truncated sources must copy only available pixels.

#[test]
fn blit_empty_source_with_nonzero_dimensions_is_noop() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(1, 1, &[], 3, 2);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_source_shorter_than_first_row_copies_available_prefix() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(0, 0, &[1, 2], 4, 2);
    surface.assert_rows(&[
        &[1, 2, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_truncated_second_row_copies_partial_row() {
    let mut surface = Surface::new(5, 2, 7);
    surface.blit(1, 0, &[1, 2, 3, 4, 5], 3, 2);
    surface.assert_rows(&[
        &[PADDING, 1, 2, 3, PADDING],
        &[PADDING, 4, 5, PADDING, PADDING],
    ]);
}

#[test]
fn blit_truncated_final_row_copies_single_pixel() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[1, 2, 3, 4, 5, 6, 7], 3, 3);
    surface.assert_rows(&[
        &[1, 2, 3, PADDING],
        &[4, 5, 6, PADDING],
        &[7, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_source_offset_exactly_at_end_skips_row() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(0, 0, &[1, 2, 3], 3, 2);
    surface.assert_rows(&[&[1, 2, 3, PADDING], &[PADDING, PADDING, PADDING, PADDING]]);
}

#[test]
fn blit_source_offset_beyond_end_skips_remaining_rows() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[1, 2, 3, 4, 5], 4, 3);
    surface.assert_rows(&[
        &[1, 2, 3, 4],
        &[5, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_single_pixel_source_with_multiple_declared_rows() {
    let mut surface = Surface::new(4, 3, 6);
    surface.blit(0, 0, &[9], 3, 3);
    surface.assert_rows(&[
        &[9, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_max_source_width_with_short_source_copies_only_available() {
    let mut surface = Surface::new(4, 1, 4);
    surface.blit(0, 0, &[1, 2], u32::MAX, 1);
    surface.assert_rows(&[&[1, 2, PADDING, PADDING]]);
}

#[test]
fn blit_max_source_height_with_truncated_source_skips_later_rows() {
    let mut surface = Surface::new(2, 3, 4);
    surface.blit(0, 0, &[1, 2, 3], 2, u32::MAX);
    surface.assert_rows(&[&[1, 2], &[3, PADDING], &[PADDING, PADDING]]);
}

#[test]
fn blit_partial_row_leaves_destination_suffix_unchanged() {
    let mut surface = Surface::new(5, 2, 7);
    surface.fill_rect(0, 0, 5, 2, COLOR);
    surface.blit(1, 0, &[1, 2, 3, 4, 5], 4, 2);
    surface.assert_rows(&[&[COLOR, 1, 2, 3, 4], &[COLOR, 5, COLOR, COLOR, COLOR]]);
}

#[test]
fn blit_partial_row_leaves_destination_prefix_unchanged() {
    let mut surface = Surface::new(5, 1, 7);
    surface.fill_rect(0, 0, 5, 1, COLOR);
    surface.blit(2, 0, &[1, 2], 4, 1);
    surface.assert_rows(&[&[COLOR, COLOR, 1, 2, COLOR]]);
}

#[test]
fn blit_missing_source_rows_leave_prefilled_destination_unchanged() {
    let mut surface = Surface::new(4, 3, 6);
    surface.fill_rect(0, 0, 4, 3, COLOR);
    surface.blit(0, 0, &[1, 2, 3], 3, 3);
    surface.assert_rows(&[
        &[1, 2, 3, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
        &[COLOR, COLOR, COLOR, COLOR],
    ]);
}

#[test]
fn blit_empty_source_leaves_prefilled_destination_unchanged() {
    let mut surface = Surface::new(3, 2, 5);
    surface.fill_rect(0, 0, 3, 2, COLOR);
    surface.blit(0, 0, &[], 2, 2);
    surface.assert_rows(&[&[COLOR, COLOR, COLOR], &[COLOR, COLOR, COLOR]]);
}

#[test]
fn blit_source_row_beyond_end_leaves_prefilled_destination_unchanged() {
    let mut surface = Surface::new(4, 2, 6);
    surface.fill_rect(0, 0, 4, 2, COLOR);
    surface.blit(1, 0, &[1, 2], 2, 3);
    surface.assert_rows(&[&[COLOR, 1, 2, COLOR], &[COLOR, COLOR, COLOR, COLOR]]);
}

#[test]
fn blit_short_source_with_destination_right_clip() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(2, 0, &[1, 2, 3, 4, 5, 6, 7, 8], 6, 2);
    surface.assert_rows(&[&[PADDING, PADDING, 1, 2], &[PADDING, PADDING, 7, 8]]);
}

#[test]
fn blit_short_source_with_destination_bottom_clip() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(0, 0, &[1, 2, 3, 4, 5], 3, 3);
    surface.assert_rows(&[&[1, 2, 3, PADDING], &[4, 5, PADDING, PADDING]]);
}

// Degenerate framebuffers and present().

#[test]
fn present_leaves_pixels_unchanged() {
    let mut surface = Surface::new(2, 1, 3);
    surface.fill_rect(0, 0, 1, 1, COLOR);
    surface.fb.present();
    surface.assert_rows(&[&[COLOR, PADDING]]);
}

#[test]
fn zero_sized_framebuffer_fill_is_noop() {
    let mut surface = Surface::new(0, 0, 3);
    surface.fill_rect(0, 0, 0, 0, COLOR);
    surface.assert_rows(&[]);
}

#[test]
fn zero_sized_framebuffer_blit_is_noop() {
    let mut surface = Surface::new(0, 0, 3);
    surface.blit(0, 0, &[], 0, 0);
    surface.assert_rows(&[]);
}

#[test]
fn zero_width_framebuffer_fill_is_noop() {
    let mut surface = Surface::new(0, 2, 3);
    surface.fill_rect(0, 0, 0, 2, COLOR);
    surface.assert_rows(&[&[], &[]]);
}

#[test]
fn zero_width_framebuffer_blit_is_noop() {
    let mut surface = Surface::new(0, 2, 3);
    surface.blit(0, 0, &[], 0, 2);
    surface.assert_rows(&[&[], &[]]);
}

#[test]
fn zero_height_framebuffer_fill_is_noop() {
    let mut surface = Surface::new(3, 0, 5);
    surface.fill_rect(0, 0, 3, 0, COLOR);
    surface.assert_rows(&[]);
}

#[test]
fn zero_height_framebuffer_blit_is_noop() {
    let mut surface = Surface::new(3, 0, 5);
    surface.blit(0, 0, &[], 0, 0);
    surface.assert_rows(&[]);
}

// u32 addition overflow: these calls must not panic or modify the surface.

#[test]
fn fill_rect_x_plus_w_overflow_is_noop() {
    let mut surface = Surface::new(4, 2, 6);
    surface.fill_rect(1, 0, u32::MAX, 1, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn fill_rect_y_plus_h_overflow_is_noop() {
    let mut surface = Surface::new(4, 2, 6);
    surface.fill_rect(0, 1, 1, u32::MAX, COLOR);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_dst_x_plus_src_w_overflow_is_noop() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(1, 0, &[1, 2], u32::MAX, 1);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}

#[test]
fn blit_dst_y_plus_src_h_overflow_is_noop() {
    let mut surface = Surface::new(4, 2, 6);
    surface.blit(0, 1, &[1, 2], 2, u32::MAX);
    surface.assert_rows(&[
        &[PADDING, PADDING, PADDING, PADDING],
        &[PADDING, PADDING, PADDING, PADDING],
    ]);
}
