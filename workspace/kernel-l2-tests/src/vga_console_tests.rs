//! Host tests for the framebuffer console's pure helpers.
//!
//! The modules under test are the real kernel sources, mirrored verbatim by
//! `lib.rs` (`vga_font`, `vga_fastfb`, `vga_scrollback`).

use crate::{
    vga_fastfb as fastfb, vga_font,
    vga_scrollback::{SbCell, ScrollbackBuffer, MAX_SCROLLBACK},
};

fn cell(ch: char) -> SbCell {
    SbCell { ch, fg: 7, bg: 0 }
}

// ---------------------------------------------------------------------------
// Scrollback ring
// ---------------------------------------------------------------------------

#[test]
fn newline_finalizes_the_partial_row() {
    let mut sb = ScrollbackBuffer::new();
    sb.mirror_char('a', 4, 1, 2, 3);
    sb.mirror_char('b', 4, 1, 2, 3);
    assert_eq!(sb.cur_row.len(), 2);

    sb.mirror_char('\n', 4, 1, 2, 3);
    assert!(sb.cur_row.is_empty());
    assert_eq!(sb.rows.len(), 1);

    let row = sb.row_at(0).expect("one completed row");
    assert_eq!(row.len(), 2);
    assert_eq!(row[0].ch, 'a');
    assert_eq!(row[1].ch, 'b');
    assert_eq!(row[0].fg, 1);
    assert_eq!(row[0].bg, 2);
}

#[test]
fn row_overflows_at_columns() {
    let mut sb = ScrollbackBuffer::new();
    for _ in 0..4 {
        sb.mirror_char('x', 4, 0, 0, 2);
    }
    assert_eq!(sb.rows.len(), 1);
    assert!(sb.cur_row.is_empty());
}

#[test]
fn carriage_return_and_backspace_edit_the_partial_row() {
    let mut sb = ScrollbackBuffer::new();
    for ch in ['a', 'b', 'c'] {
        sb.mirror_char(ch, 8, 0, 0, 2);
    }
    sb.mirror_char('\u{8}', 8, 0, 0, 2);
    assert_eq!(sb.cur_row.len(), 2);
    sb.mirror_char('\r', 8, 0, 0, 2);
    assert!(sb.cur_row.is_empty());
}

#[test]
fn tab_expands_to_a_multiple_of_four() {
    let mut sb = ScrollbackBuffer::new();
    sb.mirror_char('a', 16, 0, 0, 2);
    sb.mirror_char('\t', 16, 0, 0, 2);
    assert_eq!(sb.cur_row.len(), 4);
    assert_eq!(sb.cur_row[0].ch, 'a');
    assert!(sb.cur_row[1..].iter().all(|c| c.ch == ' '));
}

#[test]
fn ring_wraps_and_row_at_is_logical_order() {
    let mut sb = ScrollbackBuffer::new();
    let visible = 1usize;
    let cap = sb.capacity(visible);
    assert_eq!(cap, MAX_SCROLLBACK + visible + 1);

    // Push more rows than the ring can hold.
    for i in 0..cap + 3 {
        sb.push_row(vec![cell((b'0' + (i % 10) as u8) as char)], visible);
    }
    assert_eq!(sb.rows.len(), cap);
    // The three oldest rows were overwritten: logical index 0 is row 3.
    assert_eq!(sb.row_at(0).unwrap()[0].ch, (b'0' + 3) as char);
    assert_eq!(
        sb.row_at(cap - 1).unwrap()[0].ch,
        (b'0' + ((cap + 2) % 10) as u8) as char
    );
    assert!(sb.row_at(cap).is_none());
}

// ---------------------------------------------------------------------------
// PSF font parsing
// ---------------------------------------------------------------------------

#[test]
fn bundled_psf_parses_with_sane_geometry() {
    let info = vga_font::parse_psf(vga_font::FONT_PSF).expect("bundled font must parse");
    assert!(info.glyph_w > 0 && info.glyph_h > 0);
    assert!(info.glyph_count > 0);
    assert!(info.data_offset <= vga_font::FONT_PSF.len());
}

#[test]
fn unicode_map_is_sorted_and_unique() {
    let info = vga_font::parse_psf(vga_font::FONT_PSF).unwrap();
    let map = vga_font::parse_psf2_unicode_map(vga_font::FONT_PSF, &info);
    assert!(
        map.windows(2).all(|w| w[0].0 < w[1].0),
        "map must be sorted and deduplicated"
    );
    assert!(map.iter().all(|(_, glyph)| *glyph < info.glyph_count));
}

#[test]
fn truncated_font_headers_are_rejected() {
    assert!(vga_font::parse_psf(&[]).is_none());
    // PSF1 magic but no header.
    assert!(vga_font::parse_psf(&[0x36, 0x04]).is_none());
    // PSF2 magic but no header.
    assert!(vga_font::parse_psf(&[0x72, 0xB5, 0x4A, 0x86]).is_none());
}

// ---------------------------------------------------------------------------
// Framebuffer wide-store helpers
// ---------------------------------------------------------------------------

#[test]
fn fill_pixels_32bpp_repeats_the_color() {
    let mut buf = vec![0u8; 4 * 9];
    unsafe { fastfb::fill_pixels(buf.as_mut_ptr(), 4, 0xAABB_CCDD, 9) };
    let words: Vec<u32> = buf
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(words, vec![0xAABB_CCDD; 9]);
}

#[test]
fn fill_pixels_24bpp_writes_low_three_bytes() {
    let mut buf = vec![0u8; 3 * 5];
    unsafe { fastfb::fill_pixels(buf.as_mut_ptr(), 3, 0x0033_2211, 5) };
    for px in buf.chunks_exact(3) {
        assert_eq!(px, [0x11, 0x22, 0x33]);
    }
}

#[test]
fn store_row_writes_each_color() {
    let colors = [0x0011_2233u32, 0x0044_5566, 0x0077_8899];
    let mut buf = vec![0u8; 3 * 4];
    unsafe { fastfb::store_row(buf.as_mut_ptr(), 4, &colors) };
    let words: Vec<u32> = buf
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    assert_eq!(words, colors);
}

#[test]
fn copy_forward_handles_overlap() {
    let mut buf: Vec<u8> = (0..16).collect();
    unsafe { fastfb::copy_forward(buf.as_mut_ptr(), buf.as_ptr().add(4), 12) };
    assert_eq!(&buf[..12], &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
}

#[test]
fn copy_backward_handles_overlap() {
    let mut buf: Vec<u8> = (0..16).collect();
    unsafe { fastfb::copy_backward(buf.as_mut_ptr().add(4), buf.as_ptr(), 12) };
    assert_eq!(&buf[4..16], &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    assert_eq!(&buf[..4], &[0, 1, 2, 3]);
}
