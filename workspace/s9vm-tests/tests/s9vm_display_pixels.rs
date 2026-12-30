//! L2: s9vm pixel display model (tile hashes) and display-input mapping.
//!
//! The pure model is compiled verbatim via `#[path]`; it only depends on
//! `core`/`alloc` and `strat9_abi`.

extern crate alloc;

#[path = "../../kernel/src/s9vm/display.rs"]
mod display;

use alloc::vec;
use display::{
    copy_pixel_bytes, decode_indexed_pixel, decode_source_pixel,
    decode_source_pixel_with_palette, hash_bytes, planar_bit, planar_byte_index,
    planar_color_index, planar_pixel_xrgb, pointer_button_bits, pointer_to_absolute_axis,
    pressed_insert, pressed_release_all, pressed_remove, scancode_to_linux_key, DisplayModel,
    HASH_OFFSET, MAX_PIXEL_HEIGHT, MAX_PIXEL_TILES, MAX_PIXEL_WIDTH, PIXEL_TILE,
};
use strat9_abi::vmm::{
    VmmDisplayRect, VMM_DISPLAY_FLAG_FULL, VMM_DISPLAY_FORMAT_XRGB8888, VMM_DISPLAY_MODE_PIXELS,
    VMM_DISPLAY_MODE_TEXT,
};

fn full_rect(width: u32, height: u32) -> VmmDisplayRect {
    VmmDisplayRect {
        x: 0,
        y: 0,
        width,
        height,
    }
}

fn tile_count(width: u32, height: u32) -> usize {
    let tx = (width + PIXEL_TILE - 1) / PIXEL_TILE;
    let ty = (height + PIXEL_TILE - 1) / PIXEL_TILE;
    (tx * ty) as usize
}

#[test]
fn first_pixel_sync_reports_full_and_info() {
    let mut model = DisplayModel::new_text(80, 25);
    let tiles = vec![HASH_OFFSET; tile_count(640, 480)];
    let sync = model.sync_pixels(640, 480, 640 * 4, &tiles);
    assert!(sync.changed);
    assert!(sync.full);
    assert_eq!(sync.seq, 1);
    assert_eq!(sync.rects, vec![full_rect(640, 480)]);

    let info = model.info();
    assert_eq!(info.mode, VMM_DISPLAY_MODE_PIXELS);
    assert_eq!(info.format, VMM_DISPLAY_FORMAT_XRGB8888);
    assert_eq!(info.width, 640);
    assert_eq!(info.height, 480);
    assert_eq!(info.stride, 640 * 4);
    assert_eq!(info.rect_count, 1);
    assert_eq!(info.rects[0], full_rect(640, 480));
    assert_eq!(info.flags & VMM_DISPLAY_FLAG_FULL, VMM_DISPLAY_FLAG_FULL);
    assert_eq!(model.mode(), VMM_DISPLAY_MODE_PIXELS);

    assert_eq!(model.take_update(), vec![full_rect(640, 480)]);
    assert_eq!(model.info().flags & VMM_DISPLAY_FLAG_FULL, 0);
}

#[test]
fn identical_tile_hashes_keep_seq() {
    let mut model = DisplayModel::new_text(80, 25);
    let tiles = vec![HASH_OFFSET; tile_count(640, 480)];
    model.sync_pixels(640, 480, 640 * 4, &tiles);
    model.take_update();
    let sync = model.sync_pixels(640, 480, 640 * 4, &tiles);
    assert!(!sync.changed);
    assert!(!sync.full);
    assert_eq!(sync.seq, 1);
    assert!(sync.rects.is_empty());
}

#[test]
fn changed_tiles_emit_bounded_pixel_rects_and_merge_vertically() {
    let mut model = DisplayModel::new_text(80, 25);
    let (width, height) = (640u32, 480u32);
    let tiles_x = ((width + PIXEL_TILE - 1) / PIXEL_TILE) as usize;
    let mut tiles = vec![HASH_OFFSET; tile_count(width, height)];
    model.sync_pixels(width, height, width * 4, &tiles);
    model.take_update();

    // Tile (tx=1, ty=2) alone.
    tiles[2 * tiles_x + 1] = 0x1111;
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert!(sync.changed);
    assert!(!sync.full);
    assert_eq!(sync.seq, 2);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 64,
            y: 128,
            width: 64,
            height: 64,
        }]
    );

    // Adjacent vertical tiles merge into one taller rectangle.
    tiles[3 * tiles_x + 1] = 0x2222;
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 64,
            y: 192,
            width: 64,
            height: 64,
        }]
    );
    // Change both tiles in the same delta to check coalescence.
    tiles[2 * tiles_x + 1] = 0x3333;
    tiles[3 * tiles_x + 1] = 0x4444;
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 64,
            y: 128,
            width: 64,
            height: 128,
        }]
    );
}

#[test]
fn last_column_tile_is_clamped_to_width_and_height() {
    let mut model = DisplayModel::new_text(80, 25);
    let (width, height) = (100u32, 70u32);
    let tiles_x = ((width + PIXEL_TILE - 1) / PIXEL_TILE) as usize;
    let tiles_y = ((height + PIXEL_TILE - 1) / PIXEL_TILE) as usize;
    let count = tiles_x * tiles_y;
    assert_eq!(count, 4);
    let mut tiles = vec![HASH_OFFSET; count];
    model.sync_pixels(width, height, width * 4, &tiles);
    model.take_update();
    tiles[3] = 0xAAAA;
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert_eq!(
        sync.rects,
        vec![VmmDisplayRect {
            x: 64,
            y: 64,
            width: 36,
            height: 6,
        }]
    );
}

#[test]
fn full_screen_change_and_overflow_degrade_to_full() {
    // All tiles change: FULL + single full-screen rect.
    let mut model = DisplayModel::new_text(80, 25);
    let (width, height) = (640u32, 480u32);
    let mut tiles = vec![HASH_OFFSET; tile_count(width, height)];
    model.sync_pixels(width, height, width * 4, &tiles);
    model.take_update();
    for (index, tile) in tiles.iter_mut().enumerate() {
        *tile = index as u64 + 7;
    }
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert!(sync.changed);
    assert!(sync.full);
    assert_eq!(sync.rects, vec![full_rect(width, height)]);

    // Non-adjacent dirty rows in every tile column overflow the 16-rect cap.
    let (width, height) = (MAX_PIXEL_WIDTH, MAX_PIXEL_HEIGHT);
    assert!(tile_count(width, height) <= MAX_PIXEL_TILES);
    let mut tiles = vec![HASH_OFFSET; tile_count(width, height)];
    model.sync_pixels(width, height, width * 4, &tiles);
    model.take_update();
    let tiles_x = (MAX_PIXEL_WIDTH / PIXEL_TILE) as usize;
    for tx in 0..tiles_x {
        tiles[tx] = 0x11;
        tiles[2 * tiles_x + tx] = 0x22;
    }
    let sync = model.sync_pixels(width, height, width * 4, &tiles);
    assert!(sync.full);
    assert_eq!(sync.rects, vec![full_rect(width, height)]);
    assert_eq!(model.info().rect_count, 1);
}

#[test]
fn invalid_pixel_geometry_is_ignored() {
    let mut model = DisplayModel::new_text(80, 25);
    let seq_before = model.seq();
    let tiles = vec![HASH_OFFSET; tile_count(640, 480)];
    // Wrong stride.
    let sync = model.sync_pixels(640, 480, 640 * 3, &tiles);
    assert!(!sync.changed);
    assert_eq!(model.seq(), seq_before);
    // Too wide / too tall.
    let wide = vec![HASH_OFFSET; tile_count(MAX_PIXEL_WIDTH + 1, 16)];
    assert!(!model
        .sync_pixels(MAX_PIXEL_WIDTH + 1, 16, (MAX_PIXEL_WIDTH + 1) * 4, &wide)
        .changed);
    let tall = vec![HASH_OFFSET; 1];
    assert!(!model.sync_pixels(16, MAX_PIXEL_HEIGHT + 1, 16 * 4, &tall).changed);
    // Tile hash count mismatch.
    assert!(!model.sync_pixels(640, 480, 640 * 4, &tiles[..tiles.len() - 1]).changed);
    // Still text and untouched.
    assert_eq!(model.mode(), VMM_DISPLAY_MODE_TEXT);
}

#[test]
fn text_pixels_transition_resets_shadow_and_seq() {
    let mut model = DisplayModel::new_text(80, 25);
    let cells = vec![0x0720u16; 80 * 25];
    let first = model.sync_text(&cells, 0, 0, false);
    assert!(first.full);
    let seq_text = model.seq();

    let tiles = vec![HASH_OFFSET; tile_count(640, 480)];
    let pixels = model.sync_pixels(640, 480, 640 * 4, &tiles);
    assert!(pixels.full);
    assert!(pixels.changed);
    assert_eq!(pixels.seq, seq_text.wrapping_add(1));
    assert_eq!(model.info().mode, VMM_DISPLAY_MODE_PIXELS);

    let second_pixel = model.sync_pixels(640, 480, 640 * 4, &tiles);
    assert!(!second_pixel.changed);
    let seq_pixels = model.seq();

    let back = model.sync_text(&cells, 0, 0, false);
    assert!(back.full);
    assert!(back.changed);
    assert_eq!(back.seq, seq_pixels.wrapping_add(1));
    assert_eq!(model.info().mode, VMM_DISPLAY_MODE_TEXT);
    assert_eq!(model.info().format, 0);
    assert_eq!(model.info().stride, 160);

    // Geometry change in pixels resets too.
    model.sync_pixels(640, 480, 640 * 4, &tiles);
    let smaller = vec![HASH_OFFSET; tile_count(320, 200)];
    let resized = model.sync_pixels(320, 200, 320 * 4, &smaller);
    assert!(resized.full);
    assert_eq!(resized.rects, vec![full_rect(320, 200)]);
}

#[test]
fn copy_pixel_bytes_supports_mid_pixel_offsets() {
    let pixels = [0x0011_2233u32, 0x0044_5566];
    let mut out = [0u8; 12];
    assert_eq!(copy_pixel_bytes(&pixels, 0, &mut out), Some(8));
    assert_eq!(&out[..8], &[0x33, 0x22, 0x11, 0x00, 0x66, 0x55, 0x44, 0x00]);
    assert_eq!(copy_pixel_bytes(&pixels, 1, &mut out), Some(7));
    assert_eq!(&out[..7], &[0x22, 0x11, 0x00, 0x66, 0x55, 0x44, 0x00]);
    assert_eq!(copy_pixel_bytes(&pixels, 3, &mut out), Some(5));
    assert_eq!(&out[..5], &[0x00, 0x66, 0x55, 0x44, 0x00]);
    assert_eq!(copy_pixel_bytes(&pixels, 8, &mut out), None);
}

#[test]
fn decode_source_pixel_formats() {
    // XRGB8888: memory B,G,R,X, high X byte masked out.
    assert_eq!(
        decode_source_pixel(&[0xDD, 0xCC, 0xBB, 0xAA], 32),
        Some(0x00BB_CCDD)
    );
    // RGB888 packed.
    assert_eq!(decode_source_pixel(&[0xDD, 0xCC, 0xBB], 24), Some(0x00BB_CCDD));
    // RGB565.
    assert_eq!(decode_source_pixel(&0xF800u16.to_le_bytes(), 16), Some(0x00FF_0000));
    assert_eq!(decode_source_pixel(&0x07E0u16.to_le_bytes(), 16), Some(0x0000_FF00));
    assert_eq!(decode_source_pixel(&0x001Fu16.to_le_bytes(), 16), Some(0x0000_00FF));
    // RGB555.
    assert_eq!(decode_source_pixel(&0x7C00u16.to_le_bytes(), 15), Some(0x00FF_0000));
    assert_eq!(decode_source_pixel(&0x03E0u16.to_le_bytes(), 15), Some(0x0000_FF00));
    assert_eq!(decode_source_pixel(&0x001Fu16.to_le_bytes(), 15), Some(0x0000_00FF));
    // 8 bpp needs a palette: unsupported.
    assert_eq!(decode_source_pixel(&[0x12], 8), None);
    assert_eq!(decode_source_pixel(&[0x12], 7), None);
}

#[test]
fn decode_indexed_8bpp_uses_the_palette() {
    let mut palette = [0u8; 768];
    palette[7 * 3] = 0x12;
    palette[7 * 3 + 1] = 0x34;
    palette[7 * 3 + 2] = 0x56;
    assert_eq!(decode_indexed_pixel(7, &palette), 0x0012_3456);
    assert_eq!(
        decode_source_pixel_with_palette(&[7], 8, &palette),
        Some(0x0012_3456)
    );
    // The no-palette helper keeps reporting 8 bpp as unsupported.
    assert_eq!(decode_source_pixel(&[7], 8), None);
    // Direct-colour layouts delegate unchanged.
    assert_eq!(
        decode_source_pixel_with_palette(&0xF800u16.to_le_bytes(), 16, &palette),
        Some(0x00FF_0000)
    );
}

#[test]
fn hash_bytes_detects_changes() {
    let base = hash_bytes(HASH_OFFSET, b"hello world");
    let same = hash_bytes(HASH_OFFSET, b"hello world");
    let different = hash_bytes(HASH_OFFSET, b"hello worle");
    assert_eq!(base, same);
    assert_ne!(base, different);
    assert_ne!(hash_bytes(HASH_OFFSET, b"hello world!"), base);
    assert_ne!(base, HASH_OFFSET);
}

#[test]
fn scancode_mapping_covers_common_keys() {
    assert_eq!(scancode_to_linux_key(0x01), Some(1)); // Esc
    assert_eq!(scancode_to_linux_key(0x02), Some(2)); // 1
    assert_eq!(scancode_to_linux_key(0x0B), Some(11)); // 0
    assert_eq!(scancode_to_linux_key(0x1E), Some(30)); // A
    assert_eq!(scancode_to_linux_key(0x2C), Some(44)); // Z
    assert_eq!(scancode_to_linux_key(0x1C), Some(28)); // Enter
    assert_eq!(scancode_to_linux_key(0x0E), Some(14)); // Backspace
    assert_eq!(scancode_to_linux_key(0x0F), Some(15)); // Tab
    assert_eq!(scancode_to_linux_key(0x39), Some(57)); // Space
    assert_eq!(scancode_to_linux_key(0x2A), Some(42)); // LeftShift
    assert_eq!(scancode_to_linux_key(0x36), Some(54)); // RightShift
    assert_eq!(scancode_to_linux_key(0x1D), Some(29)); // LeftCtrl
    assert_eq!(scancode_to_linux_key(0x38), Some(56)); // LeftAlt
    assert_eq!(scancode_to_linux_key(0x48), Some(103)); // Up
    assert_eq!(scancode_to_linux_key(0x50), Some(108)); // Down
    assert_eq!(scancode_to_linux_key(0x4B), Some(105)); // Left
    assert_eq!(scancode_to_linux_key(0x4D), Some(106)); // Right
    assert_eq!(scancode_to_linux_key(0x3B), Some(59)); // F1
    assert_eq!(scancode_to_linux_key(0x44), Some(68)); // F10
    // Optional 0xE0 prefix ignored (webadmin sends bare the low code).
    assert_eq!(scancode_to_linux_key(0xE0_1C), Some(28));
    assert_eq!(scancode_to_linux_key(0xE0_48), Some(103));
    assert_eq!(scancode_to_linux_key(0x7F), None);
}

#[test]
fn pointer_helpers_map_buttons_and_absolute_axis() {
    // flags bits 1/2/3 = left/right/middle -> bits 0/1/2.
    assert_eq!(pointer_button_bits(0), 0);
    assert_eq!(pointer_button_bits(0b0000_0010), 0b001);
    assert_eq!(pointer_button_bits(0b0000_0100), 0b010);
    assert_eq!(pointer_button_bits(0b0000_1000), 0b100);
    assert_eq!(pointer_button_bits(0b0000_1110), 0b111);
    assert_eq!(pointer_button_bits(0b0001_0000), 0);

    assert_eq!(pointer_to_absolute_axis(-10), 0);
    assert_eq!(pointer_to_absolute_axis(0), 0);
    assert_eq!(pointer_to_absolute_axis(65535), 32767);
    assert_eq!(pointer_to_absolute_axis(70000), 32767);
    assert_eq!(pointer_to_absolute_axis(65534), 32766);
}

#[test]
fn pressed_set_tracks_bounded_and_release_all_drains() {
    let mut pressed = vec![];
    assert!(pressed_insert(&mut pressed, 0x1E, 3));
    assert!(!pressed_insert(&mut pressed, 0x1E, 3));
    assert!(pressed_insert(&mut pressed, 0x30, 3));
    assert!(pressed_insert(&mut pressed, 0x20, 3));
    assert!(!pressed_insert(&mut pressed, 0x21, 3));
    assert_eq!(pressed, vec![0x1E, 0x30, 0x20]);
    pressed_remove(&mut pressed, 0x30);
    assert_eq!(pressed, vec![0x1E, 0x20]);
    let released = pressed_release_all(&mut pressed);
    assert_eq!(released, vec![0x1E, 0x20]);
    assert!(pressed.is_empty());
}

#[test]
fn planar_geometry_bit_and_palette_conversion() {
    assert_eq!(planar_byte_index(640, 0, 0), 0);
    assert_eq!(planar_byte_index(640, 7, 0), 0);
    assert_eq!(planar_byte_index(640, 8, 0), 1);
    assert_eq!(planar_byte_index(640, 0, 1), 80);
    assert_eq!(planar_byte_index(320, 8, 1), 41);
    assert_eq!(planar_bit(0), 0x80);
    assert_eq!(planar_bit(3), 0x10);
    assert_eq!(planar_bit(7), 0x01);
    assert_eq!(planar_bit(8), 0x80);

    let bit = planar_bit(0);
    let plane_bytes = [0x80, 0x00, 0x80, 0x00];
    assert_eq!(planar_color_index(plane_bytes, bit, 0x0F), 0b0101);
    assert_eq!(planar_color_index(plane_bytes, bit, 0x05), 0b0101);
    assert_eq!(planar_color_index(plane_bytes, bit, 0x03), 0b0001);
    assert_eq!(planar_color_index(plane_bytes, bit, 0x00), 0);

    let mut attribute_palette = [0u8; 16];
    for (index, entry) in attribute_palette.iter_mut().enumerate() {
        *entry = index as u8;
    }
    attribute_palette[5] = 0x12;
    let mut palette = [0u8; 768];
    palette[0x12 * 3] = 0x11;
    palette[0x12 * 3 + 1] = 0x22;
    palette[0x12 * 3 + 2] = 0x33;
    assert_eq!(
        planar_pixel_xrgb(plane_bytes, bit, 0x0F, &attribute_palette, &palette),
        0x0011_2233
    );
    // The attribute palette holds the full 8-bit DAC index (color-page bits).
    attribute_palette[5] = 0x85;
    palette[0x85 * 3] = 0x44;
    palette[0x85 * 3 + 1] = 0x55;
    palette[0x85 * 3 + 2] = 0x66;
    assert_eq!(
        planar_pixel_xrgb(plane_bytes, bit, 0x0F, &attribute_palette, &palette),
        0x0044_5566
    );
    // Disabled color planes force index 0.
    assert_eq!(
        planar_pixel_xrgb(plane_bytes, bit, 0x00, &attribute_palette, &palette),
        decode_indexed_pixel(0, &palette)
    );
}
