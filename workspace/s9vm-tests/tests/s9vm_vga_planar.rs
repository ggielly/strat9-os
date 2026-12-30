//! L2: s9vm VGA planar 16-color model (`vga.rs`).
extern crate alloc;
#[path = "../../kernel/src/s9vm/vga.rs"]
mod vga;
use vga::Vga;

fn set_reg(model: &mut Vga, index_port: u16, data_port: u16, index: u8, value: u8) {
    model.write(index_port, index);
    model.write(data_port, value);
}

fn program_planar(model: &mut Vga) {
    set_reg(model, 0x3C4, 0x3C5, 4, 0x06); // chain4 off
    set_reg(model, 0x3C4, 0x3C5, 2, 0x0F); // map mask all planes
    set_reg(model, 0x3CE, 0x3CF, 5, 0x00); // write/read mode 0
    set_reg(model, 0x3CE, 0x3CF, 3, 0x00); // rotate 0, ALU pass
    set_reg(model, 0x3CE, 0x3CF, 8, 0xFF); // bit mask all
    set_reg(model, 0x3CE, 0x3CF, 1, 0x00); // set/reset disabled
    set_reg(model, 0x3CE, 0x3CF, 0, 0x00);
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C0, 0x01); // graphics mode, 16-color palette
}

fn program_mode_13h(model: &mut Vga) {
    set_reg(model, 0x3C4, 0x3C5, 4, 0x0E);
    set_reg(model, 0x3CE, 0x3CF, 5, 0x40);
    set_reg(model, 0x3CE, 0x3CF, 6, 0x05);
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C0, 0x41);
    set_reg(model, 0x3D4, 0x3D5, 0x14, 0x40);
}

/// Writes one plane byte directly using write mode 0, map mask single plane.
fn write_plane_byte(model: &mut Vga, plane: usize, offset: u32, value: u8) {
    set_reg(model, 0x3C4, 0x3C5, 2, 1 << plane);
    set_reg(model, 0x3CE, 0x3CF, 5, 0x00);
    set_reg(model, 0x3CE, 0x3CF, 3, 0x00);
    set_reg(model, 0x3CE, 0x3CF, 8, 0xFF);
    set_reg(model, 0x3CE, 0x3CF, 1, 0x00);
    set_reg(model, 0x3CE, 0x3CF, 0, 0x00);
    model.mem_write(offset, value);
}

fn write_four_planes(model: &mut Vga, offset: u32, values: [u8; 4]) {
    for (plane, value) in values.into_iter().enumerate() {
        write_plane_byte(model, plane, offset, value);
    }
    set_reg(model, 0x3C4, 0x3C5, 2, 0x0F);
}

#[test]
fn attribute_palette_defaults_and_maps_colors_to_dac_indices() {
    let mut model = Vga::new();
    for color in 0..16u8 {
        assert_eq!(model.attribute_reg(color), color);
        assert_eq!(model.attribute_color(color), color);
    }
    assert_eq!(model.color_plane_enable(), 0);

    // Palette registers are masked to the 6-bit DAC index width. Data values
    // with bit 5 set are written through the 0x3C1 data-only alias.
    model.write(0x3C0, 0x20 | 0x00);
    model.write(0x3C1, 0x25);
    model.write(0x3C0, 0x20 | 0x01);
    model.write(0x3C1, 0x7F);
    assert_eq!(model.attribute_color(0), 0x25);
    assert_eq!(model.attribute_color(1), 0x3F);
    // Color 0x12 wraps to palette register 2.
    assert_eq!(model.attribute_color(0x12), model.attribute_reg(2));

    // Color plane enable lives in attribute register 0x12.
    model.write(0x3C0, 0x20 | 0x12);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.color_plane_enable(), 0x0F);

    // A 4-bit color maps through the attribute palette to a DAC entry.
    let dac_index = model.attribute_color(0);
    model.write(0x3C8, dac_index);
    model.write(0x3C9, 0x3F);
    model.write(0x3C9, 0x20);
    model.write(0x3C9, 0x10);
    assert_eq!(model.palette_entry(dac_index), [0xFF, 0x82, 0x41]);
}

#[test]
fn chain4_linear_mapping_and_mode_13h_detection() {
    let mut model = Vga::new();
    assert_eq!(model.vram_len(), 4 * 0x10000);
    program_mode_13h(&mut model);
    assert!(model.mode_13h());
    assert!(!model.is_planar());
    assert!(!model.is_planar() || model.planar_geometry().is_none());

    model.mem_write(0x1234, 0xA5);
    assert_eq!(model.mem_read(0x1234), 0xA5);
    assert_eq!(model.linear_byte(0x1234), 0xA5);
    // Chain4 interleaving: plane = i & 3, plane offset = i >> 2.
    assert_eq!(model.plane_byte(0x1234 & 3, 0x1234 >> 2), 0xA5);

    // Four sequential CPU bytes land in the four planes at the same offset.
    for i in 0..4u32 {
        model.mem_write(0x2000 + i, 0x10 + i as u8);
    }
    for i in 0..4usize {
        assert_eq!(model.plane_byte(i, (0x2000 >> 2) as u32), 0x10 + i as u8);
        assert_eq!(model.linear_byte(0x2000 + i as u32), 0x10 + i as u8);
    }
    // Chain4 accesses never touch the latches.
    assert_eq!(model.latches(), [0; 4]);

    // Mode 13h programs GR6 memory map mode 1: the upper 64 KiB is rejected
    // (0xFF on read, writes ignored) instead of wrapping to A0000.
    model.mem_write(0x1_0000, 0x77);
    assert_eq!(model.mem_read(0x1_0000), 0xFF);
    assert_eq!(model.mem_read(0), 0x00);
    model.mem_write(0xFFFF, 0x66);
    assert_eq!(model.mem_read(0xFFFF), 0x66);
}

#[test]
fn planar_reads_load_latches_and_use_read_map_select() {
    let mut model = Vga::new();
    program_planar(&mut model);
    assert!(model.is_planar());
    write_four_planes(&mut model, 0x40, [0x11, 0x22, 0x33, 0x44]);
    assert_eq!(model.latches(), [0; 4]);

    set_reg(&mut model, 0x3CE, 0x3CF, 4, 2);
    assert_eq!(model.mem_read(0x40), 0x33);
    assert_eq!(model.latches(), [0x11, 0x22, 0x33, 0x44]);

    // Read map select cycles through the loaded latches without a reload.
    set_reg(&mut model, 0x3CE, 0x3CF, 4, 0);
    assert_eq!(model.mem_read(0x40), 0x11);
    set_reg(&mut model, 0x3CE, 0x3CF, 4, 1);
    assert_eq!(model.mem_read(0x40), 0x22);
    // A read at another offset reloads all four latches.
    write_four_planes(&mut model, 0x41, [0xA1, 0xA2, 0xA3, 0xA4]);
    set_reg(&mut model, 0x3CE, 0x3CF, 4, 3);
    assert_eq!(model.mem_read(0x41), 0xA4);
    assert_eq!(model.latches(), [0xA1, 0xA2, 0xA3, 0xA4]);
}

#[test]
fn write_mode_0_set_reset_map_mask_and_bit_mask() {
    let mut model = Vga::new();
    program_planar(&mut model);
    // Map mask 0x0F: every plane gets the rotated CPU byte.
    model.mem_write(0x10, 0x5A);
    for plane in 0..4 {
        assert_eq!(model.plane_byte(plane, 0x10), 0x5A);
    }
    // Map mask 0x05 only writes planes 0 and 2.
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x05);
    model.mem_write(0x10, 0xC3);
    assert_eq!(model.plane_byte(0, 0x10), 0xC3);
    assert_eq!(model.plane_byte(1, 0x10), 0x5A);
    assert_eq!(model.plane_byte(2, 0x10), 0xC3);
    assert_eq!(model.plane_byte(3, 0x10), 0x5A);

    // Set/reset enable bits select FF/00 from set/reset register.
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x0F);
    set_reg(&mut model, 0x3CE, 0x3CF, 0, 0x05); // planes 0 and 2 set
    set_reg(&mut model, 0x3CE, 0x3CF, 1, 0x05); // enable on planes 0 and 2
    model.mem_write(0x20, 0xF3);
    assert_eq!(model.plane_byte(0, 0x20), 0xFF);
    assert_eq!(model.plane_byte(1, 0x20), 0xF3);
    assert_eq!(model.plane_byte(2, 0x20), 0xFF);
    assert_eq!(model.plane_byte(3, 0x20), 0xF3);

    // Bit mask keeps latch bits where the mask bit is clear.
    write_four_planes(&mut model, 0x30, [0x11, 0x22, 0x33, 0x44]);
    model.mem_read(0x30); // load latches
    set_reg(&mut model, 0x3CE, 0x3CF, 0, 0x00);
    set_reg(&mut model, 0x3CE, 0x3CF, 1, 0x00);
    set_reg(&mut model, 0x3CE, 0x3CF, 8, 0x0F);
    model.mem_write(0x40, 0xFF);
    assert_eq!(model.plane_byte(0, 0x40), 0x1F);
    assert_eq!(model.plane_byte(1, 0x40), 0x2F);
    assert_eq!(model.plane_byte(2, 0x40), 0x3F);
    assert_eq!(model.plane_byte(3, 0x40), 0x4F);
}

#[test]
fn write_mode_0_rotate_and_alu() {
    let mut model = Vga::new();
    program_planar(&mut model);
    write_four_planes(&mut model, 0x10, [0x0F, 0xF0, 0xAA, 0x55]);
    model.mem_read(0x10);

    // Rotate right by 1 then AND each plane with its latch.
    // ROR8(0xF0, 1) = 0x78.
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 1 | (1 << 3));
    model.mem_write(0x20, 0xF0);
    assert_eq!(model.plane_byte(0, 0x20), 0x78 & 0x0F);
    assert_eq!(model.plane_byte(1, 0x20), 0x78 & 0xF0);
    assert_eq!(model.plane_byte(2, 0x20), 0x78 & 0xAA);
    assert_eq!(model.plane_byte(3, 0x20), 0x78 & 0x55);

    // OR and XOR ALU functions with ROR8(0x12, 4) = 0x21.
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 4 | (2 << 3));
    model.mem_write(0x21, 0x12);
    assert_eq!(model.plane_byte(0, 0x21), 0x21 | 0x0F);
    assert_eq!(model.plane_byte(1, 0x21), 0x21 | 0xF0);
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 4 | (3 << 3));
    model.mem_write(0x22, 0x12);
    assert_eq!(model.plane_byte(0, 0x22), 0x21 ^ 0x0F);
    assert_eq!(model.plane_byte(2, 0x22), 0x21 ^ 0xAA);
}

#[test]
fn write_mode_1_copies_latches_and_ignores_alu_and_bit_mask() {
    let mut model = Vga::new();
    program_planar(&mut model);
    write_four_planes(&mut model, 0x10, [0xDE, 0xAD, 0xBE, 0xEF]);
    model.mem_read(0x10);
    // Garbage ALU/bit mask/set/reset must not affect write mode 1.
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x01);
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 3 << 3);
    set_reg(&mut model, 0x3CE, 0x3CF, 8, 0x00);
    set_reg(&mut model, 0x3CE, 0x3CF, 1, 0x0F);
    model.mem_write(0x20, 0x00);
    assert_eq!(model.plane_byte(0, 0x20), 0xDE);
    assert_eq!(model.plane_byte(1, 0x20), 0xAD);
    assert_eq!(model.plane_byte(2, 0x20), 0xBE);
    assert_eq!(model.plane_byte(3, 0x20), 0xEF);
    // Map mask 0x03 restricts the copy to planes 0 and 1.
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x03);
    model.mem_write(0x21, 0x00);
    assert_eq!(model.plane_byte(0, 0x21), 0xDE);
    assert_eq!(model.plane_byte(1, 0x21), 0xAD);
    assert_eq!(model.plane_byte(2, 0x21), 0x00);
    assert_eq!(model.plane_byte(3, 0x21), 0x00);
    // CPU writes never modify the latches.
    assert_eq!(model.latches(), [0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn write_mode_2_expands_low_nibble_per_plane_with_alu() {
    let mut model = Vga::new();
    program_planar(&mut model);
    write_four_planes(&mut model, 0x10, [0x11, 0x22, 0x33, 0x44]);
    model.mem_read(0x10);
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x02);
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 7); // rotate ignored, ALU pass
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x0F);
    model.mem_write(0x20, 0x0A); // bits 1 and 3 set
    assert_eq!(model.plane_byte(0, 0x20), 0x00);
    assert_eq!(model.plane_byte(1, 0x20), 0xFF);
    assert_eq!(model.plane_byte(2, 0x20), 0x00);
    assert_eq!(model.plane_byte(3, 0x20), 0xFF);

    // XOR ALU with latches.
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 3 << 3);
    model.mem_write(0x21, 0x05); // bits 0 and 2 set
    assert_eq!(model.plane_byte(0, 0x21), 0xFF ^ 0x11);
    assert_eq!(model.plane_byte(1, 0x21), 0x00 ^ 0x22);
    assert_eq!(model.plane_byte(2, 0x21), 0xFF ^ 0x33);
    assert_eq!(model.plane_byte(3, 0x21), 0x00 ^ 0x44);
}

#[test]
fn write_mode_3_uses_rotated_bit_mask_and_set_reset() {
    let mut model = Vga::new();
    program_planar(&mut model);
    // Zero latches loaded from a zeroed offset.
    assert_eq!(model.mem_read(0x10), 0x00);
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x03);
    set_reg(&mut model, 0x3CE, 0x3CF, 3, 1); // rotate 1, ALU pass
    set_reg(&mut model, 0x3CE, 0x3CF, 8, 0xF0); // bit mask
    set_reg(&mut model, 0x3CE, 0x3CF, 0, 0x0A); // set/reset planes 1 and 3
    set_reg(&mut model, 0x3CE, 0x3CF, 1, 0x00); // mode 3 ignores SR enable
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x0F);
    // ROR8(0xF0, 1) = 0x78; mask = 0xF0 & 0x78 = 0x70.
    model.mem_write(0x20, 0xF0);
    assert_eq!(model.plane_byte(0, 0x20), 0x00);
    assert_eq!(model.plane_byte(1, 0x20), 0x70);
    assert_eq!(model.plane_byte(2, 0x20), 0x00);
    assert_eq!(model.plane_byte(3, 0x20), 0x70);
}

#[test]
fn read_mode_1_compares_latches_through_compare_and_mask_registers() {
    let mut model = Vga::new();
    program_planar(&mut model);
    write_four_planes(&mut model, 0x10, [0xFF, 0x00, 0xFF, 0x00]);
    model.mem_read(0x10); // latches: pixel color 0b0101 everywhere
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x08); // read mode 1
    // Compare all four planes against color 5: every bit matches.
    set_reg(&mut model, 0x3CE, 0x3CF, 2, 0x05);
    set_reg(&mut model, 0x3CE, 0x3CF, 7, 0x0F);
    assert_eq!(model.mem_read(0x10), 0xFF);
    // Compare against color 0xF: every bit mismatches.
    set_reg(&mut model, 0x3CE, 0x3CF, 2, 0x0F);
    assert_eq!(model.mem_read(0x10), 0x00);
    // Compare only plane 0 (mask 0x01): compare 1 matches, 0 mismatches.
    set_reg(&mut model, 0x3CE, 0x3CF, 7, 0x01);
    set_reg(&mut model, 0x3CE, 0x3CF, 2, 0x01);
    assert_eq!(model.mem_read(0x10), 0xFF);
    set_reg(&mut model, 0x3CE, 0x3CF, 2, 0x00);
    assert_eq!(model.mem_read(0x10), 0x00);

    // Mixed bits: plane 0 = 0xF0, other planes 0; compare plane 0 == 1.
    write_four_planes(&mut model, 0x20, [0xF0, 0x00, 0x00, 0x00]);
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x00);
    model.mem_read(0x20); // load latches in read mode 0
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x08);
    set_reg(&mut model, 0x3CE, 0x3CF, 7, 0x01);
    set_reg(&mut model, 0x3CE, 0x3CF, 2, 0x01);
    assert_eq!(model.mem_read(0x20), 0xF0);
    // Read mode 1 still reloads latches from memory.
    write_plane_byte(&mut model, 0, 0x20, 0xAA);
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x08);
    set_reg(&mut model, 0x3CE, 0x3CF, 7, 0x00); // no planes compared -> 0xFF
    assert_eq!(model.mem_read(0x20), 0xFF);
    assert_eq!(model.latches()[0], 0xAA);
}

#[test]
fn planar_offsets_are_bounded_and_never_panic() {
    let mut model = Vga::new();
    program_planar(&mut model);
    // Mode 0 keeps 128 KiB, but a plain planar access at the upper 64 KiB is
    // outside the 64 KiB plane and ignored (0xFF on read).
    model.mem_write(0x1_0000, 0x42);
    assert_eq!(model.mem_read(0x1_0000), 0xFF);
    assert_eq!(model.mem_read(0), 0x00);
    model.mem_write(0xFFFF, 0x99);
    assert_eq!(model.plane_byte(0, 0xFFFF), 0x99);
    assert_eq!(model.mem_read(0xFFFF), 0x99);
    assert_eq!(model.mem_read(0x1_FFFF), 0xFF);
    // Offsets are masked to 17 bits before the plane bound.
    model.mem_write(0x2_FFFF, 0x12);
    assert_eq!(model.plane_byte(0, 0xFFFF), 0x12);
    // Low 17 bits = 0x1FFFF is out of the plane and ignored.
    model.mem_write(0xFFFF_FFFF, 0x34);
    assert_eq!(model.plane_byte(0, 0xFFFF), 0x12);
    // Low 17 bits = 0x0FFFF writes the last plane byte.
    model.mem_write(0x4_FFFF, 0x34);
    assert_eq!(model.plane_byte(0, 0xFFFF), 0x34);
}

#[test]
fn planar_geometry_detects_standard_16_color_modes() {
    let mut text = Vga::new();
    assert!(text.planar_geometry().is_none());

    let mut mode12 = Vga::new();
    program_planar(&mut mode12);
    set_reg(&mut mode12, 0x3D4, 0x3D5, 0x01, 0x4F); // 80 chars = 640 px
    set_reg(&mut mode12, 0x3D4, 0x3D5, 0x12, 0xDF); // VDE low = 479
    set_reg(&mut mode12, 0x3D4, 0x3D5, 0x07, 0x02); // VDE bit 8
    assert!(mode12.is_planar());
    assert!(!mode12.mode_13h());
    assert_eq!(mode12.planar_geometry(), Some((640, 480)));

    let mut mode0d = Vga::new();
    program_planar(&mut mode0d);
    set_reg(&mut mode0d, 0x3D4, 0x3D5, 0x01, 0x27); // 40 chars = 320 px
    set_reg(&mut mode0d, 0x3D4, 0x3D5, 0x12, 0xC7); // VDE = 199
    set_reg(&mut mode0d, 0x3D4, 0x3D5, 0x07, 0x00);
    assert_eq!(mode0d.planar_geometry(), Some((320, 200)));

    let mut mode0e = Vga::new();
    program_planar(&mut mode0e);
    set_reg(&mut mode0e, 0x3D4, 0x3D5, 0x01, 0x4F);
    set_reg(&mut mode0e, 0x3D4, 0x3D5, 0x12, 0xC7);
    set_reg(&mut mode0e, 0x3D4, 0x3D5, 0x07, 0x00);
    assert_eq!(mode0e.planar_geometry(), Some((640, 200)));

    // Generic planar geometry: 800x600 (100 chars, VDE 599).
    let mut mode800 = Vga::new();
    program_planar(&mut mode800);
    set_reg(&mut mode800, 0x3D4, 0x3D5, 0x01, 0x63); // 100 chars = 800 px
    set_reg(&mut mode800, 0x3D4, 0x3D5, 0x12, 0x57); // VDE low = 0x57
    set_reg(&mut mode800, 0x3D4, 0x3D5, 0x07, 0x40); // VDE bit 9
    assert_eq!(mode800.planar_geometry(), Some((800, 600)));

    // Any CRTC geometry inside the 1024x768 framebuffer bounds is accepted.
    let mut generic = Vga::new();
    program_planar(&mut generic);
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x01, 0x10); // 17 chars = 136 px
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x12, 0x10); // VDE 0x10
    assert_eq!(generic.planar_geometry(), Some((136, 17)));

    // Out of bounds: width > 1024 (2048 px) and height > 768 (1024 lines).
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x01, 0xFF);
    assert_eq!(generic.planar_geometry(), None);
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x01, 0x4F);
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x12, 0xFF);
    set_reg(&mut generic, 0x3D4, 0x3D5, 0x07, 0x42);
    assert_eq!(generic.planar_geometry(), None);

    // Mode 13h is not planar and has no planar geometry.
    let mut mode13 = Vga::new();
    program_mode_13h(&mut mode13);
    assert!(mode13.planar_geometry().is_none());
}

#[test]
fn odd_even_reads_and_map_mask_gating_follow_sequencer_and_graphics_bits() {
    let mut model = Vga::new();
    program_planar(&mut model);
    // Odd/even active (sequencer[4] bit 2 clear), host odd/even on read.
    set_reg(&mut model, 0x3C4, 0x3C5, 4, 0x02);
    set_reg(&mut model, 0x3CE, 0x3CF, 5, 0x20);
    set_reg(&mut model, 0x3D4, 0x3D5, 0x17, 0x08); // word mode off on read
    model.mem_write(0x10, 0xAA); // even offset writes planes 0 and 2
    model.mem_write(0x11, 0xBB); // odd offset writes planes 1 and 3
    for plane in 0..4 {
        let even = if plane % 2 == 0 { 0xAA } else { 0x00 };
        let odd = if plane % 2 == 1 { 0xBB } else { 0x00 };
        assert_eq!(model.plane_byte(plane, 0x10), even);
        assert_eq!(model.plane_byte(plane, 0x11), odd);
    }
    // Read plane = (graphics[4] & 2) | (offset & 1), latches load all planes.
    set_reg(&mut model, 0x3CE, 0x3CF, 4, 0x00);
    assert_eq!(model.mem_read(0x10), 0xAA);
    assert_eq!(model.latches(), [0xAA, 0x00, 0xAA, 0x00]);
    assert_eq!(model.mem_read(0x11), 0xBB);
    assert_eq!(model.latches(), [0x00, 0xBB, 0x00, 0xBB]);
    set_reg(&mut model, 0x3CE, 0x3CF, 4, 0x02);
    assert_eq!(model.mem_read(0x10), 0xAA);
    assert_eq!(model.mem_read(0x11), 0xBB);

    // Map mask is gated to even/odd planes before writing.
    set_reg(&mut model, 0x3C4, 0x3C5, 2, 0x01);
    model.mem_write(0x12, 0x55);
    assert_eq!(model.plane_byte(0, 0x12), 0x55);
    assert_eq!(model.plane_byte(2, 0x12), 0x00);
    model.mem_write(0x13, 0x66);
    for plane in 0..4 {
        assert_eq!(model.plane_byte(plane, 0x13), 0x00);
    }
}

#[test]
fn chain_odd_even_masks_the_low_address_bit() {
    let mut model = Vga::new();
    program_planar(&mut model);
    set_reg(&mut model, 0x3CE, 0x3CF, 6, 0x02); // chain odd/even, map mode 0
    model.mem_write(0x20, 0x12);
    model.mem_write(0x21, 0x34); // addr &= !1 -> overwrites 0x20
    for plane in 0..4 {
        assert_eq!(model.plane_byte(plane, 0x20), 0x34);
        assert_eq!(model.plane_byte(plane, 0x21), 0x00);
    }
    assert_eq!(model.mem_read(0x20), 0x34);
    assert_eq!(model.mem_read(0x21), 0x34);
}

#[test]
fn gr6_memory_map_modes_gate_the_aperture() {
    let mut model = Vga::new();
    program_planar(&mut model);
    // Mode 0: A0000-BFFFF, unchanged offsets.
    model.mem_write(0x0123, 0x5A);
    assert_eq!(model.mem_read(0x0123), 0x5A);

    // Mode 1 (graphics[6] = 0x04): only the first 64 KiB is valid.
    set_reg(&mut model, 0x3CE, 0x3CF, 6, 0x04);
    model.mem_write(0x0246, 0x3C);
    assert_eq!(model.mem_read(0x0246), 0x3C);
    model.mem_write(0x1_0000, 0x77);
    assert_eq!(model.mem_read(0x1_0000), 0xFF);

    // Mode 2 (B0000-B7FFF) and mode 3 (B8000-BFFFF) are outside the trapped
    // A0000-AFFFF aperture: reads 0xFF, writes ignored, no leak to A0000.
    for mode in [0x08u8, 0x0C] {
        set_reg(&mut model, 0x3CE, 0x3CF, 6, mode);
        assert_eq!(model.mem_read(0x0000), 0xFF);
        assert_eq!(model.mem_read(0x0123), 0xFF);
        assert_eq!(model.mem_read(0x1_8000), 0xFF);
        model.mem_write(0x0123, 0x11);
        model.mem_write(0x1_8000, 0x22);
        set_reg(&mut model, 0x3CE, 0x3CF, 6, 0x00);
        assert_eq!(model.mem_read(0x0123), 0x5A);
    }

    // Mode 0's full 128 KiB window is reachable with chain4 + doubleword
    // addressing: offset 0x18000 maps plane 0 at plane offset 0x6000.
    let mut chain = Vga::new();
    program_mode_13h(&mut chain);
    set_reg(&mut chain, 0x3CE, 0x3CF, 6, 0x00);
    chain.mem_write(0x1_8000, 0xA5);
    assert_eq!(chain.plane_byte(0, 0x6000), 0xA5);
    assert_eq!(chain.mem_read(0x1_8000), 0xA5);
}

#[test]
fn crtc_doubleword_and_word_address_shifts_match_qemu() {
    // Doubleword mode (CR14 bit 6): plane offset is offset >> 2.
    let mut model = Vga::new();
    program_planar(&mut model);
    set_reg(&mut model, 0x3D4, 0x3D5, 0x14, 0x40);
    model.mem_write(0x10, 0x6B);
    assert_eq!(model.plane_byte(0, 0x04), 0x6B);
    assert_eq!(model.plane_byte(0, 0x10), 0x00);
    assert_eq!(model.mem_read(0x10), 0x6B);

    // Word mode read: host odd/even + CR17 bit 3 clear shifts addr >> 1.
    let mut read = Vga::new();
    program_planar(&mut read);
    write_four_planes(&mut read, 0x10, [0x11, 0x22, 0x33, 0x44]);
    set_reg(&mut read, 0x3CE, 0x3CF, 5, 0x20);
    set_reg(&mut read, 0x3CE, 0x3CF, 4, 0x00);
    set_reg(&mut read, 0x3D4, 0x3D5, 0x17, 0x00);
    assert_eq!(read.mem_read(0x20), 0x11);
    assert_eq!(read.mem_read(0x21), 0x22);
    set_reg(&mut read, 0x3D4, 0x3D5, 0x17, 0x08); // word mode off
    assert_eq!(read.mem_read(0x10), 0x11);
    assert_eq!(read.mem_read(0x11), 0x00);

    // Word mode write: odd/even sequencing + CR17 bit 3 clear shifts >> 1.
    let mut write = Vga::new();
    program_planar(&mut write);
    set_reg(&mut write, 0x3C4, 0x3C5, 4, 0x02);
    set_reg(&mut write, 0x3D4, 0x3D5, 0x17, 0x00);
    write.mem_write(0x20, 0x77);
    assert_eq!(write.plane_byte(0, 0x10), 0x77);
    assert_eq!(write.plane_byte(2, 0x10), 0x77);
    assert_eq!(write.plane_byte(1, 0x10), 0x00);
    assert_eq!(write.plane_byte(3, 0x10), 0x00);
    assert_eq!(write.plane_byte(0, 0x20), 0x00);
    set_reg(&mut write, 0x3D4, 0x3D5, 0x17, 0x08);
    write.mem_write(0x20, 0x88);
    assert_eq!(write.plane_byte(0, 0x20), 0x88);
    assert_eq!(write.plane_byte(2, 0x20), 0x88);
    assert_eq!(write.plane_byte(0, 0x10), 0x77);
    set_reg(&mut write, 0x3D4, 0x3D5, 0x17, 0x00);
    write.mem_write(0x41, 0x99);
    assert_eq!(write.plane_byte(1, 0x20), 0x99);
    assert_eq!(write.plane_byte(3, 0x20), 0x99);
}

#[test]
fn attribute_register_masks_and_color_page_palette() {
    let mut model = Vga::new();
    model.write(0x3C0, 0x20 | 0x00);
    model.write(0x3C1, 0x7F);
    assert_eq!(model.attribute_reg(0), 0x3F);
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.attribute_reg(0x10), 0xEF); // bit 4 cleared
    model.write(0x3C0, 0x20 | 0x11);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.attribute_reg(0x11), 0xFF); // overscan unmasked
    model.write(0x3C0, 0x20 | 0x12);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.attribute_reg(0x12), 0x3F);
    model.write(0x3C0, 0x20 | 0x13);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.attribute_reg(0x13), 0x0F);
    model.write(0x3C0, 0x20 | 0x14);
    model.write(0x3C1, 0xFF);
    assert_eq!(model.attribute_reg(0x14), 0x0F);

    // Color page bits when attribute mode bit 7 is clear.
    model.write(0x3C0, 0x20 | 0x01);
    model.write(0x3C1, 0x05);
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C1, 0x01);
    model.write(0x3C0, 0x20 | 0x14);
    model.write(0x3C1, 0x0F);
    assert_eq!(model.attribute_color(1), 0xC5);

    // Bit 7 set: color page low nibble forms bits 4-7, entry keeps 4 bits.
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C1, 0x81);
    model.write(0x3C0, 0x20 | 0x14);
    model.write(0x3C1, 0x0B);
    model.write(0x3C0, 0x20 | 0x02);
    model.write(0x3C1, 0x35);
    assert_eq!(model.attribute_reg(2), 0x35);
    assert_eq!(model.attribute_color(2), 0xB5);
}

#[test]
fn snapshot_roundtrips_latches_and_vram_and_accepts_old_formats() {
    let mut model = Vga::new();
    program_planar(&mut model);
    write_four_planes(&mut model, 0x100, [0x12, 0x34, 0x56, 0x78]);
    model.mem_read(0x100);
    write_four_planes(&mut model, 0x101, [0x9A, 0xBC, 0xDE, 0xF0]);
    // Map mask currently single-plane; restore isn't affected by registers.
    let snapshot = model.snapshot_state();
    assert_eq!(snapshot.len(), vga::VGA_PLANAR_SNAPSHOT_LEN);

    let mut restored = Vga::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored, model);
    assert_eq!(restored.latches(), [0x12, 0x34, 0x56, 0x78]);
    assert_eq!(restored.plane_byte(3, 0x101), 0xF0);
    assert_eq!(restored.snapshot_state(), snapshot);

    // Old 866-byte S9DEVS4 slice: registers/palette restored, latches/VRAM zeroed.
    let old = &snapshot[..vga::VGA_SNAPSHOT_LEN];
    assert!(restored.restore_state(old));
    assert_eq!(restored.latches(), [0; 4]);
    assert_eq!(restored.plane_byte(0, 0x100), 0);
    assert_eq!(restored.plane_byte(3, 0x101), 0);
    assert_eq!(restored.crtc_reg(0x01), 0);

    // Legacy 96-byte slice also zeroes VRAM and resets the palette.
    let legacy = &snapshot[..vga::VGA_LEGACY_SNAPSHOT_LEN];
    assert!(restored.restore_state(legacy));
    assert_eq!(restored.latches(), [0; 4]);
    assert_eq!(restored.plane_byte(0, 0x100), 0);
    assert_eq!(restored.palette_entry(0), [0, 0, 0]);
}
