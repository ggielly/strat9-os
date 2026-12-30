//! L2: s9vm VGA DAC palette and mode 13h detection (`vga.rs`).
extern crate alloc;

#[path = "../../kernel/src/s9vm/vga.rs"]
mod vga;

use vga::Vga;

fn program_mode_13h(model: &mut Vga) {
    // Standard BIOS mode 13h register values.
    model.write(0x3C4, 4);
    model.write(0x3C5, 0x0E); // chain4 + odd/even disabled + extended memory
    model.write(0x3CE, 5);
    model.write(0x3CF, 0x40); // 256-color graphics mode
    model.write(0x3CE, 6);
    model.write(0x3CF, 0x05); // A0000 64K window + graphics
    model.write(0x3C0, 0x20 | 0x10);
    model.write(0x3C0, 0x41); // graphics + 8-bit color
    model.write(0x3D4, 0x14);
    model.write(0x3D5, 0x40); // doubleword addressing
}

#[test]
fn dac_write_sequence_stores_6bit_rgb_and_expands_to_8bit() {
    let mut model = Vga::new();
    model.write(0x3C8, 1);
    model.write(0x3C9, 0x3F);
    model.write(0x3C9, 0x15);
    model.write(0x3C9, 0x2A);
    assert_eq!(model.dac_index(), 2, "write index advances after 3 bytes");
    assert_eq!(model.palette_entry(1), [0xFF, 0x55, 0xAA]);

    // Values above 6 bits are masked to the standard 6-bit DAC range.
    model.write(0x3C8, 2);
    model.write(0x3C9, 0xFF);
    model.write(0x3C9, 0x00);
    model.write(0x3C9, 0x10);
    assert_eq!(model.palette_entry(2), [0xFF, 0x00, 0x41]);

    let rgb = model.palette_rgb();
    assert_eq!(&rgb[3..6], &[0xFF, 0x55, 0xAA]);
    assert_eq!(&rgb[6..9], &[0xFF, 0x00, 0x41]);
}

#[test]
fn dac_read_sequence_is_independent_and_wraps() {
    let mut model = Vga::new();
    // Fill entry 255, write index wraps to 0 after blue.
    model.write(0x3C8, 255);
    model.write(0x3C9, 63);
    model.write(0x3C9, 31);
    model.write(0x3C9, 0);
    assert_eq!(model.dac_index(), 0);
    // Entry 0 defaults to zero until written.
    model.write(0x3C8, 0);
    model.write(0x3C9, 1);
    model.write(0x3C9, 2);
    model.write(0x3C9, 3);
    assert_eq!(model.dac_index(), 1);

    // Read index is independent of the write index.
    model.write(0x3C7, 255);
    assert_eq!(model.read(0x3C9), Some(63));
    assert_eq!(model.dac_index(), 255);
    assert_eq!(model.read(0x3C9), Some(31));
    assert_eq!(model.read(0x3C9), Some(0));
    assert_eq!(model.dac_index(), 0, "read index wraps after blue");
    assert_eq!(model.read(0x3C9), Some(1));
}

#[test]
fn dac_component_counter_resets_on_index_write() {
    let mut model = Vga::new();
    model.write(0x3C8, 0);
    model.write(0x3C9, 10); // R of entry 0
    model.write(0x3C8, 1); // resets component counter
    model.write(0x3C9, 20); // R of entry 1, not G
    assert_eq!(model.palette_entry(0), [0x28, 0, 0]);
    assert_eq!(model.palette_entry(1), [0x51, 0, 0]);

    model.write(0x3C7, 0);
    assert_eq!(model.read(0x3C9), Some(10));
    model.write(0x3C7, 1); // resets read component counter
    assert_eq!(model.read(0x3C9), Some(20));
}

#[test]
fn dac_mask_and_misc_ports() {
    let mut model = Vga::new();
    assert_eq!(model.read(0x3C6), Some(0xFF));
    model.write(0x3C6, 0x0F);
    assert_eq!(model.read(0x3C6), Some(0x0F));
    model.write(0x3C2, 0x63);
    assert_eq!(model.read(0x3C2), Some(0));
    assert_eq!(model.read(0x3CC), Some(0));
}

#[test]
fn mode_13h_detection_accepts_standard_and_rejects_text_or_planar() {
    let mut text = Vga::new();
    assert!(!text.mode_13h());
    assert!(!text.is_planar());

    let mut mode13 = Vga::new();
    program_mode_13h(&mut mode13);
    assert!(mode13.mode_13h());
    assert!(!mode13.is_planar());
    assert_eq!(mode13.sequencer_reg(4), 0x0E);
    assert_eq!(mode13.graphics_reg(5), 0x40);

    // Planar 16-color mode: graphics mode, 256-color and chain4 off.
    let mut planar = Vga::new();
    planar.write(0x3C0, 0x20 | 0x10);
    planar.write(0x3C0, 0x01);
    planar.write(0x3C4, 4);
    planar.write(0x3C5, 0x06);
    planar.write(0x3CE, 5);
    planar.write(0x3CF, 0x00);
    assert!(planar.is_planar());
    assert!(!planar.mode_13h());

    // Partial mode 13h programming without chain4 is rejected.
    let mut partial = Vga::new();
    partial.write(0x3C4, 4);
    partial.write(0x3C5, 0x06);
    partial.write(0x3CE, 5);
    partial.write(0x3CF, 0x40);
    partial.write(0x3CE, 6);
    partial.write(0x3CF, 0x05);
    partial.write(0x3C0, 0x20 | 0x10);
    partial.write(0x3C0, 0x41);
    partial.write(0x3D4, 0x14);
    partial.write(0x3D5, 0x40);
    assert!(!partial.mode_13h());
}

#[test]
fn snapshot_roundtrips_registers_and_dac_state() {
    let mut model = Vga::new();
    program_mode_13h(&mut model);
    model.write(0x3C6, 0x0F);
    model.write(0x3C8, 1);
    model.write(0x3C9, 0x3F);
    model.write(0x3C9, 0x15);
    model.write(0x3C9, 0x2A);
    // Leave the write component sequence mid-entry and select a read index.
    model.write(0x3C8, 2);
    model.write(0x3C9, 0x07);
    model.write(0x3C7, 1);
    assert_eq!(model.read(0x3C9), Some(0x3F));
    let snapshot = model.snapshot_state();
    assert_eq!(
        snapshot.len(),
        32 + 8 + 16 + 32 + 8 + 2 + 256 * 3 + 4 + 4 * 0x10000
    );
    let mut restored = Vga::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored, model);
    assert_eq!(restored.palette_entry(1), [0xFF, 0x55, 0xAA]);
    assert_eq!(restored.read(0x3C6), Some(0x0F));
    assert_eq!(restored.dac_index(), 1);
}

#[test]
fn legacy_snapshot_restores_registers_with_zero_palette() {
    let mut model = Vga::new();
    program_mode_13h(&mut model);
    model.write(0x3C8, 0);
    model.write(0x3C9, 0x3F);
    model.write(0x3C9, 0);
    model.write(0x3C9, 0);
    let snapshot = model.snapshot_state();
    let legacy = &snapshot[..32 + 8 + 16 + 32 + 8];
    let mut restored = Vga::new();
    assert!(restored.restore_state(legacy));
    assert_eq!(restored.crtc_reg(0x14), 0x40);
    assert_eq!(restored.palette_entry(0), [0, 0, 0]);
    assert_eq!(restored.read(0x3C6), Some(0xFF));
}

#[test]
fn snapshot_rejects_bad_lengths_and_forged_palette() {
    let mut model = Vga::new();
    let mut snapshot = model.snapshot_state();
    assert!(!model.restore_state(&snapshot[..snapshot.len() - 1]));
    assert!(!model.restore_state(&[]));
    let palette_offset = 32 + 8 + 16 + 32 + 8 + 2;
    snapshot[palette_offset] = 0x40;
    assert!(!model.restore_state(&snapshot));
    snapshot[palette_offset] = 0;
    snapshot[32 + 8 + 16 + 32 + 8 + 1] = 3;
    assert!(!model.restore_state(&snapshot));
}
