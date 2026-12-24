//! Host tests for ACPI table bounds checks (verbatim kernel parsers).
//!
//! The firmware tables are untrusted input; these tests exercise the actual
//! `ivrs`, `slit` and `madt` modules against minimal in-memory tables.
#![allow(dead_code)]

extern crate alloc;

mod acpi;
use acpi::ivrs::Ivrs;
use acpi::madt;
use acpi::slit::Slit;

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn fix_checksum(bytes: &mut [u8]) {
    bytes[9] = 0;
    let mut sum = 0u8;
    for &b in bytes.iter() {
        sum = sum.wrapping_add(b);
    }
    bytes[9] = 0u8.wrapping_sub(sum);
}

fn set_header(bytes: &mut [u8], sig: &[u8; 4], len: usize) {
    bytes[0..4].copy_from_slice(sig);
    bytes[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    bytes[8] = 2;
    fix_checksum(bytes);
}

fn leak(bytes: Vec<u8>) -> &'static mut [u8] {
    Box::leak(bytes.into_boxed_slice())
}

fn build_ivrs(entries: &[u8], block_len: u16, entry_offset: u16) -> Vec<u8> {
    let total = entry_offset as usize + entries.len();
    let mut out = vec![0u8; total.max(48)];
    set_header(&mut out, b"IVRS", 0); // signature only; length set below
    // IVInfo @36, reserved @38, flags @39, total_length @40, dev_count @42,
    // entry_offset @44 (46-byte packed IVRS header).
    out[36..38].copy_from_slice(&0u16.to_le_bytes());
    out[38] = 0;
    out[39] = 0;
    out[40..42].copy_from_slice(&(total as u16).to_le_bytes());
    out[42..44].copy_from_slice(&1u16.to_le_bytes());
    out[44..46].copy_from_slice(&entry_offset.to_le_bytes());
    let start = entry_offset as usize;
    out[start..start + entries.len()].copy_from_slice(entries);
    // Patch the 24-byte IVHD length field (offset +2) if present.
    if entries.len() >= 4 {
        out[start + 2..start + 4].copy_from_slice(&block_len.to_le_bytes());
    }
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    fix_checksum(&mut out);
    out.truncate(total);
    out
}

fn ivhd_block(block_len: u16, device_entries: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 24 + device_entries.len()];
    b[0] = 0x10;
    b[2..4].copy_from_slice(&block_len.to_le_bytes());
    b[4..6].copy_from_slice(&0x1234u16.to_le_bytes());
    b[8..16].copy_from_slice(&0xdead_0000u64.to_le_bytes());
    b[16..18].copy_from_slice(&0u16.to_le_bytes());
    b[24..].copy_from_slice(device_entries);
    b
}

#[test]
fn ivrs_valid_block_and_device_entries_parse() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut dev = vec![0u8; 8];
    dev[0] = 0x20; // 8-byte select entry
    dev[1..3].copy_from_slice(&0x0348u16.to_le_bytes());
    let block = ivhd_block(32, &dev);
    let table = leak(build_ivrs(&block, 32, 48));
    acpi::set_table_ptr(Some(table.as_ptr() as usize));
    let ivrs = Ivrs::get().expect("valid IVRS");
    let blocks = ivrs.ivhd_blocks();
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].device_id, 0x1234);
    assert_eq!(blocks[0].iommu_base, 0xdead_0000);
    let entries = blocks[0].device_entries().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].device_id, 0x0348);
    acpi::set_table_ptr(None);
}

#[test]
fn ivrs_rejects_zero_or_oversized_block_length_without_hanging() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let block = ivhd_block(0, &[]); // zero length would loop forever
    let table = leak(build_ivrs(&block, 0, 48));
    acpi::set_table_ptr(Some(table.as_ptr() as usize));
    let ivrs = Ivrs::get().expect("header valid");
    assert!(ivrs.ivhd_blocks().is_empty());
    acpi::set_table_ptr(None);
}

#[test]
fn ivrs_short_device_entry_is_not_read_past_end() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // A 4-byte device entry at the very end of the block must not read data
    // bytes 4..8 (which belong to the next block / beyond the table).
    let mut dev = vec![0u8; 4];
    dev[0] = 0x00;
    dev[1..3].copy_from_slice(&0x0001u16.to_le_bytes());
    let block = ivhd_block(28, &dev);
    let table = leak(build_ivrs(&block, 28, 48));
    acpi::set_table_ptr(Some(table.as_ptr() as usize));
    let ivrs = Ivrs::get().expect("header valid");
    let blocks = ivrs.ivhd_blocks();
    assert_eq!(blocks.len(), 1);
    let entries = blocks[0].device_entries().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].device_id, 1);
    assert_eq!(entries[0].data, [0; 4]);
    acpi::set_table_ptr(None);
}

#[test]
fn slit_rejects_matrix_larger_than_table() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut table = vec![0u8; 48];
    set_header(&mut table, b"SLIT", 48);
    // locality_count lives immediately after the 36-byte SDT header.
    table[36..44].copy_from_slice(&4u64.to_le_bytes()); // needs 16 bytes, only 4 present
    fix_checksum(&mut table);
    let ptr = leak(table);
    acpi::set_table_ptr(Some(ptr.as_ptr() as usize));
    assert!(Slit::get().is_none());
    acpi::set_table_ptr(None);

    let mut good = vec![0u8; 48];
    // 2x2 matrix = 4 bytes at offset 44..48.
    let count = 2u64;
    good[36..44].copy_from_slice(&count.to_le_bytes());
    good[44..48].copy_from_slice(&[10, 20, 20, 10]);
    set_header(&mut good, b"SLIT", 48);
    let ptr = leak(good);
    acpi::set_table_ptr(Some(ptr.as_ptr() as usize));
    let slit = Slit::get().expect("valid SLIT");
    assert_eq!(slit.num_localities(), 2);
    assert_eq!(slit.distance(0, 1), 20);
    assert_eq!(slit.distance(9, 0), 255);
    assert_eq!(slit.locality_distances(1).unwrap(), &[20, 10]);
    acpi::set_table_ptr(None);
}

#[test]
fn madt_skips_short_entries_instead_of_overreading() {
    let _guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut table = vec![0u8; 46];
    set_header(&mut table, b"APIC", 46);
    table[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
    // Entry type 0 with size 2: too small to hold MadtLocalApic.
    table[44] = 0;
    table[45] = 2;
    fix_checksum(&mut table);
    let ptr = leak(table);
    acpi::set_table_ptr(Some(ptr.as_ptr() as usize));
    let info = madt::parse_madt().expect("valid empty MADT");
    assert_eq!(info.local_apic_count, 0);
    acpi::set_table_ptr(None);

    let mut table = vec![0u8; 52];
    set_header(&mut table, b"APIC", 52);
    table[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());
    table[44] = 0; // Local APIC
    table[45] = 8;
    table[46] = 0; // processor
    table[47] = 3; // apic id
    table[48] = 1; // enabled flag
    fix_checksum(&mut table);
    let ptr = leak(table);
    acpi::set_table_ptr(Some(ptr.as_ptr() as usize));
    let info = madt::parse_madt().expect("valid MADT");
    assert_eq!(info.local_apic_count, 1);
    assert_eq!(info.local_apics[0].unwrap().apic_id, 3);
    acpi::set_table_ptr(None);
}
