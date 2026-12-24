//! Host regression cases for kernel-side initfs module validation.
#![allow(dead_code)]

use strat9_abi::boot::ModuleEntry;

#[path = "../../kernel/src/boot/modules.rs"]
mod modules;

const HHDM: u64 = 0xFFFF_FF00_0000_0000;

fn entry(name: &str, base: u64, size: u64) -> ModuleEntry {
    let mut bytes = [0u8; 64];
    bytes[..name.len()].copy_from_slice(name.as_bytes());
    ModuleEntry {
        name: bytes,
        base,
        size,
    }
}

#[test]
fn hhdm_conversion_is_canonical_and_single_step() {
    let module = entry("strate-init", 0x1000_0000, 4096);
    let view = modules::InitfsModule::from_physical(&module, HHDM).unwrap();
    assert_eq!(view.virtual_base, HHDM + 0x1000_0000);
    assert_eq!(view.name, "strate-init");
    assert_eq!(view.len, 4096);
    assert!(modules::InitfsModule::from_physical(&module, 1 << 47).is_err());
}

#[test]
fn duplicate_case_insensitive_names_are_rejected() {
    let list = [
        entry("strate-init", 0x1000_0000, 4096),
        entry("STRATE-INIT", 0x1001_0000, 4096),
    ];
    assert!(modules::validate_modules(&list, HHDM).is_err());
}

#[test]
fn overlapping_payload_extents_are_rejected() {
    let list = [
        entry("one", 0x1000_0000, 0x2000),
        entry("two", 0x1000_1000, 0x2000),
    ];
    assert!(modules::validate_modules(&list, HHDM).is_err());
    // Adjacent payloads and zero-length files remain valid.
    let disjoint = [
        entry("one", 0x1000_0000, 0x1000),
        entry("two", 0x1000_1000, 0x1000),
        entry("empty", 0x1000_2000, 0),
    ];
    modules::validate_modules(&disjoint, HHDM).unwrap();
}

#[test]
fn malformed_names_ranges_and_counts_are_rejected() {
    let mut bad_name = entry("init", 0x1000_0000, 1);
    bad_name.name.fill(b'a');
    assert!(modules::InitfsModule::from_physical(&bad_name, HHDM).is_err());

    for (base, size, hhdm) in [
        (0, 1, HHDM),
        (0x1000_0000, u64::MAX, HHDM),
        (u64::MAX - 1, 4, 0),
        (1 << 47, 1, 0),
        (u64::MAX - HHDM, 2, HHDM),
    ] {
        assert!(modules::InitfsModule::from_physical(&entry("init", base, size), hhdm).is_err());
    }

    let too_many: Vec<_> = (0..65)
        .map(|index| entry(&format!("m{index}"), 0x1000_0000 + index as u64 * 0x1000, 0))
        .collect();
    assert!(modules::validate_modules(&too_many, HHDM).is_err());
    modules::validate_modules(&too_many[..64], HHDM).unwrap();
}
