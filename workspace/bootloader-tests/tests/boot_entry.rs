//! Host regression cases for pure kernel boot-entry handoff checks.
#![allow(dead_code, unused_imports)]

#[path = "../../kernel/src/boot/entry.rs"]
mod entry;

const HHDM: u64 = 0xFFFF_FA00_0000_0000;

#[test]
fn abi_version_must_match_the_shared_constant() {
    assert!(entry::validate_abi_version(strat9_abi::boot::STRAT9_BOOT_ABI_VERSION).is_ok());
    assert!(entry::validate_abi_version(0).is_err());
    assert!(entry::validate_abi_version(strat9_abi::boot::STRAT9_BOOT_ABI_VERSION + 1).is_err());
}

#[test]
fn kernel_elf_window_rejects_bad_ranges_before_dereference() {
    assert_eq!(
        entry::kernel_elf_window(0x10_0000, 0x2000, HHDM),
        Some((HHDM + 0x10_0000, 0x2000))
    );
    assert_eq!(entry::kernel_elf_window(0, 0x2000, HHDM), None);
    assert_eq!(entry::kernel_elf_window(0x10_0000, 0, HHDM), None);
    assert_eq!(
        entry::kernel_elf_window(0x10_0000, isize::MAX as u64 + 1, HHDM),
        None
    );
    assert_eq!(entry::kernel_elf_window(u64::MAX - 7, 16, HHDM), None);
    assert_eq!(entry::kernel_elf_window(0x10_0000, 0x2000, 1 << 47), None);
    assert_eq!(
        entry::kernel_elf_window(0x10_0000, 0x2000, 0xFFFF_8000_0000_0000),
        Some((0xFFFF_8000_0010_0000, 0x2000))
    );
}
