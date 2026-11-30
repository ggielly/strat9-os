use bootloader_tests::cpu::{validate_paging_mode, validate_pat, CpuFeatures};

const STANDARD_REQUIRED: u32 =
    (1 << 3) | (1 << 5) | (1 << 6) | (1 << 16) | (1 << 24) | (1 << 25) | (1 << 26);
const EXTENDED_REQUIRED: u32 = (1 << 20) | (1 << 29);
const STANDARD_ERROR: &str = "CPU lacks required paging, MSR, PAT or SSE features";
const EXTENDED_ERROR: &str = "CPU requires long mode and NX support";
const WIDTH_ERROR: &str = "unsupported CPU physical address width";
const PAGING_ERROR: &str = "firmware did not enter 64-bit paged protected mode";
const HANDOFF_ERROR: &str = "active LA57 or CET is unsupported by the kernel handoff";
const PAT_ERROR: &str = "PAT requires entry 0 = WB and entry 3 = UC";

const CR0_PE: u64 = 1 << 0;
const CR0_PG: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const CR4_LA57: u64 = 1 << 12;
const CR4_CET: u64 = 1 << 23;
const EFER_LME: u64 = 1 << 10;

fn features(standard_edx: u32, extended_edx: u32, physical_bits: u8) -> CpuFeatures {
    CpuFeatures {
        standard_edx,
        extended_edx,
        physical_bits,
    }
}

fn valid_features(physical_bits: u8) -> CpuFeatures {
    features(STANDARD_REQUIRED, EXTENDED_REQUIRED, physical_bits)
}

fn valid_paging() -> (u64, u64, u64) {
    (CR0_PE | CR0_PG, CR4_PAE, EFER_LME)
}

fn assert_features(actual: CpuFeatures, expected: CpuFeatures) {
    assert_eq!(
        (
            actual.standard_edx,
            actual.extended_edx,
            actual.physical_bits
        ),
        (
            expected.standard_edx,
            expected.extended_edx,
            expected.physical_bits
        )
    );
}

macro_rules! missing_standard_cases {
    ($($name:ident: $bit:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let cpu = features(STANDARD_REQUIRED & !(1 << $bit), EXTENDED_REQUIRED, 48);
                assert_eq!(cpu.validate(), Err(STANDARD_ERROR));
            }
        )*
    };
}

macro_rules! missing_extended_cases {
    ($($name:ident: $bit:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                let cpu = features(STANDARD_REQUIRED, EXTENDED_REQUIRED & !(1 << $bit), 48);
                assert_eq!(cpu.validate(), Err(EXTENDED_ERROR));
            }
        )*
    };
}

macro_rules! invalid_width_cases {
    ($($name:ident: $bits:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(valid_features($bits).validate(), Err(WIDTH_ERROR));
            }
        )*
    };
}

macro_rules! physical_limit_cases {
    ($($name:ident: $bits:expr, $limit:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(valid_features($bits).physical_limit(), $limit);
            }
        )*
    };
}

macro_rules! representative_feature_cases {
    ($($name:ident: $standard:expr, $extended:expr, $bits:expr => $expected:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(features($standard, $extended, $bits).validate(), $expected);
            }
        )*
    };
}

macro_rules! paging_rejection_cases {
    ($($name:ident: $cr0:expr, $cr4:expr, $efer:expr => $error:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_paging_mode($cr0, $cr4, $efer), Err($error));
            }
        )*
    };
}

macro_rules! pat_entry0_rejections {
    ($($name:ident: $entry:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_pat($entry), Err(PAT_ERROR));
            }
        )*
    };
}

macro_rules! pat_entry3_rejections {
    ($($name:ident: $entry:expr);* $(;)?) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(validate_pat(6 | (u64::from($entry as u8) << 24)), Err(PAT_ERROR));
            }
        )*
    };
}

#[test]
fn cpu_features_accept_required_masks_only() {
    assert_eq!(valid_features(48).validate(), Ok(()));
}

#[test]
fn cpu_features_accept_all_standard_and_extended_bits() {
    assert_eq!(features(u32::MAX, u32::MAX, 52).validate(), Ok(()));
}

#[test]
fn cpu_features_ignore_unrequired_standard_bits() {
    let standard = STANDARD_REQUIRED | (1 << 4) | (1 << 9) | (1 << 19) | (1 << 28);
    assert_eq!(features(standard, EXTENDED_REQUIRED, 48).validate(), Ok(()));
}

#[test]
fn cpu_features_ignore_unrequired_extended_bits() {
    let extended = EXTENDED_REQUIRED | (1 << 11) | (1 << 26) | (1 << 31);
    assert_eq!(features(STANDARD_REQUIRED, extended, 48).validate(), Ok(()));
}

#[test]
fn cpu_features_are_copyable_without_validation_state() {
    let original = valid_features(36);
    let copied = original;
    assert_features(copied, original);
    assert_eq!(copied.validate(), Ok(()));
}

missing_standard_cases! {
    cpu_features_require_pse_bit_3: 3;
    cpu_features_require_msr_bit_5: 5;
    cpu_features_require_pae_bit_6: 6;
    cpu_features_require_pat_bit_16: 16;
    cpu_features_require_fxsr_bit_24: 24;
    cpu_features_require_sse_bit_25: 25;
    cpu_features_require_sse2_bit_26: 26;
}

missing_extended_cases! {
    cpu_features_require_long_mode_bit_20: 20;
    cpu_features_require_nx_bit_29: 29;
}

#[test]
fn cpu_features_standard_error_precedes_extended_error() {
    let cpu = features(0, 0, 48);
    assert_eq!(cpu.validate(), Err(STANDARD_ERROR));
}

#[test]
fn cpu_features_extended_error_precedes_width_error() {
    let cpu = features(STANDARD_REQUIRED, 0, 0);
    assert_eq!(cpu.validate(), Err(EXTENDED_ERROR));
}

invalid_width_cases! {
    cpu_features_reject_zero_physical_bits: 0;
    cpu_features_reject_31_physical_bits: 31;
    cpu_features_reject_53_physical_bits: 53;
    cpu_features_reject_255_physical_bits: 255;
}

#[test]
fn cpu_features_accept_32_physical_bits() {
    assert_eq!(valid_features(32).validate(), Ok(()));
}

#[test]
fn cpu_features_accept_36_physical_bits() {
    assert_eq!(valid_features(36).validate(), Ok(()));
}

#[test]
fn cpu_features_accept_52_physical_bits() {
    assert_eq!(valid_features(52).validate(), Ok(()));
}

#[test]
fn cpu_features_accept_every_width_from_32_through_52() {
    for bits in 32..=52 {
        assert_eq!(valid_features(bits).validate(), Ok(()), "width {bits}");
    }
}

physical_limit_cases! {
    physical_limit_32_bits_is_4_gib: 32, 1 << 32;
    physical_limit_36_bits_is_64_gib: 36, 1 << 36;
    physical_limit_40_bits_is_1_tib: 40, 1 << 40;
    physical_limit_48_bits_is_256_tib: 48, 1 << 48;
    physical_limit_52_bits_is_4_pib: 52, 1 << 52;
}

#[test]
fn physical_limit_matches_shift_for_every_valid_width() {
    for bits in 32..=52 {
        assert_eq!(valid_features(bits).physical_limit(), 1u64 << bits);
    }
}

#[test]
fn physical_limit_is_strictly_monotonic() {
    for bits in 32..52 {
        assert!(valid_features(bits).physical_limit() < valid_features(bits + 1).physical_limit());
    }
}

#[test]
fn physical_limit_does_not_depend_on_feature_masks() {
    let masked = valid_features(48);
    let extra = features(u32::MAX, u32::MAX, 48);
    assert_eq!(masked.physical_limit(), extra.physical_limit());
}

const MODERN_STANDARD: u32 = STANDARD_REQUIRED | (1 << 4) | (1 << 9) | (1 << 19) | (1 << 28);
const MODERN_EXTENDED: u32 = EXTENDED_REQUIRED | (1 << 11) | (1 << 26) | (1 << 27);

representative_feature_cases! {
    feature_table_modern_x86_64: MODERN_STANDARD, MODERN_EXTENDED, 48 => Ok(());
    feature_table_fallback_36_bit: STANDARD_REQUIRED, EXTENDED_REQUIRED, 36 => Ok(());
    feature_table_maximal_52_bit: u32::MAX, u32::MAX, 52 => Ok(());
    feature_table_legacy_without_nx: STANDARD_REQUIRED, 1 << 20, 36 => Err(EXTENDED_ERROR);
    feature_table_nx_without_long_mode: STANDARD_REQUIRED, 1 << 29, 36 => Err(EXTENDED_ERROR);
    feature_table_long_mode_without_pae: STANDARD_REQUIRED & !(1 << 6), EXTENDED_REQUIRED, 36 => Err(STANDARD_ERROR);
    feature_table_old_31_bit_cpu: MODERN_STANDARD, MODERN_EXTENDED, 31 => Err(WIDTH_ERROR);
    feature_table_future_53_bit_cpu: MODERN_STANDARD, MODERN_EXTENDED, 53 => Err(WIDTH_ERROR);
}

#[test]
fn representative_feature_table_has_expected_valid_count() {
    let table = [
        features(MODERN_STANDARD, MODERN_EXTENDED, 48),
        features(STANDARD_REQUIRED, EXTENDED_REQUIRED, 36),
        features(u32::MAX, u32::MAX, 52),
        features(STANDARD_REQUIRED, 1 << 20, 36),
        features(STANDARD_REQUIRED, 1 << 29, 36),
        features(STANDARD_REQUIRED & !(1 << 6), EXTENDED_REQUIRED, 36),
    ];
    assert_eq!(table.iter().filter(|cpu| cpu.validate().is_ok()).count(), 3);
}

#[test]
fn paging_mode_accepts_four_level_long_mode() {
    let (cr0, cr4, efer) = valid_paging();
    assert_eq!(validate_paging_mode(cr0, cr4, efer), Ok(()));
}

paging_rejection_cases! {
    paging_mode_requires_cr0_pe: CR0_PG, CR4_PAE, EFER_LME => PAGING_ERROR;
    paging_mode_requires_cr0_pg: CR0_PE, CR4_PAE, EFER_LME => PAGING_ERROR;
    paging_mode_requires_cr0_pe_and_pg: 0, CR4_PAE, EFER_LME => PAGING_ERROR;
    paging_mode_requires_cr4_pae: CR0_PE | CR0_PG, 0, EFER_LME => PAGING_ERROR;
    paging_mode_requires_efer_lme: CR0_PE | CR0_PG, CR4_PAE, 0 => PAGING_ERROR;
    paging_mode_rejects_missing_multiple_requirements: 0, 0, 0 => PAGING_ERROR;
    paging_mode_rejects_la57: CR0_PE | CR0_PG, CR4_PAE | CR4_LA57, EFER_LME => HANDOFF_ERROR;
    paging_mode_rejects_cet: CR0_PE | CR0_PG, CR4_PAE | CR4_CET, EFER_LME => HANDOFF_ERROR;
    paging_mode_rejects_la57_and_cet: CR0_PE | CR0_PG, CR4_PAE | CR4_LA57 | CR4_CET, EFER_LME => HANDOFF_ERROR;
    paging_mode_required_error_precedes_la57: CR0_PE, CR4_PAE | CR4_LA57, EFER_LME => PAGING_ERROR;
    paging_mode_required_error_precedes_cet: CR0_PE | CR0_PG, CR4_LA57, EFER_LME => PAGING_ERROR;
}

#[test]
fn paging_mode_ignores_unrelated_cr0_bits() {
    let (cr0, cr4, efer) = valid_paging();
    assert_eq!(
        validate_paging_mode(cr0 | (1 << 16) | (1 << 63), cr4, efer),
        Ok(())
    );
}

#[test]
fn paging_mode_ignores_unrelated_cr4_bits() {
    let (cr0, cr4, efer) = valid_paging();
    let extra = (1 << 7) | (1 << 9) | (1 << 10) | (1 << 18) | (1 << 20) | (1 << 21);
    assert_eq!(validate_paging_mode(cr0, cr4 | extra, efer), Ok(()));
}

#[test]
fn paging_mode_ignores_unrelated_efer_bits() {
    let (cr0, cr4, efer) = valid_paging();
    assert_eq!(
        validate_paging_mode(cr0, cr4, efer | (1 << 0) | (1 << 8) | (1 << 11)),
        Ok(())
    );
}

#[test]
fn paging_mode_accepts_all_non_rejected_cr4_bits() {
    let (cr0, _, efer) = valid_paging();
    let cr4 = u64::MAX & !(CR4_LA57 | CR4_CET);
    assert_eq!(validate_paging_mode(cr0, cr4, efer), Ok(()));
}

#[test]
fn paging_mode_does_not_require_efer_nx_or_lma() {
    let (cr0, cr4, _) = valid_paging();
    assert_eq!(validate_paging_mode(cr0, cr4, EFER_LME), Ok(()));
}

#[test]
fn paging_mode_checks_all_required_bit_combinations() {
    for cr0 in [0, CR0_PE, CR0_PG, CR0_PE | CR0_PG] {
        for cr4 in [0, CR4_PAE] {
            for efer in [0, EFER_LME] {
                let expected = cr0 == CR0_PE | CR0_PG && cr4 == CR4_PAE && efer == EFER_LME;
                assert_eq!(
                    validate_paging_mode(cr0, cr4, efer).is_ok(),
                    expected,
                    "cr0={cr0:#x} cr4={cr4:#x} efer={efer:#x}"
                );
            }
        }
    }
}

#[test]
fn paging_mode_checks_la57_and_cet_combinations() {
    let (cr0, cr4, efer) = valid_paging();
    for flags in [0, CR4_LA57, CR4_CET, CR4_LA57 | CR4_CET] {
        let expected = if flags == 0 {
            Ok(())
        } else {
            Err(HANDOFF_ERROR)
        };
        assert_eq!(validate_paging_mode(cr0, cr4 | flags, efer), expected);
    }
}

#[test]
fn paging_mode_cr0_accepts_maximum_value() {
    let (_, cr4, efer) = valid_paging();
    assert_eq!(validate_paging_mode(u64::MAX, cr4, efer), Ok(()));
}

#[test]
fn paging_mode_efer_accepts_maximum_value() {
    let (cr0, cr4, _) = valid_paging();
    assert_eq!(validate_paging_mode(cr0, cr4, u64::MAX), Ok(()));
}

#[test]
fn pat_accepts_minimal_wb_and_uc_entries() {
    assert_eq!(validate_pat(6), Ok(()));
}

#[test]
fn pat_accepts_representative_firmware_table() {
    assert_eq!(validate_pat(0x0706_0504_0002_0106), Ok(()));
}

#[test]
fn pat_ignores_entries_one_two_four_five_six_and_seven() {
    for entry in [1u32, 2, 4, 5, 6, 7] {
        for value in [0u8, 1, 6, 0xFF] {
            let pat = 6 | (u64::from(value) << (entry * 8));
            assert_eq!(validate_pat(pat), Ok(()), "entry {entry}, value {value}");
        }
    }
}

#[test]
fn pat_accepts_all_other_bits_set() {
    assert_eq!(validate_pat(0xFFFF_FFFF_00FF_FF06), Ok(()));
}

#[test]
fn pat_checks_only_low_byte_for_entry_zero() {
    assert_eq!(validate_pat(0xFFFF_FFFF_00FF_FF06), Ok(()));
}

#[test]
fn pat_checks_only_byte_three_for_uc_entry() {
    assert_eq!(validate_pat(0xFFFF_FFFF_00FF_FF06), Ok(()));
}

pat_entry0_rejections! {
    pat_rejects_entry_zero_uc: 0x04;
    pat_rejects_entry_zero_zero: 0x00;
    pat_rejects_entry_zero_one: 0x01;
    pat_rejects_entry_zero_five: 0x05;
    pat_rejects_entry_zero_seven: 0x07;
    pat_rejects_entry_zero_max: 0xFF;
}

pat_entry3_rejections! {
    pat_rejects_entry_three_one: 1;
    pat_rejects_entry_three_two: 2;
    pat_rejects_entry_three_wb: 6;
    pat_rejects_entry_three_max: 0xFF;
}

#[test]
fn pat_rejects_both_incorrect_required_entries() {
    assert_eq!(validate_pat(0x0000_0000_0100_0004), Err(PAT_ERROR));
}

#[test]
fn pat_entry_zero_accepts_only_wb_across_all_byte_values() {
    for entry in 0u16..=255 {
        let expected = if entry == 6 { Ok(()) } else { Err(PAT_ERROR) };
        assert_eq!(validate_pat(u64::from(entry)), expected, "entry0={entry}");
    }
}

#[test]
fn pat_entry_three_accepts_only_uc_across_all_byte_values() {
    for entry in 0u16..=255 {
        let pat = 6 | (u64::from(entry) << 24);
        let expected = if entry == 0 { Ok(()) } else { Err(PAT_ERROR) };
        assert_eq!(validate_pat(pat), expected, "entry3={entry}");
    }
}

#[test]
fn pat_entry_three_is_shifted_by_24_bits() {
    assert_eq!(validate_pat(6 | (1 << 24)), Err(PAT_ERROR));
    assert_eq!(validate_pat(6 | (1 << 16)), Ok(()));
}

#[test]
fn pat_ignores_reserved_high_bits() {
    assert_eq!(validate_pat(0xAAAA_AAAA_0000_0006), Ok(()));
}

#[test]
fn pat_rejects_entry_zero_even_when_entry_three_is_uc() {
    assert_eq!(validate_pat(0xFFFF_FF00_0000_0004), Err(PAT_ERROR));
}

#[test]
fn pat_rejects_entry_three_even_when_entry_zero_is_wb() {
    assert_eq!(validate_pat(0x0000_0000_0100_0006), Err(PAT_ERROR));
}
