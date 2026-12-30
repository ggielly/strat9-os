/*
 * This file is part of strat9-os.
 *
 * strat9-os is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * strat9-os is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! L2: guest MSR shadow model, interception policy and validation.

extern crate alloc;

#[path = "../../kernel/src/s9vm/msr.rs"]
mod msr;

use msr::{
    msr_intercept_list, MsrError, MsrModel, MsrStateSnapshot, MsrSwitchEntry, MsrWrite,
    SyscallTargets, EFER_LMA, EFER_LME, EFER_NXE, EFER_SCE, ENTRY_MSR_LOAD_OFFSET,
    EXIT_MSR_LOAD_OFFSET, EXIT_MSR_STORE_OFFSET, IA32_APIC_BASE, IA32_BIOS_SIGN_ID,
    IA32_CSTAR, IA32_EFER, IA32_FEATURE_CONTROL, IA32_FS_BASE, IA32_GS_BASE,
    IA32_KERNEL_GS_BASE, IA32_LSTAR, IA32_MCG_CAP, IA32_MCG_STATUS, IA32_MISC_ENABLE,
    IA32_MTRR_CAP, IA32_MTRR_DEF_TYPE, IA32_PAT, IA32_PLATFORM_ID, IA32_SFMASK, IA32_STAR,
    IA32_SYSENTER_CS, IA32_SYSENTER_EIP, IA32_SYSENTER_ESP, IA32_TSC, IA32_TSC_ADJUST,
    IA32_TSC_AUX, MSR_SWITCH_BYTES, SWITCHED_MSRS, SWITCHED_MSR_COUNT,
};

const PAT_RESET: u64 = 0x0007_0406_0007_0406;
const KERNEL_STAR: u64 = (0x1B << 48) | (0x08 << 32);
const CANONICAL_HIGH: u64 = 0xFFFF_8000_0000_0000;
const NON_CANONICAL: u64 = 0x0000_8000_0000_0000;

fn model_with_efer(efer: u64, pat: u64) -> MsrModel {
    let mut model = MsrModel::new();
    model.set_efer(efer);
    model.set_pat(pat);
    model
}

#[test]
fn reset_state_has_architectural_values() {
    let model = MsrModel::new();
    assert_eq!(model.efer(), 0);
    assert_eq!(model.read(IA32_EFER), Ok(0));
    assert_eq!(model.pat(), PAT_RESET);
    assert_eq!(model.read(IA32_PAT), Ok(PAT_RESET));
    assert_eq!(model.read(IA32_STAR), Ok(0));
    assert_eq!(model.read(IA32_LSTAR), Ok(0));
    assert_eq!(model.read(IA32_CSTAR), Ok(0));
    assert_eq!(model.read(IA32_SFMASK), Ok(0));
    assert_eq!(model.read(IA32_FS_BASE), Ok(0));
    assert_eq!(model.read(IA32_GS_BASE), Ok(0));
    assert_eq!(model.read(IA32_KERNEL_GS_BASE), Ok(0));
    assert_eq!(model.read(IA32_TSC_AUX), Ok(0));
    assert_eq!(model.read(IA32_MISC_ENABLE), Ok(0));
    assert_eq!(model.read(IA32_APIC_BASE), Ok(0x0000_0000_FEE0_0900));
}

#[test]
fn efer_round_trip_and_lma_read_only() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_EFER, EFER_SCE | EFER_LME | EFER_NXE),
        Ok(MsrWrite::Efer)
    );
    assert_eq!(model.efer(), EFER_SCE | EFER_LME | EFER_NXE);
    // The model reads back exactly what it shadows.
    assert_eq!(model.read(IA32_EFER), Ok(EFER_SCE | EFER_LME | EFER_NXE));
    // Attempting to write LMA does not change the stored LMA (currently 0).
    assert_eq!(model.write(IA32_EFER, EFER_LMA), Ok(MsrWrite::Efer));
    assert_eq!(model.read(IA32_EFER), Ok(0));
}

#[test]
fn seeded_efer_preserves_lma() {
    let mut model = model_with_efer(EFER_SCE | EFER_LME | EFER_LMA, PAT_RESET);
    assert_eq!(model.read(IA32_EFER), Ok(EFER_SCE | EFER_LME | EFER_LMA));
    // A guest write cannot change the processor-owned LMA bit.
    assert_eq!(model.write(IA32_EFER, EFER_LME), Ok(MsrWrite::Efer));
    assert_eq!(model.read(IA32_EFER), Ok(EFER_LME | EFER_LMA));
    // Clearing LME while LMA is set is an architectural #GP and leaves the
    // shadow untouched.
    assert_eq!(
        model.write(IA32_EFER, 0),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(model.read(IA32_EFER), Ok(EFER_LME | EFER_LMA));
}

#[test]
fn efer_reserved_bits_fault() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_EFER, 1 << 12), // SVME is not modelled
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(model.read(IA32_EFER), Ok(0));
    assert_eq!(
        model.write(IA32_EFER, u64::MAX),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn pat_validates_memory_types() {
    let mut model = MsrModel::new();
    assert_eq!(model.write(IA32_PAT, PAT_RESET), Ok(MsrWrite::Pat));
    // Memory type 2 is reserved in every PAT entry.
    let invalid = (PAT_RESET & !0xFF) | 0x2;
    assert_eq!(
        model.write(IA32_PAT, invalid),
        Err(MsrError::GeneralProtection)
    );
    // Reserved type in the highest entry.
    let invalid_high = PAT_RESET | (0x3 << 56);
    assert_eq!(
        model.write(IA32_PAT, invalid_high),
        Err(MsrError::GeneralProtection)
    );
    // Bits 7:3 of every byte are reserved, not only bit 3.
    for bit in 3..=7 {
        let reserved = PAT_RESET | (1u64 << bit);
        assert_eq!(
            model.write(IA32_PAT, reserved),
            Err(MsrError::GeneralProtection),
            "reserved PAT bit {} was accepted",
            bit
        );
    }
    assert_eq!(model.pat(), PAT_RESET);
}

#[test]
fn star_round_trip_and_reserved_low_bits() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_STAR, KERNEL_STAR),
        Ok(MsrWrite::SyscallTargets)
    );
    assert_eq!(model.read(IA32_STAR), Ok(KERNEL_STAR));
    assert_eq!(
        model.write(IA32_STAR, KERNEL_STAR | 1),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn lstar_and_cstar_require_canonical_addresses() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_LSTAR, CANONICAL_HIGH),
        Ok(MsrWrite::SyscallTargets)
    );
    assert_eq!(model.read(IA32_LSTAR), Ok(CANONICAL_HIGH));
    assert_eq!(
        model.write(IA32_LSTAR, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(
        model.write(IA32_CSTAR, CANONICAL_HIGH),
        Ok(MsrWrite::SyscallTargets)
    );
    assert_eq!(
        model.write(IA32_CSTAR, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn sfmask_is_32_bit() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_SFMASK, 0x0000_0000_0000_3F00),
        Ok(MsrWrite::SyscallTargets)
    );
    assert_eq!(model.read(IA32_SFMASK), Ok(0x3F00));
    assert_eq!(
        model.write(IA32_SFMASK, 1 << 32),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn segment_bases_require_canonical_values() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_FS_BASE, CANONICAL_HIGH + 0x100),
        Ok(MsrWrite::SegmentBase)
    );
    assert_eq!(model.read(IA32_FS_BASE), Ok(CANONICAL_HIGH + 0x100));
    assert_eq!(
        model.write(IA32_GS_BASE, CANONICAL_HIGH + 0x200),
        Ok(MsrWrite::SegmentBase)
    );
    assert_eq!(model.gs_base(), CANONICAL_HIGH + 0x200);
    assert_eq!(
        model.write(IA32_KERNEL_GS_BASE, CANONICAL_HIGH + 0x300),
        Ok(MsrWrite::SegmentBase)
    );
    assert_eq!(model.read(IA32_KERNEL_GS_BASE), Ok(CANONICAL_HIGH + 0x300));
    assert_eq!(
        model.write(IA32_FS_BASE, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(
        model.write(IA32_GS_BASE, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(
        model.write(IA32_KERNEL_GS_BASE, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn tsc_aux_is_32_bit_and_settable() {
    let mut model = MsrModel::new();
    assert_eq!(model.write(IA32_TSC_AUX, 0xFFFF_FFFF), Ok(MsrWrite::TscAux));
    assert_eq!(model.tsc_aux(), 0xFFFF_FFFF);
    assert_eq!(
        model.write(IA32_TSC_AUX, 1 << 32),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(model.set_tsc_aux(7), Ok(()));
    assert_eq!(model.tsc_aux(), 7);
    assert_eq!(model.set_tsc_aux(1 << 32), Err(MsrError::GeneralProtection));
}

#[test]
fn misc_enable_shadow_is_ignored_for_host_state() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_MISC_ENABLE, u64::MAX),
        Ok(MsrWrite::Ignored)
    );
    assert_eq!(model.misc_enable(), 0xFFFF_FFFF);
    assert_eq!(model.read(IA32_MISC_ENABLE), Ok(0xFFFF_FFFF));
}

#[test]
fn sysenter_state_round_trip_and_validation() {
    let mut model = MsrModel::new();
    assert_eq!(model.write(IA32_SYSENTER_CS, 0x8), Ok(MsrWrite::State));
    assert_eq!(
        model.write(IA32_SYSENTER_ESP, 0xFFFF_8000_0000_1000),
        Ok(MsrWrite::State)
    );
    assert_eq!(
        model.write(IA32_SYSENTER_EIP, 0xFFFF_8000_0000_2000),
        Ok(MsrWrite::State)
    );
    assert_eq!(model.read(IA32_SYSENTER_CS), Ok(0x8));
    assert_eq!(model.read(IA32_SYSENTER_ESP), Ok(0xFFFF_8000_0000_1000));
    assert_eq!(model.read(IA32_SYSENTER_EIP), Ok(0xFFFF_8000_0000_2000));
    assert_eq!(
        model.write(IA32_SYSENTER_CS, 1 << 32),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(
        model.write(IA32_SYSENTER_EIP, NON_CANONICAL),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn apic_base_is_validated_and_shadowed() {
    let mut model = MsrModel::new();
    let value = 0x0000_0000_FEE0_0900;
    assert_eq!(model.write(IA32_APIC_BASE, value), Ok(MsrWrite::State));
    assert_eq!(model.apic_base(), value);
    assert_eq!(model.read(IA32_APIC_BASE), Ok(value));
    // Bit 0 is reserved in IA32_APIC_BASE.
    assert_eq!(
        model.write(IA32_APIC_BASE, value | 1),
        Err(MsrError::GeneralProtection)
    );
}

#[test]
fn unknown_msr_is_rejected() {
    let mut model = MsrModel::new();
    for msr in [0x0, 0x11, 0x18, 0x3C, 0x40, 0x100, 0x1FF, 0x210, 0x257, 0x25A, 0x267, 0x270, 0x300, 0xDEAD, 0xC000_0085] {
        assert_eq!(model.read(msr), Err(MsrError::Unknown), "read {msr:#x}");
        assert_eq!(model.write(msr, 0), Err(MsrError::Unknown), "write {msr:#x}");
    }
}

#[test]
fn mtrr_storage_round_trips_with_bounds() {
    let mut model = MsrModel::new();
    assert_eq!(model.read(IA32_MTRR_CAP), Ok(0x508));
    assert_eq!(model.read(IA32_MTRR_DEF_TYPE), Ok(0));
    for msr in (0x200..=0x20F).chain([0x250, 0x258, 0x259]).chain(0x268..=0x26F) {
        assert_eq!(model.read(msr), Ok(0), "reset {msr:#x}");
    }
    let mut expected = alloc::vec::Vec::new();
    for (index, msr) in (0x200..=0x20F)
        .chain([0x250, 0x258, 0x259])
        .chain(0x268..=0x26F)
        .enumerate()
    {
        let value = 0x8000_0000_0000_0000 | ((index as u64) << 8) | 0x06;
        assert_eq!(model.write(msr, value), Ok(MsrWrite::State), "write {msr:#x}");
        expected.push((msr, value));
    }
    for (msr, value) in expected {
        assert_eq!(model.read(msr), Ok(value), "read {msr:#x}");
    }
    assert_eq!(model.write(IA32_MTRR_CAP, u64::MAX), Ok(MsrWrite::State));
    assert_eq!(model.read(IA32_MTRR_CAP), Ok(u64::MAX));
    assert_eq!(model.write(IA32_MTRR_DEF_TYPE, 0xFFFF_FFFF_FFFF_F806), Ok(MsrWrite::State));
    assert_eq!(model.read(IA32_MTRR_DEF_TYPE), Ok(0xFFFF_FFFF_FFFF_F806));
    // Neighbouring MSRs are not aliased.
    for msr in [0x210, 0x257, 0x25A, 0x267, 0x270] {
        assert_eq!(model.read(msr), Err(MsrError::Unknown));
    }
}

#[test]
fn fixed_msrs_read_constants_and_reject_writes() {
    let mut model = MsrModel::new();
    assert_eq!(model.read(IA32_PLATFORM_ID), Ok(0));
    assert_eq!(model.read(IA32_FEATURE_CONTROL), Ok(1));
    assert_eq!(model.read(IA32_BIOS_SIGN_ID), Ok(0));
    assert_eq!(model.read(IA32_MCG_CAP), Ok(0));
    assert_eq!(model.read(IA32_MCG_STATUS), Ok(0));
    for msr in [
        IA32_PLATFORM_ID,
        IA32_FEATURE_CONTROL,
        IA32_BIOS_SIGN_ID,
        IA32_MCG_CAP,
        IA32_MCG_STATUS,
    ] {
        let before = model.read(msr);
        assert_eq!(
            model.write(msr, u64::MAX),
            Err(MsrError::GeneralProtection),
            "write {msr:#x}"
        );
        assert_eq!(model.read(msr), before);
    }
}

#[test]
fn tsc_offset_and_tsc_adjust_behaviour() {
    let mut model = MsrModel::new();
    assert_eq!(model.tsc_offset(), 0);
    assert_eq!(model.read(IA32_TSC), Ok(0));
    assert_eq!(model.read(IA32_TSC_ADJUST), Ok(0));
    model.set_tsc_offset(0x1234_5678);
    assert_eq!(model.tsc_offset(), 0x1234_5678);
    assert_eq!(model.read(IA32_TSC), Ok(0x1234_5678));
    assert_eq!(model.read(IA32_TSC_ADJUST), Ok(0));
    assert_eq!(
        model.write(IA32_TSC_ADJUST, 0xFFFF_FFFF_FFFF_FF00),
        Ok(MsrWrite::State)
    );
    assert_eq!(model.read(IA32_TSC_ADJUST), Ok(0xFFFF_FFFF_FFFF_FF00));
    assert_eq!(model.read(IA32_TSC), Ok(0xFFFF_FFFF_FFFF_FF00));
    assert_eq!(model.tsc_offset(), 0xFFFF_FFFF_FFFF_FF00);
    model.set_tsc_offset(42);
    assert_eq!(model.read(IA32_TSC), Ok(42));
    assert_eq!(model.read(IA32_TSC_ADJUST), Ok(0xFFFF_FFFF_FFFF_FF00));
    assert_eq!(model.write(IA32_TSC_ADJUST, 0), Ok(MsrWrite::State));
    assert_eq!(model.read(IA32_TSC_ADJUST), Ok(0));
    assert_eq!(model.read(IA32_TSC), Ok(0));
    // Absolute TSC writes are left to the vCPU layer with the host TSC.
    assert_eq!(model.write(IA32_TSC, 123), Err(MsrError::GeneralProtection));
    assert_eq!(model.read(IA32_TSC), Ok(0));
}

#[test]
fn intercept_list_covers_security_critical_msrs() {
    let list = msr_intercept_list();
    for msr in [
        IA32_EFER,
        IA32_PAT,
        IA32_STAR,
        IA32_LSTAR,
        IA32_CSTAR,
        IA32_SFMASK,
        IA32_FS_BASE,
        IA32_GS_BASE,
        IA32_KERNEL_GS_BASE,
        IA32_TSC_AUX,
        IA32_MISC_ENABLE,
        IA32_SYSENTER_CS,
        IA32_SYSENTER_ESP,
        IA32_SYSENTER_EIP,
        IA32_APIC_BASE,
        IA32_TSC,
        IA32_TSC_ADJUST,
        IA32_PLATFORM_ID,
        IA32_FEATURE_CONTROL,
        IA32_BIOS_SIGN_ID,
        IA32_MCG_CAP,
        IA32_MCG_STATUS,
        IA32_MTRR_CAP,
        IA32_MTRR_DEF_TYPE,
        0x250,
        0x258,
        0x259,
    ] {
        assert!(list.contains(&msr), "missing MSR {msr:#x}");
    }
    for msr in (0x200..=0x20F).chain(0x268..=0x26F) {
        assert!(list.contains(&msr), "missing MSR {msr:#x}");
    }
    // Unmodelled MSRs are not part of the model.
    assert!(!list.contains(&0x79));
    // No duplicate entries.
    for (index, msr) in list.iter().enumerate() {
        assert!(!list[..index].contains(msr));
    }
}

#[test]
fn model_is_deterministic() {
    let mut first = MsrModel::new();
    let mut second = MsrModel::new();
    for model in [&mut first, &mut second] {
        assert_eq!(
            model.write(IA32_EFER, EFER_SCE | EFER_LME),
            Ok(MsrWrite::Efer)
        );
        assert_eq!(
            model.write(IA32_STAR, KERNEL_STAR),
            Ok(MsrWrite::SyscallTargets)
        );
        assert_eq!(
            model.write(IA32_FS_BASE, CANONICAL_HIGH + 0x40),
            Ok(MsrWrite::SegmentBase)
        );
    }
    assert_eq!(first, second);
    assert_eq!(first.syscall_targets(), second.syscall_targets());
    for _ in 0..4 {
        assert_eq!(first.read(IA32_EFER), second.read(IA32_EFER));
    }
}

#[test]
fn seeded_state_and_accessors_agree() {
    let mut model = model_with_efer(EFER_SCE | EFER_LME, 0x0007_0406_0007_0406);
    assert_eq!(model.efer(), EFER_SCE | EFER_LME);
    assert_eq!(model.read(IA32_EFER), Ok(EFER_SCE | EFER_LME));
    assert_eq!(model.pat(), PAT_RESET);
    assert_eq!(
        model.write(IA32_STAR, KERNEL_STAR),
        Ok(MsrWrite::SyscallTargets)
    );
    assert_eq!(
        model.syscall_targets(),
        SyscallTargets {
            star: KERNEL_STAR,
            ..SyscallTargets::default()
        }
    );
}

#[test]
fn adversarial_values_never_panic() {
    let values = [
        0,
        1,
        u64::MAX,
        0x0000_8000_0000_0000,
        0xFFFF_8000_0000_0000,
        0x0007_0406_0007_0406,
        0xFFFF_FFFF_FFFF_FFFF,
    ];
    for msr in msr_intercept_list() {
        for value in values {
            let mut model = MsrModel::new();
            let _ = model.write(*msr, value);
            let _ = model.read(*msr);
        }
    }
}

#[test]
fn failed_write_does_not_change_shadow() {
    let mut model = MsrModel::new();
    assert_eq!(
        model.write(IA32_EFER, EFER_SCE | EFER_LME),
        Ok(MsrWrite::Efer)
    );
    assert_eq!(
        model.write(IA32_EFER, u64::MAX),
        Err(MsrError::GeneralProtection)
    );
    assert_eq!(model.read(IA32_EFER), Ok(EFER_SCE | EFER_LME));
    assert_eq!(model.write(IA32_PAT, 0x2), Err(MsrError::GeneralProtection));
    assert_eq!(model.read(IA32_PAT), Ok(PAT_RESET));
}

#[test]
fn syscall_targets_default_is_zero() {
    assert_eq!(SyscallTargets::default().star, 0);
    assert_eq!(SyscallTargets::default().lstar, 0);
    assert_eq!(SyscallTargets::default().cstar, 0);
    assert_eq!(SyscallTargets::default().sfmask, 0);
}

#[test]
fn vmcs_msr_switch_lists_cover_the_complete_syscall_set() {
    assert_eq!(
        SWITCHED_MSRS,
        [
            IA32_STAR,
            IA32_LSTAR,
            IA32_CSTAR,
            IA32_SFMASK,
            IA32_KERNEL_GS_BASE,
            IA32_TSC_AUX,
        ]
    );
    assert_eq!(SWITCHED_MSR_COUNT, 6);
    assert_eq!(ENTRY_MSR_LOAD_OFFSET, 0);
    assert_eq!(EXIT_MSR_STORE_OFFSET, 6 * 16);
    assert_eq!(EXIT_MSR_LOAD_OFFSET, 12 * 16);
    assert_eq!(MSR_SWITCH_BYTES, 18 * 16);
    assert_eq!(core::mem::size_of::<MsrSwitchEntry>(), 16);
    assert_eq!(core::mem::offset_of!(MsrSwitchEntry, value), 8);
    let entry = MsrSwitchEntry::new(IA32_TSC_AUX, 0x1234);
    assert_eq!(entry.msr, IA32_TSC_AUX);
    assert_eq!(entry.reserved, 0);
    assert_eq!(entry.value, 0x1234);
}

#[test]
fn switched_shadow_values_round_trip_in_hardware_order() {
    let mut model = MsrModel::new();
    let targets = SyscallTargets {
        star: KERNEL_STAR,
        lstar: CANONICAL_HIGH + 0x100,
        cstar: CANONICAL_HIGH + 0x200,
        sfmask: 0x3F00,
    };
    model.write(IA32_STAR, targets.star).unwrap();
    model.write(IA32_LSTAR, targets.lstar).unwrap();
    model.write(IA32_CSTAR, targets.cstar).unwrap();
    model.write(IA32_SFMASK, targets.sfmask).unwrap();
    model
        .write(IA32_KERNEL_GS_BASE, CANONICAL_HIGH + 0x300)
        .unwrap();
    model.write(IA32_TSC_AUX, 0x1234).unwrap();
    let values = [
        targets.star,
        targets.lstar,
        targets.cstar,
        targets.sfmask,
        CANONICAL_HIGH + 0x300,
        0x1234,
    ];
    assert_eq!(model.switched_msr_values(), values);

    let replacement = [1, 2, 3, 4, 5, 6];
    model.set_switched_msrs(replacement);
    assert_eq!(model.switched_msr_values(), replacement);
}

#[test]
fn unknown_msr_log_is_limited_to_one_per_msr() {
    let msr = 0x1F00;
    assert!(msr::first_unknown_access(msr));
    assert!(!msr::first_unknown_access(msr));
    assert!(msr::first_unknown_access(0xC000_1F00));
    assert!(!msr::first_unknown_access(0xC000_1F00));
}

fn snapshot_round_trips_every_msr_field() {
    let snapshot = MsrStateSnapshot {
        efer: EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE,
        pat: PAT_RESET,
        star: KERNEL_STAR,
        lstar: CANONICAL_HIGH + 0x1111,
        cstar: CANONICAL_HIGH + 0x2222,
        sfmask: 0x3F3F_D00,
        fs_base: 0x0000_7FFF_ABCD_1000,
        gs_base: CANONICAL_HIGH + 0x3333,
        kernel_gs_base: CANONICAL_HIGH + 0x4444,
        tsc_aux: 0x1234_5678,
        misc_enable: 0x40,
        sysenter_cs: 0x23,
        sysenter_esp: 0x0000_7FFF_ABCD_2000,
        sysenter_eip: CANONICAL_HIGH + 0x5555,
        apic_base: 0x0000_0000_FEE0_0D00,
    };
    let mut model = MsrModel::new();
    assert_eq!(model.restore(&snapshot), Ok(()));
    assert_eq!(model.snapshot(), snapshot);
    assert_eq!(model.read(IA32_EFER), Ok(snapshot.efer));
    assert_eq!(model.read(IA32_PAT), Ok(snapshot.pat));
    assert_eq!(model.read(IA32_STAR), Ok(snapshot.star));
    assert_eq!(model.read(IA32_LSTAR), Ok(snapshot.lstar));
    assert_eq!(model.read(IA32_CSTAR), Ok(snapshot.cstar));
    assert_eq!(model.read(IA32_SFMASK), Ok(snapshot.sfmask));
    assert_eq!(model.read(IA32_FS_BASE), Ok(snapshot.fs_base));
    assert_eq!(model.read(IA32_GS_BASE), Ok(snapshot.gs_base));
    assert_eq!(model.read(IA32_KERNEL_GS_BASE), Ok(snapshot.kernel_gs_base));
    assert_eq!(model.read(IA32_TSC_AUX), Ok(snapshot.tsc_aux));
    assert_eq!(model.read(IA32_MISC_ENABLE), Ok(snapshot.misc_enable));
    assert_eq!(model.read(IA32_SYSENTER_CS), Ok(snapshot.sysenter_cs));
    assert_eq!(model.read(IA32_SYSENTER_ESP), Ok(snapshot.sysenter_esp));
    assert_eq!(model.read(IA32_SYSENTER_EIP), Ok(snapshot.sysenter_eip));
    assert_eq!(model.read(IA32_APIC_BASE), Ok(snapshot.apic_base));

    let rejected: [(u32, fn(&mut MsrStateSnapshot)); 16] = [
        (0, |s: &mut MsrStateSnapshot| s.efer = 1 << 12),
        (1, |s: &mut MsrStateSnapshot| s.efer = EFER_LMA),
        (
            2,
            |s: &mut MsrStateSnapshot| s.pat = (PAT_RESET & !0xFF) | 0x2,
        ),
        (3, |s: &mut MsrStateSnapshot| s.star |= 1),
        (4, |s: &mut MsrStateSnapshot| s.lstar = NON_CANONICAL),
        (5, |s: &mut MsrStateSnapshot| s.cstar = NON_CANONICAL),
        (6, |s: &mut MsrStateSnapshot| s.sfmask = 1 << 40),
        (7, |s: &mut MsrStateSnapshot| s.fs_base = NON_CANONICAL),
        (8, |s: &mut MsrStateSnapshot| s.gs_base = NON_CANONICAL),
        (9, |s: &mut MsrStateSnapshot| s.kernel_gs_base = NON_CANONICAL),
        (10, |s: &mut MsrStateSnapshot| s.tsc_aux = 1 << 40),
        (11, |s: &mut MsrStateSnapshot| s.misc_enable = 1 << 40),
        (12, |s: &mut MsrStateSnapshot| s.sysenter_cs = 1 << 40),
        (13, |s: &mut MsrStateSnapshot| s.sysenter_esp = NON_CANONICAL),
        (14, |s: &mut MsrStateSnapshot| s.sysenter_eip = NON_CANONICAL),
        (15, |s: &mut MsrStateSnapshot| s.apic_base |= 1 << 9),
    ];
    for (index, mutate) in rejected {
        let mut bad = snapshot;
        mutate(&mut bad);
        let before = model.snapshot();
        assert_eq!(
            model.restore(&bad),
            Err(MsrError::GeneralProtection),
            "case {index}"
        );
        assert_eq!(model.snapshot(), before);
    }
}
