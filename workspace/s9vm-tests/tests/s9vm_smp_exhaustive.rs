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

//! Exhaustive host tests for the pure s9vm SMP bring-up model.
//!
//! The suite sweeps the complete 8-bit APIC/vector domains and the Cartesian
//! product of the modelled ICR fields. Controller tests exercise construction,
//! destination expansion, MADT validation, fixed-capacity queues, saturating
//! time arithmetic, and deterministic INIT/SIPI state-machine timelines without
//! sleeping or touching hardware.

#[path = "../../kernel/src/s9vm/smp.rs"]
mod smp;

use smp::{
    sipi_vector_address, sipi_vector_valid, us_to_ticks, valid_apic_id, DeliveryMode,
    DestinationMode, Effects, Events, Icr, IpiEffect, IpiKind, LogicalMode, Shorthand,
    SmpController, SmpError, SmpEvent, SmpEventKind, TriggerMode, VCpuState, BSP_LAPIC_ID,
    DEFAULT_TSC_HZ, INIT_DEASSERT_DELAY_US, MAX_EFFECTS, MAX_EVENTS, MAX_VCPUS,
    MODELLED_INIT_DEASSERT_DELAY_US, MODELLED_SIPI_MAX_RETRIES, MODELLED_SIPI_RETRY_DELAY_US,
    SIPI_MAX_ADDRESS, SIPI_MAX_RETRIES, SIPI_RETRY_DELAY_US, SIPI_VECTOR_STEP, STARTUP_DELAY_TICKS,
};

/// One TSC tick per microsecond makes all modelled delays directly comparable.
const TSC_HZ: u64 = 1_000_000;

fn controller() -> SmpController {
    SmpController::with_lapic_ids(TSC_HZ, &[0, 1, 2, 3])
}

fn init_icr(apic_id: u8) -> (u32, u32) {
    ((5 << 8) | (1 << 14), (apic_id as u32) << 24)
}

fn startup_icr(apic_id: u8, vector: u8) -> (u32, u32) {
    ((6 << 8) | vector as u32, (apic_id as u32) << 24)
}

fn fixed_icr(apic_id: u8, vector: u8) -> (u32, u32) {
    (vector as u32, (apic_id as u32) << 24)
}

fn effect_targets(effects: &Effects) -> Vec<u8> {
    effects.iter().map(|effect| effect.target).collect()
}

fn event_targets(events: &Events) -> Vec<u8> {
    events.iter().map(|event| event.target).collect()
}

macro_rules! delivery_matrix_test {
    ($name:ident, $bits:expr, $mode:path) => {
        #[test]
        fn $name() {
            let vectors = [0u8, 1, 0x55, 0xFF];
            let destinations = [0u8, 1, 0x80, 0xFF];
            for vector in vectors {
                for destination in destinations {
                    for destination_bit in [0u32, 1 << 11] {
                        for shorthand_bits in 0u32..4 {
                            for trigger in [0u32, 1 << 15] {
                                for level in [0u32, 1 << 14] {
                                    for status in [0u32, 1 << 12] {
                                        let low = u32::from(vector)
                                            | (($bits as u32) << 8)
                                            | destination_bit
                                            | (shorthand_bits << 18)
                                            | trigger
                                            | level
                                            | status
                                            | (1 << 13)
                                            | (1 << 16)
                                            | (1 << 17)
                                            | (0b1010 << 20);
                                        let high = (u32::from(destination) << 24) | 0x00FF_FFFF;
                                        let icr = Icr::new(low, high);
                                        let expected_kind = match $mode {
                                            DeliveryMode::Fixed => IpiKind::Fixed { vector },
                                            DeliveryMode::LowestPriority => {
                                                IpiKind::LowestPriority { vector }
                                            }
                                            DeliveryMode::Smi => IpiKind::Smi,
                                            DeliveryMode::Reserved => IpiKind::Nmi,
                                            DeliveryMode::Nmi => IpiKind::Nmi,
                                            DeliveryMode::Init => IpiKind::Init {
                                                level_assert: level != 0,
                                            },
                                            DeliveryMode::Startup => IpiKind::Startup { vector },
                                            DeliveryMode::ExtInt => IpiKind::ExtInt,
                                        };
                                        let expected_result = if $mode == DeliveryMode::Reserved {
                                            Err(SmpError::ReservedDeliveryMode)
                                        } else {
                                            Ok(expected_kind)
                                        };
                                        let expected_shorthand = match shorthand_bits {
                                            0 => Shorthand::None,
                                            1 => Shorthand::SelfOnly,
                                            2 => Shorthand::AllIncludingSelf,
                                            _ => Shorthand::AllExcludingSelf,
                                        };
                                        assert_eq!(icr.vector(), vector);
                                        assert_eq!(icr.destination_field(), destination);
                                        assert_eq!(icr.delivery_mode(), $mode);
                                        assert_eq!(
                                            icr.destination_mode(),
                                            if destination_bit == 0 {
                                                DestinationMode::Physical
                                            } else {
                                                DestinationMode::Logical
                                            }
                                        );
                                        assert_eq!(icr.shorthand(), expected_shorthand);
                                        assert_eq!(
                                            icr.trigger_mode(),
                                            if trigger == 0 {
                                                TriggerMode::Edge
                                            } else {
                                                TriggerMode::Level
                                            }
                                        );
                                        assert_eq!(icr.level_assert(), level != 0);
                                        assert_eq!(icr.delivery_status_pending(), status != 0);
                                        assert_eq!(icr.kind(), expected_result);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
}

macro_rules! sipi_vector_range_test {
    ($name:ident, $first:expr, $last:expr) => {
        #[test]
        fn $name() {
            for raw_vector in $first..=$last {
                let vector = raw_vector as u8;
                assert!(sipi_vector_valid(vector));
                assert_eq!(sipi_vector_address(vector), u64::from(vector) * 0x1000);
                assert!(sipi_vector_address(vector) <= SIPI_MAX_ADDRESS);

                let mut controller = controller();
                let init = controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
                assert_eq!(init.len(), 1);
                assert_eq!(init.as_slice()[0].target, 1);
                assert_eq!(
                    init.as_slice()[0].kind,
                    IpiKind::Init { level_assert: true }
                );
                assert_eq!(init.as_slice()[0].deliver_at, 0);
                assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));

                let deassert = controller.advance(INIT_DEASSERT_DELAY_US);
                assert_eq!(deassert.len(), 1);
                assert_eq!(deassert.as_slice()[0].kind, SmpEventKind::InitDeassert);

                let startup = controller.send_ipi(
                    0,
                    startup_icr(1, vector).0,
                    startup_icr(1, vector).1,
                    INIT_DEASSERT_DELAY_US,
                );
                assert_eq!(startup.len(), 1);
                assert_eq!(startup.as_slice()[0].target, 1);
                assert_eq!(startup.as_slice()[0].kind, IpiKind::Startup { vector });
                assert_eq!(startup.as_slice()[0].deliver_at, INIT_DEASSERT_DELAY_US);
                assert_eq!(controller.state(1), Some(VCpuState::Starting));
                assert_eq!(controller.sipi_vector(1), Some(vector));

                let complete = controller.advance(INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
                assert_eq!(complete.len(), 1);
                assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
                assert_eq!(controller.state(1), Some(VCpuState::Running));
                assert!(controller.advance(u64::MAX).is_empty());
            }
        }
    };
}

delivery_matrix_test!(icr_matrix_fixed, 0, DeliveryMode::Fixed);
delivery_matrix_test!(icr_matrix_lowest_priority, 1, DeliveryMode::LowestPriority);
delivery_matrix_test!(icr_matrix_smi, 2, DeliveryMode::Smi);
delivery_matrix_test!(icr_matrix_reserved, 3, DeliveryMode::Reserved);
delivery_matrix_test!(icr_matrix_nmi, 4, DeliveryMode::Nmi);
delivery_matrix_test!(icr_matrix_init, 5, DeliveryMode::Init);
delivery_matrix_test!(icr_matrix_startup, 6, DeliveryMode::Startup);
delivery_matrix_test!(icr_matrix_extint, 7, DeliveryMode::ExtInt);

sipi_vector_range_test!(sipi_vectors_00_0f, 0x00, 0x0F);
sipi_vector_range_test!(sipi_vectors_10_1f, 0x10, 0x1F);
sipi_vector_range_test!(sipi_vectors_20_2f, 0x20, 0x2F);
sipi_vector_range_test!(sipi_vectors_30_3f, 0x30, 0x3F);
sipi_vector_range_test!(sipi_vectors_40_4f, 0x40, 0x4F);
sipi_vector_range_test!(sipi_vectors_50_5f, 0x50, 0x5F);
sipi_vector_range_test!(sipi_vectors_60_6f, 0x60, 0x6F);
sipi_vector_range_test!(sipi_vectors_70_7f, 0x70, 0x7F);
sipi_vector_range_test!(sipi_vectors_80_8f, 0x80, 0x8F);
sipi_vector_range_test!(sipi_vectors_90_9f, 0x90, 0x9F);
sipi_vector_range_test!(sipi_vectors_a0_af, 0xA0, 0xAF);
sipi_vector_range_test!(sipi_vectors_b0_bf, 0xB0, 0xBF);
sipi_vector_range_test!(sipi_vectors_c0_cf, 0xC0, 0xCF);
sipi_vector_range_test!(sipi_vectors_d0_df, 0xD0, 0xDF);
sipi_vector_range_test!(sipi_vectors_e0_ef, 0xE0, 0xEF);
sipi_vector_range_test!(sipi_vectors_f0_ff, 0xF0, 0xFF);

#[test]
fn valid_apic_id_accepts_zero() {
    assert!(valid_apic_id(0));
}

#[test]
fn valid_apic_id_accepts_one() {
    assert!(valid_apic_id(1));
}

#[test]
fn valid_apic_id_accepts_254() {
    assert!(valid_apic_id(254));
}

#[test]
fn valid_apic_id_accepts_255() {
    assert!(valid_apic_id(255));
}

#[test]
fn valid_apic_id_rejects_256() {
    assert!(!valid_apic_id(256));
}

#[test]
fn valid_apic_id_rejects_large_values() {
    for id in [257, 0x8000_0000, 0xFFFF_FFFE, u32::MAX] {
        assert!(!valid_apic_id(id), "id {id}");
    }
}

#[test]
fn valid_apic_id_exhaustive_through_first_invalid_value() {
    for id in 0..=256u32 {
        assert_eq!(valid_apic_id(id), id <= u8::MAX as u32, "id {id}");
    }
}

#[test]
fn all_sipi_vectors_are_valid_and_below_one_mib() {
    for vector in 0..=u8::MAX {
        assert!(sipi_vector_valid(vector), "vector {vector}");
        assert_eq!(
            sipi_vector_address(vector),
            u64::from(vector) * SIPI_VECTOR_STEP
        );
        assert!(sipi_vector_address(vector) < 1024 * 1024);
    }
    assert_eq!(sipi_vector_address(u8::MAX), 0x000F_F000);
}

#[test]
fn sipi_vector_constants_match_the_architectural_layout() {
    assert_eq!(SIPI_VECTOR_STEP, 0x1000);
    assert_eq!(SIPI_MAX_ADDRESS, 0x000F_FFFF);
}

#[test]
fn icr_new_preserves_raw_halves() {
    let icr = Icr::new(0xDEAD_BEEF, 0xCAFE_F00D);
    assert_eq!(icr.low, 0xDEAD_BEEF);
    assert_eq!(icr.high, 0xCAFE_F00D);
}

#[test]
fn icr_vector_is_preserved_by_vector_deliveries() {
    for vector in 0..=u8::MAX {
        let low = u32::from(vector) | 0xFFFF_FF00;
        assert_eq!(Icr::new(low, 0).vector(), vector);
        assert_eq!(
            Icr::new(u32::from(vector), 0).kind(),
            Ok(IpiKind::Fixed { vector })
        );
        assert_eq!(
            Icr::new((1 << 8) | u32::from(vector), 0).kind(),
            Ok(IpiKind::LowestPriority { vector })
        );
        assert_eq!(
            Icr::new((6 << 8) | u32::from(vector), 0).kind(),
            Ok(IpiKind::Startup { vector })
        );
    }
}

#[test]
fn icr_destination_masks_to_high_byte() {
    for destination in 0..=u8::MAX {
        let high = (u32::from(destination) << 24) | 0x00FF_FFFF;
        assert_eq!(Icr::new(0, high).destination_field(), destination);
    }
}

#[test]
fn icr_destination_mode_uses_bit_11() {
    let without = Icr::new(u32::MAX & !(1 << 11), 0);
    let with = Icr::new(without.low | (1 << 11), 0);
    assert_eq!(without.destination_mode(), DestinationMode::Physical);
    assert_eq!(with.destination_mode(), DestinationMode::Logical);
}

#[test]
fn icr_delivery_status_uses_bit_12_only() {
    let without = Icr::new(u32::MAX & !(1 << 12), 0);
    let with = Icr::new(without.low | (1 << 12), 0);
    assert!(!without.delivery_status_pending());
    assert!(with.delivery_status_pending());
}

#[test]
fn icr_level_assert_uses_bit_14_only() {
    let without = Icr::new(u32::MAX & !(1 << 14), 0);
    let with = Icr::new(without.low | (1 << 14), 0);
    assert!(!without.level_assert());
    assert!(with.level_assert());
}

#[test]
fn icr_trigger_mode_uses_bit_15_only() {
    let without = Icr::new(u32::MAX & !(1 << 15), 0);
    let with = Icr::new(without.low | (1 << 15), 0);
    assert_eq!(without.trigger_mode(), TriggerMode::Edge);
    assert_eq!(with.trigger_mode(), TriggerMode::Level);
}

#[test]
fn icr_shorthand_matrix_ignores_upper_bits() {
    let expected = [
        Shorthand::None,
        Shorthand::SelfOnly,
        Shorthand::AllIncludingSelf,
        Shorthand::AllExcludingSelf,
    ];
    for bits in 0u32..4 {
        for extra in [0u32, 0xFFFF_FFFC, 0xAAAA_AAA8, 0x5555_5554] {
            assert_eq!(Shorthand::from_bits(bits | extra), expected[bits as usize]);
            assert_eq!(
                Icr::new((bits | extra) << 18, 0).shorthand(),
                expected[bits as usize]
            );
        }
    }
}

#[test]
fn icr_init_kind_tracks_level_not_trigger() {
    for trigger in [0u32, 1 << 15] {
        for level in [0u32, 1 << 14] {
            let icr = Icr::new((5 << 8) | trigger | level, 0);
            assert_eq!(
                icr.kind(),
                Ok(IpiKind::Init {
                    level_assert: level != 0
                })
            );
        }
    }
}

#[test]
fn icr_non_vector_kinds_ignore_vector_field() {
    for vector in 0..=u8::MAX {
        assert_eq!(
            Icr::new((2 << 8) | u32::from(vector), 0).kind(),
            Ok(IpiKind::Smi)
        );
        assert_eq!(
            Icr::new((4 << 8) | u32::from(vector), 0).kind(),
            Ok(IpiKind::Nmi)
        );
        assert_eq!(
            Icr::new((7 << 8) | u32::from(vector), 0).kind(),
            Ok(IpiKind::ExtInt)
        );
    }
}

#[test]
fn icr_reserved_mode_returns_typed_error() {
    let icr = Icr::new((3 << 8) | 0xFF, 0xFF << 24);
    assert_eq!(icr.delivery_mode(), DeliveryMode::Reserved);
    assert_eq!(icr.kind(), Err(SmpError::ReservedDeliveryMode));
}

#[test]
fn icr_delivery_mode_masks_upper_bits() {
    let expected = [
        DeliveryMode::Fixed,
        DeliveryMode::LowestPriority,
        DeliveryMode::Smi,
        DeliveryMode::Reserved,
        DeliveryMode::Nmi,
        DeliveryMode::Init,
        DeliveryMode::Startup,
        DeliveryMode::ExtInt,
    ];
    for bits in 0u32..8 {
        for extra in [0u32, 0xFFFF_FFF8, 0xAAAA_AAA8, 0x5555_5550] {
            assert_eq!(
                DeliveryMode::from_bits(bits | extra),
                expected[bits as usize]
            );
        }
    }
}

#[test]
fn controller_new_has_only_running_bsp() {
    let controller = SmpController::new(TSC_HZ);
    assert_eq!(controller.vcpu_count(), 1);
    assert_eq!(controller.lapic_ids(), &[BSP_LAPIC_ID]);
    assert_eq!(controller.bsp_lapic_id(), BSP_LAPIC_ID);
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.count_in_state(VCpuState::Offline), 0);
    assert_eq!(controller.last_error(), None);
}

#[test]
fn controller_default_uses_default_tsc() {
    let controller = SmpController::default();
    assert_eq!(controller.tsc_hz(), DEFAULT_TSC_HZ);
    assert_eq!(controller.vcpu_count(), 1);
    assert!(controller.is_running(BSP_LAPIC_ID));
}

#[test]
fn controller_empty_id_list_stays_empty() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[]);
    assert_eq!(controller.vcpu_count(), 0);
    assert!(controller.lapic_ids().is_empty());
    assert_eq!(controller.bsp_lapic_id(), BSP_LAPIC_ID);
    assert_eq!(controller.state(0), None);
    assert_eq!(controller.count_in_state(VCpuState::Running), 0);
}

#[test]
fn constructor_deduplicates_lapic_ids() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 4, 4, 2, 0, 4]);
    assert_eq!(controller.lapic_ids(), &[0, 4, 2]);
    assert_eq!(controller.vcpu_count(), 3);
    assert_eq!(controller.state(4), Some(VCpuState::Offline));
    assert_eq!(controller.state(2), Some(VCpuState::Offline));
}

#[test]
fn constructor_truncates_at_capacity() {
    let ids: Vec<u8> = (0..=u8::MAX).collect();
    let controller = SmpController::with_lapic_ids(TSC_HZ, &ids);
    assert_eq!(controller.vcpu_count(), MAX_VCPUS);
    assert_eq!(
        controller.lapic_ids(),
        &(0..MAX_VCPUS as u8).collect::<Vec<_>>()
    );
    assert_eq!(controller.count_in_state(VCpuState::Running), 1);
    assert_eq!(controller.count_in_state(VCpuState::Offline), MAX_VCPUS - 1);
}

#[test]
fn constructor_first_nonzero_id_becomes_bsp() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[7, 3, 9]);
    assert_eq!(controller.bsp_lapic_id(), 7);
    assert_eq!(controller.state(7), Some(VCpuState::Running));
    assert_eq!(controller.state(3), Some(VCpuState::Offline));
    assert_eq!(controller.state(9), Some(VCpuState::Offline));
}

#[test]
fn constructor_prefers_zero_when_present_later() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[7, 0, 3]);
    assert_eq!(controller.bsp_lapic_id(), 0);
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.state(7), Some(VCpuState::Offline));
    assert_eq!(controller.count_in_state(VCpuState::Running), 1);
}

#[test]
fn adding_zero_bsp_marks_only_zero_running() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[]);
    assert!(controller.add_vcpu(7));
    assert!(controller.add_vcpu(0));
    assert_eq!(controller.bsp_lapic_id(), 0);
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.state(7), Some(VCpuState::Offline));
}

#[test]
fn add_vcpu_appends_offline_ap() {
    let mut controller = SmpController::new(TSC_HZ);
    assert!(controller.add_vcpu(5));
    assert_eq!(controller.lapic_ids(), &[0, 5]);
    assert_eq!(controller.state_at(1), Some(VCpuState::Offline));
    assert!(!controller.is_running(5));
}

#[test]
fn add_vcpu_rejects_duplicate() {
    let mut controller = SmpController::new(TSC_HZ);
    assert!(controller.add_vcpu(5));
    assert!(!controller.add_vcpu(5));
    assert!(!controller.add_vcpu(0));
    assert_eq!(controller.vcpu_count(), 2);
    assert_eq!(controller.lapic_ids(), &[0, 5]);
}

#[test]
fn add_vcpu_rejects_when_full() {
    let mut controller = SmpController::new(TSC_HZ);
    for id in 1..MAX_VCPUS as u8 {
        assert!(controller.add_vcpu(id), "id {id}");
    }
    assert_eq!(controller.vcpu_count(), MAX_VCPUS);
    assert!(!controller.add_vcpu(200));
    assert!(!controller.add_vcpu(255));
    assert_eq!(controller.state(200), None);
}

#[test]
fn add_vcpu_accepts_max_apic_id() {
    let mut controller = SmpController::new(TSC_HZ);
    assert!(controller.add_vcpu(u8::MAX));
    assert_eq!(controller.state(u8::MAX), Some(VCpuState::Offline));
    let effects = controller.send_ipi(0, fixed_icr(u8::MAX, 0x20).0, fixed_icr(u8::MAX, 0x20).1, 3);
    assert_eq!(effect_targets(&effects), &[u8::MAX]);
}

#[test]
fn state_lookup_handles_known_and_unknown() {
    let controller = controller();
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
    assert_eq!(controller.state(3), Some(VCpuState::Offline));
    assert_eq!(controller.state(4), None);
    assert_eq!(controller.state(u8::MAX), None);
}

#[test]
fn state_at_handles_indices_and_overflow() {
    let controller = controller();
    assert_eq!(controller.state_at(0), Some(VCpuState::Running));
    assert_eq!(controller.state_at(3), Some(VCpuState::Offline));
    assert_eq!(controller.state_at(4), None);
    assert_eq!(controller.state_at(usize::MAX), None);
}

#[test]
fn is_running_unknown_is_false() {
    let controller = controller();
    assert!(controller.is_running(0));
    assert!(!controller.is_running(1));
    assert!(!controller.is_running(255));
}

#[test]
fn count_in_state_tracks_all_states() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x10).0, startup_icr(1, 0x10).1, 100);
    assert!(controller.set_halted(0, true));
    assert_eq!(controller.count_in_state(VCpuState::Offline), 2);
    assert_eq!(controller.count_in_state(VCpuState::WaitForSipi), 0);
    assert_eq!(controller.count_in_state(VCpuState::Starting), 1);
    assert_eq!(controller.count_in_state(VCpuState::Running), 0);
    assert_eq!(controller.count_in_state(VCpuState::Halted), 1);
}

#[test]
fn halt_running_bsp_round_trip() {
    let mut controller = controller();
    assert!(controller.set_halted(0, true));
    assert_eq!(controller.state(0), Some(VCpuState::Halted));
    assert!(!controller.set_halted(0, true));
    assert!(controller.set_halted(0, false));
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert!(!controller.set_halted(0, false));
}

#[test]
fn halt_offline_ap_rejected() {
    let mut controller = controller();
    assert!(!controller.set_halted(1, true));
    assert!(!controller.set_halted(1, false));
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
}

#[test]
fn halt_wait_for_sipi_ap_rejected() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    assert!(!controller.set_halted(1, true));
    assert!(!controller.set_halted(1, false));
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
}

#[test]
fn halt_starting_ap_rejected() {
    let mut controller = controller();
    controller.bring_up_ap(1, 0x10, 0);
    assert!(!controller.set_halted(1, true));
    assert!(!controller.set_halted(1, false));
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
}

#[test]
fn halt_unknown_id_rejected() {
    let mut controller = controller();
    assert!(!controller.set_halted(9, true));
    assert!(!controller.set_halted(9, false));
}

#[test]
fn halted_bsp_counts_as_halted() {
    let mut controller = controller();
    assert!(controller.set_halted(0, true));
    assert_eq!(controller.count_in_state(VCpuState::Halted), 1);
    assert_eq!(controller.count_in_state(VCpuState::Running), 0);
    assert!(!controller.is_running(0));
}

#[test]
fn retries_and_vector_queries_handle_unknown_ids() {
    let controller = controller();
    assert_eq!(controller.retries(1), Some(0));
    assert_eq!(controller.sipi_vector(1), Some(0));
    assert_eq!(controller.retries(9), None);
    assert_eq!(controller.sipi_vector(9), None);
}

#[test]
fn startup_delay_override_changes_completion_deadline() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(50);
    controller.bring_up_ap(1, 0x10, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    assert!(controller.advance(INIT_DEASSERT_DELAY_US + 49).is_empty());
    let events = controller.advance(INIT_DEASSERT_DELAY_US + 50);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(events.as_slice()[0].at, INIT_DEASSERT_DELAY_US + 50);
}

#[test]
fn logical_mode_round_trip() {
    let mut controller = controller();
    assert_eq!(controller.logical_mode(), LogicalMode::Flat);
    controller.set_logical_mode(LogicalMode::Cluster);
    assert_eq!(controller.logical_mode(), LogicalMode::Cluster);
    controller.set_logical_mode(LogicalMode::Flat);
    assert_eq!(controller.logical_mode(), LogicalMode::Flat);
}

#[test]
fn madt_empty_controller_invalid_for_every_count() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[]);
    for count in [0usize, 1, MAX_VCPUS, usize::MAX] {
        assert!(!controller.validate_against_madt(count), "count {count}");
    }
}

#[test]
fn madt_bsp_only_valid_only_for_one() {
    let controller = SmpController::new(TSC_HZ);
    assert!(controller.validate_against_madt(1));
    assert!(!controller.validate_against_madt(0));
    assert!(!controller.validate_against_madt(2));
}

#[test]
fn madt_exact_unique_count_valid() {
    let controller = controller();
    assert!(controller.validate_against_madt(4));
    assert!(!controller.validate_against_madt(3));
    assert!(!controller.validate_against_madt(5));
}

#[test]
fn madt_smaller_count_rejected() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 1, 2]);
    assert!(!controller.validate_against_madt(2));
}

#[test]
fn madt_larger_count_rejected() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 1, 2]);
    assert!(!controller.validate_against_madt(4));
}

#[test]
fn madt_huge_count_rejected() {
    let controller = controller();
    assert!(!controller.validate_against_madt(usize::MAX));
}

#[test]
fn madt_duplicate_input_is_collapsed_before_validation() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 1, 1, 2, 2]);
    assert_eq!(controller.vcpu_count(), 3);
    assert!(controller.validate_against_madt(3));
    assert!(!controller.validate_against_madt(5));
}

#[test]
fn madt_over_capacity_input_validates_truncated_controller() {
    let ids: Vec<u8> = (0..=u8::MAX).collect();
    let controller = SmpController::with_lapic_ids(TSC_HZ, &ids);
    assert!(controller.validate_against_madt(MAX_VCPUS));
    assert!(!controller.validate_against_madt(ids.len()));
}

#[test]
fn madt_capacity_sized_unique_list_valid() {
    let ids: Vec<u8> = (0..MAX_VCPUS as u8).collect();
    let controller = SmpController::with_lapic_ids(TSC_HZ, &ids);
    assert_eq!(controller.vcpu_count(), MAX_VCPUS);
    assert!(controller.validate_against_madt(MAX_VCPUS));
    assert!(!controller.validate_against_madt(MAX_VCPUS - 1));
}

#[test]
fn madt_duplicate_add_does_not_change_validation() {
    let mut controller = controller();
    assert!(!controller.add_vcpu(2));
    assert_eq!(controller.vcpu_count(), 4);
    assert!(controller.validate_against_madt(4));
}

#[test]
fn madt_preserves_madt_order() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[9, 0, 4, 2]);
    assert_eq!(controller.lapic_ids(), &[9, 0, 4, 2]);
    assert_eq!(controller.state_at(0), Some(VCpuState::Offline));
    assert_eq!(controller.state_at(1), Some(VCpuState::Running));
    assert!(controller.validate_against_madt(4));
}

#[test]
fn madt_nonzero_bsp_list_valid() {
    let controller = SmpController::with_lapic_ids(TSC_HZ, &[7, 3]);
    assert_eq!(controller.bsp_lapic_id(), 7);
    assert!(controller.validate_against_madt(2));
}

#[test]
fn send_ipi_unknown_source_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(9, 0x20, 1 << 24, 0);
    assert!(effects.is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::UnknownSource));
}

#[test]
fn send_ipi_reserved_mode_precedes_source_validation() {
    let mut controller = controller();
    let effects = controller.send_ipi(9, 3 << 8, 0, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::ReservedDeliveryMode)
    );
}

#[test]
fn send_ipi_success_clears_previous_error() {
    let mut controller = controller();
    assert!(controller.send_ipi(9, 0x20, 0, 0).is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::UnknownSource));
    let effects = controller.send_ipi(0, fixed_icr(1, 0x20).0, fixed_icr(1, 0x20).1, 0);
    assert_eq!(effects.len(), 1);
    assert_eq!(controller.last_error(), None);
}

#[test]
fn physical_destination_uses_exact_id() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 2, 9]);
    for id in [2u8, 9] {
        let effects = controller.send_ipi(0, fixed_icr(id, 0x20).0, fixed_icr(id, 0x20).1, 7);
        assert_eq!(effect_targets(&effects), &[id]);
        assert_eq!(effects.as_slice()[0].deliver_at, 7);
    }
}

#[test]
fn physical_destination_missing_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(0, fixed_icr(4, 0x20).0, fixed_icr(4, 0x20).1, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::DestinationUnavailable)
    );
}

#[test]
fn self_shorthand_ignores_destination_field() {
    let mut controller = controller();
    let effects = controller.send_ipi(2, 0x20 | (1 << 18), 0xFF << 24, 11);
    assert_eq!(effect_targets(&effects), &[2]);
    assert_eq!(effects.as_slice()[0].deliver_at, 11);
}

#[test]
fn all_including_self_preserves_controller_order() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 4, 2, 9]);
    let effects = controller.send_ipi(4, 0x20 | (2 << 18), 0xFF << 24, 0);
    assert_eq!(effect_targets(&effects), &[0, 4, 2, 9]);
}

#[test]
fn all_excluding_self_preserves_controller_order() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 4, 2, 9]);
    let effects = controller.send_ipi(4, 0x20 | (3 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[0, 2, 9]);
}

#[test]
fn all_excluding_self_single_vcpu_is_unavailable() {
    let mut controller = SmpController::new(TSC_HZ);
    let effects = controller.send_ipi(0, 0x20 | (3 << 18), 0, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::DestinationUnavailable)
    );
}

#[test]
fn shorthand_ignores_logical_cluster_mode() {
    let mut controller = controller();
    controller.set_logical_mode(LogicalMode::Cluster);
    let effects = controller.send_ipi(2, 0x20 | (1 << 11) | (1 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[2]);
    assert_eq!(controller.last_error(), None);
}

#[test]
fn logical_flat_uses_low_three_bit_id_mask() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 1, 2, 7, 8, 255]);
    let mask = (1 << 0) | (1 << 2) | (1 << 7);
    let effects = controller.send_ipi(1, 0x20 | (1 << 11), mask << 24, 0);
    assert_eq!(effect_targets(&effects), &[0, 2, 7]);
}

#[test]
fn logical_flat_ignores_ids_at_and_above_eight() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 8, 9]);
    let effects = controller.send_ipi(8, 0x20 | (1 << 11), 0xFF << 24, 0);
    assert_eq!(effect_targets(&effects), &[0]);
}

#[test]
fn logical_flat_zero_mask_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(0, 0x20 | (1 << 11), 0, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::DestinationUnavailable)
    );
}

#[test]
fn logical_flat_mask_with_only_high_bits_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(0, 0x20 | (1 << 11), 0x80 << 24, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::DestinationUnavailable)
    );
}

#[test]
fn logical_cluster_rejected_without_shorthand() {
    let mut controller = controller();
    controller.set_logical_mode(LogicalMode::Cluster);
    let effects = controller.send_ipi(0, 0x20 | (1 << 11), 1 << 24, 0);
    assert!(effects.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::ClusterModeUnsupported)
    );
}

#[test]
fn lowest_priority_selects_numeric_minimum_not_index() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[9, 8, 3, 2]);
    let effects = controller.send_ipi(9, (1 << 8) | 0x40 | (2 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[2]);
    assert_eq!(
        effects.as_slice()[0].kind,
        IpiKind::LowestPriority { vector: 0x40 }
    );
}

#[test]
fn lowest_priority_single_self_target() {
    let mut controller = controller();
    let effects = controller.send_ipi(3, (1 << 8) | 0x7F | (1 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[3]);
    assert_eq!(
        effects.as_slice()[0].kind,
        IpiKind::LowestPriority { vector: 0x7F }
    );
}

#[test]
fn fixed_delivery_ignores_trigger_level_and_status() {
    let mut controller = controller();
    let plain = controller.send_ipi(0, fixed_icr(1, 0x20).0, fixed_icr(1, 0x20).1, 5);
    let decorated = controller.send_ipi(
        0,
        fixed_icr(1, 0x20).0 | (1 << 12) | (1 << 14) | (1 << 15),
        fixed_icr(1, 0x20).1,
        5,
    );
    assert_eq!(plain.as_slice(), decorated.as_slice());
    assert_eq!(
        decorated.as_slice()[0].kind,
        IpiKind::Fixed { vector: 0x20 }
    );
}

#[test]
fn broadcast_init_skips_sender_and_arms_others() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 2, 1]);
    let effects = controller.send_ipi(2, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[0, 1]);
    assert_eq!(controller.state(0), Some(VCpuState::WaitForSipi));
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
    assert_eq!(controller.state(2), Some(VCpuState::Offline));
    assert_eq!(controller.last_error(), None);
}

#[test]
fn broadcast_init_deassert_skips_sender() {
    let mut controller = controller();
    let effects = controller.send_ipi(1, (5 << 8) | (2 << 18), 0, 5);
    assert_eq!(effect_targets(&effects), &[0, 2, 3]);
    for effect in effects.iter() {
        assert_eq!(
            effect.kind,
            IpiKind::Init {
                level_assert: false
            }
        );
        assert_eq!(effect.deliver_at, 5);
    }
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.state(2), Some(VCpuState::Offline));
}

#[test]
fn init_to_self_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(1, init_icr(1).0, init_icr(1).1, 0);
    assert!(effects.is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::InitToSelf));
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
}

#[test]
fn init_to_self_in_broadcast_does_not_error() {
    let mut controller = controller();
    let effects = controller.send_ipi(1, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    assert_eq!(effect_targets(&effects), &[0, 2, 3]);
    assert_eq!(controller.last_error(), None);
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
}

#[test]
fn startup_without_init_rejected() {
    let mut controller = controller();
    let effects = controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 0);
    assert!(effects.is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::SipiWithoutInit));
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
    assert_eq!(controller.sipi_vector(1), Some(0));
}

#[test]
fn startup_broadcast_accepts_waiting_targets_only() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, init_icr(2).0, init_icr(2).1, 0);
    let effects = controller.send_ipi(0, (6 << 8) | 0x08 | (2 << 18), 0, 100);
    assert_eq!(effect_targets(&effects), &[1, 2]);
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    assert_eq!(controller.state(2), Some(VCpuState::Starting));
    assert_eq!(controller.state(0), Some(VCpuState::Running));
    assert_eq!(controller.state(3), Some(VCpuState::Offline));
    assert_eq!(controller.last_error(), Some(SmpError::SipiWithoutInit));
}

#[test]
fn effects_new_and_default_are_empty() {
    for effects in [Effects::new(), Effects::default()] {
        assert!(effects.is_empty());
        assert_eq!(effects.len(), 0);
        assert!(effects.as_slice().is_empty());
        assert_eq!(effects.iter().count(), 0);
    }
}

#[test]
fn events_new_and_default_are_empty() {
    for events in [Events::new(), Events::default()] {
        assert!(events.is_empty());
        assert_eq!(events.len(), 0);
        assert!(events.as_slice().is_empty());
        assert_eq!(events.iter().count(), 0);
    }
}

#[test]
fn effects_iteration_matches_slice() {
    let mut controller = controller();
    let effects = controller.send_ipi(0, 0x20 | (2 << 18), 0, 12);
    let iterated: Vec<IpiEffect> = effects.iter().copied().collect();
    assert_eq!(iterated.as_slice(), effects.as_slice());
}

#[test]
fn events_iteration_matches_slice() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 9_800);
    let events = controller.advance(10_000);
    let iterated: Vec<SmpEvent> = events.iter().copied().collect();
    assert_eq!(iterated.as_slice(), events.as_slice());
}

#[test]
fn effects_full_capacity_preserves_order() {
    let ids: Vec<u8> = (0..MAX_VCPUS as u8).collect();
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &ids);
    let effects = controller.send_ipi(63, 0xA5 | (2 << 18), 0xFF << 24, 123);
    assert_eq!(MAX_EFFECTS, MAX_VCPUS);
    assert_eq!(effects.len(), MAX_EFFECTS);
    assert_eq!(effect_targets(&effects), ids);
    for effect in effects.iter() {
        assert_eq!(effect.kind, IpiKind::Fixed { vector: 0xA5 });
        assert_eq!(effect.deliver_at, 123);
    }
}

#[test]
fn event_capacity_constant_matches_model() {
    assert_eq!(MAX_EVENTS, MAX_VCPUS * 3);
}

#[test]
fn advance_empty_controller_returns_empty() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[]);
    assert!(controller.advance(0).is_empty());
    assert!(controller.advance(u64::MAX).is_empty());
}

#[test]
fn advance_before_due_returns_empty() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    assert!(controller.advance(INIT_DEASSERT_DELAY_US - 1).is_empty());
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
}

#[test]
fn advance_at_due_emits_once() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    let events = controller.advance(INIT_DEASSERT_DELAY_US);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].target, 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(events.as_slice()[0].at, INIT_DEASSERT_DELAY_US);
    assert!(controller.advance(INIT_DEASSERT_DELAY_US).is_empty());
}

#[test]
fn advance_late_uses_scheduled_timestamp() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    let now = 50_000;
    let events = controller.advance(now);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].at, INIT_DEASSERT_DELAY_US);
    assert_ne!(events.as_slice()[0].at, now);
}

#[test]
fn advance_repeated_after_due_is_empty() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    assert_eq!(controller.advance(10_000).len(), 1);
    assert!(controller.advance(10_001).is_empty());
    assert!(controller.advance(u64::MAX).is_empty());
}

#[test]
fn advance_orders_vcpus_in_controller_order() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 5, 2, 9]);
    controller.send_ipi(0, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    let startup = controller.send_ipi(0, (6 << 8) | 0x20 | (2 << 18), 0, 10_000);
    assert_eq!(effect_targets(&startup), &[5, 2, 9]);
    let complete = controller.advance(10_000 + STARTUP_DELAY_TICKS);
    assert_eq!(event_targets(&complete), &[5, 2, 9]);
    assert!(complete
        .iter()
        .all(|event| event.kind == SmpEventKind::StartupComplete));
}

#[test]
fn advance_orders_deassert_before_retry_per_vcpu() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(u64::MAX);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 9_800);
    let events = controller.advance(10_000);
    assert_eq!(events.len(), 2);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(
        events.as_slice()[1].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert_eq!(events.as_slice()[0].at, 10_000);
    assert_eq!(events.as_slice()[1].at, 10_000);
}

#[test]
fn advance_emits_128_ordered_events_within_capacity() {
    let ids: Vec<u8> = (0..MAX_VCPUS as u8).collect();
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &ids);
    controller.set_startup_delay_ticks(u64::MAX);

    // Arm every vCPU: the first broadcast skips its source, then a targeted
    // INIT arms that source. All de-asserts and first retries become due at
    // the same timestamp, exercising the largest publicly reachable batch.
    controller.send_ipi(1, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    let startup = controller.send_ipi(63, (6 << 8) | 0x42 | (2 << 18), 0, 9_800);
    assert_eq!(startup.len(), MAX_VCPUS);

    let events = controller.advance(10_000);
    assert_eq!(events.len(), MAX_VCPUS * 2);
    assert!(events.len() <= MAX_EVENTS);
    for (index, id) in ids.iter().copied().enumerate() {
        let deassert = events.as_slice()[index * 2];
        let retry = events.as_slice()[index * 2 + 1];
        assert_eq!(deassert.target, id);
        assert_eq!(deassert.kind, SmpEventKind::InitDeassert);
        assert_eq!(deassert.at, 10_000);
        assert_eq!(retry.target, id);
        assert_eq!(
            retry.kind,
            SmpEventKind::SipiRetry {
                vector: 0x42,
                attempt: 1
            }
        );
        assert_eq!(retry.at, 10_000);
    }
}

#[test]
fn advance_does_not_catch_up_multiple_retries_in_one_call() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(100_000);
    controller.bring_up_ap(1, 0x08, 0);

    let first = controller.advance(50_000);
    assert_eq!(first.len(), 2);
    assert_eq!(first.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(
        first.as_slice()[1].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert_eq!(controller.retries(1), Some(1));

    let second = controller.advance(50_000);
    assert_eq!(second.len(), 1);
    assert_eq!(
        second.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 2
        }
    );
    assert_eq!(controller.retries(1), Some(2));

    let failed = controller.advance(50_000);
    assert_eq!(failed.len(), 1);
    assert_eq!(failed.as_slice()[0].kind, SmpEventKind::StartupFailed);
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
}

#[test]
fn startup_completion_cancels_retry() {
    let mut controller = controller();
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    let complete = controller.advance(INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert!(controller
        .advance(INIT_DEASSERT_DELAY_US + SIPI_RETRY_DELAY_US)
        .is_empty());
    assert_eq!(controller.retries(1), Some(0));
}

#[test]
fn zero_startup_delay_at_nonzero_time_completes_immediately() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(0);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 100);
    let events = controller.advance(100);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(events.as_slice()[0].at, 100);
    assert_eq!(controller.state(1), Some(VCpuState::Running));
    assert!(controller.advance(300).is_empty());
}

#[test]
fn zero_startup_delay_at_zero_completes_immediately() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(0);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 0);
    let events = controller.advance(0);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].target, 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(events.as_slice()[0].at, 0);
    assert_eq!(controller.state(1), Some(VCpuState::Running));
    assert_eq!(controller.retries(1), Some(0));
    assert!(controller.advance(SIPI_RETRY_DELAY_US).is_empty());
}

#[test]
fn zero_retry_delay_disables_failure_events() {
    let mut controller = SmpController::with_lapic_ids(1, &[0, 1]);
    controller.set_startup_delay_ticks(u64::MAX);
    controller.bring_up_ap(1, 0x08, 5);
    assert_eq!(controller.advance(5).len(), 1);
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    assert_eq!(controller.retries(1), Some(0));
    let complete = controller.advance(u64::MAX);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(controller.state(1), Some(VCpuState::Running));
}

#[test]
fn maximum_startup_delay_saturates() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(u64::MAX);
    controller.bring_up_ap(1, 0x08, 100);
    let early = controller.advance(u64::MAX - 1);
    assert_eq!(early.len(), 2);
    assert_eq!(early.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(
        early.as_slice()[1].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    let complete = controller.advance(u64::MAX);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(complete.as_slice()[0].at, u64::MAX);
}

#[test]
fn us_to_ticks_zero_frequency() {
    assert_eq!(us_to_ticks(0, 0), 0);
    assert_eq!(us_to_ticks(0, 1), 0);
    assert_eq!(us_to_ticks(0, u64::MAX), 0);
}

#[test]
fn us_to_ticks_zero_duration() {
    assert_eq!(us_to_ticks(0, 0), 0);
    assert_eq!(us_to_ticks(1, 0), 0);
    assert_eq!(us_to_ticks(u64::MAX, 0), 0);
}

#[test]
fn us_to_ticks_one_megahertz() {
    assert_eq!(us_to_ticks(1_000_000, 0), 0);
    assert_eq!(us_to_ticks(1_000_000, 1), 1);
    assert_eq!(us_to_ticks(1_000_000, 10_000), 10_000);
}

#[test]
fn us_to_ticks_one_gigahertz() {
    assert_eq!(us_to_ticks(1_000_000_000, 1), 1_000);
    assert_eq!(us_to_ticks(1_000_000_000, 10_000), 10_000_000);
    assert_eq!(us_to_ticks(1_000_000_000, 1_000_000), 1_000_000_000);
}

#[test]
fn us_to_ticks_truncates_fractional_tick() {
    assert_eq!(us_to_ticks(999_999, 1), 0);
    assert_eq!(us_to_ticks(1_000_001, 1), 1);
    assert_eq!(us_to_ticks(1_500_000, 1), 1);
    assert_eq!(us_to_ticks(3_000_000, 1), 3);
}

#[test]
fn us_to_ticks_saturates_product_on_overflow() {
    let saturated = u64::MAX / 1_000_000;
    assert_eq!(us_to_ticks(2, u64::MAX), saturated);
    assert_eq!(us_to_ticks(u64::MAX, 2), saturated);
    assert_eq!(us_to_ticks(u64::MAX, u64::MAX), saturated);
}

#[test]
fn us_to_ticks_max_duration_at_unit_frequency() {
    assert_eq!(us_to_ticks(1, u64::MAX), u64::MAX / 1_000_000);
}

#[test]
fn us_to_ticks_max_frequency_at_unit_duration() {
    assert_eq!(us_to_ticks(u64::MAX, 1), u64::MAX / 1_000_000);
}

#[test]
fn ticks_for_us_matches_free_function() {
    for tsc_hz in [
        0u64,
        1,
        999_999,
        1_000_000,
        2_000_000,
        DEFAULT_TSC_HZ,
        u64::MAX,
    ] {
        let controller = SmpController::new(tsc_hz);
        for us in [0u64, 1, 199, 200, 10_000, u64::MAX] {
            assert_eq!(controller.ticks_for_us(us), us_to_ticks(tsc_hz, us));
        }
    }
}

#[test]
fn custom_frequency_scales_init_delay() {
    let mut controller = SmpController::with_lapic_ids(2_000_000, &[0, 1]);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 7);
    assert!(controller.advance(20_006).is_empty());
    let events = controller.advance(20_007);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].at, 20_007);
}

#[test]
fn custom_frequency_scales_retry_delay() {
    let mut controller = SmpController::with_lapic_ids(2_000_000, &[0, 1]);
    controller.set_startup_delay_ticks(u64::MAX);
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(20_000);
    assert!(controller.advance(20_399).is_empty());
    let retry = controller.advance(20_400);
    assert_eq!(retry.len(), 1);
    assert_eq!(
        retry.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert_eq!(retry.as_slice()[0].at, 20_400);
}

#[test]
fn zero_frequency_init_at_zero_deasserts_immediately() {
    let mut controller = SmpController::with_lapic_ids(0, &[0, 1]);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    let events = controller.advance(0);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].target, 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(events.as_slice()[0].at, 0);
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
    assert!(controller.advance(1).is_empty());
}

#[test]
fn zero_frequency_nonzero_now_deasserts_immediately() {
    let mut controller = SmpController::with_lapic_ids(0, &[0, 1]);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 5);
    assert!(controller.advance(4).is_empty());
    let events = controller.advance(5);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(events.as_slice()[0].at, 5);
}

#[test]
fn zero_frequency_bring_up_has_no_retry_timer() {
    let mut controller = SmpController::with_lapic_ids(0, &[0, 1]);
    controller.set_startup_delay_ticks(10);
    controller.bring_up_ap(1, 0x08, 5);
    let deassert = controller.advance(5);
    assert_eq!(deassert.len(), 1);
    assert_eq!(deassert.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    let complete = controller.advance(15);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert!(controller.advance(100).is_empty());
}

#[test]
fn zero_frequency_zero_time_bring_up_orders_deassert_before_completion() {
    let mut controller = SmpController::with_lapic_ids(0, &[0, 1]);
    controller.set_startup_delay_ticks(0);
    let (init, startup) = controller.bring_up_ap(1, 0x08, 0);
    assert_eq!(init.len(), 1);
    assert_eq!(init.as_slice()[0].deliver_at, 0);
    assert_eq!(startup.len(), 1);
    assert_eq!(startup.as_slice()[0].deliver_at, 0);

    let events = controller.advance(0);
    assert_eq!(events.len(), 2);
    assert_eq!(events.as_slice()[0].target, 1);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(events.as_slice()[0].at, 0);
    assert_eq!(events.as_slice()[1].target, 1);
    assert_eq!(events.as_slice()[1].kind, SmpEventKind::StartupComplete);
    assert_eq!(events.as_slice()[1].at, 0);
    assert_eq!(controller.state(1), Some(VCpuState::Running));
    assert_eq!(controller.retries(1), Some(0));
    assert!(controller.advance(1).is_empty());
}

#[test]
fn saturating_init_deadline() {
    let mut controller = controller();
    let now = u64::MAX - 5;
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, now);
    assert!(controller.advance(u64::MAX - 1).is_empty());
    let events = controller.advance(u64::MAX);
    assert_eq!(events.len(), 1);
    assert_eq!(events.as_slice()[0].at, u64::MAX);
}

#[test]
fn saturating_bring_up_deadline() {
    let mut controller = controller();
    let now = u64::MAX - 5;
    let (init, startup) = controller.bring_up_ap(1, 0x08, now);
    assert_eq!(init.as_slice()[0].deliver_at, now);
    assert_eq!(startup.as_slice()[0].deliver_at, u64::MAX);
    assert!(controller.advance(u64::MAX - 1).is_empty());
    let events = controller.advance(u64::MAX);
    assert_eq!(events.len(), 2);
    assert_eq!(events.as_slice()[0].kind, SmpEventKind::InitDeassert);
    assert_eq!(events.as_slice()[1].kind, SmpEventKind::StartupComplete);
    assert_eq!(events.as_slice()[0].at, u64::MAX);
    assert_eq!(events.as_slice()[1].at, u64::MAX);
    assert_eq!(controller.state(1), Some(VCpuState::Running));
}

#[test]
fn ticks_for_us_max_inputs_saturates() {
    let controller = SmpController::new(u64::MAX);
    assert_eq!(controller.ticks_for_us(u64::MAX), u64::MAX / 1_000_000);
}

#[test]
fn explicit_init_deassert_sipi_completes() {
    let mut controller = controller();
    let init = controller.send_ipi(0, init_icr(2).0, init_icr(2).1, 10);
    assert_eq!(init.len(), 1);
    assert_eq!(init.as_slice()[0].deliver_at, 10);
    let deassert_at = 10 + INIT_DEASSERT_DELAY_US;
    let deassert = controller.advance(deassert_at);
    assert_eq!(deassert.len(), 1);
    assert_eq!(deassert.as_slice()[0].kind, SmpEventKind::InitDeassert);
    let startup = controller.send_ipi(
        0,
        startup_icr(2, 0x20).0,
        startup_icr(2, 0x20).1,
        deassert_at,
    );
    assert_eq!(startup.len(), 1);
    assert_eq!(startup.as_slice()[0].deliver_at, deassert_at);
    let complete = controller.advance(deassert_at + STARTUP_DELAY_TICKS);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert!(controller.is_running(2));
}

#[test]
fn bring_up_ap_emits_then_completes() {
    let mut controller = controller();
    let (init, startup) = controller.bring_up_ap(3, 0x10, 0);
    assert_eq!(init.len(), 1);
    assert_eq!(init.as_slice()[0].target, 3);
    assert_eq!(
        init.as_slice()[0].kind,
        IpiKind::Init { level_assert: true }
    );
    assert_eq!(init.as_slice()[0].deliver_at, 0);
    assert_eq!(startup.len(), 1);
    assert_eq!(startup.as_slice()[0].target, 3);
    assert_eq!(
        startup.as_slice()[0].kind,
        IpiKind::Startup { vector: 0x10 }
    );
    assert_eq!(startup.as_slice()[0].deliver_at, INIT_DEASSERT_DELAY_US);
    assert_eq!(controller.state(3), Some(VCpuState::Starting));
    assert_eq!(controller.advance(INIT_DEASSERT_DELAY_US).len(), 1);
    let complete = controller.advance(INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert!(controller.is_running(3));
}

#[test]
fn init_sipi_sipi_retry_sequence_completes() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(450);
    controller.bring_up_ap(1, 0x08, 0);
    assert_eq!(controller.advance(10_000).len(), 1);
    assert!(controller.advance(10_199).is_empty());
    let first = controller.advance(10_200);
    assert_eq!(
        first.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert!(controller.advance(10_399).is_empty());
    let second = controller.advance(10_400);
    assert_eq!(
        second.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 2
        }
    );
    assert!(controller.advance(10_449).is_empty());
    let complete = controller.advance(10_450);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert_eq!(controller.retries(1), Some(2));
    assert!(controller.advance(10_600).is_empty());
}

#[test]
fn stalled_startup_exhausts_two_retries() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(10_000);
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(10_000);
    let first = controller.advance(10_200);
    let second = controller.advance(10_400);
    let failed = controller.advance(10_600);
    assert_eq!(
        first.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 1
        }
    );
    assert_eq!(
        second.as_slice()[0].kind,
        SmpEventKind::SipiRetry {
            vector: 0x08,
            attempt: 2
        }
    );
    assert_eq!(failed.as_slice()[0].kind, SmpEventKind::StartupFailed);
    assert_eq!(failed.as_slice()[0].at, 10_600);
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
    assert_eq!(controller.retries(1), Some(SIPI_MAX_RETRIES));
}

#[test]
fn failed_startup_can_be_reinitialized() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(10_000);
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(10_000);
    controller.advance(10_200);
    controller.advance(10_400);
    controller.advance(10_600);
    assert_eq!(controller.state(1), Some(VCpuState::Offline));
    assert_eq!(controller.retries(1), Some(2));
    assert_eq!(controller.sipi_vector(1), Some(0x08));

    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 20_000);
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
    assert_eq!(controller.retries(1), Some(0));
    assert_eq!(controller.sipi_vector(1), Some(0));
    controller.set_startup_delay_ticks(1);
    controller.send_ipi(0, startup_icr(1, 0x20).0, startup_icr(1, 0x20).1, 30_000);
    controller.advance(30_000);
    assert_eq!(controller.advance(30_001).len(), 1);
    assert!(controller.is_running(1));
}

#[test]
fn init_during_startup_cancels_old_completion() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(500);
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(10_000);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 10_100);
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
    assert_eq!(controller.sipi_vector(1), Some(0));
    assert_eq!(controller.retries(1), Some(0));
    assert!(controller.advance(10_500).is_empty());
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
}

#[test]
fn init_rearms_and_resets_vector_retries() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(1_000);
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 10_000);
    assert_eq!(controller.advance(10_200).len(), 1);
    assert_eq!(controller.retries(1), Some(1));
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 10_300);
    assert_eq!(controller.retries(1), Some(0));
    assert_eq!(controller.sipi_vector(1), Some(0));
    assert!(controller.advance(10_400).is_empty());
    let deassert = controller.advance(20_300);
    assert_eq!(deassert.len(), 1);
    assert_eq!(deassert.as_slice()[0].kind, SmpEventKind::InitDeassert);
}

#[test]
fn deassert_init_does_not_change_wait_state() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    let effects = controller.send_ipi(0, 5 << 8, 1 << 24, 1);
    assert_eq!(effects.len(), 1);
    assert_eq!(
        effects.as_slice()[0].kind,
        IpiKind::Init {
            level_assert: false
        }
    );
    assert_eq!(controller.state(1), Some(VCpuState::WaitForSipi));
    assert_eq!(controller.advance(INIT_DEASSERT_DELAY_US).len(), 1);
}

#[test]
fn second_manual_sipi_while_starting_rejected() {
    let mut controller = controller();
    controller.send_ipi(0, init_icr(1).0, init_icr(1).1, 0);
    controller.send_ipi(0, startup_icr(1, 0x08).0, startup_icr(1, 0x08).1, 10_000);
    let second = controller.send_ipi(0, startup_icr(1, 0x10).0, startup_icr(1, 0x10).1, 10_001);
    assert!(second.is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::SipiWithoutInit));
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    assert_eq!(controller.sipi_vector(1), Some(0x08));
}

#[test]
fn bring_up_ap_unknown_target() {
    let mut controller = controller();
    let (init, startup) = controller.bring_up_ap(99, 0x08, 0);
    assert!(init.is_empty());
    assert!(startup.is_empty());
    assert_eq!(
        controller.last_error(),
        Some(SmpError::DestinationUnavailable)
    );
    assert_eq!(controller.vcpu_count(), 4);
}

#[test]
fn bring_up_ap_self_target() {
    let mut controller = controller();
    let (init, startup) = controller.bring_up_ap(0, 0x08, 0);
    assert!(init.is_empty());
    assert!(startup.is_empty());
    assert_eq!(controller.last_error(), Some(SmpError::SipiWithoutInit));
    assert_eq!(controller.state(0), Some(VCpuState::Running));
}

#[test]
fn bring_up_ap_nonzero_bsp() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[5, 6]);
    let (init, startup) = controller.bring_up_ap(6, 0xFF, 10);
    assert_eq!(init.len(), 1);
    assert_eq!(startup.len(), 1);
    assert_eq!(
        startup.as_slice()[0].deliver_at,
        10 + INIT_DEASSERT_DELAY_US
    );
    controller.advance(10 + INIT_DEASSERT_DELAY_US);
    let complete = controller.advance(10 + INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].target, 6);
    assert!(controller.is_running(6));
}

#[test]
fn broadcast_startup_sequence_is_deterministic() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 3, 1, 8]);
    let init = controller.send_ipi(0, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    assert_eq!(effect_targets(&init), &[3, 1, 8]);
    controller.advance(INIT_DEASSERT_DELAY_US);
    let startup = controller.send_ipi(0, (6 << 8) | 0x20 | (2 << 18), 0, 10_000);
    assert_eq!(effect_targets(&startup), &[3, 1, 8]);
    let complete = controller.advance(10_000 + STARTUP_DELAY_TICKS);
    assert_eq!(event_targets(&complete), &[3, 1, 8]);
    assert_eq!(controller.count_in_state(VCpuState::Running), 4);
}

#[test]
fn sparse_ap_ids_start_in_controller_order() {
    let mut controller = SmpController::with_lapic_ids(TSC_HZ, &[0, 9, 2, 255]);
    controller.send_ipi(0, (5 << 8) | (1 << 14) | (2 << 18), 0, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    let startup = controller.send_ipi(0, (6 << 8) | 0x40 | (2 << 18), 0, 10_000);
    assert_eq!(effect_targets(&startup), &[9, 2, 255]);
    let complete = controller.advance(10_000 + STARTUP_DELAY_TICKS);
    assert_eq!(event_targets(&complete), &[9, 2, 255]);
    for id in [9, 2, 255] {
        assert!(controller.is_running(id));
    }
}

#[test]
fn repeated_bring_up_resets_running_ap() {
    let mut controller = controller();
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
    assert!(controller.is_running(1));
    let (init, startup) = controller.bring_up_ap(1, 0x20, 20_000);
    assert_eq!(init.len(), 1);
    assert_eq!(startup.len(), 1);
    assert_eq!(controller.state(1), Some(VCpuState::Starting));
    assert_eq!(controller.sipi_vector(1), Some(0x20));
    controller.advance(20_000 + INIT_DEASSERT_DELAY_US);
    let complete = controller.advance(20_000 + INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS);
    assert_eq!(complete.len(), 1);
    assert_eq!(complete.as_slice()[0].kind, SmpEventKind::StartupComplete);
    assert!(controller.is_running(1));
}

#[test]
fn startup_vector_survives_retries() {
    let mut controller = controller();
    controller.set_startup_delay_ticks(10_000);
    controller.bring_up_ap(1, 0xA5, 0);
    controller.advance(10_000);
    for (attempt, now) in [(1, 10_200), (2, 10_400)] {
        let retry = controller.advance(now);
        assert_eq!(
            retry.as_slice()[0].kind,
            SmpEventKind::SipiRetry {
                vector: 0xA5,
                attempt
            }
        );
        assert_eq!(controller.sipi_vector(1), Some(0xA5));
    }
    assert_eq!(
        controller.advance(10_600).as_slice()[0].kind,
        SmpEventKind::StartupFailed
    );
}

#[test]
fn no_events_after_successful_startup() {
    let mut controller = controller();
    controller.bring_up_ap(1, 0x08, 0);
    controller.advance(INIT_DEASSERT_DELAY_US);
    assert_eq!(
        controller
            .advance(INIT_DEASSERT_DELAY_US + STARTUP_DELAY_TICKS)
            .len(),
        1
    );
    assert!(controller
        .advance(INIT_DEASSERT_DELAY_US + SIPI_RETRY_DELAY_US)
        .is_empty());
    assert!(controller.advance(u64::MAX).is_empty());
    assert!(controller.is_running(1));
}

#[test]
fn modelled_timing_constants_match_public_aliases() {
    assert_eq!(INIT_DEASSERT_DELAY_US, MODELLED_INIT_DEASSERT_DELAY_US);
    assert_eq!(SIPI_RETRY_DELAY_US, MODELLED_SIPI_RETRY_DELAY_US);
    assert_eq!(SIPI_MAX_RETRIES, MODELLED_SIPI_MAX_RETRIES);
    assert_eq!(INIT_DEASSERT_DELAY_US, 10_000);
    assert_eq!(SIPI_RETRY_DELAY_US, 200);
    assert_eq!(SIPI_MAX_RETRIES, 2);
    assert_eq!(STARTUP_DELAY_TICKS, 1);
}
