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

//! L2: s9vm ABI (constants, structure, version).

use strat9_abi::{syscall::*, vmm as abi};

#[test]
fn p0_syscall_numbers_are_distinct_and_in_range() {
    let p0 = [
        SYS_VMM_CREATE,
        SYS_VMM_DESTROY,
        SYS_VMM_MAP_MEM,
        SYS_VMM_SET_REGS,
        SYS_VMM_GET_REGS,
        SYS_VMM_RUN,
        SYS_VMM_INJECT_IRQ,
        SYS_VMM_EXIT_HANDLER,
        SYS_VMM_IRQ_WAIT,
        SYS_VMM_INFO,
    ];
    for (index, number) in p0.iter().enumerate() {
        assert_eq!(
            *number,
            560 + index,
            "P0 numbering is not contiguous at index {}",
            index
        );
    }
    let mut sorted = p0.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), p0.len());
}

#[test]
fn reserved_syscall_numbers_are_distinct_and_out_of_p0() {
    let reserved = [
        SYS_VMM_CREATE_VCPU,
        SYS_VMM_DESTROY_VCPU,
        SYS_VMM_MAP_IOMMU,
        SYS_VMM_SET_CPUID_POLICY,
        SYS_VMM_GET_EXIT_STATS,
        SYS_VMM_PAUSE,
        SYS_VMM_RESUME,
        SYS_VMM_SET_AFFINITY,
        SYS_VMM_INJECT_NMI,
        SYS_VMM_DEBUG_DUMP,
    ];
    for (index, number) in reserved.iter().enumerate() {
        assert_eq!(*number, 570 + index);
    }
    let mut sorted = reserved.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), reserved.len());
}

#[test]
fn p0_block_does_not_collide_with_iommu_block() {
    // IOMMU syscalls occupy 520..=536; the VMM block starts at 560.
    assert!(SYS_VMM_CREATE > 536);
    assert!(SYS_VMM_CREATE < 600);
}

#[test]
fn abi_version_is_current() {
    // Version 9: append-only Linux bzImage loader surface over version 8.
    assert_eq!(abi::VMM_ABI_VERSION, 9);
    assert_eq!(abi::VMM_SNAPSHOT_FORMAT_VERSION, 8);
    assert_eq!(abi::VMM_SNAPSHOT_MAX_BYTES, 16 * 1024 * 1024);
    // A max-size disk plus snapshot metadata exceeds the snapshot bound, so
    // export/migration must refuse explicitly rather than raise UserSlice limits.
    assert!(abi::VMM_DISK_MAX_BYTES <= abi::VMM_SNAPSHOT_MAX_BYTES);
    assert!(abi::VMM_DISK_MAX_BYTES + 4096 > abi::VMM_SNAPSHOT_MAX_BYTES);
}

#[test]
fn regs_structure_layout() {
    use core::mem::{align_of, size_of};
    assert_eq!(size_of::<abi::VmmRegs>(), 184);
    assert_eq!(align_of::<abi::VmmRegs>(), 8);
}

#[test]
fn info_structure_layout() {
    use core::mem::{align_of, size_of};
    assert_eq!(size_of::<abi::VmmInfo>(), 96);
    assert_eq!(align_of::<abi::VmmInfo>(), 8);
}

#[test]
fn image_info_structure_layout() {
    use core::mem::{align_of, offset_of, size_of};
    assert_eq!(size_of::<abi::VmmImageInfo>(), 40);
    assert_eq!(align_of::<abi::VmmImageInfo>(), 8);
    assert_eq!(offset_of!(abi::VmmImageInfo, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmImageInfo, entry), 8);
    let info = abi::VmmImageInfo::default();
    assert_eq!(info.entry, 0);
    assert_eq!(info.span_max, 0);
}

#[test]
fn exit_event_structure_layout() {
    use core::mem::{align_of, size_of};
    assert_eq!(size_of::<abi::VmmExitEvent>(), 48);
    assert_eq!(align_of::<abi::VmmExitEvent>(), 8);
}

#[test]
fn state_and_exit_kind_values_are_stable() {
    assert_eq!(abi::state::CREATED, 0);
    assert_eq!(abi::state::RUNNING, 1);
    assert_eq!(abi::state::PAUSED, 2);
    assert_eq!(abi::state::STOPPED, 3);
    assert_eq!(abi::state::FAILED, 4);

    let kinds = [
        abi::exit_kind::MMIO_READ,
        abi::exit_kind::MMIO_WRITE,
        abi::exit_kind::IO_PORT,
        abi::exit_kind::HALT,
        abi::exit_kind::TRANSLATION,
        abi::exit_kind::EXCEPTION,
        abi::exit_kind::OTHER,
    ];
    let mut sorted = kinds.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), kinds.len());
    assert!(kinds.iter().all(|kind| *kind != 0));
}

#[test]
fn name_limit_matches_info_storage() {
    assert_eq!(abi::VMM_NAME_MAX, abi::VmmInfo::default().name.len());
}

#[test]
fn exit_complete_syscall_number_is_stable() {
    // Completes an exit emulated by the policy (value + RIP advance).
    assert_eq!(SYS_VMM_EXIT_COMPLETE, 580);
}

#[test]
fn world_list_syscall_numbers_are_stable() {
    assert_eq!(SYS_VMM_LIST, 584);
    assert_eq!(SYS_VMM_STATS, 585);
    assert_eq!(SYS_VMM_LIST, SYS_VMM_BOOT_INFO + 1);
    assert_eq!(SYS_VMM_STATS, SYS_VMM_BOOT_INFO + 2);
    // Still inside the s9vm block, before the storage block (600).
    assert!(SYS_VMM_STATS > SYS_VMM_BOOT_INFO);
    assert!(SYS_VMM_STATS < 600);
}

#[test]
fn world_entry_layout() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<abi::VmmWorldEntry>(), 72);
    assert_eq!(align_of::<abi::VmmWorldEntry>(), 8);

    assert_eq!(offset_of!(abi::VmmWorldEntry, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmWorldEntry, state), 4);
    assert_eq!(offset_of!(abi::VmmWorldEntry, vmm_id), 8);
    assert_eq!(offset_of!(abi::VmmWorldEntry, silo_id), 16);
    assert_eq!(offset_of!(abi::VmmWorldEntry, vcpu_count), 20);
    assert_eq!(offset_of!(abi::VmmWorldEntry, mapped_pages), 24);
    assert_eq!(offset_of!(abi::VmmWorldEntry, name), 32);
    assert_eq!(offset_of!(abi::VmmWorldEntry, name_len), 64);
    assert_eq!(offset_of!(abi::VmmWorldEntry, reserved), 68);

    // No implicit padding: the last fixed field ends exactly at `size`.
    assert_eq!(
        offset_of!(abi::VmmWorldEntry, reserved) + 4,
        size_of::<abi::VmmWorldEntry>()
    );
}

#[test]
fn world_entry_zeroed_defaults() {
    let entry = abi::VmmWorldEntry::default();
    assert_eq!(entry.abi_version, 0);
    assert_eq!(entry.state, 0);
    assert_eq!(entry.vmm_id, 0);
    assert_eq!(entry.silo_id, 0);
    assert_eq!(entry.vcpu_count, 0);
    assert_eq!(entry.mapped_pages, 0);
    assert_eq!(entry.name_len, 0);
    assert_eq!(entry.reserved, 0);
    assert!(entry.name.iter().all(|byte| *byte == 0));
    assert!(entry.name_slice().is_empty());
}

#[test]
fn world_entry_name_truncation_invariants() {
    let mut entry = abi::VmmWorldEntry {
        name_len: abi::VMM_NAME_MAX as u32,
        ..abi::VmmWorldEntry::default()
    };
    entry.name = [0xAB; abi::VMM_NAME_MAX];
    assert_eq!(entry.name_slice().len(), abi::VMM_NAME_MAX);
    assert!(entry.name_slice().iter().all(|byte| *byte == 0xAB));

    // A forged over-long `name_len` must never index past the buffer.
    entry.name_len = u32::MAX;
    assert_eq!(entry.name_slice().len(), abi::VMM_NAME_MAX);

    // A shorter name never exposes the zero padding.
    entry.name_len = 5;
    assert_eq!(entry.name_slice(), &[0xAB; 5]);
    assert_eq!(entry.name.len(), abi::VMM_NAME_MAX);
}

#[test]
fn world_stats_layout() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<abi::VmmWorldStats>(), 96);
    assert_eq!(align_of::<abi::VmmWorldStats>(), 8);

    assert_eq!(offset_of!(abi::VmmWorldStats, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmWorldStats, paused), 4);
    assert_eq!(offset_of!(abi::VmmWorldStats, vmm_id), 8);
    assert_eq!(offset_of!(abi::VmmWorldStats, runs), 16);
    assert_eq!(offset_of!(abi::VmmWorldStats, policy_exits), 24);
    assert_eq!(offset_of!(abi::VmmWorldStats, emulated_exits), 32);
    assert_eq!(offset_of!(abi::VmmWorldStats, emulated_io), 40);
    assert_eq!(offset_of!(abi::VmmWorldStats, emulated_mmio), 48);
    assert_eq!(offset_of!(abi::VmmWorldStats, emulated_msr), 56);
    assert_eq!(offset_of!(abi::VmmWorldStats, injected_interrupts), 64);
    assert_eq!(offset_of!(abi::VmmWorldStats, windows_armed), 72);
    assert_eq!(offset_of!(abi::VmmWorldStats, timer_exits), 80);
    assert_eq!(offset_of!(abi::VmmWorldStats, exits_pending), 88);
    assert_eq!(
        offset_of!(abi::VmmWorldStats, exits_pending) + 8,
        size_of::<abi::VmmWorldStats>()
    );
}

#[test]
fn world_stats_zeroed_defaults() {
    let stats = abi::VmmWorldStats::default();
    assert_eq!(stats, abi::VmmWorldStats::default());
    assert_eq!(stats.abi_version, 0);
    assert_eq!(stats.paused, 0);
    assert_eq!(stats.vmm_id, 0);
    assert_eq!(stats.runs, 0);
    assert_eq!(stats.policy_exits, 0);
    assert_eq!(stats.emulated_exits, 0);
    assert_eq!(stats.emulated_io, 0);
    assert_eq!(stats.emulated_mmio, 0);
    assert_eq!(stats.emulated_msr, 0);
    assert_eq!(stats.injected_interrupts, 0);
    assert_eq!(stats.windows_armed, 0);
    assert_eq!(stats.timer_exits, 0);
    assert_eq!(stats.exits_pending, 0);
}

#[test]
fn list_bound_matches_world_name_storage() {
    assert_eq!(abi::VMM_LIST_MAX, 64);
    assert_eq!(abi::VMM_NAME_MAX, abi::VmmWorldEntry::default().name.len());
}

#[test]
fn vcpu_syscall_numbers_are_stable() {
    assert_eq!(SYS_VMM_VCPU_LIST, 588);
    assert_eq!(SYS_VMM_VCPU_REGS, 589);
    assert_eq!(SYS_VMM_VCPU_LIST, SYS_VMM_ACPI + 1);
    assert_eq!(SYS_VMM_VCPU_REGS, SYS_VMM_ACPI + 2);
    // Still inside the s9vm block, before the storage block (600).
    assert!(SYS_VMM_VCPU_LIST > SYS_VMM_ACPI);
    assert!(SYS_VMM_VCPU_REGS < 600);
}

#[test]
fn vcpu_info_layout() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<abi::VmmVcpuInfo>(), 32);
    assert_eq!(align_of::<abi::VmmVcpuInfo>(), 8);

    assert_eq!(offset_of!(abi::VmmVcpuInfo, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmVcpuInfo, flags), 4);
    assert_eq!(offset_of!(abi::VmmVcpuInfo, vmm_id), 8);
    assert_eq!(offset_of!(abi::VmmVcpuInfo, vcpu_id), 16);
    assert_eq!(offset_of!(abi::VmmVcpuInfo, apic_id), 24);
    assert_eq!(offset_of!(abi::VmmVcpuInfo, reserved), 28);

    // No implicit padding: the last fixed field ends exactly at `size`.
    assert_eq!(
        offset_of!(abi::VmmVcpuInfo, reserved) + 4,
        size_of::<abi::VmmVcpuInfo>()
    );
}

#[test]
fn vcpu_info_zeroed_defaults() {
    let info = abi::VmmVcpuInfo::default();
    assert_eq!(info.abi_version, 0);
    assert_eq!(info.flags, 0);
    assert_eq!(info.vmm_id, 0);
    assert_eq!(info.vcpu_id, 0);
    assert_eq!(info.apic_id, 0);
    assert_eq!(info.reserved, 0);
}

#[test]
fn vcpu_flags_are_distinct_bits() {
    let flags = [
        abi::vcpu_flags::HARDWARE_READY,
        abi::vcpu_flags::EXECUTING,
        abi::vcpu_flags::PENDING_NMI,
    ];
    assert_eq!(abi::vcpu_flags::HARDWARE_READY, 1 << 0);
    assert_eq!(abi::vcpu_flags::EXECUTING, 1 << 1);
    assert_eq!(abi::vcpu_flags::PENDING_NMI, 1 << 2);
    // Every flag is a single, distinct bit...
    for (index, flag) in flags.iter().enumerate() {
        assert_eq!(flag.count_ones(), 1);
        for (other_index, other) in flags.iter().enumerate() {
            if index != other_index {
                assert_eq!(flag & other, 0);
            }
        }
    }
    // ... and `ALL` is exactly their union, with no reserved bit set.
    let union = flags.iter().fold(0u32, |all, flag| all | *flag);
    assert_eq!(abi::vcpu_flags::ALL, union);
    assert_eq!(abi::vcpu_flags::ALL & !0x7, 0);
}

#[test]
fn vcpu_list_bound_matches_world_bound() {
    // Mirrors the kernel `MAX_VCPUS_PER_WORLD` (32): a listing scoped to one
    // world can never need more entries than this, and the kernel clamps the
    // caller capacity to it.
    assert_eq!(abi::VMM_VCPU_LIST_MAX, 32);
}

#[test]
fn cpuid_policy_syscall_numbers_are_stable() {
    assert_eq!(SYS_VMM_SET_CPUID_POLICY, 573);
    // Inside the s9vm block and before the world control calls.
    assert!(SYS_VMM_SET_CPUID_POLICY < SYS_VMM_PAUSE);
    assert!(SYS_VMM_SET_CPUID_POLICY < 590);
}

#[test]
fn cpuid_policy_layout() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<abi::VmmCpuidPolicy>(), 56);
    assert_eq!(align_of::<abi::VmmCpuidPolicy>(), 4);

    assert_eq!(offset_of!(abi::VmmCpuidPolicy, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, flags), 4);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, max_basic_leaf), 8);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, max_extended_leaf), 12);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, family), 16);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, model), 20);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, stepping), 24);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, cores), 28);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, threads), 32);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, leaf1_ecx), 36);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, leaf1_edx), 40);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, extended1_ecx), 44);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, extended1_edx), 48);
    assert_eq!(offset_of!(abi::VmmCpuidPolicy, reserved), 52);

    // No implicit padding: the last fixed field ends exactly at `size`.
    assert_eq!(
        offset_of!(abi::VmmCpuidPolicy, reserved) + 4,
        size_of::<abi::VmmCpuidPolicy>()
    );
}

#[test]
fn cpuid_policy_zeroed_defaults() {
    let policy = abi::VmmCpuidPolicy::default();
    assert_eq!(policy.abi_version, 0);
    assert_eq!(policy.flags, 0);
    assert_eq!(policy.max_basic_leaf, 0);
    assert_eq!(policy.max_extended_leaf, 0);
    assert_eq!(policy.family, 0);
    assert_eq!(policy.model, 0);
    assert_eq!(policy.stepping, 0);
    assert_eq!(policy.cores, 0);
    assert_eq!(policy.threads, 0);
    assert_eq!(policy.leaf1_ecx, 0);
    assert_eq!(policy.leaf1_edx, 0);
    assert_eq!(policy.extended1_ecx, 0);
    assert_eq!(policy.extended1_edx, 0);
    assert_eq!(policy.reserved, 0);
}

#[test]
fn guest_boot_handoff_syscall_numbers_are_stable() {
    assert_eq!(SYS_VMM_BOOT_PARAMS, 590);
    assert_eq!(SYS_VMM_LOAD_MODULE, 591);
    assert_eq!(SYS_VMM_SET_CMDLINE, 592);
    assert_eq!(SYS_VMM_LOAD_MODULE, SYS_VMM_BOOT_PARAMS + 1);
    assert_eq!(SYS_VMM_SET_CMDLINE, SYS_VMM_BOOT_PARAMS + 2);
}

#[test]
fn guest_module_and_cmdline_limits_are_coherent() {
    assert_eq!(abi::VMM_MAX_MODULES, 4);
    assert_eq!(abi::VMM_MODULE_MAX_BYTES, 16 * 1024 * 1024);
    assert_eq!(abi::VMM_CMDLINE_MAX, 256);
    // The boot-parameter block has room for exactly these limits.
    assert_eq!(abi::VMM_MAX_MODULES, 4);
    assert!(abi::VMM_CMDLINE_MAX <= 256);
}

#[test]
fn iommu_map_syscall_number_is_stable() {
    // 572 was documented as reserved until the IOMMU model was wired; it must
    // now sit between the vCPU calls and SET_CPUID_POLICY.
    assert_eq!(SYS_VMM_MAP_IOMMU, 572);
    assert!(SYS_VMM_MAP_IOMMU > SYS_VMM_DESTROY_VCPU);
    assert!(SYS_VMM_MAP_IOMMU < SYS_VMM_SET_CPUID_POLICY);
}

#[test]
fn iommu_map_layout() {
    use core::mem::{align_of, offset_of, size_of};

    assert_eq!(size_of::<abi::VmmIommuMap>(), 40);
    assert_eq!(align_of::<abi::VmmIommuMap>(), 8);

    assert_eq!(offset_of!(abi::VmmIommuMap, abi_version), 0);
    assert_eq!(offset_of!(abi::VmmIommuMap, flags), 4);
    assert_eq!(offset_of!(abi::VmmIommuMap, device), 8);
    assert_eq!(offset_of!(abi::VmmIommuMap, perms), 12);
    assert_eq!(offset_of!(abi::VmmIommuMap, iova), 16);
    assert_eq!(offset_of!(abi::VmmIommuMap, length), 24);
    assert_eq!(offset_of!(abi::VmmIommuMap, reserved), 32);

    // No implicit padding: the last fixed field ends exactly at `size`.
    assert_eq!(
        offset_of!(abi::VmmIommuMap, reserved) + 8,
        size_of::<abi::VmmIommuMap>()
    );
}

#[test]
fn iommu_map_zeroed_defaults() {
    let request = abi::VmmIommuMap::default();
    assert_eq!(request.abi_version, 0);
    assert_eq!(request.flags, 0);
    assert_eq!(request.device, 0);
    assert_eq!(request.perms, 0);
    assert_eq!(request.iova, 0);
    assert_eq!(request.length, 0);
    assert_eq!(request.reserved, 0);
}

#[test]
fn iommu_flags_are_distinct_bits() {
    use abi::iommu_flags::{ALL, MAP, REQUIRE_2M, UNMAP};

    assert_eq!(MAP, 1 << 0);
    assert_eq!(UNMAP, 1 << 1);
    assert_eq!(REQUIRE_2M, 1 << 2);
    assert_eq!(ALL, MAP | UNMAP | REQUIRE_2M);

    let flags = [MAP, UNMAP, REQUIRE_2M];
    for (index, flag) in flags.iter().enumerate() {
        assert_eq!(flag.count_ones(), 1);
        for (other_index, other) in flags.iter().enumerate() {
            if index != other_index {
                assert_eq!(flag & other, 0);
            }
        }
    }
    // `ALL` never sets a bit outside the three defined flags.
    assert_eq!(ALL & !0x7, 0);
}

#[test]
fn iommu_map_length_bound_is_one_gib() {
    assert_eq!(abi::VMM_IOMMU_MAX_MAP_BYTES, 1 << 30);
    // The ABI bound is page aligned and large enough for one PCI BAR-sized
    // assignment chunk.
    assert_eq!(abi::VMM_IOMMU_MAX_MAP_BYTES % 4096, 0);
    assert!(abi::VMM_IOMMU_MAX_MAP_BYTES >= 2 * 1024 * 1024);
}

#[test]
fn run_syscall_contract_is_stable() {
    // The kernel bounds one RUN to 10 s and reports ETIMEDOUT on expiry; the
    // ABI number and ordering must not drift.
    assert_eq!(SYS_VMM_RUN, 565);
    assert!(SYS_VMM_RUN > SYS_VMM_GET_REGS);
    assert!(SYS_VMM_RUN < SYS_VMM_INJECT_IRQ);
}

#[test]
fn load_disk_syscall_number_is_stable() {
    assert_eq!(SYS_VMM_LOAD_DISK, 593);
    assert_eq!(SYS_VMM_LOAD_DISK, SYS_VMM_SET_CMDLINE + 1);
    assert!(SYS_VMM_LOAD_DISK < 600);
}

#[test]
fn migration_syscall_numbers_and_abi_are_stable() {
    assert_eq!(SYS_VMM_MIG_OPEN, 617);
    assert_eq!(SYS_VMM_MIG_CTL, 618);
    assert_eq!(SYS_VMM_MIG_READ, 619);
    assert_eq!(SYS_VMM_MIG_WRITE, 620);
    assert_eq!(SYS_VMM_MIG_STATUS, 621);
    assert_eq!(SYS_VMM_MIG_STATUS, SYS_VMM_MIG_OPEN + 4);
    assert_eq!(abi::VMM_ABI_VERSION, 9);
    assert_eq!(abi::VMM_MIGRATION_VERSION, 1);
    assert_eq!(abi::VMM_MIGRATION_MAX_CHUNK, 1024 * 1024);
    assert_eq!(abi::migration_direction::SOURCE, 1);
    assert_eq!(abi::migration_direction::TARGET, 2);
    assert_eq!(
        abi::migration_direction::ALL,
        abi::migration_direction::SOURCE | abi::migration_direction::TARGET
    );
    for command in 1..=6u32 {
        assert!(command <= abi::migration_ctl::ALL);
    }
    assert_eq!(abi::migration_ctl::FREEZE, 1);
    assert_eq!(abi::migration_ctl::VALIDATE, 2);
    assert_eq!(abi::migration_ctl::COMMIT, 3);
    assert_eq!(abi::migration_ctl::ACTIVATE, 4);
    assert_eq!(abi::migration_ctl::ABORT, 5);
    assert_eq!(abi::migration_ctl::RELEASE, 6);
    let phases = [
        abi::migration_phase::SOURCE_IDLE,
        abi::migration_phase::SOURCE_TRACKING,
        abi::migration_phase::SOURCE_ROUND,
        abi::migration_phase::SOURCE_FROZEN,
        abi::migration_phase::SOURCE_SENT,
        abi::migration_phase::SOURCE_IN_DOUBT,
        abi::migration_phase::SOURCE_RELEASED,
        abi::migration_phase::TARGET_RESERVED,
        abi::migration_phase::TARGET_RECEIVING,
        abi::migration_phase::TARGET_VALIDATED,
        abi::migration_phase::TARGET_COMMITTED,
        abi::migration_phase::TARGET_RUNNABLE,
        abi::migration_phase::TARGET_ABORTED,
    ];
    let mut sorted = phases.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), phases.len());
}

#[test]
fn migration_structure_layouts() {
    use core::mem::{align_of, offset_of, size_of};
    use abi::{VmmMigrationCtl, VmmMigrationHeader, VmmMigrationStatus};
    assert_eq!(size_of::<VmmMigrationCtl>(), 16);
    assert_eq!(align_of::<VmmMigrationCtl>(), 8);
    assert_eq!(size_of::<VmmMigrationHeader>(), 32);
    assert_eq!(align_of::<VmmMigrationHeader>(), 8);
    assert_eq!(size_of::<VmmMigrationStatus>(), 48);
    assert_eq!(align_of::<VmmMigrationStatus>(), 8);
    assert_eq!(offset_of!(VmmMigrationHeader, session_id), 8);
    assert_eq!(offset_of!(VmmMigrationHeader, total_bytes), 16);
    assert_eq!(offset_of!(VmmMigrationStatus, session_id), 16);
    assert_eq!(offset_of!(VmmMigrationStatus, total_bytes), 24);
    assert_eq!(offset_of!(VmmMigrationStatus, transferred_bytes), 32);
    assert_eq!(offset_of!(VmmMigrationStatus, checksum), 40);
    let ctl = VmmMigrationCtl::default();
    assert_eq!(ctl.abi_version, 0);
    assert_eq!(ctl.command, 0);
    assert_eq!(ctl.arg, 0);
    let header = VmmMigrationHeader::default();
    assert_eq!(header.reserved, 0);
    let status = VmmMigrationStatus::default();
    assert_eq!(status.reserved, 0);
    assert_eq!(status.flags, 0);
}

#[test]
fn disk_constants_are_coherent() {
    assert_eq!(abi::VMM_DISK_SECTOR_SIZE, 512);
    assert_eq!(abi::VMM_DISK_DEFAULT_BYTES, 128 * 1024);
    assert_eq!(abi::VMM_DISK_MAX_BYTES, 16 * 1024 * 1024);
    // The image bound is a whole number of sectors, at least the default
    // capacity, and the default is a whole number of sectors too.
    assert_eq!(abi::VMM_DISK_DEFAULT_BYTES % abi::VMM_DISK_SECTOR_SIZE, 0);
    assert_eq!(abi::VMM_DISK_MAX_BYTES % abi::VMM_DISK_SECTOR_SIZE, 0);
    assert!(abi::VMM_DISK_DEFAULT_BYTES <= abi::VMM_DISK_MAX_BYTES);
    // 128 KiB is exactly 256 sectors, the capacity documented for the load
    // call.
    assert_eq!(abi::VMM_DISK_DEFAULT_BYTES / abi::VMM_DISK_SECTOR_SIZE, 256);
    // Chunked disk provisioning (phase 4) exceeds the single-call bound and
    // stays sector-aligned.
    assert!(abi::VMM_DISK_MAX_CHUNKED_BYTES > abi::VMM_DISK_MAX_BYTES);
    assert_eq!(
        abi::VMM_DISK_MAX_CHUNKED_BYTES % abi::VMM_DISK_SECTOR_SIZE,
        0
    );
    assert!(abi::VMM_DISK_MAX_CHUNKED_BYTES >= 512 * 1024 * 1024);
}

#[test]
fn chunked_disk_syscall_numbers_are_stable() {
    assert_eq!(SYS_VMM_DISK_BEGIN, 608);
    assert_eq!(SYS_VMM_DISK_WRITE, 609);
    assert_eq!(SYS_VMM_DISK_BEGIN, SYS_VMM_DISPLAY_INPUT + 1);
    assert_eq!(SYS_VMM_DISK_WRITE, SYS_VMM_DISK_BEGIN + 1);
}

#[test]
fn linux_loader_surface_is_stable_and_bounded() {
    use core::mem::{align_of, size_of};
    assert_eq!(SYS_VMM_LOAD_LINUX, 616);
    assert_eq!(abi::VMM_LINUX_ABI_VERSION, 1);
    assert_eq!(abi::VMM_LINUX_IMAGE_MAX, 16 * 1024 * 1024);
    assert_eq!(abi::VMM_LINUX_INITRD_MAX, 16 * 1024 * 1024);
    assert_eq!(abi::VMM_LINUX_CMDLINE_MAX, 2048);
    assert_eq!(abi::regs_flags::BOOT_PROTOCOL_64, 1);
    assert_eq!(size_of::<abi::VmmLinuxRequest>(), 56);
    assert_eq!(align_of::<abi::VmmLinuxRequest>(), 8);
    assert_eq!(size_of::<abi::VmmLinuxInfo>(), 88);
    assert_eq!(align_of::<abi::VmmLinuxInfo>(), 8);
}
