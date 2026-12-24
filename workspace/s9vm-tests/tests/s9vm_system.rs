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

//! Host tests for the pure system-control and boot-map helpers.

extern crate alloc;

#[path = "../../kernel/src/s9vm/bootparams.rs"]
mod bootparams;
#[path = "../../kernel/src/s9vm/system.rs"]
mod system;

use bootparams::{build_memory_map, memory_kind, MemoryEntry, MAX_MEMORY_ENTRIES};
use system::{boot_override_windows, boot_region_kind, decode_cr8_access, Cr8Access};

#[test]
fn boot_regions_distinguish_ram_from_mmio() {
    assert_eq!(boot_region_kind(0), memory_kind::USABLE);
    assert_eq!(boot_region_kind(1), memory_kind::MMIO);
    assert_eq!(boot_region_kind(6), memory_kind::MMIO);
}

#[test]
fn boot_map_splits_device_and_exact_acpi_windows() {
    let regions = [MemoryEntry {
        base: 0x1_0000,
        len: 0x2_0000,
        kind: memory_kind::USABLE,
    }];
    let overrides =
        boot_override_windows(&[(0x1_8000, 0x1000)], Some((0x1_4000, 0x1_5000))).expect("windows");
    let mut out = [MemoryEntry::default(); MAX_MEMORY_ENTRIES];
    let count = build_memory_map(regions, &overrides, &mut out).expect("map");

    assert_eq!(count, 5);
    assert_eq!(out[0].kind, memory_kind::USABLE);
    assert_eq!(out[1].kind, memory_kind::ACPI_RECLAIMABLE);
    assert_eq!(out[1].len, 0x1000);
    assert_eq!(out[2].kind, memory_kind::USABLE);
    assert_eq!(out[3].kind, memory_kind::MMIO);
    assert_eq!(out[3].len, 0x1000);
    assert_eq!(out[4].kind, memory_kind::USABLE);
}

#[test]
fn boot_helpers_reject_malformed_windows() {
    assert!(boot_override_windows(&[(0x1000, 0)], None).is_err());
    assert!(boot_override_windows(&[], Some((0x2000, 0x1000))).is_err());
}

#[test]
fn decodes_only_cr8_control_register_exits() {
    assert_eq!(decode_cr8_access(8), Some(Cr8Access::Write { register: 0 }));
    assert_eq!(
        decode_cr8_access(0x108),
        Some(Cr8Access::Write { register: 1 })
    );
    assert_eq!(
        decode_cr8_access(0x18),
        Some(Cr8Access::Read { register: 0 })
    );
    assert_eq!(
        decode_cr8_access(0xF18),
        Some(Cr8Access::Read { register: 15 })
    );
    assert_eq!(decode_cr8_access(0), None);
    assert_eq!(decode_cr8_access(3), None);
    assert_eq!(decode_cr8_access(9), None);
}

#[test]
fn cr8_and_tpr_convert_through_the_priority_nibble() {
    use system::{cr8_to_tpr, tpr_to_cr8};
    assert_eq!(cr8_to_tpr(0), 0x00);
    assert_eq!(cr8_to_tpr(0xF), 0xF0);
    assert_eq!(tpr_to_cr8(0x00), 0);
    assert_eq!(tpr_to_cr8(0xF0), 0xF);
    assert_eq!(tpr_to_cr8(0x5F), 0x5);
    for cr8 in 0..=0xF {
        assert_eq!(tpr_to_cr8(cr8_to_tpr(cr8)), cr8);
    }
}
