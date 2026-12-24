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

//! L2: s9vm IOMMU model (device address translation, real kernel code).
//!
//! The model re-uses [`mmu::Perms`] for the leaf permissions, so both test
//! modules are compiled together, exactly like the kernel compiles them.

extern crate alloc;

#[path = "../../kernel/src/s9vm/iommu.rs"]
mod iommu;
#[path = "../../kernel/src/s9vm/mmu.rs"]
mod mmu;

use iommu::{
    Access, DeviceId, DomainId, FaultKind, IommuEntry, IommuError, IommuModel, LeafSize,
    MsiRoute, LARGE_PAGE_SIZE, MAX_ADDRESS, MAX_DOMAINS, MAX_ENTRIES_PER_DOMAIN, MAX_HPA,
    PAGE_SIZE,
};
use mmu::Perms;

const PAGE: u64 = PAGE_SIZE;
const TWO_M: u64 = LARGE_PAGE_SIZE;

fn model() -> IommuModel {
    IommuModel::new()
}

fn perms() -> Perms {
    Perms::read_write()
}

fn domain_of(model: &mut IommuModel) -> DomainId {
    model.create_domain().expect("create domain")
}

#[test]
fn creates_and_destroys_domains() {
    let mut iommu = model();
    assert_eq!(iommu.domain_count(), 0);
    let a = domain_of(&mut iommu);
    let b = domain_of(&mut iommu);
    assert_ne!(a, b);
    assert_eq!(iommu.domain_count(), 2);
    assert!(iommu.domain_exists(a));
    assert!(iommu.destroy_domain(a));
    assert!(!iommu.domain_exists(a));
    assert!(iommu.domain_exists(b));
    assert!(!iommu.destroy_domain(a));
    assert_eq!(iommu.domain_count(), 1);
}

#[test]
fn maps_identity_page_and_translates_offsets() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    assert_eq!(iommu.map(d, 0x10_0000, 0x10_0000, PAGE, perms()), Ok(1));
    assert_eq!(iommu.translate(d, 0x10_0000), Some(0x10_0000));
    assert_eq!(iommu.translate(d, 0x10_0FFF), Some(0x10_0FFF));
    assert_eq!(iommu.mapped_pages(d), Some(1));
    assert_eq!(iommu.mapped_entries(d), Some(1));
    let stats = iommu.stats();
    assert_eq!(stats.mapped_pages, 1);
    assert_eq!(stats.translations, 2);
}

#[test]
fn maps_a_multi_page_range() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    assert_eq!(iommu.map(d, 0x1000, 0x8000, 4 * PAGE, perms()), Ok(4));
    for page in 0..4 {
        assert_eq!(
            iommu.translate(d, 0x1000 + page * PAGE),
            Some(0x8000 + page * PAGE)
        );
    }
    assert_eq!(iommu.mapped_entries(d), Some(4));
    assert_eq!(iommu.mapped_pages(d), Some(4));
}

#[test]
fn rejects_remap_of_the_same_address() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, PAGE, perms()).unwrap();
    assert_eq!(
        iommu.map(d, 0x1000, 0x9000, PAGE, perms()),
        Err(IommuError::Overlap)
    );
    // The first mapping is untouched.
    assert_eq!(iommu.translate(d, 0x1000), Some(0x8000));
    assert_eq!(iommu.mapped_pages(d), Some(1));
}

#[test]
fn rejects_partial_overlap() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x2000, 0x8000, 2 * PAGE, perms()).unwrap();
    // Head overlap.
    assert_eq!(
        iommu.map(d, 0x1000, 0x9000, 2 * PAGE, perms()),
        Err(IommuError::Overlap)
    );
    // Tail overlap.
    assert_eq!(
        iommu.map(d, 0x3000, 0x9000, 2 * PAGE, perms()),
        Err(IommuError::Overlap)
    );
    assert_eq!(iommu.mapped_entries(d), Some(2));
}

#[test]
fn adjacent_mappings_are_allowed() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, PAGE, perms()).unwrap();
    assert_eq!(iommu.map(d, 0x2000, 0x9000, PAGE, perms()), Ok(1));
    assert_eq!(iommu.mapped_entries(d), Some(2));
}

#[test]
fn unmaps_a_range_and_refuses_double_unmap() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, 2 * PAGE, perms()).unwrap();
    assert_eq!(iommu.unmap(d, 0x1000, 2 * PAGE), Ok(2));
    assert_eq!(iommu.translate(d, 0x1000), None);
    assert_eq!(iommu.translate(d, 0x2000), None);
    assert_eq!(iommu.mapped_entries(d), Some(0));
    assert_eq!(iommu.unmap(d, 0x1000, PAGE), Err(IommuError::NotMapped));
    assert_eq!(iommu.stats().unmapped_pages, 2);
}

#[test]
fn unmap_is_all_or_nothing() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, PAGE, perms()).unwrap();
    // The range includes an unmapped page: nothing is removed.
    assert_eq!(iommu.unmap(d, 0x1000, 2 * PAGE), Err(IommuError::NotMapped));
    assert_eq!(iommu.translate(d, 0x1000), Some(0x8000));
    assert_eq!(iommu.mapped_entries(d), Some(1));
}

#[test]
fn translates_holes_to_none() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, PAGE, perms()).unwrap();
    iommu.map(d, 0x3000, 0xA000, PAGE, perms()).unwrap();
    assert_eq!(iommu.translate(d, 0x2000), None);
    assert_eq!(iommu.translate(d, 0x4000), None);
    assert_eq!(iommu.translate(d, 0x0), None);
    assert_eq!(iommu.stats().faults, 3);
}

#[test]
fn maps_two_mib_leaves_and_translates_inside() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    assert_eq!(
        iommu.map_2m(d, 0x200_0000, 0x4000_0000, TWO_M, perms()),
        Ok(512)
    );
    assert_eq!(iommu.mapped_entries(d), Some(1));
    assert_eq!(iommu.mapped_pages(d), Some(512));
    assert_eq!(iommu.translate(d, 0x200_0000), Some(0x4000_0000));
    assert_eq!(
        iommu.translate(d, 0x200_0000 + TWO_M - 1),
        Some(0x4000_0000 + TWO_M - 1)
    );
    let entry = iommu.translate_entry(d, 0x200_1234).expect("translation");
    assert_eq!(entry.size, LeafSize::Page2M);
    assert_eq!(entry.hpa, 0x4000_0000 + 0x1234);
}

#[test]
fn rejects_misaligned_two_mib_mappings() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    assert_eq!(
        iommu.map_2m(d, 0x200_1000, 0x4000_0000, TWO_M, perms()),
        Err(IommuError::InvalidRange)
    );
    assert_eq!(
        iommu.map_2m(d, 0x200_0000, 0x4000_1000, TWO_M, perms()),
        Err(IommuError::InvalidRange)
    );
    assert_eq!(
        iommu.map_2m(d, 0x200_0000, 0x4000_0000, 3 * PAGE, perms()),
        Err(IommuError::InvalidRange)
    );
    assert_eq!(iommu.mapped_entries(d), Some(0));
}

#[test]
fn rejects_two_mib_overlapping_a_small_leaf() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x200_1000, 0x8000, PAGE, perms()).unwrap();
    assert_eq!(
        iommu.map_2m(d, 0x200_0000, 0x4000_0000, TWO_M, perms()),
        Err(IommuError::Overlap)
    );
    // The small leaf is untouched.
    assert_eq!(iommu.translate(d, 0x200_1000), Some(0x8000));
    assert_eq!(iommu.mapped_entries(d), Some(1));
}

#[test]
fn rejects_small_leaf_overlapping_a_two_mib_leaf() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu
        .map_2m(d, 0x200_0000, 0x4000_0000, TWO_M, perms())
        .unwrap();
    assert_eq!(
        iommu.map(d, 0x200_1000, 0x8000, PAGE, perms()),
        Err(IommuError::Overlap)
    );
}

#[test]
fn unmaps_two_mib_leaves_and_refuses_partial_small_unmap() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu
        .map_2m(d, 0x200_0000, 0x4000_0000, 2 * TWO_M, perms())
        .unwrap();
    assert_eq!(iommu.mapped_entries(d), Some(2));
    // A 4 KiB unmap cannot split a large leaf.
    assert_eq!(iommu.unmap(d, 0x200_0000, PAGE), Err(IommuError::NotMapped));
    assert_eq!(iommu.unmap_2m(d, 0x200_0000, TWO_M), Ok(512));
    assert_eq!(iommu.mapped_entries(d), Some(1));
    assert_eq!(iommu.translate(d, 0x200_0000), None);
    assert_eq!(iommu.translate(d, 0x220_0000), Some(0x4000_0000 + TWO_M));
}

#[test]
fn domains_are_isolated_for_the_same_device_address() {
    let mut iommu = model();
    let a = domain_of(&mut iommu);
    let b = domain_of(&mut iommu);
    iommu.map(a, 0x1000, 0x8000, PAGE, perms()).unwrap();
    iommu.map(b, 0x1000, 0xC000, PAGE, perms()).unwrap();
    assert_eq!(iommu.translate(a, 0x1000), Some(0x8000));
    assert_eq!(iommu.translate(b, 0x1000), Some(0xC000));
    // Unmapping one domain leaves the other untouched.
    iommu.unmap(a, 0x1000, PAGE).unwrap();
    assert_eq!(iommu.translate(a, 0x1000), None);
    assert_eq!(iommu.translate(b, 0x1000), Some(0xC000));
    // Destroying one domain never touches the other.
    iommu.destroy_domain(a);
    assert_eq!(iommu.translate(b, 0x1000), Some(0xC000));
}

#[test]
fn device_bindings_select_the_domain() {
    let mut iommu = model();
    let a = domain_of(&mut iommu);
    let b = domain_of(&mut iommu);
    iommu.map(a, 0x1000, 0x8000, PAGE, perms()).unwrap();
    iommu.map(b, 0x1000, 0xC000, PAGE, perms()).unwrap();
    let dev_a = DeviceId::from_u32(0x0000_0200);
    let dev_b = DeviceId::from_u32(0x0000_0300);
    iommu.bind_device(a, dev_a).unwrap();
    iommu.bind_device(b, dev_b).unwrap();
    assert_eq!(iommu.device_count(), 2);
    assert_eq!(iommu.domain_for_device(dev_a), Some(a));
    assert_eq!(iommu.translate_device(dev_a, 0x1000), Some(0x8000));
    assert_eq!(iommu.translate_device(dev_b, 0x1000), Some(0xC000));
    // An unbound device sees nothing.
    let unbound = DeviceId::from_u32(0x0000_0400);
    assert_eq!(iommu.translate_device(unbound, 0x1000), None);
    assert!(iommu.stats().faults >= 1);
    assert!(iommu.unbind_device(dev_a));
    assert!(!iommu.unbind_device(dev_a));
    assert_eq!(iommu.translate_device(dev_a, 0x1000), None);
}

#[test]
fn device_binding_bounds_and_lifecycle() {
    let mut iommu = model();
    let a = domain_of(&mut iommu);
    let unknown = DomainId::from_u32(0xFFFF);
    assert_eq!(
        iommu.bind_device(unknown, DeviceId::from_u32(1)),
        Err(IommuError::UnknownDomain)
    );
    iommu.bind_device(a, DeviceId::from_u32(1)).unwrap();
    assert_eq!(
        iommu.bind_device(a, DeviceId::from_u32(1)),
        Err(IommuError::AlreadyBound)
    );
    // Destroying the domain unbinds its devices.
    iommu.destroy_domain(a);
    assert_eq!(iommu.domain_for_device(DeviceId::from_u32(1)), None);
    assert_eq!(iommu.device_count(), 0);
}

#[test]
fn quota_is_enforced_per_domain() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    let pages = MAX_ENTRIES_PER_DOMAIN as u64;
    assert_eq!(
        iommu.map(d, 0x100_0000, 0x100_0000, pages * PAGE, perms()),
        Ok(pages)
    );
    assert_eq!(iommu.mapped_entries(d), Some(MAX_ENTRIES_PER_DOMAIN));
    assert_eq!(
        iommu.map(d, 0x200_0000, 0x200_0000, PAGE, perms()),
        Err(IommuError::QuotaExceeded)
    );
    // The failed mapping left nothing behind.
    assert_eq!(iommu.mapped_entries(d), Some(MAX_ENTRIES_PER_DOMAIN));
    // Another domain has its own quota.
    let other = domain_of(&mut iommu);
    assert_eq!(iommu.map(other, 0x1000, 0x8000, PAGE, perms()), Ok(1));
}

#[test]
fn too_many_domains_is_refused() {
    let mut iommu = model();
    for _ in 0..MAX_DOMAINS {
        iommu.create_domain().expect("domain within the bound");
    }
    assert_eq!(iommu.domain_count(), MAX_DOMAINS);
    assert_eq!(iommu.create_domain(), Err(IommuError::TooManyDomains));
}

#[test]
fn adversarial_ranges_are_rejected_without_panic() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    let cases = [
        (0u64, 0u64, 0u64),
        (0x1001, 0x8000, PAGE),
        (0x1000, 0x8001, PAGE),
        (0x1000, 0x8000, PAGE + 1),
        (MAX_ADDRESS - PAGE + 1, 0x8000, 2 * PAGE),
        (0x1000, MAX_ADDRESS - PAGE + 1, 2 * PAGE),
        (u64::MAX & !(PAGE - 1), 0, PAGE),
    ];
    for (gpa, hpa, len) in cases {
        assert_eq!(
            iommu.map(d, gpa, hpa, len, perms()),
            Err(IommuError::InvalidRange),
            "gpa={gpa:#x} hpa={hpa:#x} len={len:#x}"
        );
    }
    // Unknown domains never panic and report a typed error.
    let unknown = DomainId::from_u32(0xFFFF);
    assert_eq!(
        iommu.map(unknown, 0x1000, 0x8000, PAGE, perms()),
        Err(IommuError::UnknownDomain)
    );
    assert_eq!(iommu.translate(unknown, 0x1000), None);
    assert_eq!(
        iommu.unmap(unknown, 0x1000, PAGE),
        Err(IommuError::UnknownDomain)
    );
    assert_eq!(iommu.mapped_entries(unknown), None);
    assert_eq!(iommu.mapped_pages(unknown), None);
    assert!(iommu.entries(unknown).is_none());
}

#[test]
fn clear_keeps_domains_but_drops_mappings() {
    let mut iommu = model();
    let a = domain_of(&mut iommu);
    let b = domain_of(&mut iommu);
    iommu.map(a, 0x1000, 0x8000, PAGE, perms()).unwrap();
    iommu
        .map_2m(b, 0x200_0000, 0x4000_0000, TWO_M, perms())
        .unwrap();
    iommu.bind_device(a, DeviceId::from_u32(7)).unwrap();
    iommu.clear();
    assert_eq!(iommu.domain_count(), 2);
    assert_eq!(iommu.mapped_entries(a), Some(0));
    assert_eq!(iommu.mapped_pages(b), Some(0));
    assert_eq!(iommu.translate(a, 0x1000), None);
    // Device bindings survive `clear`.
    assert_eq!(iommu.domain_for_device(DeviceId::from_u32(7)), Some(a));
    // `destroy` resets everything.
    iommu.destroy();
    assert_eq!(iommu.domain_count(), 0);
    assert_eq!(iommu.device_count(), 0);
    assert_eq!(iommu.stats().mapped_pages, 0);
}

#[test]
fn entries_snapshot_is_sorted_and_deterministic() {
    fn feed(iommu: &mut IommuModel, d: DomainId) {
        // Deliberately out of order: the snapshot must be ascending because
        // the in-memory table is a BTreeMap.
        iommu.map(d, 0x5000, 0x9000, PAGE, perms()).unwrap();
        iommu.map(d, 0x1000, 0x8000, PAGE, perms()).unwrap();
        iommu
            .map_2m(d, 0x200_0000, 0x4000_0000, TWO_M, perms())
            .unwrap();
        iommu.map(d, 0x3000, 0xA000, PAGE, perms()).unwrap();
    }

    let mut first = model();
    let da = domain_of(&mut first);
    feed(&mut first, da);
    let mut second = model();
    let db = domain_of(&mut second);
    feed(&mut second, db);

    let a: Vec<IommuEntry> = first.entries(da).expect("entries");
    let b: Vec<IommuEntry> = second.entries(db).expect("entries");
    assert_eq!(a, b);
    assert_eq!(
        a.iter().map(|entry| entry.gpa).collect::<Vec<_>>(),
        vec![0x1000, 0x3000, 0x5000, 0x200_0000]
    );
    assert_eq!(a[0].hpa, 0x8000);
    assert_eq!(a[0].size, LeafSize::Page4K);
    assert_eq!(a[3].size, LeafSize::Page2M);
}

#[test]
fn permissions_are_preserved_and_reported() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    let read_only = Perms::read_execute();
    iommu.map(d, 0x1000, 0x8000, PAGE, read_only).unwrap();
    let entry = iommu.translate_entry(d, 0x1000).expect("translation");
    assert_eq!(entry.perms, read_only);
    assert!(entry.perms.read);
    assert!(entry.perms.execute);
    assert!(!entry.perms.write);
    let snapshot = iommu.entries(d).expect("entries");
    assert_eq!(snapshot[0].perms, read_only);
}

#[test]
fn statistics_are_cumulative_and_saturating() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, 3 * PAGE, perms()).unwrap();
    iommu
        .map_2m(d, 0x200_0000, 0x4000_0000, TWO_M, perms())
        .unwrap();
    iommu.translate(d, 0x1000);
    iommu.translate(d, 0x2000);
    iommu.translate(d, 0x9000);
    iommu.unmap(d, 0x1000, PAGE).unwrap();
    let stats = iommu.stats();
    assert_eq!(stats.mapped_pages, 3 + 512);
    assert_eq!(stats.unmapped_pages, 1);
    assert_eq!(stats.translations, 2);
    assert_eq!(stats.faults, 1);
    // The counters never decrease on destroy/clear.
    iommu.clear();
    assert_eq!(iommu.stats(), stats);
}

#[test]
fn architectural_end_boundaries_are_accepted_but_crossings_are_rejected() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    let last_iova = MAX_ADDRESS - PAGE;
    let last_hpa = MAX_HPA - PAGE;
    assert_eq!(iommu.map(d, last_iova, last_hpa, PAGE, perms()), Ok(1));
    assert_eq!(
        iommu.translate_entry(d, last_iova + PAGE - 1).unwrap().hpa,
        MAX_HPA - 1
    );
    assert_eq!(
        iommu.map(d, 0, last_hpa, 2 * PAGE, perms()),
        Err(IommuError::InvalidRange)
    );
    assert_eq!(
        iommu.map(d, last_iova, 0, 2 * PAGE, perms()),
        Err(IommuError::InvalidRange)
    );
    assert_eq!(iommu.translate(d, MAX_ADDRESS), None);
    assert_eq!(iommu.mapped_entries(d), Some(1));

    let other = domain_of(&mut iommu);
    let last_large = MAX_HPA - TWO_M;
    assert_eq!(
        iommu.map_2m(other, MAX_ADDRESS - TWO_M, last_large, TWO_M, perms()),
        Ok(512)
    );
    let entry = iommu.translate_entry(other, MAX_ADDRESS - 1).unwrap();
    assert_eq!(entry.hpa, MAX_HPA - 1);
    assert_eq!(entry.size, LeafSize::Page2M);
}

#[test]
fn snapshots_only_contain_aligned_non_overflowing_leaves() {
    let mut iommu = model();
    let d = domain_of(&mut iommu);
    iommu.map(d, 0x1000, 0x8000, 2 * PAGE, perms()).unwrap();
    iommu
        .map_2m(d, 0x20_0000, 0x40_0000, TWO_M, perms())
        .unwrap();
    for entry in iommu.entries(d).unwrap() {
        assert_eq!(entry.gpa % entry.size.bytes(), 0);
        assert_eq!(entry.hpa % entry.size.bytes(), 0);
        assert!(entry.end() <= MAX_ADDRESS);
        assert!(entry.hpa.checked_add(entry.size.bytes()).unwrap() <= MAX_HPA);
    }

    let diagnostic = IommuEntry {
        gpa: u64::MAX,
        hpa: u64::MAX,
        size: LeafSize::Page4K,
        perms: perms(),
    };
    assert_eq!(diagnostic.end(), u64::MAX);
}

#[test]
fn per_device_translation_and_snapshot_follow_the_binding() {
    let mut iommu = model();
    let a = domain_of(&mut iommu);
    let b = domain_of(&mut iommu);
    let device = DeviceId::from_u32(0x1234);
    iommu.map(a, 0x1000, 0x8000, PAGE, perms()).unwrap();
    iommu
        .map_2m(b, 0x20_0000, 0x40_0000, TWO_M, Perms::read_execute())
        .unwrap();
    assert_eq!(iommu.entries_for_device(device), None);
    iommu.bind_device(a, device).unwrap();
    assert_eq!(iommu.entries_for_device(device), iommu.entries(a));
    let translated = iommu.translate_device_entry(device, 0x1000).unwrap();
    assert_eq!(translated.hpa, 0x8000);
    assert_eq!(translated.size, LeafSize::Page4K);

    assert!(iommu.unbind_device(device));
    iommu.bind_device(b, device).unwrap();
    assert_eq!(iommu.entries_for_device(device), iommu.entries(b));
    let translated = iommu.translate_device_entry(device, 0x20_0000).unwrap();
    assert_eq!(translated.hpa, 0x40_0000);
    assert_eq!(translated.size, LeafSize::Page2M);
    assert!(!translated.perms.write);

    iommu.destroy_domain(b);
    assert_eq!(iommu.entries_for_device(device), None);
    assert_eq!(iommu.translate_device_entry(device, 0x1000), None);
}

#[test]
fn passthrough_device_identity_translates_with_permissions() {
    let mut iommu = model();
    let device = DeviceId(0x42);
    let read_only = Perms {
        read: true,
        write: false,
        execute: false,
    };
    assert_eq!(iommu.enable_passthrough(device, read_only), Ok(()));
    assert!(iommu.is_passthrough(device));
    assert_eq!(iommu.passthrough_count(), 1);
    assert_eq!(iommu.device_count(), 1);
    assert_eq!(iommu.passthrough_perms(device), Some(read_only));
    assert_eq!(iommu.domain_for_device(device), None);
    assert_eq!(iommu.entries_for_device(device), Some(Vec::new()));
    // Identity translation inside the 48-bit device-visible range.
    assert_eq!(iommu.translate_device(device, 0x1234_5000), Some(0x1234_5000));
    assert_eq!(iommu.translate_device(device, 0), Some(0));
    assert_eq!(iommu.translate_device(device, MAX_ADDRESS), None);
    assert_eq!(iommu.translate_device_access(device, 0x2000, Access::Read), Some(0x2000));
    assert_eq!(iommu.translate_device_access(device, 0x2000, Access::Write), None);
    let entry = iommu
        .translate_device_entry(device, 0x3000)
        .expect("passthrough entry");
    assert_eq!(entry.hpa, 0x3000);
    assert_eq!(entry.size, LeafSize::Page4K);
    assert_eq!(entry.perms, read_only);
    // Disabling restores the "unbound device" fault behavior.
    assert!(iommu.disable_passthrough(device));
    assert!(!iommu.disable_passthrough(device));
    assert_eq!(iommu.device_count(), 0);
    assert_eq!(iommu.translate_device(device, 0x2000), None);
}

#[test]
fn passthrough_and_domain_binding_are_mutually_exclusive() {
    let mut iommu = model();
    let device = DeviceId(7);
    let domain = domain_of(&mut iommu);
    assert_eq!(iommu.bind_device(domain, device), Ok(()));
    assert_eq!(
        iommu.enable_passthrough(device, perms()),
        Err(IommuError::AlreadyBound)
    );
    assert!(!iommu.is_passthrough(device));
    assert!(iommu.unbind_device(device));
    assert_eq!(iommu.enable_passthrough(device, perms()), Ok(()));
    assert_eq!(iommu.enable_passthrough(device, perms()), Err(IommuError::AlreadyBound));
    assert_eq!(iommu.bind_device(domain, device), Err(IommuError::AlreadyBound));
    // Destroying a domain does not affect passthrough devices.
    iommu.destroy_domain(domain);
    assert!(iommu.is_passthrough(device));
    // clear() leaves passthrough mode intact; destroy() clears everything.
    iommu.clear();
    assert!(iommu.is_passthrough(device));
    iommu.destroy();
    assert!(!iommu.is_passthrough(device));
    assert_eq!(iommu.device_count(), 0);
}

#[test]
fn snapshot_roundtrips_domains_mappings_devices_and_passthrough() {
    let mut iommu = model();
    let domain = domain_of(&mut iommu);
    let device = DeviceId(0x10);
    assert_eq!(iommu.bind_device(domain, device), Ok(()));
    assert_eq!(iommu.map(domain, 0x1000, 0x20_0000, PAGE, perms()), Ok(1));
    assert_eq!(
        iommu.map_2m(domain, TWO_M, 0x40_0000, TWO_M, Perms::read_execute()),
        Ok(512)
    );
    let passthrough = DeviceId(0x20);
    assert_eq!(iommu.enable_passthrough(passthrough, perms()), Ok(()));
    let snapshot = iommu.snapshot();
    assert_eq!(snapshot.domains.len(), 1);
    assert_eq!(snapshot.domains[0].entries.len(), 2);
    assert_eq!(snapshot.devices, alloc::vec![(device, domain)]);
    assert_eq!(snapshot.passthrough, alloc::vec![(passthrough, perms())]);
    let restored = IommuModel::from_snapshot(&snapshot).expect("valid snapshot");
    assert_eq!(restored.snapshot(), snapshot);
    // Translation behavior is preserved after restoration.
    let mut restored = restored;
    assert_eq!(restored.stats(), snapshot.stats);
    assert_eq!(restored.translate_device(device, 0x1234), Some(0x20_0234));
    assert_eq!(
        restored.translate_device_access(device, 0x20_0000, Access::Read),
        Some(0x40_0000)
    );
    assert_eq!(
        restored.translate_device_access(device, 0x20_0000, Access::Write),
        None
    );
    assert_eq!(restored.translate_device(passthrough, 0x9000), Some(0x9000));
    assert_eq!(restored.passthrough_count(), 1);
    assert_eq!(restored.device_count(), 2);
}

#[test]
fn msi_remapping_and_fault_queue_roundtrip_in_snapshot() {
    let mut iommu = model();
    iommu.set_interrupt_remapping(true);
    assert!(iommu.interrupt_remapping_enabled());
    let device = DeviceId(0x33);
    let route = MsiRoute {
        address: 0xFEE0_3000,
        data: 0x44,
    };
    assert_eq!(iommu.map_msi(device, 0x41, route), Ok(()));
    assert_eq!(iommu.translate_msi(device, 0x41), Some(route));
    // Missing route queues an interrupt fault.
    assert_eq!(iommu.translate_msi(device, 0x42), None);
    assert_eq!(iommu.queued_faults(), 1);
    let domain = domain_of(&mut iommu);
    assert_eq!(iommu.bind_device(domain, device), Ok(()));
    let read_only = Perms {
        read: true,
        write: false,
        execute: false,
    };
    assert_eq!(iommu.map(domain, 0x1000, 0x20_0000, PAGE, read_only), Ok(1));
    // Permission and translation faults are queued too.
    assert_eq!(
        iommu.translate_device_access(device, 0x1000, Access::Write),
        None
    );
    assert_eq!(iommu.translate_device(device, 0x9000), None);
    assert_eq!(iommu.queued_faults(), 3);
    let first = iommu.next_fault().expect("interrupt fault");
    assert_eq!(first.kind, FaultKind::Interrupt);
    let second = iommu.next_fault().expect("permission fault");
    assert_eq!(second.kind, FaultKind::Permission);
    assert_eq!(second.access, Some(Access::Write));
    let third = iommu.next_fault().expect("translation fault");
    assert_eq!(third.kind, FaultKind::Translation);
    // Snapshot preserves the interrupt-remapping table and queued faults.
    assert_eq!(iommu.map_msi(device, 0x50, route), Ok(()));
    assert_eq!(iommu.translate_msi(device, 0x42), None);
    let snapshot = iommu.snapshot();
    let mut restored = IommuModel::from_snapshot(&snapshot).expect("valid snapshot");
    assert_eq!(restored.snapshot(), snapshot);
    assert_eq!(restored.translate_msi(device, 0x41), Some(route));
    assert_eq!(restored.next_fault().map(|f| f.kind), Some(FaultKind::Interrupt));
    assert!(restored.unmap_msi(device, 0x50));
    assert!(!restored.unmap_msi(device, 0x50));
}

#[test]
fn malformed_iommu_snapshots_are_rejected() {
    let mut iommu = model();
    let domain = domain_of(&mut iommu);
    let device = DeviceId(1);
    assert_eq!(iommu.bind_device(domain, device), Ok(()));
    assert_eq!(iommu.map(domain, 0x1000, 0x2000, PAGE, perms()), Ok(1));
    let good = iommu.snapshot();

    // Context entry referencing an unknown domain.
    let mut bad = good.clone();
    bad.devices[0].1 = DomainId(99);
    assert_eq!(
        IommuModel::from_snapshot(&bad).err(),
        Some(IommuError::UnknownDomain)
    );

    // Same device both context-bound and passthrough.
    let mut bad = good.clone();
    bad.passthrough.push((device, perms()));
    assert_eq!(
        IommuModel::from_snapshot(&bad).err(),
        Some(IommuError::AlreadyBound)
    );

    // Overlapping leaves in one domain.
    let mut bad = good.clone();
    let duplicate = bad.domains[0].entries[0];
    bad.domains[0].entries.push(duplicate);
    assert_eq!(
        IommuModel::from_snapshot(&bad).err(),
        Some(IommuError::Overlap)
    );

    // Misaligned 2 MiB leaf.
    let mut bad = good.clone();
    bad.domains[0].entries[0].size = LeafSize::Page2M;
    assert_eq!(
        IommuModel::from_snapshot(&bad).err(),
        Some(IommuError::InvalidRange)
    );

    // Too many domains.
    let mut bad = good.clone();
    for id in 0..=MAX_DOMAINS {
        bad.domains.push(iommu::IommuDomainSnapshot {
            id: DomainId(1000 + id as u32),
            entries: Vec::new(),
        });
    }
    assert_eq!(
        IommuModel::from_snapshot(&bad).err(),
        Some(IommuError::TooManyDomains)
    );
}
