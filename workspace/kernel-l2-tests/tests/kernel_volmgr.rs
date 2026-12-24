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
//! L2 : logical volume manager, verbatim kernel module.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../kernel/src/hardware/storage/volmgr.rs"]
mod volmgr;

use alloc::vec::Vec;
use volmgr::{VolumeError, VolumeGroup};

#[test]
fn mirrored_volume_extents_stay_on_distinct_pvs() {
    let mut vg = VolumeGroup::new(8).unwrap();
    vg.add_pv(0, 4).unwrap();
    vg.add_pv(1, 4).unwrap();
    vg.add_pv(2, 4).unwrap();

    let lv = vg.create_lv("data", 4, 3).unwrap();
    let vol = vg.lv(lv).unwrap();
    assert_eq!(vol.extent_count(), 4);
    assert_eq!(vol.copies(), 3);
    for lp in 0..4 {
        let copies = vol.mapping(lp).unwrap();
        assert_eq!(copies.len(), 3);
        assert_ne!(copies[0].pv, copies[1].pv);
        assert_ne!(copies[1].pv, copies[2].pv);
        assert_ne!(copies[0].pv, copies[2].pv);
    }
    assert_eq!(vg.free_extents(), 0);
}

#[test]
fn migrating_a_pv_rewrites_every_reference() {
    let mut vg = VolumeGroup::new(8).unwrap();
    vg.add_pv(0, 2).unwrap();
    vg.add_pv(1, 2).unwrap();
    vg.add_pv(2, 4).unwrap();

    let lv = vg.create_lv("data", 2, 2).unwrap();
    let snap = vg.snapshot_lv(lv, "snap").unwrap();
    let before: Vec<Vec<volmgr::PhysicalExtent>> = (0..2)
        .map(|lp| vg.lv(lv).unwrap().mapping(lp).unwrap().to_vec())
        .collect();
    let on_pv0 = vg
        .lv(lv)
        .unwrap()
        .extents()
        .iter()
        .flat_map(|extent| extent.copies())
        .filter(|extent| extent.pv == 0)
        .count() as u64;
    assert_eq!(on_pv0, 1);
    // Destination 2 already mirrors one of the extents on PV 0.
    assert_eq!(
        vg.migrate_pv(0, 2).unwrap_err(),
        VolumeError::MirrorConflict
    );

    let moved = vg.migrate_pv(0, 1).unwrap();
    assert_eq!(moved, on_pv0);
    assert_eq!(vg.pv_free(0), Some(2));
    assert_eq!(vg.pv_free(1), Some(1 - moved));

    for lp in 0..2usize {
        let copies = vg.lv(lv).unwrap().mapping(lp as u64).unwrap();
        assert!(copies.iter().all(|extent| extent.pv != 0));
        assert_ne!(copies[0].pv, copies[1].pv);
        assert_eq!(
            vg.lv(snap).unwrap().mapping(lp as u64).unwrap(),
            copies,
            "snapshot must follow the origin"
        );
        assert_eq!(copies.len(), before[lp].len());
    }
    assert_eq!(vg.pv_free(2), Some(2));
}

#[test]
fn snapshot_and_copy_on_write_keep_originals_intact() {
    let mut vg = VolumeGroup::new(4).unwrap();
    vg.add_pv(10, 2).unwrap();
    vg.add_pv(11, 2).unwrap();

    let origin = vg.create_lv("origin", 2, 1).unwrap();
    let snap = vg.snapshot_lv(origin, "snap").unwrap();
    let origin_before: Vec<Vec<volmgr::PhysicalExtent>> = (0..2)
        .map(|lp| vg.lv(origin).unwrap().mapping(lp).unwrap().to_vec())
        .collect();
    assert_eq!(vg.lv(snap).unwrap().origin(), Some(origin));

    let outcome = vg.break_sharing(origin, 0).unwrap();
    assert_eq!(outcome.copied, 1);
    assert_eq!(outcome.private, 0);

    let origin_lp0 = vg.lv(origin).unwrap().mapping(0).unwrap();
    let snap_lp0 = vg.lv(snap).unwrap().mapping(0).unwrap();
    assert_ne!(origin_lp0, snap_lp0);
    assert_eq!(snap_lp0, origin_before[0].as_slice());
    assert_eq!(
        vg.lv(origin).unwrap().mapping(1),
        vg.lv(snap).unwrap().mapping(1)
    );

    vg.delete_lv(origin).unwrap();
    assert_eq!(vg.free_extents(), 2);
    assert_eq!(vg.lv(snap).unwrap().extent_count(), 2);
    vg.delete_lv(snap).unwrap();
    assert_eq!(vg.free_extents(), 4);
}

#[test]
fn invalid_requests_are_rejected() {
    assert_eq!(
        VolumeGroup::new(0).unwrap_err(),
        VolumeError::InvalidExtentSize
    );

    let mut vg = VolumeGroup::new(1).unwrap();
    vg.add_pv(0, 2).unwrap();
    assert_eq!(vg.add_pv(0, 2).unwrap_err(), VolumeError::DuplicatePv);
    assert_eq!(
        vg.create_lv("bad", 1, 2).unwrap_err(),
        VolumeError::NotEnoughPvs
    );
    assert_eq!(vg.create_lv("", 1, 1).unwrap_err(), VolumeError::EmptyName);
    assert_eq!(
        vg.create_lv("bad", 1, 4).unwrap_err(),
        VolumeError::InvalidCopies
    );
    assert_eq!(
        vg.create_lv("bad", 1, 0).unwrap_err(),
        VolumeError::InvalidCopies
    );

    let lv = vg.create_lv("ok", 1, 1).unwrap();
    assert_eq!(
        vg.create_lv("ok", 1, 1).unwrap_err(),
        VolumeError::DuplicateName
    );
    assert_eq!(vg.remove_pv(0).unwrap_err(), VolumeError::PvBusy);
    assert_eq!(vg.migrate_pv(0, 0).unwrap_err(), VolumeError::SamePv);
    assert_eq!(vg.migrate_pv(0, 7).unwrap_err(), VolumeError::UnknownPv);
    assert_eq!(vg.break_sharing(lv, 9).unwrap_err(), VolumeError::UnknownLp);
    assert_eq!(vg.snapshot_lv(77, "s").unwrap_err(), VolumeError::UnknownLv);
    assert_eq!(
        vg.extend_lv(lv, 2).unwrap_err(),
        VolumeError::InsufficientSpace
    );

    vg.delete_lv(lv).unwrap();
    assert_eq!(vg.free_extents(), 2);
    assert!(vg.remove_pv(0).is_ok());
}
