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
//! L2 : action privileges, verbatim kernel module.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../kernel/src/privilege.rs"]
mod privilege;

use privilege::{FilePrivileges, Privilege, PrivilegeError, PrivilegeSet, PrivilegeState};

fn set(privileges: &[Privilege]) -> PrivilegeSet {
    PrivilegeSet::from_privileges(privileges)
}

#[test]
fn unconfined_state_satisfies_every_invariant() {
    let state = PrivilegeState::unconfined();
    assert!(state.validate().is_ok());
    assert_eq!(state.limit().count() as usize, Privilege::ALL.len());
    for privilege in Privilege::ALL {
        assert!(state.has(privilege), "missing {}", privilege.name());
    }
}

#[test]
fn domain_administrator_grants_its_subtree_only() {
    let admin = set(&[Privilege::ProcessAdmin]);
    assert!(admin.covers(&set(&[
        Privilege::ProcessSession,
        Privilege::ProcessPriority,
        Privilege::ProcessInspect,
    ])));
    assert!(!admin.covers(&set(&[Privilege::SysAdmin])));
    assert!(!admin.covers(&set(&[Privilege::NetworkConfig])));
    assert!(!set(&[Privilege::ProcessPriority]).covers(&set(&[Privilege::ProcessSession])));
}

#[test]
fn raising_a_descendant_from_a_permitted_parent_is_allowed() {
    let mut state = PrivilegeState::new(
        PrivilegeSet::EMPTY,
        set(&[Privilege::SecurityAdmin]),
        PrivilegeSet::EMPTY,
        set(&[Privilege::SecurityAdmin]),
    )
    .unwrap();
    state.raise(&set(&[Privilege::SecurityLabel])).unwrap();
    assert!(state.has(Privilege::SecurityLabel));
    assert_eq!(
        state.raise(&set(&[Privilege::Reboot])),
        Err(PrivilegeError::NotPermitted)
    );
}

#[test]
fn revoking_a_parent_revokes_the_subtree_across_all_sets() {
    let mut state = PrivilegeState::unconfined();
    state.revoke(&set(&[Privilege::DeviceAdmin]));
    assert!(!state.has(Privilege::DeviceAccess));
    assert!(!state.has(Privilege::DeviceConfig));
    assert!(!state.limit().contains(Privilege::DeviceAccess));
    assert!(state.has(Privilege::NetworkConfig));
    assert!(state.validate().is_ok());
}

#[test]
fn exec_never_escapes_the_limit() {
    let mut state = PrivilegeState::new(
        PrivilegeSet::EMPTY,
        PrivilegeSet::EMPTY,
        PrivilegeSet::EMPTY,
        PrivilegeSet::full(),
    )
    .unwrap();
    state
        .restrict_limit(set(&[Privilege::StorageMigrate]))
        .unwrap();

    let file = FilePrivileges::new(
        set(&[Privilege::StorageMigrate, Privilege::StorageSnapshot]),
        set(&[Privilege::StorageMigrate]),
        true,
    );
    let exec = state.exec(&file).unwrap();
    assert!(exec.has(Privilege::StorageMigrate));
    assert!(!exec.has(Privilege::StorageSnapshot));
    assert!(exec.permitted().is_subset_of(&exec.limit()));
}

#[test]
fn raw_words_are_stable_and_ordered() {
    let a = set(&[Privilege::SysAdmin, Privilege::StorageSnapshot]);
    let raw = a.as_raw();
    assert_eq!(raw[0] & 1, 1);
    assert_eq!(PrivilegeSet::from_raw(raw), a);
}
