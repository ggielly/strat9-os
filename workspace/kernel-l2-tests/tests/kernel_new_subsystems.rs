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
//! L2 : additional kernel subsystems, compiled verbatim.
#![allow(dead_code)]
extern crate alloc;

#[path = "../../kernel/src/privilege.rs"]
mod privilege;

mod sync {
    pub use kernel_l2_tests::sync::*;
}

mod syscall {
    pub mod error {
        pub use kernel_l2_tests::syscall::error::*;
    }
}

mod vfs {
    pub mod scheme {
        pub use kernel_l2_tests::vfs::scheme::*;
    }
}

mod process {
    use alloc::sync::Arc;
    use core::sync::atomic::AtomicU32;

    pub struct Task {
        pub pid: u32,
        pub silo_id: AtomicU32,
        pub uid: AtomicU32,
        pub euid: AtomicU32,
        pub gid: AtomicU32,
        pub egid: AtomicU32,
    }

    impl Task {
        pub fn privilege_state(&self) -> crate::privilege::PrivilegeState {
            crate::privilege::PrivilegeState::unconfined()
        }
    }

    pub fn current_task_clone() -> Option<Arc<Task>> {
        None
    }
}

#[path = "../../kernel/src/package.rs"]
mod package;

#[path = "../../kernel/src/config_store.rs"]
mod config_store;

#[path = "../../kernel/src/silo/checkpoint.rs"]
mod checkpoint;

#[path = "../../kernel/src/rbac.rs"]
mod rbac;

#[path = "../../kernel/src/nvlist.rs"]
mod nvlist;

#[path = "../../kernel/src/kstat.rs"]
mod kstat;

#[path = "../../kernel/src/memory/vmem.rs"]
mod vmem;

#[path = "../../kernel/src/service.rs"]
mod service;

#[path = "../../kernel/src/process/topology.rs"]
mod topology;

#[path = "../../kernel/src/process/sched_classes/fifo_mode.rs"]
mod fifo_mode;

#[path = "../../kernel/src/live_update.rs"]
mod live_update;

#[path = "../../kernel/src/ipc/semset.rs"]
mod semset;

#[path = "../../kernel/src/ipc/cred.rs"]
mod cred;

#[path = "../../kernel/src/trace/probes.rs"]
mod probes;

#[path = "../../kernel/src/vfs/tombstone.rs"]
mod tombstone;

#[test]
fn tombstone_scheme_rejects_io_but_releases_handles() {
    use kernel_l2_tests::syscall::error::SyscallError;
    use kernel_l2_tests::vfs::scheme::Scheme;
    let scheme = tombstone::TombstoneScheme::new();
    assert_eq!(
        scheme.open("/x", kernel_l2_tests::vfs::scheme::OpenFlags::READ).unwrap_err(),
        SyscallError::NotFound
    );
    let mut buf = [0u8; 8];
    assert_eq!(scheme.read(1, 0, &mut buf).unwrap_err(), SyscallError::NotFound);
    assert_eq!(scheme.write(1, 0, &buf).unwrap_err(), SyscallError::NotFound);
    assert_eq!(scheme.sync(1).unwrap_err(), SyscallError::NotFound);
    assert_eq!(scheme.close(1), Ok(()));
}

#[test]
fn nvlist_forward_compatible_payload_survives_round_trip() {
    let mut list = nvlist::NvList::new();
    list.put_str("service", "http")
        .put_u32("port", 8080)
        .put_bool("tls", true);
    let bytes = list.encode().unwrap();
    let decoded = nvlist::NvList::decode(&bytes).unwrap();
    assert_eq!(decoded.get_str("service"), Some("http"));
    assert_eq!(decoded.get_u32("port"), Some(8080));
    assert_eq!(decoded.get_bool("tls"), Some(true));
}

#[test]
fn semaphore_set_and_undo_journal_end_to_end() {
    let mut set = semset::SemaphoreSet::new(3, &[1, 0, 2]).unwrap();
    let mut log = semset::UndoLog::new();
    assert!(set
        .try_semop(
            &[
                semset::SemOp::new(0, 1, semset::SEM_UNDO),
                semset::SemOp::new(1, 1, 0),
            ],
            Some(&mut log),
        )
        .is_ok());
    assert_eq!(set.values(), &[2, 1, 2]);
    assert_eq!(set.apply_undo(&mut log), 1);
    assert_eq!(set.values(), &[1, 1, 2]);
    assert!(log.is_empty());
}

#[test]
fn kstat_format_all_lists_objects() {
    let mut reg = kstat::KstatRegistry::new();
    let cpu = kstat::KstatKey::new("priv", 0, "syscalls");
    let vm = kstat::KstatKey::new("vm", 0, "pages");
    reg.add_u64(cpu.clone(), "raise", 2).unwrap();
    reg.set_str(vm.clone(), "state", "ok");
    let out = reg.format_all();
    assert!(out.contains("priv:0:syscalls:raise=2\n"));
    assert!(out.contains("vm:0:pages:state=ok\n"));
}

#[test]
fn rbac_on_top_of_action_privileges() {
    let mut policy = rbac::RbacPolicy::new();
    policy
        .define_role(
            "operator",
            privilege::PrivilegeSet::single(privilege::Privilege::NetworkAdmin),
        )
        .unwrap();
    policy.assign(7, "operator", 1).unwrap();
    assert!(policy.can(7, 1, privilege::Privilege::NetworkRaw));
    assert!(!policy.can(7, 2, privilege::Privilege::NetworkRaw));
}
