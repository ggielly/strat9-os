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
//! Kernel-stamped IPC call credentials.
//!
//! A synchronous call carries a [`CallCred`] captured from the calling task
//! by the kernel. The server never trusts a credential supplied by the
//! caller: it receives the snapshot the kernel took when the call entered
//! the kernel. This separates "who claims to call" from "who the kernel
//! knows is calling".

use crate::{
    privilege::{Privilege, PrivilegeSet},
    process::Task,
};

/// Immutable snapshot of a caller's identity and effective privileges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallCred {
    /// Silo namespace identifier of the caller.
    pub sid: u32,
    /// Process identifier of the caller.
    pub pid: u32,
    /// Real user identifier.
    pub uid: u32,
    /// Effective user identifier.
    pub euid: u32,
    /// Real group identifier.
    pub gid: u32,
    /// Effective group identifier.
    pub egid: u32,
    /// Effective action privileges at call time.
    pub privileges: PrivilegeSet,
}

impl CallCred {
    /// Builds credentials from explicit fields.
    pub const fn new(
        sid: u32,
        pid: u32,
        uid: u32,
        euid: u32,
        gid: u32,
        egid: u32,
        privileges: PrivilegeSet,
    ) -> Self {
        Self {
            sid,
            pid,
            uid,
            euid,
            gid,
            egid,
            privileges,
        }
    }

    /// Captures credentials from a task.
    pub fn from_task(task: &Task) -> Self {
        use core::sync::atomic::Ordering;
        let state = task.privilege_state();
        Self {
            sid: task.silo_id.load(Ordering::Relaxed),
            pid: task.pid,
            uid: task.uid.load(Ordering::Relaxed),
            euid: task.euid.load(Ordering::Relaxed),
            gid: task.gid.load(Ordering::Relaxed),
            egid: task.egid.load(Ordering::Relaxed),
            privileges: state.effective(),
        }
    }

    /// Captures credentials from the running task, if any.
    pub fn current() -> Option<Self> {
        crate::process::current_task_clone().map(|task| Self::from_task(&task))
    }

    /// Returns `true` when the effective user is root.
    pub fn is_root(&self) -> bool {
        self.euid == 0
    }

    /// Returns `true` when the caller effectively holds `privilege`,
    /// including through a parent privilege.
    pub fn has_privilege(&self, privilege: Privilege) -> bool {
        self.privileges.covers(&PrivilegeSet::single(privilege))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privilege::PrivilegeSet;

    #[test]
    fn credentials_carry_effective_privileges() {
        let privileges =
            PrivilegeSet::from_privileges(&[Privilege::NetworkAdmin, Privilege::Audit]);
        let cred = CallCred::new(3, 42, 1000, 0, 100, 100, privileges);
        assert_eq!(cred.sid, 3);
        assert_eq!(cred.pid, 42);
        assert!(cred.is_root());
        assert!(cred.has_privilege(Privilege::NetworkRaw));
        assert!(cred.has_privilege(Privilege::Audit));
        assert!(!cred.has_privilege(Privilege::Iommu));
    }

    #[test]
    fn unprivileged_credentials_hold_nothing() {
        let cred = CallCred::new(1, 7, 1000, 1000, 1000, 1000, PrivilegeSet::EMPTY);
        assert!(!cred.is_root());
        for privilege in Privilege::ALL {
            assert!(!cred.has_privilege(privilege));
        }
    }
}
