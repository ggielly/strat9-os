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
//! Role-based access control over action privileges.
//!
//! A [`Role`] is a named bundle of privileges. Assigning a role to a user
//! within a [`Domain`] grants its privileges only in that domain; domain `0`
//! is the global domain inherited by every domain. Effective privileges are
//! the union of the roles assigned for the requested domain and the global
//! ones, evaluated through the privilege hierarchy.

use crate::privilege::{Privilege, PrivilegeSet};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};

/// Domain inherited by every other domain.
pub const GLOBAL_DOMAIN: u32 = 0;

/// Errors returned by RBAC operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RbacError {
    /// A role with this name already exists.
    #[error("role already exists")]
    DuplicateRole,
    /// No role with this name.
    #[error("unknown role")]
    UnknownRole,
}

/// Named bundle of privileges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// Role name.
    pub name: String,
    /// Privileges granted by the role.
    pub privileges: PrivilegeSet,
}

/// Roles and their per-domain assignments.
#[derive(Debug, Default)]
pub struct RbacPolicy {
    roles: BTreeMap<String, Role>,
    assignments: BTreeMap<(u32, String, u32), ()>,
}

impl RbacPolicy {
    /// Creates an empty policy.
    pub fn new() -> Self {
        Self::default()
    }

    /// Defines a new role.
    pub fn define_role(&mut self, name: &str, privileges: PrivilegeSet) -> Result<(), RbacError> {
        if self.roles.contains_key(name) {
            return Err(RbacError::DuplicateRole);
        }
        self.roles.insert(
            name.to_string(),
            Role {
                name: name.to_string(),
                privileges,
            },
        );
        Ok(())
    }

    /// Looks up a role.
    pub fn role(&self, name: &str) -> Option<&Role> {
        self.roles.get(name)
    }

    /// Removes a role and all its assignments.
    pub fn remove_role(&mut self, name: &str) -> Result<(), RbacError> {
        self.roles.remove(name).ok_or(RbacError::UnknownRole)?;
        self.assignments.retain(|(_, role, _), _| role != name);
        Ok(())
    }

    /// Grants `role` to `user` inside `domain`.
    pub fn assign(&mut self, user: u32, role: &str, domain: u32) -> Result<(), RbacError> {
        if !self.roles.contains_key(role) {
            return Err(RbacError::UnknownRole);
        }
        self.assignments
            .insert((user, role.to_string(), domain), ());
        Ok(())
    }

    /// Revokes a role assignment.
    pub fn revoke(&mut self, user: u32, role: &str, domain: u32) -> bool {
        self.assignments
            .remove(&(user, role.to_string(), domain))
            .is_some()
    }

    /// Effective privileges of `user` inside `domain`.
    pub fn effective_privileges(&self, user: u32, domain: u32) -> PrivilegeSet {
        let mut set = PrivilegeSet::EMPTY;
        for ((assigned_user, role_name, assigned_domain), ()) in &self.assignments {
            if *assigned_user != user {
                continue;
            }
            if *assigned_domain != domain && *assigned_domain != GLOBAL_DOMAIN {
                continue;
            }
            if let Some(role) = self.roles.get(role_name) {
                set = set.union(&role.privileges);
            }
        }
        set
    }

    /// Returns `true` when `user` may exercise `privilege` in `domain`.
    pub fn can(&self, user: u32, domain: u32, privilege: Privilege) -> bool {
        self.effective_privileges(user, domain)
            .covers(&PrivilegeSet::single(privilege))
    }

    /// Role names assigned to `user` (all domains).
    pub fn roles_of(&self, user: u32) -> Vec<&str> {
        let mut names = BTreeSet::new();
        for (assigned_user, role_name, _) in self.assignments.keys() {
            if *assigned_user == user {
                names.insert(role_name.as_str());
            }
        }
        names.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(privileges: &[Privilege]) -> PrivilegeSet {
        PrivilegeSet::from_privileges(privileges)
    }

    #[test]
    fn roles_and_assignments_are_validated() {
        let mut rbac = RbacPolicy::new();
        rbac.define_role("net", set(&[Privilege::NetworkAdmin]))
            .unwrap();
        assert_eq!(
            rbac.define_role("net", set(&[])),
            Err(RbacError::DuplicateRole)
        );
        assert_eq!(rbac.assign(1, "missing", 0), Err(RbacError::UnknownRole));
        assert!(rbac.role("net").is_some());
        rbac.assign(1, "net", GLOBAL_DOMAIN).unwrap();
        assert_eq!(rbac.roles_of(1), alloc::vec!["net"]);
        assert!(rbac.roles_of(2).is_empty());
        assert!(rbac.revoke(1, "net", GLOBAL_DOMAIN));
        assert!(!rbac.revoke(1, "net", GLOBAL_DOMAIN));
        assert_eq!(rbac.remove_role("net"), Ok(()));
        assert_eq!(rbac.remove_role("net"), Err(RbacError::UnknownRole));
    }

    #[test]
    fn domain_scoping_and_global_inheritance() {
        let mut rbac = RbacPolicy::new();
        rbac.define_role("storage", set(&[Privilege::StorageAdmin]))
            .unwrap();
        rbac.define_role("audit", set(&[Privilege::Audit])).unwrap();
        rbac.assign(10, "storage", 5).unwrap();
        rbac.assign(10, "audit", GLOBAL_DOMAIN).unwrap();

        assert!(rbac.can(10, 5, Privilege::StorageMigrate));
        assert!(rbac.can(10, 5, Privilege::StorageSnapshot));
        assert!(rbac.can(10, 5, Privilege::Audit));
        // Storage role is not visible outside domain 5, but global audit is.
        assert!(!rbac.can(10, 6, Privilege::StorageMigrate));
        assert!(rbac.can(10, 6, Privilege::Audit));
        // Other users see nothing.
        assert!(!rbac.can(11, 5, Privilege::Audit));
        assert_eq!(rbac.effective_privileges(10, 6), set(&[Privilege::Audit]));
    }

    #[test]
    fn removing_a_role_clears_its_grants() {
        let mut rbac = RbacPolicy::new();
        rbac.define_role("net", set(&[Privilege::NetworkRaw]))
            .unwrap();
        rbac.assign(1, "net", 0).unwrap();
        assert!(rbac.can(1, 0, Privilege::NetworkRaw));
        rbac.remove_role("net").unwrap();
        assert!(!rbac.can(1, 0, Privilege::NetworkRaw));
        assert!(rbac.roles_of(1).is_empty());
    }
}
