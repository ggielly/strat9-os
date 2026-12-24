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
//! Action privileges.
//!
//! Capabilities ([`crate::capability`]) answer *which object* a task may
//! reach. Privileges answer *which operation* it may perform, independently
//! of object ownership: raw I/O, mounting, setting the clock, configuring
//! devices, raising a real-time priority, and so on.
//!
//! A task holds a [`PrivilegeState`] made of four 256-bit sets
//! ([`PrivilegeSet`]):
//!
//! - **effective**: operations allowed right now;
//! - **permitted**: operations the task may raise back into `effective`;
//! - **inheritable**: operations that survive `exec` and can be combined
//!   with file privileges;
//! - **limit**: upper bound of every other set. It only ever shrinks.
//!
//! Privileges form a forest: holding a parent also grants its descendants
//! ([`PrivilegeSet::closure`]). The hierarchy is evaluated when checking,
//! so removing a child while one of its ancestors is still held does not
//! revoke it; remove the ancestor instead.
//!
//! Invariants (checked by [`PrivilegeState::validate`]):
//!
//! - `effective ⊆ permitted ⊆ limit` (through the hierarchy closure)
//! - `inheritable ⊆ limit`
//!
//! Raising a privilege requires it to be covered by `permitted`. At `exec`,
//! the new sets are computed from the file's [`FilePrivileges`], never from
//! anything that could widen `limit`.

use core::fmt;

/// Number of 64-bit words backing a [`PrivilegeSet`].
pub const PRIVILEGE_WORDS: usize = 4;

/// Highest number of distinct privileges addressable by a [`PrivilegeSet`].
pub const MAX_PRIVILEGES: usize = PRIVILEGE_WORDS * 64;

/// An action privilege.
///
/// Parents are domain administrators: holding one grants every descendant
/// through [`PrivilegeSet::closure`]. Leaf privileges gate a single family
/// of operations.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Privilege {
    /// Kernel and system administration domain.
    SysAdmin = 0,
    /// Direct port I/O, MSR, and unrestricted MMIO access.
    RawIo,
    /// Adjust the system clock.
    Time,
    /// Halt, reboot, or power off the machine.
    Reboot,
    /// Program IOMMU domains and attach devices.
    Iommu,
    /// Load or unload kernel modules.
    ModuleLoad,
    /// Read or purge the kernel audit trail.
    Audit,
    /// Create or destroy IPC namespaces and adjust their limits.
    IpcAdmin,
    /// Use kernel debugging facilities and dump memory.
    Debug,
    /// Filesystem and namespace administration domain.
    FsAdmin,
    /// Mount over a path in the VFS namespace.
    Mount,
    /// Change file ownership or permissions without being the owner.
    FsOwnerOverride,
    /// Adjust filesystem quotas.
    FsQuota,
    /// Device administration domain.
    DeviceAdmin,
    /// Open raw block devices and device nodes.
    DeviceAccess,
    /// Configure or reset hardware devices.
    DeviceConfig,
    /// Network administration domain.
    NetworkAdmin,
    /// Configure interfaces, routes, and packet filters.
    NetworkConfig,
    /// Open raw packet sockets.
    NetworkRaw,
    /// Process administration domain.
    ProcessAdmin,
    /// Inspect or signal tasks outside the caller's session.
    ProcessSession,
    /// Raise real-time priorities or lower nice values past the soft limit.
    ProcessPriority,
    /// Trace or inspect another task's memory and registers.
    ProcessInspect,
    /// Security policy domain.
    SecurityAdmin,
    /// Change silo security parameters and policies.
    SecurityPolicy,
    /// Change security labels and compartments.
    SecurityLabel,
    /// Storage administration domain.
    StorageAdmin,
    /// Migrate extents between physical volumes.
    StorageMigrate,
    /// Create or remove volume snapshots.
    StorageSnapshot,
}

impl Privilege {
    /// Every defined privilege, in declaration order.
    pub const ALL: [Self; 29] = [
        Self::SysAdmin,
        Self::RawIo,
        Self::Time,
        Self::Reboot,
        Self::Iommu,
        Self::ModuleLoad,
        Self::Audit,
        Self::IpcAdmin,
        Self::Debug,
        Self::FsAdmin,
        Self::Mount,
        Self::FsOwnerOverride,
        Self::FsQuota,
        Self::DeviceAdmin,
        Self::DeviceAccess,
        Self::DeviceConfig,
        Self::NetworkAdmin,
        Self::NetworkConfig,
        Self::NetworkRaw,
        Self::ProcessAdmin,
        Self::ProcessSession,
        Self::ProcessPriority,
        Self::ProcessInspect,
        Self::SecurityAdmin,
        Self::SecurityPolicy,
        Self::SecurityLabel,
        Self::StorageAdmin,
        Self::StorageMigrate,
        Self::StorageSnapshot,
    ];

    /// Numeric identifier (`0..MAX_PRIVILEGES`).
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Builds a privilege from its numeric identifier.
    pub const fn from_index(index: u8) -> Option<Self> {
        match index {
            0 => Some(Self::SysAdmin),
            1 => Some(Self::RawIo),
            2 => Some(Self::Time),
            3 => Some(Self::Reboot),
            4 => Some(Self::Iommu),
            5 => Some(Self::ModuleLoad),
            6 => Some(Self::Audit),
            7 => Some(Self::IpcAdmin),
            8 => Some(Self::Debug),
            9 => Some(Self::FsAdmin),
            10 => Some(Self::Mount),
            11 => Some(Self::FsOwnerOverride),
            12 => Some(Self::FsQuota),
            13 => Some(Self::DeviceAdmin),
            14 => Some(Self::DeviceAccess),
            15 => Some(Self::DeviceConfig),
            16 => Some(Self::NetworkAdmin),
            17 => Some(Self::NetworkConfig),
            18 => Some(Self::NetworkRaw),
            19 => Some(Self::ProcessAdmin),
            20 => Some(Self::ProcessSession),
            21 => Some(Self::ProcessPriority),
            22 => Some(Self::ProcessInspect),
            23 => Some(Self::SecurityAdmin),
            24 => Some(Self::SecurityPolicy),
            25 => Some(Self::SecurityLabel),
            26 => Some(Self::StorageAdmin),
            27 => Some(Self::StorageMigrate),
            28 => Some(Self::StorageSnapshot),
            _ => None,
        }
    }

    /// Stable printable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::SysAdmin => "sys-admin",
            Self::RawIo => "raw-io",
            Self::Time => "time",
            Self::Reboot => "reboot",
            Self::Iommu => "iommu",
            Self::ModuleLoad => "module-load",
            Self::Audit => "audit",
            Self::IpcAdmin => "ipc-admin",
            Self::Debug => "debug",
            Self::FsAdmin => "fs-admin",
            Self::Mount => "mount",
            Self::FsOwnerOverride => "fs-owner-override",
            Self::FsQuota => "fs-quota",
            Self::DeviceAdmin => "device-admin",
            Self::DeviceAccess => "device-access",
            Self::DeviceConfig => "device-config",
            Self::NetworkAdmin => "network-admin",
            Self::NetworkConfig => "network-config",
            Self::NetworkRaw => "network-raw",
            Self::ProcessAdmin => "process-admin",
            Self::ProcessSession => "process-session",
            Self::ProcessPriority => "process-priority",
            Self::ProcessInspect => "process-inspect",
            Self::SecurityAdmin => "security-admin",
            Self::SecurityPolicy => "security-policy",
            Self::SecurityLabel => "security-label",
            Self::StorageAdmin => "storage-admin",
            Self::StorageMigrate => "storage-migrate",
            Self::StorageSnapshot => "storage-snapshot",
        }
    }

    /// Parent privilege, if this is a leaf.
    ///
    /// Holding the parent grants this privilege and its siblings.
    pub const fn parent(self) -> Option<Self> {
        match self {
            Self::RawIo
            | Self::Time
            | Self::Reboot
            | Self::Iommu
            | Self::ModuleLoad
            | Self::Audit
            | Self::IpcAdmin
            | Self::Debug => Some(Self::SysAdmin),
            Self::Mount | Self::FsOwnerOverride | Self::FsQuota => Some(Self::FsAdmin),
            Self::DeviceAccess | Self::DeviceConfig => Some(Self::DeviceAdmin),
            Self::NetworkConfig | Self::NetworkRaw => Some(Self::NetworkAdmin),
            Self::ProcessSession | Self::ProcessPriority | Self::ProcessInspect => {
                Some(Self::ProcessAdmin)
            }
            Self::SecurityPolicy | Self::SecurityLabel => Some(Self::SecurityAdmin),
            Self::StorageMigrate | Self::StorageSnapshot => Some(Self::StorageAdmin),
            Self::SysAdmin
            | Self::FsAdmin
            | Self::DeviceAdmin
            | Self::NetworkAdmin
            | Self::ProcessAdmin
            | Self::SecurityAdmin
            | Self::StorageAdmin => None,
        }
    }

    /// Returns `true` when `self` is `ancestor` or one of its descendants.
    pub fn is_descendant_of(self, ancestor: Self) -> bool {
        let mut current = Some(self);
        while let Some(p) = current {
            if p == ancestor {
                return true;
            }
            current = p.parent();
        }
        false
    }
}

/// A 256-bit set of [`Privilege`] values.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct PrivilegeSet {
    words: [u64; PRIVILEGE_WORDS],
}

impl PrivilegeSet {
    /// Empty set.
    pub const EMPTY: Self = Self {
        words: [0; PRIVILEGE_WORDS],
    };

    /// Set containing every defined privilege.
    pub const fn full() -> Self {
        let mut set = Self::EMPTY;
        let mut i = 0;
        while i < Privilege::ALL.len() {
            set.insert(Privilege::ALL[i]);
            i += 1;
        }
        set
    }

    /// Set containing only `privilege`.
    pub const fn single(privilege: Privilege) -> Self {
        let mut set = Self::EMPTY;
        set.insert(privilege);
        set
    }

    /// Builds a set from a list of privileges.
    pub fn from_privileges(privileges: &[Privilege]) -> Self {
        let mut set = Self::EMPTY;
        for p in privileges {
            set.insert(*p);
        }
        set
    }

    /// Rebuilds a set from raw words.
    pub const fn from_raw(words: [u64; PRIVILEGE_WORDS]) -> Self {
        Self { words }
    }

    /// Raw word representation.
    pub const fn as_raw(&self) -> [u64; PRIVILEGE_WORDS] {
        self.words
    }

    /// Adds `privilege`, returning `true` if it was not already present.
    pub const fn insert(&mut self, privilege: Privilege) -> bool {
        let (word, bit) = Self::split(privilege);
        let mask = 1u64 << bit;
        let was_set = self.words[word] & mask != 0;
        self.words[word] |= mask;
        !was_set
    }

    /// Removes `privilege`, returning `true` if it was present.
    pub const fn remove(&mut self, privilege: Privilege) -> bool {
        let (word, bit) = Self::split(privilege);
        let mask = 1u64 << bit;
        let was_set = self.words[word] & mask != 0;
        self.words[word] &= !mask;
        was_set
    }

    /// Returns `true` when `privilege` is in the set.
    pub const fn contains(&self, privilege: Privilege) -> bool {
        let (word, bit) = Self::split(privilege);
        (self.words[word] & (1u64 << bit)) != 0
    }

    /// Returns `true` when the set holds no bit.
    pub const fn is_empty(&self) -> bool {
        (self.words[0] | self.words[1] | self.words[2] | self.words[3]) == 0
    }

    /// Number of set bits, including bits not mapped to a defined privilege.
    pub const fn count(&self) -> u32 {
        self.words[0].count_ones()
            + self.words[1].count_ones()
            + self.words[2].count_ones()
            + self.words[3].count_ones()
    }

    /// Union of two sets.
    pub const fn union(&self, other: &Self) -> Self {
        Self {
            words: [
                self.words[0] | other.words[0],
                self.words[1] | other.words[1],
                self.words[2] | other.words[2],
                self.words[3] | other.words[3],
            ],
        }
    }

    /// Intersection of two sets.
    pub const fn intersection(&self, other: &Self) -> Self {
        Self {
            words: [
                self.words[0] & other.words[0],
                self.words[1] & other.words[1],
                self.words[2] & other.words[2],
                self.words[3] & other.words[3],
            ],
        }
    }

    /// Bits in `self` that are not in `other`.
    pub const fn difference(&self, other: &Self) -> Self {
        Self {
            words: [
                self.words[0] & !other.words[0],
                self.words[1] & !other.words[1],
                self.words[2] & !other.words[2],
                self.words[3] & !other.words[3],
            ],
        }
    }

    /// Returns `true` when every bit of `self` is in `other`.
    pub const fn is_subset_of(&self, other: &Self) -> bool {
        (self.words[0] & !other.words[0]) == 0
            && (self.words[1] & !other.words[1]) == 0
            && (self.words[2] & !other.words[2]) == 0
            && (self.words[3] & !other.words[3]) == 0
    }

    /// Keeps the bits of `self` that are covered by `allowed`, directly or
    /// through the hierarchy closure.
    pub fn restrict_to(&self, allowed: &Self) -> Self {
        self.intersection(&allowed.closure())
    }

    /// Returns `true` when the two sets share at least one bit.
    pub const fn intersects(&self, other: &Self) -> bool {
        ((self.words[0] & other.words[0])
            | (self.words[1] & other.words[1])
            | (self.words[2] & other.words[2])
            | (self.words[3] & other.words[3]))
            != 0
    }

    /// Adds every privilege implied by the privileges in the set.
    ///
    /// Holding a parent also grants its descendants, so the closure of
    /// `{NetworkAdmin}` is `{NetworkAdmin, NetworkConfig, NetworkRaw}`.
    pub fn closure(&self) -> Self {
        let mut out = *self;
        for privilege in Privilege::ALL {
            if !self.contains(privilege) {
                continue;
            }
            for descendant in Privilege::ALL {
                if descendant.is_descendant_of(privilege) {
                    out.insert(descendant);
                }
            }
        }
        out
    }

    /// Returns `true` when the closure of `self` contains every privilege
    /// of `required`.
    pub fn covers(&self, required: &Self) -> bool {
        required.is_subset_of(&self.closure())
    }

    /// Iterates over the defined privileges present in the set, in
    /// declaration order.
    pub fn iter(&self) -> impl Iterator<Item = Privilege> + '_ {
        Privilege::ALL
            .iter()
            .copied()
            .filter(move |privilege| self.contains(*privilege))
    }

    const fn split(privilege: Privilege) -> (usize, u32) {
        let index = privilege.index();
        (index / 64, (index % 64) as u32)
    }
}

impl fmt::Debug for PrivilegeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl fmt::Display for PrivilegeSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for privilege in self.iter() {
            if !first {
                f.write_str(",")?;
            }
            f.write_str(privilege.name())?;
            first = false;
        }
        if first {
            f.write_str("-")?;
        }
        Ok(())
    }
}

/// Privileges attached to an executable image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FilePrivileges {
    /// Privileges the file may acquire in addition to inherited ones.
    pub permitted: PrivilegeSet,
    /// Privileges combined with the task's inheritable set on `exec`.
    pub inheritable: PrivilegeSet,
    /// Whether the permitted set becomes effective immediately.
    pub effective: bool,
}

impl FilePrivileges {
    /// Executable without any file privilege.
    pub const NONE: Self = Self {
        permitted: PrivilegeSet::EMPTY,
        inheritable: PrivilegeSet::EMPTY,
        effective: false,
    };

    /// Builds file privileges.
    pub const fn new(permitted: PrivilegeSet, inheritable: PrivilegeSet, effective: bool) -> Self {
        Self {
            permitted,
            inheritable,
            effective,
        }
    }
}

/// Errors returned by privilege state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PrivilegeError {
    /// The effective set is not covered by the permitted set.
    #[error("effective privileges exceed permitted privileges")]
    EffectiveNotPermitted,
    /// The permitted set is not covered by the limit set.
    #[error("permitted privileges exceed the limit")]
    PermittedExceedsLimit,
    /// The inheritable set is not covered by the limit set.
    #[error("inheritable privileges exceed the limit")]
    InheritableExceedsLimit,
    /// The requested privilege is not in the permitted set.
    #[error("privilege is not permitted")]
    NotPermitted,
    /// An attempt was made to widen the limit.
    #[error("cannot widen the privilege limit")]
    LimitWiden,
}

/// Effective, permitted, inheritable, and limit privilege sets of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrivilegeState {
    effective: PrivilegeSet,
    permitted: PrivilegeSet,
    inheritable: PrivilegeSet,
    limit: PrivilegeSet,
}

impl PrivilegeState {
    /// State without any privilege.
    pub const EMPTY: Self = Self {
        effective: PrivilegeSet::EMPTY,
        permitted: PrivilegeSet::EMPTY,
        inheritable: PrivilegeSet::EMPTY,
        limit: PrivilegeSet::EMPTY,
    };

    /// Builds a state and checks the invariants.
    pub fn new(
        effective: PrivilegeSet,
        permitted: PrivilegeSet,
        inheritable: PrivilegeSet,
        limit: PrivilegeSet,
    ) -> Result<Self, PrivilegeError> {
        let state = Self {
            effective,
            permitted,
            inheritable,
            limit,
        };
        state.validate()?;
        Ok(state)
    }

    /// Unrestricted state: every defined privilege is effective, permitted,
    /// inheritable, and inside the limit.
    pub fn unconfined() -> Self {
        let all = PrivilegeSet::full();
        Self {
            effective: all,
            permitted: all,
            inheritable: all,
            limit: all,
        }
    }

    /// Checks the invariants `effective ⊆ permitted ⊆ limit` and
    /// `inheritable ⊆ limit` through the hierarchy closure.
    pub fn validate(&self) -> Result<(), PrivilegeError> {
        if !self
            .effective
            .closure()
            .is_subset_of(&self.permitted.closure())
        {
            return Err(PrivilegeError::EffectiveNotPermitted);
        }
        if !self.permitted.closure().is_subset_of(&self.limit.closure()) {
            return Err(PrivilegeError::PermittedExceedsLimit);
        }
        if !self
            .inheritable
            .closure()
            .is_subset_of(&self.limit.closure())
        {
            return Err(PrivilegeError::InheritableExceedsLimit);
        }
        Ok(())
    }

    /// Effective set.
    pub const fn effective(&self) -> PrivilegeSet {
        self.effective
    }

    /// Permitted set.
    pub const fn permitted(&self) -> PrivilegeSet {
        self.permitted
    }

    /// Inheritable set.
    pub const fn inheritable(&self) -> PrivilegeSet {
        self.inheritable
    }

    /// Limit set.
    pub const fn limit(&self) -> PrivilegeSet {
        self.limit
    }

    /// Returns `true` when `privilege` is currently effective, directly or
    /// through a held ancestor.
    pub fn has(&self, privilege: Privilege) -> bool {
        self.effective.closure().contains(privilege)
    }

    /// Returns `true` when `privileges` are all covered by the permitted set.
    pub fn can_raise(&self, privileges: &PrivilegeSet) -> bool {
        privileges.closure().is_subset_of(&self.permitted.closure())
    }

    /// Moves privileges from permitted to effective.
    pub fn raise(&mut self, privileges: &PrivilegeSet) -> Result<(), PrivilegeError> {
        if !self.can_raise(privileges) {
            return Err(PrivilegeError::NotPermitted);
        }
        self.effective = self.effective.union(privileges);
        self.validate()
    }

    /// Removes privileges from the effective set only.
    pub fn lower(&mut self, privileges: &PrivilegeSet) {
        self.effective = self.effective.difference(privileges);
    }

    /// Permanently revokes privileges and all their descendants from every
    /// set (`effective`, `permitted`, `inheritable`, and `limit`).
    pub fn revoke(&mut self, privileges: &PrivilegeSet) {
        let dropped = privileges.closure();
        self.effective = self.effective.difference(&dropped);
        self.permitted = self.permitted.difference(&dropped);
        self.inheritable = self.inheritable.difference(&dropped);
        self.limit = self.limit.difference(&dropped);
    }

    /// Replaces the limit with a subset of the current one and shrinks the
    /// other sets accordingly. Widening is rejected.
    ///
    /// The transition is transactional: if the resulting state fails
    /// validation (for example when a permitted parent is narrowed to a
    /// child leaf), the original state is left untouched. Sets are reduced
    /// by closure so a narrower limit cannot leave `effective` holding a
    /// descendant while `permitted` lost the parent that implied it.
    pub fn restrict_limit(&mut self, new_limit: PrivilegeSet) -> Result<(), PrivilegeError> {
        let new_limit_closure = new_limit.closure();
        if !new_limit_closure.is_subset_of(&self.limit.closure()) {
            return Err(PrivilegeError::LimitWiden);
        }
        let next = Self {
            effective: self.effective.closure().intersection(&new_limit_closure),
            permitted: self.permitted.closure().intersection(&new_limit_closure),
            inheritable: self.inheritable.closure().intersection(&new_limit_closure),
            limit: new_limit,
        };
        next.validate()?;
        *self = next;
        Ok(())
    }

    /// Computes the state after `exec` of an image carrying `file`
    /// privileges.
    ///
    /// - `permitted' = (file.inheritable ∩ inheritable) ∪ (file.permitted ∩ limit)`
    /// - `effective' = permitted'` when `file.effective`, empty otherwise;
    /// - `inheritable` and `limit` are preserved.
    ///
    /// A file can never widen `limit`.
    pub fn exec(&self, file: &FilePrivileges) -> Result<Self, PrivilegeError> {
        let inherited = file.inheritable.restrict_to(&self.inheritable);
        let from_file = file.permitted.restrict_to(&self.limit);
        let permitted = inherited.union(&from_file);
        let effective = if file.effective {
            permitted
        } else {
            PrivilegeSet::EMPTY
        };
        Self::new(effective, permitted, self.inheritable, self.limit)
    }

    /// State inherited by a child across `fork`.
    pub const fn fork(&self) -> Self {
        *self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(privileges: &[Privilege]) -> PrivilegeSet {
        PrivilegeSet::from_privileges(privileges)
    }

    #[test]
    fn identifiers_are_unique_and_round_trip() {
        for (index, privilege) in Privilege::ALL.iter().copied().enumerate() {
            assert_eq!(privilege.index(), index);
            assert_eq!(Privilege::from_index(index as u8), Some(privilege));
            assert!(!privilege.name().is_empty());
        }
        assert_eq!(Privilege::from_index(Privilege::ALL.len() as u8), None);
        assert_eq!(Privilege::from_index(u8::MAX), None);
    }

    #[test]
    fn parents_exist_and_form_acyclic_forests() {
        for privilege in Privilege::ALL {
            let mut hops = 0;
            let mut current = privilege;
            while let Some(parent) = current.parent() {
                assert!(Privilege::ALL.contains(&parent));
                assert_ne!(parent, current);
                current = parent;
                hops += 1;
                assert!(hops <= 2, "hierarchy is deeper than expected");
            }
        }
    }

    #[test]
    fn set_algebra_behaves() {
        let mut a = PrivilegeSet::EMPTY;
        assert!(a.is_empty());
        assert_eq!(a.count(), 0);
        assert!(a.insert(Privilege::Mount));
        assert!(!a.insert(Privilege::Mount));
        assert!(a.contains(Privilege::Mount));
        assert_eq!(a.count(), 1);

        let b = set(&[Privilege::Time, Privilege::Reboot]);
        let union = a.union(&b);
        assert!(union.contains(Privilege::Mount));
        assert!(union.contains(Privilege::Time));
        assert!(b.is_subset_of(&union));
        assert!(a.is_subset_of(&union));
        assert!(!union.is_subset_of(&a));
        assert!(a.intersects(&union));
        assert!(!a.intersects(&b));

        let inter = union.intersection(&b);
        assert_eq!(inter, b);
        let diff = union.difference(&b);
        assert_eq!(diff, a);
        assert!(a.remove(Privilege::Mount));
        assert!(!a.remove(Privilege::Mount));
        assert!(a.is_empty());
    }

    #[test]
    fn raw_words_round_trip() {
        let s = set(&[Privilege::RawIo, Privilege::StorageSnapshot]);
        let raw = s.as_raw();
        assert_eq!(PrivilegeSet::from_raw(raw), s);
        assert_eq!(PrivilegeSet::from_raw([0; 4]), PrivilegeSet::EMPTY);

        let raw_bits = PrivilegeSet::from_raw([1 << 40, 0, 0, 1 << 63]);
        assert_eq!(raw_bits.count(), 2);
        assert!(raw_bits.iter().count() == 0);
        assert!(raw_bits.intersects(&PrivilegeSet::from_raw([1 << 40, 0, 0, 0])));
    }

    #[test]
    fn closure_grants_descendants_not_siblings() {
        let admin = PrivilegeSet::single(Privilege::NetworkAdmin);
        assert!(admin.covers(&set(&[Privilege::NetworkConfig, Privilege::NetworkRaw])));
        assert!(!admin.covers(&set(&[Privilege::SysAdmin])));
        assert!(!admin.covers(&set(&[Privilege::Iommu])));

        let fs = PrivilegeSet::single(Privilege::FsAdmin);
        assert!(fs.covers(&set(&[Privilege::Mount, Privilege::FsQuota])));
        assert!(!fs.covers(&set(&[Privilege::RawIo])));

        let leaf = PrivilegeSet::single(Privilege::Mount);
        assert!(!leaf.covers(&set(&[Privilege::FsAdmin])));
        assert!(leaf.covers(&set(&[Privilege::Mount])));

        let all = PrivilegeSet::full();
        assert!(all.covers(&set(&[Privilege::SysAdmin, Privilege::StorageSnapshot])));
        assert_eq!(all.count() as usize, Privilege::ALL.len());
    }

    #[test]
    fn state_constructor_checks_invariants() {
        let none = PrivilegeSet::EMPTY;
        let leaf = set(&[Privilege::NetworkConfig]);

        assert!(PrivilegeState::new(leaf, none, none, none).is_err());
        assert!(PrivilegeState::new(none, leaf, none, none).is_err());
        assert!(PrivilegeState::new(none, none, leaf, none).is_err());
        assert!(PrivilegeState::new(none, none, none, leaf).is_ok());

        let state = PrivilegeState::new(leaf, leaf, leaf, leaf).unwrap();
        assert_eq!(state.effective(), leaf);
        assert!(state.validate().is_ok());
    }

    #[test]
    fn closure_is_taken_into_account_by_validation() {
        let admin = PrivilegeSet::single(Privilege::NetworkAdmin);
        let leaf = set(&[Privilege::NetworkConfig]);
        // Effective may hold a child of its permitted parent.
        assert!(PrivilegeState::new(leaf, admin, PrivilegeSet::EMPTY, admin).is_ok());
        // Permitted may hold a child of the limit parent.
        assert!(PrivilegeState::new(leaf, leaf, PrivilegeSet::EMPTY, admin).is_ok());
        // But a parent is not covered by a child.
        assert!(PrivilegeState::new(admin, leaf, PrivilegeSet::EMPTY, leaf).is_err());
    }

    #[test]
    fn raise_requires_permitted_coverage() {
        let mut state = PrivilegeState::new(
            PrivilegeSet::EMPTY,
            set(&[Privilege::NetworkAdmin]),
            PrivilegeSet::EMPTY,
            PrivilegeSet::single(Privilege::NetworkAdmin),
        )
        .unwrap();

        assert!(!state.has(Privilege::NetworkRaw));
        state.raise(&set(&[Privilege::NetworkRaw])).unwrap();
        assert!(state.has(Privilege::NetworkRaw));

        assert_eq!(
            state.raise(&set(&[Privilege::Iommu])),
            Err(PrivilegeError::NotPermitted)
        );

        // A child in permitted does not allow raising its parent.
        let mut child_only = PrivilegeState::new(
            PrivilegeSet::EMPTY,
            set(&[Privilege::RawIo]),
            PrivilegeSet::EMPTY,
            set(&[Privilege::RawIo]),
        )
        .unwrap();
        assert_eq!(
            child_only.raise(&set(&[Privilege::SysAdmin])),
            Err(PrivilegeError::NotPermitted)
        );
    }

    #[test]
    fn lower_only_clears_effective_and_revoke_clears_everything() {
        let all = PrivilegeSet::full();
        let mut state = PrivilegeState::new(
            set(&[Privilege::RawIo, Privilege::Mount]),
            all,
            PrivilegeSet::EMPTY,
            all,
        )
        .unwrap();
        state.lower(&set(&[Privilege::RawIo]));
        assert!(!state.has(Privilege::RawIo));
        assert!(state.has(Privilege::Mount));
        assert!(state.permitted().contains(Privilege::RawIo));

        let mut state = PrivilegeState::unconfined();
        state.revoke(&set(&[Privilege::StorageAdmin]));
        assert!(!state.has(Privilege::StorageMigrate));
        assert!(!state.has(Privilege::StorageSnapshot));
        assert!(!state.permitted().contains(Privilege::StorageAdmin));
        assert!(!state.inheritable().contains(Privilege::StorageSnapshot));
        assert!(!state.limit().contains(Privilege::StorageMigrate));
        // Other domains are untouched.
        assert!(state.has(Privilege::NetworkConfig));
        assert!(state.validate().is_ok());
        assert!(state.limit().is_subset_of(&all));
    }

    #[test]
    fn limit_can_only_shrink() {
        let mut state = PrivilegeState::new(
            set(&[Privilege::NetworkConfig]),
            set(&[Privilege::NetworkConfig]),
            set(&[Privilege::NetworkConfig]),
            set(&[Privilege::NetworkAdmin]),
        )
        .unwrap();

        let widened = set(&[Privilege::NetworkAdmin, Privilege::Time]);
        assert_eq!(
            state.restrict_limit(widened),
            Err(PrivilegeError::LimitWiden)
        );

        let smaller = set(&[Privilege::NetworkConfig]);
        state.restrict_limit(smaller).unwrap();
        assert_eq!(state.limit(), smaller);
        assert!(state.has(Privilege::NetworkConfig));

        let empty = PrivilegeSet::EMPTY;
        state.restrict_limit(empty).unwrap();
        assert!(state.effective().is_empty());
        assert!(state.permitted().is_empty());
        assert!(state.inheritable().is_empty());
        assert_eq!(state.limit(), empty);
    }

    #[test]
    fn restricting_limit_that_narrows_a_parent_keeps_state_valid() {
        // Effective/permitted/limit all hold the NetworkAdmin parent. The
        // new limit only covers its child NetworkConfig: the closure
        // reduction must downgrade permitted to the child too, instead of
        // dropping the parent and leaving effective orphaned.
        let admin = PrivilegeSet::single(Privilege::NetworkAdmin);
        let child = PrivilegeSet::single(Privilege::NetworkConfig);
        let mut state = PrivilegeState::new(child, admin, PrivilegeSet::EMPTY, admin).unwrap();
        state.restrict_limit(child).unwrap();
        assert!(state.has(Privilege::NetworkConfig));
        assert!(!state.has(Privilege::RawIo));
        assert!(state.validate().is_ok());
        assert!(state.effective().is_subset_of(&state.permitted()));
        assert!(state.permitted().is_subset_of(&state.limit().closure()));
    }

    #[test]
    fn failed_limit_restriction_is_transactional() {
        let admin = PrivilegeSet::single(Privilege::NetworkAdmin);
        let mut state = PrivilegeState::new(
            PrivilegeSet::EMPTY,
            admin,
            PrivilegeSet::EMPTY,
            admin,
        )
        .unwrap();
        let before = state;
        let widened = PrivilegeSet::single(Privilege::Time);
        assert_eq!(
            state.restrict_limit(widened),
            Err(PrivilegeError::LimitWiden)
        );
        assert_eq!(state, before);
    }

    #[test]
    fn exec_combines_file_and_inheritable_sets() {
        let task = PrivilegeState::new(
            set(&[Privilege::Mount]),
            set(&[Privilege::Mount, Privilege::RawIo]),
            set(&[Privilege::Time]),
            set(&[
                Privilege::Mount,
                Privilege::RawIo,
                Privilege::Time,
                Privilege::Audit,
            ]),
        )
        .unwrap();

        let file = FilePrivileges::new(
            set(&[Privilege::Time, Privilege::Reboot]),
            set(&[Privilege::Time]),
            false,
        );
        let next = task.exec(&file).unwrap();

        // Inheritable ∩ file inheritable = {Time}; file permitted ∩ limit = {Time}
        assert_eq!(next.permitted(), set(&[Privilege::Time]));
        assert!(next.effective().is_empty());
        assert_eq!(next.inheritable(), task.inheritable());
        assert_eq!(next.limit(), task.limit());
        assert!(next.validate().is_ok());
        // Reboot is not in the parent's limit and cannot be acquired.
        assert!(!next.permitted().contains(Privilege::Reboot));
    }

    #[test]
    fn exec_with_effective_flag_activates_permitted() {
        let task = PrivilegeState::new(
            PrivilegeSet::EMPTY,
            PrivilegeSet::EMPTY,
            PrivilegeSet::EMPTY,
            set(&[Privilege::NetworkAdmin]),
        )
        .unwrap();
        let file = FilePrivileges::new(set(&[Privilege::NetworkRaw]), PrivilegeSet::EMPTY, true);
        let next = task.exec(&file).unwrap();
        assert_eq!(next.effective(), set(&[Privilege::NetworkRaw]));
        assert_eq!(next.permitted(), set(&[Privilege::NetworkRaw]));
        assert!(next.has(Privilege::NetworkRaw));
    }

    #[test]
    fn exec_without_file_privileges_drops_effective_and_permitted() {
        let task = PrivilegeState::new(
            set(&[Privilege::Time, Privilege::RawIo]),
            set(&[Privilege::Time, Privilege::RawIo]),
            set(&[Privilege::Time]),
            PrivilegeSet::full(),
        )
        .unwrap();
        let next = task.exec(&FilePrivileges::NONE).unwrap();
        assert!(next.effective().is_empty());
        assert!(next.permitted().is_empty());
        assert_eq!(next.inheritable(), set(&[Privilege::Time]));
        assert_eq!(next.limit(), PrivilegeSet::full());
        assert!(next.validate().is_ok());
    }

    #[test]
    fn fork_preserves_state() {
        let state = PrivilegeState::new(
            set(&[Privilege::Mount]),
            set(&[Privilege::Mount, Privilege::FsQuota]),
            set(&[Privilege::Mount]),
            PrivilegeSet::single(Privilege::FsAdmin),
        )
        .unwrap();
        assert_eq!(state.fork(), state);
    }

    #[test]
    fn display_lists_names() {
        let s = set(&[Privilege::Time, Privilege::Mount]);
        let rendered = alloc::format!("{s}");
        assert_eq!(rendered, "time,mount");
        assert_eq!(alloc::format!("{}", PrivilegeSet::EMPTY), "-");
    }
}
