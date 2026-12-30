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
//! Reversible fileset updates and boot environments.
//!
//! [`PackageStore`] implements a three-step update model:
//!
//! 1. [`PackageStore::apply`] installs a new version and remembers the
//!    previous one;
//! 2. [`PackageStore::commit`] drops the rollback data;
//! 3. [`PackageStore::reject`] restores the previous version.
//!
//! [`BootEnvironments`] tracks alternative root images (kernel + package
//! manifest hash) and can switch the default root or roll back to the prior
//! one.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::fmt;

/// Four-part version number (`major.minor.maintenance.build`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Version {
    /// Major component.
    pub major: u16,
    /// Minor component.
    pub minor: u16,
    /// Maintenance / technology level.
    pub maintenance: u16,
    /// Build / service pack.
    pub build: u16,
}

impl Version {
    /// Builds a version.
    pub const fn new(major: u16, minor: u16, maintenance: u16, build: u16) -> Self {
        Self {
            major,
            minor,
            maintenance,
            build,
        }
    }

    /// Parses `a.b[.c[.d]]`; missing trailing components are zero.
    pub fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split('.').collect();
        if parts.is_empty() || parts.len() > 4 {
            return None;
        }
        let mut fields = [0u16; 4];
        for (index, part) in parts.iter().enumerate() {
            if part.is_empty() || part.len() > 5 || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            fields[index] = part.parse().ok()?;
        }
        Some(Self::new(fields[0], fields[1], fields[2], fields[3]))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}.{}",
            self.major, self.minor, self.maintenance, self.build
        )
    }
}

/// One file belonging to a fileset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path relative to the install root.
    pub path: String,
    /// Content digest.
    pub sha256: [u8; 32],
}

/// Installable unit with prerequisites and owned files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSet {
    /// Fileset name.
    pub name: String,
    /// Fileset version.
    pub version: Version,
    /// Required `(name, minimum version)` pairs.
    pub prereqs: Vec<(String, Version)>,
    /// Owned files.
    pub files: Vec<FileEntry>,
}

/// Errors returned by package operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PackageError {
    /// Version string is not `a.b[.c[.d]]`.
    #[error("invalid version string")]
    InvalidVersion,
    /// A prerequisite is missing or older than required.
    #[error("missing or outdated prerequisite: {0}")]
    MissingPrereq(String),
    /// The named package is not installed.
    #[error("unknown package: {0}")]
    UnknownPackage(String),
    /// There is no previous version to restore.
    #[error("no previous version to restore: {0}")]
    NoPreviousVersion(String),
    /// An environment identifier does not exist.
    #[error("unknown boot environment")]
    UnknownEnvironment,
    /// Nothing was active before the requested rollback.
    #[error("no previous boot environment")]
    NoPreviousEnvironment,
    /// Kernel or manifest digest does not match the environment record.
    #[error("boot environment digest mismatch")]
    DigestMismatch,
}

#[derive(Debug, Clone)]
struct Installed {
    active: FileSet,
    previous: Option<FileSet>,
    committed: bool,
}

/// Registry of installed filesets with apply/commit/reject.
#[derive(Debug, Default)]
pub struct PackageStore {
    packages: BTreeMap<String, Installed>,
}

impl PackageStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs `fileset`, keeping the previous version for rollback.
    ///
    /// All prerequisites must be installed at or above the required version.
    pub fn apply(&mut self, fileset: FileSet) -> Result<(), PackageError> {
        for (dep, min) in &fileset.prereqs {
            let installed = self
                .packages
                .get(dep)
                .ok_or_else(|| PackageError::MissingPrereq(dep.clone()))?;
            if installed.active.version < *min {
                return Err(PackageError::MissingPrereq(dep.clone()));
            }
        }
        match self.packages.get_mut(&fileset.name) {
            Some(entry) => {
                let previous = core::mem::replace(&mut entry.active, fileset);
                entry.previous = Some(previous);
                entry.committed = false;
            }
            None => {
                let name = fileset.name.clone();
                self.packages.insert(
                    name,
                    Installed {
                        active: fileset,
                        previous: None,
                        committed: false,
                    },
                );
            }
        }
        Ok(())
    }

    /// Drops rollback data for the active version of `name`.
    pub fn commit(&mut self, name: &str) -> Result<(), PackageError> {
        let entry = self
            .packages
            .get_mut(name)
            .ok_or_else(|| PackageError::UnknownPackage(String::from(name)))?;
        entry.previous = None;
        entry.committed = true;
        Ok(())
    }

    /// Restores the version that was active before the last `apply`.
    pub fn reject(&mut self, name: &str) -> Result<(), PackageError> {
        let entry = self
            .packages
            .get_mut(name)
            .ok_or_else(|| PackageError::UnknownPackage(String::from(name)))?;
        let previous = entry
            .previous
            .take()
            .ok_or_else(|| PackageError::NoPreviousVersion(String::from(name)))?;
        entry.active = previous;
        entry.committed = true;
        Ok(())
    }

    /// Active version of `name`.
    pub fn active_version(&self, name: &str) -> Option<Version> {
        self.packages.get(name).map(|entry| entry.active.version)
    }

    /// Active fileset of `name`.
    pub fn active(&self, name: &str) -> Option<&FileSet> {
        self.packages.get(name).map(|entry| &entry.active)
    }

    /// Returns `true` when rollback data is retained for `name`.
    pub fn can_reject(&self, name: &str) -> bool {
        self.packages
            .get(name)
            .map(|entry| entry.previous.is_some())
            .unwrap_or(false)
    }

    /// Returns `true` when the active version is committed.
    pub fn is_committed(&self, name: &str) -> bool {
        self.packages
            .get(name)
            .map(|entry| entry.committed)
            .unwrap_or(false)
    }

    /// Number of installed packages.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Returns `true` when nothing is installed.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

/// Alternative bootable root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootEnvironment {
    /// Stable identifier.
    pub id: u32,
    /// Human-readable name.
    pub name: String,
    /// Expected kernel digest.
    pub kernel_hash: [u8; 32],
    /// Expected package manifest digest.
    pub manifest_hash: [u8; 32],
    /// Packages baked into this root.
    pub packages: Vec<(String, Version)>,
}

/// Boot environments with activation history for rollback.
#[derive(Debug, Default)]
pub struct BootEnvironments {
    entries: Vec<BootEnvironment>,
    history: Vec<u32>,
    current: Option<u32>,
    next_id: u32,
}

impl BootEnvironments {
    /// Creates an empty set of boot environments.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new environment and returns its id.
    pub fn create(
        &mut self,
        name: &str,
        kernel_hash: [u8; 32],
        manifest_hash: [u8; 32],
        packages: Vec<(String, Version)>,
    ) -> u32 {
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = self.next_id;
        self.entries.push(BootEnvironment {
            id,
            name: String::from(name),
            kernel_hash,
            manifest_hash,
            packages,
        });
        id
    }

    /// Looks up an environment.
    pub fn get(&self, id: u32) -> Option<&BootEnvironment> {
        self.entries.iter().find(|entry| entry.id == id)
    }

    /// Currently active environment.
    pub fn current(&self) -> Option<&BootEnvironment> {
        self.current.and_then(|id| self.get(id))
    }

    /// All environments.
    pub fn list(&self) -> &[BootEnvironment] {
        &self.entries
    }

    /// Switches the default root to `id`, remembering the previous one.
    pub fn activate(&mut self, id: u32) -> Result<(), PackageError> {
        if self.get(id).is_none() {
            return Err(PackageError::UnknownEnvironment);
        }
        if let Some(previous) = self.current {
            if previous != id {
                self.history.push(previous);
            }
        }
        self.current = Some(id);
        Ok(())
    }

    /// Returns to the environment that was active before the last
    /// [`Self::activate`].
    pub fn rollback(&mut self) -> Result<u32, PackageError> {
        let previous = self
            .history
            .pop()
            .ok_or(PackageError::NoPreviousEnvironment)?;
        self.current = Some(previous);
        Ok(previous)
    }

    /// Checks that the digests measured for `id` match its manifest.
    pub fn verify(
        &self,
        id: u32,
        kernel_hash: [u8; 32],
        manifest_hash: [u8; 32],
    ) -> Result<(), PackageError> {
        let entry = self.get(id).ok_or(PackageError::UnknownEnvironment)?;
        if entry.kernel_hash == kernel_hash && entry.manifest_hash == manifest_hash {
            Ok(())
        } else {
            Err(PackageError::DigestMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fs(name: &str, version: &str, prereqs: &[(&str, &str)]) -> FileSet {
        FileSet {
            name: String::from(name),
            version: Version::parse(version).unwrap(),
            prereqs: prereqs
                .iter()
                .map(|(n, v)| (String::from(*n), Version::parse(v).unwrap()))
                .collect(),
            files: Vec::new(),
        }
    }

    fn hash(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn version_parse_and_order() {
        assert_eq!(Version::parse("1.2.3.4"), Some(Version::new(1, 2, 3, 4)));
        assert_eq!(Version::parse("7.1"), Some(Version::new(7, 1, 0, 0)));
        assert_eq!(Version::parse(""), None);
        assert_eq!(Version::parse("1.2.3.4.5"), None);
        assert_eq!(Version::parse("1.x"), None);
        assert!(Version::parse("1.2.3.4").unwrap() > Version::parse("1.2.3.3").unwrap());
        assert_eq!(alloc::format!("{}", Version::new(7, 3, 4, 0)), "7.3.4.0");
    }

    #[test]
    fn apply_commit_and_reject() {
        let mut store = PackageStore::new();
        assert!(store.is_empty());
        store.apply(fs("core", "1.0.0.0", &[])).unwrap();
        assert_eq!(store.active_version("core"), Some(Version::new(1, 0, 0, 0)));
        assert!(!store.can_reject("core"));
        assert_eq!(
            store.commit("missing").unwrap_err(),
            PackageError::UnknownPackage(String::from("missing"))
        );
        store.commit("core").unwrap();
        assert_eq!(
            store.reject("core").unwrap_err(),
            PackageError::NoPreviousVersion(String::from("core"))
        );
    }

    #[test]
    fn update_can_be_rejected_then_committed() {
        let mut store = PackageStore::new();
        store.apply(fs("core", "1.0.0.0", &[])).unwrap();
        store.apply(fs("core", "1.1.0.0", &[])).unwrap();
        assert_eq!(store.active_version("core"), Some(Version::new(1, 1, 0, 0)));
        assert!(store.can_reject("core"));
        store.reject("core").unwrap();
        assert_eq!(store.active_version("core"), Some(Version::new(1, 0, 0, 0)));
        assert!(!store.can_reject("core"));
        assert_eq!(
            store.reject("core").unwrap_err(),
            PackageError::NoPreviousVersion(String::from("core"))
        );

        store.apply(fs("core", "1.2.0.0", &[])).unwrap();
        store.commit("core").unwrap();
        assert!(!store.can_reject("core"));
        assert!(store.is_committed("core"));
        assert_eq!(store.active_version("core"), Some(Version::new(1, 2, 0, 0)));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn prerequisites_are_checked() {
        let mut store = PackageStore::new();
        assert_eq!(
            store
                .apply(fs("app", "1.0.0.0", &[("libc", "2.0.0.0")]))
                .unwrap_err(),
            PackageError::MissingPrereq(String::from("libc"))
        );
        store.apply(fs("libc", "1.9.0.0", &[])).unwrap();
        assert_eq!(
            store
                .apply(fs("app", "1.0.0.0", &[("libc", "2.0.0.0")]))
                .unwrap_err(),
            PackageError::MissingPrereq(String::from("libc"))
        );
        store.apply(fs("libc", "2.0.0.1", &[])).unwrap();
        store
            .apply(fs("app", "1.0.0.0", &[("libc", "2.0.0.0")]))
            .unwrap();
        assert!(store.active("app").is_some());
        assert_eq!(store.active_version("app"), Some(Version::new(1, 0, 0, 0)));
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn boot_environments_activate_rollback_and_verify() {
        let mut envs = BootEnvironments::new();
        let a = envs.create(
            "a",
            hash(1),
            hash(2),
            alloc::vec![("core".into(), Version::new(1, 0, 0, 0))],
        );
        let b = envs.create("b", hash(3), hash(4), alloc::vec![]);
        assert_eq!(a, 1);
        assert_eq!(b, 2);
        assert!(envs.current().is_none());
        envs.verify(a, hash(1), hash(2)).unwrap();
        assert_eq!(
            envs.verify(a, hash(9), hash(2)),
            Err(PackageError::DigestMismatch)
        );
        assert_eq!(envs.activate(99), Err(PackageError::UnknownEnvironment));

        envs.activate(a).unwrap();
        assert_eq!(envs.current().unwrap().id, a);
        assert_eq!(envs.rollback(), Err(PackageError::NoPreviousEnvironment));
        envs.activate(b).unwrap();
        assert_eq!(envs.current().unwrap().id, b);
        assert_eq!(envs.rollback(), Ok(a));
        assert_eq!(envs.current().unwrap().id, a);
        assert_eq!(envs.list().len(), 2);

        // Re-activating the current environment does not add a history entry.
        envs.activate(a).unwrap();
        assert_eq!(envs.rollback(), Err(PackageError::NoPreviousEnvironment));
    }
}
