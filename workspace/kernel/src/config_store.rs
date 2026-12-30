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
//! Versioned configuration store.
//!
//! Configuration is grouped in named classes (`service`, `device`, `silo`,
//! ...). Each class carries a schema version; changing the layout of stored
//! values increments that version and runs a migration over every value of
//! the class. Downgrades are rejected so an old reader can never be handed
//! a newer format.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

/// Errors returned by configuration operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// The class has no registered schema version.
    #[error("unknown configuration class: {0}")]
    UnknownClass(String),
    /// A schema version can only move forward.
    #[error("schema downgrade is not allowed")]
    SchemaDowngrade,
    /// The migration callback rejected a value.
    #[error("migration failed for key: {0}")]
    MigrationFailed(String),
}

/// In-memory key/value store with one schema version per class.
#[derive(Debug, Default, Clone)]
pub struct ConfigStore {
    versions: BTreeMap<String, u16>,
    entries: BTreeMap<(String, String), String>,
}

impl ConfigStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `class` at `version`, or raises its version.
    ///
    /// Re-registering the same or an older version fails with
    /// [`ConfigError::SchemaDowngrade`].
    pub fn register_class(&mut self, class: &str, version: u16) -> Result<(), ConfigError> {
        if version == 0 {
            return Err(ConfigError::SchemaDowngrade);
        }
        match self.versions.get(class).copied() {
            Some(current) if version < current => Err(ConfigError::SchemaDowngrade),
            _ => {
                self.versions.insert(class.to_string(), version);
                Ok(())
            }
        }
    }

    /// Schema version of `class`.
    pub fn schema_version(&self, class: &str) -> Option<u16> {
        self.versions.get(class).copied()
    }

    /// All registered classes and their schema versions.
    pub fn classes(&self) -> &BTreeMap<String, u16> {
        &self.versions
    }

    /// Stores `value` under `(class, key)`.
    pub fn put(&mut self, class: &str, key: &str, value: &str) -> Result<(), ConfigError> {
        if !self.versions.contains_key(class) {
            return Err(ConfigError::UnknownClass(class.to_string()));
        }
        self.entries
            .insert((class.to_string(), key.to_string()), value.to_string());
        Ok(())
    }

    /// Reads a value.
    pub fn get(&self, class: &str, key: &str) -> Option<&str> {
        self.entries
            .get(&(class.to_string(), key.to_string()))
            .map(String::as_str)
    }

    /// Removes a value, returning it when present.
    pub fn remove(&mut self, class: &str, key: &str) -> Option<String> {
        self.entries.remove(&(class.to_string(), key.to_string()))
    }

    /// Keys of `class`, sorted.
    pub fn keys(&self, class: &str) -> Vec<&str> {
        self.entries
            .keys()
            .filter(|(entry_class, _)| entry_class == class)
            .map(|(_, key)| key.as_str())
            .collect()
    }

    /// Migrates every value of `class` to `target` using `upgrade`.
    ///
    /// `upgrade` receives the current schema version and the stored value,
    /// and returns the migrated value. All values are transformed before
    /// any is written: a single `None` leaves the store unchanged.
    pub fn migrate<F>(
        &mut self,
        class: &str,
        target: u16,
        mut upgrade: F,
    ) -> Result<(), ConfigError>
    where
        F: FnMut(u16, &str) -> Option<String>,
    {
        let current = *self
            .versions
            .get(class)
            .ok_or_else(|| ConfigError::UnknownClass(class.to_string()))?;
        if target < current {
            return Err(ConfigError::SchemaDowngrade);
        }
        if target == current {
            return Ok(());
        }
        let mut migrated: Vec<((String, String), String)> = Vec::new();
        for ((entry_class, key), value) in &self.entries {
            if entry_class != class {
                continue;
            }
            let Some(new_value) = upgrade(current, value) else {
                return Err(ConfigError::MigrationFailed(key.clone()));
            };
            migrated.push(((entry_class.clone(), key.clone()), new_value));
        }
        for (entry, value) in migrated {
            self.entries.insert(entry, value);
        }
        self.versions.insert(class.to_string(), target);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> ConfigStore {
        let mut s = ConfigStore::new();
        s.register_class("service", 1).unwrap();
        s.put("service", "dhcp", "timeout=5").unwrap();
        s.put("service", "ssh", "enabled=yes").unwrap();
        s
    }

    #[test]
    fn classes_and_values_are_scoped() {
        let mut s = store();
        assert_eq!(s.schema_version("service"), Some(1));
        assert_eq!(s.schema_version("missing"), None);
        assert!(s.register_class("service", 1).is_ok());
        assert_eq!(
            s.register_class("service", 0),
            Err(ConfigError::SchemaDowngrade)
        );
        assert_eq!(
            s.put("missing", "k", "v"),
            Err(ConfigError::UnknownClass(String::from("missing")))
        );
        assert_eq!(s.get("service", "dhcp"), Some("timeout=5"));
        assert_eq!(s.get("service", "nope"), None);
        assert_eq!(s.keys("service"), alloc::vec!["dhcp", "ssh"]);
        assert_eq!(s.keys("other"), Vec::<&str>::new());
        assert_eq!(s.remove("service", "dhcp"), Some(String::from("timeout=5")));
        assert_eq!(s.remove("service", "dhcp"), None);
        assert_eq!(s.classes().get("service"), Some(&1u16));
    }

    #[test]
    fn migration_applies_to_all_values_and_bumps_version() {
        let mut s = store();
        s.migrate("service", 2, |from, value| {
            assert_eq!(from, 1);
            Some(alloc::format!("{};v2", value.replace('=', ":")))
        })
        .unwrap();
        assert_eq!(s.schema_version("service"), Some(2));
        assert_eq!(s.get("service", "dhcp"), Some("timeout:5;v2"));
        assert_eq!(s.get("service", "ssh"), Some("enabled:yes;v2"));
        // Same version is a no-op.
        s.migrate("service", 2, |_, _| None).unwrap();
    }

    #[test]
    fn failed_migration_leaves_store_untouched() {
        let mut s = store();
        assert_eq!(
            s.migrate("service", 2, |_, value| {
                if value.contains("timeout") {
                    None
                } else {
                    Some(String::from("ok"))
                }
            }),
            Err(ConfigError::MigrationFailed(String::from("dhcp")))
        );
        assert_eq!(s.schema_version("service"), Some(1));
        assert_eq!(s.get("service", "ssh"), Some("enabled=yes"));
        assert_eq!(
            s.migrate("service", 0, |_, value| Some(String::from(value))),
            Err(ConfigError::SchemaDowngrade)
        );
        assert_eq!(
            s.migrate("missing", 2, |_, _| Some(String::new())),
            Err(ConfigError::UnknownClass(String::from("missing")))
        );
    }

    #[test]
    fn migration_does_not_touch_other_classes() {
        let mut s = store();
        s.register_class("device", 3).unwrap();
        s.put("device", "eth0", "dhcp").unwrap();
        s.migrate("service", 2, |_, value| Some(alloc::format!("new:{value}")))
            .unwrap();
        assert_eq!(s.get("device", "eth0"), Some("dhcp"));
        assert_eq!(s.schema_version("device"), Some(3));
        assert_eq!(s.get("service", "dhcp"), Some("new:timeout=5"));
    }
}
