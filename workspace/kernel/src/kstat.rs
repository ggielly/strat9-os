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
//! Hierarchical kernel statistics.
//!
//! Metrics are addressed by a stable triplet `module:instance:name` and a
//! statistic name (`module:instance:name:statistic`, e.g.
//! `sched:0:cpu:ticks`). Consumers (`procfs`, shell, userspace tools) read
//! the same registry instead of each subsystem inventing its own format.

use crate::sync::SpinLock;
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

/// Identity of a statistics object.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KstatKey {
    /// Subsystem name (stable, part of the ABI).
    pub module: String,
    /// Instance number inside the module.
    pub instance: u32,
    /// Object name inside the instance.
    pub name: String,
}

impl KstatKey {
    /// Builds a key.
    pub fn new(module: &str, instance: u32, name: &str) -> Self {
        Self {
            module: module.to_string(),
            instance,
            name: name.to_string(),
        }
    }

    /// Full dotted name used for display.
    pub fn path(&self) -> String {
        alloc::format!("{}:{}:{}", self.module, self.instance, self.name)
    }
}

impl fmt::Display for KstatKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.module, self.instance, self.name)
    }
}

/// Typed value of a statistic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KstatValue {
    /// Unsigned counter.
    U64(u64),
    /// Signed gauge.
    I64(i64),
    /// Immutable text.
    Str(String),
}

impl KstatValue {
    /// Reads the value as `u64` when it is one.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(value) => Some(*value),
            _ => None,
        }
    }

    /// Reads the value as `i64` when it is a signed gauge or a small counter.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::I64(value) => Some(*value),
            Self::U64(value) => i64::try_from(*value).ok(),
            Self::Str(_) => None,
        }
    }

    /// Reads the value as text.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(value) => Some(value.as_str()),
            _ => None,
        }
    }
}

/// Errors returned by registry mutations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KstatError {
    /// The statistics object has not been created.
    #[error("unknown kstat object")]
    UnknownObject,
    /// The stored value has a different type.
    #[error("kstat value type mismatch")]
    TypeMismatch,
}

/// Shared kernel statistics registry.
pub static KERNEL_KSTATS: SpinLock<KstatRegistry> = SpinLock::new(KstatRegistry::new());

/// Map of statistics objects to their named values.
#[derive(Debug, Default)]
pub struct KstatRegistry {
    objects: BTreeMap<KstatKey, BTreeMap<String, KstatValue>>,
}

impl KstatRegistry {
    /// Creates an empty registry.
    pub const fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
        }
    }

    /// Creates a statistics object; existing values are kept.
    pub fn create(&mut self, key: KstatKey) {
        self.objects.entry(key).or_default();
    }

    /// Removes an object and all its statistics.
    pub fn remove(&mut self, key: &KstatKey) -> bool {
        self.objects.remove(key).is_some()
    }

    /// Number of objects.
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    /// Returns `true` when `key` exists.
    pub fn contains(&self, key: &KstatKey) -> bool {
        self.objects.contains_key(key)
    }

    /// Stores a value, creating the object if needed.
    pub fn set(&mut self, key: KstatKey, statistic: &str, value: KstatValue) {
        self.objects
            .entry(key)
            .or_default()
            .insert(statistic.to_string(), value);
    }

    /// Stores an unsigned counter.
    pub fn set_u64(&mut self, key: KstatKey, statistic: &str, value: u64) {
        self.set(key, statistic, KstatValue::U64(value));
    }

    /// Stores a signed gauge.
    pub fn set_i64(&mut self, key: KstatKey, statistic: &str, value: i64) {
        self.set(key, statistic, KstatValue::I64(value));
    }

    /// Stores a text value.
    pub fn set_str(&mut self, key: KstatKey, statistic: &str, value: &str) {
        self.set(key, statistic, KstatValue::Str(value.to_string()));
    }

    /// Adds `delta` to an unsigned counter (saturating).
    pub fn add_u64(
        &mut self,
        key: KstatKey,
        statistic: &str,
        delta: u64,
    ) -> Result<u64, KstatError> {
        let map = self.objects.entry(key).or_default();
        match map.get_mut(statistic) {
            Some(KstatValue::U64(current)) => {
                *current = current.saturating_add(delta);
                Ok(*current)
            }
            Some(_) => Err(KstatError::TypeMismatch),
            None => {
                map.insert(statistic.to_string(), KstatValue::U64(delta));
                Ok(delta)
            }
        }
    }

    /// Reads a value.
    pub fn get(&self, key: &KstatKey, statistic: &str) -> Option<&KstatValue> {
        self.objects.get(key).and_then(|map| map.get(statistic))
    }

    /// Reads an unsigned counter.
    pub fn get_u64(&self, key: &KstatKey, statistic: &str) -> Option<u64> {
        self.get(key, statistic).and_then(KstatValue::as_u64)
    }

    /// Reads a signed gauge.
    pub fn get_i64(&self, key: &KstatKey, statistic: &str) -> Option<i64> {
        self.get(key, statistic).and_then(KstatValue::as_i64)
    }

    /// Reads text.
    pub fn get_str(&self, key: &KstatKey, statistic: &str) -> Option<&str> {
        self.get(key, statistic).and_then(KstatValue::as_str)
    }

    /// Lists every statistic of `key`, sorted by name.
    pub fn statistics(&self, key: &KstatKey) -> Vec<(&str, &KstatValue)> {
        self.objects
            .get(key)
            .map(|map| {
                map.iter()
                    .map(|(name, value)| (name.as_str(), value))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Lists the keys of a module, sorted.
    pub fn module_keys(&self, module: &str) -> Vec<&KstatKey> {
        self.objects
            .keys()
            .filter(|key| key.module == module)
            .collect()
    }

    /// Formats every object and statistic, one per line.
    pub fn format_all(&self) -> String {
        let mut out = String::new();
        for key in self.objects.keys() {
            out.push_str(&self.format_object(key));
        }
        out
    }

    /// Formats `module:instance:name:statistic=value` lines for one object.
    pub fn format_object(&self, key: &KstatKey) -> String {
        let mut out = String::new();
        for (name, value) in self.statistics(key) {
            let rendered = match value {
                KstatValue::U64(v) => alloc::format!("{v}"),
                KstatValue::I64(v) => alloc::format!("{v}"),
                KstatValue::Str(v) => v.clone(),
            };
            out.push_str(&alloc::format!("{}:{}={}\n", key, name, rendered));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(module: &str, instance: u32, name: &str) -> KstatKey {
        KstatKey::new(module, instance, name)
    }

    #[test]
    fn keys_and_values_behave() {
        let k = key("sched", 0, "cpu");
        assert_eq!(k.path(), "sched:0:cpu");
        assert_eq!(alloc::format!("{k}"), "sched:0:cpu");
        assert!(KstatValue::U64(7).as_u64() == Some(7));
        assert!(KstatValue::U64(7).as_i64() == Some(7));
        assert!(KstatValue::I64(-7).as_i64() == Some(-7));
        assert!(KstatValue::I64(-7).as_u64().is_none());
        assert!(KstatValue::Str(String::from("x")).as_str() == Some("x"));
        assert!(KstatValue::Str(String::from("x")).as_i64().is_none());
        assert!(KstatValue::U64(u64::MAX).as_i64().is_none());
    }

    #[test]
    fn registry_creates_updates_and_reads() {
        let mut reg = KstatRegistry::new();
        let cpu = key("sched", 0, "cpu");
        assert_eq!(reg.object_count(), 0);
        assert_eq!(reg.add_u64(cpu.clone(), "ticks", 5).unwrap(), 5);
        assert_eq!(reg.add_u64(cpu.clone(), "ticks", 3).unwrap(), 8);
        reg.set_i64(cpu.clone(), "load", -2);
        reg.set_str(cpu.clone(), "state", "online");
        reg.set_u64(cpu.clone(), "max", u64::MAX);
        assert_eq!(reg.add_u64(cpu.clone(), "max", 10).unwrap(), u64::MAX);
        assert_eq!(reg.get_u64(&cpu, "ticks"), Some(8));
        assert_eq!(reg.get_i64(&cpu, "load"), Some(-2));
        assert_eq!(reg.get_str(&cpu, "state"), Some("online"));
        assert_eq!(reg.get_u64(&cpu, "load"), None);
        assert_eq!(reg.get_str(&cpu, "ticks"), None);
        assert_eq!(
            reg.add_u64(cpu.clone(), "load", 1),
            Err(KstatError::TypeMismatch)
        );
        assert!(reg.contains(&cpu));
        assert_eq!(reg.statistics(&cpu).len(), 4);
    }

    #[test]
    fn modules_are_listed_and_removed() {
        let mut reg = KstatRegistry::new();
        let a = key("sched", 0, "cpu");
        let b = key("sched", 1, "cpu");
        let c = key("vm", 0, "pages");
        reg.create(a.clone());
        reg.set_u64(b.clone(), "ticks", 1);
        reg.set_u64(c.clone(), "free", 42);
        assert_eq!(reg.object_count(), 3);
        let keys: Vec<&KstatKey> = reg.module_keys("sched");
        assert_eq!(keys, alloc::vec![&a, &b]);
        assert_eq!(reg.module_keys("missing").len(), 0);
        let text = reg.format_object(&b);
        assert_eq!(text, "sched:1:cpu:ticks=1\n");
        assert!(reg.format_object(&a).is_empty());
        assert!(reg.remove(&b));
        assert!(!reg.remove(&b));
        assert_eq!(reg.get_u64(&b, "ticks"), None);
        assert_eq!(reg.get_u64(&a, "ticks"), None);
    }
}
