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
//! Declarative service dependency manager.
//!
//! Services declare hard requirements (`requires`: must be online for the
//! service to start) and ordering constraints (`after`). [`ServiceManager`]
//! resolves a deterministic start order, detects missing dependencies and
//! cycles, and explains why a service did not reach the online state
//! instead of only exposing an error code.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::{String, ToString},
    vec::Vec,
};

/// Restart behaviour after a service stops unexpectedly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    /// Never restart.
    Never,
    /// Restart only on non-zero exit.
    OnFailure,
    /// Always restart.
    Always,
}

/// Declarative description of a service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceManifest {
    /// Stable service name.
    pub name: String,
    /// Services that must be online before this one starts.
    pub requires: Vec<String>,
    /// Services that must be started before this one starts.
    pub after: Vec<String>,
    /// Restart policy.
    pub restart: RestartPolicy,
}

impl ServiceManifest {
    /// Builds a manifest.
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            requires: Vec::new(),
            after: Vec::new(),
            restart: RestartPolicy::OnFailure,
        }
    }

    /// Adds a hard requirement.
    pub fn requires(mut self, dependency: &str) -> Self {
        self.requires.push(dependency.to_string());
        self
    }

    /// Adds an ordering constraint.
    pub fn after(mut self, dependency: &str) -> Self {
        self.after.push(dependency.to_string());
        self
    }

    /// Sets the restart policy.
    pub fn restart(mut self, policy: RestartPolicy) -> Self {
        self.restart = policy;
        self
    }
}

/// State of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// Not started yet.
    Stopped,
    /// Running.
    Online,
    /// Unable to start; needs intervention.
    Maintenance,
}

/// Errors returned by the service manager.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ServiceError {
    /// A service with this name already exists.
    #[error("duplicate service: {0}")]
    DuplicateService(String),
    /// The service is not registered.
    #[error("unknown service: {0}")]
    UnknownService(String),
    /// A required dependency is not registered.
    #[error("{service} requires missing service {dependency}")]
    MissingDependency {
        /// Service declaring the requirement.
        service: String,
        /// Missing dependency.
        dependency: String,
    },
    /// Dependencies contain a cycle.
    #[error("dependency cycle involving {0:?}")]
    DependencyCycle(Vec<String>),
}

/// Dependency resolver and state tracker.
#[derive(Debug, Default)]
pub struct ServiceManager {
    manifests: BTreeMap<String, ServiceManifest>,
    states: BTreeMap<String, ServiceState>,
    failed: BTreeSet<String>,
    order: Vec<String>,
}

impl ServiceManager {
    /// Creates an empty manager.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a service.
    pub fn add(&mut self, manifest: ServiceManifest) -> Result<(), ServiceError> {
        if self.manifests.contains_key(&manifest.name) {
            return Err(ServiceError::DuplicateService(manifest.name));
        }
        self.states
            .insert(manifest.name.clone(), ServiceState::Stopped);
        self.manifests.insert(manifest.name.clone(), manifest);
        Ok(())
    }

    /// Looks up a service manifest.
    pub fn manifest(&self, name: &str) -> Option<&ServiceManifest> {
        self.manifests.get(name)
    }

    /// Number of registered services.
    pub fn len(&self) -> usize {
        self.manifests.len()
    }

    /// Returns `true` when no service is registered.
    pub fn is_empty(&self) -> bool {
        self.manifests.is_empty()
    }

    /// Computes a deterministic start order satisfying `requires` and
    /// `after`.
    pub fn resolve_order(&self) -> Result<Vec<String>, ServiceError> {
        let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for name in self.manifests.keys() {
            indegree.insert(name.as_str(), 0);
            dependents.insert(name.as_str(), Vec::new());
        }
        for manifest in self.manifests.values() {
            let mut deps: Vec<&str> = Vec::new();
            for dep in manifest.requires.iter().chain(manifest.after.iter()) {
                if !self.manifests.contains_key(dep) {
                    return Err(ServiceError::MissingDependency {
                        service: manifest.name.clone(),
                        dependency: dep.clone(),
                    });
                }
                if !deps.iter().any(|existing| *existing == dep.as_str()) {
                    deps.push(dep.as_str());
                }
            }
            for dep in deps {
                *indegree.entry(manifest.name.as_str()).or_insert(0) += 1;
                dependents
                    .entry(dep)
                    .or_default()
                    .push(manifest.name.as_str());
            }
        }
        let mut ready: BTreeSet<&str> = indegree
            .iter()
            .filter(|(_, degree)| **degree == 0)
            .map(|(name, _)| *name)
            .collect();
        let mut order = Vec::with_capacity(self.manifests.len());
        while let Some(name) = ready.pop_first() {
            order.push(name.to_string());
            if let Some(children) = dependents.get(name) {
                for child in children {
                    if let Some(degree) = indegree.get_mut(child) {
                        *degree = degree.saturating_sub(1);
                        if *degree == 0 {
                            ready.insert(child);
                        }
                    }
                }
            }
        }
        if order.len() != self.manifests.len() {
            let mut cycle: Vec<String> = indegree
                .into_iter()
                .filter(|(_, degree)| *degree > 0)
                .map(|(name, _)| name.to_string())
                .collect();
            cycle.sort();
            return Err(ServiceError::DependencyCycle(cycle));
        }
        Ok(order)
    }

    /// Starts every service in dependency order.
    ///
    /// Names listed in `failed` are forced into [`ServiceState::Maintenance`];
    /// any service requiring one of them also enters maintenance. On a
    /// resolution error no state changes.
    pub fn start_all(&mut self, failed: &[&str]) -> Result<Vec<String>, ServiceError> {
        let order = self.resolve_order()?;
        self.failed.clear();
        for name in failed {
            self.failed.insert((*name).to_string());
        }
        for name in &order {
            if self.failed.contains(name) {
                self.states.insert(name.clone(), ServiceState::Maintenance);
                continue;
            }
            let manifest = &self.manifests[name];
            let ready = manifest
                .requires
                .iter()
                .all(|dep| self.states.get(dep).copied() == Some(ServiceState::Online));
            let state = if ready {
                ServiceState::Online
            } else {
                ServiceState::Maintenance
            };
            self.states.insert(name.clone(), state);
        }
        self.order = order.clone();
        Ok(order)
    }

    /// Last computed start order.
    pub fn last_order(&self) -> &[String] {
        &self.order
    }

    /// Current state of a service.
    pub fn state(&self, name: &str) -> Option<ServiceState> {
        self.states.get(name).copied()
    }

    /// Explains why `name` is not online, following `requires` chains.
    ///
    /// Returns an empty list when the service is online or unknown.
    pub fn why_down(&self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        self.explain(name, &mut out, 0);
        out
    }

    fn explain(&self, name: &str, out: &mut Vec<String>, depth: usize) {
        if depth > 8 {
            out.push(alloc::format!("{name}: dependency chain too deep"));
            return;
        }
        let Some(state) = self.state(name) else {
            return;
        };
        if state == ServiceState::Online {
            return;
        }
        if state == ServiceState::Stopped {
            out.push(alloc::format!("{name}: not started"));
            return;
        }
        if self.failed.contains(name) {
            out.push(alloc::format!("{name}: marked failed"));
        }
        if let Some(manifest) = self.manifests.get(name) {
            let mut missing: Vec<&String> = manifest
                .requires
                .iter()
                .filter(|dep| self.state(dep) != Some(ServiceState::Online))
                .collect();
            if missing.is_empty() && !self.failed.contains(name) {
                out.push(alloc::format!("{name}: in maintenance"));
            }
            missing.sort();
            for dep in missing {
                out.push(alloc::format!("{name}: requires {dep}"));
                self.explain(dep, out, depth + 1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> ServiceManager {
        let mut m = ServiceManager::new();
        m.add(ServiceManifest::new("core")).unwrap();
        m.add(ServiceManifest::new("fs").requires("core")).unwrap();
        m.add(ServiceManifest::new("net").requires("core").after("fs"))
            .unwrap();
        m
    }

    #[test]
    fn manifest_builder_and_registration() {
        let manifest = ServiceManifest::new("app")
            .requires("core")
            .after("net")
            .restart(RestartPolicy::Always);
        assert_eq!(manifest.name, "app");
        assert_eq!(manifest.requires, alloc::vec!["core"]);
        assert_eq!(manifest.after, alloc::vec!["net"]);
        assert_eq!(manifest.restart, RestartPolicy::Always);

        let mut m = ServiceManager::new();
        assert!(m.is_empty());
        m.add(manifest.clone()).unwrap();
        assert_eq!(m.len(), 1);
        assert_eq!(m.manifest("app"), Some(&manifest));
        assert_eq!(m.manifest("missing"), None);
        assert_eq!(
            m.add(manifest),
            Err(ServiceError::DuplicateService("app".into()))
        );
    }

    #[test]
    fn dependency_order_is_deterministic_and_explained() {
        let mut m = manager();
        let order = m.resolve_order().unwrap();
        assert_eq!(order, alloc::vec!["core", "fs", "net"]);
        let started = m.start_all(&[]).unwrap();
        assert_eq!(started, order);
        for name in ["core", "fs", "net"] {
            assert_eq!(m.state(name), Some(ServiceState::Online));
            assert!(m.why_down(name).is_empty());
        }
        assert_eq!(m.state("missing"), None);
        assert_eq!(m.last_order(), order.as_slice());
    }

    #[test]
    fn missing_dependencies_and_cycles_are_detected() {
        let mut missing = ServiceManager::new();
        missing
            .add(ServiceManifest::new("app").requires("ghost"))
            .unwrap();
        assert_eq!(
            missing.resolve_order(),
            Err(ServiceError::MissingDependency {
                service: String::from("app"),
                dependency: String::from("ghost"),
            })
        );
        assert!(missing.start_all(&[]).is_err());
        assert_eq!(missing.state("app"), Some(ServiceState::Stopped));

        let mut cycle = ServiceManager::new();
        cycle.add(ServiceManifest::new("a").requires("b")).unwrap();
        cycle.add(ServiceManifest::new("b").requires("a")).unwrap();
        assert_eq!(
            cycle.resolve_order(),
            Err(ServiceError::DependencyCycle(alloc::vec![
                "a".into(),
                "b".into()
            ]))
        );
        assert!(cycle.start_all(&[]).is_err());
    }

    #[test]
    fn failures_propagate_through_requires_but_not_after() {
        let mut m = manager();
        m.add(ServiceManifest::new("handler").after("net")).unwrap();
        m.start_all(&["core"]).unwrap();
        assert_eq!(m.state("core"), Some(ServiceState::Maintenance));
        assert_eq!(m.state("fs"), Some(ServiceState::Maintenance));
        assert_eq!(m.state("net"), Some(ServiceState::Maintenance));
        // `handler` only orders after net; it does not require it.
        assert_eq!(m.state("handler"), Some(ServiceState::Online));

        let why = m.why_down("net");
        assert!(why.iter().any(|line| line == "net: requires core"));
        assert!(why.iter().any(|line| line == "core: marked failed"));
        assert!(m.why_down("handler").is_empty());
        assert!(m.why_down("missing").is_empty());

        // Starting again without failures brings everything online.
        m.start_all(&[]).unwrap();
        assert_eq!(m.state("net"), Some(ServiceState::Online));
        assert!(m.why_down("net").is_empty());
    }

    #[test]
    fn depending_on_an_online_requirement_succeeds() {
        let mut m = ServiceManager::new();
        m.add(ServiceManifest::new("base")).unwrap();
        m.add(ServiceManifest::new("mid").requires("base").after("base"))
            .unwrap();
        m.add(ServiceManifest::new("top").requires("mid")).unwrap();
        let order = m.start_all(&["mid"]).unwrap();
        assert_eq!(order, alloc::vec!["base", "mid", "top"]);
        assert_eq!(m.state("base"), Some(ServiceState::Online));
        assert_eq!(m.state("mid"), Some(ServiceState::Maintenance));
        assert_eq!(m.state("top"), Some(ServiceState::Maintenance));
        let why = m.why_down("top");
        assert!(why.iter().any(|line| line == "top: requires mid"));
        assert!(why.iter().any(|line| line == "mid: marked failed"));
    }
}
