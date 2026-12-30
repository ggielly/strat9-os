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

//! Component initialization system for Strat9-OS.
//!
//! Provides modular component registration and dependency-ordered initialization.
//! Components are registered at compile time via `#[init_component]` and discovered
//! at runtime through the `.component_entries` linker section.
//!
//! # Usage
//!
//! ```rust,ignore
//! #[component::init_component(bootstrap, priority = 1)]
//! fn vfs_init() -> Result<(), component::ComponentInitError> {
//!     vfs::init();
//!     Ok(())
//! }
//!
//! #[component::init_component(kthread, priority = 2, depends_on = vfs_init)]
//! fn fs_ext4_init() -> Result<(), component::ComponentInitError> {
//!     fs_ext4::init();
//!     Ok(())
//! }
//! ```
//!
//! Call `component::init_all(InitStage::Bootstrap)` at the appropriate point
//! in `kernel_main` to run all registered components in dependency order.

#![no_std]
#![allow(unsafe_code)]
#![allow(unsafe_op_in_unsafe_fn)]

extern crate alloc;

use alloc::{collections::BTreeMap, string::String, vec, vec::Vec};

pub use component_macro::{init_component, parse_components_toml};

// ========== Stage ==================================================

/// Initialization stages for components.
///
/// - `Bootstrap` : Early kernel initialization, before SMP.
/// - `Kthread`   : After SMP enabled, in kernel-thread context.
/// - `Hardware`  : After scheduler started, device/driver probing.
/// - `Process`   : After first user process created.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum InitStage {
    Bootstrap = 0,
    Kthread = 1,
    Hardware = 2,
    Process = 3,
}

// ========== Error ==================================================

/// Errors that a component initializer may return.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ComponentInitError {
    UninitializedDependencies(String),
    InitFailed(&'static str),
    Unknown,
}

impl core::fmt::Display for ComponentInitError {
    /// Performs the fmt operation.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UninitializedDependencies(dep) => {
                write!(f, "Uninitialized dependency: {dep}")
            }
            Self::InitFailed(msg) => write!(f, "Init failed: {msg}"),
            Self::Unknown => write!(f, "Unknown error"),
        }
    }
}

// ========== ComponentEntry ====================

/// Entry placed in `.component_entries` by `#[init_component]`.
///
/// All fields are `'static` because this struct lives in a `#[used] static`.
///
/// # Memory layout
///
/// `#[repr(C)]` ensures a stable layout; `init_all()` validates the linker
/// section bounds and alignment before iterating entries as a typed slice.
#[repr(C)]
pub struct ComponentEntry {
    /// Function name as written in source : used for dependency resolution.
    pub name: &'static str,
    /// Lifecycle stage this component belongs to.
    pub stage: InitStage,
    /// The registered initializer.
    pub init_fn: fn() -> Result<(), ComponentInitError>,
    /// `"file!():fn_name"` : for log messages only.
    pub path: &'static str,
    /// Lower value = earlier init within the same topological level.
    pub priority: u32,
    /// Names of same-stage functions that must complete before this one.
    pub depends_on: &'static [&'static str],
}

impl ComponentEntry {
    /// Construct a `ComponentEntry` (usable in `const` / `static` contexts).
    pub const fn new(
        name: &'static str,
        stage: InitStage,
        init_fn: fn() -> Result<(), ComponentInitError>,
        path: &'static str,
        priority: u32,
        depends_on: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            stage,
            init_fn,
            path,
            priority,
            depends_on,
        }
    }
}

// ========== ComponentInfo ====================

/// Human-readable component metadata (not stored in the linker section).
#[derive(Debug)]
pub struct ComponentInfo {
    pub name: String,
    pub path: String,
    pub priority: u32,
}

impl ComponentInfo {
    /// Creates a new instance.
    pub fn new(name: &'static str, path: &'static str, priority: u32) -> Self {
        Self {
            name: String::from(name),
            path: String::from(path),
            priority,
        }
    }
}

impl PartialEq for ComponentInfo {
    /// Performs the eq operation.
    fn eq(&self, o: &Self) -> bool {
        self.priority == o.priority
    }
}
impl Eq for ComponentInfo {}
impl Ord for ComponentInfo {
    /// Performs the cmp operation.
    fn cmp(&self, o: &Self) -> core::cmp::Ordering {
        self.priority.cmp(&o.priority)
    }
}
impl PartialOrd for ComponentInfo {
    /// Performs the partial cmp operation.
    fn partial_cmp(&self, o: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

// ========== Linker section symbols ========================================

// SAFETY: symbols defined by the kernel linker script; bracket the `.component_entries`
// section. All objects between them are `ComponentEntry` structs placed by the
// `#[init_component]` macro.
#[allow(improper_ctypes)]
extern "C" {
    static __start_component_entries: ComponentEntry;
    static __stop_component_entries: ComponentEntry;
}

/// Validates linker-provided section bounds: start/stop order, alignment and
/// exact multiple of the entry size. Returns the entry count or `None`.
fn section_entry_count(start: usize, stop: usize) -> Option<usize> {
    let align = core::mem::align_of::<ComponentEntry>();
    let size = core::mem::size_of::<ComponentEntry>();
    if size == 0
        || start > stop
        || start % align != 0
        || stop % align != 0
        || (stop - start) % size != 0
    {
        return None;
    }
    Some((stop - start) / size)
}

/// Borrows the `.component_entries` section as a slice.
///
/// Returns an empty slice if the linker bounds are inconsistent instead of
/// dereferencing a misaligned or truncated table.
fn section_entries() -> &'static [ComponentEntry] {
    let start = &raw const __start_component_entries as *const ComponentEntry;
    let stop = &raw const __stop_component_entries as *const ComponentEntry;
    let Some(count) = section_entry_count(start as usize, stop as usize) else {
        log::error!("[component] invalid .component_entries linker bounds");
        return &[];
    };
    if count == 0 {
        return &[];
    }
    // SAFETY: linker symbols bracket `.component_entries`; validated above:
    // start is aligned, stop >= start and the byte length is a whole multiple
    // of `ComponentEntry`. The static section is immutable after linking.
    unsafe { core::slice::from_raw_parts(start, count) }
}

// ========== init_all ========================================

/// Validated dependency graph for one stage.
struct StageGraph<'a> {
    components: Vec<&'a ComponentEntry>,
    adj: Vec<Vec<usize>>,
    in_degree: Vec<usize>,
}

fn build_stage_graph<'a>(
    entries: &'a [ComponentEntry],
    stage: InitStage,
) -> Result<StageGraph<'a>, ComponentInitError> {
    let components: Vec<&ComponentEntry> = entries
        .iter()
        .filter(|entry| entry.stage == stage)
        .collect();
    if components.is_empty() {
        return Ok(StageGraph {
            components,
            adj: Vec::new(),
            in_degree: Vec::new(),
        });
    }

    let n = components.len();
    let mut name_to_idx: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, entry) in components.iter().enumerate() {
        if name_to_idx.insert(entry.name, idx).is_some() {
            log::error!(
                "[component] duplicate component name '{}' in {:?} stage",
                entry.name,
                stage
            );
            return Err(ComponentInitError::InitFailed(entry.name));
        }
    }

    // in_degree[i] = number of unresolved same-stage deps of component i
    let mut in_degree = vec![0usize; n];
    // adj[i] = indices of components that must run AFTER component i
    let mut adj: Vec<Vec<usize>> = (0..n).map(|_| Vec::new()).collect();

    for (i, entry) in components.iter().enumerate() {
        for &dep_name in entry.depends_on {
            if let Some(&dep_idx) = name_to_idx.get(dep_name) {
                if dep_idx == i {
                    log::error!(
                        "[component] '{}' depends on itself in {:?} stage",
                        entry.name,
                        stage
                    );
                    return Err(ComponentInitError::InitFailed(entry.name));
                }
                adj[dep_idx].push(i);
                in_degree[i] += 1;
            } else if let Some(other) = entries.iter().find(|e| e.name == dep_name) {
                if other.stage < stage {
                    log::warn!(
                        "[component] '{}': dep '{}' is in earlier {:?} stage (already run)",
                        entry.name,
                        dep_name,
                        other.stage
                    );
                } else {
                    log::error!(
                        "[component] '{}': dep '{}' is in later {:?} stage, cannot run after {:?}",
                        entry.name,
                        dep_name,
                        other.stage,
                        stage
                    );
                    return Err(ComponentInitError::UninitializedDependencies(
                        alloc::format!(
                            "{} depends on later-stage {} ({:?})",
                            entry.name,
                            dep_name,
                            other.stage
                        ),
                    ));
                }
            } else {
                log::warn!(
                    "[component] '{}': dep '{}' not registered in any stage (skipped)",
                    entry.name,
                    dep_name
                );
            }
        }
    }

    Ok(StageGraph {
        components,
        adj,
        in_degree,
    })
}

/// Orders the components of `stage` sequentially, validating metadata.
///
/// Pure over the entry slice so ordering, duplicate-name and cross-stage
/// dependency cases can be tested without the linker section.
fn plan_stage<'a>(
    entries: &'a [ComponentEntry],
    stage: InitStage,
) -> Result<Vec<&'a ComponentEntry>, ComponentInitError> {
    let StageGraph {
        components,
        adj,
        mut in_degree,
    } = build_stage_graph(entries, stage)?;
    if components.is_empty() {
        return Ok(Vec::new());
    }
    let n = components.len();

    // Kahn's topological sort with priority as the tiebreaker.
    let mut ready: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    ready.sort_by_key(|&i| components[i].priority);
    let mut ordered: Vec<usize> = Vec::with_capacity(n);

    while !ready.is_empty() {
        let idx = ready.remove(0);
        ordered.push(idx);

        let mut newly_ready: Vec<usize> = Vec::new();
        for &succ in &adj[idx] {
            in_degree[succ] -= 1;
            if in_degree[succ] == 0 {
                newly_ready.push(succ);
            }
        }
        for nr in newly_ready {
            let pos =
                ready.partition_point(|&i| components[i].priority <= components[nr].priority);
            ready.insert(pos, nr);
        }
    }

    // Cycle detection fallback: cyclic components run last in priority order.
    if ordered.len() != n {
        log::error!(
            "[component] Dependency cycle in {:?} stage : cyclic components will run last",
            stage
        );
        let mut remaining: Vec<usize> = (0..n).filter(|i| !ordered.contains(i)).collect();
        remaining.sort_by_key(|&i| components[i].priority);
        ordered.extend(remaining);
    }

    Ok(ordered.into_iter().map(|idx| components[idx]).collect())
}

/// Plans the stage in dependency waves: every entry in a wave is mutually
/// independent and may run concurrently. Entries within a wave are sorted by
/// priority, and waves are ordered so all dependencies finish before their
/// dependents start.
fn plan_stage_waves<'a>(
    entries: &'a [ComponentEntry],
    stage: InitStage,
) -> Result<Vec<Vec<&'a ComponentEntry>>, ComponentInitError> {
    let StageGraph {
        components,
        adj,
        mut in_degree,
    } = build_stage_graph(entries, stage)?;
    if components.is_empty() {
        return Ok(Vec::new());
    }
    let n = components.len();
    let mut ready: Vec<usize> = (0..n).filter(|&i| in_degree[i] == 0).collect();
    let mut done = vec![false; n];
    let mut waves: Vec<Vec<&ComponentEntry>> = Vec::new();
    let mut planned = 0usize;

    while !ready.is_empty() {
        ready.sort_by_key(|&i| components[i].priority);
        let mut next = Vec::new();
        for &idx in &ready {
            done[idx] = true;
            for &succ in &adj[idx] {
                in_degree[succ] -= 1;
                if in_degree[succ] == 0 {
                    next.push(succ);
                }
            }
        }
        planned += ready.len();
        waves.push(ready.iter().map(|&idx| components[idx]).collect());
        ready = next;
    }

    if planned != n {
        log::error!(
            "[component] Dependency cycle in {:?} stage : cyclic components will run last",
            stage
        );
        let mut remaining: Vec<usize> = (0..n).filter(|&i| !done[i]).collect();
        remaining.sort_by_key(|&i| components[i].priority);
        waves.push(remaining.iter().map(|&idx| components[idx]).collect());
    }

    Ok(waves)
}

/// Optional host-provided executor for independent components of a wave.
/// Returns results in the same order as `entries`.
pub type ParallelRunner =
    fn(&[&'static ComponentEntry]) -> Vec<Result<(), ComponentInitError>>;

static PARALLEL_RUNNER: spin::Mutex<Option<ParallelRunner>> = spin::Mutex::new(None);

/// Install (or replace) the parallel executor used by [`init_all`] when a
/// stage has independent components. Must be called after the scheduler is
/// live; pre-scheduler stages keep the sequential path.
pub fn set_parallel_runner(runner: ParallelRunner) {
    *PARALLEL_RUNNER.lock() = Some(runner);
}

/// Initialize all components registered for `stage` in dependency order.
///
/// ## Algorithm (Kahn's topological sort)
///
/// 1. Collect every `ComponentEntry` in `.component_entries` that matches the
///    requested stage.
/// 2. Build a directed graph from `depends_on` edges (A=>B: A must run first).
/// 3. Topological sort with `priority` as the tiebreaker when multiple
///    components become ready at the same time (lower number = earlier).
/// 4. Execute each initializer in the computed order.
///
/// Cross-stage dependencies (names not found in the current stage) are warned
/// about and skipped : they are assumed to have already run in a prior stage.
/// A dependency declared on a later stage is rejected as an ordering error.
///
/// Detected cycles are logged as errors; cyclic components are appended in
/// priority order after the acyclic ones (best-effort fallback).
///
/// Initializers run in order even after one fails (dependents are not
/// skipped); the first failure is returned to the caller.
pub fn init_all(stage: InitStage) -> Result<(), ComponentInitError> {
    let entries = section_entries();
    let runner = *PARALLEL_RUNNER.lock();
    let waves = match runner {
        Some(_) => Some(plan_stage_waves(entries, stage)?),
        None => None,
    };
    let parallel = waves
        .as_ref()
        .map_or(false, |w| w.iter().any(|wave| wave.len() > 1));
    let ordered: Vec<&'static ComponentEntry> = if parallel {
        waves
            .as_ref()
            .expect("waves planned")
            .iter()
            .flatten()
            .copied()
            .collect()
    } else {
        plan_stage(entries, stage)?
    };

    if ordered.is_empty() {
        log::info!("[component] No components registered for {:?} stage", stage);
        return Ok(());
    }

    log::info!(
        "[component] {:?} stage : {} component(s) to initialize",
        stage,
        ordered.len()
    );
    if parallel {
        log::info!("[component] {:?} stage : parallel execution enabled", stage);
    }

    for e in &ordered {
        log::info!(
            "[component]  [{:3}] {}{}",
            e.priority,
            e.name,
            if e.depends_on.is_empty() {
                String::new()
            } else {
                alloc::format!(" (after: {})", e.depends_on.join(", "))
            }
        );
    }

    let mut failed = 0usize;
    let mut first_failed: Option<&'static str> = None;
    let mut record = |entry: &ComponentEntry, result: Result<(), ComponentInitError>| match result {
        Ok(()) => log::info!("[component]   OK  {}", entry.name),
        Err(e) => {
            log::error!("[component]   ERR {}: {}", entry.name, e);
            failed += 1;
            if first_failed.is_none() {
                first_failed = Some(entry.name);
            }
        }
    };
    if parallel {
        let runner = runner.expect("parallel runner present");
        let waves = waves.as_ref().expect("waves planned");
        for wave in waves {
            let results = if wave.len() > 1 {
                runner(wave)
            } else {
                vec![(wave[0].init_fn)()]
            };
            for (entry, result) in wave.iter().zip(results) {
                record(entry, result);
            }
        }
    } else {
        for entry in ordered {
            record(entry, (entry.init_fn)());
        }
    }

    log::info!("[component] {:?} stage complete ({} failed)", stage, failed);
    if let Some(name) = first_failed {
        Err(ComponentInitError::InitFailed(name))
    } else {
        Ok(())
    }
}

// ========== list_components ==========

/// Return all registered components sorted by stage then priority (for debug).
pub fn list_components() -> Vec<&'static ComponentEntry> {
    let mut components: Vec<&'static ComponentEntry> = section_entries().iter().collect();

    components.sort_by(|a, b| {
        a.stage
            .cmp(&b.stage)
            .then_with(|| a.priority.cmp(&b.priority))
            .then_with(|| a.name.cmp(b.name))
    });

    components
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok_init() -> Result<(), ComponentInitError> {
        Ok(())
    }

    static ORDER_ENTRIES: [ComponentEntry; 3] = [
        ComponentEntry::new("base", InitStage::Bootstrap, ok_init, "test", 2, &[]),
        ComponentEntry::new("indep", InitStage::Bootstrap, ok_init, "test", 1, &[]),
        ComponentEntry::new(
            "dep",
            InitStage::Bootstrap,
            ok_init,
            "test",
            0,
            &["base"],
        ),
    ];

    #[test]
    fn plan_orders_dependencies_with_priority_ties() {
        let ordered = plan_stage(&ORDER_ENTRIES, InitStage::Bootstrap).unwrap();
        let names: Vec<&str> = ordered.iter().map(|e| e.name).collect();
        assert_eq!(names, ["indep", "base", "dep"]);
    }

    #[test]
    fn plan_detects_duplicate_names_and_self_dependency() {
        static DUPES: [ComponentEntry; 2] = [
            ComponentEntry::new("same", InitStage::Bootstrap, ok_init, "test", 0, &[]),
            ComponentEntry::new("same", InitStage::Bootstrap, ok_init, "test", 1, &[]),
        ];
        assert!(matches!(
            plan_stage(&DUPES, InitStage::Bootstrap),
            Err(ComponentInitError::InitFailed("same"))
        ));

        static SELF_DEP: [ComponentEntry; 1] = [ComponentEntry::new(
            "selfish",
            InitStage::Bootstrap,
            ok_init,
            "test",
            0,
            &["selfish"],
        )];
        assert!(matches!(
            plan_stage(&SELF_DEP, InitStage::Bootstrap),
            Err(ComponentInitError::InitFailed("selfish"))
        ));
    }

    #[test]
    fn plan_rejects_later_stage_dependency_and_accepts_earlier() {
        static LATER: [ComponentEntry; 2] = [
            ComponentEntry::new(
                "early",
                InitStage::Bootstrap,
                ok_init,
                "test",
                0,
                &["later"],
            ),
            ComponentEntry::new("later", InitStage::Kthread, ok_init, "test", 0, &[]),
        ];
        assert!(matches!(
            plan_stage(&LATER, InitStage::Bootstrap),
            Err(ComponentInitError::UninitializedDependencies(_))
        ));

        static EARLIER: [ComponentEntry; 2] = [
            ComponentEntry::new("first", InitStage::Bootstrap, ok_init, "test", 0, &[]),
            ComponentEntry::new(
                "second",
                InitStage::Kthread,
                ok_init,
                "test",
                0,
                &["first"],
            ),
        ];
        let ordered = plan_stage(&EARLIER, InitStage::Kthread).unwrap();
        assert_eq!(ordered.len(), 1);
        assert_eq!(ordered[0].name, "second");
    }

    #[test]
    fn plan_waves_groups_independent_components() {
        static WAVE_ENTRIES: [ComponentEntry; 5] = [
            ComponentEntry::new("root", InitStage::Hardware, ok_init, "test", 0, &[]),
            ComponentEntry::new("a", InitStage::Hardware, ok_init, "test", 2, &["root"]),
            ComponentEntry::new("b", InitStage::Hardware, ok_init, "test", 1, &["root"]),
            ComponentEntry::new(
                "join",
                InitStage::Hardware,
                ok_init,
                "test",
                0,
                &["a", "b"],
            ),
            ComponentEntry::new("c", InitStage::Hardware, ok_init, "test", 3, &["root"]),
        ];
        let waves = plan_stage_waves(&WAVE_ENTRIES, InitStage::Hardware).unwrap();
        let names: Vec<Vec<&str>> = waves
            .iter()
            .map(|w| w.iter().map(|e| e.name).collect())
            .collect();
        assert_eq!(names, vec![vec!["root"], vec!["b", "a", "c"], vec!["join"]]);
    }

    #[test]
    fn linker_bounds_validation_rejects_malformed_sections() {
        let align = core::mem::align_of::<ComponentEntry>();
        let size = core::mem::size_of::<ComponentEntry>();
        assert_eq!(section_entry_count(align, align + 2 * size), Some(2));
        assert_eq!(section_entry_count(align, align), Some(0));
        assert_eq!(section_entry_count(align + 1, align + 1 + size), None);
        assert_eq!(section_entry_count(align, align + size - 1), None);
        assert_eq!(section_entry_count(align + size, align), None);
    }
}

// ========== parse_metadata ==========

/// Parse `Components.toml` at compile time and return the dependency metadata.
///
/// Delegates to [`parse_components_toml!`] which searches for `Components.toml`
/// starting from the calling crate's directory.
///
/// Returns `&'static [(&'static str, &'static [&'static str])]`
/// where each element is `(component_name, &[dep1, dep2, ...])`.
#[macro_export]
macro_rules! parse_metadata {
    () => {
        component::parse_components_toml!()
    };
}
