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

//! Lightweight built-in driver module registry.
//!
//! Mirrors the parts of ESXi's `Mod_*` layer that matter for built-in
//! drivers: stable module IDs, lifecycle state, use/refcount, consumed
//! resource count (bound devices), pre-unload hooks and `/proc/modules`
//! observability. Loadable ELF modules are intentionally out of scope for now;
//! every driver descriptor registered at boot becomes a module with
//! `unloadable = false`.

use alloc::{format, string::String, vec::Vec};
use spin::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleState {
    Loaded,
    Unloading,
    Unloaded,
    Failed,
}

impl ModuleState {
    pub fn name(self) -> &'static str {
        match self {
            Self::Loaded => "live",
            Self::Unloading => "unloading",
            Self::Unloaded => "unloaded",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleError {
    NotFound,
    Busy,
    NotUnloadable,
}

pub struct ModuleRecord {
    pub id: u16,
    pub name: &'static str,
    pub state: ModuleState,
    pub refcount: u32,
    pub consumed: u32,
    pub unloadable: bool,
    pub hooks: Vec<fn()>,
}

static MODULES: Mutex<Vec<ModuleRecord>> = Mutex::new(Vec::new());

fn with_record<R>(name: &str, f: impl FnOnce(&mut ModuleRecord) -> R) -> Option<R> {
    let mut modules = MODULES.lock();
    modules
        .iter_mut()
        .find(|m| m.name == name)
        .map(|record| f(record))
}

/// Register a built-in module (idempotent). IDs start at 1; 0 is the
/// vmkernel itself (not stored here).
pub fn register_builtin(name: &'static str) -> Option<u16> {
    let mut modules = MODULES.lock();
    if let Some(existing) = modules.iter().find(|m| m.name == name) {
        return Some(existing.id);
    }
    if modules.len() >= 255 {
        return None;
    }
    let id = (modules.len() + 1) as u16;
    modules.push(ModuleRecord {
        id,
        name,
        state: ModuleState::Loaded,
        refcount: 1,
        consumed: 0,
        unloadable: false,
        hooks: Vec::new(),
    });
    Some(id)
}

pub fn id_of(name: &str) -> Option<u16> {
    MODULES.lock().iter().find(|m| m.name == name).map(|m| m.id)
}

pub fn inc_use(name: &str) -> bool {
    with_record(name, |m| {
        if m.state == ModuleState::Loaded {
            m.refcount = m.refcount.saturating_add(1);
            true
        } else {
            false
        }
    })
    .unwrap_or(false)
}

pub fn dec_use(name: &str) -> bool {
    with_record(name, |m| {
        m.refcount = m.refcount.saturating_sub(1);
        true
    })
    .unwrap_or(false)
}

/// Account one bound device/resource to the module.
pub fn inc_resource(name: &str) -> bool {
    with_record(name, |m| {
        if m.state == ModuleState::Loaded {
            m.consumed = m.consumed.saturating_add(1);
            true
        } else {
            false
        }
    })
    .unwrap_or(false)
}

pub fn dec_resource(name: &str) -> bool {
    with_record(name, |m| {
        m.consumed = m.consumed.saturating_sub(1);
        true
    })
    .unwrap_or(false)
}

pub fn register_pre_unload(name: &str, hook: fn()) -> bool {
    with_record(name, |m| m.hooks.push(hook)).is_some()
}

/// Attempt to unload a module. Built-in modules are never unloadable; the
/// check order mirrors ESXi (busy if refs/resources remain, then hooks).
pub fn unload(name: &str) -> Result<(), ModuleError> {
    let mut modules = MODULES.lock();
    let Some(record) = modules.iter_mut().find(|m| m.name == name) else {
        return Err(ModuleError::NotFound);
    };
    if !record.unloadable {
        return Err(ModuleError::NotUnloadable);
    }
    if record.refcount > 0 || record.consumed > 0 {
        return Err(ModuleError::Busy);
    }
    record.state = ModuleState::Unloading;
    let hooks = record.hooks.clone();
    for hook in hooks {
        hook();
    }
    record.state = ModuleState::Unloaded;
    Ok(())
}

/// Text snapshot for `/proc/modules`.
pub fn format_list() -> String {
    let modules = MODULES.lock();
    let mut out = String::new();
    out.push_str("id\tname\tstate\trefs\tconsumed\tunloadable\n");
    for m in modules.iter() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\n",
            m.id,
            m.name,
            m.state.name(),
            m.refcount,
            m.consumed,
            if m.unloadable { "yes" } else { "no" }
        ));
    }
    out
}
