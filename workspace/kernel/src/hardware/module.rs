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

use alloc::{format, string::{String, ToString}, vec::Vec};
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
pub struct ModuleImageInfo {
    pub sections: u16,
    pub symbols: u32,
    pub text_size: u64,
}

/// Validate a relocatable ELF64/x86-64 kernel module image before any
/// relocation or code execution. This is the trust boundary used by a future
/// signed loader (`vmkload_mod` equivalent): it rejects truncated images,
/// wrong architecture, non-`ET_REL` files and out-of-range section tables.
///
/// Signature verification is performed by the caller with
/// `crate::crypto::verify_signature` before calling this function.
pub fn validate_image(bytes: &[u8]) -> Result<ModuleImageInfo, &'static str> {
    if bytes.len() < 64 {
        return Err("truncated ELF header");
    }
    if &bytes[0..4] != b"\x7FELF" {
        return Err("bad ELF magic");
    }
    if bytes[4] != 2 {
        return Err("not ELF64");
    }
    if bytes[5] != 1 {
        return Err("not little-endian");
    }
    let e_type = u16::from_le_bytes([bytes[16], bytes[17]]);
    if e_type != 1 {
        return Err("module must be ET_REL");
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != 62 {
        return Err("module must target x86-64");
    }
    let e_shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap());
    let e_shentsize = u16::from_le_bytes([bytes[58], bytes[59]]);
    let e_shnum = u16::from_le_bytes([bytes[60], bytes[61]]);
    if e_shnum != 0 && e_shentsize < 64 {
        return Err("bad section header size");
    }
    let table_end = e_shoff
        .checked_add((e_shnum as u64).checked_mul(e_shentsize as u64).ok_or("section table overflow")?)
        .ok_or("section table overflow")?;
    if table_end > bytes.len() as u64 {
        return Err("section table out of bounds");
    }
    let mut symbols = 0u32;
    let mut text_size = 0u64;
    for i in 0..e_shnum {
        let off = (e_shoff + (i as u64) * (e_shentsize as u64)) as usize;
        let sh_type = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap());
        let sh_size = u64::from_le_bytes(bytes[off + 32..off + 40].try_into().unwrap());
        if sh_type == 2 {
            if sh_size % 24 != 0 {
                return Err("bad symbol table size");
            }
            symbols = (sh_size / 24) as u32;
        }
        if sh_type == 1 {
            text_size = text_size.saturating_add(sh_size);
        }
    }
    Ok(ModuleImageInfo {
        sections: e_shnum,
        symbols,
        text_size,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleError {
    NotFound,
    Busy,
    NotUnloadable,
    InvalidImage,
}

pub struct ModuleRecord {
    pub id: u16,
    pub name: &'static str,
    pub state: ModuleState,
    pub refcount: u32,
    pub consumed: u32,
    pub unloadable: bool,
    pub hooks: Vec<fn()>,
    pub namespaces: Vec<(&'static str, u16)>,
    pub deps: Vec<&'static str>,
    pub mem_used: u64,
    pub mem_limit: u64,
}

static MODULES: Mutex<Vec<ModuleRecord>> = Mutex::new(Vec::new());
static EXPORTS: Mutex<Vec<(&'static str, u64)>> = Mutex::new(Vec::new());

/// Register a kernel symbol exported to loadable modules.
pub fn register_export(name: &'static str, addr: u64) {
    let mut exports = EXPORTS.lock();
    if let Some(existing) = exports.iter_mut().find(|(n, _)| *n == name) {
        existing.1 = addr;
    } else {
        exports.push((name, addr));
    }
}

/// Resolve a symbol exported by the kernel (or another loaded module).
pub fn lookup_export(name: &str) -> Option<u64> {
    EXPORTS
        .lock()
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, addr)| *addr)
}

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
        namespaces: Vec::new(),
        deps: Vec::new(),
        mem_used: 0,
        mem_limit: 64 * 1024 * 1024,
    });
    Some(id)
}

/// Register a loadable module after its image has been validated and its
/// signature checked by the caller. The image itself is not executable yet;
/// this records the module lifecycle so dependencies and unload can be tracked.
pub fn register_loadable(name: &'static str, image: &[u8]) -> Result<u16, ModuleError> {
    validate_image(image).map_err(|_| ModuleError::InvalidImage)?;
    let mut modules = MODULES.lock();
    if let Some(existing) = modules.iter().find(|m| m.name == name) {
        return Ok(existing.id);
    }
    if modules.len() >= 255 {
        return Err(ModuleError::InvalidImage);
    }
    let id = (modules.len() + 1) as u16;
    modules.push(ModuleRecord {
        id,
        name,
        state: ModuleState::Loaded,
        refcount: 1,
        consumed: 0,
        unloadable: true,
        hooks: Vec::new(),
        namespaces: Vec::new(),
        deps: Vec::new(),
        mem_used: 0,
        mem_limit: 64 * 1024 * 1024,
    });
    Ok(id)
}

/// Per-driver memory accounting (P2.2 isolation precursor). A zero limit
/// means unlimited; `charge_memory` refuses allocations beyond the limit.
pub fn set_memory_limit(name: &str, limit: u64) -> bool {
    with_record(name, |m| m.mem_limit = limit).is_some()
}

pub fn charge_memory(name: &str, bytes: u64) -> bool {
    with_record(name, |m| {
        let next = m.mem_used.saturating_add(bytes);
        if m.mem_limit != 0 && next > m.mem_limit {
            false
        } else {
            m.mem_used = next;
            true
        }
    })
    .unwrap_or(false)
}

pub fn release_memory(name: &str, bytes: u64) -> bool {
    with_record(name, |m| {
        m.mem_used = m.mem_used.saturating_sub(bytes);
        true
    })
    .unwrap_or(false)
}

/// Charge a driver allocation when the named module is registered (no-op for
/// legacy drivers without module metadata so the boot path is never broken).
pub fn charge_dma(name: &str, bytes: usize) -> bool {
    let known = MODULES.lock().iter().any(|m| m.name == name);
    if known {
        charge_memory(name, bytes as u64)
    } else {
        true
    }
}

pub fn release_dma(name: &str, bytes: usize) {
    let _ = release_memory(name, bytes as u64);
}

pub fn add_namespace(name: &str, namespace: &'static str, version: u16) -> bool {
    with_record(name, |m| m.namespaces.push((namespace, version))).is_some()
}

/// Declare that `name` depends on `dep`: increments the dependency refcount so
/// `unload(dep)` returns `Busy` until `name` is unloaded.
pub fn add_dependency(name: &str, dep: &'static str) -> bool {
    let mut modules = MODULES.lock();
    if !modules.iter().any(|m| m.name == dep) {
        return false;
    }
    let Some(rec) = modules.iter_mut().find(|m| m.name == name) else {
        return false;
    };
    if !rec.deps.contains(&dep) {
        rec.deps.push(dep);
        if let Some(d) = modules.iter_mut().find(|m| m.name == dep) {
            d.refcount = d.refcount.saturating_add(1);
        }
    }
    true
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

pub fn mark_failed(name: &str) -> bool {
    with_record(name, |m| {
        m.state = ModuleState::Failed;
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
    let idx = modules
        .iter()
        .position(|m| m.name == name)
        .ok_or(ModuleError::NotFound)?;
    {
        let record = &mut modules[idx];
        if !record.unloadable {
            return Err(ModuleError::NotUnloadable);
        }
        if record.refcount > 0 || record.consumed > 0 {
            return Err(ModuleError::Busy);
        }
        record.state = ModuleState::Unloading;
    }
    let hooks = modules[idx].hooks.clone();
    let deps = modules[idx].deps.clone();
    drop(modules);
    for hook in hooks {
        hook();
    }
    let mut modules = MODULES.lock();
    for dep in deps {
        if let Some(d) = modules.iter_mut().find(|m| m.name == dep) {
            d.refcount = d.refcount.saturating_sub(1);
        }
    }
    if let Some(record) = modules.get_mut(idx) {
        record.state = ModuleState::Unloaded;
    }
    Ok(())
}

/// Text snapshot for `/proc/modules`.
pub fn format_list() -> String {
    let modules = MODULES.lock();
    let mut out = String::new();
    out.push_str("id\tname\tstate\trefs\tconsumed\tmem_used\tmem_limit\tunloadable\n");
    for m in modules.iter() {
        out.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            m.id,
            m.name,
            m.state.name(),
            m.refcount,
            m.consumed,
            m.mem_used,
            if m.mem_limit == 0 {
                String::from("unlimited")
            } else {
                m.mem_limit.to_string()
            },
            if m.unloadable { "yes" } else { "no" }
        ));
    }
    out
}
