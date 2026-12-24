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

//! Minimal namespace binding (temporary global table).
//!
//! Maps path prefixes to IPC ports for scheme dispatch.

pub mod v2;

use crate::{process::Pid, sync::SpinLock, syscall::error::SyscallError};
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
};

/// One namespace entry plus the thread group that bound it.
struct Binding {
    port_id: u64,
    /// Binder identity: the owning task's thread-group id.
    owner: Pid,
}

struct Namespace {
    /// `(ipc_namespace_key, path) -> binding`. Key 0 is the shared host
    /// namespace; silos with `NS_FLAG_IPC` use their silo id.
    bindings: BTreeMap<(u32, String), Binding>,
}

impl Namespace {
    /// Creates a new instance.
    const fn new() -> Self {
        Namespace {
            bindings: BTreeMap::new(),
        }
    }
}

static NAMESPACE: SpinLock<Namespace> = SpinLock::new(Namespace::new());

/// Canonicalise a namespace path: absolute, no NUL, no `.`/`..` segments,
/// collapsed duplicate slashes and no trailing slash (except `/` itself).
fn normalize_path(path: &str) -> Result<String, SyscallError> {
    if path.is_empty() || !path.starts_with('/') || path.contains('\0') {
        return Err(SyscallError::InvalidArgument);
    }
    let mut out = String::with_capacity(path.len());
    for segment in path.split('/') {
        if segment.is_empty() {
            continue;
        }
        if segment == "." || segment == ".." {
            return Err(SyscallError::InvalidArgument);
        }
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// Performs the bind operation.
///
/// `owner` is the binder identity (task tgid); it authorises a later
/// [`unbind`] and lets [`bind`] take over a stale entry.
pub fn bind(path: &str, port_id: u64, owner: Pid) -> Result<(), SyscallError> {
    let path = normalize_path(path)?;
    let key = crate::silo::current_ipc_namespace_key();
    let mut ns = NAMESPACE.lock();
    ns.bindings.insert((key, path), Binding { port_id, owner });
    Ok(())
}

/// Performs the unbind operation.
pub fn unbind(path: &str) -> Result<(), SyscallError> {
    let path = normalize_path(path)?;
    let key = crate::silo::current_ipc_namespace_key();
    let mut ns = NAMESPACE.lock();
    ns.bindings
        .remove(&(key, path))
        .ok_or(SyscallError::BadHandle)?;
    Ok(())
}

/// Return the recorded owner of `path`, or `None` when it is not bound.
pub fn owner_of(path: &str) -> Option<Pid> {
    let path = normalize_path(path).ok()?;
    let key = crate::silo::current_ipc_namespace_key();
    NAMESPACE.lock().bindings.get(&(key, path)).map(|b| b.owner)
}

/// Remove every binding owned by `owner` (called on last-thread exit).
pub fn release_owned_by(owner: Pid) {
    NAMESPACE
        .lock()
        .bindings
        .retain(|_, binding| binding.owner != owner);
}

/// List all current namespace bindings (path -> port_id).
pub fn list_all_bindings() -> alloc::vec::Vec<(String, u64)> {
    let ns = NAMESPACE.lock();
    ns.bindings
        .iter()
        .map(|((_, path), v)| (path.clone(), v.port_id))
        .collect()
}

/// Resolve a path to the longest matching prefix.
///
/// Returns (port_id, remaining_path).
pub fn resolve(path: &str) -> Option<(u64, String)> {
    let path = normalize_path(path).ok()?;
    let key = crate::silo::current_ipc_namespace_key();
    let ns = NAMESPACE.lock();
    let mut best: Option<(&str, &Binding)> = None;
    for ((ns_key, prefix), binding) in ns.bindings.iter() {
        if *ns_key != key {
            continue;
        }
        if path.starts_with(prefix.as_str()) {
            // Ensure prefix boundary (exact match or next char is '/')
            if path.len() == prefix.len() || path.as_bytes().get(prefix.len()) == Some(&b'/') {
                match best {
                    Some((best_prefix, _)) if best_prefix.len() >= prefix.len() => {}
                    _ => best = Some((prefix, binding)),
                }
            }
        }
    }
    best.map(|(prefix, binding)| {
        let remaining = path[prefix.len()..].to_string();
        (binding.port_id, remaining)
    })
}

#[cfg(test)]
mod path_tests {
    use super::*;

    #[test]
    fn normalize_collapses_slashes_and_rejects_dot_segments() {
        assert_eq!(normalize_path("/").unwrap(), "/");
        assert_eq!(normalize_path("//srv//a/").unwrap(), "/srv/a");
        assert!(normalize_path("").is_err());
        assert!(normalize_path("relative").is_err());
        assert!(normalize_path("/srv/../etc").is_err());
        assert!(normalize_path("/srv/./a").is_err());
        assert!(normalize_path("/srv/\0bad").is_err());
    }

    #[test]
    fn resolution_rejects_traversal_paths() {
        bind("/ns-probe//svc", 17, 9001).expect("canonical bind");
        assert_eq!(owner_of("/ns-probe/svc"), Some(9001));
        let (port, rest) = resolve("/ns-probe/svc/child").expect("resolve child");
        assert_eq!(port, 17);
        assert_eq!(rest, "/child");
        assert!(resolve("/ns-probe/svc/../secret").is_none());
        assert!(resolve("/ns-probe/./svc").is_none());
        assert!(bind("/ns-probe/..", 1, 9001).is_err());
        unbind("/ns-probe/svc").expect("unbind");
    }
}
