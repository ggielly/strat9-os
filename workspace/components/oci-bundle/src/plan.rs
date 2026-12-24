// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2023-26 Guillaume Gielly
//
// This file is part of strat9-os.
//
// strat9-os is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! Compiles an [`OciSpec`] into a plan a Strat9 silo launcher can execute.
//!
//! The compiler is deliberately pure: it validates paths, resolves the
//! rootfs and entrypoint inside the bundle and produces a [`SiloSpec`]. The
//! caller (an OCI runtime or `strate-init`) performs the actual
//! `SILO_CREATE`/`MODULE_LOAD`/`SILO_ATTACH`/`SILO_START` syscalls.

use crate::{
    error::OciError,
    spec::{OciIdMap, OciResources, OciSeccomp, OciSpec, MAX_LIST_ITEMS},
};
use alloc::{
    collections::BTreeMap,
    format,
    string::{String, ToString},
    vec::Vec,
};

/// `SiloConfig::flags` bit that selects the Linux syscall ABI for the silo.
///
/// Mirrors `strat9_abi::data::SILO_FLAG_LINUX_ABI` without a dependency so
/// the compiler stays usable on the host and in `no_std` tools alike.
pub const LINUX_ABI_SILO_FLAG: u64 = 1 << 5;

/// Maximum accepted absolute path length.
pub const MAX_PATH: usize = 4096;

/// Mount translated into the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountSpec {
    /// Destination inside the container, normalised absolute path.
    pub destination: String,
    pub source: Option<String>,
    pub typ: Option<String>,
    pub options: Vec<String>,
    /// Convenience flag: `options` contains `ro`.
    pub read_only: bool,
}

/// Executable plan for one OCI container launched as a Strat9 silo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiloSpec {
    /// Container/silo name (validated identifier).
    pub name: String,
    /// Absolute path of the bundle rootfs in the host VFS.
    pub rootfs: String,
    /// Absolute path of the executable (inside `rootfs`) to load.
    pub entrypoint: String,
    /// Full argv (`argv[0]` is the container-visible entrypoint argument).
    pub argv: Vec<String>,
    /// Environment (`KEY=VALUE`).
    pub env: Vec<String>,
    /// Working directory inside the container (normalised absolute path).
    pub cwd: String,
    /// User id requested by the spec.
    pub uid: u32,
    /// Group id requested by the spec.
    pub gid: u32,
    /// UTS nodename.
    pub hostname: String,
    /// UTS domainname.
    pub domainname: String,
    /// Root filesystem is read-only.
    pub readonly_rootfs: bool,
    /// Linux namespace types declared in the spec, in order.
    pub namespaces: Vec<String>,
    /// `linux.uidMappings` user-namespace id maps.
    pub uid_mappings: Vec<OciIdMap>,
    /// `linux.gidMappings` user-namespace id maps.
    pub gid_mappings: Vec<OciIdMap>,
    /// `linux.cgroupsPath` normalized absolute cgroup path.
    pub cgroups_path: Option<String>,
    /// `linux.resources` cgroup limits.
    pub resources: OciResources,
    /// `linux.seccomp` profile subset.
    pub seccomp: Option<OciSeccomp>,
    /// Mounts, validated by destination.
    pub mounts: Vec<MountSpec>,
    /// OCI annotations carried for the runtime/logging.
    pub annotations: BTreeMap<String, String>,
    /// Flags to pass in `SiloConfig::flags` (`LINUX_ABI_SILO_FLAG` today).
    pub flags: u64,
}

/// Returns true when `path` is `root` or a descendant of it.
fn is_within(path: &str, root: &str) -> bool {
    if root == "/" {
        return path.starts_with('/');
    }
    path == root || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Normalises an absolute path, rejecting `..` above `/`.
fn normalize_absolute(path: &str) -> Result<String, OciError> {
    if !path.starts_with('/') {
        return Err(OciError::Invalid("path must be absolute"));
    }
    if path.len() > MAX_PATH {
        return Err(OciError::Invalid("path too long"));
    }
    if path.bytes().any(|b| b == 0) {
        return Err(OciError::Invalid("path contains NUL"));
    }
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(OciError::Invalid("path escapes root"));
                }
            }
            other => parts.push(other),
        }
    }
    let mut out = String::new();
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

fn validate_name(name: &str) -> Result<(), OciError> {
    if name.is_empty() || name.len() > 128 {
        return Err(OciError::Invalid("container name length"));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(OciError::Invalid("container name characters"));
    }
    Ok(())
}

fn check_text(value: &str, what: &'static str) -> Result<(), OciError> {
    if value.len() > MAX_PATH {
        return Err(OciError::Invalid(what));
    }
    if value.bytes().any(|b| b == 0) {
        return Err(OciError::Invalid(what));
    }
    Ok(())
}

/// Compiles a parsed OCI spec for the bundle rooted at `bundle_path`.
///
/// `bundle_path` must be an absolute path in the caller's VFS (the directory
/// containing `config.json` and the rootfs). `entrypoint` and `rootfs` are
/// resolved relative to it; anything escaping the bundle is rejected.
pub fn compile(spec: &OciSpec, name: &str, bundle_path: &str) -> Result<SiloSpec, OciError> {
    validate_name(name)?;
    let bundle = normalize_absolute(bundle_path)?;

    let root = spec.root.as_ref().ok_or(OciError::Missing("root"))?;
    if root.path.is_empty() {
        return Err(OciError::Invalid("empty root.path"));
    }
    let rootfs = if root.path.starts_with('/') {
        normalize_absolute(&root.path)?
    } else {
        normalize_absolute(&format!("{}/{}", bundle, root.path))?
    };
    if !is_within(&rootfs, &bundle) {
        return Err(OciError::Invalid("rootfs escapes bundle"));
    }

    let process = spec.process.as_ref().ok_or(OciError::Missing("process"))?;
    if process.args.is_empty() {
        return Err(OciError::Missing("process.args"));
    }
    if process.args.len() > MAX_LIST_ITEMS || process.env.len() > MAX_LIST_ITEMS {
        return Err(OciError::Invalid("process arguments too long"));
    }
    for item in &process.args {
        check_text(item, "invalid process argument")?;
    }
    for item in &process.env {
        check_text(item, "invalid environment entry")?;
    }

    let cwd = match process.cwd.as_deref() {
        None | Some("") => String::from("/"),
        Some(raw) => normalize_absolute(raw)?,
    };

    let entry_arg = &process.args[0];
    if entry_arg.is_empty() {
        return Err(OciError::Invalid("empty argv[0]"));
    }
    let entry_joined = if entry_arg.starts_with('/') {
        format!("{}/{}", rootfs, entry_arg)
    } else {
        format!("{}/{}/{}", rootfs, cwd, entry_arg)
    };
    let entrypoint = normalize_absolute(&entry_joined)?;
    if !is_within(&entrypoint, &rootfs) {
        return Err(OciError::Invalid("entrypoint escapes rootfs"));
    }

    let hostname = spec
        .hostname
        .clone()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| name.to_string());
    check_text(&hostname, "invalid hostname")?;
    let domainname = spec.domainname.clone().unwrap_or_default();
    check_text(&domainname, "invalid domainname")?;

    let mut mounts = Vec::with_capacity(spec.mounts.len());
    for mount in &spec.mounts {
        let destination = normalize_absolute(&mount.destination)?;
        let read_only = mount.options.iter().any(|opt| opt == "ro");
        mounts.push(MountSpec {
            destination,
            source: mount.source.clone(),
            typ: mount.typ.clone(),
            options: mount.options.clone(),
            read_only,
        });
    }

    Ok(SiloSpec {
        name: name.to_string(),
        rootfs,
        entrypoint,
        argv: process.args.clone(),
        env: process.env.clone(),
        cwd,
        uid: process.uid,
        gid: process.gid,
        hostname,
        domainname,
        readonly_rootfs: root.readonly,
        namespaces: spec.namespaces.clone(),
        uid_mappings: spec.uid_mappings.clone(),
        gid_mappings: spec.gid_mappings.clone(),
        cgroups_path: spec.cgroups_path.clone(),
        resources: spec.resources,
        seccomp: spec.seccomp.clone(),
        mounts,
        annotations: spec.annotations.clone(),
        flags: LINUX_ABI_SILO_FLAG,
    })
}

/// Convenience: parses `config.json` bytes and compiles them in one call.
pub fn parse_and_compile(
    config_json: &[u8],
    name: &str,
    bundle_path: &str,
) -> Result<SiloSpec, OciError> {
    let spec = crate::spec::parse_config(config_json)?;
    compile(&spec, name, bundle_path)
}
