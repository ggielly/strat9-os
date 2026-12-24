// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2023-26 Guillaume Gielly
//
// This file is part of strat9-os.
//
// strat9-os is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! OCI runtime spec (`config.json`) subset used by Strat9 bundles.
//!
//! The types mirror the OCI runtime-spec field names but only keep the
//! fields a Strat9 silo can actually consume today: process args/env/cwd/user,
//! rootfs, hostname/domainname, mounts, namespaces and annotations. Unknown
//! fields are ignored, as required by the OCI spec.

use crate::{
    error::OciError,
    json::{self, Value},
};
use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

/// Maximum number of elements accepted in one list field.
pub const MAX_LIST_ITEMS: usize = 1024;

/// Parsed process section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OciProcess {
    /// `process.args` (argv, including argv[0]).
    pub args: Vec<String>,
    /// `process.env` (`KEY=VALUE` entries).
    pub env: Vec<String>,
    /// `process.cwd` (defaults to `/` when absent).
    pub cwd: Option<String>,
    /// Real/effective user id.
    pub uid: u32,
    /// Real/effective group id.
    pub gid: u32,
    /// Supplementary groups.
    pub additional_gids: Vec<u32>,
    /// `process.terminal`.
    pub terminal: bool,
    /// `process.noNewPrivileges`.
    pub no_new_privileges: bool,
}

/// Parsed root filesystem section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciRoot {
    /// Path to the rootfs, relative to the bundle directory.
    pub path: String,
    /// Mount the rootfs read-only.
    pub readonly: bool,
}

/// One entry of `mounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciMount {
    pub destination: String,
    pub source: Option<String>,
    pub typ: Option<String>,
    pub options: Vec<String>,
}

/// One `linux.seccomp.syscalls` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciSeccompRule {
    pub names: Vec<String>,
    pub action: String,
}

/// Parsed `linux.seccomp` profile subset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciSeccomp {
    pub default_action: String,
    pub rules: Vec<OciSeccompRule>,
}

/// One `linux.uidMappings` / `linux.gidMappings` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OciIdMap {
    pub container_id: u32,
    pub host_id: u32,
    pub size: u32,
}

/// `linux.resources` cgroup limits mapped onto silo controllers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OciResources {
    pub mem_min: u64,
    pub mem_max: u64,
    pub cpu_shares: u32,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub max_tasks: u32,
}

/// Parsed OCI runtime spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciSpec {
    /// `ociVersion` (may be empty if the bundle omitted it).
    pub oci_version: String,
    pub process: Option<OciProcess>,
    pub root: Option<OciRoot>,
    pub hostname: Option<String>,
    pub domainname: Option<String>,
    pub mounts: Vec<OciMount>,
    /// `linux.namespaces[*].type` in declaration order.
    pub namespaces: Vec<String>,
    /// `linux.uidMappings` user-namespace id maps.
    pub uid_mappings: Vec<OciIdMap>,
    /// `linux.gidMappings` user-namespace id maps.
    pub gid_mappings: Vec<OciIdMap>,
    /// `linux.cgroupsPath` normalized absolute cgroup path.
    pub cgroups_path: Option<String>,
    /// `linux.resources` cgroup limits (memory/cpu/pids).
    pub resources: OciResources,
    /// `linux.seccomp` profile subset (default action + syscall rules).
    pub seccomp: Option<OciSeccomp>,
    pub annotations: BTreeMap<String, String>,
}

fn opt_string(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
) -> Result<Option<String>, OciError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        _ => Err(OciError::Invalid("field must be a string")),
    }
    .map_err(|err| match err {
        OciError::Invalid(reason) => OciError::Invalid(reason),
        other => other,
    })
}

fn opt_bool(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
    default: bool,
) -> Result<bool, OciError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(OciError::Invalid("field must be a boolean")),
    }
}

fn opt_u32(
    obj: &BTreeMap<String, Value>,
    key: &'static str,
    default: u32,
) -> Result<u32, OciError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(OciError::Invalid("field must be a 32-bit unsigned integer")),
    }
}

fn string_array(value: &Value, what: &'static str) -> Result<Vec<String>, OciError> {
    let items = value.as_array().ok_or(OciError::Invalid(what))?;
    if items.len() > MAX_LIST_ITEMS {
        return Err(OciError::Invalid("list too long"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(
            item.as_str()
                .ok_or(OciError::Invalid("list entries must be strings"))?
                .to_string(),
        );
    }
    Ok(out)
}

fn parse_process(value: &Value) -> Result<OciProcess, OciError> {
    let obj = value
        .as_object()
        .ok_or(OciError::Invalid("process must be an object"))?;
    let args = match obj.get("args") {
        Some(v) => string_array(v, "process.args must be an array of strings")?,
        None => Vec::new(),
    };
    let env = match obj.get("env") {
        Some(v) => string_array(v, "process.env must be an array of strings")?,
        None => Vec::new(),
    };
    let cwd = opt_string(obj, "cwd")?;
    let terminal = opt_bool(obj, "terminal", false)?;
    let no_new_privileges = opt_bool(obj, "noNewPrivileges", false)?;
    let (uid, gid, additional_gids) = match obj.get("user") {
        Some(Value::Null) | None => (0, 0, Vec::new()),
        Some(user) => {
            let u = user
                .as_object()
                .ok_or(OciError::Invalid("process.user must be an object"))?;
            let uid = opt_u32(u, "uid", 0)?;
            let gid = opt_u32(u, "gid", 0)?;
            let gids = match u.get("additionalGids") {
                None | Some(Value::Null) => Vec::new(),
                Some(v) => parse_u32_array(v)?,
            };
            (uid, gid, gids)
        }
    };
    Ok(OciProcess {
        args,
        env,
        cwd,
        uid,
        gid,
        additional_gids,
        terminal,
        no_new_privileges,
    })
}

fn parse_u32_array(value: &Value) -> Result<Vec<u32>, OciError> {
    let items = value
        .as_array()
        .ok_or(OciError::Invalid("list must be an array"))?;
    if items.len() > MAX_LIST_ITEMS {
        return Err(OciError::Invalid("list too long"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        out.push(
            item.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(OciError::Invalid("list entries must be u32"))?,
        );
    }
    Ok(out)
}

fn parse_root(value: &Value) -> Result<OciRoot, OciError> {
    let obj = value
        .as_object()
        .ok_or(OciError::Invalid("root must be an object"))?;
    let path = opt_string(obj, "path")?.ok_or(OciError::Missing("root.path"))?;
    let readonly = opt_bool(obj, "readonly", false)?;
    Ok(OciRoot { path, readonly })
}

fn parse_mount(value: &Value) -> Result<OciMount, OciError> {
    let obj = value
        .as_object()
        .ok_or(OciError::Invalid("mount must be an object"))?;
    let destination =
        opt_string(obj, "destination")?.ok_or(OciError::Missing("mounts.destination"))?;
    let source = opt_string(obj, "source")?;
    let typ = opt_string(obj, "type")?;
    let options = match obj.get("options") {
        Some(v) => string_array(v, "mount options must be strings")?,
        None => Vec::new(),
    };
    Ok(OciMount {
        destination,
        source,
        typ,
        options,
    })
}

fn parse_annotations(value: &Value) -> Result<BTreeMap<String, String>, OciError> {
    let obj = value
        .as_object()
        .ok_or(OciError::Invalid("annotations must be an object"))?;
    if obj.len() > MAX_LIST_ITEMS {
        return Err(OciError::Invalid("annotations too long"));
    }
    let mut out = BTreeMap::new();
    for (key, value) in obj {
        let text = value
            .as_str()
            .ok_or(OciError::Invalid("annotation values must be strings"))?;
        out.insert(key.clone(), text.to_string());
    }
    Ok(out)
}

fn parse_namespaces(linux: &Value) -> Result<Vec<String>, OciError> {
    let obj = linux
        .as_object()
        .ok_or(OciError::Invalid("linux must be an object"))?;
    let namespaces = match obj.get("namespaces") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or(OciError::Invalid("linux.namespaces must be an array"))?,
    };
    if namespaces.len() > MAX_LIST_ITEMS {
        return Err(OciError::Invalid("linux.namespaces too long"));
    }
    let mut out = Vec::with_capacity(namespaces.len());
    for ns in namespaces {
        let ns_obj = ns
            .as_object()
            .ok_or(OciError::Invalid("namespace must be an object"))?;
        let typ = opt_string(ns_obj, "type")?.ok_or(OciError::Missing("namespaces.type"))?;
        if !matches!(
            typ.as_str(),
            "pid" | "uts" | "mount" | "ipc" | "network" | "user" | "cgroup" | "time"
        ) {
            return Err(OciError::Invalid("unknown namespace type"));
        }
        out.push(typ);
    }
    Ok(out)
}

fn seccomp_action_valid(action: &str) -> bool {
    matches!(
        action,
        "SCMP_ACT_ALLOW"
            | "SCMP_ACT_ERRNO"
            | "SCMP_ACT_KILL"
            | "SCMP_ACT_KILL_PROCESS"
            | "SCMP_ACT_TRAP"
            | "SCMP_ACT_LOG"
    )
}

fn parse_seccomp(linux: &Value) -> Result<Option<OciSeccomp>, OciError> {
    let Some(obj) = linux.as_object() else {
        return Err(OciError::Invalid("linux must be an object"));
    };
    let Some(sc) = obj.get("seccomp") else {
        return Ok(None);
    };
    if matches!(sc, Value::Null) {
        return Ok(None);
    }
    let sc = sc
        .as_object()
        .ok_or(OciError::Invalid("linux.seccomp must be an object"))?;
    let default_action =
        opt_string(sc, "defaultAction")?.ok_or(OciError::Missing("seccomp.defaultAction"))?;
    if !seccomp_action_valid(&default_action) {
        return Err(OciError::Invalid("unsupported seccomp defaultAction"));
    }
    if let Some(arch) = sc
        .get("architectures")
        .filter(|v| !matches!(v, Value::Null))
    {
        let arches = string_array(arch, "seccomp.architectures must be an array")?;
        for entry in arches {
            if !matches!(
                entry.as_str(),
                "SCMP_ARCH_X86_64" | "SCMP_ARCH_X86" | "SCMP_ARCH_X32"
            ) {
                return Err(OciError::Invalid("unsupported seccomp architecture"));
            }
        }
    }
    let mut rules = Vec::new();
    if let Some(list) = sc.get("syscalls").filter(|v| !matches!(v, Value::Null)) {
        let items = list
            .as_array()
            .ok_or(OciError::Invalid("seccomp.syscalls must be an array"))?;
        if items.len() > MAX_LIST_ITEMS {
            return Err(OciError::Invalid("seccomp.syscalls too long"));
        }
        for item in items {
            let rule = item
                .as_object()
                .ok_or(OciError::Invalid("seccomp rule must be an object"))?;
            let names_v = rule
                .get("names")
                .ok_or(OciError::Missing("seccomp.syscalls.names"))?;
            let names = string_array(names_v, "seccomp syscall names must be an array")?;
            let action =
                opt_string(rule, "action")?.ok_or(OciError::Missing("seccomp.syscalls.action"))?;
            if !seccomp_action_valid(&action) {
                return Err(OciError::Invalid("unsupported seccomp action"));
            }
            if names.is_empty() {
                return Err(OciError::Invalid("seccomp rule has no names"));
            }
            rules.push(OciSeccompRule { names, action });
        }
    }
    Ok(Some(OciSeccomp {
        default_action,
        rules,
    }))
}

fn parse_id_mappings(linux: &Value, key: &'static str) -> Result<Vec<OciIdMap>, OciError> {
    let obj = linux
        .as_object()
        .ok_or(OciError::Invalid("linux must be an object"))?;
    let items = match obj.get(key) {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(v) => v
            .as_array()
            .ok_or(OciError::Invalid("linux id mappings must be an array"))?,
    };
    if items.len() > 32 {
        return Err(OciError::Invalid("linux id mappings too long"));
    }
    let mut out: Vec<OciIdMap> = Vec::with_capacity(items.len());
    for item in items {
        let entry = item
            .as_object()
            .ok_or(OciError::Invalid("id mapping must be an object"))?;
        let get = |field: &'static str| -> Result<u32, OciError> {
            let value = entry
                .get(field)
                .ok_or(OciError::Missing("id mapping field"))?;
            let n = value
                .as_u64()
                .ok_or(OciError::Invalid("id mapping field must be unsigned"))?;
            u32::try_from(n).map_err(|_| OciError::Invalid("id mapping field out of range"))
        };
        let container_id = get("containerID")?;
        let host_id = get("hostID")?;
        let size = get("size")?;
        if size == 0 {
            return Err(OciError::Invalid("id mapping size must be non-zero"));
        }
        let c_end = container_id as u64 + size as u64;
        let h_end = host_id as u64 + size as u64;
        if c_end > (1u64 << 32) || h_end > (1u64 << 32) {
            return Err(OciError::Invalid("id mapping range overflows"));
        }
        for prev in &out {
            let pc_end = prev.container_id as u64 + prev.size as u64;
            let ph_end = prev.host_id as u64 + prev.size as u64;
            if (container_id as u64) < pc_end && (prev.container_id as u64) < c_end {
                return Err(OciError::Invalid("container id mapping overlaps"));
            }
            if (host_id as u64) < ph_end && (prev.host_id as u64) < h_end {
                return Err(OciError::Invalid("host id mapping overlaps"));
            }
        }
        out.push(OciIdMap {
            container_id,
            host_id,
            size,
        });
    }
    Ok(out)
}

fn normalize_cgroups_path(raw: &str) -> Result<String, OciError> {
    if raw.is_empty() || raw.len() > 256 {
        return Err(OciError::Invalid("invalid cgroupsPath"));
    }
    if raw
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(OciError::Invalid("invalid cgroupsPath characters"));
    }
    let trimmed = raw.strip_prefix('/').unwrap_or(raw);
    if trimmed.is_empty() {
        return Ok(String::from("/"));
    }
    if trimmed.ends_with('/') || trimmed.contains("//") {
        return Err(OciError::Invalid("invalid cgroupsPath separators"));
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() > 16 {
        return Err(OciError::Invalid("cgroupsPath too deep"));
    }
    let mut out = String::new();
    for segment in segments {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.len() > 64
        {
            return Err(OciError::Invalid("invalid cgroupsPath segment"));
        }
        out.push('/');
        out.push_str(segment);
    }
    Ok(out)
}

fn parse_cgroups_path(linux: &Value) -> Result<Option<String>, OciError> {
    let obj = linux
        .as_object()
        .ok_or(OciError::Invalid("linux must be an object"))?;
    match opt_string(obj, "cgroupsPath")? {
        None => Ok(None),
        Some(raw) => Ok(Some(normalize_cgroups_path(&raw)?)),
    }
}

fn parse_resources(linux: &Value) -> Result<OciResources, OciError> {
    let Some(obj) = linux.as_object() else {
        return Err(OciError::Invalid("linux must be an object"));
    };
    let Some(res) = obj.get("resources") else {
        return Ok(OciResources::default());
    };
    if matches!(res, Value::Null) {
        return Ok(OciResources::default());
    }
    let res = res
        .as_object()
        .ok_or(OciError::Invalid("linux.resources must be an object"))?;
    let mut out = OciResources::default();
    if let Some(mem) = res.get("memory").filter(|v| !matches!(v, Value::Null)) {
        let mem = mem.as_object().ok_or(OciError::Invalid(
            "linux.resources.memory must be an object",
        ))?;
        if let Some(v) = mem
            .get("reservation")
            .or_else(|| mem.get("min"))
            .filter(|v| !matches!(v, Value::Null))
        {
            out.mem_min = v
                .as_u64()
                .ok_or(OciError::Invalid("memory.reservation must be unsigned"))?;
        }
        if let Some(v) = mem.get("limit").filter(|v| !matches!(v, Value::Null)) {
            out.mem_max = v
                .as_u64()
                .ok_or(OciError::Invalid("memory.limit must be unsigned"))?;
        }
    }
    if let Some(cpu) = res.get("cpu").filter(|v| !matches!(v, Value::Null)) {
        let cpu = cpu
            .as_object()
            .ok_or(OciError::Invalid("linux.resources.cpu must be an object"))?;
        if let Some(v) = cpu.get("shares").filter(|v| !matches!(v, Value::Null)) {
            let shares = v
                .as_u64()
                .ok_or(OciError::Invalid("cpu.shares must be unsigned"))?;
            out.cpu_shares =
                u32::try_from(shares).map_err(|_| OciError::Invalid("cpu.shares too large"))?;
        }
        if let Some(v) = cpu.get("quota").filter(|v| !matches!(v, Value::Null)) {
            let quota = v
                .as_i64()
                .ok_or(OciError::Invalid("cpu.quota must be an integer"))?;
            if quota < -1 {
                return Err(OciError::Invalid("cpu.quota must be >= -1"));
            }
            out.cpu_quota_us = if quota > 0 { quota as u64 } else { 0 };
        }
        if let Some(v) = cpu.get("period").filter(|v| !matches!(v, Value::Null)) {
            out.cpu_period_us = v
                .as_u64()
                .ok_or(OciError::Invalid("cpu.period must be unsigned"))?;
        }
    }
    if let Some(pids) = res.get("pids").filter(|v| !matches!(v, Value::Null)) {
        let pids = pids
            .as_object()
            .ok_or(OciError::Invalid("linux.resources.pids must be an object"))?;
        if let Some(v) = pids.get("limit").filter(|v| !matches!(v, Value::Null)) {
            let limit = v
                .as_u64()
                .ok_or(OciError::Invalid("pids.limit must be unsigned"))?;
            out.max_tasks =
                u32::try_from(limit).map_err(|_| OciError::Invalid("pids.limit too large"))?;
        }
    }
    if out.mem_max != 0 && out.mem_min > out.mem_max {
        return Err(OciError::Invalid("memory.reservation exceeds limit"));
    }
    if out.cpu_shares != 0 && !(2..=262_144).contains(&out.cpu_shares) {
        return Err(OciError::Invalid("cpu.shares out of range"));
    }
    if out.cpu_quota_us != 0 && out.cpu_period_us == 0 {
        return Err(OciError::Invalid("cpu.quota requires cpu.period"));
    }
    if out.cpu_period_us != 0 && !(1_000..=1_000_000).contains(&out.cpu_period_us) {
        return Err(OciError::Invalid("cpu.period out of range"));
    }
    if out.cpu_quota_us != 0 && out.cpu_quota_us < 1_000 {
        return Err(OciError::Invalid("cpu.quota out of range"));
    }
    if out.max_tasks > 64 {
        return Err(OciError::Invalid("pids.limit exceeds silo capacity"));
    }
    Ok(out)
}

/// Parses an OCI `config.json` document.
pub fn parse_config(bytes: &[u8]) -> Result<OciSpec, OciError> {
    let value = json::parse(bytes).map_err(OciError::Json)?;
    let obj = value
        .as_object()
        .ok_or(OciError::Invalid("config root must be an object"))?;

    let oci_version = opt_string(obj, "ociVersion")?.unwrap_or_default();
    let process = match obj.get("process") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_process(v)?),
    };
    let root = match obj.get("root") {
        None | Some(Value::Null) => None,
        Some(v) => Some(parse_root(v)?),
    };
    let hostname = opt_string(obj, "hostname")?;
    let domainname = opt_string(obj, "domainname")?;
    let mounts = match obj.get("mounts") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => {
            let items = v
                .as_array()
                .ok_or(OciError::Invalid("mounts must be an array"))?;
            if items.len() > MAX_LIST_ITEMS {
                return Err(OciError::Invalid("mounts too long"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(parse_mount(item)?);
            }
            out
        }
    };
    let annotations = match obj.get("annotations") {
        None | Some(Value::Null) => BTreeMap::new(),
        Some(v) => parse_annotations(v)?,
    };
    let (namespaces, uid_mappings, gid_mappings, resources, seccomp, cgroups_path) =
        match obj.get("linux") {
            None | Some(Value::Null) => (
                Vec::new(),
                Vec::new(),
                Vec::new(),
                OciResources::default(),
                None,
                None,
            ),
            Some(v) => (
                parse_namespaces(v)?,
                parse_id_mappings(v, "uidMappings")?,
                parse_id_mappings(v, "gidMappings")?,
                parse_resources(v)?,
                parse_seccomp(v)?,
                parse_cgroups_path(v)?,
            ),
        };

    Ok(OciSpec {
        oci_version,
        process,
        root,
        hostname,
        domainname,
        mounts,
        namespaces,
        uid_mappings,
        gid_mappings,
        cgroups_path,
        resources,
        seccomp,
        annotations,
    })
}
