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
    let namespaces = match obj.get("linux") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => parse_namespaces(v)?,
    };

    Ok(OciSpec {
        oci_version,
        process,
        root,
        hostname,
        domainname,
        mounts,
        namespaces,
        annotations,
    })
}
