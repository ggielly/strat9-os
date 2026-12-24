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

//! Per-silo cgroup namespace view mounted at `/sys/fs/cgroup`.
//!
//! [`crate::vfs::mount::resolve`] routes `/sys/fs/cgroup` to this pseudo
//! filesystem. A task in a silo with `NS_FLAG_CGROUP` sees its own
//! cgroup leaf node as `/`; the per-silo [`CgroupTree`] ancestors and sibling
//! branches are unreachable through this view. A silo without the flag sees
//! its per-silo tree rooted at `/`. Different silos always get separate trees,
//! so paths and limits never leak across silos.
//!
//! Exposed files mirror the subset of cgroup v2 controls backed by
//! [`CgroupTree`]:
//!
//! ```text
//! cgroup.controllers, cgroup.subtree_control, cgroup.procs, cgroup.threads,
//! cgroup.events, cgroup.type,
//! memory.max, memory.current, cpu.max, cpu.weight, cpu.shares,
//! pids.max, pids.current
//! ```
//!
//! `memory.max`, `cpu.max`, `cpu.shares` and `pids.max` are writable on the
//! silo's own leaf node. Writes are clamped against ancestor limits and
//! applied to the silo's `SiloConfig`/memory account; all other files are
//! read-only.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};
use spin::Lazy;

use super::scheme::{
    finalize_pseudo_stat, DirEntry, DynScheme, FileFlags, FileStat, OpenFlags, OpenResult, Scheme,
    DT_DIR, DT_REG,
};
use crate::{
    silo::{
        cgroup::{CgroupLimits, CgroupTree, CONTROLLER_CPU, CONTROLLER_MEMORY, CONTROLLER_PIDS},
        CgroupViewSnapshot,
    },
    sync::SpinLock,
    syscall::error::SyscallError,
};

const DEV_CGROUP: u64 = 16;

const CONTROL_FILES: &[&str] = &[
    "cgroup.controllers",
    "cgroup.subtree_control",
    "cgroup.procs",
    "cgroup.threads",
    "cgroup.events",
    "cgroup.type",
    "memory.max",
    "memory.current",
    "cpu.max",
    "cpu.weight",
    "cpu.shares",
    "pids.max",
    "pids.current",
];

const WRITABLE_FILES: &[&str] = &["memory.max", "cpu.max", "cpu.shares", "pids.max"];

static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);
static SCHEME: Lazy<DynScheme> = Lazy::new(|| Arc::new(CgroupScheme) as DynScheme);

/// Return the shared cgroup namespace view scheme.
pub fn scheme() -> DynScheme {
    SCHEME.clone()
}

struct CgroupOpenFile {
    kind: CgroupOpenKind,
}

#[derive(Clone)]
struct WriteTarget {
    silo_id: u32,
    node_path: String,
    control: String,
}

enum CgroupOpenKind {
    File {
        content: String,
        write_target: Option<WriteTarget>,
    },
    Dir {
        entries: Vec<DirEntry>,
    },
}

struct Registry {
    files: BTreeMap<u64, CgroupOpenFile>,
}

impl Registry {
    const fn new() -> Self {
        Self {
            files: BTreeMap::new(),
        }
    }
}

static FILES: SpinLock<Registry> = SpinLock::new(Registry::new());

/// Per-silo cgroup view scheme.
pub struct CgroupScheme;

impl CgroupScheme {
    fn normalize_root(view: &CgroupViewSnapshot) -> Result<String, SyscallError> {
        let root = CgroupTree::normalize_path(&view.root_path)?;
        if view.tree.contains_path(&root) {
            Ok(root)
        } else {
            Err(SyscallError::NotFound)
        }
    }

    fn join_node(root: &str, relative: &str) -> Result<String, SyscallError> {
        if relative.is_empty() {
            return CgroupTree::normalize_path(root);
        }
        let root = root.trim_end_matches('/');
        let combined = if root.is_empty() {
            alloc::format!("/{}", relative)
        } else {
            alloc::format!("{}/{}", root, relative)
        };
        CgroupTree::normalize_path(&combined)
    }

    fn write_requested(flags: OpenFlags) -> bool {
        flags.contains(OpenFlags::WRITE)
            || flags.contains(OpenFlags::CREATE)
            || flags.contains(OpenFlags::TRUNCATE)
            || flags.contains(OpenFlags::APPEND)
    }

    /// Resolve a cgroup-relative path to `(node_path, control_file)`.
    fn resolve_in_view(
        view: &CgroupViewSnapshot,
        path: &str,
    ) -> Result<(String, Option<String>), SyscallError> {
        let root = Self::normalize_root(view)?;
        let rel = path.trim_matches('/');
        if rel.is_empty() {
            return Ok((root, None));
        }
        let segments: Vec<&str> = rel.split('/').collect();
        if segments
            .iter()
            .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
        {
            return Err(SyscallError::InvalidArgument);
        }
        let (parent_rel, name) = match rel.rsplit_once('/') {
            Some((parent, name)) => (parent, name),
            None => ("", rel),
        };
        if CONTROL_FILES.contains(&name) {
            let node = Self::join_node(&root, parent_rel)?;
            if !view.tree.contains_path(&node) {
                return Err(SyscallError::NotFound);
            }
            return Ok((node, Some(name.to_string())));
        }
        let node = Self::join_node(&root, rel)?;
        if !view.tree.contains_path(&node) {
            return Err(SyscallError::NotFound);
        }
        Ok((node, None))
    }

    fn controller_names(mask: u32) -> String {
        let mut out = String::new();
        if mask & CONTROLLER_CPU != 0 {
            out.push_str("cpu ");
        }
        if mask & CONTROLLER_MEMORY != 0 {
            out.push_str("memory ");
        }
        if mask & CONTROLLER_PIDS != 0 {
            out.push_str("pids ");
        }
        if out.ends_with(' ') {
            out.pop();
        }
        out.push('\n');
        out
    }

    fn file_content(
        view: &CgroupViewSnapshot,
        node_path: &str,
        file: &str,
    ) -> Result<String, SyscallError> {
        let controllers = view.tree.controllers(node_path)?;
        let limits: CgroupLimits = view.tree.node_limits(node_path)?;
        let is_task_node = node_path == view.task_node_path;
        let children = view.tree.child_names(node_path).unwrap_or_default();
        let populated = (is_task_node && !view.task_pids.is_empty()) || !children.is_empty();
        let mut out = String::new();
        match file {
            "cgroup.controllers" | "cgroup.subtree_control" => {
                out = Self::controller_names(controllers);
            }
            "cgroup.procs" | "cgroup.threads" => {
                if is_task_node {
                    for pid in &view.task_pids {
                        let _ = writeln!(out, "{}", pid);
                    }
                }
            }
            "cgroup.events" => {
                let _ = writeln!(out, "populated {}", if populated { 1 } else { 0 });
                out.push_str("frozen 0\n");
            }
            "cgroup.type" => out.push_str("domain\n"),
            "memory.max" => {
                if limits.mem_max == 0 {
                    out.push_str("max\n");
                } else {
                    let _ = writeln!(out, "{}", limits.mem_max);
                }
            }
            "memory.current" => {
                let _ = writeln!(
                    out,
                    "{}",
                    if is_task_node { view.memory_current } else { 0 }
                );
            }
            "cpu.max" => {
                let period = if limits.cpu_period_us == 0 {
                    100_000
                } else {
                    limits.cpu_period_us
                };
                if limits.cpu_quota_us == 0 {
                    let _ = writeln!(out, "max {}", period);
                } else {
                    let _ = writeln!(out, "{} {}", limits.cpu_quota_us, period);
                }
            }
            "cpu.shares" => {
                let shares = if limits.cpu_shares == 0 {
                    1024
                } else {
                    limits.cpu_shares
                };
                let _ = writeln!(out, "{}", shares);
            }
            "cpu.weight" => {
                let shares = if limits.cpu_shares == 0 {
                    1024
                } else {
                    limits.cpu_shares
                };
                let weight = shares.clamp(1, 10_000);
                let _ = writeln!(out, "{}", weight);
            }
            "pids.max" => {
                if limits.max_tasks == 0 {
                    out.push_str("max\n");
                } else {
                    let _ = writeln!(out, "{}", limits.max_tasks);
                }
            }
            "pids.current" => {
                let count = if is_task_node {
                    view.task_pids.len()
                } else {
                    0
                };
                let _ = writeln!(out, "{}", count);
            }
            _ => return Err(SyscallError::NotFound),
        }
        Ok(out)
    }

    fn open_for_view(
        &self,
        view: &CgroupViewSnapshot,
        path: &str,
        flags: OpenFlags,
    ) -> Result<OpenResult, SyscallError> {
        let (node_path, file) = Self::resolve_in_view(view, path)?;
        let file_id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let write_requested = Self::write_requested(flags);
        if let Some(name) = file {
            let mut write_target = None;
            if write_requested {
                if !WRITABLE_FILES.contains(&name.as_str())
                    || view.silo_id == 0
                    || node_path != view.task_node_path
                {
                    return Err(SyscallError::PermissionDenied);
                }
                write_target = Some(WriteTarget {
                    silo_id: view.silo_id,
                    node_path: node_path.clone(),
                    control: name.clone(),
                });
            }
            let content = Self::file_content(view, &node_path, &name)?;
            let size = content.len() as u64;
            FILES.lock().files.insert(
                file_id,
                CgroupOpenFile {
                    kind: CgroupOpenKind::File {
                        content,
                        write_target,
                    },
                },
            );
            return Ok(OpenResult {
                file_id,
                size: Some(size),
                flags: FileFlags::empty(),
            });
        }
        if write_requested {
            return Err(SyscallError::PermissionDenied);
        }
        let mut entries = Vec::new();
        let mut ino = 1u64;
        for name in CONTROL_FILES {
            entries.push(DirEntry {
                ino,
                file_type: DT_REG,
                name: (*name).to_string(),
            });
            ino += 1;
        }
        for child in view.tree.child_names(&node_path)? {
            entries.push(DirEntry {
                ino,
                file_type: DT_DIR,
                name: child,
            });
            ino += 1;
        }
        FILES.lock().files.insert(
            file_id,
            CgroupOpenFile {
                kind: CgroupOpenKind::Dir { entries },
            },
        );
        Ok(OpenResult {
            file_id,
            size: None,
            flags: FileFlags::DIRECTORY,
        })
    }
}

impl Scheme for CgroupScheme {
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let view = crate::silo::cgroup_view_for_current_task();
        self.open_for_view(&view, path, flags)
    }

    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        let files = FILES.lock();
        let entry = files.files.get(&file_id).ok_or(SyscallError::BadHandle)?;
        match &entry.kind {
            CgroupOpenKind::Dir { .. } => Err(SyscallError::IsADirectory),
            CgroupOpenKind::File { content, .. } => {
                if offset >= content.len() as u64 || buf.is_empty() {
                    return Ok(0);
                }
                let start = offset as usize;
                let n = core::cmp::min(buf.len(), content.len() - start);
                buf[..n].copy_from_slice(&content.as_bytes()[start..start + n]);
                Ok(n)
            }
        }
    }

    fn write(&self, file_id: u64, _offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        let target = {
            let files = FILES.lock();
            let entry = files.files.get(&file_id).ok_or(SyscallError::BadHandle)?;
            match &entry.kind {
                CgroupOpenKind::File {
                    write_target: Some(target),
                    ..
                } => target.clone(),
                CgroupOpenKind::File { .. } => return Err(SyscallError::PermissionDenied),
                CgroupOpenKind::Dir { .. } => return Err(SyscallError::IsADirectory),
            }
        };
        if crate::silo::current_silo_id() != Some(target.silo_id) {
            return Err(SyscallError::PermissionDenied);
        }
        let text = core::str::from_utf8(buf).map_err(|_| SyscallError::InvalidArgument)?;
        crate::silo::cgroupfs_apply_control(
            target.silo_id,
            &target.node_path,
            &target.control,
            text,
        )?;
        let view = crate::silo::cgroup_view_for_current_task();
        if let Ok(content) = Self::file_content(&view, &target.node_path, &target.control) {
            let mut files = FILES.lock();
            if let Some(entry) = files.files.get_mut(&file_id) {
                if let CgroupOpenKind::File { content: slot, .. } = &mut entry.kind {
                    *slot = content;
                }
            }
        }
        Ok(buf.len())
    }

    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        FILES.lock().files.remove(&file_id);
        Ok(())
    }

    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let files = FILES.lock();
        let entry = files.files.get(&file_id).ok_or(SyscallError::BadHandle)?;
        match &entry.kind {
            CgroupOpenKind::File { content, .. } => Ok(content.len() as u64),
            CgroupOpenKind::Dir { .. } => Ok(0),
        }
    }

    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let files = FILES.lock();
        let entry = files.files.get(&file_id).ok_or(SyscallError::BadHandle)?;
        let st = match &entry.kind {
            CgroupOpenKind::Dir { .. } => FileStat {
                st_ino: file_id,
                st_mode: 0o040555,
                st_nlink: 2,
                st_size: 0,
                st_blksize: 512,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
            CgroupOpenKind::File { content, .. } => FileStat {
                st_ino: file_id,
                st_mode: 0o100444,
                st_nlink: 1,
                st_size: content.len() as u64,
                st_blksize: 512,
                st_blocks: (content.len() as u64 + 511) / 512,
                ..FileStat::zeroed()
            },
        };
        Ok(finalize_pseudo_stat(st, DEV_CGROUP, 1))
    }

    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        let files = FILES.lock();
        let entry = files.files.get(&file_id).ok_or(SyscallError::BadHandle)?;
        match &entry.kind {
            CgroupOpenKind::Dir { entries } => Ok(entries.clone()),
            CgroupOpenKind::File { .. } => Err(SyscallError::NotADirectory),
        }
    }
}

#[cfg(feature = "selftest")]
pub fn selftest_cgroup_view_isolation() -> Result<(), &'static str> {
    fn read_all(scheme: &CgroupScheme, file_id: u64) -> Result<String, SyscallError> {
        let mut out = String::new();
        let mut offset = 0u64;
        loop {
            let mut buf = [0u8; 128];
            let n = scheme.read(file_id, offset, &mut buf)?;
            if n == 0 {
                break;
            }
            let chunk =
                core::str::from_utf8(&buf[..n]).map_err(|_| SyscallError::InvalidArgument)?;
            out.push_str(chunk);
            offset += n as u64;
        }
        Ok(out)
    }

    let mut tree = CgroupTree::new();
    tree.ensure_path("/parent/child")
        .map_err(|_| "build tree")?;
    let limits = CgroupLimits {
        mem_max: 64 * 1024 * 1024,
        cpu_shares: 256,
        cpu_quota_us: 50_000,
        cpu_period_us: 100_000,
        max_tasks: 16,
    };
    tree.set_limits("/parent/child", limits)
        .map_err(|_| "set limits")?;
    let mut other_tree = CgroupTree::new();
    other_tree
        .ensure_path("/parent/child")
        .map_err(|_| "build other tree")?;
    let mut other_limits = limits;
    other_limits.mem_max = 32 * 1024 * 1024;
    other_limits.max_tasks = 8;
    other_tree
        .set_limits("/parent/child", other_limits)
        .map_err(|_| "set other limits")?;

    let flagged = CgroupViewSnapshot {
        silo_id: 1001,
        key: 1001,
        root_path: String::from("/parent/child"),
        task_node_path: String::from("/parent/child"),
        tree: tree.clone(),
        task_pids: alloc::vec![42, 43],
        memory_current: 4096,
        namespace_root: true,
    };
    let unflagged = CgroupViewSnapshot {
        silo_id: 1002,
        key: 0,
        root_path: String::from("/"),
        task_node_path: String::from("/parent/child"),
        tree: tree.clone(),
        task_pids: alloc::vec![7],
        memory_current: 512,
        namespace_root: false,
    };
    let other = CgroupViewSnapshot {
        silo_id: 1003,
        key: 1003,
        root_path: String::from("/parent/child"),
        task_node_path: String::from("/parent/child"),
        tree: other_tree,
        task_pids: alloc::vec![99],
        memory_current: 1,
        namespace_root: true,
    };
    let scheme = CgroupScheme;

    let mem = scheme
        .open_for_view(&flagged, "memory.max", OpenFlags::READ)
        .map_err(|_| "open flagged memory.max")?;
    let text = read_all(&scheme, mem.file_id).map_err(|_| "read flagged memory.max")?;
    if text != "67108864\n" {
        return Err("flagged memory.max content");
    }
    let cpu = scheme
        .open_for_view(&flagged, "cpu.max", OpenFlags::READ)
        .map_err(|_| "open flagged cpu.max")?;
    let text = read_all(&scheme, cpu.file_id).map_err(|_| "read flagged cpu.max")?;
    if text != "50000 100000\n" {
        return Err("flagged cpu.max content");
    }
    let pids = scheme
        .open_for_view(&flagged, "pids.max", OpenFlags::READ)
        .map_err(|_| "open flagged pids.max")?;
    let text = read_all(&scheme, pids.file_id).map_err(|_| "read flagged pids.max")?;
    if text != "16\n" {
        return Err("flagged pids.max content");
    }
    let ctrls = scheme
        .open_for_view(&flagged, "cgroup.controllers", OpenFlags::READ)
        .map_err(|_| "open controllers")?;
    let text = read_all(&scheme, ctrls.file_id).map_err(|_| "read controllers")?;
    if !text.contains("cpu") || !text.contains("memory") || !text.contains("pids") {
        return Err("controllers content");
    }
    let procs = scheme
        .open_for_view(&flagged, "cgroup.procs", OpenFlags::READ)
        .map_err(|_| "open procs")?;
    let text = read_all(&scheme, procs.file_id).map_err(|_| "read procs")?;
    if !text.contains("42\n") || !text.contains("43\n") {
        return Err("flagged procs content");
    }
    let root = scheme
        .open_for_view(&flagged, "", OpenFlags::READ)
        .map_err(|_| "open flagged root")?;
    let entries = scheme
        .readdir(root.file_id)
        .map_err(|_| "readdir flagged root")?;
    if !entries.iter().any(|entry| entry.name == "memory.max")
        || entries.iter().any(|entry| entry.name == "parent")
    {
        return Err("flagged root directory isolation");
    }
    if !matches!(
        scheme.open_for_view(&flagged, "parent", OpenFlags::READ),
        Err(SyscallError::NotFound)
    ) {
        return Err("flagged view escaped to ancestor");
    }
    if !matches!(
        scheme.open_for_view(&flagged, "..", OpenFlags::READ),
        Err(SyscallError::InvalidArgument)
    ) {
        return Err("flagged view accepted dot-dot path");
    }
    if !matches!(
        scheme.open_for_view(&flagged, "parent/child/memory.max", OpenFlags::READ),
        Err(SyscallError::NotFound)
    ) {
        return Err("flagged view accepted absolute cgroup path");
    }
    let other_mem = scheme
        .open_for_view(&other, "memory.max", OpenFlags::READ)
        .map_err(|_| "open other memory.max")?;
    let text = read_all(&scheme, other_mem.file_id).map_err(|_| "read other memory.max")?;
    if text != "33554432\n" {
        return Err("silo cgroup trees leaked across views");
    }
    let root_procs = scheme
        .open_for_view(&unflagged, "cgroup.procs", OpenFlags::READ)
        .map_err(|_| "open unflagged root procs")?;
    let text = read_all(&scheme, root_procs.file_id).map_err(|_| "read root procs")?;
    if !text.is_empty() {
        return Err("unflagged root procs must not hold leaf tasks");
    }
    let leaf_procs = scheme
        .open_for_view(&unflagged, "parent/child/cgroup.procs", OpenFlags::READ)
        .map_err(|_| "open unflagged leaf procs")?;
    let text = read_all(&scheme, leaf_procs.file_id).map_err(|_| "read leaf procs")?;
    if !text.contains("7\n") {
        return Err("unflagged leaf procs content");
    }
    let leaf_mem = scheme
        .open_for_view(&unflagged, "parent/child/memory.max", OpenFlags::READ)
        .map_err(|_| "open unflagged leaf memory.max")?;
    let text = read_all(&scheme, leaf_mem.file_id).map_err(|_| "read leaf memory.max")?;
    if text != "67108864\n" {
        return Err("unflagged leaf memory.max content");
    }
    for id in [
        root_procs.file_id,
        leaf_mem.file_id,
        leaf_procs.file_id,
        other_mem.file_id,
        root.file_id,
        procs.file_id,
        ctrls.file_id,
        pids.file_id,
        cpu.file_id,
        mem.file_id,
    ] {
        let _ = scheme.close(id);
    }
    Ok(())
}
