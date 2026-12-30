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

//! Virtual File System (VFS) - Plan 9-inspired namespace.
//!
//! The VFS provides:
//! - Scheme abstraction: Pluggable backends (IPC, kernel, devices)
//! - Mount table: Map path prefixes to schemes
//! - File descriptors: Per-process FD tables
//! - Path resolution: Navigate the namespace hierarchy
//!
//! ## Architecture
//!
//! ```text
//! User syscall (open "/net/tcp/0")
//!      ↓
//! VFS::open() : path resolution
//!      ↓
//! MountTable::resolve() => ("/net" => IpcScheme, "tcp/0")
//!      ↓
//! IpcScheme::open("tcp/0") => IPC message to network stack
//!      ↓
//! OpenFile created with scheme reference + file_id
//!      ↓
//! FD allocated in process FD table
//!      ↓
//! Returns FD to userspace
//! ```

pub mod blkdev_scheme;
pub mod bt_scheme;
pub mod cgroupfs;
pub mod bulk;
pub mod console_scheme;
pub mod fd;
pub mod file;
pub mod input_scheme;
pub mod ipcfs;
pub mod log_scheme;
pub mod meminfo;
pub mod mount;
pub mod netns_scheme;
pub use bulk::BulkHandle;
pub mod pipe;
pub mod procfs;
pub mod pty_scheme;
pub mod ramfs_scheme;
pub mod scheme;
pub mod scheme_router;
pub mod threads_scheme;
pub mod tombstone;
#[cfg(target_arch = "x86_64")]
pub mod vmm_net_scheme;
#[cfg(target_arch = "x86_64")]
pub mod vmm_scheme;

use crate::{process::current_task_clone, sync::SpinLock, syscall::error::SyscallError};
use alloc::{boxed::Box, string::String, sync::Arc};
use core::fmt::Write;

pub use blkdev_scheme::BlkDevScheme;
pub use fd::{FileDescriptorTable, STDERR, STDIN, STDOUT};
pub use file::OpenFile;
pub use mount::{
    list_mounts, mount, mount_count, mount_replace, owner_of, resolve, unmount, unmount_owned_by,
    Namespace,
};
pub use pipe::PipeScheme;
pub use procfs::ProcScheme;
pub use ramfs_scheme::RamfsScheme;
pub use scheme::{
    DirEntry, DynScheme, FileFlags, FileStat, IpcScheme, KernelScheme, OpenFlags, Scheme, DT_DIR,
};
pub use scheme_router::{
    get_initfs_file_bytes, init_builtin_schemes, list_schemes, mount_scheme, register_initfs_file,
    register_scheme,
};

use crate::memory::{UserSliceRead, UserSliceWrite};

/// Largest device frame copied atomically (one `scheme.write` call).
///
/// Device protocols (Screen, DMG2) treat one user write as one message; the
/// 4 KiB chunk loop below would split larger frames and corrupt their headers.
const MAX_ATOMIC_DEVICE_WRITE: u64 = 64 * 1024 * 1024;

// Re-export AT_FDCWD from the ABI so VFS callers can use it.
pub use crate::syscall::numbers::AT_FDCWD;

// ============================================================================
// High-level VFS API
// ============================================================================

/// Open a file and return a file descriptor.
/// Open a file with an already-resolved path (avoids double mount::resolve).
///
/// Used by `sys_open` and `open_at` which resolve the path once before calling
/// this. The silo permission check must have already been performed.
pub fn open(path: &str, flags: OpenFlags) -> Result<u32, SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;

    let open_result = scheme.open(&relative_path, flags)?;

    let open_file = Arc::new(OpenFile::new(
        scheme,
        open_result.file_id,
        String::from(path),
        flags,
        open_result.flags,
        open_result.size,
    ));

    let task = match current_task_clone() {
        Some(task) => task,
        None => {
            // Dropping the OpenFile performs the single scheme close.
            drop(open_file);
            return Err(SyscallError::PermissionDenied);
        }
    };
    let inserted = task
        .process
        .fd_table
        .lock()
        .insert_with_flags_or_give_back(open_file, false);
    match inserted {
        Ok(fd) => Ok(fd),
        Err((file, err)) => {
            // Drop (and therefore scheme.close) outside the table lock.
            drop(file);
            Err(err)
        }
    }
}

/// Namespace (rootfs prefix + bind mounts) of the calling task's silo.
fn current_namespace() -> crate::silo::SiloNamespace {
    crate::silo::namespace_for_current_task()
}

/// True when `path` is `root` or a descendant of it.
fn is_within_root(path: &str, root: &str) -> bool {
    if root.is_empty() || root == "/" {
        return path.starts_with('/');
    }
    let root = root.trim_end_matches('/');
    path == root || (path.starts_with(root) && path.as_bytes().get(root.len()) == Some(&b'/'))
}

/// Translate a container-visible absolute path to its host path under root.
fn host_path_for_visible(visible: &str, root: &str) -> alloc::string::String {
    let root = root.trim_end_matches('/');
    if root.is_empty() || root == "/" {
        return alloc::string::String::from(visible);
    }
    if visible == "/" {
        return alloc::string::String::from(root);
    }
    alloc::format!("{}{}", root, visible)
}

/// Longest-prefix mount matching `visible`, if any.
fn mount_for_visible<'a>(
    namespace: &'a crate::silo::SiloNamespace,
    visible: &str,
) -> Option<&'a crate::silo::SiloMount> {
    namespace
        .mounts
        .iter()
        .filter(|mount| is_within_root(visible, &mount.destination))
        .max_by_key(|mount| mount.destination.len())
}

/// Translate a path under a bind mount destination to its host source.
fn host_path_for_mount(visible: &str, mount: &crate::silo::SiloMount) -> alloc::string::String {
    let base = mount.destination.trim_end_matches('/');
    let suffix = if base.is_empty() {
        visible
    } else {
        visible.strip_prefix(base).unwrap_or("")
    };
    let suffix = if suffix.is_empty() { "/" } else { suffix };
    normalize_path(&alloc::format!(
        "{}{}",
        mount.source.trim_end_matches('/'),
        suffix
    ))
}

/// Strip a host path prefix, returning the container-visible suffix.
fn strip_host_prefix(host: &str, prefix: &str) -> Option<alloc::string::String> {
    let prefix = prefix.trim_end_matches('/');
    if prefix.is_empty() {
        return Some(alloc::string::String::from(host));
    }
    if host == prefix {
        return Some(alloc::string::String::from("/"));
    }
    host.strip_prefix(prefix)
        .filter(|rest| rest.starts_with('/'))
        .map(alloc::string::String::from)
}

/// Map a host path back to the container-visible path (for `fchdir`).
fn visible_path_from_host(host: &str) -> alloc::string::String {
    let namespace = current_namespace();
    for mount in &namespace.mounts {
        if let Some(suffix) = strip_host_prefix(host, &mount.source) {
            if suffix == "/" {
                return mount.destination.clone();
            }
            return alloc::format!("{}{}", mount.destination.trim_end_matches('/'), suffix);
        }
    }
    if let Some(root) = namespace.rootfs.as_deref() {
        if let Some(suffix) = strip_host_prefix(host, root) {
            return suffix;
        }
    }
    alloc::string::String::from(host)
}

/// Resolve `raw` against the calling task's cwd, returning both the
/// container-visible absolute path and the host path VFS operations use.
///
/// Bind mounts take precedence over the rootfs prefix; `want_write` denies
/// writes under a read-only mount.
fn resolve_visible_and_host(
    raw: &str,
    cwd: &str,
    want_write: bool,
) -> Result<(alloc::string::String, alloc::string::String), SyscallError> {
    let visible = resolve_path(raw, cwd);
    if (visible == "/net" || visible.starts_with("/net/"))
        && crate::silo::current_net_namespace_key() != 0
    {
        return Ok((visible.clone(), visible));
    }
    if (visible == "/sys/fs/cgroup" || visible.starts_with("/sys/fs/cgroup/"))
        && crate::silo::current_cgroup_namespace_key() != 0
    {
        return Ok((visible.clone(), visible));
    }
    let namespace = current_namespace();
    if let Some(mount) = mount_for_visible(&namespace, &visible) {
        if want_write && mount.read_only {
            return Err(SyscallError::AccessDenied);
        }
        let host = host_path_for_mount(&visible, mount);
        return Ok((visible, host));
    }
    if want_write && namespace.root_readonly && namespace.rootfs.is_some() {
        return Err(SyscallError::AccessDenied);
    }
    let host = match namespace.rootfs.as_deref() {
        Some(root) => normalize_path(&host_path_for_visible(&visible, root)),
        None => visible.clone(),
    };
    Ok((visible, host))
}

/// Resolve `raw` relative to an open directory FD host path, refusing to
/// leave the calling task's namespace.
fn resolve_from_dirfd(
    dir_file: &OpenFile,
    raw: &str,
    want_write: bool,
) -> Result<alloc::string::String, SyscallError> {
    let host = resolve_path(raw, dir_file.path());
    let namespace = current_namespace();
    let restricted = namespace.rootfs.is_some() || !namespace.mounts.is_empty();
    let under_root = namespace
        .rootfs
        .as_deref()
        .map(|root| is_within_root(&host, root))
        .unwrap_or(false);
    let best_mount = namespace
        .mounts
        .iter()
        .filter(|mount| is_within_root(&host, &mount.source))
        .max_by_key(|mount| mount.source.len());
    let under_mount = best_mount.is_some();
    let under_netns = (host == "/net" || host.starts_with("/net/"))
        && crate::silo::current_net_namespace_key() != 0;
    let under_cgroupns = (host == "/sys/fs/cgroup" || host.starts_with("/sys/fs/cgroup/"))
        && crate::silo::current_cgroup_namespace_key() != 0;
    let allowed = !restricted || under_root || under_mount || under_netns || under_cgroupns;
    if !allowed {
        return Err(SyscallError::AccessDenied);
    }
    if want_write {
        if let Some(mount) = best_mount {
            if mount.read_only {
                return Err(SyscallError::AccessDenied);
            }
        } else if under_root && namespace.root_readonly {
            return Err(SyscallError::AccessDenied);
        }
    }
    Ok(host)
}

/// Resolve `path` against the current task CWD and enforce silo path policy.
pub fn resolve_and_check_path_for_current_task(
    path: &str,
    want_read: bool,
    want_write: bool,
    want_execute: bool,
) -> Result<String, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    let (_, host) = resolve_visible_and_host(path, &cwd, want_write)?;
    crate::silo::enforce_path_for_current_task(&host, want_read, want_write, want_execute)?;
    Ok(host)
}

/// Current working directory of the calling task.
///
/// In-kernel counterpart of the `getcwd` syscall, for callers that already live
/// in the kernel and therefore have no user buffer to write into.
pub fn current_dir() -> Result<String, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    Ok(cwd)
}

/// Change the current working directory of the calling task.
///
/// In-kernel counterpart of the `chdir` syscall: `path` is resolved against the
/// current directory, then checked to be an existing directory.
pub fn set_current_dir(path: &str) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    let (visible, host) = resolve_visible_and_host(path, &cwd, false)?;

    let (scheme, rel) = mount::resolve(&host)?;
    let res = scheme.open(&rel, OpenFlags::READ | OpenFlags::DIRECTORY)?;
    if !res.flags.contains(FileFlags::DIRECTORY) {
        let _ = scheme.close(res.file_id);
        return Err(SyscallError::NotADirectory);
    }
    let _ = scheme.close(res.file_id);

    *task.process.cwd.lock() = visible;
    Ok(())
}

/// Resolve `path` (absolute or relative) against the calling task's directory.
///
/// This is the single path-collapsing implementation of the kernel. The shell
/// resolves paths with it instead of keeping a second working directory and a
/// private copy of the normalisation rules, which is how the two used to drift
/// apart.
///
/// No policy is enforced here: the operation the caller performs next (open,
/// mkdir, unlink, ...) applies its own.
pub fn resolve_path_for_current_task(path: &str) -> Result<String, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    Ok(resolve_path(path, &cwd))
}

/// Open a file relative to a directory FD.
///
/// - If `dir_fd == AT_FDCWD`, resolve against the process CWD (equivalent to `open()`).
/// - Otherwise, resolve against the path of the given directory FD.
///
/// This follows POSIX `openat` semantics: `..` is resolved against the
/// directory FD's path and may therefore leave its subtree. The FD is a
/// convenience root, not a sandbox boundary; path confinement is enforced by
/// the silo policy (`enforce_path_for_current_task`) applied after
/// resolution.
pub fn open_at(dir_fd: u64, path: &str, flags: OpenFlags) -> Result<u32, SyscallError> {
    let wants_write = flags.contains(OpenFlags::WRITE)
        || flags.contains(OpenFlags::CREATE)
        || flags.contains(OpenFlags::TRUNCATE)
        || flags.contains(OpenFlags::APPEND);
    if dir_fd == AT_FDCWD as u64 || path.starts_with('/') {
        // Fall back to process CWD : original open() behavior.
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let cwd = task.process.cwd.lock().clone();
        let (_, host) = resolve_visible_and_host(path, &cwd, wants_write)?;
        crate::silo::enforce_path_for_current_task(
            &host,
            flags.contains(OpenFlags::READ) || flags.contains(OpenFlags::DIRECTORY),
            flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::CREATE),
            false,
        )?;
        open(&host, flags)
    } else {
        // Resolve relative to the directory FD.
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let dir_file = task.process.fd_table.lock().get(dir_fd as u32)?;
        if !dir_file.flags().contains(FileFlags::DIRECTORY) {
            return Err(SyscallError::NotADirectory);
        }
        let host = resolve_from_dirfd(&dir_file, path, wants_write)?;
        crate::silo::enforce_path_for_current_task(
            &host,
            flags.contains(OpenFlags::READ) || flags.contains(OpenFlags::DIRECTORY),
            flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::CREATE),
            false,
        )?;
        open(&host, flags)
    }
}

/// Clamp `raw` under `base` (Linux `RESOLVE_IN_ROOT`): absolute paths are
/// interpreted relative to `base`, and `..` never climbs above `base`.
fn resolve_clamped(base: &str, raw: &str) -> String {
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    let mut out = String::from(base.trim_end_matches('/'));
    if out.is_empty() {
        out.push('/');
    }
    for part in parts {
        if out != "/" {
            out.push('/');
        }
        out.push_str(part);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Remove the final path component from an absolute-ish path string.
fn pop_component(path: &mut String) {
    if path == "/" || path.is_empty() {
        return;
    }
    if let Some(pos) = path.rfind('/') {
        if pos == 0 {
            path.truncate(1);
        } else {
            path.truncate(pos);
        }
    } else {
        path.clear();
        path.push('/');
    }
}

/// Best-effort `RESOLVE_NO_SYMLINKS` check: walk each path component and
/// reject any that resolves as a symlink (`readlink` succeeds).
fn path_has_symlink(base: &str, raw: &str) -> bool {
    let mut cur = String::from(base.trim_end_matches('/'));
    if cur.is_empty() {
        cur.push('/');
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            pop_component(&mut cur);
            continue;
        }
        if cur != "/" {
            cur.push('/');
        }
        cur.push_str(seg);
        if readlink(&cur).is_ok() {
            return true;
        }
    }
    false
}

/// Enforce silo read-only rootfs/bind-mount policy for a host path computed
/// directly (used by `RESOLVE_IN_ROOT`).
fn check_host_write_policy(host: &str, wants_write: bool) -> Result<(), SyscallError> {
    if !wants_write {
        return Ok(());
    }
    let namespace = current_namespace();
    let best_mount = namespace
        .mounts
        .iter()
        .filter(|mount| is_within_root(host, &mount.source))
        .max_by_key(|mount| mount.source.len());
    if let Some(mount) = best_mount {
        if mount.read_only {
            return Err(SyscallError::AccessDenied);
        }
    } else if namespace.root_readonly
        && namespace
            .rootfs
            .as_deref()
            .map(|root| is_within_root(host, root))
            .unwrap_or(false)
    {
        return Err(SyscallError::AccessDenied);
    }
    Ok(())
}

/// Linux `openat2(2)`-style open with `RESOLVE_*` restrictions applied on top
/// of the existing silo namespace checks.
pub fn open_at2(
    dir_fd: u64,
    path: &str,
    flags: OpenFlags,
    resolve: u64,
) -> Result<u32, SyscallError> {
    use strat9_abi::linux::{
        RESOLVE_BENEATH, RESOLVE_IN_ROOT, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV,
    };
    let wants_write = flags.contains(OpenFlags::WRITE)
        || flags.contains(OpenFlags::CREATE)
        || flags.contains(OpenFlags::TRUNCATE)
        || flags.contains(OpenFlags::APPEND);
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let base_host;
    let host;
    if dir_fd == AT_FDCWD as u64 || (path.starts_with('/') && resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) == 0) {
        let cwd = task.process.cwd.lock().clone();
        base_host = resolve_visible_and_host(&cwd, &cwd, false)?.1;
        if resolve & RESOLVE_BENEATH != 0 && path.starts_with('/') {
            return Err(SyscallError::CrossDevice);
        }
        if resolve & RESOLVE_IN_ROOT != 0 {
            host = resolve_clamped(&base_host, path);
            check_host_write_policy(&host, wants_write)?;
        } else {
            let (_, resolved) = resolve_visible_and_host(path, &cwd, wants_write)?;
            host = resolved;
        }
    } else {
        let dir_file = task.process.fd_table.lock().get(dir_fd as u32)?;
        if !dir_file.flags().contains(FileFlags::DIRECTORY) {
            return Err(SyscallError::NotADirectory);
        }
        base_host = String::from(dir_file.path());
        if resolve & RESOLVE_BENEATH != 0 && path.starts_with('/') {
            return Err(SyscallError::CrossDevice);
        }
        if resolve & RESOLVE_IN_ROOT != 0 {
            host = resolve_clamped(&base_host, path);
            check_host_write_policy(&host, wants_write)?;
        } else {
            host = resolve_from_dirfd(&dir_file, path, wants_write)?;
        }
    }
    if resolve & RESOLVE_BENEATH != 0 && !is_within_root(&host, &base_host) {
        return Err(SyscallError::CrossDevice);
    }
    if resolve & RESOLVE_NO_SYMLINKS != 0 {
        let symlink_base =
            if path.starts_with('/') && resolve & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) == 0 {
                crate::silo::rootfs_for_current_task().unwrap_or_else(|| String::from("/"))
            } else {
                base_host.clone()
            };
        if path_has_symlink(&symlink_base, path) {
            return Err(SyscallError::Loop);
        }
    }
    if resolve & RESOLVE_NO_XDEV != 0 {
        let base_scheme = mount::resolve(&base_host).ok().map(|(scheme, _)| scheme);
        let target_scheme = mount::resolve(&host).ok().map(|(scheme, _)| scheme);
        if let (Some(from), Some(to)) = (base_scheme, target_scheme) {
            if !Arc::ptr_eq(&from, &to) {
                return Err(SyscallError::CrossDevice);
            }
        }
    }
    crate::silo::enforce_path_for_current_task(
        &host,
        flags.contains(OpenFlags::READ) || flags.contains(OpenFlags::DIRECTORY),
        flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::CREATE),
        false,
    )?;
    open(&host, flags)
}

/// Stat a file relative to a directory FD.
///
/// Same resolution semantics as `open_at`.
pub fn fstat_at(dir_fd: u64, path: &str) -> Result<FileStat, SyscallError> {
    if dir_fd == AT_FDCWD as u64 || path.starts_with('/') {
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let cwd = task.process.cwd.lock().clone();
        let (_, host) = resolve_visible_and_host(path, &cwd, false)?;
        crate::silo::enforce_path_for_current_task(&host, true, false, false)?;
        stat_path(&host)
    } else {
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let dir_file = task.process.fd_table.lock().get(dir_fd as u32)?;
        if !dir_file.flags().contains(FileFlags::DIRECTORY) {
            return Err(SyscallError::NotADirectory);
        }
        let host = resolve_from_dirfd(&dir_file, path, false)?;
        crate::silo::enforce_path_for_current_task(&host, true, false, false)?;
        stat_path(&host)
    }
}

/// Create a directory.
pub fn mkdir(path: &str, mode: u32) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.create_directory(&relative_path, mode)?;
    Ok(())
}

/// Create an empty regular file.
pub fn create_file(path: &str, mode: u32) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.create_file(&relative_path, mode)?;
    Ok(())
}

/// Remove a file or directory.
pub fn unlink(path: &str) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.unlink(&relative_path)?;
    Ok(())
}

/// Rename a file or directory (must be within the same mount).
pub fn rename(old_path: &str, new_path: &str) -> Result<(), SyscallError> {
    let (scheme, old_rel) = mount::resolve(old_path)?;
    let (scheme2, new_rel) = mount::resolve(new_path)?;
    if !Arc::ptr_eq(&scheme, &scheme2) {
        return Err(SyscallError::NotSupported);
    }
    scheme.rename(&old_rel, &new_rel)
}

/// Change permission bits on a path.
pub fn chmod(path: &str, mode: u32) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.chmod(&relative_path, mode)
}

/// Change permission bits on an open fd.
pub fn fchmod(fd: u32, mode: u32) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    file.scheme().fchmod(file.file_id(), mode)
}

/// Truncate a file by path.
///
/// Opens the file with WRITE, truncates, and closes. The scheme's truncate()
/// method is called directly if available; otherwise opens+closes as fallback.
pub fn truncate(path: &str, length: u64) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;

    // Try direct truncate via path first (avoids open/close round-trip).
    // Only works if the scheme supports truncate by path.
    match scheme.truncate_by_path(&relative_path, length) {
        Ok(()) => return Ok(()),
        Err(SyscallError::NotImplemented) => {
            // Scheme doesn't support path-based truncate: fall back to
            // open + truncate + close.
        }
        Err(e) => return Err(e),
    }

    let res = scheme.open(&relative_path, OpenFlags::WRITE)?;
    let r = scheme.truncate(res.file_id, length);
    let _ = scheme.close(res.file_id);
    r
}

/// Truncate an open fd.
pub fn ftruncate(fd: u32, length: u64) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    if !file.open_flags().contains(OpenFlags::WRITE) {
        return Err(SyscallError::PermissionDenied);
    }
    file.scheme().truncate(file.file_id(), length)
}

/// Create a hard link (must be within the same mount).
pub fn link(old_path: &str, new_path: &str) -> Result<(), SyscallError> {
    let (scheme, old_rel) = mount::resolve(old_path)?;
    let (scheme2, new_rel) = mount::resolve(new_path)?;
    if !Arc::ptr_eq(&scheme, &scheme2) {
        return Err(SyscallError::NotSupported);
    }
    scheme.link(&old_rel, &new_rel)
}

/// Create a symbolic link.
pub fn symlink(target: &str, link_path: &str) -> Result<(), SyscallError> {
    let (scheme, link_rel) = mount::resolve(link_path)?;
    scheme.symlink(target, &link_rel)
}

/// Read the target of a symbolic link.
pub fn readlink(path: &str) -> Result<String, SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.readlink(&relative_path)
}

/// Read from a file descriptor.
pub fn read(fd: u32, buf: &mut [u8]) -> Result<usize, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    file.read(buf)
}

/// Write to a file descriptor.
pub fn write(fd: u32, buf: &[u8]) -> Result<usize, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    file.write(buf)
}

/// Close a file descriptor.
///
/// Removes the fd from the table.  If this was the last Arc<OpenFile> reference
/// (no dup'd / fork'd copies remain) the Drop impl will call scheme.close().
pub fn close(fd: u32) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().remove(fd)?;
    // Drop outside the table lock: OpenFile::drop calls scheme.close(), which
    // may block on IPC or take a scheme lock.
    drop(file);
    Ok(())
}

/// Seek within a file.
pub fn seek(fd: u32, offset: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    file.seek(offset)
}

/// Get current offset in a file.
pub fn tell(fd: u32) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    Ok(file.tell())
}

/// Get file size.
pub fn fsize(fd: u32) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    file.size()
}

/// Sync file to storage.
pub fn fsync(fd: u32) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // SAFETY: Syscall context
    let file = task.process.fd_table.lock().get(fd)?;
    file.sync()
}

/// POSIX lseek on a file descriptor.
pub fn lseek(fd: u32, offset: i64, whence: u32) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    file.lseek(offset, whence)
}

/// fstat on an open file descriptor.
pub fn fstat(fd: u32) -> Result<FileStat, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    file.stat()
}

/// stat by path (scheme-specific; the default opens, stats and closes).
pub fn stat_path(path: &str) -> Result<FileStat, SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.stat_by_path(&relative_path)
}

/// Read directory entries from an open directory fd.
pub fn getdents(fd: u32) -> Result<alloc::vec::Vec<DirEntry>, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    let mut entries = file.readdir()?;

    // Mounts are VFS prefixes, not entries of the underlying scheme. Merge
    // the direct child mounts of this directory so `ls /dev` shows
    // `console`, `display`, `input`, `pts`, ... even though the /dev scheme
    // itself only knows null/zero/random/urandom.
    let dir = file.path().trim_end_matches('/');
    let dir = if dir.is_empty() { "/" } else { dir };
    for prefix in list_mounts() {
        let child = if dir == "/" {
            prefix.strip_prefix('/')
        } else {
            prefix
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
        };
        let Some(child) = child else {
            continue;
        };
        if child.is_empty() || child.contains('/') {
            continue;
        }
        if entries.iter().any(|entry| entry.name == child) {
            continue;
        }
        entries.push(DirEntry {
            ino: 0,
            file_type: DT_DIR,
            name: String::from(child),
        });
    }

    Ok(entries)
}

/// Create a background stdin: a pipe read-end whose write end is immediately
/// closed.  Any `read()` on the returned file will return 0 (EOF) at once,
/// preventing processes launched in the background from blocking on stdin or
/// spinning on EBADF.
pub fn create_background_stdin() -> Arc<OpenFile> {
    let pipe_scheme = get_pipe_scheme();
    let (base_id, pipe) = pipe_scheme.create_pipe();

    // Close write end now (refcount => 0 => write_closed = true).
    // Subsequent reads on the read end will return EOF immediately.
    pipe.close_write();

    let dyn_scheme: DynScheme = pipe_scheme as Arc<dyn Scheme>;
    Arc::new(OpenFile::new(
        dyn_scheme,
        base_id, // even = read end
        String::from("pipe:[bg-stdin]"),
        OpenFlags::READ,
        FileFlags::PIPE,
        None,
    ))
}

/// Create a pipe, returning (read_fd, write_fd).
/// Duplicate data between two pipe ends for io_uring TEE.
///
/// Returns `None` when either file is not a PipeScheme handle (Linux TEE only
/// supports pipes). The source bytes remain in the source pipe.
pub(crate) fn pipe_tee_files(
    in_file: &OpenFile,
    out_file: &OpenFile,
    len: usize,
) -> Option<Result<usize, SyscallError>> {
    let pipe_scheme = get_pipe_scheme();
    let dyn_scheme: DynScheme = pipe_scheme.clone() as DynScheme;
    if !Arc::ptr_eq(in_file.scheme(), &dyn_scheme)
        || !Arc::ptr_eq(out_file.scheme(), &dyn_scheme)
    {
        return None;
    }
    Some(pipe_scheme.tee(in_file.file_id(), out_file.file_id(), len))
}

fn file_is_pipe(file: &OpenFile) -> bool {
    let pipe_scheme = get_pipe_scheme();
    let dyn_scheme: DynScheme = pipe_scheme.clone() as DynScheme;
    Arc::ptr_eq(file.scheme(), &dyn_scheme)
}

fn read_exact_at(file: &OpenFile, mut offset: u64, buf: &mut [u8]) -> Result<(), SyscallError> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.pread(offset, &mut buf[done..])?;
        if n == 0 {
            return Err(SyscallError::IoError);
        }
        offset = offset
            .checked_add(n as u64)
            .ok_or(SyscallError::InvalidArgument)?;
        done += n;
    }
    Ok(())
}

fn write_all_at(file: &OpenFile, mut offset: u64, buf: &[u8]) -> Result<(), SyscallError> {
    let mut done = 0usize;
    while done < buf.len() {
        let n = file.pwrite(offset, &buf[done..])?;
        if n == 0 {
            return Err(SyscallError::NoSpace);
        }
        offset = offset
            .checked_add(n as u64)
            .ok_or(SyscallError::InvalidArgument)?;
        done += n;
    }
    Ok(())
}

fn write_zeros_at(file: &OpenFile, mut offset: u64, mut len: u64) -> Result<(), SyscallError> {
    let zeros = [0u8; 4096];
    while len > 0 {
        let chunk = core::cmp::min(len as usize, zeros.len());
        write_all_at(file, offset, &zeros[..chunk])?;
        offset = offset
            .checked_add(chunk as u64)
            .ok_or(SyscallError::InvalidArgument)?;
        len -= chunk as u64;
    }
    Ok(())
}

/// Emulates Linux `fallocate(2)` modes on the generic VFS file model.
///
/// Space allocation is virtual in the ramfs-backed VFS; observable range
/// operations (keep-size, hole punching, zeroing, collapse, insert and
/// unshare) are implemented on top of `pread`/`pwrite`/`truncate`.
pub fn fallocate(fd: u32, mode: u32, offset: u64, len: u64) -> Result<(), SyscallError> {
    use strat9_abi::linux::{
        FALLOC_FL_COLLAPSE_RANGE, FALLOC_FL_INSERT_RANGE, FALLOC_FL_KEEP_SIZE, FALLOC_FL_PUNCH_HOLE,
        FALLOC_FL_UNSHARE_RANGE, FALLOC_FL_ZERO_RANGE,
    };
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    if !file.open_flags().contains(OpenFlags::WRITE) {
        return Err(SyscallError::PermissionDenied);
    }
    if file_is_pipe(&file) {
        return Err(SyscallError::InvalidArgument);
    }
    let supported = mode == 0
        || mode == FALLOC_FL_KEEP_SIZE
        || mode == (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)
        || mode == FALLOC_FL_COLLAPSE_RANGE
        || mode == FALLOC_FL_ZERO_RANGE
        || mode == (FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE)
        || mode == FALLOC_FL_INSERT_RANGE
        || mode == FALLOC_FL_UNSHARE_RANGE
        || mode == (FALLOC_FL_UNSHARE_RANGE | FALLOC_FL_KEEP_SIZE);
    if !supported {
        return Err(SyscallError::NotSupported);
    }
    if len == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let end = offset.checked_add(len).ok_or(SyscallError::InvalidArgument)?;
    let current = file.size()?;
    if mode == 0 {
        if end > current {
            file.scheme().truncate(file.file_id(), end)?;
        }
    } else if mode == FALLOC_FL_KEEP_SIZE
        || mode == FALLOC_FL_UNSHARE_RANGE
        || mode == (FALLOC_FL_UNSHARE_RANGE | FALLOC_FL_KEEP_SIZE)
    {
        // Block allocation / COW unsharing has no persistent side effect in
        // the in-memory VFS: validate the request and succeed.
    } else if mode == (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) {
        if offset < current {
            let zero_end = core::cmp::min(end, current);
            write_zeros_at(&file, offset, zero_end - offset)?;
        }
    } else if mode == FALLOC_FL_ZERO_RANGE || mode == (FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE) {
        if offset < current {
            let zero_end = core::cmp::min(end, current);
            write_zeros_at(&file, offset, zero_end - offset)?;
        }
        if mode == FALLOC_FL_ZERO_RANGE && end > current {
            file.scheme().truncate(file.file_id(), end)?;
        }
    } else if mode == FALLOC_FL_COLLAPSE_RANGE {
        if end > current {
            return Err(SyscallError::InvalidArgument);
        }
        let mut remaining = current - end;
        let mut src = end;
        let mut dst = offset;
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let chunk = core::cmp::min(remaining as usize, buf.len());
            read_exact_at(&file, src, &mut buf[..chunk])?;
            write_all_at(&file, dst, &buf[..chunk])?;
            src = src.checked_add(chunk as u64).ok_or(SyscallError::InvalidArgument)?;
            dst = dst.checked_add(chunk as u64).ok_or(SyscallError::InvalidArgument)?;
            remaining -= chunk as u64;
        }
        let new_size = current.checked_sub(len).ok_or(SyscallError::InvalidArgument)?;
        file.scheme().truncate(file.file_id(), new_size)?;
    } else if mode == FALLOC_FL_INSERT_RANGE {
        if offset > current {
            return Err(SyscallError::InvalidArgument);
        }
        let new_size = current.checked_add(len).ok_or(SyscallError::InvalidArgument)?;
        file.scheme().truncate(file.file_id(), new_size)?;
        let mut remaining = current - offset;
        let mut src_end = current;
        let mut buf = [0u8; 4096];
        while remaining > 0 {
            let chunk = core::cmp::min(remaining as usize, buf.len());
            let src_start = src_end - chunk as u64;
            read_exact_at(&file, src_start, &mut buf[..chunk])?;
            let dst_start = src_start.checked_add(len).ok_or(SyscallError::InvalidArgument)?;
            write_all_at(&file, dst_start, &buf[..chunk])?;
            src_end = src_start;
            remaining -= chunk as u64;
        }
        write_zeros_at(&file, offset, len)?;
    }
    Ok(())
}

fn write_splice_out(
    out_file: &OpenFile,
    off_out: u64,
    base: u64,
    buf: &[u8],
) -> Result<usize, SyscallError> {
    let mut written = 0usize;
    while written < buf.len() {
        let result = if off_out == u64::MAX {
            out_file.write(&buf[written..])
        } else {
            out_file.pwrite(
                off_out
                    .checked_add(base)
                    .and_then(|v| v.checked_add(written as u64))
                    .ok_or(SyscallError::InvalidArgument)?,
                &buf[written..],
            )
        };
        match result {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(err) if written > 0 => {
                let _ = err;
                break;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(written)
}

/// Linux `splice(2)`/`IORING_OP_SPLICE` transfer between a pipe end and a
/// file (or the legacy stream-copy fallback for non-pipe pairs).
///
/// The helper never blocks the kernel task: a would-block pipe operation
/// returns [`SyscallError::Again`] so io_uring can park/retry or return
/// `-EAGAIN` for `SPLICE_F_NONBLOCK`, and syscall callers can retry/yield.
pub fn splice(
    fd_in: u32,
    fd_out: u32,
    off_in: u64,
    off_out: u64,
    len: usize,
    flags: u32,
) -> Result<u64, SyscallError> {
    use strat9_abi::linux::{
        SPLICE_F_GIFT, SPLICE_F_MORE, SPLICE_F_MOVE, SPLICE_F_NONBLOCK,
    };
    let allowed = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;
    if flags & !allowed != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let _hints = flags & (SPLICE_F_MOVE | SPLICE_F_MORE | SPLICE_F_GIFT);
    if len == 0 {
        return Ok(0);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let in_file = { task.process.fd_table.lock().get(fd_in)? };
    let out_file = { task.process.fd_table.lock().get(fd_out)? };
    let in_pipe = file_is_pipe(&in_file);
    let out_pipe = file_is_pipe(&out_file);
    if in_pipe && out_pipe {
        return Err(SyscallError::InvalidArgument);
    }
    let pipe_scheme = get_pipe_scheme();
    if in_pipe {
        if off_in != u64::MAX {
            return Err(SyscallError::InvalidArgument);
        }
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        while total < len {
            let want = core::cmp::min(len - total, buf.len());
            let n = match pipe_scheme.splice_read(in_file.file_id(), &mut buf[..want], true) {
                Ok(0) => break,
                Ok(n) => n,
                Err(SyscallError::Again) => {
                    if total == 0 {
                        return Err(SyscallError::Again);
                    }
                    break;
                }
                Err(err) => return Err(err),
            };
            let written = write_splice_out(&out_file, off_out, total as u64, &buf[..n])?;
            total += written;
            if written < n || n < want {
                break;
            }
        }
        return Ok(total as u64);
    }
    if out_pipe {
        if off_out != u64::MAX {
            return Err(SyscallError::InvalidArgument);
        }
        let mut buf = [0u8; 4096];
        let mut total = 0usize;
        while total < len {
            let cap = pipe_scheme.splice_available_write(out_file.file_id())?;
            if cap == 0 {
                if total > 0 {
                    break;
                }
                return Err(SyscallError::Again);
            }
            let want = core::cmp::min(len - total, core::cmp::min(buf.len(), cap));
            let before = if off_in == u64::MAX {
                Some(in_file.tell())
            } else {
                None
            };
            let n = if off_in == u64::MAX {
                in_file.read(&mut buf[..want])?
            } else {
                in_file.pread(off_in.saturating_add(total as u64), &mut buf[..want])?
            };
            if n == 0 {
                break;
            }
            let mut written = 0usize;
            while written < n {
                match pipe_scheme.splice_write(
                    out_file.file_id(),
                    &buf[written..n],
                    true,
                ) {
                    Ok(0) => break,
                    Ok(w) => written += w,
                    Err(SyscallError::Again) => {
                        if total == 0 && written == 0 {
                            if let Some(pos) = before {
                                let _ = in_file.seek(pos);
                            }
                            return Err(SyscallError::Again);
                        }
                        break;
                    }
                    Err(err) => {
                        if total == 0 && written == 0 {
                            if let Some(pos) = before {
                                let _ = in_file.seek(pos);
                            }
                            return Err(err);
                        }
                        break;
                    }
                }
            }
            if written == 0 {
                break;
            }
            total += written;
            if written < n || n < want {
                break;
            }
        }
        return Ok(total as u64);
    }
    // Legacy stream-copy fallback for non-pipe descriptor pairs.
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < len {
        let want = core::cmp::min(buf.len(), len - total);
        let n = if off_in == u64::MAX {
            in_file.read(&mut buf[..want])?
        } else {
            in_file.pread(off_in.saturating_add(total as u64), &mut buf[..want])?
        };
        if n == 0 {
            break;
        }
        let written = write_splice_out(&out_file, off_out, total as u64, &buf[..n])?;
        if written == 0 {
            return Ok(total as u64);
        }
        total += written;
        if written < n || n < want {
            break;
        }
    }
    Ok(total as u64)
}

/// Linux `tee(2)` over two file descriptors.
pub fn tee_fds(fd_in: u32, fd_out: u32, len: usize) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let in_file = { task.process.fd_table.lock().get(fd_in)? };
    let out_file = { task.process.fd_table.lock().get(fd_out)? };
    match pipe_tee_files(&in_file, &out_file, len) {
        Some(Ok(n)) => Ok(n as u64),
        Some(Err(err)) => Err(err),
        None => Err(SyscallError::InvalidArgument),
    }
}

pub fn pipe() -> Result<(u32, u32), SyscallError> {
    let pipe_scheme = get_pipe_scheme();
    let (base_id, _pipe) = pipe_scheme.try_create_pipe()?;

    let dyn_scheme: DynScheme = pipe_scheme as Arc<dyn Scheme>;

    let read_file = Arc::new(OpenFile::new(
        dyn_scheme.clone(),
        base_id,
        String::from("pipe:[read]"),
        OpenFlags::READ,
        FileFlags::PIPE,
        None,
    ));
    let write_file = Arc::new(OpenFile::new(
        dyn_scheme.clone(),
        base_id + 1,
        String::from("pipe:[write]"),
        OpenFlags::WRITE,
        FileFlags::PIPE,
        None,
    ));

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let (read_res, write_res) = {
        let mut fd_table = task.process.fd_table.lock();
        (
            fd_table.insert_with_flags_or_give_back(read_file, false),
            fd_table.insert_with_flags_or_give_back(write_file, false),
        )
    };
    match (read_res, write_res) {
        (Ok(r), Ok(w)) => Ok((r, w)),
        (read_res, write_res) => {
            // Drop removed/failed OpenFiles outside the table lock so their
            // scheme close can run safely.
            let mut dropped: alloc::vec::Vec<Arc<OpenFile>> = alloc::vec::Vec::new();
            match read_res {
                Ok(r) => {
                    if let Some(file) = task.process.fd_table.lock().remove(r).ok() {
                        dropped.push(file);
                    }
                }
                Err((file, _)) => dropped.push(file),
            }
            match write_res {
                Ok(w) => {
                    if let Some(file) = task.process.fd_table.lock().remove(w).ok() {
                        dropped.push(file);
                    }
                }
                Err((file, _)) => dropped.push(file),
            }
            drop(dropped);
            Err(SyscallError::OutOfMemory)
        }
    }
}

/// Duplicate a file descriptor (POSIX dup).
pub fn dup(old_fd: u32) -> Result<u32, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let new_fd = task.process.fd_table.lock().duplicate(old_fd)?;
    Ok(new_fd)
}

/// Duplicate a file descriptor to a specific number (POSIX dup2).
///
/// The descriptor previously stored at `new_fd` (if any) is returned and
/// dropped by the caller after the table lock is released, because its
/// `Drop` may close a scheme handle (possibly blocking).
pub fn dup2(old_fd: u32, new_fd: u32) -> Result<u32, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let replaced = task.process.fd_table.lock().duplicate_to(old_fd, new_fd)?;
    drop(replaced);
    Ok(new_fd)
}

/// Read all remaining bytes from a file descriptor.
pub fn read_all(fd: u32) -> Result<alloc::vec::Vec<u8>, SyscallError> {
    let mut out = alloc::vec::Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = read(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

// ============================================================================
// Syscall Handlers (Native ABI)
// ============================================================================

/// Syscall handler for opening a file.
pub fn sys_open(path_ptr: u64, path_len: u64, flags: u64) -> Result<u64, SyscallError> {
    let open_flags = OpenFlags::from_bits_truncate(flags as u32);
    let want_read =
        open_flags.contains(OpenFlags::READ) || open_flags.contains(OpenFlags::DIRECTORY);
    let want_write = open_flags.contains(OpenFlags::WRITE)
        || open_flags.contains(OpenFlags::CREATE)
        || open_flags.contains(OpenFlags::TRUNCATE)
        || open_flags.contains(OpenFlags::APPEND);
    let path = resolve_for_syscall(path_ptr, path_len, want_read, want_write, false)?;
    let fd = open(&path, open_flags)?;
    Ok(fd as u64)
}

/// SYS_OPENAT (462): Open a file relative to a directory FD.
pub fn sys_openat(
    dir_fd: u64,
    path_ptr: u64,
    path_len: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    const MAX_PATH_LEN: usize = 4096;
    if path_len == 0 || path_len as usize > MAX_PATH_LEN {
        return Err(SyscallError::InvalidArgument);
    }
    let raw = read_user_path(path_ptr, path_len)?;
    let open_flags = OpenFlags::from_bits_truncate(flags as u32);
    let fd = open_at(dir_fd, &raw, open_flags)?;
    Ok(fd as u64)
}

/// SYS_FSTATAT (463): Stat a file relative to a directory FD.
pub fn sys_fstatat(
    dir_fd: u64,
    path_ptr: u64,
    path_len: u64,
    statbuf_ptr: u64,
) -> Result<u64, SyscallError> {
    use crate::memory::UserSliceWrite;
    const MAX_PATH_LEN: usize = 4096;
    if path_len == 0 || path_len as usize > MAX_PATH_LEN || statbuf_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let raw = read_user_path(path_ptr, path_len)?;
    let st = fstat_at(dir_fd, &raw)?;
    let user = UserSliceWrite::new(statbuf_ptr, core::mem::size_of::<FileStat>())?;
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &st as *const FileStat as *const u8,
            core::mem::size_of::<FileStat>(),
        )
    };
    user.copy_from(bytes);
    Ok(0)
}

/// SYS_ACCESS (413): Check file access permissions without opening a FD.
pub fn sys_access(path_ptr: u64, path_len: u64, mode: u64) -> Result<u64, SyscallError> {
    let path = resolve_for_syscall(path_ptr, path_len, true, false, false)?;
    let st = stat_path(&path)?;
    check_access_permissions(&st, mode as u32)?;
    Ok(0)
}

/// SYS_FACCESSAT (468): Check file access relative to a directory FD.
pub fn sys_faccessat(
    dir_fd: u64,
    path_ptr: u64,
    path_len: u64,
    mode: u64,
    _flags: u64,
) -> Result<u64, SyscallError> {
    let raw = read_user_path(path_ptr, path_len)?;

    let abs = if dir_fd == AT_FDCWD as u64 || raw.starts_with('/') {
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let cwd = task.process.cwd.lock().clone();
        resolve_visible_and_host(&raw, &cwd, false)?.1
    } else {
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        let dir_file = task.process.fd_table.lock().get(dir_fd as u32)?;
        if !dir_file.flags().contains(FileFlags::DIRECTORY) {
            return Err(SyscallError::NotADirectory);
        }
        resolve_from_dirfd(&dir_file, &raw, false)?
    };

    crate::silo::enforce_path_for_current_task(&abs, true, false, false)?;
    let st = stat_path(&abs)?;
    check_access_permissions(&st, mode as u32)?;
    Ok(0)
}

/// POSIX access mode flags
const F_OK: u32 = 0;
const R_OK: u32 = 4;
const W_OK: u32 = 2;
const X_OK: u32 = 1;

/// Check file permissions against the access mode.
///
/// F_OK (0): just check that the file exists (already done by stat_path).
/// R_OK/W_OK/X_OK: check the corresponding permission bits for the current
/// process's real UID/GID (access() semantics).
fn check_access_permissions(st: &FileStat, mode: u32) -> Result<(), SyscallError> {
    if mode == F_OK {
        return Ok(()); // File exists (we got stat successfully)
    }

    // Get real UID/GID (access() uses REAL IDs, not effective)
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let uid = task.uid.load(core::sync::atomic::Ordering::Relaxed);
    let gid = task.gid.load(core::sync::atomic::Ordering::Relaxed);

    let file_uid = st.st_uid;
    let file_gid = st.st_gid;
    let file_mode = st.st_mode;

    // POSIX access() selects exactly one permission class: owner if the
    // real uid matches, else group if the real gid matches, else other.
    // It must not OR classes together (otherwise "other" bits would widen
    // the owner's rights).
    let granted = if uid == 0 {
        // Root may read/write; execute still requires at least one x bit.
        let mut bits = R_OK | W_OK;
        if file_mode & 0o111 != 0 {
            bits |= X_OK;
        }
        bits
    } else if uid == file_uid {
        ((file_mode >> 6) & 0o7) << 0
    } else if gid == file_gid {
        ((file_mode >> 3) & 0o7) << 0
    } else {
        (file_mode & 0o7) << 0
    };
    let granted = (if granted & 0o4 != 0 { R_OK } else { 0 })
        | (if granted & 0o2 != 0 { W_OK } else { 0 })
        | (if granted & 0o1 != 0 { X_OK } else { 0 });

    // Check that ALL requested bits are granted
    if mode & !granted != 0 {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(())
}

/// Syscall handler for reading from a file.
pub fn sys_read(fd: u32, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    if buf_len == 0 {
        return Ok(0);
    }

    // Read directly into chunks to avoid large kernel allocations
    let mut kbuf = [0u8; 4096];
    let mut total_read = 0;

    while total_read < buf_len as usize {
        let to_read = core::cmp::min(kbuf.len(), buf_len as usize - total_read);
        let n = read(fd, &mut kbuf[..to_read])?;
        if n == 0 {
            break;
        }

        let chunk_addr = buf_ptr
            .checked_add(total_read as u64)
            .ok_or(SyscallError::Fault)?;
        let chunk_user = UserSliceWrite::new(chunk_addr, n)?;
        chunk_user.copy_from(&kbuf[..n]);

        total_read += n;
        if n < to_read {
            break;
        }
    }

    Ok(total_read as u64)
}

/// Syscall handler for writing to a file.
pub fn sys_write(fd: u32, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    if buf_len == 0 {
        return Ok(0);
    }

    // For stdout/stderr, fall back to direct console output only when no
    // FD entry exists (early boot).  Once the FD table is populated (or
    // after dup2 redirection) the normal VFS path is used.
    if fd == 1 || fd == 2 {
        let use_console = match current_task_clone() {
            Some(t) => !t.process.fd_table.lock().contains(fd),
            None => true,
        };
        if use_console {
            crate::silo::enforce_console_access()?;
            let len = core::cmp::min(buf_len as usize, 16 * 1024);
            let mut kbuf = [0u8; 4096];
            let mut total_written = 0;
            while total_written < len {
                let to_write = core::cmp::min(kbuf.len(), len - total_written);
                let chunk_addr = buf_ptr
                    .checked_add(total_written as u64)
                    .ok_or(SyscallError::Fault)?;
                let chunk = UserSliceRead::new(chunk_addr, to_write)?;
                let n = chunk.copy_to(&mut kbuf[..to_write]);
                if crate::arch::vga::is_available() {
                    if let Ok(s) = core::str::from_utf8(&kbuf[..n]) {
                        crate::serial_print!("{}", s);
                        crate::vga_print!("{}", s);
                    } else {
                        for &byte in &kbuf[..n] {
                            crate::serial_print!("{}", byte as char);
                        }
                    }
                } else {
                    for &byte in &kbuf[..n] {
                        crate::serial_print!("{}", byte as char);
                    }
                }
                total_written += n;
            }
            return Ok(total_written as u64);
        }
    }

    // Device frames must reach the scheme in one piece: copy the complete
    // user buffer and issue a single write instead of the 4 KiB chunk loop.
    if buf_len <= MAX_ATOMIC_DEVICE_WRITE {
        let chunk_file = current_task_clone().and_then(|task| {
            let file = task.process.fd_table.lock().get(fd).ok()?;
            let flags = file.flags();
            if flags.contains(FileFlags::DEVICE) && flags.contains(FileFlags::CHUNK_WRITE) {
                Some(file)
            } else {
                None
            }
        });
        if let Some(file) = chunk_file {
            let len = buf_len as usize;
            let user = UserSliceRead::new(buf_ptr, len)?;
            // Device frames can legitimately be large, but this is
            // still userspace-controlled: never let an unchecked
            // `vec![0; len]` abort the kernel on allocation failure.
            let mut kbuf = alloc::vec::Vec::new();
            kbuf.try_reserve_exact(len)
                .map_err(|_| SyscallError::OutOfMemory)?;
            kbuf.resize(len, 0);
            if user.copy_to(&mut kbuf) != len {
                return Err(SyscallError::Fault);
            }
            let n = file.write(&kbuf)?;
            return Ok(n as u64);
        }
    }

    let mut kbuf = [0u8; 4096];
    let mut total_written = 0;

    while total_written < buf_len as usize {
        let to_write = core::cmp::min(kbuf.len(), buf_len as usize - total_written);
        let chunk_addr = buf_ptr
            .checked_add(total_written as u64)
            .ok_or(SyscallError::Fault)?;
        let chunk_user = UserSliceRead::new(chunk_addr, to_write)?;
        chunk_user.copy_to(&mut kbuf[..to_write]);

        let n = write(fd, &kbuf[..to_write])?;
        total_written += n;
        if n < to_write {
            break;
        }
    }

    Ok(total_written as u64)
}

/// Syscall handler for closing a file.
pub fn sys_close(fd: u32) -> Result<u64, SyscallError> {
    close(fd)?;
    Ok(0)
}

/// Syscall handler for lseek.
pub fn sys_lseek(fd: u32, offset: i64, whence: u32) -> Result<u64, SyscallError> {
    lseek(fd, offset, whence)
}

/// Syscall handler for fstat.
pub fn sys_fstat(fd: u32, stat_ptr: u64) -> Result<u64, SyscallError> {
    let st = fstat(fd)?;
    let user = UserSliceWrite::new(stat_ptr, core::mem::size_of::<FileStat>())?;
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &st as *const FileStat as *const u8,
            core::mem::size_of::<FileStat>(),
        )
    };
    user.copy_from(bytes);
    Ok(0)
}

/// SYS_STAT (409): Get file status by path.
pub fn sys_stat(path_ptr: u64, path_len: u64, stat_ptr: u64) -> Result<u64, SyscallError> {
    let path = resolve_for_syscall(path_ptr, path_len, true, false, false)?;
    let st = stat_path(&path)?;
    let user_out = UserSliceWrite::new(stat_ptr, core::mem::size_of::<FileStat>())?;
    let out_bytes = unsafe {
        core::slice::from_raw_parts(
            &st as *const FileStat as *const u8,
            core::mem::size_of::<FileStat>(),
        )
    };
    user_out.copy_from(out_bytes);
    Ok(0)
}

/// Syscall handler for getdents.
///
/// Writes a packed array of `KernelDirent` entries into the user buffer.
/// Returns the number of bytes written.
pub fn sys_getdents(fd: u32, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    use strat9_abi::data::DirentHeader;

    let entries = getdents(fd)?;
    let mut offset: usize = 0;
    let buf_size = buf_len as usize;

    for entry in &entries {
        let name_bytes = entry.name.as_bytes();
        let name_len = core::cmp::min(name_bytes.len(), 255) as u16;
        let entry_size = DirentHeader::SIZE + name_len as usize + 1;

        let end = match offset.checked_add(entry_size) {
            Some(end) if end <= buf_size => end,
            _ => break,
        };

        let user = UserSliceWrite::new(
            buf_ptr
                .checked_add(offset as u64)
                .ok_or(SyscallError::Fault)?,
            entry_size,
        )?;
        let mut kbuf = [0u8; 268];
        kbuf[0..8].copy_from_slice(&entry.ino.to_le_bytes());
        kbuf[8] = entry.file_type;
        kbuf[9..11].copy_from_slice(&name_len.to_le_bytes());
        kbuf[11] = 0; // DirentHeader::_padding
        kbuf[12..12 + name_len as usize].copy_from_slice(&name_bytes[..name_len as usize]);
        kbuf[12 + name_len as usize] = 0;
        user.copy_from(&kbuf[..entry_size]);

        offset = end;
    }

    Ok(offset as u64)
}

/// Syscall handler for pipe.
pub fn sys_pipe(fds_ptr: u64) -> Result<u64, SyscallError> {
    let (read_fd, write_fd) = pipe()?;
    let user = UserSliceWrite::new(fds_ptr, 8)?; // 2 x u32
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&read_fd.to_le_bytes());
    buf[4..8].copy_from_slice(&write_fd.to_le_bytes());
    user.copy_from(&buf);
    Ok(0)
}

/// Syscall handler for dup.
pub fn sys_dup(old_fd: u32) -> Result<u64, SyscallError> {
    let new_fd = dup(old_fd)?;
    Ok(new_fd as u64)
}

/// Syscall handler for dup2.
pub fn sys_dup2(old_fd: u32, new_fd: u32) -> Result<u64, SyscallError> {
    let fd = dup2(old_fd, new_fd)?;
    Ok(fd as u64)
}

// ========== Path helpers ==============================

/// Read a NUL-terminated or length-bounded path from user space.
///
/// `path_ptr` and `path_len` come directly from syscall arguments.
/// If `path_len` is 0 the string is assumed to be NUL-terminated up to 4096 bytes.
pub(crate) fn read_user_path(
    path_ptr: u64,
    path_len: u64,
) -> Result<alloc::string::String, SyscallError> {
    const MAX_PATH: usize = 4096;
    let limit = if path_len == 0 {
        MAX_PATH
    } else if path_len as usize > MAX_PATH {
        return Err(SyscallError::InvalidArgument);
    } else {
        path_len as usize
    };

    // Copy page by page, stopping at the first NUL. Reading in page-sized
    // chunks (rather than one 4096-byte slice) means a short NUL-terminated
    // string at the end of a mapping no longer faults just because the bytes
    // after the NUL are unmapped.
    let mut bytes = alloc::vec::Vec::with_capacity(limit.min(64));
    let mut tmp = [0u8; MAX_PATH];
    let mut off = 0usize;
    while off < limit {
        let addr = path_ptr
            .checked_add(off as u64)
            .ok_or(SyscallError::Fault)?;
        let page_remaining = 4096 - (addr % 4096) as usize;
        let chunk = core::cmp::min(page_remaining, limit - off);
        let user = UserSliceRead::new(addr, chunk)?;
        let n = user.copy_to(&mut tmp[..chunk]);
        if n == 0 {
            break;
        }
        if let Some(pos) = tmp[..n].iter().position(|&b| b == 0) {
            bytes.extend_from_slice(&tmp[..pos]);
            break;
        }
        bytes.extend_from_slice(&tmp[..n]);
        off += n;
    }

    if bytes.is_empty() {
        return Err(SyscallError::InvalidArgument);
    }
    core::str::from_utf8(&bytes)
        .map(alloc::string::String::from)
        .map_err(|_| SyscallError::InvalidArgument)
}

/// Resolve a userspace path to an absolute path and enforce silo policy.
///
/// Combines: read_user_path => resolve against CWD => silo enforce.
/// Used by most syscall handlers to avoid duplicating this 4-line pattern.
fn resolve_for_syscall(
    path_ptr: u64,
    path_len: u64,
    want_read: bool,
    want_write: bool,
    want_execute: bool,
) -> Result<alloc::string::String, SyscallError> {
    const MAX_PATH_LEN: usize = 4096;
    if path_len == 0 || path_len as usize > MAX_PATH_LEN {
        return Err(SyscallError::InvalidArgument);
    }
    let raw = read_user_path(path_ptr, path_len)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    let (_, host) = resolve_visible_and_host(&raw, &cwd, want_write)?;
    crate::silo::enforce_path_for_current_task(&host, want_read, want_write, want_execute)?;
    Ok(host)
}

/// Resolve `path` relative to the current working directory when it is not
/// absolute. Returns the normalized absolute path.
fn resolve_path(path: &str, cwd: &str) -> alloc::string::String {
    let raw = if path.starts_with('/') {
        alloc::string::String::from(path)
    } else if cwd.ends_with('/') {
        alloc::format!("{}{}", cwd, path)
    } else {
        alloc::format!("{}/{}", cwd, path)
    };
    normalize_path(&raw)
}

/// Collapse `.`, `..` and duplicate `/` in an absolute path.
fn normalize_path(path: &str) -> alloc::string::String {
    let mut parts: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = alloc::string::String::with_capacity(path.len());
    if parts.is_empty() {
        out.push('/');
    } else {
        for p in &parts {
            out.push('/');
            out.push_str(p);
        }
    }
    out
}

// ========== New VFS syscall handlers ================================================================================================================================================================

/// SYS_CHDIR (440): Change current working directory.
pub fn sys_chdir(path_ptr: u64, path_len: u64) -> Result<u64, SyscallError> {
    let raw = read_user_path(path_ptr, path_len)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    let (visible, host) = resolve_visible_and_host(&raw, &cwd, false)?;
    crate::silo::enforce_path_for_current_task(&host, true, false, false)?;

    let (scheme, rel) = mount::resolve(&host)?;
    let res = scheme.open(&rel, OpenFlags::READ | OpenFlags::DIRECTORY)?;
    if !res.flags.contains(FileFlags::DIRECTORY) {
        let _ = scheme.close(res.file_id);
        return Err(SyscallError::NotADirectory);
    }
    let _ = scheme.close(res.file_id);

    *task.process.cwd.lock() = visible;
    Ok(0)
}

/// SYS_FCHDIR (441): Change cwd using an open file descriptor.
pub fn sys_fchdir(fd: u32) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let (is_dir, path) = {
        let file = task.process.fd_table.lock().get(fd)?;
        (
            file.flags().contains(FileFlags::DIRECTORY),
            alloc::string::String::from(file.path()),
        )
    };
    if !is_dir {
        return Err(SyscallError::NotADirectory);
    }
    *task.process.cwd.lock() = visible_path_from_host(&path);
    Ok(0)
}

/// SYS_GETCWD (442): Write the current working directory into a user buffer.
pub fn sys_getcwd(buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    if buf_len == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let cwd = task.process.cwd.lock().clone();
    let bytes = cwd.as_bytes();
    let needed = bytes.len() + 1;
    if needed > buf_len as usize {
        return Err(SyscallError::Range);
    }
    let out = UserSliceWrite::new(buf_ptr, needed)?;
    let mut tmp = alloc::vec![0u8; needed];
    tmp[..bytes.len()].copy_from_slice(bytes);
    tmp[bytes.len()] = 0;
    out.copy_from(&tmp);
    Ok(needed as u64)
}

/// SYS_IOCTL (443): I/O control : stub.
///
/// Returns ENOTTY for all file descriptors that are not character devices.
/// Terminal / PTY support will be added when a TTY driver is implemented.
pub fn sys_ioctl(_fd: u32, _request: u64, _arg: u64) -> Result<u64, SyscallError> {
    Err(SyscallError::NotATty)
}

/// SYS_UMASK (444): Set file creation mask; return the old mask.
pub fn sys_umask(mask: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let old = task
        .process
        .umask
        .swap(mask as u32 & 0o777, core::sync::atomic::Ordering::Relaxed);
    Ok(old as u64)
}

/// SYS_UNLINK (445): Remove a file.
pub fn sys_unlink(path_ptr: u64, path_len: u64) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;
    let st = stat_path(&abs)?;
    if st.st_mode & 0o170000 == 0o040000 {
        return Err(SyscallError::IsADirectory);
    }
    unlink(&abs)?;
    Ok(0)
}

/// SYS_RMDIR (446): Remove an empty directory.
pub fn sys_rmdir(path_ptr: u64, path_len: u64) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;
    let st = stat_path(&abs)?;
    if st.st_mode & 0o170000 != 0o040000 {
        return Err(SyscallError::InvalidArgument);
    }
    unlink(&abs)?;
    Ok(0)
}

/// SYS_MKDIR (447): Create a directory.
pub fn sys_mkdir(path_ptr: u64, path_len: u64, mode: u64) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let umask = task
        .process
        .umask
        .load(core::sync::atomic::Ordering::Relaxed);
    let effective_mode = (mode as u32) & !umask;
    mkdir(&abs, effective_mode)?;
    Ok(0)
}

/// SYS_RENAME (448): Rename a file or directory.
pub fn sys_rename(
    old_ptr: u64,
    old_len: u64,
    new_ptr: u64,
    new_len: u64,
) -> Result<u64, SyscallError> {
    let old_abs = resolve_for_syscall(old_ptr, old_len, true, true, false)?;
    let new_abs = resolve_for_syscall(new_ptr, new_len, false, true, false)?;
    rename(&old_abs, &new_abs)?;
    Ok(0)
}

/// SYS_LINK (449): Create a hard link.
pub fn sys_link(
    old_ptr: u64,
    old_len: u64,
    new_ptr: u64,
    new_len: u64,
) -> Result<u64, SyscallError> {
    let old_abs = resolve_for_syscall(old_ptr, old_len, true, false, false)?;
    let new_abs = resolve_for_syscall(new_ptr, new_len, false, true, false)?;
    link(&old_abs, &new_abs)?;
    Ok(0)
}

/// SYS_SYMLINK (450): Create a symbolic link.
pub fn sys_symlink(
    target_ptr: u64,
    target_len: u64,
    linkpath_ptr: u64,
    linkpath_len: u64,
) -> Result<u64, SyscallError> {
    let target = read_user_path(target_ptr, target_len)?;
    let link_abs = resolve_for_syscall(linkpath_ptr, linkpath_len, false, true, false)?;
    symlink(&target, &link_abs)?;
    Ok(0)
}

/// SYS_READLINK (451): Read a symbolic link.
pub fn sys_readlink(
    path_ptr: u64,
    path_len: u64,
    buf_ptr: u64,
    buf_len: u64,
) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, true, false, false)?;
    let target = readlink(&abs)?;
    let bytes = target.as_bytes();
    let n = bytes.len().min(buf_len as usize);
    let user = UserSliceWrite::new(buf_ptr, n)?;
    user.copy_from(&bytes[..n]);
    Ok(n as u64)
}

/// SYS_CHMOD (452): Change file mode bits.
pub fn sys_chmod(path_ptr: u64, path_len: u64, mode: u64) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;
    chmod(&abs, mode as u32)?;
    Ok(0)
}

/// Set access/modification times of a path. See [`Scheme::utimens`].
pub fn utimens(
    path: &str,
    atime: scheme::TimeSpec,
    mtime: scheme::TimeSpec,
) -> Result<(), SyscallError> {
    let (scheme, relative_path) = mount::resolve(path)?;
    scheme.utimens(&relative_path, atime, mtime)
}

/// SYS_UTIMENSAT (469): Set file access and modification times by path.
///
/// `times_ptr` points to `[TimeSpec; 2]` (atime, mtime); `0` means "both now".
pub fn sys_utimensat(
    path_ptr: u64,
    path_len: u64,
    times_ptr: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    use scheme::{UTIME_NOW, UTIME_OMIT};
    if flags != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;

    let now = |ns: u32| scheme::TimeSpec {
        tv_sec: 0,
        tv_nsec: ns as i64,
    };
    let (atime, mtime) = if times_ptr == 0 {
        (now(UTIME_NOW), now(UTIME_NOW))
    } else {
        let sz = core::mem::size_of::<scheme::TimeSpec>();
        let a = UserSliceRead::new(times_ptr, sz)?
            .read_val::<scheme::TimeSpec>()
            .map_err(|_| SyscallError::Fault)?;
        let m = UserSliceRead::new(
            times_ptr
                .checked_add(sz as u64)
                .ok_or(SyscallError::Fault)?,
            sz,
        )?
        .read_val::<scheme::TimeSpec>()
        .map_err(|_| SyscallError::Fault)?;
        for t in [&a, &m] {
            let special = t.tv_nsec == UTIME_NOW as i64 || t.tv_nsec == UTIME_OMIT as i64;
            if !special && !(0..1_000_000_000).contains(&t.tv_nsec) {
                return Err(SyscallError::InvalidArgument);
            }
        }
        (a, m)
    };
    utimens(&abs, atime, mtime)?;
    Ok(0)
}

/// SYS_TRUNCATE (454): Truncate file to given length.
pub fn sys_truncate(path_ptr: u64, path_len: u64, length: u64) -> Result<u64, SyscallError> {
    let abs = resolve_for_syscall(path_ptr, path_len, false, true, false)?;
    truncate(&abs, length)?;
    Ok(0)
}

/// SYS_FCHMOD (453): Change file mode bits on open fd.
pub fn sys_fchmod(fd: u32, mode: u64) -> Result<u64, SyscallError> {
    fchmod(fd, mode as u32)?;
    Ok(0)
}

/// SYS_FTRUNCATE (455): Truncate open fd to given length.
pub fn sys_ftruncate(fd: u32, length: u64) -> Result<u64, SyscallError> {
    ftruncate(fd, length)?;
    Ok(0)
}

/// SYS_PREAD (456): Read at offset without changing fd position.
pub fn sys_pread(fd: u32, buf_ptr: u64, buf_len: u64, offset: u64) -> Result<u64, SyscallError> {
    if buf_len == 0 {
        return Ok(0);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    let mut kbuf = [0u8; 4096];
    let mut total = 0usize;
    let mut off = offset;
    while total < buf_len as usize {
        let to_read = core::cmp::min(kbuf.len(), buf_len as usize - total);
        let n = file.pread(off, &mut kbuf[..to_read])?;
        if n == 0 {
            break;
        }
        let user = UserSliceWrite::new(
            buf_ptr
                .checked_add(total as u64)
                .ok_or(SyscallError::Fault)?,
            n,
        )?;
        user.copy_from(&kbuf[..n]);
        total += n;
        match off.checked_add(n as u64) {
            Some(next) => off = next,
            None => break,
        }
        if n < to_read {
            break;
        }
    }
    Ok(total as u64)
}

/// SYS_PWRITE (457): Write at offset without changing fd position.
pub fn sys_pwrite(fd: u32, buf_ptr: u64, buf_len: u64, offset: u64) -> Result<u64, SyscallError> {
    if buf_len == 0 {
        return Ok(0);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    let mut kbuf = [0u8; 4096];
    let mut total = 0usize;
    let mut off = offset;
    while total < buf_len as usize {
        let to_write = core::cmp::min(kbuf.len(), buf_len as usize - total);
        let user = UserSliceRead::new(
            buf_ptr
                .checked_add(total as u64)
                .ok_or(SyscallError::Fault)?,
            to_write,
        )?;
        user.copy_to(&mut kbuf[..to_write]);
        let n = file.pwrite(off, &kbuf[..to_write])?;
        total += n;
        match off.checked_add(n as u64) {
            Some(next) => off = next,
            None => break,
        }
        if n < to_write {
            break;
        }
    }
    Ok(total as u64)
}

/// SYS_FSYNC (458): Synchronize file in-core state with storage.
pub fn sys_fsync(fd: u32) -> Result<u64, SyscallError> {
    fsync(fd)?;
    Ok(0)
}

/// SYS_FDATASYNC (459): Synchronize file data (not metadata) with storage.
pub fn sys_fdatasync(fd: u32) -> Result<u64, SyscallError> {
    fsync(fd)?;
    Ok(0)
}

// ============================================================================
// Global PipeScheme singleton
// ============================================================================

static PIPE_SCHEME: SpinLock<Option<Arc<PipeScheme>>> = SpinLock::new(None);

/// Returns pipe scheme.
fn get_pipe_scheme() -> Arc<PipeScheme> {
    let mut guard = PIPE_SCHEME.lock();
    if let Some(ref scheme) = *guard {
        return scheme.clone();
    }
    let scheme = Arc::new(PipeScheme::new());
    *guard = Some(scheme.clone());
    scheme
}

/// Performs the build pci inventory text operation.
fn build_pci_inventory_text() -> String {
    #[cfg(target_arch = "x86_64")]
    {
        let devices = crate::hardware::pci_client::all_devices();
        let mut out = String::new();
        out.push_str("bus dev fn vendor device class subclass prog_if irq\n");
        for dev in devices.iter() {
            let _ = writeln!(
                out,
                "{:02x} {:02x} {} {:04x} {:04x} {:02x} {:02x} {:02x} {}",
                dev.address.bus,
                dev.address.device,
                dev.address.function,
                dev.vendor_id,
                dev.device_id,
                dev.class_code,
                dev.subclass,
                dev.prog_if,
                dev.interrupt_line
            );
        }
        return out;
    }

    #[cfg(not(target_arch = "x86_64"))]
    {
        String::from("unsupported-arch\n")
    }
}

// ============================================================================
// Initialization
// ============================================================================

/// Initialize the VFS with default mounts.
pub fn init() {
    log::info!("[VFS] Initializing virtual file system");

    //  Root filesystem (RamFS on "/") ========================================================================================================================
    // Must be mounted before any other scheme so that longest-prefix resolution
    // falls back to "/" for paths not covered by a more specific mount point.
    let rootfs = alloc::sync::Arc::new(RamfsScheme::new());
    if let Err(e) = mount::mount("/", rootfs.clone(), None) {
        log::error!("[VFS] Failed to mount /: {:?}", e);
    } else {
        // Populate the standard POSIX directory skeleton.
        for dir in &[
            "bin", "sbin", "etc", "tmp", "usr", "lib", "lib64", "home", "root", "run", "var",
            "mnt", "opt", "srv", "dev", "proc", "sys",
        ] {
            if *dir == "tmp" {
                // Sticky, world-writable, as on every Unix: /tmp is shared.
                rootfs.ensure_dir_mode(dir, 0o1777);
            } else {
                rootfs.ensure_dir(dir);
            }
        }
        // Nested standard directories
        rootfs.ensure_dir("usr/bin");
        rootfs.ensure_dir("usr/sbin");
        rootfs.ensure_dir("usr/lib");
        rootfs.ensure_dir("var/log");
        rootfs.ensure_dir_mode("var/tmp", 0o1777);
        rootfs.ensure_dir("run/lock");
        log::info!("[VFS] Mounted / (ramfs) with standard directory tree");
    }

    // Initialize scheme router
    if let Err(e) = scheme_router::init_builtin_schemes() {
        log::error!("[VFS] Failed to init builtin schemes: {:?}", e);
    }

    // Create and mount kernel scheme for /sys
    let kernel_scheme = KernelScheme::new();

    // Register some basic kernel files
    static VERSION: &[u8] = b"Strat9-OS v0.1.0 (Le_Socle)\n";
    kernel_scheme.register("version", VERSION.as_ptr(), VERSION.len());

    static CMDLINE: &[u8] = b"quiet loglevel=debug\n";
    kernel_scheme.register("cmdline", CMDLINE.as_ptr(), CMDLINE.len());

    let pci_inventory = build_pci_inventory_text().into_bytes().into_boxed_slice();
    let pci_inventory = Box::leak(pci_inventory);
    kernel_scheme.register("pci/inventory", pci_inventory.as_ptr(), pci_inventory.len());

    let pci_count = pci_inventory
        .split(|b| *b == b'\n')
        .skip(1)
        .filter(|line| !line.is_empty())
        .count();
    let mut pci_count_str = String::new();
    let _ = writeln!(pci_count_str, "{}", pci_count);
    let pci_count = Box::leak(pci_count_str.into_bytes().into_boxed_slice());
    kernel_scheme.register("pci/count", pci_count.as_ptr(), pci_count.len());

    // /sys/cpu/* : CPU information scheme (Plan9-style)
    #[cfg(target_arch = "x86_64")]
    {
        let host = crate::arch::cpuid::host();
        // VFS initializes before SMP/percpu registration is complete.
        // Expose at least 1 CPU (BSP) instead of showing 0.
        let cpu_count = crate::arch::percpu::online_count().max(1);

        let count_s = Box::leak(
            alloc::format!("{}\n", cpu_count)
                .into_bytes()
                .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/count", count_s.as_ptr(), count_s.len());

        let vendor_s = Box::leak(
            alloc::format!("{}\n", host.vendor_string())
                .into_bytes()
                .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/vendor", vendor_s.as_ptr(), vendor_s.len());

        let model_s = Box::leak(
            alloc::format!("{}\n", host.model_name_str())
                .into_bytes()
                .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/model", model_s.as_ptr(), model_s.len());

        let features_s = Box::leak(
            alloc::format!(
                "{}\n",
                crate::arch::cpuid::features_to_flags_string(host.features)
            )
            .into_bytes()
            .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/features", features_s.as_ptr(), features_s.len());

        let xcr0_s = Box::leak(
            alloc::format!("{:#x}\n", host.supported_xcr0)
                .into_bytes()
                .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/xcr0", xcr0_s.as_ptr(), xcr0_s.len());

        let xsave_s = Box::leak(
            alloc::format!("{}\n", host.xsave_size_current)
                .into_bytes()
                .into_boxed_slice(),
        );
        kernel_scheme.register("cpu/xsave_size", xsave_s.as_ptr(), xsave_s.len());
    }

    #[cfg(target_arch = "riscv64")]
    {
        let cpu_count = crate::arch::percpu::get_cpu_count().max(1);
        let register_cpu_value = |path: &str, value: &str| {
            let bytes = Box::leak(
                alloc::format!("{}\n", value)
                    .into_bytes()
                    .into_boxed_slice(),
            );
            kernel_scheme.register(path, bytes.as_ptr(), bytes.len());
        };

        register_cpu_value("cpu/count", &alloc::format!("{}", cpu_count));
        register_cpu_value("cpu/vendor", "not discovered");
        register_cpu_value("cpu/model", "not discovered");
        register_cpu_value("cpu/features", "not discovered (DTB support pending)");
        register_cpu_value("cpu/xcr0", "not applicable");
        register_cpu_value("cpu/xsave_size", "not applicable");
    }

    let kernel_scheme = Arc::new(kernel_scheme);

    // Mount /sys
    if let Err(e) = mount::mount("/sys", kernel_scheme.clone(), None) {
        log::error!("[VFS] Failed to mount /sys: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /sys (kernel scheme)");
    }

    // Register and mount procfs
    let proc_scheme = Arc::new(ProcScheme::new());
    if let Err(e) = register_scheme("proc", proc_scheme.clone()) {
        log::error!("[VFS] Failed to register proc scheme: {:?}", e);
    } else {
        log::info!("[VFS] Registered proc scheme");
    }

    if let Err(e) = mount::mount("/proc", proc_scheme, None) {
        log::error!("[VFS] Failed to mount /proc: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /proc (procfs)");
    }

    // Mount /thread : Plan 9 style thread control files (ThreadsScheme)
    let threads = Arc::new(threads_scheme::ThreadsScheme::new());
    if let Err(e) = mount::mount("/thread", threads, None) {
        log::error!("[VFS] Failed to mount /thread: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /thread (threads scheme)");
    }

    let ipc_scheme = Arc::new(ipcfs::IpcControlScheme::new());
    if let Err(e) = mount::mount("/ipc", ipc_scheme, None) {
        log::error!("[VFS] Failed to mount /ipc: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /ipc (kernel ipc control scheme)");
    }

    // Mount /dev : raw block-device scheme backed by AHCI.
    // The scheme is registered regardless of whether a disk is present:
    // device files appear dynamically when the hardware is available.
    let dev_scheme = Arc::new(BlkDevScheme::new());
    if let Err(e) = mount::mount("/dev", dev_scheme, None) {
        log::error!("[VFS] Failed to mount /dev: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /dev (block-device scheme)");
    }

    // Display scheme (/dev/vasistas) : registered by the framebuffer init, but
    // mount it here as a safety net (ordering between FB and VFS init is not
    // guaranteed, and a duplicate mount is harmless).
    //
    // Two outcomes are expected and silent:
    //   - AlreadyExists : framebuffer init already mounted it;
    //   - BadHandle     : the "vasistas" scheme is not registered yet, which is
    //                     the normal case here : framebuffer init runs later and
    //                     performs the authoritative register + mount.
    // Anything else is a real failure worth a warning.
    match mount_scheme("vasistas", "/dev/vasistas") {
        Ok(()) => log::info!("[VFS] Mounted /dev/vasistas (vasistas scheme)"),
        Err(SyscallError::AlreadyExists) | Err(SyscallError::BadHandle) => {}
        Err(e) => log::warn!("[VFS] /dev/vasistas not mounted: {:?}", e),
    }

    // Console scheme (/dev/console) : backs stdin/stdout/stderr for ELF processes
    let console = console_scheme::init_console_scheme();
    if let Err(e) = mount::mount("/dev/console", console, None) {
        log::error!("[VFS] Failed to mount /dev/console: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /dev/console (serial + keyboard)");
    }

    // PTY scheme (/dev/pts) : pseudo-terminals for interactive programs
    pty_scheme::init_pty_scheme();
    log::info!("[VFS] Mounted /dev/pts (PTY scheme)");

    // Input scheme (/dev/input) : raw keyboard and mouse events for userspace Input Server
    let input_scheme = Arc::new(input_scheme::InputScheme::new());
    if let Err(e) = mount::mount("/dev/input", input_scheme, None) {
        log::error!("[VFS] Failed to mount /dev/input: {:?}", e);
    } else {
        log::info!("[VFS] Mounted /dev/input (raw keyboard + mouse events)");
    }

    // Bluetooth HCI scheme (`/dev/bt`). The USB probe may already have
    // registered it before `/dev` existed, so this call is idempotent and
    // retries the mount.
    bt_scheme::init_bt_scheme();

    // Kernel boot log ring (`/dev/log`). The serial hook fills the ring from
    // the first formatted log record, so a late daemon can replay boot output.
    if let Err(e) = log_scheme::init_log_scheme() {
        log::warn!("[VFS] /dev/log not mounted: {:?}", e);
    }

    // s9vm diagnostic view (`/dev/vmm`), read-only: mirrors the engine state
    // for userland tools without exposing any control operation.
    #[cfg(target_arch = "x86_64")]
    if let Err(e) = vmm_scheme::init_vmm_scheme() {
        log::warn!("[VFS] /dev/vmm not mounted: {:?}", e);
    }

    // s9vm guest network relay (`/dev/vmm-net`): one directory per world with
    // `<id>/{tx,rx,info}`; frame boundaries are preserved in both directions.
    // `/net` is the host network namespace (userspace strate) and is left
    // untouched.
    #[cfg(target_arch = "x86_64")]
    if let Err(e) = vmm_net_scheme::init_vmm_net_scheme() {
        log::warn!("[VFS] /dev/vmm-net not mounted: {:?}", e);
    }

    log::info!("[VFS] VFS ready");
}
