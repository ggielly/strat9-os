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

//! VFS management commands
mod cat;
mod cd;
mod cp;
mod df;
mod ls;
mod mkdir;
mod mount;
mod mv;
mod rm;
mod scheme;
mod stat;
mod touch;
mod umount;
mod write;

use crate::{
    shell::ShellError,
    shell_println,
    vfs::{self, scheme::DT_DIR, OpenFlags},
};
use alloc::{string::String, vec::Vec};
use spin::Lazy;

pub use cat::cmd_cat;
pub use cd::cmd_cd;
pub use cp::cmd_cp;
pub use df::cmd_df;
pub use ls::cmd_ls;
pub use mkdir::cmd_mkdir;
pub use mount::cmd_mount;
pub use mv::cmd_mv;
pub use rm::cmd_rm;
pub use scheme::cmd_scheme;
pub use stat::cmd_stat;
pub use touch::cmd_touch;
pub use umount::cmd_umount;
pub use write::cmd_write;

// ========== Shell CWD ==============================

/// Current working directory for the chevron shell.
///
/// Stored as a global because `CommandRegistry` uses plain function pointers
/// (no `&mut self`) so state cannot be threaded through call arguments.
static SHELL_CWD: Lazy<crate::sync::SpinLock<String>> =
    Lazy::new(|| crate::sync::SpinLock::new(String::from("/")));

/// Read the current working directory.
pub fn get_cwd() -> String {
    SHELL_CWD.lock().clone()
}

/// Sets cwd.
fn set_cwd(path: String) {
    *SHELL_CWD.lock() = path;
}

/// Collapse `..`, `.` and redundant `/` in an absolute path.
fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return String::from("/");
    }
    let mut result = String::from("/");
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            result.push('/');
        }
        result.push_str(part);
    }
    result
}

/// Resolve `path` relative to the shell CWD.
///
/// - Empty or `""` => current directory.
/// - Starts with `/` => treated as absolute (normalized).
/// - Otherwise => joined with CWD and normalized.
pub fn resolve_shell_path(path: &str) -> String {
    if path.is_empty() {
        return get_cwd();
    }
    if path.starts_with('/') {
        return normalize_path(path);
    }
    let cwd = get_cwd();
    let combined = if cwd.ends_with('/') {
        alloc::format!("{}{}", cwd, path)
    } else {
        alloc::format!("{}/{}", cwd, path)
    };
    normalize_path(&combined)
}

// ========== cd ============================================================

/// Change the shell working directory.
pub(super) fn cmd_cd_impl(args: &[String]) -> Result<(), ShellError> {
    let target = if args.is_empty() {
        String::from("/")
    } else {
        resolve_shell_path(&args[0])
    };

    // Verify the path exists and is a directory.
    match vfs::open(&target, OpenFlags::READ | OpenFlags::DIRECTORY) {
        Ok(fd) => {
            let _ = vfs::close(fd);
            set_cwd(target);
        }
        Err(e) => {
            let arg = args.first().map(|s| s.as_str()).unwrap_or("/");
            shell_println!("cd: {}: {:?}", arg, e);
        }
    }
    Ok(())
}

// ========== ls ============================================================

/// List directory contents or mount points.
pub(super) fn cmd_ls_impl(args: &[String]) -> Result<(), ShellError> {
    let long = args.iter().any(|a| a == "-l");
    let path = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|a| resolve_shell_path(a))
        .unwrap_or_else(|| resolve_shell_path(""));

    // Root special-case: show mount points (until overlays are implemented).
    if path == "/" && !long {
        shell_println!("Mount points:");
        for m in vfs::list_mounts() {
            shell_println!("  {}", m);
        }
        return Ok(());
    }

    match vfs::open(&path, OpenFlags::READ | OpenFlags::DIRECTORY) {
        Ok(fd) => {
            match vfs::getdents(fd) {
                Ok(entries) => {
                    if entries.is_empty() {
                        shell_println!("(empty)");
                    } else if long {
                        for e in &entries {
                            let full_path = if path.ends_with('/') {
                                alloc::format!("{}{}", path, e.name)
                            } else {
                                alloc::format!("{}/{}", path, e.name)
                            };
                            let suffix = if e.file_type == DT_DIR { "/" } else { "" };
                            match vfs::stat_path(&full_path) {
                                Ok(st) => {
                                    let mode_str = format_mode(st.st_mode);
                                    shell_println!(
                                        "{} {:>3} {:>4} {:>4} {:>8} {} {}{}",
                                        mode_str,
                                        st.st_nlink,
                                        st.st_uid,
                                        st.st_gid,
                                        st.st_size,
                                        format_mtime(st.st_mtime),
                                        e.name,
                                        suffix
                                    );
                                }
                                Err(_) => {
                                    let type_char = if e.file_type == DT_DIR { 'd' } else { '-' };
                                    shell_println!("  {}{}", type_char, e.name);
                                }
                            }
                        }
                    } else {
                        for e in &entries {
                            let type_char = if e.file_type == DT_DIR { 'd' } else { '-' };
                            shell_println!("  {}{}", type_char, e.name);
                        }
                    }
                }
                Err(_) => {
                    let mut buf = [0u8; 4096];
                    match vfs::read(fd, &mut buf) {
                        Ok(n) if n > 0 => {
                            let s = core::str::from_utf8(&buf[..n]).unwrap_or("(binary)");
                            shell_println!("{}", s.trim_end());
                        }
                        _ => shell_println!("(empty)"),
                    }
                }
            }
            let _ = vfs::close(fd);
        }
        Err(e) => shell_println!("ls: {}: {:?}", path, e),
    }

    Ok(())
}

/// Format st_mode into a 10-char permission string like `drwxr-xr-x`.
fn format_mode(mode: u32) -> alloc::string::String {
    let ft = mode & 0o170000;
    let type_char = match ft {
        0o040000 => 'd',
        0o120000 => 'l',
        0o060000 => 'b',
        0o020000 => 'c',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let perms = mode & 0o7777;
    let mut buf = [0u8; 10];
    buf[0] = type_char as u8;
    // Owner
    buf[1] = if perms & 0o400 != 0 { b'r' } else { b'-' };
    buf[2] = if perms & 0o200 != 0 { b'w' } else { b'-' };
    buf[3] = if perms & 0o100 != 0 {
        if perms & 0o4000 != 0 {
            b's'
        } else {
            b'x'
        }
    } else {
        if perms & 0o4000 != 0 {
            b'S'
        } else {
            b'-'
        }
    };
    // Group
    buf[4] = if perms & 0o40 != 0 { b'r' } else { b'-' };
    buf[5] = if perms & 0o20 != 0 { b'w' } else { b'-' };
    buf[6] = if perms & 0o10 != 0 {
        if perms & 0o2000 != 0 {
            b's'
        } else {
            b'x'
        }
    } else {
        if perms & 0o2000 != 0 {
            b'S'
        } else {
            b'-'
        }
    };
    // Other
    buf[7] = if perms & 0o4 != 0 { b'r' } else { b'-' };
    buf[8] = if perms & 0o2 != 0 { b'w' } else { b'-' };
    buf[9] = if perms & 0o1 != 0 {
        if perms & 0o1000 != 0 {
            b't'
        } else {
            b'x'
        }
    } else {
        if perms & 0o1000 != 0 {
            b'T'
        } else {
            b'-'
        }
    };
    core::str::from_utf8(&buf)
        .map(alloc::string::String::from)
        .unwrap_or_else(|_| alloc::string::String::from("----------"))
}

/// Format mtime (seconds since epoch) into `Mon DD HH:MM`.
fn format_mtime(mtime: strat9_abi::data::TimeSpec) -> alloc::string::String {
    let secs = if mtime.tv_sec < 0 {
        0
    } else {
        mtime.tv_sec as u64
    };
    crate::shell::output::format_epoch_time(secs)
}

// ========== cat ==================================================

/// Display file contents.
/// Display file contents or piped input.
///
/// When invoked without arguments and pipe input is available,
/// prints the piped data. Otherwise reads from the specified path.
pub(super) fn cmd_cat_impl(args: &[String]) -> Result<(), ShellError> {
    if let Some(piped) = crate::shell::output::take_pipe_input() {
        if args.is_empty() {
            let s = String::from_utf8_lossy(&piped);
            crate::shell_print!("{}", s);
            if !s.ends_with('\n') {
                shell_println!();
            }
            return Ok(());
        }
    }

    if args.is_empty() {
        shell_println!("Usage: cat <path>");
        return Ok(());
    }

    let path = resolve_shell_path(&args[0]);
    match vfs::open(&path, OpenFlags::READ) {
        Ok(fd) => {
            let mut buf = [0u8; 1024];
            loop {
                match vfs::read(fd, &mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let n = n.min(buf.len());
                        let s = core::str::from_utf8(&buf[..n]).unwrap_or("(non-UTF8 data)");
                        crate::shell_print!("{}", s);
                    }
                    Err(e) => {
                        shell_println!("\nError reading file: {:?}", e);
                        break;
                    }
                }
            }
            shell_println!("");
            let _ = vfs::close(fd);
        }
        Err(e) => shell_println!("cat: {}: {:?}", path, e),
    }
    Ok(())
}

// ========== scheme ========================================

/// List registered schemes.
pub(super) fn cmd_scheme_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() || args[0] != "ls" {
        shell_println!("Usage: scheme ls");
        return Ok(());
    }

    shell_println!("Registered schemes:");
    shell_println!("{:<14} {}", "Name", "Type");
    shell_println!("======================================================");
    for scheme in vfs::list_schemes() {
        shell_println!("  {:<12} Kernel/IPC", scheme);
    }
    shell_println!("");
    Ok(())
}

/// Performs the cmd mount operation.
pub(super) fn cmd_mount_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() || args[0] == "ls" {
        shell_println!("Mount points:");
        for m in vfs::list_mounts() {
            shell_println!("  {}", m);
        }
        shell_println!("");
        shell_println!("Usage: mount <source> <target>");
        return Ok(());
    }
    if args.len() != 2 {
        shell_println!("Usage: mount <source> <target>");
        return Ok(());
    }

    let source = resolve_shell_path(&args[0]);
    let target = resolve_shell_path(&args[1]);

    let (scheme, rel) = match vfs::resolve(&source) {
        Ok(v) => v,
        Err(e) => {
            shell_println!("mount: source {} unavailable: {:?}", source, e);
            return Ok(());
        }
    };
    if !rel.is_empty() {
        shell_println!("mount: source must be a mount root: {}", source);
        return Ok(());
    }

    match vfs::mount(&target, scheme, None) {
        Ok(()) => shell_println!("mount: {} mounted on {}", source, target),
        Err(e) => shell_println!("mount: {} -> {} failed: {:?}", source, target, e),
    }
    Ok(())
}

/// Performs the cmd umount operation.
pub(super) fn cmd_umount_impl(args: &[String]) -> Result<(), ShellError> {
    if args.len() != 1 {
        shell_println!("Usage: umount <target>");
        return Ok(());
    }

    let target = resolve_shell_path(&args[0]);
    match vfs::unmount(&target) {
        Ok(()) => shell_println!("umount: {}", target),
        Err(e) => shell_println!("umount: {}: {:?}", target, e),
    }
    Ok(())
}

// ========== mkdir ==================================================

/// Create a new directory.
pub(super) fn cmd_mkdir_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: mkdir <path>");
        return Ok(());
    }
    let path = resolve_shell_path(&args[0]);
    match vfs::mkdir(&path, 0o755) {
        Ok(()) => shell_println!("mkdir: {}", path),
        Err(e) => shell_println!("mkdir: {}: {:?}", path, e),
    }
    Ok(())
}

// ========== touch ==================================================

/// Create a new empty file.
pub(super) fn cmd_touch_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: touch <path>");
        return Ok(());
    }
    let path = resolve_shell_path(&args[0]);
    match vfs::create_file(&path, 0o644) {
        Ok(()) => shell_println!("touch: {}", path),
        Err(e) => shell_println!("touch: {}: {:?}", path, e),
    }
    Ok(())
}

// ========== rm ============================================================

/// Remove a file or directory.
pub(super) fn cmd_rm_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: rm <path>");
        return Ok(());
    }
    let path = resolve_shell_path(&args[0]);
    match vfs::unlink(&path) {
        Ok(()) => shell_println!("rm: {}", path),
        Err(e) => shell_println!("rm: {}: {:?}", path, e),
    }
    Ok(())
}

// ========== write ==================================================

pub(super) fn cmd_write_impl(args: &[String]) -> Result<(), ShellError> {
    if args.len() < 2 {
        shell_println!("Usage: write <path> <text...>");
        return Ok(());
    }
    let path = resolve_shell_path(&args[0]);
    let text = args[1..].join(" ");

    let fd = match vfs::open(
        &path,
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            shell_println!("write: {}: {:?}", path, e);
            return Err(ShellError::ExecutionFailed);
        }
    };
    let mut written = 0usize;
    let bytes = text.as_bytes();
    let mut result = Ok(());
    while written < bytes.len() {
        match vfs::write(fd, &bytes[written..]) {
            Ok(0) => {
                shell_println!("write: {}: short write", path);
                result = Err(ShellError::ExecutionFailed);
                break;
            }
            Ok(n) => written += n.min(bytes.len() - written),
            Err(e) => {
                shell_println!("write: {}: {:?}", path, e);
                result = Err(ShellError::ExecutionFailed);
                break;
            }
        }
    }
    let _ = vfs::close(fd);
    if result.is_ok() {
        shell_println!("write: {} bytes -> {}", written, path);
    }
    result
}

// ========== stat ==================================================

pub(super) fn cmd_stat_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: stat <path>");
        return Err(ShellError::InvalidArguments);
    }
    let path = resolve_shell_path(&args[0]);
    match vfs::stat_path(&path) {
        Ok(st) => {
            let ftype = match st.st_mode & 0xF000 {
                0x4000 => "directory",
                0x8000 => "regular file",
                0xA000 => "symbolic link",
                0x1000 => "FIFO",
                0x6000 => "block device",
                0x2000 => "character device",
                _ => "unknown",
            };
            shell_println!("  File: {}", path);
            shell_println!("  Type: {}", ftype);
            shell_println!("  Size: {} bytes", st.st_size);
            shell_println!("  Mode: {:04o}", st.st_mode & 0o7777);
            shell_println!("  Links: {}", st.st_nlink);
            shell_println!("  Inode: {}", st.st_ino);
        }
        Err(e) => shell_println!("stat: {}: {:?}", path, e),
    }
    Ok(())
}

// ========== cp ==================================================

pub(super) fn cmd_cp_impl(args: &[String]) -> Result<(), ShellError> {
    if args.len() < 2 {
        shell_println!("Usage: cp <src> <dst>");
        return Err(ShellError::InvalidArguments);
    }
    let src = resolve_shell_path(&args[0]);
    let dst = resolve_shell_path(&args[1]);
    if src == dst {
        shell_println!("cp: '{}' and '{}' are the same file", src, dst);
        return Err(ShellError::InvalidArguments);
    }

    let fd_src = vfs::open(&src, OpenFlags::READ).map_err(|e| {
        shell_println!("cp: cannot open '{}': {:?}", src, e);
        ShellError::ExecutionFailed
    })?;
    let fd_dst = match vfs::open(
        &dst,
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
    ) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = vfs::close(fd_src);
            shell_println!("cp: cannot create '{}': {:?}", dst, e);
            return Err(ShellError::ExecutionFailed);
        }
    };

    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    let mut failed = false;
    loop {
        let n = match vfs::read(fd_src, &mut buf) {
            Ok(0) => break,
            Ok(n) => n.min(buf.len()),
            Err(e) => {
                shell_println!("cp: cannot read '{}': {:?}", src, e);
                failed = true;
                break;
            }
        };
        let mut written = 0usize;
        while written < n {
            match vfs::write(fd_dst, &buf[written..n]) {
                Ok(0) => {
                    shell_println!("cp: short write to '{}'", dst);
                    failed = true;
                    break;
                }
                Ok(w) => written += w.min(n - written),
                Err(e) => {
                    shell_println!("cp: write to '{}': {:?}", dst, e);
                    failed = true;
                    break;
                }
            }
        }
        if failed {
            break;
        }
        total += n;
    }
    let _ = vfs::close(fd_src);
    let _ = vfs::close(fd_dst);
    if failed {
        Err(ShellError::ExecutionFailed)
    } else {
        shell_println!("cp: {} -> {} ({} bytes)", src, dst, total);
        Ok(())
    }
}

// ========== mv ==================================================

pub(super) fn cmd_mv_impl(args: &[String]) -> Result<(), ShellError> {
    if args.len() < 2 {
        shell_println!("Usage: mv <src> <dst>");
        return Err(ShellError::InvalidArguments);
    }
    let src = resolve_shell_path(&args[0]);
    let dst = resolve_shell_path(&args[1]);

    match vfs::rename(&src, &dst) {
        Ok(()) => {
            shell_println!("mv: {} -> {}", src, dst);
            return Ok(());
        }
        Err(crate::syscall::error::SyscallError::NotSupported)
        | Err(crate::syscall::error::SyscallError::NotImplemented) => {
            // Cross-mount: fallback to cp + rm
        }
        Err(e) => {
            shell_println!("mv: {:?}", e);
            return Err(ShellError::ExecutionFailed);
        }
    }

    cmd_cp(args)?;
    match vfs::unlink(&src) {
        Ok(()) => shell_println!("mv: removed {}", src),
        Err(e) => shell_println!("mv: could not remove source '{}': {:?}", src, e),
    }
    Ok(())
}

// ========== df ==================================================

pub(super) fn cmd_df_impl(_args: &[String]) -> Result<(), ShellError> {
    let mounts = vfs::list_mounts();
    shell_println!("{:<20} {}", "Mount", "Status");
    shell_println!("=======================================================================================================");
    for m in &mounts {
        let status = if vfs::open(m, OpenFlags::READ | OpenFlags::DIRECTORY)
            .map(|fd| {
                let _ = vfs::close(fd);
            })
            .is_ok()
        {
            "accessible"
        } else {
            "unavailable"
        };
        shell_println!("{:<20} {}", m, status);
    }
    shell_println!("{} mount(s)", mounts.len());
    Ok(())
}
