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
//! Safe, bounded thin wrappers over the Strat9 VFS syscalls.
//!
//! Every helper validates its bounds before touching the VFS, never panics on
//! malformed responses, and reports the kernel error unchanged instead of
//! pretending an operation succeeded.

use alloc::{string::String, vec::Vec};
pub use strat9_syscall::error::Error;
use strat9_syscall::{
    call,
    data::{FileStat, StatVfs, TimeSpec},
    dirent::DirentIter,
    flag::OpenFlags,
    number,
};

/// `AT_FDCWD` as the raw `usize` syscall argument.
const AT_FDCWD: usize = number::AT_FDCWD as usize;
/// Largest directory listing returned by [`read_dir`].
pub const MAX_DIR_ENTRIES: usize = 512;
/// Directory buffer read per `getdents` call.
const DIR_BUF_LEN: usize = 16 * 1024;
/// `open` mode for newly created directories.
const DEFAULT_DIR_MODE: usize = 0o755;

/// File type bits and values from the `stat` ABI.
const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
/// Directory entry type values from the kernel `getdents` ABI.
const DT_DIR: u8 = 4;
const DT_LNK: u8 = 10;

/// One decoded directory entry, without `.` or `..`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInfo {
    pub name: String,
    pub is_dir: bool,
    pub is_link: bool,
}

/// Open `path` with Strat9 native open flags.
fn open_flags(path: &str, flags: OpenFlags) -> Result<usize, Error> {
    call::openat(AT_FDCWD, path, flags.bits() as usize, 0)
}

/// Close a descriptor, best-effort.
fn close(fd: usize) {
    let _ = call::close(fd);
}

/// Sleep briefly while retrying a transient `EAGAIN`.
fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let mut rem = TimeSpec::zero();
    let _ = call::nanosleep(&req, &mut rem);
}

/// List a directory, sorted by name, skipping `.` and `..`.
///
/// At most [`MAX_DIR_ENTRIES`] entries are returned; the descriptor is always
/// closed.
pub fn read_dir(path: &str) -> Result<Vec<DirEntryInfo>, Error> {
    let fd = open_flags(path, OpenFlags::READ | OpenFlags::DIRECTORY)?;
    let mut buf = alloc::vec![0u8; DIR_BUF_LEN];
    let mut entries = Vec::new();
    let result = loop {
        if entries.len() >= MAX_DIR_ENTRIES {
            break Ok(());
        }
        match call::getdents(fd, &mut buf) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                let valid = n.min(buf.len());
                for dirent in DirentIter::new(&buf, valid) {
                    if entries.len() >= MAX_DIR_ENTRIES {
                        break;
                    }
                    let Ok(name) = core::str::from_utf8(dirent.name()) else {
                        continue;
                    };
                    if name == "." || name == ".." {
                        continue;
                    }
                    entries.push(DirEntryInfo {
                        name: String::from(name),
                        is_dir: dirent.type_ == DT_DIR,
                        is_link: dirent.type_ == DT_LNK,
                    });
                }
                if valid == 0 {
                    break Ok(());
                }
            }
            Err(e) => break Err(e),
        }
    };
    close(fd);
    result?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Stat `path` without following a final symlink? The kernel `stat` follows
/// links; use this for size/type queries.
pub fn stat(path: &str) -> Result<FileStat, Error> {
    let mut st = FileStat::zeroed();
    call::stat(path, &mut st)?;
    Ok(st)
}

/// True when `path` exists and is a directory.
pub fn is_dir(path: &str) -> bool {
    if let Ok(st) = stat(path) {
        return st.st_mode & S_IFMT == S_IFDIR;
    }
    match open_flags(path, OpenFlags::READ | OpenFlags::DIRECTORY) {
        Ok(fd) => {
            close(fd);
            true
        }
        Err(_) => false,
    }
}

/// True when `path` exists.
pub fn exists(path: &str) -> bool {
    stat(path).is_ok()
}

/// Read at most `cap` bytes from `path`.
pub fn read_file(path: &str, cap: usize) -> Result<Vec<u8>, Error> {
    if cap == 0 {
        return Ok(Vec::new());
    }
    let fd = open_flags(path, OpenFlags::READ)?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 2048];
    let mut retries = 0u32;
    let result = loop {
        if out.len() >= cap {
            break Ok(());
        }
        let want = (cap - out.len()).min(chunk.len());
        match call::read(fd, &mut chunk[..want]) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                let n = n.min(want);
                if n == 0 {
                    break Ok(());
                }
                out.extend_from_slice(&chunk[..n]);
                retries = 0;
            }
            Err(e) if e == Error::Again && retries < 100 => {
                retries += 1;
                sleep_ms(10);
            }
            Err(e) => break Err(e),
        }
    };
    close(fd);
    result?;
    Ok(out)
}

/// Write all of `data` to `fd`, retrying transient `EAGAIN`.
fn write_all(fd: usize, data: &[u8]) -> Result<(), Error> {
    let mut off = 0usize;
    let mut retries = 0u32;
    while off < data.len() {
        match call::write(fd, &data[off..]) {
            Ok(0) => return Err(Error::IoError),
            Ok(n) => {
                if n > data.len() - off {
                    return Err(Error::IoError);
                }
                off += n;
                retries = 0;
            }
            Err(e) if e == Error::Again && retries < 100 => {
                retries += 1;
                sleep_ms(10);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Create or truncate `path` and write `data`, syncing best-effort.
pub fn write_file(path: &str, data: &[u8]) -> Result<(), Error> {
    let fd = open_flags(
        path,
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
    )?;
    let result = write_all(fd, data);
    if result.is_ok() {
        let _ = call::fsync(fd);
    }
    close(fd);
    result
}

/// Create `path` empty if missing, leaving existing content untouched.
pub fn touch(path: &str) -> Result<(), Error> {
    let fd = open_flags(path, OpenFlags::CREATE | OpenFlags::WRITE)?;
    close(fd);
    Ok(())
}

/// Create `path` if missing and append `data` at the end.
pub fn append_file(path: &str, data: &[u8]) -> Result<(), Error> {
    let fd = open_flags(
        path,
        OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::APPEND,
    )?;
    let result = write_all(fd, data);
    if result.is_ok() {
        let _ = call::fsync(fd);
    }
    close(fd);
    result
}

/// Create a directory with `mode`.
pub fn mkdir(path: &str, mode: usize) -> Result<(), Error> {
    // SAFETY: the pointer/length pair describes a live `&str` for the whole
    // syscall; the kernel validates the user range.
    unsafe { strat9_syscall::syscall3(number::SYS_MKDIR, path.as_ptr() as usize, path.len(), mode) }
        .map(|_| ())
}

/// Remove a non-directory entry.
pub fn unlink(path: &str) -> Result<(), Error> {
    // SAFETY: the pointer/length pair describes a live `&str` for the whole
    // syscall; the kernel validates the user range.
    unsafe { strat9_syscall::syscall2(number::SYS_UNLINK, path.as_ptr() as usize, path.len()) }
        .map(|_| ())
}

/// Remove an empty directory.
pub fn rmdir(path: &str) -> Result<(), Error> {
    // SAFETY: the pointer/length pair describes a live `&str` for the whole
    // syscall; the kernel validates the user range.
    unsafe { strat9_syscall::syscall2(number::SYS_RMDIR, path.as_ptr() as usize, path.len()) }
        .map(|_| ())
}

/// Rename `old` to `new` (file or directory).
pub fn rename(old: &str, new: &str) -> Result<(), Error> {
    // SAFETY: both pointer/length pairs describe live `&str`s for the whole
    // syscall; the kernel validates both user ranges.
    unsafe {
        strat9_syscall::syscall4(
            number::SYS_RENAME,
            old.as_ptr() as usize,
            old.len(),
            new.as_ptr() as usize,
            new.len(),
        )
    }
    .map(|_| ())
}

/// Filesystem statistics for `path`, or `None` when unavailable.
pub fn statvfs(path: &str) -> Option<StatVfs> {
    let fd = open_flags(path, OpenFlags::READ).ok()?;
    let mut st = StatVfs {
        f_bsize: 0,
        f_frsize: 0,
        f_blocks: 0,
        f_bfree: 0,
        f_bavail: 0,
        f_files: 0,
        f_ffree: 0,
        f_favail: 0,
        f_fsid: 0,
        f_flag: 0,
        f_namemax: 0,
    };
    let res = call::fstatvfs(fd, &mut st);
    close(fd);
    res.ok().map(|_| st)
}

/// Default directory mode used by shell helpers.
pub const fn default_dir_mode() -> usize {
    DEFAULT_DIR_MODE
}
