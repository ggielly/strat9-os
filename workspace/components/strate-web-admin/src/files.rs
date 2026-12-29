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

//! File manager, kernel log and web terminal. The VFS helpers and the shell
//! are telnetd's, so both remote consoles behave the same.

use alloc::{string::String, vec::Vec};
use core::fmt::Write;
use picoserve::response::StatusCode;
use strat9_syscall::{call, error::Error, flag::OpenFlags, number};

use crate::{
    out::{ColorMode, Out},
    routes::Reply,
    shell, sys,
    telnet::Session,
};
use strate_web_admin::json_escape;

/// Download chunk; a shorter reply means end of file.
const CHUNK: usize = 32 * 1024;
const LOG_TAIL: usize = 64 * 1024;

fn failed(e: Error) -> Reply {
    Reply::error(StatusCode::BAD_REQUEST, &sys::err_text(e))
}

fn ok() -> Reply {
    Reply::json(String::from(r#"{"ok":true}"#))
}

fn list(path: &str) -> Reply {
    let entries = match sys::read_dir(path) {
        Ok(entries) => entries,
        Err(e) => return failed(e),
    };
    let mut out = String::from("[");
    for (i, entry) in entries.iter().enumerate() {
        let st = sys::stat(&sys::join(path, &entry.name)).ok();
        let mode = st.as_ref().map_or(0, |s| s.st_mode);
        let dir = entry.file_type == sys::DT_DIR || mode & sys::S_IFMT == sys::S_IFDIR;
        let _ = write!(
            out,
            r#"{}{{"name":"{}","dir":{},"size":{},"mode":"{}"}}"#,
            if i == 0 { "" } else { "," },
            json_escape(&entry.name),
            dir,
            st.as_ref().map_or(0, |s| s.st_size),
            st.as_ref()
                .map_or(String::new(), |s| sys::format_mode(s.st_mode)),
        );
    }
    out.push(']');
    Reply::json(out)
}

/// Directory listing (JSON) or one chunk of a file (bytes).
pub fn read(path: &str, offset: u64) -> Reply {
    let path = sys::normalize(path);
    if sys::is_dir(&path) {
        return list(&path);
    }
    let fd = match sys::open(&path, OpenFlags::READ) {
        Ok(fd) => fd,
        Err(e) => return failed(e),
    };
    // SEEK_SET; skipped at offset 0 because streams cannot seek.
    if offset > 0 {
        if let Err(e) = call::lseek(fd, offset as isize, 0) {
            let _ = call::close(fd);
            return failed(e);
        }
    }
    let mut data = alloc::vec![0u8; CHUNK];
    let mut len = 0;
    let mut error = None;
    while len < CHUNK {
        match call::read(fd, &mut data[len..]) {
            Ok(0) => break,
            Ok(n) => len += n.min(CHUNK - len),
            Err(e) => {
                if e.to_errno() != sys::EAGAIN {
                    error = Some(e);
                }
                break;
            }
        }
    }
    let _ = call::close(fd);
    if let Some(e) = error {
        return failed(e);
    }
    data.truncate(len);
    Reply::new(StatusCode::OK, "application/octet-stream", data)
}

/// Upload one chunk: offset 0 creates/truncates, later chunks append.
pub fn write(path: &str, offset: u64, data: &[u8]) -> Reply {
    let mode = if offset == 0 {
        OpenFlags::TRUNCATE
    } else {
        OpenFlags::APPEND
    };
    let path = sys::normalize(path);
    let fd = match sys::open(&path, OpenFlags::WRITE | OpenFlags::CREATE | mode) {
        Ok(fd) => fd,
        Err(e) => return failed(e),
    };
    let written = sys::write_all(fd, data);
    let _ = call::close(fd);
    if written {
        ok()
    } else {
        Reply::error(StatusCode::INTERNAL_SERVER_ERROR, "write failed")
    }
}

fn is_symlink(path: &str) -> bool {
    let mut buf = [0u8; 1];
    // SAFETY: both pointer/length pairs describe live buffers for the call.
    unsafe {
        strat9_syscall::syscall4(
            number::SYS_READLINK,
            path.as_ptr() as usize,
            path.len(),
            buf.as_mut_ptr() as usize,
            buf.len(),
        )
    }
    .is_ok()
}

/// Swaps the staged upload `from` in place of `to`, keeping the mode of `to`.
/// Refuses a symlink, which the rename would turn into a regular file.
fn replace(from: &str, to: &str) -> Result<(), Error> {
    if is_symlink(to) {
        return Err(Error::InvalidArgument);
    }
    if let Ok(st) = sys::stat(to) {
        sys::chmod(from, (st.st_mode & 0o7777) as usize)?;
    }
    sys::rename(from, to)
}

pub fn operate(op: &str, path: &str, to: &str) -> Reply {
    let path = sys::normalize(path);
    if path == "/" {
        return Reply::error(StatusCode::BAD_REQUEST, "refusing to operate on /");
    }
    let result = match op {
        "mkdir" => sys::mkdir(&path, 0o755),
        "delete" if sys::is_dir(&path) => sys::rmdir(&path),
        "delete" => sys::unlink(&path),
        "rename" if !to.is_empty() => sys::rename(&path, &sys::normalize(to)),
        "replace" if !to.is_empty() => replace(&path, &sys::normalize(to)),
        _ => return Reply::error(StatusCode::BAD_REQUEST, "unknown operation"),
    };
    match result {
        Ok(()) => ok(),
        Err(e) => failed(e),
    }
}

/// The newest part of the kernel log ring.
pub fn kernel_log() -> Reply {
    let fd = match sys::open("/dev/log/stream", OpenFlags::READ) {
        Ok(fd) => fd,
        Err(e) => return failed(e),
    };
    let mut tail = Vec::new();
    let mut chunk = [0u8; 4096];
    // Bounded: a chatty kernel must not keep the server here for ever.
    for _ in 0..1024 {
        match call::read(fd, &mut chunk) {
            Ok(n) if n > 0 => {
                tail.extend_from_slice(&chunk[..n.min(chunk.len())]);
                if tail.len() > LOG_TAIL {
                    tail.drain(..tail.len() - LOG_TAIL);
                }
            }
            _ => break,
        }
    }
    let _ = call::close(fd);
    Reply::new(StatusCode::OK, "text/plain; charset=utf-8", tail)
}

/// Run one command line in telnetd's shell. The client keeps the cwd.
pub fn shell(cwd: &str, line: &[u8]) -> Reply {
    let Ok(line) = core::str::from_utf8(line) else {
        return Reply::error(StatusCode::BAD_REQUEST, "not UTF-8");
    };
    let mut session = Session::new();
    session.cwd = sys::normalize(cwd);
    let mut out = Out::new(usize::MAX);
    out.color = ColorMode::None;
    out.capture = Some(Vec::new());
    shell::run_line(&mut session, &mut out, line.trim());
    out.flush();
    let text = out.capture.take().unwrap_or_default();
    Reply::json(alloc::format!(
        r#"{{"cwd":"{}","out":"{}"}}"#,
        json_escape(&session.cwd),
        json_escape(&String::from_utf8_lossy(&text)),
    ))
}
