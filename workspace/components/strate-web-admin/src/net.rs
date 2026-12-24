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

use alloc::{string::String, vec::Vec};
use strat9_syscall::{
    call,
    data::{IpcMessage, TimeSpec},
    flag, number,
};

const EAGAIN: usize = 11;
const MAX_EAGAIN_RETRIES: usize = 50;
const MAX_FILE_READ_BYTES: usize = 128 * 1024;

/// Implements sleep ms.
pub fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let _ = unsafe {
        strat9_syscall::syscall2(number::SYS_NANOSLEEP, &req as *const TimeSpec as usize, 0)
    };
}

/// Opens listener.
pub fn open_listener(port: u16) -> usize {
    let path = alloc::format!("/net/tcp/listen/{}", port);
    loop {
        match call::openat(0, &path, flag::OpenFlags::RDWR.bits() as usize, 0) {
            Ok(fd) => return fd as usize,
            Err(_) => sleep_ms(200),
        }
    }
}

/// Writes all.
#[allow(dead_code)] // Retained low-level I/O helper.
pub fn write_all(fd: usize, data: &[u8]) -> bool {
    let mut off = 0usize;
    let mut retries = 0u32;
    while off < data.len() {
        match call::write(fd, &data[off..]) {
            Ok(0) => return false,
            Ok(n) => {
                if n > data.len() - off {
                    return false;
                }
                off += n;
                retries = 0;
            }
            Err(e) if e.to_errno() == EAGAIN => {
                retries += 1;
                if retries > 500 {
                    return false;
                }
                sleep_ms(1);
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

/// Reads file buf.
#[allow(dead_code)] // Retained bounded file-reading helper.
pub fn read_file_buf(path: &str, buf: &mut [u8]) -> usize {
    let fd = match call::openat(0, path, flag::OpenFlags::RDONLY.bits() as usize, 0) {
        Ok(fd) => fd as usize,
        Err(_) => return 0,
    };
    let mut total = 0;
    let mut retries = 0;
    loop {
        if total >= buf.len() {
            break;
        }
        match call::read(fd, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                let remain = buf.len() - total;
                if n > remain {
                    total = buf.len();
                    break;
                }
                total += n;
                retries = 0;
            }
            Err(e) if e.to_errno() == EAGAIN => {
                retries += 1;
                if retries > MAX_EAGAIN_RETRIES {
                    break;
                }
                let _ = call::sched_yield();
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = call::close(fd);
    total
}

/// Reads file string.
pub fn read_file_string(path: &str) -> Vec<u8> {
    let fd = match call::openat(0, path, flag::OpenFlags::RDONLY.bits() as usize, 0) {
        Ok(fd) => fd as usize,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut retries = 0;
    loop {
        if out.len() >= MAX_FILE_READ_BYTES {
            break;
        }
        match call::read(fd, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let n = core::cmp::min(n, chunk.len());
                if n == 0 {
                    break;
                }
                let remain = MAX_FILE_READ_BYTES.saturating_sub(out.len());
                let take = core::cmp::min(n, remain);
                out.extend_from_slice(&chunk[..take]);
                if take < n {
                    break;
                }
                retries = 0;
            }
            Err(e) if e.to_errno() == EAGAIN => {
                retries += 1;
                if retries > MAX_EAGAIN_RETRIES {
                    break;
                }
                let _ = call::sched_yield();
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = call::close(fd);
    out
}

/// Reads file text.
pub fn read_file_text(path: &str) -> String {
    let data = read_file_string(path);
    String::from_utf8(data).unwrap_or_default()
}

/// Implements clock gettime ns.
pub fn clock_gettime_ns() -> u64 {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let _ = call::clock_gettime(1, &mut ts);
    if ts.tv_sec < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec.clamp(0, 999_999_999) as u64)
}

pub fn ipc_call_path(path: &str, msg_type: u32, payload: &[u8]) -> Option<IpcMessage> {
    const IPC_CALL_TIMEOUT_NS: usize = 2_000_000_000;
    let h = call::ipc_connect(path.as_bytes()).ok()?;
    let mut req = IpcMessage::new(msg_type);
    let n = core::cmp::min(payload.len(), req.payload.len());
    if n > 0 {
        req.payload[..n].copy_from_slice(&payload[..n]);
    }
    if call::ipc_call_timeout(h, &mut req, IPC_CALL_TIMEOUT_NS).is_err() {
        let _ = call::handle_close(h);
        return None;
    }
    let _ = call::handle_close(h);
    if req.msg_type != IpcMessage::REPLY_MSG_TYPE {
        return None;
    }
    Some(req)
}
