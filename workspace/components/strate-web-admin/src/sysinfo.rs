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

use alloc::{format, string::String, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};
use strat9_syscall::{call, dirent::DirentIter, flag};

use strate_web_admin::json_escape;
use strate_web_admin::net;
const WEBRTC_PATH: &str = "/srv/strate-webrtc/default";
const WEBRTC_OP_SESSION_OPEN: u32 = 0x300;
const WEBRTC_OP_SESSION_CLOSE: u32 = 0x301;
const WEBRTC_OP_SESSION_INFO: u32 = 0x30A;

/// Most recent WebRTC session opened through this admin instance.  The
/// broker now requires the session token on every operation, and the admin
/// API only carries a session id, so the token from the last OPEN is cached.
static LAST_SESSION_ID: AtomicU64 = AtomicU64::new(0);
static LAST_SESSION_TOKEN: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Structured process info
// ---------------------------------------------------------------------------

pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub state: String,
    pub silo_id: String,
    pub mem_used: String,
}

/// Parses proc status.
fn parse_proc_status(raw: &str) -> ProcInfo {
    let mut info = ProcInfo {
        pid: 0,
        ppid: 0,
        name: String::new(),
        state: String::new(),
        silo_id: String::new(),
        mem_used: String::new(),
    };
    for line in raw.lines() {
        let (key, val) = match line.split_once(':') {
            Some((k, v)) => (k.trim(), v.trim()),
            None => continue,
        };
        match key {
            "Pid" => info.pid = val.parse().unwrap_or(0),
            "PPid" => info.ppid = val.parse().unwrap_or(0),
            "Name" => info.name = val.into(),
            "State" => info.state = val.into(),
            "SiloId" => info.silo_id = val.into(),
            "SiloMemUsed" => info.mem_used = val.into(),
            _ => {}
        }
    }
    info
}

pub fn process_list() -> Vec<ProcInfo> {
    const MAX_PROCS: usize = 1024;
    let fd = match call::openat(
        0,
        "/proc",
        (flag::OpenFlags::RDONLY | flag::OpenFlags::DIRECTORY).bits() as usize,
        0,
    ) {
        Ok(fd) => fd as usize,
        Err(_) => return Vec::new(),
    };

    let mut pids = Vec::new();
    let mut raw = [0u8; 4096];
    // getdents returns a snapshot from the start each time (no fd cursor), so
    // call it once; looping would repeatedly append the same PIDs forever.
    if let Ok(n) = call::getdents(fd, &mut raw) {
        let n = n.min(raw.len());
        for entry in DirentIter::new(&raw, n) {
            if pids.len() >= MAX_PROCS {
                break;
            }
            if let Ok(name_str) = core::str::from_utf8(entry.name()) {
                if let Ok(pid) = name_str.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
    }
    let _ = call::close(fd);

    let mut result = Vec::with_capacity(pids.len());
    for pid in pids {
        let status_raw = net::read_file_text(&format!("/proc/{}/status", pid));
        if !status_raw.is_empty() {
            result.push(parse_proc_status(&status_raw));
        }
    }
    result
}

/// (JSON key, VFS path) of the text files forwarded verbatim; the dashboard
/// does the parsing.
const STATUS_FILES: &[(&str, &str)] = &[
    ("version", "/proc/version"),
    ("cpuinfo", "/proc/cpuinfo"),
    ("meminfo", "/proc/meminfo"),
    ("silos", "/proc/silos"),
    ("ip", "/net/ip"),
    ("gateway", "/net/gateway"),
    ("dns", "/net/dns"),
    ("routes", "/net/routes"),
    ("listeners", "/net/tcp/listeners"),
    ("connections", "/net/tcp/connections"),
    ("tcpstats", "/net/tcp/stats"),
];

pub fn json_status() -> String {
    let mut out = String::with_capacity(8192);
    let _ = write!(
        out,
        r#"{{"uptime":{}"#,
        net::clock_gettime_ns() / 1_000_000_000
    );
    for (key, path) in STATUS_FILES {
        let text = net::read_file_text(path);
        let _ = write!(out, r#","{}":"{}""#, key, json_escape(&text));
    }
    out.push_str(r#","processes":["#);
    for (i, p) in process_list().iter().enumerate() {
        let _ = write!(
            out,
            r#"{}{{"pid":{},"ppid":{},"name":"{}","state":"{}","silo":"{}","mem":"{}"}}"#,
            if i == 0 { "" } else { "," },
            p.pid,
            p.ppid,
            json_escape(&p.name),
            json_escape(&p.state),
            json_escape(&p.silo_id),
            json_escape(&p.mem_used),
        );
    }
    out.push_str("]}");
    out
}

/// PID 1 and 2 are refused (init and kernel tasks).
pub fn kill_process(pid: u32, signal: u32) -> Result<(), usize> {
    if pid <= 2 {
        return Err(1);
    }
    call::kill(pid as isize, signal)
        .map(|_| ())
        .map_err(|e| e.to_errno())
}

pub fn json_graphics_open(sid: u32) -> String {
    let mut payload = [0u8; 5];
    payload[0..4].copy_from_slice(&sid.to_le_bytes());
    payload[4] = 0;
    let Some(reply) = net::ipc_call_path(WEBRTC_PATH, WEBRTC_OP_SESSION_OPEN, &payload) else {
        return String::from(r#"{"ok":false,"error":"ipc_unreachable"}"#);
    };
    let status = u32::from_le_bytes([
        reply.payload[0],
        reply.payload[1],
        reply.payload[2],
        reply.payload[3],
    ]);
    if status != 0 {
        return format!(r#"{{"ok":false,"status":{}}}"#, status);
    }
    let session = u64::from_le_bytes([
        reply.payload[4],
        reply.payload[5],
        reply.payload[6],
        reply.payload[7],
        reply.payload[8],
        reply.payload[9],
        reply.payload[10],
        reply.payload[11],
    ]);
    let token = u64::from_le_bytes([
        reply.payload[12],
        reply.payload[13],
        reply.payload[14],
        reply.payload[15],
        reply.payload[16],
        reply.payload[17],
        reply.payload[18],
        reply.payload[19],
    ]);
    let ttl = u32::from_le_bytes([
        reply.payload[20],
        reply.payload[21],
        reply.payload[22],
        reply.payload[23],
    ]);
    LAST_SESSION_ID.store(session, Ordering::Relaxed);
    LAST_SESSION_TOKEN.store(token, Ordering::Relaxed);
    format!(
        r#"{{"ok":true,"status":0,"session_id":{},"token":{},"ttl_sec":{}}}"#,
        session, token, ttl
    )
}

/// Builds the `[session_id][token]` header expected by the WebRTC broker.
fn webrtc_session_header(session_id: u64) -> [u8; 16] {
    let token = if LAST_SESSION_ID.load(Ordering::Relaxed) == session_id {
        LAST_SESSION_TOKEN.load(Ordering::Relaxed)
    } else {
        0
    };
    let mut payload = [0u8; 16];
    payload[0..8].copy_from_slice(&session_id.to_le_bytes());
    payload[8..16].copy_from_slice(&token.to_le_bytes());
    payload
}

pub fn json_graphics_close(session_id: u64) -> String {
    let payload = webrtc_session_header(session_id);
    let Some(reply) = net::ipc_call_path(WEBRTC_PATH, WEBRTC_OP_SESSION_CLOSE, &payload) else {
        return String::from(r#"{"ok":false,"error":"ipc_unreachable"}"#);
    };
    let status = u32::from_le_bytes([
        reply.payload[0],
        reply.payload[1],
        reply.payload[2],
        reply.payload[3],
    ]);
    if status == 0 && LAST_SESSION_ID.load(Ordering::Relaxed) == session_id {
        LAST_SESSION_ID.store(0, Ordering::Relaxed);
        LAST_SESSION_TOKEN.store(0, Ordering::Relaxed);
    }
    format!(r#"{{"ok":{},"status":{}}}"#, status == 0, status)
}

pub fn json_graphics_info(session_id: u64) -> String {
    let payload = webrtc_session_header(session_id);
    let Some(reply) = net::ipc_call_path(WEBRTC_PATH, WEBRTC_OP_SESSION_INFO, &payload) else {
        return String::from(r#"{"ok":false,"error":"ipc_unreachable"}"#);
    };
    let status = u32::from_le_bytes([
        reply.payload[0],
        reply.payload[1],
        reply.payload[2],
        reply.payload[3],
    ]);
    if status != 0 {
        return format!(r#"{{"ok":false,"status":{}}}"#, status);
    }
    let sid = u32::from_le_bytes([
        reply.payload[12],
        reply.payload[13],
        reply.payload[14],
        reply.payload[15],
    ]);
    let token = u64::from_le_bytes([
        reply.payload[16],
        reply.payload[17],
        reply.payload[18],
        reply.payload[19],
        reply.payload[20],
        reply.payload[21],
        reply.payload[22],
        reply.payload[23],
    ]);
    let flags = u64::from_le_bytes([
        reply.payload[24],
        reply.payload[25],
        reply.payload[26],
        reply.payload[27],
        reply.payload[28],
        reply.payload[29],
        reply.payload[30],
        reply.payload[31],
    ]);
    let expires_at_ns = u64::from_le_bytes([
        reply.payload[32],
        reply.payload[33],
        reply.payload[34],
        reply.payload[35],
        reply.payload[36],
        reply.payload[37],
        reply.payload[38],
        reply.payload[39],
    ]);
    format!(
        r#"{{"ok":true,"status":0,"silo_id":{},"token":{},"flags":{},"expires_at_ns":{}}}"#,
        sid, token, flags, expires_at_ns
    )
}
