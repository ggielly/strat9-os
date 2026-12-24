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

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

//! strate-webrtc : WebRTC session broker for strat9-os.
//!
//! IPC protocol (payloads little endian):
//!   OPEN:  [silo_id u32][force_read_only u8]
//!          -> reply [status u32][session_id u64][token u64][ttl_sec u32]
//!   other session operations:
//!          [session_id u64][token u64][operation-specific fields...]
//!
//! Security properties:
//! * session ids, tokens and UDP ports come from the kernel CSPRNG
//!   (`getrandom`), with a clock-mixing fallback;
//! * every session operation must present the token returned by OPEN; it is
//!   compared in constant time;
//! * a session's UDP peer is pinned by the first datagram, which must start
//!   with the session cookie `b"S9W1"` followed by the token as u64 LE
//!   (12 bytes).  Later datagrams are only accepted from the pinned peer.
//!   Full ICE/DTLS authentication is out of scope for this broker; the cookie
//!   is the documented minimum.
//! * `SILO_FLAG_GRAPHICS_READ_ONLY` rejects INPUT_EVENT and FRAME_PUSH;
//! * expiring a session always closes its UDP file descriptors.

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    format,
    string::String,
    vec::Vec,
};
use core::{
    alloc::Layout,
    panic::PanicInfo,
    sync::atomic::{AtomicU64, Ordering},
};
use strat9_abi::ip::parse_ipv4_literal;
use strat9_syscall::{
    call,
    data::{IpcMessage, TimeSpec},
    number, CLOCK_MONOTONIC,
};

alloc_freelist::define_freelist_brk_allocator!(
    pub struct BumpAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 16 * 1024 * 1024;
);

#[global_allocator]
static ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::debug_log(b"[strate-webrtc] OOM\n");
    call::exit(12);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("strate-webrtc", info);
}

const OP_BOOTSTRAP: u32 = 0x10;
const OP_SESSION_OPEN: u32 = 0x300;
const OP_SESSION_CLOSE: u32 = 0x301;
const OP_SESSION_PUT_OFFER: u32 = 0x302;
const OP_SESSION_GET_OFFER: u32 = 0x303;
const OP_SESSION_PUT_ANSWER: u32 = 0x304;
const OP_SESSION_GET_ANSWER: u32 = 0x305;
const OP_SESSION_ADD_CANDIDATE: u32 = 0x306;
const OP_SESSION_POP_CANDIDATE: u32 = 0x307;
const OP_INPUT_EVENT: u32 = 0x308;
const OP_FRAME_PUSH: u32 = 0x309;
const OP_SESSION_INFO: u32 = 0x30A;
const OP_POLICY_REFRESH: u32 = 0x30B;

const REPLY_MSG_TYPE: u32 = 0x80;
const RESP_OK: u32 = 0;
const RESP_BAD_REQ: u32 = 1;
const RESP_NOT_FOUND: u32 = 2;
const RESP_DENIED: u32 = 3;
const RESP_DISABLED: u32 = 4;
const RESP_FULL: u32 = 5;
const RESP_EXPIRED: u32 = 6;

const SILO_FLAG_GRAPHICS: u64 = 1 << 1;
const SILO_FLAG_WEBRTC_NATIVE: u64 = 1 << 2;
const SILO_FLAG_GRAPHICS_READ_ONLY: u64 = 1 << 3;

const MAX_SESSIONS: usize = 32;
const MAX_SDP_BYTES: usize = 256;
const MAX_CANDIDATES: usize = 32;

/// Session operations start with `[session_id u64][token u64]`.
const SESSION_HEADER_LEN: usize = 16;
/// First datagram from a peer: `b"S9W1"` + token (u64 LE).
const PEER_COOKIE_MAGIC: [u8; 4] = *b"S9W1";
const PEER_COOKIE_LEN: usize = 12;
/// UDP port range used for session media sockets (ephemeral/private range).
const UDP_PORT_BASE: u16 = 49_152;
const UDP_PORT_COUNT: u16 = 16_384;
const UDP_PORT_TRIES: usize = 32;
const RANDOM_TRIES: usize = 64;

#[derive(Clone, Copy)]
struct SiloGraphicsPolicy {
    flags: u64,
    max_sessions: u16,
    ttl_sec: u32,
}

#[derive(Clone)]
struct Candidate {
    direction: u8,
    data: [u8; 38],
    len: u8,
}

struct Session {
    id: u64,
    silo_id: u32,
    token: u64,
    flags: u64,
    expires_at_ns: u64,
    offer_len: u16,
    answer_len: u16,
    offer: [u8; MAX_SDP_BYTES],
    answer: [u8; MAX_SDP_BYTES],
    candidates: VecDeque<Candidate>,
    last_input: [u8; 24],
    last_input_len: u8,
    last_frame_seq: u64,
    udp_rx_fd: Option<usize>,
    udp_tx_fd: Option<usize>,
    udp_local_port: u16,
    /// Peer endpoint pinned by the first cookie-authenticated datagram.
    peer: Option<([u8; 4], u16)>,
}

impl Session {
    fn new(
        id: u64,
        silo_id: u32,
        token: u64,
        flags: u64,
        ttl_sec: u32,
        now_ns: u64,
        udp_local_port: u16,
        udp_rx_fd: Option<usize>,
    ) -> Self {
        Self {
            id,
            silo_id,
            token,
            flags,
            expires_at_ns: now_ns.saturating_add((ttl_sec as u64).saturating_mul(1_000_000_000)),
            offer_len: 0,
            answer_len: 0,
            offer: [0u8; MAX_SDP_BYTES],
            answer: [0u8; MAX_SDP_BYTES],
            candidates: VecDeque::new(),
            last_input: [0u8; 24],
            last_input_len: 0,
            last_frame_seq: 0,
            udp_rx_fd,
            udp_tx_fd: None,
            udp_local_port,
            peer: None,
        }
    }

    fn is_expired(&self, now_ns: u64) -> bool {
        now_ns >= self.expires_at_ns
    }
}

struct Runtime {
    sessions: BTreeMap<u64, Session>,
    policies: BTreeMap<u32, SiloGraphicsPolicy>,
}

impl Runtime {
    fn new() -> Self {
        Self {
            sessions: BTreeMap::new(),
            policies: BTreeMap::new(),
        }
    }
}

/// Monotonic counter used only to diversify the entropy fallback.
static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);
/// Last successfully read monotonic timestamp (never move time backwards).
static LAST_NOW_NS: AtomicU64 = AtomicU64::new(0);

fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

fn now_ns() -> u64 {
    let mut ts = TimeSpec::zero();
    if call::clock_gettime(CLOCK_MONOTONIC, &mut ts).is_ok() {
        let ns = ts.to_nanos();
        LAST_NOW_NS.store(ns, Ordering::Relaxed);
        ns
    } else {
        // Keep a monotonic approximation advancing even if the clock syscall
        // fails, so session TTLs (and rate limits) still expire.
        let last = LAST_NOW_NS.load(Ordering::Relaxed);
        let next = last.saturating_add(1_000_000);
        LAST_NOW_NS.store(next, Ordering::Relaxed);
        next
    }
}

fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let _ = unsafe {
        strat9_syscall::syscall2(number::SYS_NANOSLEEP, &req as *const TimeSpec as usize, 0)
    };
}

/// Returns a 64-bit value from the kernel CSPRNG, falling back to a mixed
/// clock/counter value if `getrandom` is unavailable.
fn entropy_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(8) = call::getrandom(&mut buf, 0) {
        return u64::from_le_bytes(buf);
    }
    let mut x = now_ns() ^ ENTROPY_COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x.wrapping_mul(0xc4ceb9fe1a85ec53) ^ (x >> 29)
}

/// Constant-time comparison of two tokens.
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let x = a ^ b;
    // Zero if and only if x == 0, without data-dependent branches.
    (x | x.wrapping_neg()) >> 63 == 0
}

/// Removes a session and closes every file descriptor it owns.
fn close_session(rt: &mut Runtime, id: u64) {
    if let Some(mut s) = rt.sessions.remove(&id) {
        if let Some(fd) = s.udp_rx_fd.take() {
            let _ = call::close(fd);
        }
        if let Some(fd) = s.udp_tx_fd.take() {
            let _ = call::close(fd);
        }
    }
}

/// Looks up a session from `[id][token]`, expires it on the spot and verifies
/// the caller token. Returns the response status on failure.
fn session_for<'a>(rt: &'a mut Runtime, payload: &[u8]) -> Result<&'a mut Session, u32> {
    let Some(id) = parse_u64(payload, 0) else {
        return Err(RESP_BAD_REQ);
    };
    let Some(token) = parse_u64(payload, 8) else {
        return Err(RESP_BAD_REQ);
    };
    let expired = match rt.sessions.get(&id) {
        None => return Err(RESP_NOT_FOUND),
        Some(s) => s.is_expired(now_ns()),
    };
    if expired {
        close_session(rt, id);
        return Err(RESP_EXPIRED);
    }
    let s = rt.sessions.get_mut(&id).ok_or(RESP_NOT_FOUND)?;
    if !ct_eq_u64(s.token, token) {
        return Err(RESP_DENIED);
    }
    Ok(s)
}

/// Draws an unused random session id.
fn random_session_id(rt: &Runtime) -> Option<u64> {
    for _ in 0..RANDOM_TRIES {
        let id = entropy_u64();
        if id != 0 && !rt.sessions.contains_key(&id) {
            return Some(id);
        }
    }
    None
}

/// Binds a random UDP media port. Returns (fd, port); (None, 0) on failure.
fn bind_random_udp(rt: &Runtime) -> (Option<usize>, u16) {
    for _ in 0..UDP_PORT_TRIES {
        let port = UDP_PORT_BASE + (entropy_u64() % UDP_PORT_COUNT as u64) as u16;
        if rt.sessions.values().any(|s| s.udp_local_port == port) {
            continue;
        }
        if let Some(fd) = open_udp_bind(port) {
            return (Some(fd), port);
        }
    }
    (None, 0)
}

fn parse_u16(payload: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    if end > payload.len() {
        return None;
    }
    Some(u16::from_le_bytes([payload[off], payload[off + 1]]))
}

fn parse_u32(payload: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > payload.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
    ]))
}

fn parse_u64(payload: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > payload.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
        payload[off + 4],
        payload[off + 5],
        payload[off + 6],
        payload[off + 7],
    ]))
}

fn read_text_file(path: &str) -> Option<String> {
    let fd = call::openat(0, path, 0x1, 0).ok()?;
    let mut out = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match call::read(fd as usize, &mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let n = core::cmp::min(n, chunk.len());
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&chunk[..n]);
            }
            Err(_) => {
                let _ = call::close(fd as usize);
                return None;
            }
        }
        if out.len() > 256 * 1024 {
            break;
        }
    }
    let _ = call::close(fd as usize);
    core::str::from_utf8(&out).ok().map(String::from)
}

fn refresh_policies(rt: &mut Runtime) {
    let mut next = BTreeMap::new();
    let Some(text) = read_text_file("/proc/silos") else {
        rt.policies = next;
        return;
    };

    for (idx, line) in text.lines().enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let sid = cols.next().and_then(|v| v.parse::<u32>().ok());
        let _state = cols.next();
        let _tasks = cols.next();
        let _mem_used = cols.next();
        let _mem_min = cols.next();
        let _mem_max = cols.next();
        let flags = cols.next().and_then(|v| v.parse::<u64>().ok());
        let max_sessions = cols.next().and_then(|v| v.parse::<u16>().ok());
        let ttl = cols.next().and_then(|v| v.parse::<u32>().ok());

        let (Some(sid), Some(flags), Some(max_sessions), Some(ttl_sec)) =
            (sid, flags, max_sessions, ttl)
        else {
            continue;
        };
        next.insert(
            sid,
            SiloGraphicsPolicy {
                flags,
                max_sessions,
                ttl_sec,
            },
        );
    }
    rt.policies = next;
}

fn cleanup_expired(rt: &mut Runtime, now: u64) {
    let mut expired = Vec::new();
    for (id, s) in rt.sessions.iter() {
        if s.is_expired(now) {
            expired.push(*id);
        }
    }
    for id in expired {
        if let Some(mut s) = rt.sessions.remove(&id) {
            if let Some(fd) = s.udp_rx_fd.take() {
                let _ = call::close(fd);
            }
            if let Some(fd) = s.udp_tx_fd.take() {
                let _ = call::close(fd);
            }
        }
    }
}

fn read_local_ipv4() -> Option<[u8; 4]> {
    let text = read_text_file("/net/address")?;
    let first = text.lines().next()?.trim();
    let ip_only = first.split('/').next().unwrap_or(first).trim();
    parse_ipv4_literal(ip_only)
}

fn parse_endpoint_candidate(raw: &[u8]) -> Option<([u8; 4], u16)> {
    let s = core::str::from_utf8(raw).ok()?.trim();
    let s = if let Some(rest) = s.strip_prefix("udp4:") {
        rest
    } else {
        s
    };
    let (ip_s, port_s) = s.rsplit_once(':')?;
    let ip = parse_ipv4_literal(ip_s.trim())?;
    let port = port_s.trim().parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

fn encode_endpoint_candidate(ip: [u8; 4], port: u16, out: &mut [u8; 38]) -> usize {
    let s = format!("udp4:{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port);
    let b = s.as_bytes();
    let n = core::cmp::min(b.len(), out.len());
    out[..n].copy_from_slice(&b[..n]);
    n
}

fn open_udp_bind(local_port: u16) -> Option<usize> {
    let path = format!("/net/udp/bind/{}", local_port);
    call::openat(0, &path, 0x3, 0).ok().map(|fd| fd)
}

fn open_udp_connect(ip: [u8; 4], port: u16) -> Option<usize> {
    let path = format!(
        "/net/udp/connect/{}.{}.{}.{}/{}",
        ip[0], ip[1], ip[2], ip[3], port
    );
    call::openat(0, &path, 0x3, 0).ok().map(|fd| fd)
}

fn send_response(sender: u64, status: u32, fill: impl FnOnce(&mut IpcMessage)) {
    let mut msg = IpcMessage::new(REPLY_MSG_TYPE);
    msg.sender = sender;
    msg.payload[0..4].copy_from_slice(&status.to_le_bytes());
    fill(&mut msg);
    let _ = call::ipc_reply(&msg);
}

fn bind_alias(port_h: usize, label: &str) {
    let p = format!("/srv/strate-webrtc/{}", label);
    let _ = call::ipc_bind_port(port_h, p.as_bytes());
}

fn extract_label(payload: &[u8]) -> String {
    let len = payload[0] as usize;
    if len == 0 {
        return String::from("default");
    }
    let end = core::cmp::min(1 + len, payload.len());
    let raw = &payload[1..end];
    let mut out = String::new();
    for &b in raw {
        let c = b as char;
        if c.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(c);
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        String::from("default")
    } else {
        out
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    let mut rt = Runtime::new();
    let port_h = call::ipc_create_port(0).unwrap_or_else(|_| call::exit(2));

    let _ = call::ipc_bind_port(port_h, b"/srv/strate-webrtc/bootstrap");
    bind_alias(port_h, "default");
    log("[strate-webrtc] online\n");

    loop {
        let mut udp_activity = false;
        cleanup_expired(&mut rt, now_ns());
        for s in rt.sessions.values_mut() {
            let Some(fd) = s.udp_rx_fd else {
                continue;
            };
            let mut buf = [0u8; 256];
            let Ok(n) = call::read(fd, &mut buf) else {
                continue;
            };
            let n = core::cmp::min(n, buf.len());
            if n == 0 {
                continue;
            }
            udp_activity = true;
            // /net/udp/bind datagram:
            // [family u8][address 16 bytes][port u16 BE][payload...]
            // Only IPv4 peers are supported by the media path.
            if n < 19 || buf[0] != 4 {
                continue;
            }
            let src_ip = [buf[1], buf[2], buf[3], buf[4]];
            let src_port = u16::from_be_bytes([buf[17], buf[18]]);
            let payload = &buf[19..n];

            match s.peer {
                Some(peer) => {
                    if peer != (src_ip, src_port) {
                        continue;
                    }
                    let m = core::cmp::min(payload.len(), 24);
                    s.last_input[..m].copy_from_slice(&payload[..m]);
                    s.last_input_len = m as u8;
                    s.last_frame_seq = s.last_frame_seq.wrapping_add(1);
                }
                None => {
                    // First datagram pins the peer, but only with the session
                    // cookie: b"S9W1" + token (u64 LE).
                    if payload.len() < PEER_COOKIE_LEN
                        || payload[..4] != PEER_COOKIE_MAGIC
                    {
                        continue;
                    }
                    let cookie =
                        u64::from_le_bytes(payload[4..12].try_into().unwrap_or([0u8; 8]));
                    if !ct_eq_u64(cookie, s.token) {
                        continue;
                    }
                    let Some(tx) = open_udp_connect(src_ip, src_port) else {
                        continue;
                    };
                    if let Some(old) = s.udp_tx_fd.replace(tx) {
                        let _ = call::close(old);
                    }
                    s.peer = Some((src_ip, src_port));

                    let mut cand = Candidate {
                        direction: 2,
                        data: [0u8; 38],
                        len: 0,
                    };
                    let clen = encode_endpoint_candidate(src_ip, src_port, &mut cand.data);
                    cand.len = clen as u8;
                    if s.candidates.len() >= MAX_CANDIDATES {
                        let _ = s.candidates.pop_front();
                    }
                    s.candidates.push_back(cand);

                    let rest = &payload[PEER_COOKIE_LEN..];
                    let m = core::cmp::min(rest.len(), 24);
                    s.last_input[..m].copy_from_slice(&rest[..m]);
                    s.last_input_len = m as u8;
                    s.last_frame_seq = s.last_frame_seq.wrapping_add(1);
                }
            }
        }

        let mut msg = IpcMessage::new(0);
        if call::ipc_try_recv(port_h, &mut msg).is_err() {
            if !udp_activity {
                sleep_ms(1);
            }
            continue;
        }

        match msg.msg_type {
            OP_BOOTSTRAP => {
                let label = extract_label(&msg.payload);
                bind_alias(port_h, &label);
                send_response(msg.sender, RESP_OK, |_| {});
            }
            OP_POLICY_REFRESH => {
                refresh_policies(&mut rt);
                send_response(msg.sender, RESP_OK, |_| {});
            }
            OP_SESSION_OPEN => {
                refresh_policies(&mut rt);
                let sid = parse_u32(&msg.payload, 0).unwrap_or(0);
                let force_ro = msg.payload.get(4).copied().unwrap_or(0) != 0;
                let Some(policy) = rt.policies.get(&sid).copied() else {
                    send_response(msg.sender, RESP_NOT_FOUND, |_| {});
                    continue;
                };
                if policy.flags & SILO_FLAG_GRAPHICS == 0 {
                    send_response(msg.sender, RESP_DISABLED, |_| {});
                    continue;
                }
                if policy.flags & SILO_FLAG_WEBRTC_NATIVE == 0 {
                    send_response(msg.sender, RESP_DENIED, |_| {});
                    continue;
                }
                let active_for_sid = rt.sessions.values().filter(|s| s.silo_id == sid).count();
                if rt.sessions.len() >= MAX_SESSIONS
                    || active_for_sid >= policy.max_sessions as usize
                {
                    send_response(msg.sender, RESP_FULL, |_| {});
                    continue;
                }

                let Some(id) = random_session_id(&rt) else {
                    send_response(msg.sender, RESP_FULL, |_| {});
                    continue;
                };
                let t = now_ns();
                let mut flags = policy.flags;
                if force_ro {
                    flags |= SILO_FLAG_GRAPHICS_READ_ONLY;
                }
                let mut token = entropy_u64();
                if token == 0 {
                    token = 1;
                }
                let (udp_rx_fd, local_port) = bind_random_udp(&rt);
                let mut sess = Session::new(
                    id,
                    sid,
                    token,
                    flags,
                    policy.ttl_sec,
                    t,
                    local_port,
                    udp_rx_fd,
                );
                if let Some(ip) = read_local_ipv4() {
                    let mut cand = Candidate {
                        direction: 0,
                        data: [0u8; 38],
                        len: 0,
                    };
                    let clen = encode_endpoint_candidate(ip, local_port, &mut cand.data);
                    cand.len = clen as u8;
                    sess.candidates.push_back(cand);
                }
                rt.sessions.insert(id, sess);

                send_response(msg.sender, RESP_OK, |out| {
                    out.payload[4..12].copy_from_slice(&id.to_le_bytes());
                    out.payload[12..20].copy_from_slice(&token.to_le_bytes());
                    out.payload[20..24].copy_from_slice(&policy.ttl_sec.to_le_bytes());
                });
            }
            OP_SESSION_CLOSE => {
                let Some(id) = parse_u64(&msg.payload, 0) else {
                    send_response(msg.sender, RESP_BAD_REQ, |_| {});
                    continue;
                };
                let status = match session_for(&mut rt, &msg.payload) {
                    Ok(_) => RESP_OK,
                    Err(status) => status,
                };
                if status == RESP_OK {
                    close_session(&mut rt, id);
                }
                send_response(msg.sender, status, |_| {});
            }
            OP_SESSION_PUT_OFFER | OP_SESSION_PUT_ANSWER => {
                let Some(len) = parse_u16(&msg.payload, SESSION_HEADER_LEN) else {
                    send_response(msg.sender, RESP_BAD_REQ, |_| {});
                    continue;
                };
                let len = core::cmp::min(len as usize, 38);
                let data_off = SESSION_HEADER_LEN + 2;
                match session_for(&mut rt, &msg.payload) {
                    Ok(s) => {
                        let dst_off = if msg.msg_type == OP_SESSION_PUT_OFFER {
                            s.offer_len as usize
                        } else {
                            s.answer_len as usize
                        };
                        let n = core::cmp::min(len, MAX_SDP_BYTES.saturating_sub(dst_off));
                        if msg.msg_type == OP_SESSION_PUT_OFFER {
                            s.offer[dst_off..dst_off + n]
                                .copy_from_slice(&msg.payload[data_off..data_off + n]);
                            s.offer_len = (dst_off + n) as u16;
                        } else {
                            s.answer[dst_off..dst_off + n]
                                .copy_from_slice(&msg.payload[data_off..data_off + n]);
                            s.answer_len = (dst_off + n) as u16;
                        }
                        send_response(msg.sender, RESP_OK, |_| {});
                    }
                    Err(status) => send_response(msg.sender, status, |_| {}),
                }
            }
            OP_SESSION_GET_OFFER | OP_SESSION_GET_ANSWER => {
                let Some(offset) = parse_u16(&msg.payload, SESSION_HEADER_LEN) else {
                    send_response(msg.sender, RESP_BAD_REQ, |_| {});
                    continue;
                };
                match session_for(&mut rt, &msg.payload) {
                    Ok(s) => {
                        let (buf, total_len) = if msg.msg_type == OP_SESSION_GET_OFFER {
                            (&s.offer[..], s.offer_len as usize)
                        } else {
                            (&s.answer[..], s.answer_len as usize)
                        };
                        let off = core::cmp::min(offset as usize, total_len);
                        let n = core::cmp::min(38, total_len.saturating_sub(off));
                        send_response(msg.sender, RESP_OK, |out| {
                            out.payload[4..6].copy_from_slice(&(total_len as u16).to_le_bytes());
                            out.payload[6..8].copy_from_slice(&(off as u16).to_le_bytes());
                            out.payload[8..10].copy_from_slice(&(n as u16).to_le_bytes());
                            out.payload[10..10 + n].copy_from_slice(&buf[off..off + n]);
                        });
                    }
                    Err(status) => send_response(msg.sender, status, |_| {}),
                }
            }
            OP_SESSION_ADD_CANDIDATE => {
                let dir = msg.payload[SESSION_HEADER_LEN];
                let len = core::cmp::min(msg.payload[SESSION_HEADER_LEN + 1] as usize, 38);
                let data_off = SESSION_HEADER_LEN + 2;
                match session_for(&mut rt, &msg.payload) {
                    Ok(s) => {
                        if s.candidates.len() >= MAX_CANDIDATES {
                            let _ = s.candidates.pop_front();
                        }
                        let mut c = Candidate {
                            direction: dir,
                            data: [0u8; 38],
                            len: len as u8,
                        };
                        c.data[..len].copy_from_slice(&msg.payload[data_off..data_off + len]);
                        s.candidates.push_back(c);
                        if let Some((ip, port)) =
                            parse_endpoint_candidate(&msg.payload[data_off..data_off + len])
                        {
                            // Never redirect the media path away from the
                            // peer pinned by the cookie handshake.
                            if s.peer.map_or(true, |peer| peer == (ip, port)) {
                                if let Some(new_fd) = open_udp_connect(ip, port) {
                                    if let Some(old) = s.udp_tx_fd.replace(new_fd) {
                                        let _ = call::close(old);
                                    }
                                }
                            }
                        }
                        send_response(msg.sender, RESP_OK, |_| {});
                    }
                    Err(status) => send_response(msg.sender, status, |_| {}),
                }
            }
            OP_SESSION_POP_CANDIDATE => match session_for(&mut rt, &msg.payload) {
                Ok(s) => {
                    if let Some(c) = s.candidates.pop_front() {
                        let n = c.len as usize;
                        send_response(msg.sender, RESP_OK, |out| {
                            out.payload[4] = c.direction;
                            out.payload[5] = c.len;
                            out.payload[6..6 + n].copy_from_slice(&c.data[..n]);
                        });
                    } else {
                        send_response(msg.sender, RESP_NOT_FOUND, |_| {});
                    }
                }
                Err(status) => send_response(msg.sender, status, |_| {}),
            },
            OP_INPUT_EVENT => {
                let n = core::cmp::min(msg.payload[SESSION_HEADER_LEN] as usize, 24);
                let data_off = SESSION_HEADER_LEN + 1;
                match session_for(&mut rt, &msg.payload) {
                    Ok(s) => {
                        if s.flags & SILO_FLAG_GRAPHICS_READ_ONLY != 0 {
                            send_response(msg.sender, RESP_DENIED, |_| {});
                            continue;
                        }
                        s.last_input_len = n as u8;
                        s.last_input[..n]
                            .copy_from_slice(&msg.payload[data_off..data_off + n]);
                        send_response(msg.sender, RESP_OK, |_| {});
                    }
                    Err(status) => send_response(msg.sender, status, |_| {}),
                }
            }
            OP_FRAME_PUSH => {
                let n = core::cmp::min(msg.payload[SESSION_HEADER_LEN] as usize, 38);
                let data_off = SESSION_HEADER_LEN + 1;
                match session_for(&mut rt, &msg.payload) {
                    Ok(s) => {
                        if s.flags & SILO_FLAG_GRAPHICS_READ_ONLY != 0 {
                            send_response(msg.sender, RESP_DENIED, |_| {});
                            continue;
                        }
                        s.last_frame_seq = s.last_frame_seq.wrapping_add(1);
                        let seq = s.last_frame_seq;
                        if let Some(fd) = s.udp_tx_fd {
                            let _ = call::write(fd, &msg.payload[data_off..data_off + n]);
                        }
                        send_response(msg.sender, RESP_OK, |out| {
                            out.payload[4..12].copy_from_slice(&seq.to_le_bytes());
                        });
                    }
                    Err(status) => send_response(msg.sender, status, |_| {}),
                }
            }
            OP_SESSION_INFO => match session_for(&mut rt, &msg.payload) {
                Ok(s) => {
                    send_response(msg.sender, RESP_OK, |out| {
                        out.payload[4..12].copy_from_slice(&s.id.to_le_bytes());
                        out.payload[12..16].copy_from_slice(&s.silo_id.to_le_bytes());
                        out.payload[16..24].copy_from_slice(&s.token.to_le_bytes());
                        out.payload[24..32].copy_from_slice(&s.flags.to_le_bytes());
                        out.payload[32..40].copy_from_slice(&s.expires_at_ns.to_le_bytes());
                        out.payload[40..42].copy_from_slice(&s.udp_local_port.to_le_bytes());
                        out.payload[42] = if s.udp_rx_fd.is_some() { 1 } else { 0 };
                        out.payload[43] = if s.udp_tx_fd.is_some() { 1 } else { 0 };
                    });
                }
                Err(status) => send_response(msg.sender, status, |_| {}),
            },
            _ => send_response(msg.sender, RESP_BAD_REQ, |_| {}),
        }
    }
}
