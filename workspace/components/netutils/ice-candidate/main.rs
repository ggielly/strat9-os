#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use alloc::format;
use core::{alloc::Layout, panic::PanicInfo};
use strat9_abi::ip::{parse_ipv4_literal, parse_ipv6_literal};
use strat9_syscall::{call, data::TimeSpec, number, CLOCK_MONOTONIC};

/// Default STUN host used when /net/stun-config is absent or unreadable.
const DEFAULT_STUN_HOST: &str = "stun.l.google.com";
/// Default STUN port used when /net/stun-config does not specify one.
const DEFAULT_STUN_PORT: u16 = 19302;

// RFC 8445 §5.1.2 priority formula: (type_preference << 24) | (local_preference << 8) | (256 - component_id)
// host type_pref=126, srflx type_pref=100; local_pref=65535 (single interface); comp_id=1.
const ICE_HOST_PRIORITY: u32 = (126u32 << 24) | (65535u32 << 8) | (256 - 1);
const ICE_SRFLX_PRIORITY: u32 = (100u32 << 24) | (65535u32 << 8) | (256 - 1);

/// File open flags used with openat.
const O_RDONLY: usize = 0x1;
const O_RDWR: usize = 0x3;

alloc_freelist::define_freelist_allocator!(pub struct BumpAllocator; heap_size = 64 * 1024;);

#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
fn alloc_error(_layout: Layout) -> ! {
    let _ = call::write(1, b"[ice-candidate] OOM\n");
    call::exit(12)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("ice-candidate", info)
}

fn log(msg: &str) {
    let _ = call::write(1, msg.as_bytes());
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

fn scheme_read(path: &str, buf: &mut [u8]) -> Result<usize, ()> {
    let fd = call::openat(0, path, O_RDONLY, 0).map_err(|_| ())?;
    let n = call::read(fd as usize, buf).map_err(|_| {
        let _ = call::close(fd as usize);
    })?;
    let _ = call::close(fd as usize);
    Ok(n)
}

fn scheme_open(path: &str, flags: usize) -> Result<usize, ()> {
    call::openat(0, path, flags, 0).map_err(|_| ())
}

fn clock_ns() -> u64 {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if call::clock_gettime(CLOCK_MONOTONIC, &mut ts).is_ok() {
        ts.to_nanos()
    } else {
        0
    }
}

/// Returns a 64-bit value from the kernel CSPRNG, with a clock/stack-address
/// fallback if `getrandom` is unavailable.
fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    if let Ok(8) = call::getrandom(&mut buf, 0) {
        return u64::from_le_bytes(buf);
    }
    let mut x = clock_ns() ^ (&buf as *const _ as u64).rotate_left(17);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51afd7ed558ccd);
    x ^= x >> 33;
    x.wrapping_mul(0xc4ceb9fe1a85ec53) ^ (x >> 29)
}

/// Fills a STUN transaction id from the kernel CSPRNG.
fn random_txid(txid: &mut [u8; 12]) {
    if let Ok(12) = call::getrandom(txid, 0) {
        return;
    }
    let mut off = 0usize;
    while off < txid.len() {
        let v = random_u64().to_le_bytes();
        let n = core::cmp::min(8, txid.len() - off);
        txid[off..off + n].copy_from_slice(&v[..n]);
        off += n;
    }
}

fn resolve_target<'a>(target: &'a str, resolved_buf: &'a mut [u8; 64]) -> Option<&'a str> {
    if parse_ipv4_literal(target).is_some() {
        return Some(target);
    }
    let path = format!("/net/resolve/{}", target);
    let n = scheme_read(&path, resolved_buf).ok()?;
    if n == 0 {
        return None;
    }
    let end = resolved_buf[..n]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(n);
    if end == 0 {
        return None;
    }
    let resolved = core::str::from_utf8(&resolved_buf[..end]).ok()?;
    if parse_ipv4_literal(resolved).is_some() {
        Some(resolved)
    } else {
        None
    }
}

fn parse_u16_decimal(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v: u16 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add((b - b'0') as u16)?;
    }
    Some(v)
}

/// Read STUN configuration from /net/stun-config.
///
/// Accepted formats (newline-terminated):
///   host          : uses DEFAULT_STUN_PORT
///   host:port     : overrides both host and port
///
/// On any parse or I/O error the defaults are returned unchanged.
fn read_stun_config<'a>(host_buf: &'a mut [u8; 253], port_out: &mut u16) -> &'a str {
    let mut raw = [0u8; 260];
    let n = match scheme_read("/net/stun-config", &mut raw) {
        Ok(n) if n > 0 => n,
        _ => return DEFAULT_STUN_HOST,
    };
    // Trim trailing whitespace / newlines.
    let mut end = n;
    while end > 0 && (raw[end - 1] == b'\n' || raw[end - 1] == b'\r' || raw[end - 1] == b' ') {
        end -= 1;
    }
    let line = &raw[..end];
    // Find the last ':' to split host from optional port.
    let colon = line.iter().rposition(|&b| b == b':');
    let (host_bytes, port_bytes) = if let Some(pos) = colon {
        (&line[..pos], Some(&line[pos + 1..]))
    } else {
        (line, None)
    };
    if host_bytes.is_empty() || host_bytes.len() > 253 {
        return DEFAULT_STUN_HOST;
    }
    if let Some(pb) = port_bytes {
        if let Some(p) = parse_u16_decimal(pb) {
            *port_out = p;
        } else {
            return DEFAULT_STUN_HOST;
        }
    }
    host_buf[..host_bytes.len()].copy_from_slice(host_bytes);
    match core::str::from_utf8(&host_buf[..host_bytes.len()]) {
        Ok(s) => s,
        Err(_) => DEFAULT_STUN_HOST,
    }
}

fn read_local_ip<'a>(out: &'a mut [u8; 64]) -> Option<&'a str> {
    let n = scheme_read("/net/address", out).ok()?;
    if n == 0 {
        return None;
    }
    let mut end = out[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    if let Some(slash) = out[..end].iter().position(|&b| b == b'/') {
        end = slash;
    }
    if end == 0 {
        return None;
    }
    let ip = core::str::from_utf8(&out[..end]).ok()?;
    if parse_ipv4_literal(ip).is_some() {
        Some(ip)
    } else {
        None
    }
}

fn parse_stun_binding(resp: &[u8], txid: &[u8; 12]) -> Option<([u8; 4], u16)> {
    if resp.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([resp[0], resp[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    if msg_len + 20 > resp.len() {
        return None;
    }
    if resp[4..8] != [0x21, 0x12, 0xA4, 0x42] {
        return None;
    }
    if resp[8..20] != txid[..] {
        return None;
    }
    let mut off = 20usize;
    let end = 20 + msg_len;
    while off + 4 <= end && off + 4 <= resp.len() {
        let attr_ty = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let attr_len = u16::from_be_bytes([resp[off + 2], resp[off + 3]]) as usize;
        let val_off = off + 4;
        let val_end = val_off + attr_len;
        if val_end > end || val_end > resp.len() {
            return None;
        }
        if attr_ty == 0x0020 && attr_len >= 8 {
            if resp[val_off + 1] != 0x01 {
                return None;
            }
            let xport = u16::from_be_bytes([resp[val_off + 2], resp[val_off + 3]]);
            let port = xport ^ 0x2112;
            let ip = [
                resp[val_off + 4] ^ 0x21,
                resp[val_off + 5] ^ 0x12,
                resp[val_off + 6] ^ 0xA4,
                resp[val_off + 7] ^ 0x42,
            ];
            return Some((ip, port));
        }
        if attr_ty == 0x0001 && attr_len >= 8 {
            if resp[val_off + 1] != 0x01 {
                return None;
            }
            let port = u16::from_be_bytes([resp[val_off + 2], resp[val_off + 3]]);
            let ip = [
                resp[val_off + 4],
                resp[val_off + 5],
                resp[val_off + 6],
                resp[val_off + 7],
            ];
            return Some((ip, port));
        }
        let pad = (4 - (attr_len % 4)) % 4;
        off = val_end + pad;
    }
    None
}

/// Reads the first IPv6 address from `/net/ip6/address`.
fn read_local_ip6<'a>(out: &'a mut [u8; 64]) -> Option<&'a str> {
    let n = scheme_read("/net/ip6/address", out).ok()?;
    if n == 0 {
        return None;
    }
    let mut end = out[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    if let Some(slash) = out[..end].iter().position(|&b| b == b'/') {
        end = slash;
    }
    if end == 0 {
        return None;
    }
    let ip = core::str::from_utf8(&out[..end]).ok()?;
    if parse_ipv6_literal(ip).is_none() {
        return None;
    }
    // A link-local address without a scope id is not a usable candidate.
    let lower = ip.to_ascii_lowercase();
    if lower.starts_with("fe80") || lower == "::" {
        return None;
    }
    Some(ip)
}

/// Binds a UDP port used for the host candidates and holds it for the process
/// lifetime.  The scheme API does not expose the local port of a connected UDP
/// socket, so this real bound port is used instead of an invalid port 0.
fn bind_host_candidate() -> Option<(usize, u16)> {
    for _ in 0..32 {
        let port = 49_152u16 + (random_u64() % 16_384) as u16;
        let path = format!("/net/udp/bind/{}", port);
        if let Ok(fd) = scheme_open(&path, O_RDWR) {
            return Some((fd, port));
        }
    }
    None
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut stun_port: u16 = DEFAULT_STUN_PORT;
    let mut stun_host_buf = [0u8; 253];
    let stun_host = read_stun_config(&mut stun_host_buf, &mut stun_port);
    let mut resolved = [0u8; 64];
    let Some(stun_ip) = resolve_target(stun_host, &mut resolved) else {
        log("[ice-candidate] resolve failed\n");
        call::exit(1);
    };

    let path = format!("/net/udp/connect/{}/{}", stun_ip, stun_port);
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
    req[2..4].copy_from_slice(&0u16.to_be_bytes());
    req[4..8].copy_from_slice(&0x2112A442u32.to_be_bytes());
    let mut txid = [0u8; 12];
    random_txid(&mut txid);
    req[8..20].copy_from_slice(&txid);

    let fd = match scheme_open(&path, O_RDWR) {
        Ok(fd) => fd,
        Err(_) => {
            log("[ice-candidate] stun open failed\n");
            call::exit(2);
        }
    };

    // RFC 5389 retransmission: 500 ms, then doubling, same transaction id.
    // 548 bytes covers a full STUN response with common attributes.
    let mut resp = [0u8; 548];
    let mut mapped: Option<([u8; 4], u16)> = None;
    for attempt in 0..4u32 {
        if call::write(fd as usize, &req).is_err() {
            log("[ice-candidate] stun send failed\n");
            break;
        }
        let wait_ms = 500u64 << attempt;
        let deadline = clock_ns().saturating_add(wait_ms * 1_000_000);
        while clock_ns() < deadline {
            if let Ok(n) = call::read(fd as usize, &mut resp) {
                if n > 0 {
                    if let Some(m) = parse_stun_binding(&resp[..n], &txid) {
                        mapped = Some(m);
                        break;
                    }
                }
            }
            sleep_ms(20);
        }
        if mapped.is_some() {
            break;
        }
    }

    // Host candidates: the bound probe socket provides a real port.
    let host_bind = bind_host_candidate();
    if let Some((_host_fd, host_port)) = host_bind {
        let mut local_ip_buf = [0u8; 64];
        if let Some(local_ip) = read_local_ip(&mut local_ip_buf) {
            let host = format!(
                "candidate:1 1 UDP {} {} {} typ host\r\n",
                ICE_HOST_PRIORITY, local_ip, host_port
            );
            log(&host);
        }
        let mut local_ip6_buf = [0u8; 64];
        if let Some(local_ip6) = read_local_ip6(&mut local_ip6_buf) {
            let host6 = format!(
                "candidate:1 1 UDP {} {} {} typ host\r\n",
                ICE_HOST_PRIORITY, local_ip6, host_port
            );
            log(&host6);
        }
    } else {
        log("[ice-candidate] host candidate skipped: no UDP port available\n");
    }

    if let Some((ip, port)) = mapped {
        let srflx = format!(
            // rport 0: the reflexive base port is not tracked.
            "candidate:2 1 UDP {} {}.{}.{}.{} {} typ srflx raddr 0.0.0.0 rport 0\r\n",
            ICE_SRFLX_PRIORITY, ip[0], ip[1], ip[2], ip[3], port
        );
        log(&srflx);
        let _ = call::close(fd as usize);
        if let Some((host_fd, _)) = host_bind {
            let _ = call::close(host_fd);
        }
        call::exit(0);
    }

    log("[ice-candidate] no srflx candidate\n");
    let _ = call::close(fd as usize);
    if let Some((host_fd, _)) = host_bind {
        let _ = call::close(host_fd);
    }
    call::exit(3)
}
