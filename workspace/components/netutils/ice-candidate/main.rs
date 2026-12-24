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

extern crate alloc;

use alloc::format;
use core::{alloc::Layout, panic::PanicInfo};
use strat9_abi::ip::parse_ipv4_literal;
use ice_candidate::{parse_stun_binding, parse_u16_decimal};
use strat9_syscall::{call, data::TimeSpec, number};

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
    Ok(n.min(buf.len()))
}

fn scheme_open(path: &str, flags: usize) -> Result<usize, ()> {
    call::openat(0, path, flags, 0).map_err(|_| ())
}

fn resolve_target<'a>(target: &'a str, resolved_buf: &'a mut [u8; 64]) -> Option<&'a str> {
    if parse_ipv4_literal(target).is_some() {
        return Some(target);
    }
    let path = format!("/net/resolve/{}", target);
    let fd = scheme_open(&path, O_RDONLY).ok()?;
    let mut tries = 0u32;
    let n = loop {
        match call::read(fd, resolved_buf) {
            Ok(k) => break k.min(resolved_buf.len()),
            Err(e) if e.to_errno() == 11 && tries < 260 => {
                tries += 1;
                sleep_ms(50);
            }
            Err(_) => {
                let _ = call::close(fd);
                return None;
            }
        }
    };
    let _ = call::close(fd);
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
    // STUN requires a 96-bit unpredictable transaction ID; predictable
    // timestamps would let an off-path attacker forge a binding response.
    let mut txid = [0u8; 12];
    let filled = matches!(call::getrandom(&mut txid, 0), Ok(12));
    if !filled {
        // Fallback: mix the clock with the process identity bytes; never all
        // zero so the txid remains non-degenerate.
        let now = unsafe { strat9_syscall::syscall0(number::SYS_CLOCK_GETTIME) }
            .unwrap_or(0) as u64;
        let mix = now ^ 0x9E37_79B9_7F4A_7C15;
        txid[0..8].copy_from_slice(&mix.to_be_bytes());
        txid[8..12].copy_from_slice(&[0x53, 0x49, 0x4C, 0x4F]);
    }
    if txid.iter().all(|&b| b == 0) {
        txid[11] = 1;
    }
    req[8..20].copy_from_slice(&txid);

    let fd = match scheme_open(&path, O_RDWR) {
        Ok(fd) => fd,
        Err(_) => {
            log("[ice-candidate] stun open failed\n");
            call::exit(2);
        }
    };

    if call::write(fd as usize, &req).is_err() {
        log("[ice-candidate] stun send failed\n");
        let _ = call::close(fd as usize);
        call::exit(2);
    }

    let mut resp = [0u8; 128];
    let mut mapped: Option<([u8; 4], u16)> = None;
    let mut tries = 0usize;
    while tries < 50 {
        tries += 1;
        if let Ok(n) = call::read(fd as usize, &mut resp) {
            let n = n.min(resp.len());
            if n > 0 {
                mapped = parse_stun_binding(&resp[..n], &txid);
                if mapped.is_some() {
                    break;
                }
            }
        }
        sleep_ms(20);
    }

    let mut local_ip_buf = [0u8; 64];
    if let Some(local_ip) = read_local_ip(&mut local_ip_buf) {
        // RFC 8445 §5.1.1: use port 0 when the actual bound port is not known.
        let host = format!(
            "candidate:1 1 UDP {} {} 0 typ host\r\n",
            ICE_HOST_PRIORITY, local_ip
        );
        log(&host);
    }

    if let Some((ip, port)) = mapped {
        let srflx = format!(
            // RFC 8445 §5.1.1: rport 0 when the reflexive base port is not tracked.
            "candidate:2 1 UDP {} {}.{}.{}.{} {} typ srflx raddr 0.0.0.0 rport 0\r\n",
            ICE_SRFLX_PRIORITY, ip[0], ip[1], ip[2], ip[3], port
        );
        log(&srflx);
        let _ = call::close(fd as usize);
        call::exit(0);
    }

    log("[ice-candidate] no srflx candidate\n");
    let _ = call::close(fd as usize);
    call::exit(3)
}
