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

//! ping : ICMP echo utility for strat9-os
//!
//! Sends ICMP echo requests by writing to `/net/ping/<target_ip>` and reads
//! replies from the same scheme path.  The actual ICMP socket is driven by
//! the `strate-net` silo via smoltcp; this tool is a thin userspace wrapper.
//!
//! Usage:  ping [-6] [-c count] [ip|hostname] [count]
//!
//! All I/O is done through Plan 9–style schemes (no BSD sockets).

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use core::{alloc::Layout, fmt::Write, panic::PanicInfo};
use strat9_abi::ip::{
    is_ipv4_literal_candidate, is_ipv6_literal_candidate, parse_ipv4_literal, parse_ipv6_literal,
};
use strat9_syscall::{call, data::TimeSpec, number};

// ===========================================================================
// Minimal bump allocator
// ===========================================================================

alloc_freelist::define_freelist_allocator!(pub struct BumpAllocator; heap_size = 64 * 1024;);

#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    log("[ping] OOM\n");
    call::exit(12)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("ping", info)
}

// ===========================================================================
// Helpers
// ===========================================================================

/// Implements log.
fn log(msg: &str) {
    let _ = call::write(1, msg.as_bytes());
}

/// Implements log u32.
fn log_u32(val: u32) {
    let mut buf = [0u8; 12];
    let s = u32_to_str(val, &mut buf);
    log(s);
}

/// Logs a duration in microseconds as milliseconds with three decimals
/// (no truncation of the sub-millisecond part).
fn log_rtt_us(us: u64) {
    log_u32((us / 1000) as u32);
    log(".");
    let frac = us % 1000;
    if frac < 100 {
        log("0");
    }
    if frac < 10 {
        log("0");
    }
    log_u32(frac as u32);
}

/// Implements u32 to str.
fn u32_to_str(mut val: u32, buf: &mut [u8; 12]) -> &str {
    if val == 0 {
        return "0";
    }
    let mut i = buf.len();
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { core::str::from_utf8_unchecked(&buf[i..]) }
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}
impl core::fmt::Write for BufWriter<'_> {
    /// Writes str.
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

/// Implements clock ns.
fn clock_ns() -> u64 {
    unsafe { strat9_syscall::syscall0(number::SYS_CLOCK_GETTIME) }
        .map(|v| v as u64)
        .unwrap_or(0)
}

/// Implements sleep ms.
fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let _ = unsafe {
        strat9_syscall::syscall2(number::SYS_NANOSLEEP, &req as *const TimeSpec as usize, 0)
    };
}

/// Open a scheme file, return fd.
fn scheme_open(path: &str) -> Result<usize, ()> {
    call::openat(0, path, 0x3, 0).map(|fd| fd).map_err(|_| ())
}

/// Write to an open scheme fd, return bytes written.
fn scheme_write_fd(fd: usize, data: &[u8]) -> Result<usize, ()> {
    call::write(fd, data).map_err(|_| ())
}

/// Read from an open scheme fd, return bytes read.
fn scheme_read_fd(fd: usize, buf: &mut [u8]) -> Result<usize, ()> {
    match call::read(fd, buf) {
        Ok(n) if n <= buf.len() => Ok(n),
        _ => Err(()),
    }
}

/// Close a scheme fd.
fn scheme_close(fd: usize) {
    let _ = call::close(fd);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddressFamily {
    Ipv4,
    Ipv6,
}

struct ResolvedTarget<'a> {
    addr: &'a str,
    family: AddressFamily,
}

enum ResolveError {
    InvalidLiteral(AddressFamily),
    ResolveFailed,
    FamilyMismatch {
        requested: AddressFamily,
        actual: AddressFamily,
    },
}

fn family_flag(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "-4",
        AddressFamily::Ipv6 => "-6",
    }
}

fn family_name(family: AddressFamily) -> &'static str {
    match family {
        AddressFamily::Ipv4 => "IPv4",
        AddressFamily::Ipv6 => "IPv6",
    }
}

fn apply_family_constraint(
    requested: Option<AddressFamily>,
    actual: AddressFamily,
) -> Result<(), ResolveError> {
    match requested {
        Some(expected) if expected != actual => Err(ResolveError::FamilyMismatch {
            requested: expected,
            actual,
        }),
        _ => Ok(()),
    }
}

fn resolve_target<'a>(
    target: &'a str,
    requested_family: Option<AddressFamily>,
    resolved_buf: &'a mut [u8; 64],
) -> Result<ResolvedTarget<'a>, ResolveError> {
    if parse_ipv4_literal(target).is_some() {
        apply_family_constraint(requested_family, AddressFamily::Ipv4)?;
        return Ok(ResolvedTarget {
            addr: target,
            family: AddressFamily::Ipv4,
        });
    }
    if parse_ipv6_literal(target).is_some() {
        apply_family_constraint(requested_family, AddressFamily::Ipv6)?;
        return Ok(ResolvedTarget {
            addr: target,
            family: AddressFamily::Ipv6,
        });
    }
    if is_ipv4_literal_candidate(target) {
        return Err(ResolveError::InvalidLiteral(AddressFamily::Ipv4));
    }
    if is_ipv6_literal_candidate(target) {
        return Err(ResolveError::InvalidLiteral(AddressFamily::Ipv6));
    }

    let mut path_buf = [0u8; 128];
    let path_len = {
        let mut pw = BufWriter {
            buf: &mut path_buf,
            pos: 0,
        };
        let _ = write!(pw, "/net/resolve/{}", target);
        pw.pos
    };
    let path =
        core::str::from_utf8(&path_buf[..path_len]).map_err(|_| ResolveError::ResolveFailed)?;
    let fd = scheme_open(path).map_err(|_| ResolveError::ResolveFailed)?;
    // `/net/resolve/<name>` is asynchronous: the first reads return EAGAIN
    // while the DNS query is in flight (deadline ~12 s in the silo).
    let mut tries = 0u32;
    let n = loop {
        match call::read(fd, resolved_buf) {
            Ok(k) => break k.min(resolved_buf.len()),
            Err(e) if e.to_errno() == 11 && tries < 260 => {
                tries += 1;
                sleep_ms(50);
            }
            Err(_) => {
                scheme_close(fd);
                return Err(ResolveError::ResolveFailed);
            }
        }
    };
    scheme_close(fd);
    if n == 0 {
        return Err(ResolveError::ResolveFailed);
    }
    let end = resolved_buf[..n]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(n);
    if end == 0 {
        return Err(ResolveError::ResolveFailed);
    }
    let resolved =
        core::str::from_utf8(&resolved_buf[..end]).map_err(|_| ResolveError::ResolveFailed)?;
    if parse_ipv4_literal(resolved).is_some() {
        apply_family_constraint(requested_family, AddressFamily::Ipv4)?;
        Ok(ResolvedTarget {
            addr: resolved,
            family: AddressFamily::Ipv4,
        })
    } else if parse_ipv6_literal(resolved).is_some() {
        apply_family_constraint(requested_family, AddressFamily::Ipv6)?;
        Ok(ResolvedTarget {
            addr: resolved,
            family: AddressFamily::Ipv6,
        })
    } else {
        Err(ResolveError::ResolveFailed)
    }
}

fn print_usage() {
    log("Usage: ping [-4|-6] [-c count] [target] [count]\n");
    log("       ping -h | --help\n");
    log("Options:\n");
    log("  -4           Require IPv4\n");
    log("  -6           Require IPv6\n");
    log("  -c <count>   Send count requests (default: 4)\n");
    log("  -h, --help   Show this help\n");
}

fn copy_target(dst: &mut [u8; 64], value: &str) -> usize {
    let mut len = value.len().min(dst.len() - 1);
    while len > 0 && !value.is_char_boundary(len) {
        len -= 1;
    }
    dst[..len].copy_from_slice(&value.as_bytes()[..len]);
    len
}

fn read_default_target(family: Option<AddressFamily>, target: &mut [u8; 64]) -> Option<usize> {
    let mut gateway_buf = [0u8; 64];
    let path = if family == Some(AddressFamily::Ipv6) {
        "/net/ip6/gateway"
    } else {
        "/net/gateway"
    };
    let n = scheme_open(path)
        .and_then(|fd| {
            let r = scheme_read_fd(fd, &mut gateway_buf);
            scheme_close(fd);
            r
        })
        .ok()?;
    if n == 0 {
        return None;
    }

    let end = gateway_buf[..n]
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(n);
    if end == 0 {
        return None;
    }

    let gateway = &gateway_buf[..end];
    if gateway == b"0.0.0.0" || gateway == b"::" {
        return None;
    }

    let gateway_str = core::str::from_utf8(gateway).ok()?;
    Some(copy_target(target, gateway_str))
}

// ===========================================================================
//  Minimal argument parsing
// ===========================================================================

struct PingArgs {
    target: [u8; 64],
    target_len: usize,
    count: u32,
    family: Option<AddressFamily>,
}

/// Maximum bytes scanned for one argv string (prevents unbounded scans on a
/// malformed or unterminated argument vector).
const ARG_MAX_BYTES: usize = 512;
/// Maximum argv entries parsed from the initial stack.
const ARG_MAX_COUNT: usize = 64;

/// Convert a null-terminated C string pointer to a UTF-8 `&'static str`.
///
/// # Safety
/// `ptr` must point to a readable byte sequence that remains valid for the
/// lifetime of the process (true for argv pointers on the initial user stack).
/// Returns `None` when the string is not NUL-terminated within
/// [`ARG_MAX_BYTES`] or is not valid UTF-8.
unsafe fn cstr_to_str(ptr: *const u8) -> Option<&'static str> {
    let mut len = 0usize;
    while len < ARG_MAX_BYTES {
        if *ptr.add(len) == 0 {
            let bytes = core::slice::from_raw_parts(ptr, len);
            return core::str::from_utf8(bytes).ok();
        }
        len += 1;
    }
    None
}

fn arg_at(argv: *const *const u8, index: usize) -> Option<&'static str> {
    unsafe { cstr_to_str(*argv.add(index)) }
}

fn usage_error_exit() -> ! {
    print_usage();
    call::exit(1)
}

/// Parse an ASCII decimal string into a `u32`.
fn str_to_u32(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in s.as_bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

/// Build `PingArgs` from the SysV initial user stack.
///
/// Supported forms:
/// - `ping <target> [count]`
/// - `ping -c <count> [target]`
/// - `ping -6 ...`
/// - `ping -h|--help`
fn parse_args_from_stack(argc: usize, argv: *const *const u8) -> PingArgs {
    let mut target = [0u8; 64];
    let mut target_len = 0usize;
    let mut count = 4u32;
    let mut family: Option<AddressFamily> = None;
    let mut positional_count_set = false;

    let mut i = 1usize;
    while i < argc {
        let Some(arg) = arg_at(argv, i) else {
            log("ping: invalid argument string\n");
            usage_error_exit();
        };
        match arg {
            "-h" | "--help" => {
                print_usage();
                call::exit(0);
            }
            "-4" => {
                family = Some(AddressFamily::Ipv4);
            }
            "-6" => {
                family = Some(AddressFamily::Ipv6);
            }
            "-c" => {
                i += 1;
                if i >= argc {
                    log("ping: missing value for -c\n");
                    usage_error_exit();
                }
                let Some(count_arg) = arg_at(argv, i) else {
                    log("ping: invalid argument string\n");
                    usage_error_exit();
                };
                let Some(parsed) = str_to_u32(count_arg) else {
                    log("ping: invalid count: ");
                    log(count_arg);
                    log("\n");
                    call::exit(1);
                };
                count = parsed;
            }
            _ if arg.starts_with('-') => {
                log("ping: unknown option: ");
                log(arg);
                log("\n");
                print_usage();
                call::exit(1);
            }
            _ if target_len == 0 => {
                target_len = copy_target(&mut target, arg);
            }
            _ if !positional_count_set => {
                let Some(parsed) = str_to_u32(arg) else {
                    log("ping: unexpected argument: ");
                    log(arg);
                    log("\n");
                    print_usage();
                    call::exit(1);
                };
                count = parsed;
                positional_count_set = true;
            }
            _ => {
                log("ping: unexpected argument: ");
                log(arg);
                log("\n");
                print_usage();
                call::exit(1);
            }
        }

        i += 1;
    }

    if target_len == 0 {
        target_len = match read_default_target(family, &mut target) {
            Some(len) => len,
            None => {
                log("ping: no target specified and no default gateway configured\n");
                usage_error_exit();
            }
        };
    }

    PingArgs {
        target,
        target_len,
        count,
        family,
    }
}

// ===========================================================================
// Ping implementation
// ===========================================================================

// Wire format of the `/net/ping/<ip>` scheme:
// Write: seq(u16 LE) : strate-net timestamps the request itself.
// Read:  seq(u16 LE) + rtt_us(u64 LE) = 10 bytes.
// A padded `#[repr(C)]` request struct used to be sent as raw bytes, which
// read uninitialised padding. Only the sequence number is consumed.

/// Entry point: captures the initial RSP (= SysV stack pointer) and calls
/// `start_impl`. Using a naked function guarantees that no prologue has
/// modified RSP before we pass it as `rdi`.
#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn _start() -> ! {
    // At entry via iretq: RSP = boot_sp from the ELF loader.
    // SysV layout: [RSP] = argc, [RSP+8] = argv[0] ptr, ...
    core::arch::naked_asm!(
        "mov rdi, rsp",   // pass initial stack pointer as first arg
        "call {f}",
        "ud2",
        f = sym start_impl,
    );
}

/// Main program logic; called from the naked `_start` trampoline.
///
/// `initial_sp` is the SysV stack pointer captured before any prologue code
/// has run, so `*initial_sp` == argc and `*(initial_sp + 1)` == argv[0].
extern "C" fn start_impl(initial_sp: *const u64) -> ! {
    let argc = unsafe { *initial_sp } as usize;
    if argc > ARG_MAX_COUNT {
        log("ping: too many arguments\n");
        call::exit(1);
    }
    let argv = unsafe { initial_sp.add(1) as *const *const u8 };
    let args = parse_args_from_stack(argc, argv);
    let raw_target = match core::str::from_utf8(&args.target[..args.target_len]) {
        Ok(target) => target,
        Err(_) => {
            log("ping: invalid target\n");
            call::exit(1);
        }
    };
    let mut resolved_buf = [0u8; 64];
    let target = match resolve_target(raw_target, args.family, &mut resolved_buf) {
        Ok(target) => target,
        Err(ResolveError::InvalidLiteral(family)) => {
            log("ping: invalid ");
            log(family_name(family));
            log(" address: ");
            log(raw_target);
            log("\n");
            call::exit(1);
        }
        Err(ResolveError::ResolveFailed) => {
            log("ping: cannot resolve host: ");
            log(raw_target);
            log("\n");
            call::exit(1);
        }
        Err(ResolveError::FamilyMismatch { requested, actual }) => {
            log("ping: ");
            log(family_flag(requested));
            log(" requires an ");
            log(family_name(requested));
            log(" target, but got ");
            log(family_name(actual));
            log("\n");
            call::exit(1);
        }
    };

    log("PING ");
    log(target.addr);
    log(", sending ");
    log_u32(args.count);
    log(" ICMP now\n");

    // Build the scheme path: /net/ping/<ip> or /net/ping6/<ip>
    let mut path_buf = [0u8; 128];
    let mut pw = BufWriter {
        buf: &mut path_buf,
        pos: 0,
    };
    let scheme_name = match target.family {
        AddressFamily::Ipv4 => "ping",
        AddressFamily::Ipv6 => "ping6",
    };
    let _ = write!(pw, "/net/{}/{}", scheme_name, target.addr);
    let path_len = pw.pos;
    let path = unsafe { core::str::from_utf8_unchecked(&path_buf[..path_len]) };

    // Open the scheme fd once and reuse for all pings (avoids open/close per packet).
    let fd = match scheme_open(path) {
        Ok(fd) => fd,
        Err(()) => {
            log("ping: cannot open ");
            log(path);
            log("\n");
            call::exit(1);
        }
    };

    const PING_TIMEOUT_MS: u64 = 5_000;
    const POLL_INTERVAL_MS: u64 = 100;

    let mut sent: u32 = 0;
    let mut received: u32 = 0;
    let mut min_rtt_us: u64 = u64::MAX;
    let mut max_rtt_us: u64 = 0;
    let mut total_rtt_us: u64 = 0;

    for seq in 0..args.count {
        // Build the request payload: only the sequence number is consumed.
        let req_bytes = (seq as u16).to_le_bytes();

        const MAX_TRIES: u32 = (PING_TIMEOUT_MS / POLL_INTERVAL_MS) as u32;
        let mut wrote = false;
        let write_deadline_ns = clock_ns().saturating_add(PING_TIMEOUT_MS * 1_000_000);
        let mut write_tries = 0u32;
        while clock_ns() < write_deadline_ns && write_tries < MAX_TRIES {
            log("[pt] wr ");
            if scheme_write_fd(fd, &req_bytes).is_ok() {
                wrote = true;
                log("ok\n");
                break;
            }
            write_tries += 1;
            log(".");
            // NOTE: do NOT read-drain here : with a persistent FD, a drain
            // would consume replies from previously sent pings, losing them.
            sleep_ms(POLL_INTERVAL_MS);
        }

        if !wrote {
            // Nothing left the host: not a transmitted packet.
            log("  Request timeout (write failed): seq=");
            log_u32(seq);
            log("\n");
            continue;
        }
        sent += 1;

        log("[pt] rd ");
        let mut got_reply = false;
        let read_deadline_ns = clock_ns().saturating_add(PING_TIMEOUT_MS * 1_000_000);
        let mut read_tries = 0u32;
        // Stale replies consume queue entries but do not delay the next clock
        // check; cap total loop iterations so a dead clock cannot spin forever.
        let mut loop_guard = 0u32;
        while clock_ns() < read_deadline_ns
            && read_tries < MAX_TRIES
            && loop_guard < MAX_TRIES * 4
        {
            loop_guard += 1;
            let mut reply_buf = [0u8; 64];
            match scheme_read_fd(fd, &mut reply_buf) {
                Ok(n) if n >= 10 => {
                    // Use the RTT computed by strate-net (accurate ICMP-level timing),
                    // not a local timestamp which would include IPC overhead.
                    let reply_seq = u16::from_le_bytes([reply_buf[0], reply_buf[1]]);
                    let rtt_us =
                        u64::from_le_bytes(reply_buf[2..10].try_into().unwrap_or([0u8; 8]));
                    if reply_seq != seq as u16 {
                        // Late reply for an earlier request: consume and drop it.
                        log("stale ");
                        continue;
                    }
                    log("rep\n");
                    log("  Reply from ");
                    log(target.addr);
                    log(": seq=");
                    log_u32(reply_seq as u32);
                    log(" time=");
                    log_rtt_us(rtt_us);
                    log("ms\n");

                    received += 1;
                    total_rtt_us += rtt_us;
                    if rtt_us < min_rtt_us {
                        min_rtt_us = rtt_us;
                    }
                    if rtt_us > max_rtt_us {
                        max_rtt_us = rtt_us;
                    }
                    got_reply = true;
                    break;
                }
                Ok(0) => {
                    read_tries += 1;
                    log(".");
                    sleep_ms(POLL_INTERVAL_MS);
                }
                _ => {
                    read_tries += 1;
                    log("x");
                    sleep_ms(POLL_INTERVAL_MS);
                }
            }
        }

        if !got_reply {
            log("[pt] rto\n");
            log("  Request timeout: seq=");
            log_u32(seq);
            log("\n");
        }

        if seq + 1 < args.count {
            sleep_ms(900); // ~1s interval
        }
    }

    // Statistics
    log("\n--- ");
    log(target.addr);
    log(" ping statistics ---\n");
    log_u32(sent);
    log(" packets transmitted, ");
    log_u32(received);
    log(" received");
    if sent > 0 {
        let loss = ((sent - received) * 100) / sent;
        log(", ");
        log_u32(loss);
        log("% packet loss");
    }
    log("\n");

    if received > 0 {
        let avg = (total_rtt_us + received as u64 / 2) / received as u64;
        log("rtt min/avg/max = ");
        log_rtt_us(min_rtt_us);
        log("/");
        log_rtt_us(avg);
        log("/");
        log_rtt_us(max_rtt_us);
        log(" ms\n");
    }

    scheme_close(fd);
    call::exit(0)
}
