//! dhcp-client – DHCP status monitor for strat9-os
//!
//! This is **not** a full DHCP client.  The actual DHCP exchange is performed
//! by the `strate-net` silo (via smoltcp's DHCPv4 socket).  `dhcp-client` simply
//! polls the `/net/ip`, `/net/gateway`, `/net/route` and `/net/dns` scheme files until a
//! valid address is obtained, then prints the result to the console.
//!
//! All I/O is done through Plan 9–style schemes – no BSD sockets.

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

extern crate alloc;

use core::{alloc::Layout, panic::PanicInfo};
use strat9_syscall::{call, data::TimeSpec, number};

// ---------------------------------------------------------------------------
// Minimal bump allocator (same pattern as other strat9 silos)
// ---------------------------------------------------------------------------

alloc_freelist::define_freelist_allocator!(pub struct BumpAllocator; heap_size = 64 * 1024;);

#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    log("[dhcp-client] OOM\n");
    call::exit(12)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("dhcp-client", info)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Implements log.
fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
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

/// Read a whole scheme file (short reads are retried) and return how many
/// bytes were stored in `buf`.
fn scheme_read(path: &str, buf: &mut [u8]) -> Result<usize, ()> {
    let fd = call::openat(-100_i64 as usize, path, 0x1, 0).map_err(|_| ())?; // O_READ
    let mut total = 0usize;
    let mut retries = 0u32;
    loop {
        if total >= buf.len() {
            break;
        }
        match call::read(fd as usize, &mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                retries = 0;
            }
            Err(e) if e.to_errno() == 11 => {
                retries += 1;
                if retries > 50 {
                    break;
                }
                let _ = call::sched_yield();
            }
            Err(_) => {
                let _ = call::close(fd as usize);
                return Err(());
            }
        }
    }
    let _ = call::close(fd as usize);
    Ok(total)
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

/// Returns whether unconfigured.
fn is_unconfigured(data: &[u8]) -> bool {
    data.starts_with(b"0.0.0.0") || data.starts_with(b"169.254.")
}

/// Returns whether an IPv6 address is usable (not unspecified, not a bare
/// link-local address).  Plain string check: no IPv6 parser is linked here.
fn ipv6_configured(data: &[u8]) -> bool {
    let s = core::str::from_utf8(data).unwrap_or("").trim();
    let addr = s.split('/').next().unwrap_or("").trim();
    if addr.is_empty() || addr == "::" {
        return false;
    }
    let b = addr.as_bytes();
    // fe80::/10 (link-local): fe8x, fe9x, feax, febx.
    let is_link_local = b.len() >= 3
        && b[0].eq_ignore_ascii_case(&b'f')
        && b[1].eq_ignore_ascii_case(&b'e')
        && matches!(b[2].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b');
    !is_link_local
}

/// Implements cidr to netmask.
fn cidr_to_netmask(prefix_str: &str) -> Option<[u8; 20]> {
    let mut out = [0u8; 20];
    let s = prefix_str.trim();
    if s.is_empty() {
        return None;
    }

    let mut prefix: u16 = 0;
    for &b in s.as_bytes() {
        if !(b'0'..=b'9').contains(&b) {
            return None;
        }
        prefix = prefix.checked_mul(10)?.checked_add((b - b'0') as u16)?;
    }
    if prefix > 32 {
        return None;
    }

    let prefix = prefix as u8;
    let mask: u32 = if prefix == 32 {
        0xFFFF_FFFF
    } else if prefix == 0 {
        0
    } else {
        !((1u32 << (32 - prefix)) - 1)
    };
    let o = mask.to_be_bytes();
    use core::fmt::Write;
    let mut w = BufWriter {
        buf: &mut out,
        pos: 0,
    };
    let _ = write!(w, "{}.{}.{}.{}", o[0], o[1], o[2], o[3]);
    Some(out)
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

const BOOT_RETRIES: usize = 10;
const POLL_INTERVAL_MS: u64 = 500;
const BACKGROUND_POLL_INTERVAL_MS: u64 = 1000;
/// Give up after roughly ten minutes without any configuration instead of
/// probing forever.
const BACKGROUND_MAX_POLLS: usize = 600;

#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start() -> ! {
    log("[dhcp-client] Waiting for DHCP configuration via /net scheme...\n");

    let mut ip_buf = [0u8; 128];
    let mut gw_buf = [0u8; 128];
    let mut route_buf = [0u8; 128];
    let mut dns_buf = [0u8; 192];
    let mut ip6_buf = [0u8; 64];
    let mut gw6_buf = [0u8; 64];
    let mut retries = 0usize;
    let mut background_polls = 0usize;

    loop {
        // Try to read the IP address from the network strate
        let ip_n = scheme_read("/net/ip", &mut ip_buf).unwrap_or(0);

        if ip_n > 0 && !is_unconfigured(&ip_buf[..ip_n]) {
            break;
        }

        // IPv6-only configuration: IPv4 can stay 0.0.0.0 while a global
        // IPv6 address is already configured.
        let ip6_n = scheme_read("/net/ip6/address", &mut ip6_buf).unwrap_or(0);
        if ip6_n > 0 && ipv6_configured(&ip6_buf[..ip6_n]) {
            let gw6_n = scheme_read("/net/ip6/gateway", &mut gw6_buf).unwrap_or(0);
            log("\n");
            log("============================================================\n");
            log("  Network configuration (IPv6, no IPv4 address)\n");
            log("------------------------------------------------------------\n");
            log("  Address : ");
            log(core::str::from_utf8(&ip6_buf[..ip6_n]).unwrap_or("").trim());
            log("\n  Gateway : ");
            if gw6_n > 0 {
                log(core::str::from_utf8(&gw6_buf[..gw6_n]).unwrap_or("").trim());
            } else {
                log("(none)");
            }
            log("\n");
            log("============================================================\n");
            log("[dhcp-client] Done (IPv6-only).\n");
            call::exit(0);
        }

        retries += 1;
        if retries >= BOOT_RETRIES {
            if retries == BOOT_RETRIES {
                log("[dhcp-client] DHCP not ready during boot window; keeping background probe alive\n");
            }
            background_polls += 1;
            if background_polls >= BACKGROUND_MAX_POLLS {
                log("[dhcp-client] giving up: no IPv4/IPv6 configuration after extended wait\n");
                call::exit(1);
            }
            sleep_ms(BACKGROUND_POLL_INTERVAL_MS);
        } else {
            if retries == 1 {
                log("[dhcp-client] /net not available yet, retrying...\n");
            }
            sleep_ms(POLL_INTERVAL_MS);
        }

        let gw_n = scheme_read("/net/gateway", &mut gw_buf).unwrap_or(0);
        let route_n = scheme_read("/net/route", &mut route_buf).unwrap_or(0);
        let dns_n = scheme_read("/net/dns", &mut dns_buf).unwrap_or(0);

        let ip_str = core::str::from_utf8(&ip_buf[..ip_n]).unwrap_or("").trim();

        // Split "a.b.c.d/prefix" into address and netmask
        let (addr, netmask) = if let Some(slash) = ip_str.find('/') {
            let prefix_str = &ip_str[slash + 1..];
            let mask = cidr_to_netmask(prefix_str).unwrap_or([0u8; 20]);
            (&ip_str[..slash], mask)
        } else {
            (ip_str, [0u8; 20])
        };

        log("\n");
        log("============================================================\n");
        log("  Network configuration (DHCP)\n");
        log("------------------------------------------------------------\n");
        log("  Address : ");
        log(addr);
        log("\n  Netmask : ");
        if let Ok(s) = core::str::from_utf8(&netmask) {
            let s = s.trim_end_matches('\0');
            if !s.is_empty() {
                log(s);
            } else {
                log("(none)");
            }
        }
        log("\n  Gateway : ");
        if gw_n > 0 {
            if let Ok(s) = core::str::from_utf8(&gw_buf[..gw_n]) {
                log(s.trim());
            }
        } else {
            log("(none)");
        }
        log("\n  Route   : ");
        if route_n > 0 {
            if let Ok(s) = core::str::from_utf8(&route_buf[..route_n]) {
                log(s.trim());
            }
        } else {
            log("(none)");
        }
        log("\n  DNS     : ");
        if dns_n > 0 {
            if let Ok(s) = core::str::from_utf8(&dns_buf[..dns_n]) {
                log(s.trim());
            }
        } else {
            log("(none)");
        }
        log("\n");
        log("============================================================\n");

        break;
    }

    log("[dhcp-client] Done.\n");
    call::exit(0)
}
