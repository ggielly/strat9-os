//! `sockaddr` marshalling between user memory and the internal
//! representation.
//!
//! The shim never hands a user `sockaddr` pointer to the kernel: `/net`
//! paths are text, so addresses are parsed once into [`SockAddr`] and
//! formatted back on the way out.  Parsing only reads the number of bytes
//! the caller claims (`addrlen`), capped to the largest structure we
//! understand; formatting never writes more than the caller-provided
//! capacity and always reports the real structure size through `addrlen`.

use core::ptr;

use crate::errno::{EAFNOSUPPORT, EFAULT, EINVAL};

pub const AF_UNSPEC: u16 = 0;
pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

pub const SOCKADDR_IN_SIZE: usize = 16;
pub const SOCKADDR_IN6_SIZE: usize = 28;
pub const SOCKADDR_UN_SIZE: usize = 110;

/// Largest structure the shim ever touches (`sockaddr_un`).
pub const SOCKADDR_MAX: usize = SOCKADDR_UN_SIZE;

/// Family-independent address representation.
///
/// IPv4 lives in `addr[0..4]`, IPv6 in `addr[0..16]`; `port` is host order
/// (it is converted to/from network order only at the sockaddr boundary).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SockAddr {
    pub family: u16,
    pub addr: [u8; 16],
    pub port: u16,
}

impl SockAddr {
    pub const fn unspecified() -> Self {
        Self {
            family: AF_UNSPEC,
            addr: [0; 16],
            port: 0,
        }
    }

    pub const fn inet4(addr: [u8; 4], port: u16) -> Self {
        let mut a = [0u8; 16];
        a[0] = addr[0];
        a[1] = addr[1];
        a[2] = addr[2];
        a[3] = addr[3];
        Self {
            family: AF_INET,
            addr: a,
            port,
        }
    }

    pub const fn inet6(addr: [u8; 16], port: u16) -> Self {
        Self {
            family: AF_INET6,
            addr,
            port,
        }
    }

    pub const fn unix() -> Self {
        Self {
            family: AF_UNIX,
            addr: [0; 16],
            port: 0,
        }
    }

    pub fn is_unspecified(&self) -> bool {
        self.family == AF_UNSPEC
    }

    /// True when both addresses denote the same endpoint (family, address
    /// and port).  Used to decide whether a datagram can be written back on
    /// the bound fd (which only knows its `last_peer`).
    pub fn same_endpoint(&self, other: &SockAddr) -> bool {
        self.family == other.family && self.port == other.port && self.addr == other.addr
    }

    pub fn is_ip(&self) -> bool {
        self.family == AF_INET || self.family == AF_INET6
    }
}

/// Parse a sockaddr from a byte slice (pure, used by the unsafe wrapper and
/// by the unit tests).
pub fn parse_bytes(buf: &[u8]) -> Result<SockAddr, i64> {
    if buf.len() < 2 {
        return Err(EINVAL);
    }
    let family = u16::from_ne_bytes([buf[0], buf[1]]);
    match family {
        AF_INET => {
            if buf.len() < SOCKADDR_IN_SIZE {
                return Err(EINVAL);
            }
            Ok(SockAddr::inet4(
                [buf[4], buf[5], buf[6], buf[7]],
                u16::from_be_bytes([buf[2], buf[3]]),
            ))
        }
        AF_INET6 => {
            if buf.len() < SOCKADDR_IN6_SIZE {
                return Err(EINVAL);
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&buf[8..24]);
            Ok(SockAddr::inet6(addr, u16::from_be_bytes([buf[2], buf[3]])))
        }
        // AF_UNIX names are not representable in the /net VFS; the address
        // is accepted (socketpair never looks at it) but the path is not
        // retained.
        AF_UNIX => Ok(SockAddr::unix()),
        _ => Err(EAFNOSUPPORT),
    }
}

/// Format a sockaddr into a byte slice.  Returns `(written, needed)`.
pub fn format_bytes(sa: &SockAddr, out: &mut [u8]) -> (usize, usize) {
    let mut tmp = [0u8; SOCKADDR_MAX];
    let need = match sa.family {
        AF_INET => {
            tmp[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
            tmp[2..4].copy_from_slice(&sa.port.to_be_bytes());
            tmp[4..8].copy_from_slice(&sa.addr[..4]);
            SOCKADDR_IN_SIZE
        }
        AF_INET6 => {
            tmp[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
            tmp[2..4].copy_from_slice(&sa.port.to_be_bytes());
            // flowinfo (4 bytes) stays zero
            tmp[8..24].copy_from_slice(&sa.addr);
            // scope_id stays zero
            SOCKADDR_IN6_SIZE
        }
        AF_UNIX => {
            tmp[0..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
            2
        }
        _ => {
            tmp[0..2].copy_from_slice(&AF_UNSPEC.to_ne_bytes());
            2
        }
    };
    let n = out.len().min(need);
    out[..n].copy_from_slice(&tmp[..n]);
    (n, need)
}

/// Read a user sockaddr.
///
/// # Safety
/// `ptr` must be readable for `len` bytes (or null).
pub unsafe fn parse_user(ptr: *const u8, len: u32) -> Result<SockAddr, i64> {
    if ptr.is_null() {
        return Err(EFAULT);
    }
    let capped = (len as usize).min(SOCKADDR_MAX);
    let mut buf = [0u8; SOCKADDR_MAX];
    // SAFETY: the caller guarantees `ptr` covers `len` bytes; `capped` is
    // never larger than `len`.
    unsafe { ptr::copy_nonoverlapping(ptr, buf.as_mut_ptr(), capped) };
    parse_bytes(&buf[..capped])
}

/// Write a user sockaddr, honouring `*addrlen` as capacity.
///
/// A null `dst` is accepted (POSIX allows callers that only want the
/// connection, e.g. `accept(fd, 0, 0)`).
///
/// # Safety
/// `dst` must be writable for `*dstlen` bytes and `dstlen` must be a
/// writable `socklen_t` pointer (unless null, in which case `dst` must be
/// null too).
pub unsafe fn format_user(sa: &SockAddr, dst: *mut u8, dstlen: *mut u32) -> i64 {
    if dst.is_null() {
        return 0;
    }
    if dstlen.is_null() {
        return EFAULT;
    }
    let cap = unsafe { ptr::read_unaligned(dstlen) } as usize;
    let cap = cap.min(SOCKADDR_MAX);
    let mut tmp = [0u8; SOCKADDR_MAX];
    let (n, need) = format_bytes(sa, &mut tmp[..cap]);
    if n > 0 {
        // SAFETY: the caller guarantees `dst` is writable for `*dstlen`
        // bytes and `n <= cap <= *dstlen`.
        unsafe { ptr::copy_nonoverlapping(tmp.as_ptr(), dst, n) };
    }
    // SAFETY: `dstlen` is a valid writable pointer per the contract.
    unsafe { ptr::write_unaligned(dstlen, need as u32) };
    0
}

// ── IP literal formatting (for /net paths) ─────────────────────────────────

fn push_u32_dec(out: &mut [u8], pos: &mut usize, mut v: u32) -> bool {
    let mut digits = [0u8; 10];
    let mut n = 0usize;
    if v == 0 {
        digits[0] = b'0';
        n = 1;
    }
    while v > 0 {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    if *pos + n > out.len() {
        return false;
    }
    for i in 0..n {
        out[*pos] = digits[n - 1 - i];
        *pos += 1;
    }
    true
}

fn push_u16_hex(out: &mut [u8], pos: &mut usize, v: u16) -> bool {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if v == 0 {
        if *pos >= out.len() {
            return false;
        }
        out[*pos] = b'0';
        *pos += 1;
        return true;
    }
    let mut started = false;
    for shift in [12u32, 8, 4, 0] {
        let digit = ((v >> shift) & 0xF) as usize;
        if digit != 0 || started {
            if *pos >= out.len() {
                return false;
            }
            out[*pos] = HEX[digit];
            *pos += 1;
            started = true;
        }
    }
    true
}

fn push_ipv4(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for (i, octet) in addr.iter().take(4).enumerate() {
        if i > 0 {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b'.';
            pos += 1;
        }
        if !push_u32_dec(out, &mut pos, *octet as u32) {
            return None;
        }
    }
    Some(pos)
}

fn push_ipv6(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut pos = 0usize;
    for i in 0..8 {
        if i > 0 {
            if pos >= out.len() {
                return None;
            }
            out[pos] = b':';
            pos += 1;
        }
        let group = u16::from_be_bytes([addr[2 * i], addr[2 * i + 1]]);
        if !push_u16_hex(out, &mut pos, group) {
            return None;
        }
    }
    Some(pos)
}

/// Format an address as text accepted by the /net path parser.  IPv6 is
/// always written fully expanded (8 groups, no `::`) which the parser
/// accepts and which avoids any ambiguity in the VFS path.
pub fn format_ip_text(sa: &SockAddr, out: &mut [u8]) -> Option<usize> {
    match sa.family {
        AF_INET => push_ipv4(&sa.addr[..4], out),
        AF_INET6 => push_ipv6(&sa.addr, out),
        _ => None,
    }
}

/// Parse `ip:port` (IPv4 or IPv6, with or without the `[v6]` brackets used
/// by some printers) into a [`SockAddr`].
pub fn parse_endpoint(s: &str) -> Option<SockAddr> {
    let (ip_s, port_s) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        (&rest[..end], rest[end + 1..].strip_prefix(':')?)
    } else {
        let idx = s.rfind(':')?;
        (&s[..idx], &s[idx + 1..])
    };
    let port = port_s.parse::<u16>().ok()?;
    if let Some(o) = strat9_abi::ip::parse_ipv4_literal(ip_s) {
        return Some(SockAddr::inet4(o, port));
    }
    if let Some(o) = strat9_abi::ip::parse_ipv6_literal(ip_s) {
        return Some(SockAddr::inet6(o, port));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use strat9_abi::ip::{parse_ipv4_literal, parse_ipv6_literal};

    fn v4_bytes() -> [u8; 16] {
        // sockaddr_in { AF_INET, htons(8080), 127.0.0.1, zeroes }
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        b[2..4].copy_from_slice(&8080u16.to_be_bytes());
        b[4..8].copy_from_slice(&[127, 0, 0, 1]);
        b
    }

    fn v6_bytes() -> [u8; 28] {
        let mut b = [0u8; 28];
        b[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        b[2..4].copy_from_slice(&443u16.to_be_bytes());
        b[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        b
    }

    #[test]
    fn parses_ipv4_sockaddr() {
        let sa = parse_bytes(&v4_bytes()).unwrap();
        assert_eq!(sa.family, AF_INET);
        assert_eq!(sa.port, 8080);
        assert_eq!(&sa.addr[..4], &[127, 0, 0, 1]);
    }

    #[test]
    fn parses_ipv6_sockaddr() {
        let sa = parse_bytes(&v6_bytes()).unwrap();
        assert_eq!(sa.family, AF_INET6);
        assert_eq!(sa.port, 443);
        assert_eq!(&sa.addr, &v6_bytes()[8..24]);
    }

    #[test]
    fn parses_unix_sockaddr() {
        let mut b = [0u8; 4];
        b[0..2].copy_from_slice(&AF_UNIX.to_ne_bytes());
        let sa = parse_bytes(&b).unwrap();
        assert_eq!(sa.family, AF_UNIX);
    }

    #[test]
    fn rejects_short_and_unknown() {
        assert_eq!(parse_bytes(&[2]), Err(EINVAL));
        assert_eq!(parse_bytes(&[99, 0, 0, 0]), Err(EAFNOSUPPORT));
        assert_eq!(parse_bytes(&[2, 0, 0, 0]), Err(EINVAL));
    }

    #[test]
    fn formats_ipv4_roundtrip() {
        let sa = parse_bytes(&v4_bytes()).unwrap();
        let mut out = [0u8; 16];
        let (n, need) = format_bytes(&sa, &mut out);
        assert_eq!((n, need), (16, 16));
        assert_eq!(out, v4_bytes());
    }

    #[test]
    fn formats_ipv6_roundtrip() {
        let sa = parse_bytes(&v6_bytes()).unwrap();
        let mut out = [0u8; 28];
        let (n, need) = format_bytes(&sa, &mut out);
        assert_eq!((n, need), (28, 28));
        assert_eq!(out, v6_bytes());
    }

    #[test]
    fn format_truncates_to_capacity() {
        let sa = parse_bytes(&v4_bytes()).unwrap();
        let mut out = [0u8; 8];
        let (n, need) = format_bytes(&sa, &mut out);
        assert_eq!((n, need), (8, 16));
        assert_eq!(&out[..4], &v4_bytes()[..4]);
    }

    #[test]
    fn ipv4_text_roundtrips() {
        let sa = SockAddr::inet4([192, 168, 1, 10], 0);
        let mut out = [0u8; 46];
        let n = format_ip_text(&sa, &mut out).unwrap();
        let s = core::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(s, "192.168.1.10");
        assert_eq!(parse_ipv4_literal(s), Some([192, 168, 1, 10]));
    }

    #[test]
    fn ipv6_text_roundtrips() {
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[2] = 0x0d;
        a[3] = 0xb8;
        a[15] = 1;
        let sa = SockAddr::inet6(a, 0);
        let mut out = [0u8; 46];
        let n = format_ip_text(&sa, &mut out).unwrap();
        let s = core::str::from_utf8(&out[..n]).unwrap();
        assert_eq!(s, "2001:db8:0:0:0:0:0:1");
        assert_eq!(parse_ipv6_literal(s), Some(a));
    }

    #[test]
    fn parses_endpoint_forms() {
        let a = parse_endpoint("10.0.0.1:53").unwrap();
        assert_eq!((a.family, a.port), (AF_INET, 53));
        assert_eq!(&a.addr[..4], &[10, 0, 0, 1]);

        let b = parse_endpoint("fe80::1:80").unwrap();
        assert_eq!((b.family, b.port), (AF_INET6, 80));

        let c = parse_endpoint("[::1]:8080").unwrap();
        assert_eq!((c.family, c.port), (AF_INET6, 8080));

        assert!(parse_endpoint("nonsense").is_none());
    }
}
