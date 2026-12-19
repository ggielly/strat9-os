//! Construction of `/net` VFS paths.
//!
//! All paths are built in fixed-size, NUL-terminated buffers: the shim runs
//! inside musl with no allocator guarantee, and the kernel expects a C
//! string for `SYS_OPEN`.  The builders are pure functions so the exact wire
//! text is unit-tested.

use crate::sockaddr::{format_ip_text, SockAddr};

/// Longest path we ever build:
/// `/net/tcp/connect/` (17) + 39 (IPv6) + `/65535` (6) + `/65535` (6) + NUL.
pub const PATH_MAX: usize = 80;

#[derive(Clone, Copy)]
pub struct Path {
    buf: [u8; PATH_MAX],
    len: usize,
}

impl Path {
    pub fn new(prefix: &[u8]) -> Option<Self> {
        let mut p = Path {
            buf: [0; PATH_MAX],
            len: 0,
        };
        if p.push(prefix) {
            Some(p)
        } else {
            None
        }
    }

    pub fn push(&mut self, s: &[u8]) -> bool {
        if self.len + s.len() >= PATH_MAX {
            return false;
        }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s);
        self.len += s.len();
        true
    }

    pub fn push_u16_dec(&mut self, mut v: u16) -> bool {
        let mut digits = [0u8; 5];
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
        if self.len + n >= PATH_MAX {
            return false;
        }
        for i in 0..n {
            self.buf[self.len] = digits[n - 1 - i];
            self.len += 1;
        }
        true
    }

    pub fn push_u64_dec(&mut self, v: u64) -> bool {
        let mut digits = [0u8; 20];
        let mut n = 0usize;
        let mut v = v;
        if v == 0 {
            digits[0] = b'0';
            n = 1;
        }
        while v > 0 {
            digits[n] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
        }
        if self.len + n >= PATH_MAX {
            return false;
        }
        for i in 0..n {
            self.buf[self.len] = digits[n - 1 - i];
            self.len += 1;
        }
        true
    }

    pub fn push_ip(&mut self, sa: &SockAddr) -> bool {
        let mut tmp = [0u8; 46];
        match format_ip_text(sa, &mut tmp) {
            Some(n) => self.push(&tmp[..n]),
            None => false,
        }
    }

    pub fn push_ip_port(&mut self, sa: &SockAddr) -> bool {
        self.push_ip(sa) && self.push(b"/") && self.push_u16_dec(sa.port)
    }

    #[cfg(test)]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// NUL-terminated view for `SYS_OPEN`.
    #[cfg(test)]
    pub fn as_cstr(&self) -> &[u8] {
        &self.buf[..self.len + 1]
    }

    pub fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    /// Length of the path in bytes (without the NUL terminator), as expected
    /// by the kernel's `SYS_OPEN` ABI.
    pub fn len(&self) -> usize {
        self.len
    }
}

/// `/net/tcp/connect/<ip>/<port>[/<local_port>]`
pub fn tcp_connect(remote: &SockAddr, local_port: Option<u16>) -> Option<Path> {
    let mut p = Path::new(b"/net/tcp/connect/")?;
    if !p.push_ip_port(remote) {
        return None;
    }
    if let Some(lp) = local_port {
        if !p.push(b"/") || !p.push_u16_dec(lp) {
            return None;
        }
    }
    Some(p)
}

/// `/net/tcp/listen/<port>` or `/net/tcp/listen-once/<port>`
pub fn tcp_listen(port: u16, once: bool) -> Option<Path> {
    let mut p = Path::new(if once {
        b"/net/tcp/listen-once/"
    } else {
        b"/net/tcp/listen/"
    })?;
    if p.push_u16_dec(port) {
        Some(p)
    } else {
        None
    }
}

/// `/net/tcp/accept/<port>`: pool of listening sockets with a real
/// backlog.  A read returns the 8-byte little-endian fid of one
/// established connection.
pub fn tcp_accept(port: u16) -> Option<Path> {
    let mut p = Path::new(b"/net/tcp/accept/")?;
    if p.push_u16_dec(port) {
        Some(p)
    } else {
        None
    }
}

/// `/net/tcp/adopt/<fid>`: normal handle for a connection fid handed out
/// by an acceptor read.
pub fn tcp_adopt(fid: u64) -> Option<Path> {
    let mut p = Path::new(b"/net/tcp/adopt/")?;
    if p.push_u64_dec(fid) {
        Some(p)
    } else {
        None
    }
}

/// `/net/udp/bind/<port>`
pub fn udp_bind(port: u16) -> Option<Path> {
    let mut p = Path::new(b"/net/udp/bind/")?;
    if p.push_u16_dec(port) {
        Some(p)
    } else {
        None
    }
}

/// `/net/udp/connect/<ip>/<port>` (connected flow) or
/// `/net/udp/send/<ip>/<port>` (one-shot destination).
pub fn udp_flow(remote: &SockAddr, send: bool) -> Option<Path> {
    let mut p = Path::new(if send {
        b"/net/udp/send/"
    } else {
        b"/net/udp/connect/"
    })?;
    if p.push_ip_port(remote) {
        Some(p)
    } else {
        None
    }
}

pub fn dev_null() -> Path {
    // Cannot overflow: the prefix is far shorter than PATH_MAX.
    Path::new(b"/dev/null").unwrap_or(Path {
        buf: [0; PATH_MAX],
        len: 0,
    })
}

pub fn tcp_connections() -> Path {
    Path::new(b"/net/tcp/connections").unwrap_or(Path {
        buf: [0; PATH_MAX],
        len: 0,
    })
}

pub fn tcp_listeners() -> Path {
    Path::new(b"/net/tcp/listeners").unwrap_or(Path {
        buf: [0; PATH_MAX],
        len: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sockaddr::SockAddr;

    fn text(p: &Path) -> &str {
        core::str::from_utf8(p.as_bytes()).unwrap()
    }

    #[test]
    fn formats_ipv4_connect() {
        let sa = SockAddr::inet4([10, 0, 0, 2], 53);
        assert_eq!(
            text(&tcp_connect(&sa, None).unwrap()),
            "/net/tcp/connect/10.0.0.2/53"
        );
        assert_eq!(
            text(&tcp_connect(&sa, Some(40000)).unwrap()),
            "/net/tcp/connect/10.0.0.2/53/40000"
        );
    }

    #[test]
    fn formats_ipv6_connect() {
        let mut a = [0u8; 16];
        a[0] = 0xfe;
        a[1] = 0x80;
        a[15] = 1;
        let sa = SockAddr::inet6(a, 443);
        assert_eq!(
            text(&tcp_connect(&sa, None).unwrap()),
            "/net/tcp/connect/fe80:0:0:0:0:0:0:1/443"
        );
    }

    #[test]
    fn formats_listen_and_bind() {
        assert_eq!(
            text(&tcp_listen(8080, false).unwrap()),
            "/net/tcp/listen/8080"
        );
        assert_eq!(
            text(&tcp_listen(8080, true).unwrap()),
            "/net/tcp/listen-once/8080"
        );
        assert_eq!(text(&udp_bind(9999).unwrap()), "/net/udp/bind/9999");
    }

    #[test]
    fn formats_accept_and_adopt() {
        assert_eq!(text(&tcp_accept(8080).unwrap()), "/net/tcp/accept/8080");
        assert_eq!(text(&tcp_adopt(7).unwrap()), "/net/tcp/adopt/7");
        assert_eq!(
            text(&tcp_adopt(u64::MAX).unwrap()),
            "/net/tcp/adopt/18446744073709551615"
        );
    }

    #[test]
    fn formats_udp_flows() {
        let sa = SockAddr::inet4([1, 2, 3, 4], 123);
        assert_eq!(
            text(&udp_flow(&sa, false).unwrap()),
            "/net/udp/connect/1.2.3.4/123"
        );
        assert_eq!(
            text(&udp_flow(&sa, true).unwrap()),
            "/net/udp/send/1.2.3.4/123"
        );
    }

    #[test]
    fn paths_are_nul_terminated() {
        let p = tcp_listen(1, false).unwrap();
        assert_eq!(p.as_cstr().last(), Some(&0));
        assert_eq!(p.as_cstr().len(), p.as_bytes().len() + 1);
    }

    #[test]
    fn rejects_unix_address_in_net_path() {
        let sa = SockAddr::unix();
        assert!(tcp_connect(&sa, None).is_none());
    }
}
