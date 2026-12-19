//! Pure classification of `/net` scheme paths.
//!
//! Path routing lives here instead of in the VFS handlers so it can be
//! unit-tested on the host: `handle_open` only executes the stateful part
//! of the decision (port bookkeeping, socket creation, ownership).
//!
//! `classify_open_path` expects the leading `/` to be already trimmed,
//! exactly like `ipc::open_path` returns it.

use smoltcp::wire::{IpAddress, IpEndpoint, Ipv4Address, Ipv6Address};
use strat9_abi::ip::{parse_ipv4_literal, parse_ipv6_literal};

/// Entries listed at the root of `/net` (shared by read and readdir).
///
/// Every entry is also an openable read-only information file.
pub const ROOT_ENTRIES: &[&str] = &[
    "ip",
    "address",
    "prefix",
    "netmask",
    "broadcast",
    "gateway",
    "route",
    "routes",
    "dns",
    "dhcp",
    "resolve",
    "ping",
    "tcp",
    "tcp/listeners",
    "tcp/connections",
    "tcp/stats",
    "udp",
    "ip6",
    "ip6/address",
    "ip6/gateway",
    "stats",
];

/// What an OPEN on a `/net` path should create.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenRoute<'a> {
    /// The scheme root: a directory handle.
    Root,
    /// Read-only information file.
    Info(&'a str),
    /// `/net/resolve/<name>`: asynchronous name resolution.
    Resolve(&'a str),
    /// `/net/ping/<ipv4>`: ICMP echo.
    Ping4(Ipv4Address),
    /// `/net/ping6/<ipv6>`: ICMPv6 echo.
    Ping6(Ipv6Address),
    /// `/net/tcp/connect/<ip>/<port>[/<local_port>]`.
    TcpConnect {
        remote: IpAddress,
        remote_port: u16,
        local_port: Option<u16>,
    },
    /// `/net/tcp/listen/<port>` (`auto`) or `/net/tcp/listen-once/<port>`.
    TcpListen { port: u16, auto_relisten: bool },
    /// `/net/tcp/accept/<port>`: pool of listening sockets feeding accepts.
    TcpAccept { port: u16 },
    /// `/net/tcp/adopt/<fid>`: turn a fid returned by an accept read into a
    /// normal handle.
    TcpAdopt { fid: u64 },
    /// `/net/udp/bind/<port>`.
    UdpBind { port: u16 },
    /// `/net/udp/connect/<ip>/<port>` or `/net/udp/send/<ip>/<port>`.
    UdpPeer { remote: IpEndpoint },
    /// Writable configuration/control file.
    Control(&'a str),
    /// Recognized shape but malformed argument (`EINVAL`).
    Invalid,
    /// No such entry (`ENOENT`).
    Unknown,
}

/// Parse an IP literal (IPv4 first, then IPv6).
pub fn parse_ip(s: &str) -> Option<IpAddress> {
    if let Some(o) = parse_ipv4_literal(s) {
        return Some(IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3])));
    }
    parse_ipv6_literal(s).map(|o| IpAddress::Ipv6(Ipv6Address::from_octets(o)))
}

/// Parse a TCP/UDP port, rejecting 0 (the stack would pick one implicitly).
fn parse_port(s: &str) -> Option<u16> {
    s.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Classify an OPEN path (leading `/` already trimmed).
pub fn classify_open_path(path: &str) -> OpenRoute<'_> {
    if path.is_empty() {
        return OpenRoute::Root;
    }
    if ROOT_ENTRIES.contains(&path) {
        return OpenRoute::Info(path);
    }

    if let Some(name) = path.strip_prefix("resolve/") {
        return if name.is_empty() {
            OpenRoute::Invalid
        } else {
            OpenRoute::Resolve(name)
        };
    }
    if let Some(rest) = path.strip_prefix("ping/") {
        return match parse_ipv4_literal(rest) {
            Some(o) => OpenRoute::Ping4(Ipv4Address::new(o[0], o[1], o[2], o[3])),
            None => OpenRoute::Invalid,
        };
    }
    if let Some(rest) = path.strip_prefix("ping6/") {
        return match parse_ipv6_literal(rest) {
            Some(o) => OpenRoute::Ping6(Ipv6Address::from_octets(o)),
            None => OpenRoute::Invalid,
        };
    }

    if let Some(rest) = path.strip_prefix("tcp/connect/") {
        let mut parts = rest.split('/');
        let (Some(ip_s), Some(port_s)) = (parts.next(), parts.next()) else {
            return OpenRoute::Invalid;
        };
        let local_s = parts.next();
        if parts.next().is_some() {
            return OpenRoute::Invalid;
        }
        let Some(remote) = parse_ip(ip_s) else {
            return OpenRoute::Invalid;
        };
        let Some(remote_port) = parse_port(port_s) else {
            return OpenRoute::Invalid;
        };
        let local_port = match local_s {
            None => None,
            Some(s) => match parse_port(s) {
                Some(port) => Some(port),
                None => return OpenRoute::Invalid,
            },
        };
        return OpenRoute::TcpConnect {
            remote,
            remote_port,
            local_port,
        };
    }

    if let Some(rest) = path.strip_prefix("tcp/listen-once/") {
        return match parse_port(rest) {
            Some(port) => OpenRoute::TcpListen {
                port,
                auto_relisten: false,
            },
            None => OpenRoute::Invalid,
        };
    }
    if let Some(rest) = path.strip_prefix("tcp/listen/") {
        return match parse_port(rest) {
            Some(port) => OpenRoute::TcpListen {
                port,
                auto_relisten: true,
            },
            None => OpenRoute::Invalid,
        };
    }
    if let Some(rest) = path.strip_prefix("tcp/accept/") {
        return match parse_port(rest) {
            Some(port) => OpenRoute::TcpAccept { port },
            None => OpenRoute::Invalid,
        };
    }
    if let Some(rest) = path.strip_prefix("tcp/adopt/") {
        return match rest.parse::<u64>().ok().filter(|fid| *fid != 0) {
            Some(fid) => OpenRoute::TcpAdopt { fid },
            None => OpenRoute::Invalid,
        };
    }

    if let Some(rest) = path.strip_prefix("udp/bind/") {
        return match parse_port(rest) {
            Some(port) => OpenRoute::UdpBind { port },
            None => OpenRoute::Invalid,
        };
    }
    for prefix in ["udp/connect/", "udp/send/"] {
        if let Some(rest) = path.strip_prefix(prefix) {
            let Some((ip_s, port_s)) = rest.split_once('/') else {
                return OpenRoute::Invalid;
            };
            if port_s.contains('/') {
                return OpenRoute::Invalid;
            }
            let (Some(remote), Some(port)) = (parse_ip(ip_s), parse_port(port_s)) else {
                return OpenRoute::Invalid;
            };
            return OpenRoute::UdpPeer {
                remote: IpEndpoint::new(remote, port),
            };
        }
    }

    if path.starts_with("route/add/")
        || path.starts_with("route/del/")
        || path.starts_with("route/default/set/")
        || path == "route/default/clear"
        || path.starts_with("ip/set/")
        || path.starts_with("ip6/set/")
        || path.starts_with("dns/set/")
        || path == "dhcp/enable"
        || path == "dhcp/disable"
    {
        return OpenRoute::Control(path);
    }

    OpenRoute::Unknown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_info_entries() {
        assert_eq!(classify_open_path(""), OpenRoute::Root);
        for entry in ROOT_ENTRIES {
            assert_eq!(classify_open_path(entry), OpenRoute::Info(entry));
        }
        assert_eq!(classify_open_path("stats"), OpenRoute::Info("stats"));
        assert_eq!(classify_open_path("nope"), OpenRoute::Unknown);
    }

    #[test]
    fn resolve_paths() {
        assert_eq!(
            classify_open_path("resolve/example.org"),
            OpenRoute::Resolve("example.org")
        );
        assert_eq!(classify_open_path("resolve/"), OpenRoute::Invalid);
        // An info handle and a resolve handle are different routes.
        assert_eq!(classify_open_path("resolve"), OpenRoute::Info("resolve"));
    }

    #[test]
    fn ping_paths() {
        match classify_open_path("ping/10.0.0.1") {
            OpenRoute::Ping4(addr) => assert_eq!(addr, Ipv4Address::new(10, 0, 0, 1)),
            other => panic!("unexpected route: {other:?}"),
        }
        assert_eq!(classify_open_path("ping/not-an-ip"), OpenRoute::Invalid);
        assert_eq!(classify_open_path("ping/::1"), OpenRoute::Invalid);
        match classify_open_path("ping6/::1") {
            OpenRoute::Ping6(addr) => assert_eq!(addr, Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1)),
            other => panic!("unexpected route: {other:?}"),
        }
        assert_eq!(classify_open_path("ping6/10.0.0.1"), OpenRoute::Invalid);
    }

    #[test]
    fn tcp_connect_paths() {
        assert_eq!(
            classify_open_path("tcp/connect/10.0.0.1/80"),
            OpenRoute::TcpConnect {
                remote: IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)),
                remote_port: 80,
                local_port: None,
            }
        );
        assert_eq!(
            classify_open_path("tcp/connect/10.0.0.1/80/1234"),
            OpenRoute::TcpConnect {
                remote: IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 1)),
                remote_port: 80,
                local_port: Some(1234),
            }
        );
        for bad in [
            "tcp/connect/10.0.0.1",
            "tcp/connect/10.0.0.1/0",
            "tcp/connect/10.0.0.1/80/0",
            "tcp/connect/10.0.0.1/80/1/2",
            "tcp/connect/nope/80",
            "tcp/connect/10.0.0.1/notaport",
        ] {
            assert_eq!(classify_open_path(bad), OpenRoute::Invalid, "{bad}");
        }
    }

    #[test]
    fn tcp_listen_and_accept_paths() {
        assert_eq!(
            classify_open_path("tcp/listen/8080"),
            OpenRoute::TcpListen {
                port: 8080,
                auto_relisten: true
            }
        );
        assert_eq!(
            classify_open_path("tcp/listen-once/8080"),
            OpenRoute::TcpListen {
                port: 8080,
                auto_relisten: false
            }
        );
        assert_eq!(classify_open_path("tcp/listen/0"), OpenRoute::Invalid);
        assert_eq!(classify_open_path("tcp/listen/"), OpenRoute::Invalid);
        assert_eq!(
            classify_open_path("tcp/accept/8080"),
            OpenRoute::TcpAccept { port: 8080 }
        );
        assert_eq!(classify_open_path("tcp/accept/0"), OpenRoute::Invalid);
        assert_eq!(
            classify_open_path("tcp/adopt/7"),
            OpenRoute::TcpAdopt { fid: 7 }
        );
        assert_eq!(classify_open_path("tcp/adopt/0"), OpenRoute::Invalid);
        assert_eq!(classify_open_path("tcp/adopt/x"), OpenRoute::Invalid);
    }

    #[test]
    fn udp_paths() {
        assert_eq!(
            classify_open_path("udp/bind/5353"),
            OpenRoute::UdpBind { port: 5353 }
        );
        assert_eq!(classify_open_path("udp/bind/0"), OpenRoute::Invalid);
        let expected = OpenRoute::UdpPeer {
            remote: IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 53),
        };
        assert_eq!(classify_open_path("udp/connect/1.2.3.4/53"), expected);
        assert_eq!(classify_open_path("udp/send/1.2.3.4/53"), expected);
        assert_eq!(classify_open_path("udp/send/1.2.3.4"), OpenRoute::Invalid);
        assert_eq!(
            classify_open_path("udp/send/1.2.3.4/53/extra"),
            OpenRoute::Invalid
        );
    }

    #[test]
    fn control_paths() {
        for path in [
            "ip/set/10.0.0.2/24",
            "ip6/set/::1/128",
            "dns/set/0/1.1.1.1",
            "dhcp/enable",
            "dhcp/disable",
            "route/add/0.0.0.0/0/192.168.1.1",
            "route/del/10.0.0.0/8",
            "route/default/set/192.168.1.1",
            "route/default/clear",
        ] {
            assert_eq!(classify_open_path(path), OpenRoute::Control(path), "{path}");
        }
        // Prefix must be followed by something.
        assert_eq!(classify_open_path("ip/set/"), OpenRoute::Control("ip/set/"));
        assert_eq!(classify_open_path("dhcp/enable/x"), OpenRoute::Unknown);
    }

    #[test]
    fn fuzz_never_panics_on_arbitrary_paths() {
        let mut rng = crate::fuzz::Rng::new(0x9a7);
        for _ in 0..20_000 {
            let path = crate::fuzz::random_path(&mut rng);
            let route = classify_open_path(&path);
            // Classification is a pure function of the path.
            assert_eq!(route, classify_open_path(&path));
            // Extensions of any path must classify without panicking too.
            let _ = classify_open_path(&alloc::format!("{path}/x/1/2"));
            // Ports are never zero once they parse.
            match route {
                OpenRoute::TcpConnect { remote_port, .. }
                | OpenRoute::TcpListen {
                    port: remote_port, ..
                }
                | OpenRoute::TcpAccept { port: remote_port }
                | OpenRoute::UdpBind { port: remote_port } => assert_ne!(remote_port, 0),
                OpenRoute::TcpAdopt { fid } => assert_ne!(fid, 0),
                _ => {}
            }
        }
    }

    /// Concrete `/net` paths documented in `PROTOCOL.md`, paired with the
    /// route the parser must produce. Kept in the spec file so code and
    /// documentation cannot drift apart silently.
    const SPEC: &str = include_str!("../PROTOCOL.md");

    fn documented_paths() -> alloc::vec::Vec<(&'static str, &'static str)> {
        let mut rows = alloc::vec::Vec::new();
        let mut in_block = false;
        for line in SPEC.lines() {
            let line = line.trim();
            if line == "<!-- conformance:begin -->" {
                in_block = true;
                continue;
            }
            if line == "<!-- conformance:end -->" {
                break;
            }
            if !in_block || line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (path, label) = line
                .split_once('|')
                .expect("conformance row must be `path|label`");
            rows.push((path.trim(), label.trim()));
        }
        rows
    }

    fn route_label(route: OpenRoute<'_>) -> &'static str {
        match route {
            OpenRoute::Root => "Root",
            OpenRoute::Info(_) => "Info",
            OpenRoute::Resolve(_) => "Resolve",
            OpenRoute::Ping4(_) => "Ping4",
            OpenRoute::Ping6(_) => "Ping6",
            OpenRoute::TcpConnect { .. } => "TcpConnect",
            OpenRoute::TcpListen { .. } => "TcpListen",
            OpenRoute::TcpAccept { .. } => "TcpAccept",
            OpenRoute::TcpAdopt { .. } => "TcpAdopt",
            OpenRoute::UdpBind { .. } => "UdpBind",
            OpenRoute::UdpPeer { .. } => "UdpPeer",
            OpenRoute::Control(_) => "Control",
            OpenRoute::Invalid => "Invalid",
            OpenRoute::Unknown => "Unknown",
        }
    }

    #[test]
    fn protocol_md_paths_match_the_parser() {
        let rows = documented_paths();
        assert!(!rows.is_empty(), "no conformance rows found in PROTOCOL.md");
        let mut labels = alloc::collections::BTreeSet::new();
        for (path, expected) in rows {
            assert!(path.starts_with("/net"), "documented path {path} is not under /net");
            let rest = path.strip_prefix("/net").unwrap_or(path);
            let route = classify_open_path(rest.trim_start_matches('/'));
            assert_eq!(
                route_label(route),
                expected,
                "PROTOCOL.md says {path} is {expected}, parser disagrees"
            );
            labels.insert(expected);
        }
        // The table covers every route the parser can produce.
        for label in [
            "Root",
            "Info",
            "Resolve",
            "Ping4",
            "Ping6",
            "TcpConnect",
            "TcpListen",
            "TcpAccept",
            "TcpAdopt",
            "UdpBind",
            "UdpPeer",
            "Control",
            "Invalid",
            "Unknown",
        ] {
            assert!(labels.contains(label), "PROTOCOL.md has no {label} example");
        }
    }

    #[test]
    fn every_root_entry_is_documented() {
        let rows = documented_paths();
        for entry in ROOT_ENTRIES {
            let path = alloc::format!("/net/{entry}");
            assert!(
                rows.iter()
                    .any(|(p, label)| *p == path.as_str() && *label == "Info"),
                "root entry {entry} is missing from PROTOCOL.md"
            );
        }
    }
}
