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

//! Per-network-namespace `/net` backend.
//!
//! Silo tasks carrying `NS_FLAG_NET` never reach the host `/net` IpcScheme:
//! the VFS mount resolver redirects their `/net` prefix to this in-kernel
//! scheme and passes the calling silo id as namespace key. Every TCP/UDP
//! endpoint, listening port, connection fid and datagram queue lives in a
//! [`NetNamespace`] table keyed by that silo id, so ports and fids in one
//! network namespace are invisible and unreachable from another. Host key 0
//! is rejected here (host tasks keep using the userspace `/net` scheme).
//!
//! The scheme implements the `/net` path protocol consumed by the Linux
//! socket layer:
//!
//! ```text
//! tcp/accept/<port>             listener pool; read returns an 8-byte LE fid
//! tcp/adopt/<fid>               server side handle for a pending connection
//! tcp/connect/<ip>/<port>[/<local_port>]
//! tcp/connections, tcp/listeners, tcp/stats
//! udp/bind/<port>, udp/connect/<ip>/<port>, udp/send/<ip>/<port>
//! ```
//!
//! TCP streams and UDP datagrams are carried by bounded in-memory queues.
//! Network namespaces have no external route: traffic is delivered only to
//! sockets in the same namespace, and unnamed destinations are dropped.

use alloc::{
    collections::{BTreeMap, VecDeque},
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};
use spin::Lazy;

use super::scheme::{
    finalize_pseudo_stat, DirEntry, DynScheme, FileFlags, FileStat, OpenFlags, OpenResult, Scheme,
    DT_DIR, DT_REG,
};
use crate::{process::linux_socket::UnixStreamInner, sync::SpinLock, syscall::error::SyscallError};

const DEV_NETNS: u64 = 15;
const MAX_TCP_BUFFER: usize = 1_048_576;
const MAX_TCP_BACKLOG: usize = 64;
const MAX_UDP_DATAGRAMS: usize = 256;
const MAX_UDP_BYTES: usize = 1_048_576;
const MAX_DATAGRAM_SIZE: usize = 65_535;
const UDP_HEADER_LEN: usize = 19;
const MAX_ROUTE_HOPS: usize = 8;

static NEXT_FILE_ID: AtomicU64 = AtomicU64::new(1);
static SCHEME: Lazy<DynScheme> = Lazy::new(|| Arc::new(NetNsScheme) as DynScheme);

/// Return the shared per-network-namespace `/net` scheme.
pub fn scheme() -> DynScheme {
    SCHEME.clone()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TcpSide {
    Client,
    Server,
}

struct TcpPair {
    /// Client -> server byte stream.
    c2s: Arc<UnixStreamInner>,
    /// Server -> client byte stream.
    s2c: Arc<UnixStreamInner>,
}

struct TcpAcceptor {
    port: u16,
    pending: SpinLock<VecDeque<u64>>,
}

struct TcpConnRecord {
    fid: u64,
    remote_addr: [u8; 4],
    remote_port: u16,
    local_port: u16,
    client_addr: [u8; 4],
    client_ns_key: u32,
    pair: Arc<TcpPair>,
    client_open: bool,
    server_pending: bool,
    server_open: bool,
}

struct UdpDatagram {
    src_addr: [u8; 4],
    src_port: u16,
    data: Vec<u8>,
}

struct UdpEndpoint {
    local_port: u16,
    queue: SpinLock<VecDeque<UdpDatagram>>,
    last_peer: SpinLock<Option<([u8; 4], u16)>>,
}

#[derive(Clone)]
struct NetInterface {
    addr: [u8; 4],
    prefix: u8,
    up: bool,
}

struct NetNamespace {
    tcp_acceptors: BTreeMap<u16, Arc<TcpAcceptor>>,
    tcp_conns: BTreeMap<u64, TcpConnRecord>,
    udp_ports: BTreeMap<u16, Arc<UdpEndpoint>>,
    interfaces: BTreeMap<String, NetInterface>,
    default_gateway: Option<[u8; 4]>,
    next_fid: u64,
    next_ephemeral: u16,
}

impl NetNamespace {
    fn new() -> Self {
        let mut interfaces = BTreeMap::new();
        interfaces.insert(
            String::from("lo"),
            NetInterface {
                addr: [127, 0, 0, 1],
                prefix: 8,
                up: true,
            },
        );
        Self {
            tcp_acceptors: BTreeMap::new(),
            tcp_conns: BTreeMap::new(),
            udp_ports: BTreeMap::new(),
            interfaces,
            default_gateway: None,
            next_fid: 1,
            next_ephemeral: 40_000,
        }
    }

    fn alloc_fid(&mut self) -> u64 {
        let fid = self.next_fid;
        self.next_fid = self.next_fid.wrapping_add(1).max(1);
        fid
    }

    fn alloc_ephemeral_udp_port(&mut self) -> Result<u16, SyscallError> {
        for _ in 0..21_000 {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port >= 60_999 { 40_000 } else { port + 1 };
            if !self.udp_ports.contains_key(&port) {
                return Ok(port);
            }
        }
        Err(SyscallError::QueueFull)
    }


}

fn valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_ipv4_prefix(text: &str) -> Result<([u8; 4], u8), SyscallError> {
    let (ip_text, prefix) = match text.split_once('/') {
        Some((ip, prefix_text)) => {
            let prefix = prefix_text
                .parse::<u8>()
                .map_err(|_| SyscallError::InvalidArgument)?;
            if prefix > 32 {
                return Err(SyscallError::InvalidArgument);
            }
            (ip, prefix)
        }
        None => (text, 32),
    };
    Ok((parse_ipv4(ip_text)?, prefix))
}

fn in_subnet(addr: [u8; 4], iface: &NetInterface) -> bool {
    if iface.prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - iface.prefix as u32);
    let a = u32::from_be_bytes(addr);
    let n = u32::from_be_bytes(iface.addr);
    (a & mask) == (n & mask)
}

fn network_addr(addr: [u8; 4], prefix: u8) -> [u8; 4] {
    if prefix == 0 {
        return [0; 4];
    }
    let mask = u32::MAX << (32 - prefix as u32);
    (u32::from_be_bytes(addr) & mask).to_be_bytes()
}

fn interface_in_subnet(dst: [u8; 4], iface: &NetInterface) -> bool {
    iface.up && !is_loopback(iface.addr) && in_subnet(dst, iface)
}

fn find_namespace_with_addr(reg: &Registry, addr: [u8; 4], exclude: u32) -> Option<u32> {
    reg.namespaces
        .iter()
        .find(|(key, ns)| {
            **key != exclude
                && ns.interfaces.values().any(|iface| {
                    iface.up && !is_loopback(iface.addr) && iface.addr == addr
                })
        })
        .map(|(key, _)| *key)
}

/// Resolve an IPv4 destination through the per-namespace interface and route
/// table. Returns `(target_namespace_key, source_address)`.
///
/// Loopback and local interface addresses resolve locally. Connected routes
/// deliver to the namespace owning the destination interface address, while a
/// default route follows its gateway namespace up to [`MAX_ROUTE_HOPS`] hops.
fn resolve_route(
    reg: &Registry,
    start_key: u32,
    dst: [u8; 4],
) -> Result<(u32, [u8; 4]), SyscallError> {
    let start = reg
        .namespaces
        .get(&start_key)
        .ok_or(SyscallError::NetworkUnreachable)?;
    if is_loopback(dst) {
        let up = start
            .interfaces
            .get("lo")
            .map(|iface| iface.up)
            .unwrap_or(false);
        if !up {
            return Err(SyscallError::NetworkUnreachable);
        }
        return Ok((start_key, [127, 0, 0, 1]));
    }
    let mut current_key = start_key;
    let mut source_addr: Option<[u8; 4]> = None;
    let mut visited: Vec<u32> = Vec::new();
    for depth in 0..=MAX_ROUTE_HOPS {
        let ns = reg
            .namespaces
            .get(&current_key)
            .ok_or(SyscallError::NetworkUnreachable)?;
        if let Some(iface) = ns
            .interfaces
            .values()
            .find(|iface| iface.up && !is_loopback(iface.addr) && iface.addr == dst)
        {
            let src = source_addr.unwrap_or(iface.addr);
            return Ok((current_key, src));
        }
        if let Some(iface) = ns
            .interfaces
            .values()
            .find(|iface| interface_in_subnet(dst, iface))
        {
            let src = *source_addr.get_or_insert(iface.addr);
            if let Some(target_key) = find_namespace_with_addr(reg, dst, current_key) {
                return Ok((target_key, src));
            }
            return Err(SyscallError::NetworkUnreachable);
        }
        if depth == MAX_ROUTE_HOPS {
            break;
        }
        let Some(gateway) = ns.default_gateway else {
            return Err(SyscallError::NetworkUnreachable);
        };
        let Some(iface) = ns
            .interfaces
            .values()
            .find(|iface| interface_in_subnet(gateway, iface))
        else {
            return Err(SyscallError::NetworkUnreachable);
        };
        let src = *source_addr.get_or_insert(iface.addr);
        let Some(gw_key) = find_namespace_with_addr(reg, gateway, current_key) else {
            return Err(SyscallError::NetworkUnreachable);
        };
        if visited.contains(&gw_key) {
            return Err(SyscallError::NetworkUnreachable);
        }
        let _ = src;
        visited.push(current_key);
        visited.push(gw_key);
        current_key = gw_key;
    }
    Err(SyscallError::NetworkUnreachable)
}

fn tcp_client_port_in_use(reg: &Registry, client_key: u32, port: u16) -> bool {
    if let Some(ns) = reg.namespaces.get(&client_key) {
        if ns.tcp_acceptors.contains_key(&port) {
            return true;
        }
    }
    reg.namespaces.values().any(|ns| {
        ns.tcp_conns
            .values()
            .any(|conn| conn.client_ns_key == client_key && conn.local_port == port)
    })
}

fn alloc_ephemeral_tcp_port_for_client(
    reg: &mut Registry,
    client_key: u32,
) -> Result<u16, SyscallError> {
    let mut port = reg
        .namespaces
        .get(&client_key)
        .map(|ns| ns.next_ephemeral)
        .unwrap_or(40_000);
    for _ in 0..21_000 {
        let candidate = port;
        port = if port >= 60_999 { 40_000 } else { port + 1 };
        if !tcp_client_port_in_use(reg, client_key, candidate) {
            if let Some(ns) = reg.namespaces.get_mut(&client_key) {
                ns.next_ephemeral = port;
            }
            return Ok(candidate);
        }
    }
    Err(SyscallError::QueueFull)
}

#[derive(Clone)]
enum NetFileKind {
    Root,
    TcpDir,
    UdpDir,
    IfacesDir {
        ns_key: u32,
    },
    IfaceDir,
    IfaceAddr {
        ns_key: u32,
        name: String,
    },
    IfaceUp {
        ns_key: u32,
        name: String,
    },
    RoutesDir,
    RouteDefault {
        ns_key: u32,
    },
    Info {
        content: String,
    },
    TcpAcceptor {
        ns_key: u32,
        port: u16,
        acceptor: Arc<TcpAcceptor>,
    },
    TcpConn {
        conn_ns_key: u32,
        fid: u64,
        pair: Arc<TcpPair>,
        side: TcpSide,
    },
    UdpBound {
        ns_key: u32,
        endpoint: Arc<UdpEndpoint>,
    },
    UdpConnected {
        ns_key: u32,
        endpoint: Arc<UdpEndpoint>,
        target_ns_key: u32,
        remote_port: u16,
        source_addr: [u8; 4],
    },
    UdpSend {
        src_port: u16,
        target_ns_key: u32,
        remote_port: u16,
        source_addr: [u8; 4],
    },
}

struct NetFile {
    kind: NetFileKind,
}

struct Registry {
    namespaces: BTreeMap<u32, NetNamespace>,
    files: BTreeMap<u64, NetFile>,
}

impl Registry {
    const fn new() -> Self {
        Self {
            namespaces: BTreeMap::new(),
            files: BTreeMap::new(),
        }
    }
}

static REGISTRY: SpinLock<Registry> = SpinLock::new(Registry::new());

/// Per-network-namespace `/net` scheme.
pub struct NetNsScheme;

impl NetNsScheme {
    fn alloc_file(&self, kind: NetFileKind) -> u64 {
        let id = NEXT_FILE_ID.fetch_add(1, Ordering::Relaxed);
        REGISTRY.lock().files.insert(id, NetFile { kind });
        id
    }

    fn open_info(&self, content: String) -> Result<OpenResult, SyscallError> {
        let size = content.len() as u64;
        let file_id = self.alloc_file(NetFileKind::Info { content });
        Ok(OpenResult {
            file_id,
            size: Some(size),
            flags: FileFlags::empty(),
        })
    }

    fn open_device(&self, kind: NetFileKind) -> OpenResult {
        let file_id = self.alloc_file(kind);
        OpenResult {
            file_id,
            size: None,
            flags: FileFlags::DEVICE,
        }
    }

    fn open_dir(&self, kind: NetFileKind) -> OpenResult {
        let file_id = self.alloc_file(kind);
        OpenResult {
            file_id,
            size: None,
            flags: FileFlags::DIRECTORY,
        }
    }

    fn open_for_key(
        &self,
        key: u32,
        path: &str,
        _flags: OpenFlags,
    ) -> Result<OpenResult, SyscallError> {
        if key == 0 {
            return Err(SyscallError::PermissionDenied);
        }
        let rel = path.trim_matches('/');
        if rel.is_empty() {
            return Ok(self.open_dir(NetFileKind::Root));
        }
        let segments: Vec<&str> = rel.split('/').collect();
        if segments
            .iter()
            .any(|segment| segment.is_empty() || *segment == "." || *segment == "..")
        {
            return Err(SyscallError::InvalidArgument);
        }
        match segments.as_slice() {
            ["tcp"] => Ok(self.open_dir(NetFileKind::TcpDir)),
            ["udp"] => Ok(self.open_dir(NetFileKind::UdpDir)),
            ["ifaces"] => Ok(self.open_dir(NetFileKind::IfacesDir { ns_key: key })),
            ["ifaces", name] => {
                if !valid_iface_name(name) {
                    return Err(SyscallError::InvalidArgument);
                }
                Ok(self.open_dir(NetFileKind::IfaceDir))
            }
            ["ifaces", name, "addr"] => {
                if !valid_iface_name(name) {
                    return Err(SyscallError::InvalidArgument);
                }
                Ok(self.open_device(NetFileKind::IfaceAddr {
                    ns_key: key,
                    name: name.to_string(),
                }))
            }
            ["ifaces", name, "up"] => {
                if !valid_iface_name(name) {
                    return Err(SyscallError::InvalidArgument);
                }
                Ok(self.open_device(NetFileKind::IfaceUp {
                    ns_key: key,
                    name: name.to_string(),
                }))
            }
            ["routes"] => Ok(self.open_dir(NetFileKind::RoutesDir)),
            ["routes", "default"] => Ok(self.open_device(NetFileKind::RouteDefault { ns_key: key })),
            ["routes", "table"] => {
                let content = Self::routes_table(key);
                self.open_info(content)
            }
            ["tcp", "connections"] => {
                let content = Self::connections_info(key);
                self.open_info(content)
            }
            ["tcp", "listeners"] => {
                let content = Self::listeners_info(key);
                self.open_info(content)
            }
            ["tcp", "stats"] | ["stats"] => {
                let content = Self::stats_info(key);
                self.open_info(content)
            }
            ["tcp", "accept", port_text] => {
                let port = parse_port(port_text)?;
                let acceptor = Arc::new(TcpAcceptor {
                    port,
                    pending: SpinLock::new(VecDeque::new()),
                });
                {
                    let mut reg = REGISTRY.lock();
                    let ns = reg.namespaces.entry(key).or_insert_with(NetNamespace::new);
                    if ns.tcp_acceptors.contains_key(&port) {
                        return Err(SyscallError::AddrInUse);
                    }
                    ns.tcp_acceptors.insert(port, acceptor.clone());
                }
                Ok(self.open_device(NetFileKind::TcpAcceptor {
                    ns_key: key,
                    port,
                    acceptor,
                }))
            }
            ["tcp", "adopt", fid_text] => {
                let fid = fid_text
                    .parse::<u64>()
                    .map_err(|_| SyscallError::InvalidArgument)?;
                let (pair, allowed) = {
                    let mut reg = REGISTRY.lock();
                    let Some(ns) = reg.namespaces.get_mut(&key) else {
                        return Err(SyscallError::BadHandle);
                    };
                    let Some(conn) = ns.tcp_conns.get_mut(&fid) else {
                        return Err(SyscallError::BadHandle);
                    };
                    if !conn.server_pending {
                        return Err(SyscallError::BadHandle);
                    }
                    conn.server_pending = false;
                    conn.server_open = true;
                    (conn.pair.clone(), true)
                };
                let _ = allowed;
                Ok(self.open_device(NetFileKind::TcpConn {
                    conn_ns_key: key,
                    fid,
                    pair,
                    side: TcpSide::Server,
                }))
            }
            ["tcp", "connect", ip_text, port_text] | ["tcp", "connect", ip_text, port_text, _] => {
                let remote_addr = parse_ipv4(ip_text)?;
                let remote_port = parse_port(port_text)?;
                let local_port_opt = if let Some(local_text) = segments.get(4) {
                    Some(parse_port(local_text)?)
                } else {
                    None
                };
                let (conn_ns_key, fid, pair) = {
                    let mut reg = REGISTRY.lock();
                    reg.namespaces
                        .entry(key)
                        .or_insert_with(NetNamespace::new);
                    let (target_ns_key, client_addr) = resolve_route(&reg, key, remote_addr)?;
                    let local_port = match local_port_opt {
                        Some(port) => {
                            if tcp_client_port_in_use(&reg, key, port) {
                                return Err(SyscallError::AddrInUse);
                            }
                            port
                        }
                        None => alloc_ephemeral_tcp_port_for_client(&mut reg, key)?,
                    };
                    let target_ns = reg
                        .namespaces
                        .get_mut(&target_ns_key)
                        .ok_or(SyscallError::NetworkUnreachable)?;
                    let acceptor = target_ns
                        .tcp_acceptors
                        .get(&remote_port)
                        .cloned()
                        .ok_or(SyscallError::ConnectionRefused)?;
                    if acceptor.pending.lock().len() >= MAX_TCP_BACKLOG {
                        return Err(SyscallError::QueueFull);
                    }
                    let fid = target_ns.alloc_fid();
                    let pair = Arc::new(TcpPair {
                        c2s: UnixStreamInner::new(),
                        s2c: UnixStreamInner::new(),
                    });
                    target_ns.tcp_conns.insert(
                        fid,
                        TcpConnRecord {
                            fid,
                            remote_addr,
                            remote_port,
                            local_port,
                            client_addr,
                            client_ns_key: key,
                            pair: pair.clone(),
                            client_open: true,
                            server_pending: true,
                            server_open: false,
                        },
                    );
                    acceptor.pending.lock().push_back(fid);
                    (target_ns_key, fid, pair)
                };
                Ok(self.open_device(NetFileKind::TcpConn {
                    conn_ns_key,
                    fid,
                    pair,
                    side: TcpSide::Client,
                }))
            }
            ["udp", "bind", port_text] => {
                let port = parse_port(port_text)?;
                let endpoint = Arc::new(UdpEndpoint {
                    local_port: port,
                    queue: SpinLock::new(VecDeque::new()),
                    last_peer: SpinLock::new(None),
                });
                {
                    let mut reg = REGISTRY.lock();
                    let ns = reg.namespaces.entry(key).or_insert_with(NetNamespace::new);
                    if ns.udp_ports.contains_key(&port) {
                        return Err(SyscallError::AddrInUse);
                    }
                    ns.udp_ports.insert(port, endpoint.clone());
                }
                Ok(self.open_device(NetFileKind::UdpBound {
                    ns_key: key,
                    endpoint,
                }))
            }
            ["udp", "connect", ip_text, port_text] => {
                let remote_addr = parse_ipv4(ip_text)?;
                let remote_port = parse_port(port_text)?;
                let (endpoint, target_ns_key, source_addr) = {
                    let mut reg = REGISTRY.lock();
                    reg.namespaces
                        .entry(key)
                        .or_insert_with(NetNamespace::new);
                    let (target_ns_key, source_addr) = resolve_route(&reg, key, remote_addr)?;
                    let ns = reg
                        .namespaces
                        .get_mut(&key)
                        .ok_or(SyscallError::NetworkUnreachable)?;
                    let local_port = ns.alloc_ephemeral_udp_port()?;
                    let endpoint = Arc::new(UdpEndpoint {
                        local_port,
                        queue: SpinLock::new(VecDeque::new()),
                        last_peer: SpinLock::new(None),
                    });
                    ns.udp_ports.insert(local_port, endpoint.clone());
                    (endpoint, target_ns_key, source_addr)
                };
                Ok(self.open_device(NetFileKind::UdpConnected {
                    ns_key: key,
                    endpoint,
                    target_ns_key,
                    remote_port,
                    source_addr,
                }))
            }
            ["udp", "send", ip_text, port_text] => {
                let remote_addr = parse_ipv4(ip_text)?;
                let remote_port = parse_port(port_text)?;
                let (src_port, target_ns_key, source_addr) = {
                    let mut reg = REGISTRY.lock();
                    reg.namespaces
                        .entry(key)
                        .or_insert_with(NetNamespace::new);
                    let (target_ns_key, source_addr) = resolve_route(&reg, key, remote_addr)?;
                    let ns = reg
                        .namespaces
                        .get_mut(&key)
                        .ok_or(SyscallError::NetworkUnreachable)?;
                    let src_port = ns.alloc_ephemeral_udp_port()?;
                    (src_port, target_ns_key, source_addr)
                };
                Ok(self.open_device(NetFileKind::UdpSend {
                    src_port,
                    target_ns_key,
                    remote_port,
                    source_addr,
                }))
            }
            _ => Err(SyscallError::NotFound),
        }
    }

    fn connections_info(key: u32) -> String {
        let reg = REGISTRY.lock();
        let mut out = String::new();
        for (conn_ns_key, ns) in reg.namespaces.iter() {
            for conn in ns.tcp_conns.values() {
                if *conn_ns_key == key && (conn.server_pending || conn.server_open) {
                    let _ = writeln!(
                        out,
                        "fid={} local={}:{} remote={}:{} state=ESTABLISHED",
                        conn.fid,
                        format_ipv4(conn.remote_addr),
                        conn.remote_port,
                        format_ipv4(conn.client_addr),
                        conn.local_port
                    );
                }
                if conn.client_ns_key == key && conn.client_open {
                    let _ = writeln!(
                        out,
                        "fid={} local={}:{} remote={}:{} state=ESTABLISHED",
                        conn.fid,
                        format_ipv4(conn.client_addr),
                        conn.local_port,
                        format_ipv4(conn.remote_addr),
                        conn.remote_port
                    );
                }
            }
        }
        if out.is_empty() {
            out.push_str("none\n");
        }
        out
    }

    fn listeners_info(key: u32) -> String {
        let reg = REGISTRY.lock();
        let mut out = String::new();
        if let Some(ns) = reg.namespaces.get(&key) {
            for acceptor in ns.tcp_acceptors.values() {
                let _ = writeln!(
                    out,
                    "port={} mode=accept backlog={}",
                    acceptor.port,
                    acceptor.pending.lock().len()
                );
            }
        }
        if out.is_empty() {
            out.push_str("none\n");
        }
        out
    }

    fn stats_info(key: u32) -> String {
        let reg = REGISTRY.lock();
        let mut out = String::new();
        if let Some(ns) = reg.namespaces.get(&key) {
            let _ = writeln!(out, "tcp_acceptors={}", ns.tcp_acceptors.len());
            let _ = writeln!(out, "tcp_connections={}", ns.tcp_conns.len());
            let _ = writeln!(out, "udp_sockets={}", ns.udp_ports.len());
            let _ = writeln!(out, "interfaces={}", ns.interfaces.len());
            let _ = writeln!(out, "default_route={}", ns.default_gateway.is_some());
        } else {
            out.push_str(
                "tcp_acceptors=0\ntcp_connections=0\nudp_sockets=0\ninterfaces=1\ndefault_route=false\n",
            );
        }
        out
    }

    fn routes_table(key: u32) -> String {
        let reg = REGISTRY.lock();
        let mut out = String::new();
        if let Some(ns) = reg.namespaces.get(&key) {
            for (name, iface) in ns.interfaces.iter() {
                let _ = writeln!(
                    out,
                    "iface {} addr={}/{} up={}",
                    name,
                    format_ipv4(iface.addr),
                    iface.prefix,
                    if iface.up { 1 } else { 0 }
                );
            }
            for (name, iface) in ns.interfaces.iter() {
                if interface_in_subnet(iface.addr, iface) {
                    let net = network_addr(iface.addr, iface.prefix);
                    let _ = writeln!(
                        out,
                        "route connected {}/{} dev {}",
                        format_ipv4(net),
                        iface.prefix,
                        name
                    );
                }
            }
            if let Some(gw) = ns.default_gateway {
                let dev = ns
                    .interfaces
                    .iter()
                    .find(|(_, iface)| interface_in_subnet(gw, iface))
                    .map(|(name, _)| name.as_str())
                    .unwrap_or("unresolved");
                let _ = writeln!(
                    out,
                    "route default via {} dev {}",
                    format_ipv4(gw),
                    dev
                );
            }
        } else {
            out.push_str("none\n");
        }
        out
    }

    fn iface_addr_text(ns_key: u32, name: &str) -> String {
        let reg = REGISTRY.lock();
        match reg
            .namespaces
            .get(&ns_key)
            .and_then(|ns| ns.interfaces.get(name))
        {
            Some(iface) => alloc::format!("{}/{}\n", format_ipv4(iface.addr), iface.prefix),
            None => String::from("none\n"),
        }
    }

    fn iface_up_text(ns_key: u32, name: &str) -> String {
        let reg = REGISTRY.lock();
        let up = reg
            .namespaces
            .get(&ns_key)
            .and_then(|ns| ns.interfaces.get(name))
            .map(|iface| iface.up)
            .unwrap_or(false);
        if up {
            String::from("1\n")
        } else {
            String::from("0\n")
        }
    }

    fn route_default_text(ns_key: u32) -> String {
        let reg = REGISTRY.lock();
        match reg.namespaces.get(&ns_key).and_then(|ns| ns.default_gateway) {
            Some(gw) => alloc::format!("via {}\n", format_ipv4(gw)),
            None => String::from("none\n"),
        }
    }

    fn write_iface_addr(ns_key: u32, name: &str, raw: &[u8]) -> Result<(), SyscallError> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| SyscallError::InvalidArgument)?
            .trim();
        if text.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }
        let mut reg = REGISTRY.lock();
        if text == "none" {
            if name == "lo" {
                return Err(SyscallError::InvalidArgument);
            }
            if let Some(ns) = reg.namespaces.get_mut(&ns_key) {
                ns.interfaces.remove(name);
            }
            return Ok(());
        }
        let (addr, prefix) = parse_ipv4_prefix(text)?;
        if name == "lo" {
            if !is_loopback(addr) || prefix < 8 {
                return Err(SyscallError::InvalidArgument);
            }
        } else if is_loopback(addr) || addr == [0, 0, 0, 0] {
            return Err(SyscallError::InvalidArgument);
        }
        let duplicate = !is_loopback(addr)
            && reg.namespaces.iter().any(|(key, ns)| {
                ns.interfaces.iter().any(|(iface_name, iface)| {
                    iface.addr == addr && !(*key == ns_key && iface_name.as_str() == name)
                })
            });
        if duplicate {
            return Err(SyscallError::AddrInUse);
        }
        let ns = reg
            .namespaces
            .entry(ns_key)
            .or_insert_with(NetNamespace::new);
        let up = ns.interfaces.get(name).map(|iface| iface.up).unwrap_or(false);
        ns.interfaces.insert(
            String::from(name),
            NetInterface { addr, prefix, up },
        );
        Ok(())
    }

    fn write_iface_up(ns_key: u32, name: &str, raw: &[u8]) -> Result<(), SyscallError> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| SyscallError::InvalidArgument)?
            .trim();
        let up = match text {
            "1" | "up" | "on" => true,
            "0" | "down" | "off" => false,
            _ => return Err(SyscallError::InvalidArgument),
        };
        let mut reg = REGISTRY.lock();
        let ns = reg
            .namespaces
            .entry(ns_key)
            .or_insert_with(NetNamespace::new);
        let iface = ns
            .interfaces
            .get_mut(name)
            .ok_or(SyscallError::NotFound)?;
        iface.up = up;
        Ok(())
    }

    fn write_route_default(ns_key: u32, raw: &[u8]) -> Result<(), SyscallError> {
        let text = core::str::from_utf8(raw)
            .map_err(|_| SyscallError::InvalidArgument)?
            .trim();
        let mut reg = REGISTRY.lock();
        let ns = reg
            .namespaces
            .entry(ns_key)
            .or_insert_with(NetNamespace::new);
        if text == "none" {
            ns.default_gateway = None;
            return Ok(());
        }
        let gw_text = text.strip_prefix("via ").unwrap_or(text).trim();
        let gw = parse_ipv4(gw_text)?;
        if gw == [0, 0, 0, 0] || is_loopback(gw) {
            return Err(SyscallError::InvalidArgument);
        }
        ns.default_gateway = Some(gw);
        Ok(())
    }

    fn serve_text(text: &[u8], offset: u64, buf: &mut [u8]) -> usize {
        if offset >= text.len() as u64 || buf.is_empty() {
            return 0;
        }
        let start = offset as usize;
        let n = core::cmp::min(buf.len(), text.len() - start);
        buf[..n].copy_from_slice(&text[start..start + n]);
        n
    }

    fn udp_deliver(ns_key: u32, dst_port: u16, datagram: UdpDatagram) -> Result<(), SyscallError> {
        let target = {
            let reg = REGISTRY.lock();
            reg.namespaces
                .get(&ns_key)
                .and_then(|ns| ns.udp_ports.get(&dst_port))
                .cloned()
        };
        let Some(endpoint) = target else {
            // UDP to an unbound port in this namespace is silently dropped.
            return Ok(());
        };
        let mut queue = endpoint.queue.lock();
        if queue.len() >= MAX_UDP_DATAGRAMS {
            return Err(SyscallError::Again);
        }
        let bytes: usize = queue.iter().map(|item| item.data.len()).sum();
        if bytes.saturating_add(datagram.data.len()) > MAX_UDP_BYTES {
            return Err(SyscallError::Again);
        }
        queue.push_back(datagram);
        drop(queue);
        crate::process::linux_socket::unix_wake_waiters();
        Ok(())
    }

    fn cleanup_connection(ns: &mut NetNamespace, fid: u64) {
        let remove = ns
            .tcp_conns
            .get(&fid)
            .map(|conn| !conn.client_open && !conn.server_open && !conn.server_pending)
            .unwrap_or(false);
        if remove {
            ns.tcp_conns.remove(&fid);
        }
    }

    fn prune_namespace(reg: &mut Registry, key: u32) {
        let empty = reg
            .namespaces
            .get(&key)
            .map(|ns| {
                let default_lo = ns
                    .interfaces
                    .get("lo")
                    .map(|iface| {
                        iface.addr == [127, 0, 0, 1] && iface.prefix == 8 && iface.up
                    })
                    .unwrap_or(false);
                ns.tcp_acceptors.is_empty()
                    && ns.tcp_conns.is_empty()
                    && ns.udp_ports.is_empty()
                    && ns.interfaces.len() == 1
                    && default_lo
                    && ns.default_gateway.is_none()
            })
            .unwrap_or(false);
        if empty {
            reg.namespaces.remove(&key);
        }
    }
}

impl Scheme for NetNsScheme {
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let key = crate::silo::current_net_namespace_key();
        self.open_for_key(key, path, flags)
    }

    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        let kind = {
            let reg = REGISTRY.lock();
            reg.files
                .get(&file_id)
                .ok_or(SyscallError::BadHandle)?
                .kind
                .clone()
        };
        match kind {
            NetFileKind::Root
            | NetFileKind::TcpDir
            | NetFileKind::UdpDir
            | NetFileKind::IfacesDir { .. }
            | NetFileKind::IfaceDir
            | NetFileKind::RoutesDir => Err(SyscallError::IsADirectory),
            NetFileKind::Info { content } => Ok(Self::serve_text(content.as_bytes(), offset, buf)),
            NetFileKind::IfaceAddr { ns_key, name } => {
                let content = Self::iface_addr_text(ns_key, &name);
                Ok(Self::serve_text(content.as_bytes(), offset, buf))
            }
            NetFileKind::IfaceUp { ns_key, name } => {
                let content = Self::iface_up_text(ns_key, &name);
                Ok(Self::serve_text(content.as_bytes(), offset, buf))
            }
            NetFileKind::RouteDefault { ns_key } => {
                let content = Self::route_default_text(ns_key);
                Ok(Self::serve_text(content.as_bytes(), offset, buf))
            }
            NetFileKind::TcpAcceptor { acceptor, .. } => {
                if buf.len() < 8 {
                    return Err(SyscallError::InvalidArgument);
                }
                let fid = acceptor
                    .pending
                    .lock()
                    .pop_front()
                    .ok_or(SyscallError::Again)?;
                buf[..8].copy_from_slice(&fid.to_le_bytes());
                Ok(8)
            }
            NetFileKind::TcpConn { pair, side, .. } => {
                let reader = match side {
                    TcpSide::Client => &pair.s2c,
                    TcpSide::Server => &pair.c2s,
                };
                let n = reader.pop(buf);
                if n != 0 {
                    Ok(n)
                } else if reader.is_eof() {
                    Ok(0)
                } else {
                    Err(SyscallError::Again)
                }
            }
            NetFileKind::UdpBound { endpoint, .. } => {
                let datagram = endpoint
                    .queue
                    .lock()
                    .pop_front()
                    .ok_or(SyscallError::Again)?;
                *endpoint.last_peer.lock() = Some((datagram.src_addr, datagram.src_port));
                if buf.len() < UDP_HEADER_LEN {
                    return Err(SyscallError::InvalidArgument);
                }
                buf[..UDP_HEADER_LEN].fill(0);
                buf[0] = 4;
                buf[1..5].copy_from_slice(&datagram.src_addr);
                buf[17..19].copy_from_slice(&datagram.src_port.to_be_bytes());
                let payload = core::cmp::min(datagram.data.len(), buf.len() - UDP_HEADER_LEN);
                buf[UDP_HEADER_LEN..UDP_HEADER_LEN + payload]
                    .copy_from_slice(&datagram.data[..payload]);
                Ok(UDP_HEADER_LEN + payload)
            }
            NetFileKind::UdpConnected { endpoint, .. } => {
                let datagram = endpoint
                    .queue
                    .lock()
                    .pop_front()
                    .ok_or(SyscallError::Again)?;
                let n = core::cmp::min(datagram.data.len(), buf.len());
                buf[..n].copy_from_slice(&datagram.data[..n]);
                Ok(n)
            }
            NetFileKind::UdpSend { .. } => Err(SyscallError::Again),
        }
    }

    fn write(&self, file_id: u64, _offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        let kind = {
            let reg = REGISTRY.lock();
            reg.files
                .get(&file_id)
                .ok_or(SyscallError::BadHandle)?
                .kind
                .clone()
        };
        match kind {
            NetFileKind::IfaceAddr { ns_key, name } => {
                Self::write_iface_addr(ns_key, &name, buf)?;
                Ok(buf.len())
            }
            NetFileKind::IfaceUp { ns_key, name } => {
                Self::write_iface_up(ns_key, &name, buf)?;
                Ok(buf.len())
            }
            NetFileKind::RouteDefault { ns_key } => {
                Self::write_route_default(ns_key, buf)?;
                Ok(buf.len())
            }
            NetFileKind::TcpConn { pair, side, .. } => {
                let writer = match side {
                    TcpSide::Client => &pair.c2s,
                    TcpSide::Server => &pair.s2c,
                };
                let n = writer.push(buf, MAX_TCP_BUFFER);
                if n == 0 && !buf.is_empty() {
                    Err(SyscallError::Again)
                } else {
                    Ok(n)
                }
            }
            NetFileKind::UdpBound {
                ns_key, endpoint, ..
            } => {
                let peer = *endpoint.last_peer.lock();
                let (_addr, port) = peer.ok_or(SyscallError::NotConnected)?;
                if buf.len() > MAX_DATAGRAM_SIZE {
                    return Err(SyscallError::MessageSize);
                }
                Self::udp_deliver(
                    ns_key,
                    port,
                    UdpDatagram {
                        src_addr: [127, 0, 0, 1],
                        src_port: endpoint.local_port,
                        data: buf.to_vec(),
                    },
                )?;
                Ok(buf.len())
            }
            NetFileKind::UdpConnected {
                endpoint,
                target_ns_key,
                remote_port,
                source_addr,
                ..
            } => {
                if buf.len() > MAX_DATAGRAM_SIZE {
                    return Err(SyscallError::MessageSize);
                }
                Self::udp_deliver(
                    target_ns_key,
                    remote_port,
                    UdpDatagram {
                        src_addr: source_addr,
                        src_port: endpoint.local_port,
                        data: buf.to_vec(),
                    },
                )?;
                Ok(buf.len())
            }
            NetFileKind::UdpSend {
                src_port,
                target_ns_key,
                remote_port,
                source_addr,
                ..
            } => {
                if buf.len() > MAX_DATAGRAM_SIZE {
                    return Err(SyscallError::MessageSize);
                }
                Self::udp_deliver(
                    target_ns_key,
                    remote_port,
                    UdpDatagram {
                        src_addr: source_addr,
                        src_port,
                        data: buf.to_vec(),
                    },
                )?;
                Ok(buf.len())
            }
            _ => Err(SyscallError::InvalidArgument),
        }
    }

    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        let kind = {
            let mut reg = REGISTRY.lock();
            reg.files
                .remove(&file_id)
                .ok_or(SyscallError::BadHandle)?
                .kind
        };
        let mut reg = REGISTRY.lock();
        match kind {
            NetFileKind::TcpAcceptor {
                ns_key,
                port,
                acceptor,
            } => {
                if let Some(ns) = reg.namespaces.get_mut(&ns_key) {
                    if ns
                        .tcp_acceptors
                        .get(&port)
                        .map(|current| Arc::ptr_eq(current, &acceptor))
                        .unwrap_or(false)
                    {
                        ns.tcp_acceptors.remove(&port);
                    }
                    let pending: Vec<u64> = acceptor.pending.lock().drain(..).collect();
                    for fid in pending {
                        if let Some(conn) = ns.tcp_conns.get_mut(&fid) {
                            if conn.server_pending {
                                conn.server_pending = false;
                                conn.pair.s2c.close();
                            }
                        }
                        Self::cleanup_connection(ns, fid);
                    }
                }
                Self::prune_namespace(&mut reg, ns_key);
            }
            NetFileKind::TcpConn {
                conn_ns_key,
                fid,
                pair,
                side,
            } => {
                if let Some(ns) = reg.namespaces.get_mut(&conn_ns_key) {
                    match side {
                        TcpSide::Client => {
                            pair.c2s.close();
                            if let Some(conn) = ns.tcp_conns.get_mut(&fid) {
                                conn.client_open = false;
                            }
                        }
                        TcpSide::Server => {
                            pair.s2c.close();
                            if let Some(conn) = ns.tcp_conns.get_mut(&fid) {
                                conn.server_open = false;
                            }
                        }
                    }
                    Self::cleanup_connection(ns, fid);
                }
                Self::prune_namespace(&mut reg, conn_ns_key);
            }
            NetFileKind::UdpBound { ns_key, endpoint } => {
                if let Some(ns) = reg.namespaces.get_mut(&ns_key) {
                    if ns
                        .udp_ports
                        .get(&endpoint.local_port)
                        .map(|current| Arc::ptr_eq(current, &endpoint))
                        .unwrap_or(false)
                    {
                        ns.udp_ports.remove(&endpoint.local_port);
                    }
                }
                Self::prune_namespace(&mut reg, ns_key);
            }
            NetFileKind::UdpConnected {
                ns_key, endpoint, ..
            } => {
                if let Some(ns) = reg.namespaces.get_mut(&ns_key) {
                    if ns
                        .udp_ports
                        .get(&endpoint.local_port)
                        .map(|current| Arc::ptr_eq(current, &endpoint))
                        .unwrap_or(false)
                    {
                        ns.udp_ports.remove(&endpoint.local_port);
                    }
                }
                Self::prune_namespace(&mut reg, ns_key);
            }
            _ => {}
        }
        Ok(())
    }

    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        let reg = REGISTRY.lock();
        let kind = &reg.files.get(&file_id).ok_or(SyscallError::BadHandle)?.kind;
        match kind {
            NetFileKind::Info { content } => Ok(content.len() as u64),
            _ => Ok(0),
        }
    }

    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let kind = {
            let reg = REGISTRY.lock();
            reg.files
                .get(&file_id)
                .ok_or(SyscallError::BadHandle)?
                .kind
                .clone()
        };
        let st = match kind {
            NetFileKind::Root
            | NetFileKind::TcpDir
            | NetFileKind::UdpDir
            | NetFileKind::IfacesDir { .. }
            | NetFileKind::IfaceDir
            | NetFileKind::RoutesDir => FileStat {
                st_ino: file_id,
                st_mode: 0o040755,
                st_nlink: 2,
                st_size: 0,
                st_blksize: 4096,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
            NetFileKind::Info { content } => FileStat {
                st_ino: file_id,
                st_mode: 0o100444,
                st_nlink: 1,
                st_size: content.len() as u64,
                st_blksize: 1,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
            _ => FileStat {
                st_ino: file_id,
                st_mode: 0o020666,
                st_nlink: 1,
                st_size: 0,
                st_blksize: 1,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
        };
        Ok(finalize_pseudo_stat(st, DEV_NETNS, 1))
    }

    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        let kind = {
            let reg = REGISTRY.lock();
            reg.files
                .get(&file_id)
                .ok_or(SyscallError::BadHandle)?
                .kind
                .clone()
        };
        let entries: Vec<(String, u8)> = match kind {
            NetFileKind::Root => alloc::vec![
                (String::from("tcp"), DT_DIR),
                (String::from("udp"), DT_DIR),
                (String::from("ifaces"), DT_DIR),
                (String::from("routes"), DT_DIR),
            ],
            NetFileKind::TcpDir => alloc::vec![
                (String::from("connections"), DT_REG),
                (String::from("listeners"), DT_REG),
                (String::from("stats"), DT_REG),
            ],
            NetFileKind::UdpDir => Vec::new(),
            NetFileKind::IfacesDir { ns_key } => {
                let reg = REGISTRY.lock();
                match reg.namespaces.get(&ns_key) {
                    Some(ns) => ns
                        .interfaces
                        .keys()
                        .map(|name| (name.clone(), DT_DIR))
                        .collect(),
                    None => alloc::vec![(String::from("lo"), DT_DIR)],
                }
            }
            NetFileKind::IfaceDir => alloc::vec![
                (String::from("addr"), DT_REG),
                (String::from("up"), DT_REG),
            ],
            NetFileKind::RoutesDir => alloc::vec![
                (String::from("default"), DT_REG),
                (String::from("table"), DT_REG),
            ],
            _ => return Err(SyscallError::NotADirectory),
        };
        Ok(entries
            .into_iter()
            .enumerate()
            .map(|(index, (name, file_type))| DirEntry {
                ino: index as u64 + 1,
                file_type,
                name,
            })
            .collect())
    }
}

fn parse_port(text: &str) -> Result<u16, SyscallError> {
    let port = text
        .parse::<u16>()
        .map_err(|_| SyscallError::InvalidArgument)?;
    if port == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(port)
}

fn parse_ipv4(text: &str) -> Result<[u8; 4], SyscallError> {
    let mut parts = text.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next().ok_or(SyscallError::InvalidArgument)?;
        if part.is_empty() {
            return Err(SyscallError::InvalidArgument);
        }
        *slot = part
            .parse::<u8>()
            .map_err(|_| SyscallError::InvalidArgument)?;
    }
    if parts.next().is_some() {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(out)
}

fn format_ipv4(addr: [u8; 4]) -> String {
    alloc::format!("{}.{}.{}.{}", addr[0], addr[1], addr[2], addr[3])
}

fn is_loopback(addr: [u8; 4]) -> bool {
    addr[0] == 127
}

#[cfg(feature = "selftest")]
pub fn selftest_netns_routing() -> Result<(), &'static str> {
    const NS_A: u32 = 0x7fff_0011;
    const NS_B: u32 = 0x7fff_0012;
    const NS_C: u32 = 0x7fff_0013;
    const NS_D: u32 = 0x7fff_0014;
    const RW: OpenFlags = OpenFlags::READ.union(OpenFlags::WRITE);
    let scheme = NetNsScheme;
    let write_cfg = |key: u32, path: &str, value: &str| -> Result<(), &'static str> {
        let file = scheme
            .open_for_key(key, path, RW)
            .map_err(|_| "open netns config")?;
        let n = scheme
            .write(file.file_id, 0, value.as_bytes())
            .map_err(|_| "write netns config")?;
        let _ = scheme.close(file.file_id);
        if n != value.len() {
            return Err("short netns config write");
        }
        Ok(())
    };

    write_cfg(NS_B, "ifaces/eth0/addr", "10.0.0.2/24")?;
    write_cfg(NS_B, "ifaces/eth0/up", "1")?;
    write_cfg(NS_B, "ifaces/eth1/addr", "10.1.0.1/24")?;
    write_cfg(NS_B, "ifaces/eth1/up", "1")?;
    write_cfg(NS_A, "ifaces/eth0/addr", "10.0.0.1/24")?;
    write_cfg(NS_A, "ifaces/eth0/up", "1")?;
    write_cfg(NS_A, "routes/default", "via 10.0.0.2")?;
    write_cfg(NS_C, "ifaces/eth0/addr", "10.1.0.2/24")?;
    write_cfg(NS_C, "ifaces/eth0/up", "1")?;

    // Interface config readback + route table snapshot.
    let addr_file = scheme
        .open_for_key(NS_A, "ifaces/eth0/addr", OpenFlags::READ)
        .map_err(|_| "open iface addr")?;
    let mut buf = [0u8; 512];
    let n = scheme
        .read(addr_file.file_id, 0, &mut buf)
        .map_err(|_| "read iface addr")?;
    let addr_text = core::str::from_utf8(&buf[..n]).map_err(|_| "iface addr utf8")?;
    if addr_text != "10.0.0.1/24\n" {
        return Err("iface addr readback");
    }
    let _ = scheme.close(addr_file.file_id);
    let table = scheme
        .open_for_key(NS_A, "routes/table", OpenFlags::READ)
        .map_err(|_| "open routes table")?;
    let n = scheme
        .read(table.file_id, 0, &mut buf)
        .map_err(|_| "read routes table")?;
    let table_text = core::str::from_utf8(&buf[..n]).map_err(|_| "routes table utf8")?;
    if !table_text.contains("iface eth0 addr=10.0.0.1/24 up=1")
        || !table_text.contains("route connected 10.0.0.0/24 dev eth0")
        || !table_text.contains("route default via 10.0.0.2 dev eth0")
    {
        return Err("routes table content");
    }
    let _ = scheme.close(table.file_id);
    let ifaces_dir = scheme
        .open_for_key(NS_A, "ifaces", OpenFlags::READ)
        .map_err(|_| "open ifaces dir")?;
    let entries = scheme
        .readdir(ifaces_dir.file_id)
        .map_err(|_| "readdir ifaces")?;
    if !entries.iter().any(|entry| entry.name == "lo")
        || !entries.iter().any(|entry| entry.name == "eth0")
    {
        return Err("ifaces listing");
    }
    let _ = scheme.close(ifaces_dir.file_id);

    // Duplicate external interface addresses are rejected.
    let dup = scheme
        .open_for_key(NS_C, "ifaces/eth9/addr", RW)
        .map_err(|_| "open duplicate iface")?;
    let dup_res = scheme.write(dup.file_id, 0, b"10.0.0.2/24");
    let _ = scheme.close(dup.file_id);
    if !matches!(dup_res, Err(SyscallError::AddrInUse)) {
        return Err("duplicate external IP accepted");
    }

    // Isolated namespaces still cannot route off their configured subnets.
    if !matches!(
        scheme.open_for_key(NS_D, "tcp/connect/10.1.0.2/45100", RW),
        Err(SyscallError::NetworkUnreachable)
    ) {
        return Err("unconfigured namespace routed externally");
    }
    if !matches!(
        scheme.open_for_key(NS_C, "tcp/connect/10.0.0.2/45100", RW),
        Err(SyscallError::NetworkUnreachable)
    ) {
        return Err("network namespace routed without default route");
    }

    // Connected + default-gateway TCP through NS_B to NS_C.
    let accept_c = scheme
        .open_for_key(NS_C, "tcp/accept/45100", RW)
        .map_err(|_| "open routed acceptor")?;
    let client_a = scheme
        .open_for_key(NS_A, "tcp/connect/10.1.0.2/45100/45102", RW)
        .map_err(|_| "routed TCP connect")?;
    let mut fid_buf = [0u8; 8];
    if scheme
        .read(accept_c.file_id, 0, &mut fid_buf)
        .map_err(|_| "routed accept read")?
        != 8
    {
        return Err("routed accept fid");
    }
    let fid = u64::from_le_bytes(fid_buf);
    let adopt_path = alloc::format!("tcp/adopt/{}", fid);
    let server_c = scheme
        .open_for_key(NS_C, &adopt_path, RW)
        .map_err(|_| "routed adopt")?;
    if scheme
        .write(client_a.file_id, 0, b"route")
        .map_err(|_| "routed client write")?
        != 5
    {
        return Err("routed TCP client write len");
    }
    let mut data = [0u8; 64];
    let n = scheme
        .read(server_c.file_id, 0, &mut data)
        .map_err(|_| "routed server read")?;
    if n != 5 || &data[..5] != b"route" {
        return Err("routed TCP payload");
    }
    if scheme
        .write(server_c.file_id, 0, b"reply")
        .map_err(|_| "routed server write")?
        != 5
    {
        return Err("routed TCP server write len");
    }
    let n = scheme
        .read(client_a.file_id, 0, &mut data)
        .map_err(|_| "routed client read")?;
    if n != 5 || &data[..5] != b"reply" {
        return Err("routed TCP reverse payload");
    }
    let conn_info = scheme
        .open_for_key(NS_A, "tcp/connections", OpenFlags::READ)
        .map_err(|_| "routed client connections")?;
    let n = scheme
        .read(conn_info.file_id, 0, &mut buf)
        .map_err(|_| "routed client connections read")?;
    let conn_text = core::str::from_utf8(&buf[..n]).map_err(|_| "connections utf8")?;
    if !conn_text.contains("local=10.0.0.1:45102")
        || !conn_text.contains("remote=10.1.0.2:45100")
    {
        return Err("routed client connection listing");
    }
    let _ = scheme.close(conn_info.file_id);
    let _ = scheme.close(server_c.file_id);
    let _ = scheme.close(client_a.file_id);
    let _ = scheme.close(accept_c.file_id);

    // Gateway-routed UDP one-shot and connected sockets.
    let recv_c = scheme
        .open_for_key(NS_C, "udp/bind/45101", RW)
        .map_err(|_| "routed UDP bind")?;
    let send_a = scheme
        .open_for_key(NS_A, "udp/send/10.1.0.2/45101", RW)
        .map_err(|_| "routed UDP send")?;
    if scheme
        .write(send_a.file_id, 0, b"gw")
        .map_err(|_| "routed UDP write")?
        != 2
    {
        return Err("routed UDP write len");
    }
    let n = scheme
        .read(recv_c.file_id, 0, &mut data)
        .map_err(|_| "routed UDP recv")?;
    if n != UDP_HEADER_LEN + 2 || data[1..5] != [10, 0, 0, 1] || &data[UDP_HEADER_LEN..n] != b"gw" {
        return Err("routed UDP payload/source");
    }
    let _ = scheme.close(send_a.file_id);
    let conn_udp = scheme
        .open_for_key(NS_A, "udp/connect/10.1.0.2/45101", RW)
        .map_err(|_| "routed UDP connect")?;
    if scheme
        .write(conn_udp.file_id, 0, b"c2")
        .map_err(|_| "routed UDP connected write")?
        != 2
    {
        return Err("routed UDP connected write len");
    }
    let n = scheme
        .read(recv_c.file_id, 0, &mut data)
        .map_err(|_| "routed UDP connected recv")?;
    if n != UDP_HEADER_LEN + 2 || data[1..5] != [10, 0, 0, 1] || &data[UDP_HEADER_LEN..n] != b"c2" {
        return Err("routed UDP connected payload/source");
    }
    let _ = scheme.close(conn_udp.file_id);
    let _ = scheme.close(recv_c.file_id);

    {
        let mut reg = REGISTRY.lock();
        for key in [NS_A, NS_B, NS_C, NS_D] {
            reg.namespaces.remove(&key);
        }
    }
    Ok(())
}

#[cfg(feature = "selftest")]
pub fn selftest_tcp_isolation() -> Result<(), &'static str> {
    const NS_A: u32 = 0x7fff_0001;
    const NS_B: u32 = 0x7fff_0002;
    const RW: OpenFlags = OpenFlags::READ.union(OpenFlags::WRITE);
    let scheme = NetNsScheme;
    if scheme
        .open_for_key(0, "tcp/connections", OpenFlags::READ)
        .is_ok()
    {
        return Err("host namespace must not open netns scheme");
    }
    if !matches!(
        scheme.open_for_key(NS_A, "tcp/connect/10.0.0.1/45001/45010", RW),
        Err(SyscallError::NetworkUnreachable)
    ) {
        return Err("non-loopback connect must be unreachable");
    }
    let accept_a = scheme
        .open_for_key(NS_A, "tcp/accept/45001", RW)
        .map_err(|_| "open ns A acceptor")?;
    if scheme
        .open_for_key(NS_B, "tcp/connect/127.0.0.1/45001", RW)
        .is_ok()
    {
        return Err("cross-netns connect succeeded");
    }
    let accept_b = scheme
        .open_for_key(NS_B, "tcp/accept/45001", RW)
        .map_err(|_| "same port in distinct netns rejected")?;
    let client = scheme
        .open_for_key(NS_A, "tcp/connect/127.0.0.1/45001/45002", RW)
        .map_err(|_| "same-netns connect")?;
    let mut fid_buf = [0u8; 8];
    if scheme
        .read(accept_a.file_id, 0, &mut fid_buf)
        .map_err(|_| "accept read")?
        != 8
    {
        return Err("accept fid length");
    }
    let fid = u64::from_le_bytes(fid_buf);
    let adopt_path = alloc::format!("tcp/adopt/{}", fid);
    let server = scheme
        .open_for_key(NS_A, &adopt_path, RW)
        .map_err(|_| "adopt")?;
    if scheme
        .write(client.file_id, 0, b"hello")
        .map_err(|_| "client write")?
        != 5
    {
        return Err("client write length");
    }
    let mut buf = [0u8; 16];
    let n = scheme
        .read(server.file_id, 0, &mut buf)
        .map_err(|_| "server read")?;
    if n != 5 || &buf[..5] != b"hello" {
        return Err("client->server payload");
    }
    if scheme
        .write(server.file_id, 0, b"world")
        .map_err(|_| "server write")?
        != 5
    {
        return Err("server write length");
    }
    let n = scheme
        .read(client.file_id, 0, &mut buf)
        .map_err(|_| "client read")?;
    if n != 5 || &buf[..5] != b"world" {
        return Err("server->client payload");
    }
    let info = scheme
        .open_for_key(NS_A, "tcp/connections", OpenFlags::READ)
        .map_err(|_| "connections info")?;
    let mut info_buf = [0u8; 256];
    let n = scheme
        .read(info.file_id, 0, &mut info_buf)
        .map_err(|_| "read connections info")?;
    let text = core::str::from_utf8(&info_buf[..n]).map_err(|_| "connections utf8")?;
    if !text.contains("ESTABLISHED") || !text.contains("45001") {
        return Err("connections info content");
    }
    let info_b = scheme
        .open_for_key(NS_B, "tcp/connections", OpenFlags::READ)
        .map_err(|_| "ns B connections info")?;
    let mut info_b_buf = [0u8; 64];
    let n = scheme
        .read(info_b.file_id, 0, &mut info_b_buf)
        .map_err(|_| "read ns B info")?;
    if &info_b_buf[..n] != b"none\n" {
        return Err("cross-netns connection listing leaked");
    }
    let _ = scheme.close(info_b.file_id);
    let _ = scheme.close(info.file_id);
    let _ = scheme.close(server.file_id);
    let _ = scheme.close(client.file_id);
    let _ = scheme.close(accept_b.file_id);
    let _ = scheme.close(accept_a.file_id);
    Ok(())
}

#[cfg(feature = "selftest")]
pub fn selftest_udp_isolation() -> Result<(), &'static str> {
    const NS_A: u32 = 0x7fff_0003;
    const NS_B: u32 = 0x7fff_0004;
    const RW: OpenFlags = OpenFlags::READ.union(OpenFlags::WRITE);
    let scheme = NetNsScheme;
    let recv_a = scheme
        .open_for_key(NS_A, "udp/bind/45003", RW)
        .map_err(|_| "udp bind ns A")?;
    if scheme.open_for_key(NS_A, "udp/bind/45003", RW).is_ok() {
        return Err("duplicate udp bind in same namespace");
    }
    let recv_b = scheme
        .open_for_key(NS_B, "udp/bind/45003", RW)
        .map_err(|_| "same udp port in distinct netns rejected")?;
    let send_a = scheme
        .open_for_key(NS_A, "udp/connect/127.0.0.1/45003", RW)
        .map_err(|_| "udp connect ns A")?;
    if scheme
        .write(send_a.file_id, 0, b"ping")
        .map_err(|_| "udp send ns A")?
        != 4
    {
        return Err("udp send length");
    }
    let mut buf = [0u8; 64];
    let n = scheme
        .read(recv_a.file_id, 0, &mut buf)
        .map_err(|_| "udp recv ns A")?;
    if n != UDP_HEADER_LEN + 4 || buf[0] != 4 || &buf[UDP_HEADER_LEN..n] != b"ping" {
        return Err("udp payload/header");
    }
    if scheme.read(recv_b.file_id, 0, &mut buf).is_ok() {
        return Err("cross-netns udp datagram delivered");
    }
    let send_b = scheme
        .open_for_key(NS_B, "udp/connect/127.0.0.1/45003", RW)
        .map_err(|_| "udp connect ns B")?;
    if scheme
        .write(send_b.file_id, 0, b"pong")
        .map_err(|_| "udp send ns B")?
        != 4
    {
        return Err("udp send B length");
    }
    let n = scheme
        .read(recv_b.file_id, 0, &mut buf)
        .map_err(|_| "udp recv ns B")?;
    if n != UDP_HEADER_LEN + 4 || &buf[UDP_HEADER_LEN..n] != b"pong" {
        return Err("udp ns B payload");
    }
    let oneshot = scheme
        .open_for_key(NS_A, "udp/send/127.0.0.1/45003", RW)
        .map_err(|_| "udp send path")?;
    if scheme
        .write(oneshot.file_id, 0, b"x")
        .map_err(|_| "udp one-shot write")?
        != 1
    {
        return Err("udp one-shot length");
    }
    let n = scheme
        .read(recv_a.file_id, 0, &mut buf)
        .map_err(|_| "udp one-shot recv")?;
    if n != UDP_HEADER_LEN + 1 || buf[UDP_HEADER_LEN] != b'x' {
        return Err("udp one-shot payload");
    }
    let _ = scheme.close(oneshot.file_id);
    let _ = scheme.close(send_b.file_id);
    let _ = scheme.close(send_a.file_id);
    let _ = scheme.close(recv_b.file_id);
    let _ = scheme.close(recv_a.file_id);
    Ok(())
}
