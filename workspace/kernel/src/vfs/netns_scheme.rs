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

struct NetNamespace {
    tcp_acceptors: BTreeMap<u16, Arc<TcpAcceptor>>,
    tcp_conns: BTreeMap<u64, TcpConnRecord>,
    udp_ports: BTreeMap<u16, Arc<UdpEndpoint>>,
    next_fid: u64,
    next_ephemeral: u16,
}

impl NetNamespace {
    fn new() -> Self {
        Self {
            tcp_acceptors: BTreeMap::new(),
            tcp_conns: BTreeMap::new(),
            udp_ports: BTreeMap::new(),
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

    fn tcp_local_port_in_use(&self, port: u16) -> bool {
        self.tcp_acceptors.contains_key(&port)
            || self
                .tcp_conns
                .values()
                .any(|conn| conn.local_port == port || conn.remote_port == port)
    }

    fn alloc_ephemeral_tcp_port(&mut self) -> Result<u16, SyscallError> {
        for _ in 0..21_000 {
            let port = self.next_ephemeral;
            self.next_ephemeral = if port >= 60_999 { 40_000 } else { port + 1 };
            if !self.tcp_local_port_in_use(port) {
                return Ok(port);
            }
        }
        Err(SyscallError::QueueFull)
    }
}

#[derive(Clone)]
enum NetFileKind {
    Root,
    TcpDir,
    UdpDir,
    Info {
        content: String,
    },
    TcpAcceptor {
        ns_key: u32,
        port: u16,
        acceptor: Arc<TcpAcceptor>,
    },
    TcpConn {
        ns_key: u32,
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
        remote_port: u16,
    },
    UdpSend {
        ns_key: u32,
        src_port: u16,
        remote_port: u16,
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
                    ns_key: key,
                    fid,
                    pair,
                    side: TcpSide::Server,
                }))
            }
            ["tcp", "connect", ip_text, port_text] | ["tcp", "connect", ip_text, port_text, _] => {
                let remote_addr = parse_ipv4(ip_text)?;
                if !is_loopback(remote_addr) {
                    return Err(SyscallError::NetworkUnreachable);
                }
                let remote_port = parse_port(port_text)?;
                let local_port_opt = if let Some(local_text) = segments.get(4) {
                    Some(parse_port(local_text)?)
                } else {
                    None
                };
                let (pair, fid, local_port) = {
                    let mut reg = REGISTRY.lock();
                    let ns = reg.namespaces.entry(key).or_insert_with(NetNamespace::new);
                    let acceptor = ns
                        .tcp_acceptors
                        .get(&remote_port)
                        .cloned()
                        .ok_or(SyscallError::ConnectionRefused)?;
                    let local_port = match local_port_opt {
                        Some(port) => {
                            if ns.tcp_local_port_in_use(port) {
                                return Err(SyscallError::AddrInUse);
                            }
                            port
                        }
                        None => ns.alloc_ephemeral_tcp_port()?,
                    };
                    if acceptor.pending.lock().len() >= MAX_TCP_BACKLOG {
                        return Err(SyscallError::QueueFull);
                    }
                    let fid = ns.alloc_fid();
                    let pair = Arc::new(TcpPair {
                        c2s: UnixStreamInner::new(),
                        s2c: UnixStreamInner::new(),
                    });
                    ns.tcp_conns.insert(
                        fid,
                        TcpConnRecord {
                            fid,
                            remote_addr,
                            remote_port,
                            local_port,
                            pair: pair.clone(),
                            client_open: true,
                            server_pending: true,
                            server_open: false,
                        },
                    );
                    acceptor.pending.lock().push_back(fid);
                    (pair, fid, local_port)
                };
                let _ = local_port;
                Ok(self.open_device(NetFileKind::TcpConn {
                    ns_key: key,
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
                if !is_loopback(remote_addr) {
                    return Err(SyscallError::NetworkUnreachable);
                }
                let remote_port = parse_port(port_text)?;
                let (endpoint, local_port) = {
                    let mut reg = REGISTRY.lock();
                    let ns = reg.namespaces.entry(key).or_insert_with(NetNamespace::new);
                    let local_port = ns.alloc_ephemeral_udp_port()?;
                    let endpoint = Arc::new(UdpEndpoint {
                        local_port,
                        queue: SpinLock::new(VecDeque::new()),
                        last_peer: SpinLock::new(None),
                    });
                    ns.udp_ports.insert(local_port, endpoint.clone());
                    (endpoint, local_port)
                };
                let _ = local_port;
                let _ = remote_addr;
                Ok(self.open_device(NetFileKind::UdpConnected {
                    ns_key: key,
                    endpoint,
                    remote_port,
                }))
            }
            ["udp", "send", ip_text, port_text] => {
                let remote_addr = parse_ipv4(ip_text)?;
                if !is_loopback(remote_addr) {
                    return Err(SyscallError::NetworkUnreachable);
                }
                let remote_port = parse_port(port_text)?;
                let src_port = {
                    let mut reg = REGISTRY.lock();
                    let ns = reg.namespaces.entry(key).or_insert_with(NetNamespace::new);
                    ns.alloc_ephemeral_udp_port()?
                };
                let _ = remote_addr;
                Ok(self.open_device(NetFileKind::UdpSend {
                    ns_key: key,
                    src_port,
                    remote_port,
                }))
            }
            _ => Err(SyscallError::NotFound),
        }
    }

    fn connections_info(key: u32) -> String {
        let reg = REGISTRY.lock();
        let mut out = String::new();
        if let Some(ns) = reg.namespaces.get(&key) {
            for conn in ns.tcp_conns.values() {
                if conn.server_pending || conn.server_open {
                    let _ = writeln!(
                        out,
                        "fid={} local=127.0.0.1:{} remote=127.0.0.1:{} state=ESTABLISHED",
                        conn.fid, conn.remote_port, conn.local_port
                    );
                }
                if conn.client_open {
                    let _ = writeln!(
                        out,
                        "fid={} local=127.0.0.1:{} remote={}:{} state=ESTABLISHED",
                        conn.fid,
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
        } else {
            out.push_str("tcp_acceptors=0\ntcp_connections=0\nudp_sockets=0\n");
        }
        out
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
                ns.tcp_acceptors.is_empty() && ns.tcp_conns.is_empty() && ns.udp_ports.is_empty()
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
            NetFileKind::Root | NetFileKind::TcpDir | NetFileKind::UdpDir => {
                Err(SyscallError::IsADirectory)
            }
            NetFileKind::Info { content } => Ok(Self::serve_text(content.as_bytes(), offset, buf)),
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
                ns_key,
                endpoint,
                remote_port,
                ..
            } => {
                if buf.len() > MAX_DATAGRAM_SIZE {
                    return Err(SyscallError::MessageSize);
                }
                Self::udp_deliver(
                    ns_key,
                    remote_port,
                    UdpDatagram {
                        src_addr: [127, 0, 0, 1],
                        src_port: endpoint.local_port,
                        data: buf.to_vec(),
                    },
                )?;
                Ok(buf.len())
            }
            NetFileKind::UdpSend {
                ns_key,
                src_port,
                remote_port,
                ..
            } => {
                if buf.len() > MAX_DATAGRAM_SIZE {
                    return Err(SyscallError::MessageSize);
                }
                Self::udp_deliver(
                    ns_key,
                    remote_port,
                    UdpDatagram {
                        src_addr: [127, 0, 0, 1],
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
                ns_key,
                fid,
                pair,
                side,
            } => {
                if let Some(ns) = reg.namespaces.get_mut(&ns_key) {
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
                Self::prune_namespace(&mut reg, ns_key);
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
            NetFileKind::Root | NetFileKind::TcpDir | NetFileKind::UdpDir => FileStat {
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
        let entries: &[(&str, u8)] = match kind {
            NetFileKind::Root => &[("tcp", DT_DIR), ("udp", DT_DIR)],
            NetFileKind::TcpDir => &[
                ("connections", DT_REG),
                ("listeners", DT_REG),
                ("stats", DT_REG),
            ],
            NetFileKind::UdpDir => &[],
            _ => return Err(SyscallError::NotADirectory),
        };
        Ok(entries
            .iter()
            .enumerate()
            .map(|(index, (name, file_type))| DirEntry {
                ino: index as u64 + 1,
                file_type: *file_type,
                name: (*name).to_string(),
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
