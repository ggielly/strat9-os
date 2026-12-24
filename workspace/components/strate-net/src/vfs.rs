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

use strate_net::syscalls::call;

use smoltcp::{
    iface::Route,
    socket::{tcp, udp},
    wire::{IpAddress, IpEndpoint, Ipv4Address},
};
use strat9_abi::ipc_payload::parse_bulk_setup;
use strat9_syscall::data::IPC_FILE_FLAG_DIRECTORY;
use strate_net::{
    ipc::{
        message_file_id, open_path, read_request, reply_ok, reply_open, reply_read,
        reply_read_count, reply_write, reply_write_data_len, write_data, HANDLE_FLAG_CONTROL,
        HANDLE_FLAG_DATAGRAM, HANDLE_FLAG_INFO, HANDLE_FLAG_STREAM,
    },
    limits,
    paths::{classify_open_path, OpenRoute, ROOT_ENTRIES},
    readdir::encode_readdir,
    IpcMessage,
};

use crate::{
    ip::{parse_ip, parse_ip_cidr, parse_ipv4, parse_ipv4_cidr, parse_ipv6, parse_ipv6_cidr},
    state::{
        NetworkStrate, OpenedFile, TcpAcceptorState, TcpConnState, TcpListenerState,
        UdpBoundState, UdpConnState, MAX_OPEN_HANDLES, MAX_TCP_ACCEPTORS,
        MAX_TCP_CONNECTIONS, MAX_TCP_LISTENERS, MAX_UDP_SOCKETS, TCP_ACCEPT_BACKLOG,
    },
    transport::new_tcp_socket,
};

impl NetworkStrate {
    fn insert_open_handle(&mut self, sender: u64, path: &str) -> u64 {
        let fid = self.new_fid(sender);
        self.open_handles.insert(fid, OpenedFile::new(path));
        fid
    }

    fn reply_open_path(&mut self, sender: u64, path: &str, flags: u32) -> IpcMessage {
        let fid = self.insert_open_handle(sender, path);
        reply_open(sender, fid, u64::MAX, flags)
    }

    fn open_tcp_listener_handle(
        &mut self,
        sender: u64,
        path: &str,
        port: u16,
        auto_relisten: bool,
    ) -> IpcMessage {
        // smoltcp delivers a segment to the first matching socket: a second
        // listener on the same port would be silently shadowed (or hijack
        // the first one, depending on open order).
        if self.tcp_local_port_in_use(port) {
            return IpcMessage::error_reply(sender, -98);
        }
        if self.tcp_listeners.len() >= MAX_TCP_LISTENERS {
            return IpcMessage::error_reply(sender, -105);
        }
        let Ok(socket) = self.add_tcp_listener_socket(port) else {
            return IpcMessage::error_reply(sender, -98);
        };
        let fid = self.insert_open_handle(sender, path);
        self.tcp_listeners
            .insert(fid, TcpListenerState::new(socket, port, auto_relisten));
        reply_open(sender, fid, u64::MAX, HANDLE_FLAG_STREAM)
    }

    /// `/net/tcp/accept/<port>`: a pool of listening sockets.
    ///
    /// smoltcp has no accept queue: a listening socket becomes the
    /// connection itself. The pool provides the backlog by letting the
    /// interface hand each new SYN to whichever socket is still in
    /// `Listen`. A read transfers one established socket to a fresh fid
    /// (returned in the payload) and replenishes the pool.
    fn open_tcp_acceptor_handle(&mut self, sender: u64, path: &str, port: u16) -> IpcMessage {
        if self.tcp_local_port_in_use(port) {
            return IpcMessage::error_reply(sender, -98);
        }
        if self.tcp_acceptors.len() >= MAX_TCP_ACCEPTORS {
            return IpcMessage::error_reply(sender, -105);
        }
        let mut sockets = alloc::vec::Vec::with_capacity(TCP_ACCEPT_BACKLOG);
        for _ in 0..TCP_ACCEPT_BACKLOG {
            match self.add_tcp_listener_socket(port) {
                Ok(handle) => sockets.push(handle),
                Err(()) => {
                    for handle in sockets {
                        self.sockets.remove(handle);
                    }
                    return IpcMessage::error_reply(sender, -98);
                }
            }
        }
        let fid = self.insert_open_handle(sender, path);
        self.tcp_acceptors
            .insert(fid, TcpAcceptorState { port, sockets });
        reply_open(sender, fid, u64::MAX, HANDLE_FLAG_STREAM)
    }

    fn open_tcp_connection_handle(
        &mut self,
        sender: u64,
        path: &str,
        remote_ip: IpAddress,
        remote_port: u16,
        local_port: u16,
    ) -> IpcMessage {
        if self.tcp_local_port_in_use(local_port) {
            return IpcMessage::error_reply(sender, -98);
        }
        if self.tcp_connections.len() >= MAX_TCP_CONNECTIONS {
            return IpcMessage::error_reply(sender, -105);
        }
        let socket = new_tcp_socket();
        let handle = self.sockets.add(socket);
        if self
            .sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                self.interface.context(),
                (remote_ip, remote_port),
                local_port,
            )
            .is_err()
        {
            self.sockets.remove(handle);
            return IpcMessage::error_reply(sender, -111);
        }

        let fid = self.insert_open_handle(sender, path);
        self.tcp_connections.insert(
            fid,
            TcpConnState {
                socket: handle,
                local_port,
                remote: IpEndpoint::new(remote_ip, remote_port),
                origin: None,
            },
        );
        reply_open(sender, fid, u64::MAX, HANDLE_FLAG_STREAM)
    }

    /// `/net/tcp/adopt/<fid>`: hand an accept-read fid to the VFS.
    ///
    /// The VFS ties one server fid to one kernel file description and has
    /// no way to adopt a fid created behind its back, so an accept is a
    /// two-step operation: read the accept handle to obtain a connection
    /// fid, then open `tcp/adopt/<fid>` to get a normal handle for it.
    /// Only the process that owns the fid may adopt it.
    fn adopt_tcp_connection(&mut self, sender: u64, path: &str, fid: u64) -> IpcMessage {
        if !self.is_owner(fid, sender) {
            return IpcMessage::error_reply(sender, -9); // EBADF
        }
        let Some(mut conn) = self.tcp_connections.remove(&fid) else {
            return IpcMessage::error_reply(sender, -9);
        };
        self.open_handles.remove(&fid);
        self.forget_handle(fid);
        // The connection is now owned by the adopting handle: closing the
        // acceptor must no longer reap it.
        conn.origin = None;

        let new_fid = self.new_fid(sender);
        self.open_handles.insert(new_fid, OpenedFile::new(path));
        self.tcp_connections.insert(new_fid, conn);
        reply_open(sender, new_fid, u64::MAX, HANDLE_FLAG_STREAM)
    }

    /// Close a TCP connection handle: start the FIN handshake and let the
    /// serve loop reap the socket once it is closed or its linger expires.
    fn close_tcp_connection(&mut self, fid: u64) {
        if let Some(conn) = self.tcp_connections.remove(&fid) {
            let socket = self.sockets.get_mut::<tcp::Socket>(conn.socket);
            if socket.state() != tcp::State::Closed {
                socket.close();
            }
            self.lingering_sockets
                .push((conn.socket, crate::monotonic_ns()));
        }
    }

    fn open_udp_connection_handle(
        &mut self,
        sender: u64,
        path: &str,
        remote: IpEndpoint,
    ) -> IpcMessage {
        if self.udp_bound.len() + self.udp_connections.len() >= MAX_UDP_SOCKETS {
            return IpcMessage::error_reply(sender, -105);
        }
        let Some(local_port) = self.alloc_udp_ephemeral_port() else {
            return IpcMessage::error_reply(sender, -28);
        };
        let Ok(socket) = self.create_udp_socket(local_port) else {
            return IpcMessage::error_reply(sender, -98);
        };

        let fid = self.insert_open_handle(sender, path);
        self.udp_connections.insert(
            fid,
            UdpConnState {
                socket,
                local_port,
                remote,
            },
        );
        reply_open(sender, fid, u64::MAX, HANDLE_FLAG_DATAGRAM)
    }

    pub(crate) fn handle_open(&mut self, msg: &IpcMessage) -> IpcMessage {
        let path = match open_path(msg) {
            Ok(path) => path,
            Err(err) => return IpcMessage::error_reply(msg.sender, err),
        };

        let route = classify_open_path(path);
        if self.open_handles.len() >= MAX_OPEN_HANDLES
            && !matches!(route, OpenRoute::TcpAdopt { .. })
        {
            return IpcMessage::error_reply(msg.sender, -24); // EMFILE
        }
        match route {
            OpenRoute::Root => {
                let fid = self.insert_open_handle(msg.sender, "");
                reply_open(msg.sender, fid, u64::MAX, IPC_FILE_FLAG_DIRECTORY)
            }
            OpenRoute::Info(_) => self.reply_open_path(msg.sender, path, HANDLE_FLAG_INFO),
            OpenRoute::Resolve(_) => self.reply_open_path(msg.sender, path, HANDLE_FLAG_INFO),
            OpenRoute::Ping4(_) | OpenRoute::Ping6(_) => {
                self.reply_open_path(msg.sender, path, HANDLE_FLAG_CONTROL)
            }
            OpenRoute::TcpConnect {
                remote,
                remote_port,
                local_port,
            } => {
                let local_port = match local_port {
                    Some(port) => port,
                    None => match self.alloc_tcp_ephemeral_port() {
                        Some(port) => port,
                        None => return IpcMessage::error_reply(msg.sender, -28),
                    },
                };
                self.open_tcp_connection_handle(
                    msg.sender,
                    path,
                    remote,
                    remote_port,
                    local_port,
                )
            }
            OpenRoute::TcpListen { port, auto_relisten } => {
                self.open_tcp_listener_handle(msg.sender, path, port, auto_relisten)
            }
            OpenRoute::TcpAccept { port } => self.open_tcp_acceptor_handle(msg.sender, path, port),
            OpenRoute::TcpAdopt { fid } => self.adopt_tcp_connection(msg.sender, path, fid),
            OpenRoute::UdpBind { port } => {
                if self.udp_port_in_use(port) {
                    return IpcMessage::error_reply(msg.sender, -98);
                }
                if self.udp_bound.len() + self.udp_connections.len() >= MAX_UDP_SOCKETS {
                    return IpcMessage::error_reply(msg.sender, -105);
                }
                let Ok(socket) = self.create_udp_socket(port) else {
                    return IpcMessage::error_reply(msg.sender, -98);
                };
                let fid = self.insert_open_handle(msg.sender, path);
                self.udp_bound.insert(
                    fid,
                    UdpBoundState {
                        socket,
                        local_port: port,
                        last_peer: None,
                    },
                );
                reply_open(msg.sender, fid, u64::MAX, HANDLE_FLAG_DATAGRAM)
            }
            OpenRoute::UdpPeer { remote } => {
                self.open_udp_connection_handle(msg.sender, path, remote)
            }
            OpenRoute::Control(_) => self.reply_open_path(msg.sender, path, HANDLE_FLAG_CONTROL),
            OpenRoute::Invalid => IpcMessage::error_reply(msg.sender, -22),
            OpenRoute::Unknown => IpcMessage::error_reply(msg.sender, -2),
        }
    }

    pub(crate) fn handle_read(&mut self, msg: &IpcMessage) -> IpcMessage {
        let (file_id, offset, requested) = read_request(msg);

        // Ownership check: fids are sequential and guessable.
        if !self.is_owner(file_id, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9); // EBADF
        }
        if let Some(h) = self.open_handles.get_mut(&file_id) {
            h.accessed_at = strate_net::syscalls::realtime();
        }

        if requested > IpcMessage::READ_INLINE_CAPACITY {
            if let Some(reply) = self.bulk_read_tcp(msg.sender, file_id, requested) {
                return reply;
            }
        }

        if self.tcp_acceptors.contains_key(&file_id) {
            return self.handle_tcp_accept_read(msg.sender, file_id, requested);
        }
        if self.tcp_listeners.contains_key(&file_id) {
            return self.handle_tcp_read(msg.sender, file_id, requested);
        }
        if let Some(conn) = self.tcp_connections.get(&file_id).copied() {
            return self.handle_tcp_conn_read(msg.sender, conn, requested);
        }
        if self.udp_bound.contains_key(&file_id) {
            return self.handle_udp_bound_read(msg.sender, file_id, requested);
        }
        if let Some(conn) = self.udp_connections.get(&file_id).copied() {
            return self.handle_udp_conn_read(msg.sender, file_id, conn, requested);
        }

        let path = match self.open_handles.get(&file_id) {
            Some(handle) => handle.path.clone(),
            None => return IpcMessage::error_reply(msg.sender, -9),
        };

        let is_ping_path = path.starts_with("ping/") || path.starts_with("ping6/");

        let needs_refresh = offset == 0
            || self
                .open_handles
                .get(&file_id)
                .and_then(|handle| handle.cached_content.as_ref())
                .is_none()
            // Ping paths return dynamic content : one reply per read.
            // Never serve stale cached data.
            || is_ping_path;

        if needs_refresh {
            match self.generate_content(file_id, &path) {
                Ok(content) => {
                    if let Some(handle) = self.open_handles.get_mut(&file_id) {
                        handle.cached_content = Some(content);
                    }
                }
                Err(err) => return IpcMessage::error_reply(msg.sender, err),
            }
        }

        let cached = match self
            .open_handles
            .get(&file_id)
            .and_then(|handle| handle.cached_content.as_ref())
        {
            Some(content) => content,
            None => return IpcMessage::error_reply(msg.sender, -9),
        };

        // Ping endpoints behave like a dequeue, not a seekable file. Reads must
        // ignore the shared file offset because the preceding write advances it.
        let start = if is_ping_path {
            0
        } else {
            (offset as usize).min(cached.len())
        };
        reply_read(msg.sender, &cached[start..])
    }

    pub(crate) fn handle_write(&mut self, msg: &IpcMessage) -> IpcMessage {
        let file_id = message_file_id(msg);

        // Ownership check: fids are sequential and guessable.
        if !self.is_owner(file_id, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9); // EBADF
        }

        let data_len = u16::from_le_bytes([msg.payload[16], msg.payload[17]]) as usize;
        if data_len > IpcMessage::WRITE_INLINE_CAPACITY {
            if let Some(reply) = self.bulk_write_tcp(msg.sender, file_id, data_len) {
                return reply;
            }
        }

        if self.tcp_acceptors.contains_key(&file_id) {
            // An acceptor only yields new connection fids on read.
            return IpcMessage::error_reply(msg.sender, -95); // EOPNOTSUPP
        }
        if self.tcp_listeners.contains_key(&file_id) {
            return self.handle_tcp_write(msg.sender, file_id, msg);
        }
        if let Some(conn) = self.tcp_connections.get(&file_id).copied() {
            return self.handle_tcp_conn_write(msg.sender, conn, msg);
        }
        if self.udp_bound.contains_key(&file_id) {
            return self.handle_udp_bound_write(msg.sender, file_id, msg);
        }
        if let Some(conn) = self.udp_connections.get(&file_id).copied() {
            return self.handle_udp_conn_write(msg.sender, conn, msg);
        }

        let path = match self.open_handles.get(&file_id) {
            Some(handle) => handle.path.clone(),
            None => return IpcMessage::error_reply(msg.sender, -9),
        };

        if path.starts_with("ping/") {
            let Some(target) = parse_ipv4(&path[5..]) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let data_len = u16::from_le_bytes([msg.payload[16], msg.payload[17]]) as usize;
            let data = write_data(msg);
            let seq = data
                .get(0..2)
                .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                .unwrap_or(0);
            let _ = call::debug_log(b"[ping] write ping/ target=");
            let _ = call::debug_log(&target.octets());
            let _ = call::debug_log(b" seq=");
            let _ = call::debug_log(&[(seq >> 8) as u8, seq as u8]);
            let _ = call::debug_log(b"\n");
            if self.send_ping(target, seq, file_id) {
                return reply_write(msg.sender, data_len);
            }
            let _ = call::debug_log(b"[ping] write: send_ping failed\n");
            return IpcMessage::error_reply(msg.sender, -11);
        }

        if path.starts_with("ping6/") {
            let Some(target) = parse_ipv6(&path[6..]) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let data_len = u16::from_le_bytes([msg.payload[16], msg.payload[17]]) as usize;
            let data = write_data(msg);
            let seq = data
                .get(0..2)
                .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]]))
                .unwrap_or(0);
            let _ = call::debug_log(b"[ping] write ping6/ target=");
            let _ = call::debug_log(&target.octets());
            let _ = call::debug_log(b" seq=");
            let _ = call::debug_log(&[(seq >> 8) as u8, seq as u8]);
            let _ = call::debug_log(b"\n");
            if self.send_ping6(target, seq, file_id) {
                return reply_write(msg.sender, data_len);
            }
            let _ = call::debug_log(b"[ping] write: send_ping6 failed\n");
            return IpcMessage::error_reply(msg.sender, -11);
        }

        if let Some(cidr) = path.strip_prefix("ip/set/").and_then(parse_ipv4_cidr) {
            self.dhcp_enabled = false;
            self.dns_from_dhcp = false;
            let gateway = self.ip_config.as_ref().and_then(|cfg| cfg.gateway);
            self.apply_ipv4_config(cidr, gateway);
            return reply_write_data_len(msg.sender, msg);
        } else if path.starts_with("ip/set/") {
            return IpcMessage::error_reply(msg.sender, -22);
        }

        if let Some(cidr) = path.strip_prefix("ip6/set/").and_then(parse_ipv6_cidr) {
            let gateway = self.ipv6_config.as_ref().and_then(|cfg| cfg.gateway);
            self.apply_ipv6_config(cidr, gateway);
            return reply_write_data_len(msg.sender, msg);
        } else if path.starts_with("ip6/set/") {
            return IpcMessage::error_reply(msg.sender, -22);
        }

        if let Some(rest) = path.strip_prefix("dns/set/") {
            let mut parts = rest.split('/');
            let Some(idx_s) = parts.next() else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let Some(ip_s) = parts.next() else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            if parts.next().is_some() {
                return IpcMessage::error_reply(msg.sender, -22);
            }
            let Some(idx) = idx_s.parse::<usize>().ok() else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            if idx >= 3 {
                return IpcMessage::error_reply(msg.sender, -22);
            }
            let Some(ip) = parse_ip(ip_s) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            self.dhcp_enabled = false;
            self.dns_from_dhcp = false;
            self.dns_servers[idx] = if matches!(ip, IpAddress::Ipv4(addr) if addr == Ipv4Address::new(0, 0, 0, 0))
            {
                None
            } else {
                Some(ip)
            };
            if let Some(ref mut cfg) = self.ip_config {
                cfg.dns[idx] = match self.dns_servers[idx] {
                    Some(IpAddress::Ipv4(addr)) => Some(addr),
                    _ => None,
                };
            }
            self.refresh_dns_servers();
            return reply_write_data_len(msg.sender, msg);
        }

        if path == "dhcp/enable" {
            self.enable_dhcp();
            return reply_write_data_len(msg.sender, msg);
        }

        if path == "dhcp/disable" {
            self.dhcp_enabled = false;
            return reply_write_data_len(msg.sender, msg);
        }

        if let Some(rest) = path.strip_prefix("route/add/") {
            let mut parts = rest.split('/');
            let Some(cidr_s) = parts.next() else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let Some(gw_s) = parts.next() else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            if parts.next().is_some() {
                return IpcMessage::error_reply(msg.sender, -22);
            }
            let Some(cidr) = parse_ip_cidr(cidr_s) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let Some(gw) = parse_ip(gw_s) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let mut full = false;
            self.interface.routes_mut().update(|table| {
                if let Some((idx, _)) = table
                    .iter()
                    .enumerate()
                    .find(|(_, route)| route.cidr == cidr)
                {
                    let _ = table.remove(idx);
                }
                match (cidr, gw) {
                    (smoltcp::wire::IpCidr::Ipv4(_), IpAddress::Ipv4(_))
                    | (smoltcp::wire::IpCidr::Ipv6(_), IpAddress::Ipv6(_)) => {
                        if table
                            .push(Route {
                                cidr,
                                via_router: gw,
                                preferred_until: None,
                                expires_at: None,
                            })
                            .is_err()
                        {
                            full = true;
                        }
                    }
                    _ => {
                        full = true;
                    }
                }
            });
            if full {
                return IpcMessage::error_reply(msg.sender, -28);
            }
            return reply_write_data_len(msg.sender, msg);
        }

        if let Some(rest) = path.strip_prefix("route/del/") {
            let Some(cidr) = parse_ip_cidr(rest) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            let mut removed = false;
            self.interface.routes_mut().update(|table| {
                if let Some((idx, _)) = table
                    .iter()
                    .enumerate()
                    .find(|(_, route)| route.cidr == cidr)
                {
                    let _ = table.remove(idx);
                    removed = true;
                }
            });
            if !removed {
                return IpcMessage::error_reply(msg.sender, -2);
            }
            return reply_write_data_len(msg.sender, msg);
        }

        if let Some(gw_s) = path.strip_prefix("route/default/set/") {
            let Some(gw) = parse_ip(gw_s) else {
                return IpcMessage::error_reply(msg.sender, -22);
            };
            match gw {
                IpAddress::Ipv4(gw4) => {
                    let _ = self.interface.routes_mut().remove_default_ipv4_route();
                    if self
                        .interface
                        .routes_mut()
                        .add_default_ipv4_route(gw4)
                        .is_err()
                    {
                        return IpcMessage::error_reply(msg.sender, -28);
                    }
                    if let Some(ref mut cfg) = self.ip_config {
                        cfg.gateway = Some(gw4);
                    }
                }
                IpAddress::Ipv6(gw6) => {
                    let _ = self.interface.routes_mut().remove_default_ipv6_route();
                    if self
                        .interface
                        .routes_mut()
                        .add_default_ipv6_route(gw6)
                        .is_err()
                    {
                        return IpcMessage::error_reply(msg.sender, -28);
                    }
                    if let Some(ref mut cfg) = self.ipv6_config {
                        cfg.gateway = Some(gw6);
                    }
                }
            }
            self.refresh_dns_servers();
            return reply_write_data_len(msg.sender, msg);
        }

        if path == "route/default/clear" {
            let _ = self.interface.routes_mut().remove_default_ipv4_route();
            let _ = self.interface.routes_mut().remove_default_ipv6_route();
            if let Some(ref mut cfg) = self.ip_config {
                cfg.gateway = None;
            }
            if let Some(ref mut cfg) = self.ipv6_config {
                cfg.gateway = None;
            }
            self.refresh_dns_servers();
            return reply_write_data_len(msg.sender, msg);
        }

        IpcMessage::error_reply(msg.sender, -1)
    }

    pub(crate) fn handle_bulk_setup(&mut self, msg: &IpcMessage) -> IpcMessage {
        let Some((ino, base, len)) = parse_bulk_setup(&msg.payload) else {
            return IpcMessage::error_reply(msg.sender, -22);
        };
        if !self.is_owner(ino, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9);
        }
        if !limits::valid_bulk_region(base, len as usize) {
            return IpcMessage::error_reply(msg.sender, -22);
        }
        match self.open_handles.get_mut(&ino) {
            Some(handle) => {
                handle.bulk_base = base;
                handle.bulk_len = len as usize;
                reply_ok(msg.sender)
            }
            None => IpcMessage::error_reply(msg.sender, -9),
        }
    }

    pub(crate) fn handle_bulk_teardown(&mut self, msg: &IpcMessage) -> IpcMessage {
        let ino = message_file_id(msg);
        if !self.is_owner(ino, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9);
        }
        if let Some(handle) = self.open_handles.get_mut(&ino) {
            handle.bulk_base = 0;
            handle.bulk_len = 0;
        }
        reply_ok(msg.sender)
    }

    pub(crate) fn bulk_region(&self, file_id: u64) -> Option<(usize, usize)> {
        let handle = self.open_handles.get(&file_id)?;
        if handle.bulk_base == 0 || handle.bulk_len == 0 {
            return None;
        }
        Some((handle.bulk_base as usize, handle.bulk_len))
    }

    fn bulk_read_tcp(&mut self, sender: u64, file_id: u64, requested: usize) -> Option<IpcMessage> {
        let (base, len) = self.bulk_region(file_id)?;
        let socket = if self.tcp_listeners.contains_key(&file_id) {
            let _ = self.service_tcp_listener(file_id);
            match self.listener_session(file_id) {
                Some(handle) => handle,
                None => return Some(IpcMessage::error_reply(sender, -11)),
            }
        } else if let Some(conn) = self.tcp_connections.get(&file_id).copied() {
            conn.socket
        } else {
            return None;
        };
        let want = requested.min(len);
        let socket = self.sockets.get_mut::<tcp::Socket>(socket);
        if !socket.is_open() {
            return Some(IpcMessage::error_reply(sender, -104));
        }
        if !socket.can_recv() {
            return Some(IpcMessage::error_reply(sender, -11));
        }
        // SAFETY: the kernel mapped `len` writable bytes at `base` in this
        // address space and the fid ownership check passed.
        let slice = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, want) };
        match socket.recv_slice(slice) {
            Ok(n) => Some(reply_read_count(sender, n)),
            Err(_) => Some(IpcMessage::error_reply(sender, -5)),
        }
    }

    fn bulk_write_tcp(&mut self, sender: u64, file_id: u64, data_len: usize) -> Option<IpcMessage> {
        let (base, len) = self.bulk_region(file_id)?;
        if data_len == 0 || data_len > len {
            return Some(IpcMessage::error_reply(sender, -22));
        }
        let conn = self.tcp_connections.get(&file_id).copied();
        let socket_handle = if let Some(conn) = conn {
            conn.socket
        } else if self.tcp_listeners.contains_key(&file_id) {
            let _ = self.service_tcp_listener(file_id);
            match self.listener_session(file_id) {
                Some(handle) => handle,
                None => return Some(IpcMessage::error_reply(sender, -11)),
            }
        } else {
            return None;
        };
        let socket = self.sockets.get_mut::<tcp::Socket>(socket_handle);
        if !socket.is_open() || !socket.can_send() {
            return Some(IpcMessage::error_reply(sender, -11));
        }
        // SAFETY: same contract as `bulk_read_tcp`.
        let slice = unsafe { core::slice::from_raw_parts(base as *const u8, data_len) };
        match socket.send_slice(slice) {
            Ok(n) => Some(reply_write(sender, n)),
            Err(_) => Some(IpcMessage::error_reply(sender, -11)),
        }
    }

    pub(crate) fn handle_close(&mut self, msg: &IpcMessage) -> IpcMessage {
        let file_id = message_file_id(msg);

        // Only the owner may close; also prevents destroying another
        // process's sockets by guessing its fid.
        if !self.is_owner(file_id, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9); // EBADF
        }
        self.forget_handle(file_id);
        self.open_handles.remove(&file_id);
        let now_ns = crate::monotonic_ns();
        if let Some(acceptor) = self.tcp_acceptors.remove(&file_id) {
            for socket in acceptor.sockets {
                let sock = self.sockets.get_mut::<tcp::Socket>(socket);
                match sock.state() {
                    tcp::State::Listen | tcp::State::Closed => {
                        self.sockets.remove(socket);
                    }
                    _ => {
                        sock.close();
                        self.lingering_sockets.push((socket, now_ns));
                    }
                }
            }
            // Connections accepted from this handle but never adopted die
            // with it: their fids were only known to the acceptor's reader.
            let orphans: alloc::vec::Vec<u64> = self
                .tcp_connections
                .iter()
                .filter(|(_, conn)| conn.origin == Some(file_id))
                .map(|(&fid, _)| fid)
                .collect();
            for fid in orphans {
                self.open_handles.remove(&fid);
                self.forget_handle(fid);
                self.close_tcp_connection(fid);
            }
        }
        if let Some(listener) = self.tcp_listeners.remove(&file_id) {
            // A LISTEN socket has no connection state to flush: drop it now.
            let _ = self.sockets.remove(listener.socket);
            if let Some(session) = listener.session {
                let socket = self.sockets.get_mut::<tcp::Socket>(session);
                if socket.state() != tcp::State::Closed {
                    socket.close();
                }
                self.lingering_sockets.push((session, now_ns));
            }
            for handle in listener.backlog.into_iter().flatten() {
                let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                if socket.state() != tcp::State::Closed {
                    socket.close();
                }
                self.lingering_sockets.push((handle, now_ns));
            }
        }
        self.close_tcp_connection(file_id);
        if let Some(state) = self.udp_bound.remove(&file_id) {
            let socket = self.sockets.get_mut::<udp::Socket>(state.socket);
            socket.close();
            self.sockets.remove(state.socket);
        }
        if let Some(conn) = self.udp_connections.remove(&file_id) {
            let socket = self.sockets.get_mut::<udp::Socket>(conn.socket);
            socket.close();
            self.sockets.remove(conn.socket);
        }
        self.cancel_dns(file_id);
        reply_ok(msg.sender)
    }
}

// ===========================================================================
// STAT / READDIR
// ===========================================================================

impl NetworkStrate {
    /// `OPCODE_STAT`: metadata for an open handle.
    pub(crate) fn handle_stat(&mut self, msg: &IpcMessage) -> IpcMessage {
        use strat9_abi::ipc_payload::{parse_stat_request, StatReply};

        let Some(fid) = parse_stat_request(&msg.payload) else {
            return IpcMessage::error_reply(msg.sender, -22);
        };
        if !self.is_owner(fid, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9); // EBADF
        }
        let Some((path, opened_at, accessed_at)) = self
            .open_handles
            .get(&fid)
            .map(|h| (h.path.clone(), h.opened_at, h.accessed_at))
        else {
            return IpcMessage::error_reply(msg.sender, -9);
        };

        let is_socket = self.tcp_listeners.contains_key(&fid)
            || self.tcp_acceptors.contains_key(&fid)
            || self.tcp_connections.contains_key(&fid)
            || self.udp_bound.contains_key(&fid)
            || self.udp_connections.contains_key(&fid);
        let (mode, nlink, size) = if path.is_empty() {
            (0o040555u32, 2u32, 0u64)
        } else if is_socket {
            (0o140666, 1, 0)
        } else {
            // Info files are generated on demand: report the current length.
            let size = self
                .generate_content(fid, &path)
                .map(|c| c.len() as u64)
                .unwrap_or(0);
            let writable = path.starts_with("ping")
                || path.starts_with("dhcp/")
                || path.starts_with("resolve/");
            (if writable { 0o100666 } else { 0o100444 }, 1, size)
        };

        // The root listing is static (changes with the handle, i.e. never);
        // info files and sockets reflect live state, so they are "modified now".
        let now = strate_net::syscalls::realtime();
        let mtime = if path.is_empty() { opened_at } else { now };
        let mut reply = IpcMessage::new(IpcMessage::REPLY_MSG_TYPE);
        reply.sender = msg.sender;
        StatReply {
            status: 0,
            mode,
            nlink,
            uid: 0,
            gid: 0,
            blksize: 4096,
            ino: fid,
            size,
            blocks: (size + 511) / 512,
            atime: accessed_at.0,
            mtime: mtime.0,
            ctime: opened_at.0,
            atime_nsec: accessed_at.1,
            mtime_nsec: mtime.1,
            ctime_nsec: opened_at.1,
        }
        .encode_into(&mut reply.payload);
        reply
    }

    /// `OPCODE_READDIR`: list the `/net` root.
    ///
    /// Reply layout (parsed by `workspace/kernel/src/vfs/scheme.rs` and
    /// encoded by `strate_net::readdir::encode_readdir`):
    /// `[status u32][next_cursor u16][entry_count u8][used_bytes u8]`
    /// followed by `entry_count` entries
    /// `[ino u64][file_type u8][name_len u8][name bytes]`.
    /// `next_cursor == u16::MAX` means end of directory.
    pub(crate) fn handle_readdir(&mut self, msg: &IpcMessage) -> IpcMessage {
        let fid = message_file_id(msg);
        if !self.is_owner(fid, msg.sender) {
            return IpcMessage::error_reply(msg.sender, -9);
        }
        match self.open_handles.get(&fid) {
            Some(h) if h.path.is_empty() => {}
            Some(_) => return IpcMessage::error_reply(msg.sender, -20), // ENOTDIR
            None => return IpcMessage::error_reply(msg.sender, -9),
        }
        let cursor = u16::from_le_bytes([msg.payload[8], msg.payload[9]]);
        if let Some(h) = self.open_handles.get_mut(&fid) {
            h.accessed_at = strate_net::syscalls::realtime();
        }

        let mut reply = IpcMessage::new(IpcMessage::REPLY_MSG_TYPE);
        reply.sender = msg.sender;
        let _ = encode_readdir(ROOT_ENTRIES, cursor, &mut reply.payload);
        reply
    }
}
