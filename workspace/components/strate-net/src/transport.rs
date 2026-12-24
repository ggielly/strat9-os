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

use smoltcp::{
    iface::SocketHandle,
    socket::{tcp, udp},
    wire::{IpAddress, IpEndpoint, Ipv4Address},
};
use strate_net::{
    datagram,
    ipc::{encode_fid, reply_read, reply_read_count, reply_write, write_data},
    IpcMessage,
};

use crate::state::{
    NetworkStrate, OpenedFile, TcpConnState, UdpConnState, MAX_OPEN_HANDLES,
    MAX_TCP_CONNECTIONS, TCP_BUFFER_SIZE, TCP_KEEP_ALIVE, TCP_TIMEOUT,
};

/// Create a TCP socket with explicit hygiene options.
///
/// smoltcp defaults to `timeout = None` and `keep_alive = None`: a peer
/// that opens a connection and goes silent holds the socket forever.
/// With keep-alive probes and a timeout, dead peers are detected and the
/// socket is aborted, freeing the port.
pub(crate) fn new_tcp_socket() -> tcp::Socket<'static> {
    let rx_buf = tcp::SocketBuffer::new(alloc::vec![0u8; TCP_BUFFER_SIZE]);
    let tx_buf = tcp::SocketBuffer::new(alloc::vec![0u8; TCP_BUFFER_SIZE]);
    let mut socket = tcp::Socket::new(rx_buf, tx_buf);
    socket.set_timeout(Some(TCP_TIMEOUT));
    socket.set_keep_alive(Some(TCP_KEEP_ALIVE));
    // Small control writes (accept fids, headers) should not wait for ACKs.
    socket.set_nagle_enabled(false);
    socket
}

impl NetworkStrate {
    /// Add a listening TCP socket on `port` to the socket set.
    pub(crate) fn add_tcp_listener_socket(
        &mut self,
        port: u16,
    ) -> core::result::Result<SocketHandle, ()> {
        let mut socket = new_tcp_socket();
        socket.listen(port).map_err(|_| ())?;
        Ok(self.sockets.add(socket))
    }

    /// Read from a `/net/tcp/accept/<port>` handle: dequeue one established
    /// connection from the listener pool and hand out a new fid for it.
    ///
    /// The reply payload is the 8-byte little-endian fid of the accepted
    /// connection. The fd the VFS gave the caller cannot be replaced behind
    /// its back, so the client then opens `/net/tcp/adopt/<fid>` to obtain a
    /// normal handle; unadopted connections are closed with the acceptor.
    pub(crate) fn handle_tcp_accept_read(
        &mut self,
        sender: u64,
        file_id: u64,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }
        let Some(acceptor) = self.tcp_acceptors.get(&file_id) else {
            return IpcMessage::error_reply(sender, -9);
        };
        let port = acceptor.port;
        let pooled = acceptor.sockets.clone();

        let mut accepted: Option<SocketHandle> = None;
        let mut closed: alloc::vec::Vec<SocketHandle> = alloc::vec::Vec::new();
        for &handle in pooled.iter() {
            let state = self.sockets.get::<tcp::Socket>(handle).state();
            match state {
                // Still handshaking (or still free for a new SYN).
                tcp::State::Listen | tcp::State::SynReceived | tcp::State::SynSent => {}
                // Handshake died (RST, timeout): recycle the slot.
                tcp::State::Closed => closed.push(handle),
                // A real connection is waiting, whatever its later state:
                // data may already be buffered together with the FIN.
                _ => {
                    accepted = Some(handle);
                    break;
                }
            }
        }

        // Recycle dead pool sockets so the backlog does not shrink.
        for handle in closed {
            // Create the replacement first: if it fails, the closed handle
            // must stay in the pool (a removed handle would panic on the
            // next read) and is retried next time.
            match self.add_tcp_listener_socket(port) {
                Ok(new_handle) => {
                    self.sockets.get_mut::<tcp::Socket>(handle).abort();
                    self.sockets.remove(handle);
                    if let Some(acceptor) = self.tcp_acceptors.get_mut(&file_id) {
                        if let Some(slot) =
                            acceptor.sockets.iter_mut().find(|slot| **slot == handle)
                        {
                            *slot = new_handle;
                        }
                    }
                    self.counters.accept_recycled += 1;
                }
                // Out of memory: keep the closed handle, retry on next read.
                Err(()) => {}
            }
        }

        if let Some(handle) = accepted {
            if self.tcp_connections.len() >= MAX_TCP_CONNECTIONS {
                self.counters.tcp_rejected += 1;
                return IpcMessage::error_reply(sender, -105); // ENOBUFS
            }
            if let Some(acceptor) = self.tcp_acceptors.get_mut(&file_id) {
                acceptor.sockets.retain(|slot| *slot != handle);
            }
            // Replenish the pool so the backlog stays constant.
            if let Ok(new_handle) = self.add_tcp_listener_socket(port) {
                if let Some(acceptor) = self.tcp_acceptors.get_mut(&file_id) {
                    acceptor.sockets.push(new_handle);
                }
            }

            let (local_port, remote) = {
                let socket = self.sockets.get::<tcp::Socket>(handle);
                (
                    socket.local_endpoint().map(|ep| ep.port).unwrap_or(port),
                    socket.remote_endpoint().unwrap_or(IpEndpoint::new(
                        IpAddress::Ipv4(Ipv4Address::UNSPECIFIED),
                        0,
                    )),
                )
            };
            if self.open_handles.len() >= MAX_OPEN_HANDLES {
                self.counters.tcp_rejected += 1;
                return IpcMessage::error_reply(sender, -105);
            }
            let fid = self.new_fid(sender);
            self.open_handles.insert(
                fid,
                OpenedFile::new(&alloc::format!("tcp/accept/{}", port)),
            );
            self.tcp_connections.insert(
                fid,
                TcpConnState {
                    socket: handle,
                    local_port,
                    remote,
                    origin: Some(file_id),
                },
            );
            self.counters.tcp_accepted += 1;
            let bytes = encode_fid(fid);
            // Accept handles are stream handles, so the kernel attaches a
            // bulk ring and uses the bulk read path when `requested` exceeds
            // the inline capacity. Deliver the fid through the ring in that
            // case to keep the reply framing consistent with the kernel.
            if requested > IpcMessage::READ_INLINE_CAPACITY {
                if let Some((base, len)) = self.bulk_region(file_id) {
                    if bytes.len() <= len {
                        // SAFETY: `bulk_region` returns the validated ring
                        // mapped into this address space by the kernel.
                        let dst = unsafe { core::slice::from_raw_parts_mut(base as *mut u8, len) };
                        dst[..bytes.len()].copy_from_slice(&bytes);
                        return reply_read_count(sender, bytes.len());
                    }
                }
            }
            return reply_read(sender, &bytes);
        }

        // No connection ready yet: the client retries.
        IpcMessage::error_reply(sender, -11)
    }

    /// Create a fresh listening socket bound to `port`.
    fn make_listener_socket(&mut self, port: u16) -> Option<SocketHandle> {
        self.add_tcp_listener_socket(port).ok()
    }

    /// Keep the listening socket listening and maintain the accept queue.
    ///
    /// smoltcp has no `accept()`: a socket in `LISTEN` becomes the connection
    /// itself as soon as the handshake starts.  The moment that happens we
    /// replace it with a brand-new listener, so port 23 keeps answering SYNs
    /// for the whole lifetime of the session.  The accepted socket is either
    /// served immediately (`session`) or queued (`backlog`), giving us a real
    /// backlog without ever leaving the port without a listener.
    ///
    /// Returns `true` when a session ended and the next read should report
    /// EOF (0-byte read) to the caller.
    pub(crate) fn service_tcp_listener(&mut self, file_id: u64) -> bool {
        let mut eof = false;
        loop {
            let Some(state) = self.tcp_listeners.get(&file_id).copied() else {
                return eof;
            };

            // 1. Did the listening socket leave LISTEN? Then it is now an
            //    accepted connection: swap in a replacement listener first.
            let listener_state = self.sockets.get::<tcp::Socket>(state.socket).state();
            if listener_state != tcp::State::Listen {
                let accepted = state.socket;
                let Some(fresh) = self.make_listener_socket(state.port) else {
                    // Cannot allocate a replacement: keep the accepted socket
                    // in place so at least this session can finish.
                    return eof;
                };
                let mut overflow = None;
                if let Some(state_mut) = self.tcp_listeners.get_mut(&file_id) {
                    // `eof` is deliberately left untouched: a pending EOF for
                    // the previous session must still reach the reader.
                    state_mut.socket = fresh;
                    if state_mut.session.is_none() {
                        state_mut.session = Some(accepted);
                    } else if !state_mut.push_backlog(accepted) {
                        overflow = Some(accepted);
                    }
                }
                if let Some(handle) = overflow {
                    let socket = self.sockets.get_mut::<tcp::Socket>(handle);
                    socket.abort();
                    self.lingering_sockets
                        .push((handle, crate::monotonic_ns()));
                }
                continue;
            }

            // 2. Reap a finished session once its RX data has been drained.
            if let Some(session) = state.session {
                let (finished, state_now) = {
                    let socket = self.sockets.get_mut::<tcp::Socket>(session);
                    let st = socket.state();
                    let drained = !socket.can_recv();
                    let finished = drained
                        && matches!(
                            st,
                            tcp::State::CloseWait
                                | tcp::State::LastAck
                                | tcp::State::Closing
                                | tcp::State::TimeWait
                                | tcp::State::Closed
                        );
                    if finished && st != tcp::State::Closed {
                        socket.close();
                    }
                    (finished, st)
                };
                let _ = state_now;
                if finished {
                    self.lingering_sockets
                        .push((session, crate::monotonic_ns()));
                    if let Some(state_mut) = self.tcp_listeners.get_mut(&file_id) {
                        state_mut.session = None;
                        state_mut.eof = true;
                    }
                    eof = true;
                    continue;
                }
            }

            // 3. Promote the oldest queued connection.
            let promote = self
                .tcp_listeners
                .get(&file_id)
                .map(|state| state.session.is_none())
                .unwrap_or(false);
            if promote {
                let next = self
                    .tcp_listeners
                    .get_mut(&file_id)
                    .and_then(|state| state.pop_backlog());
                if let Some(handle) = next {
                    if let Some(state_mut) = self.tcp_listeners.get_mut(&file_id) {
                        state_mut.session = Some(handle);
                    }
                    continue;
                }
            }
            return eof;
        }
    }

    /// Service every listen fid.  Called once per poll iteration so the
    /// permanent listener is replaced as soon as a handshake starts, not only
    /// when telnetd happens to call read().
    pub(crate) fn service_all_tcp_listeners(&mut self) {
        if self.tcp_listeners.is_empty() {
            return;
        }
        let fids: alloc::vec::Vec<u64> = self.tcp_listeners.keys().copied().collect();
        for fid in fids {
            let _ = self.service_tcp_listener(fid);
        }
    }

    /// Return the socket serving this listen fid, if a session is active.
    pub(crate) fn listener_session(&self, file_id: u64) -> Option<SocketHandle> {
        self.tcp_listeners
            .get(&file_id)
            .and_then(|state| state.session)
    }

    pub(crate) fn handle_tcp_read(
        &mut self,
        sender: u64,
        file_id: u64,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }

        let _ = self.service_tcp_listener(file_id);
        let Some(state) = self.tcp_listeners.get(&file_id).copied() else {
            return IpcMessage::error_reply(sender, -104);
        };

        // A session ended since the last read (possibly reaped by the main
        // loop, which cannot deliver the EOF itself).  Report it exactly once,
        // even when the next queued connection is already promoted, so the
        // reader resets its per-connection state.
        if state.eof {
            if let Some(state_mut) = self.tcp_listeners.get_mut(&file_id) {
                state_mut.eof = false;
            }
            return reply_read(sender, &[]);
        }

        if let Some(session) = state.session {
            let socket = self.sockets.get_mut::<tcp::Socket>(session);
            if socket.can_recv() {
                let mut data = [0u8; IpcMessage::READ_INLINE_CAPACITY];
                let want = requested.min(data.len());
                match socket.recv_slice(&mut data[..want]) {
                    Ok(n) => return reply_read(sender, &data[..n]),
                    Err(_) => return IpcMessage::error_reply(sender, -5),
                }
            }
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
                    | tcp::State::Closed
            ) {
                // Peer closed and everything was drained.
                return reply_read(sender, &[]);
            }
            return IpcMessage::error_reply(sender, -11);
        }

        // Healthy listener with no client yet.
        IpcMessage::error_reply(sender, -11)
    }

    pub(crate) fn handle_tcp_write(
        &mut self,
        sender: u64,
        file_id: u64,
        msg: &IpcMessage,
    ) -> IpcMessage {
        let _ = self.service_tcp_listener(file_id);
        let Some(session) = self.listener_session(file_id) else {
            return IpcMessage::error_reply(sender, -11);
        };
        let socket = self.sockets.get_mut::<tcp::Socket>(session);
        if !socket.is_open() || !socket.can_send() {
            return IpcMessage::error_reply(sender, -11);
        }

        let data = write_data(msg);
        match socket.send_slice(data) {
            Ok(n) => reply_write(sender, n),
            Err(_) => IpcMessage::error_reply(sender, -11),
        }
    }

    pub(crate) fn handle_tcp_conn_read(
        &mut self,
        sender: u64,
        conn: TcpConnState,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(conn.socket);
        if !socket.is_open() {
            return IpcMessage::error_reply(sender, -104);
        }
        let state = socket.state();
        if state == tcp::State::SynSent || state == tcp::State::SynReceived {
            return IpcMessage::error_reply(sender, -115);
        }

        let mut data = [0u8; IpcMessage::READ_INLINE_CAPACITY];
        if socket.can_recv() {
            let want = requested.min(data.len());
            match socket.recv_slice(&mut data[..want]) {
                Ok(n) => reply_read(sender, &data[..n]),
                Err(_) => IpcMessage::error_reply(sender, -5),
            }
        } else if !socket.may_recv() {
            // The peer closed its side: a zero-length read is EOF. Returning
            // EAGAIN forever would leave the client unable to tell "nothing
            // yet" from "nothing ever".
            reply_read(sender, &[])
        } else {
            IpcMessage::error_reply(sender, -11)
        }
    }

    pub(crate) fn handle_tcp_conn_write(
        &mut self,
        sender: u64,
        conn: TcpConnState,
        msg: &IpcMessage,
    ) -> IpcMessage {
        let socket = self.sockets.get_mut::<tcp::Socket>(conn.socket);
        if !socket.is_open() {
            return IpcMessage::error_reply(sender, -104);
        }
        let state = socket.state();
        if state == tcp::State::SynSent || state == tcp::State::SynReceived {
            return IpcMessage::error_reply(sender, -115);
        }

        let data = write_data(msg);
        if !socket.can_send() {
            return IpcMessage::error_reply(sender, -11);
        }
        match socket.send_slice(data) {
            Ok(n) => reply_write(sender, n),
            Err(_) => IpcMessage::error_reply(sender, -11),
        }
    }

    pub(crate) fn handle_udp_bound_read(
        &mut self,
        sender: u64,
        file_id: u64,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }
        // The 19-byte header is indivisible: a shorter count would consume
        // the datagram and hand back a truncated header that can never be
        // completed (the payload is already gone).
        if requested < datagram::HEADER_LEN {
            return IpcMessage::error_reply(sender, -22); // EINVAL
        }
        let socket_handle = match self.udp_bound.get(&file_id) {
            Some(state) => state.socket,
            None => return IpcMessage::error_reply(sender, -9),
        };

        let (peer, out) = {
            let socket = self.sockets.get_mut::<udp::Socket>(socket_handle);
            // Peek first so the header is built from the real datagram length
            // before the datagram is consumed.
            let Ok((data, meta)) = socket.peek() else {
                return IpcMessage::error_reply(sender, -11);
            };

            let endpoint = meta.endpoint;
            let out = datagram::encode(endpoint.addr, endpoint.port, data);
            let _ = socket.recv();
            (endpoint, out)
        };

        if let Some(state) = self.udp_bound.get_mut(&file_id) {
            state.last_peer = Some(peer);
        }

        // One datagram per read. Splitting it across replies would deliver a
        // headerless continuation as if it were a new datagram, so truncate.
        let n = requested.min(out.len());
        reply_read(sender, &out[..n])
    }

    pub(crate) fn handle_udp_bound_write(
        &mut self,
        sender: u64,
        file_id: u64,
        msg: &IpcMessage,
    ) -> IpcMessage {
        let state = match self.udp_bound.get(&file_id).copied() {
            Some(state) => state,
            None => return IpcMessage::error_reply(sender, -9),
        };
        let Some(peer) = state.last_peer else {
            return IpcMessage::error_reply(sender, -89);
        };

        let socket = self.sockets.get_mut::<udp::Socket>(state.socket);
        let data = write_data(msg);
        if !socket.can_send() {
            return IpcMessage::error_reply(sender, -11);
        }
        match socket.send_slice(data, peer) {
            Ok(()) => reply_write(sender, data.len()),
            Err(udp::SendError::BufferFull) => IpcMessage::error_reply(sender, -11),
            Err(udp::SendError::Unaddressable) => IpcMessage::error_reply(sender, -22),
        }
    }

    pub(crate) fn handle_udp_conn_read(
        &mut self,
        sender: u64,
        _file_id: u64,
        conn: UdpConnState,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }

        let packet = {
            let socket = self.sockets.get_mut::<udp::Socket>(conn.socket);
            let mut packet = None;
            loop {
                let Ok((data, meta)) = socket.peek() else {
                    break;
                };
                let endpoint = meta.endpoint;
                let matches =
                    endpoint.addr == conn.remote.addr && endpoint.port == conn.remote.port;
                // Own the payload before consuming the datagram.
                let payload = if matches { Some(data.to_vec()) } else { None };
                let _ = socket.recv();
                if matches {
                    packet = payload;
                    break;
                }
            }
            packet
        };
        if let Some(packet) = packet {
            let n = requested.min(packet.len());
            return reply_read(sender, &packet[..n]);
        }
        IpcMessage::error_reply(sender, -11)
    }

    pub(crate) fn handle_udp_conn_write(
        &mut self,
        sender: u64,
        conn: UdpConnState,
        msg: &IpcMessage,
    ) -> IpcMessage {
        let socket = self.sockets.get_mut::<udp::Socket>(conn.socket);
        let data = write_data(msg);
        if !socket.can_send() {
            return IpcMessage::error_reply(sender, -11);
        }
        match socket.send_slice(data, conn.remote) {
            Ok(()) => reply_write(sender, data.len()),
            Err(udp::SendError::BufferFull) => IpcMessage::error_reply(sender, -11),
            Err(udp::SendError::Unaddressable) => IpcMessage::error_reply(sender, -22),
        }
    }
}
