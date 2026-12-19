use smoltcp::{
    iface::SocketHandle,
    socket::{tcp, udp},
    wire::{IpAddress, IpEndpoint, Ipv4Address},
};
use strate_net::{
    datagram,
    ipc::{encode_fid, reply_read, reply_write, write_data},
    IpcMessage,
};

use crate::state::{
    NetworkStrate, OpenedFile, TcpConnState, TcpListenerState, UdpConnState, MAX_TCP_CONNECTIONS,
    TCP_BUFFER_SIZE, TCP_KEEP_ALIVE, TCP_TIMEOUT,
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
            return reply_read(sender, &encode_fid(fid));
        }

        // No connection ready yet: the client retries.
        IpcMessage::error_reply(sender, -11)
    }
}

impl NetworkStrate {
    pub(crate) fn handle_tcp_read(
        &mut self,
        sender: u64,
        listener: TcpListenerState,
        requested: usize,
    ) -> IpcMessage {
        if requested == 0 {
            return reply_read(sender, &[]);
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(listener.socket);
        if !socket.is_open() || (!socket.is_listening() && !socket.is_active()) {
            if listener.auto_relisten {
                socket.abort();
                let _ = socket.listen(listener.port);
            } else {
                return IpcMessage::error_reply(sender, -104);
            }
        }

        let mut data = [0u8; IpcMessage::READ_INLINE_CAPACITY];
        if socket.can_recv() {
            let want = requested.min(data.len());
            match socket.recv_slice(&mut data[..want]) {
                Ok(n) => return reply_read(sender, &data[..n]),
                Err(_) => return IpcMessage::error_reply(sender, -5),
            }
        }

        if socket.is_open() && !socket.may_recv() && !socket.may_send() {
            socket.abort();
            if listener.auto_relisten {
                let _ = socket.listen(listener.port);
            } else {
                return IpcMessage::error_reply(sender, -104);
            }
        }
        IpcMessage::error_reply(sender, -11)
    }

    pub(crate) fn handle_tcp_write(
        &mut self,
        sender: u64,
        listener: TcpListenerState,
        msg: &IpcMessage,
    ) -> IpcMessage {
        let socket = self.sockets.get_mut::<tcp::Socket>(listener.socket);
        if !socket.is_open() || (!socket.is_listening() && !socket.is_active()) {
            if listener.auto_relisten {
                socket.abort();
                let _ = socket.listen(listener.port);
            } else {
                return IpcMessage::error_reply(sender, -104);
            }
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
