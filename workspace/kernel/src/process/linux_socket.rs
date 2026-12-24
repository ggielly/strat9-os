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

//! Per-process state for the Linux ABI socket layer.
//!
//! Linux `socket()` can return before any address is known while `/net`
//! handles are path-addressed. Each socket fd is therefore a *fake* fd in
//! [`LinuxSocketTable`] backed by a real `/net` VFS fd once the address
//! becomes known (`connect`, `bind`, `listen`). The fake fd is never present
//! in the process [`FileDescriptorTable`](crate::vfs::FileDescriptorTable), so
//! the Linux read/write/close/poll dispatchers check this table first.

use alloc::{collections::BTreeMap, string::String};

/// Socket type requested by `socket(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// `SOCK_STREAM` (TCP).
    Stream,
    /// `SOCK_DGRAM` (UDP).
    Datagram,
}

/// Lifecycle of a Linux socket slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketState {
    /// Created, no address bound/connect not attempted.
    Unbound,
    /// Stream: port stored (not listening). Datagram: `/net/udp/bind` open.
    Bound,
    /// Stream: `/net/tcp/accept/<port>` open, waiting for connections.
    Listening,
    /// A `/net/tcp/connect` or `/net/udp/connect` handle (or accepted TCP).
    Connected,
}

/// One Linux socket slot keyed by its fake fd number.
#[derive(Clone, Debug)]
pub struct LinuxSocket {
    pub kind: SocketKind,
    pub state: SocketState,
    /// Real `/net` fd in the process fd table, once one exists.
    pub real_fd: Option<u32>,
    /// Local TCP/UDP port (host byte order; 0 = unknown).
    pub local_port: u16,
    /// Peer IPv4 address (for connected sockets).
    pub peer_addr: [u8; 4],
    /// Peer port (host byte order).
    pub peer_port: u16,
    /// `O_NONBLOCK` requested on the socket.
    pub nonblock: bool,
    /// `FD_CLOEXEC` requested on the socket.
    pub cloexec: bool,
}

impl LinuxSocket {
    pub fn new(kind: SocketKind, nonblock: bool, cloexec: bool) -> Self {
        Self {
            kind,
            state: SocketState::Unbound,
            real_fd: None,
            local_port: 0,
            peer_addr: [0; 4],
            peer_port: 0,
            nonblock,
            cloexec,
        }
    }

    pub fn is_listening(&self) -> bool {
        self.state == SocketState::Listening
    }

    pub fn is_connected(&self) -> bool {
        self.state == SocketState::Connected
    }
}

/// Socket table embedded in `Process`.
#[derive(Clone, Debug, Default)]
pub struct LinuxSocketTable {
    map: BTreeMap<u32, LinuxSocket>,
}

impl LinuxSocketTable {
    pub const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }

    pub fn get(&self, fd: u32) -> Option<&LinuxSocket> {
        self.map.get(&fd)
    }

    pub fn get_mut(&mut self, fd: u32) -> Option<&mut LinuxSocket> {
        self.map.get_mut(&fd)
    }

    pub fn insert(&mut self, fd: u32, socket: LinuxSocket) -> Option<LinuxSocket> {
        self.map.insert(fd, socket)
    }

    pub fn remove(&mut self, fd: u32) -> Option<LinuxSocket> {
        self.map.remove(&fd)
    }

    pub fn contains(&self, fd: u32) -> bool {
        self.map.contains_key(&fd)
    }

    /// Number of live sockets (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}
