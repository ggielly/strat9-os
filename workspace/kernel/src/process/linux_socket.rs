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

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::sync::SpinLock;

/// Socket type requested by `socket(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// `SOCK_STREAM` (TCP).
    Stream,
    /// `SOCK_DGRAM` (UDP).
    Datagram,
    /// `AF_UNIX`/`SOCK_STREAM` connected pair (pipe-backed).
    UnixStream,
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

/// One direction of an in-memory `AF_UNIX` socket pair.
pub struct UnixStreamInner {
    data: SpinLock<Vec<u8>>,
    eof: AtomicBool,
}

impl core::fmt::Debug for UnixStreamInner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnixStreamInner")
            .field("buffered", &self.buffered())
            .field("eof", &self.is_eof())
            .finish()
    }
}

impl UnixStreamInner {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            data: SpinLock::new(Vec::new()),
            eof: AtomicBool::new(false),
        })
    }

    /// Appends up to `max` bytes; returns the number accepted.
    pub fn push(&self, bytes: &[u8], max: usize) -> usize {
        let mut data = self.data.lock();
        let room = max.saturating_sub(data.len());
        let accept = core::cmp::min(bytes.len(), room);
        if accept == 0 {
            return 0;
        }
        if data.try_reserve(accept).is_err() {
            return 0;
        }
        data.extend_from_slice(&bytes[..accept]);
        accept
    }

    /// Drains up to `dst.len()` bytes into `dst`.
    pub fn pop(&self, dst: &mut [u8]) -> usize {
        let mut data = self.data.lock();
        let n = core::cmp::min(dst.len(), data.len());
        if n == 0 {
            return 0;
        }
        dst[..n].copy_from_slice(&data[..n]);
        data.drain(..n);
        n
    }

    /// Number of buffered bytes (readiness).
    pub fn buffered(&self) -> usize {
        self.data.lock().len()
    }

    /// Marks the write side closed so the peer observes EOF after draining.
    pub fn close(&self) {
        self.eof.store(true, Ordering::Release);
    }

    pub fn is_eof(&self) -> bool {
        self.eof.load(Ordering::Acquire)
    }
}

/// One Linux socket slot keyed by its fake fd number.
#[derive(Clone, Debug)]
pub struct LinuxSocket {
    pub kind: SocketKind,
    pub state: SocketState,
    /// Real `/net` fd, once one exists.
    pub real_fd: Option<u32>,
    /// Read direction of a Unix stream pair (data written by the peer).
    pub unix_read: Option<Arc<UnixStreamInner>>,
    /// Write direction of a Unix stream pair (data read by the peer).
    pub unix_write: Option<Arc<UnixStreamInner>>,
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
            unix_read: None,
            unix_write: None,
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

/// One epoll watch entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollEntry {
    pub fd: u32,
    pub events: u32,
    pub data: u64,
}

/// Socket table embedded in `Process`.
#[derive(Clone, Debug, Default)]
pub struct LinuxSocketTable {
    map: BTreeMap<u32, LinuxSocket>,
    epolls: BTreeMap<u32, Vec<EpollEntry>>,
}

impl LinuxSocketTable {
    pub const fn new() -> Self {
        Self {
            map: BTreeMap::new(),
            epolls: BTreeMap::new(),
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
        self.map.is_empty() && self.epolls.is_empty()
    }

    /// Registers a new epoll instance fd.
    pub fn epoll_insert(&mut self, fd: u32) {
        self.epolls.insert(fd, Vec::new());
    }

    pub fn epoll_exists(&self, fd: u32) -> bool {
        self.epolls.contains_key(&fd)
    }

    pub fn epoll_remove(&mut self, fd: u32) -> Option<Vec<EpollEntry>> {
        self.epolls.remove(&fd)
    }

    pub fn epoll_get(&self, fd: u32) -> Option<&Vec<EpollEntry>> {
        self.epolls.get(&fd)
    }

    pub fn epoll_get_mut(&mut self, fd: u32) -> Option<&mut Vec<EpollEntry>> {
        self.epolls.get_mut(&fd)
    }
}
