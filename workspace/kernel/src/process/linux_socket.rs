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

use crate::{
    sync::{SpinLock, WaitQueue},
    syscall::error::SyscallError,
    vfs::OpenFile,
};
use strat9_abi::linux::ScmCredentials;

/// Global wait queue woken when an in-memory `AF_UNIX` queue changes state.
static UNIX_EVENT_WAITERS: WaitQueue = WaitQueue::new();

pub fn unix_wait_queue() -> &'static WaitQueue {
    &UNIX_EVENT_WAITERS
}

pub(crate) fn unix_wake_waiters() {
    let _ = UNIX_EVENT_WAITERS.wake_all();
}

/// Socket type requested by `socket(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketKind {
    /// `SOCK_STREAM` (TCP).
    Stream,
    /// `SOCK_DGRAM` (UDP).
    Datagram,
    /// `AF_UNIX`/`SOCK_STREAM` connected pair (pipe-backed).
    UnixStream,
    /// `AF_UNIX`/`SOCK_DGRAM` packet socket.
    UnixDatagram,
    /// `AF_UNIX`/`SOCK_SEQPACKET` connection-oriented packet socket.
    UnixSeqpacket,
    /// `AF_UNIX`/`SOCK_RAW` datagram-like socket without sender addresses.
    UnixRaw,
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

/// Ancillary data attached to one `AF_UNIX` stream write.
pub struct UnixAncillary {
    pub rights: Vec<UnixFd>,
    pub creds: Option<ScmCredentials>,
    pub security: Option<String>,
}

/// One direction of an in-memory `AF_UNIX` socket pair.
pub struct UnixStreamInner {
    data: SpinLock<Vec<u8>>,
    eof: AtomicBool,
    ancillary: SpinLock<Vec<UnixAncillary>>,
    passcred: AtomicBool,
    passsec: AtomicBool,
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
            ancillary: SpinLock::new(Vec::new()),
            passcred: AtomicBool::new(false),
            passsec: AtomicBool::new(false),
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
        drop(data);
        unix_wake_waiters();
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
        unix_wake_waiters();
    }

    pub fn is_eof(&self) -> bool {
        self.eof.load(Ordering::Acquire)
    }

    pub fn push_ancillary(&self, ancillary: UnixAncillary) {
        self.ancillary.lock().push(ancillary);
        unix_wake_waiters();
    }

    pub fn pop_ancillary(&self) -> Option<UnixAncillary> {
        let mut ancillary = self.ancillary.lock();
        if ancillary.is_empty() {
            None
        } else {
            Some(ancillary.remove(0))
        }
    }

    pub fn set_passcred(&self, enabled: bool) {
        self.passcred.store(enabled, Ordering::Release);
    }

    pub fn passcred(&self) -> bool {
        self.passcred.load(Ordering::Acquire)
    }

    pub fn set_passsec(&self, enabled: bool) {
        self.passsec.store(enabled, Ordering::Release);
    }

    pub fn passsec(&self) -> bool {
        self.passsec.load(Ordering::Acquire)
    }
}

/// Maximum queued payload bytes and message count for a packet `AF_UNIX` queue.
pub const UNIX_PACKET_QUEUE_MAX_BYTES: usize = 1_048_576;
pub const UNIX_PACKET_QUEUE_MAX_MSGS: usize = 256;

/// One datagram/seqpacket message in an `AF_UNIX` packet queue.
#[derive(Clone)]
pub struct UnixPacket {
    pub data: Vec<u8>,
    pub rights: Vec<UnixFd>,
    pub creds: Option<ScmCredentials>,
    pub security: Option<String>,
    pub source: Option<String>,
}

/// One direction of a packet-mode `AF_UNIX` socket pair / connection.
pub struct UnixPacketQueue {
    queue: SpinLock<Vec<UnixPacket>>,
    eof: AtomicBool,
    passcred: AtomicBool,
    passsec: AtomicBool,
}

impl core::fmt::Debug for UnixPacketQueue {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnixPacketQueue")
            .field("pending", &self.has_pending())
            .field("eof", &self.is_eof())
            .finish()
    }
}

impl UnixPacketQueue {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: SpinLock::new(Vec::new()),
            eof: AtomicBool::new(false),
            passcred: AtomicBool::new(false),
            passsec: AtomicBool::new(false),
        })
    }

    pub fn push(&self, packet: UnixPacket) -> bool {
        {
            let mut queue = self.queue.lock();
            if queue.len() >= UNIX_PACKET_QUEUE_MAX_MSGS {
                return false;
            }
            let total = queue
                .iter()
                .fold(0usize, |acc, item| acc.saturating_add(item.data.len()));
            if total.saturating_add(packet.data.len()) > UNIX_PACKET_QUEUE_MAX_BYTES {
                return false;
            }
            if queue.try_reserve(1).is_err() {
                return false;
            }
            queue.push(packet);
        }
        unix_wake_waiters();
        true
    }

    pub fn pop(&self) -> Option<UnixPacket> {
        let mut queue = self.queue.lock();
        if queue.is_empty() {
            None
        } else {
            Some(queue.remove(0))
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.queue.lock().is_empty()
    }

    pub fn close(&self) {
        self.eof.store(true, Ordering::Release);
        unix_wake_waiters();
    }

    pub fn is_eof(&self) -> bool {
        self.eof.load(Ordering::Acquire)
    }

    pub fn set_passcred(&self, enabled: bool) {
        self.passcred.store(enabled, Ordering::Release);
    }

    pub fn passcred(&self) -> bool {
        self.passcred.load(Ordering::Acquire)
    }

    pub fn set_passsec(&self, enabled: bool) {
        self.passsec.store(enabled, Ordering::Release);
    }

    pub fn passsec(&self) -> bool {
        self.passsec.load(Ordering::Acquire)
    }
}

/// File object transferred through an `AF_UNIX` SCM_RIGHTS message.
#[derive(Clone)]
pub enum UnixFd {
    /// Regular VFS open file.
    File(Arc<OpenFile>),
    /// Another Linux socket slot (socketpair endpoint).
    Socket(LinuxSocket),
}

/// Listener state for a pathname `AF_UNIX` socket.
pub struct UnixListener {
    pub path: String,
    pub listening: AtomicBool,
    pub owner_creds: ScmCredentials,
    pub owner_security: String,
    pub pending: SpinLock<
        Vec<(
            Arc<UnixStreamInner>,
            Arc<UnixStreamInner>,
            ScmCredentials,
            String,
        )>,
    >,
    pub pending_packets: SpinLock<
        Vec<(
            Arc<UnixPacketQueue>,
            Arc<UnixPacketQueue>,
            ScmCredentials,
            String,
        )>,
    >,
}

impl core::fmt::Debug for UnixListener {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnixListener")
            .field("path", &self.path)
            .field("listening", &self.is_listening())
            .finish()
    }
}

impl UnixListener {
    pub fn new(path: String, owner_creds: ScmCredentials, owner_security: String) -> Arc<Self> {
        Arc::new(Self {
            path,
            listening: AtomicBool::new(false),
            owner_creds,
            owner_security,
            pending: SpinLock::new(Vec::new()),
            pending_packets: SpinLock::new(Vec::new()),
        })
    }

    pub fn set_listening(&self) {
        self.listening.store(true, Ordering::Release);
        unix_wake_waiters();
    }

    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }

    pub fn push(
        &self,
        pair: (Arc<UnixStreamInner>, Arc<UnixStreamInner>),
        creds: ScmCredentials,
        security: String,
    ) {
        self.pending.lock().push((pair.0, pair.1, creds, security));
        unix_wake_waiters();
    }

    pub fn pop(
        &self,
    ) -> Option<(
        Arc<UnixStreamInner>,
        Arc<UnixStreamInner>,
        ScmCredentials,
        String,
    )> {
        let mut pending = self.pending.lock();
        if pending.is_empty() {
            None
        } else {
            Some(pending.remove(0))
        }
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.lock().is_empty()
    }

    pub fn push_packet(
        &self,
        pair: (Arc<UnixPacketQueue>, Arc<UnixPacketQueue>),
        creds: ScmCredentials,
        security: String,
    ) {
        self.pending_packets
            .lock()
            .push((pair.0, pair.1, creds, security));
        unix_wake_waiters();
    }

    pub fn pop_packet(
        &self,
    ) -> Option<(
        Arc<UnixPacketQueue>,
        Arc<UnixPacketQueue>,
        ScmCredentials,
        String,
    )> {
        let mut pending = self.pending_packets.lock();
        if pending.is_empty() {
            None
        } else {
            Some(pending.remove(0))
        }
    }

    pub fn has_pending_packet(&self) -> bool {
        !self.pending_packets.lock().is_empty()
    }
}

/// Pathname `AF_UNIX` `SOCK_DGRAM` binding.
pub struct UnixDatagramEndpoint {
    pub path: String,
    pub owner_creds: ScmCredentials,
    pub owner_security: String,
    pub queue: Arc<UnixPacketQueue>,
}

impl core::fmt::Debug for UnixDatagramEndpoint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnixDatagramEndpoint")
            .field("path", &self.path)
            .finish()
    }
}

impl UnixDatagramEndpoint {
    pub fn new(path: String, owner_creds: ScmCredentials, owner_security: String) -> Arc<Self> {
        Arc::new(Self {
            path,
            owner_creds,
            owner_security,
            queue: UnixPacketQueue::new(),
        })
    }
}

/// Pathname `AF_UNIX` datagram bindings, scoped by IPC namespace key.
static UNIX_DGRAM_PATHS: SpinLock<BTreeMap<(u32, String), Arc<UnixDatagramEndpoint>>> =
    SpinLock::new(BTreeMap::new());

pub fn unix_dgram_bind_path(
    key: u32,
    path: &str,
    endpoint: Arc<UnixDatagramEndpoint>,
) -> Result<(), SyscallError> {
    let mut map = UNIX_DGRAM_PATHS.lock();
    let stream_map = UNIX_PATHS.lock();
    if map.contains_key(&(key, String::from(path)))
        || stream_map.contains_key(&(key, String::from(path)))
    {
        return Err(SyscallError::AlreadyExists);
    }
    map.insert((key, String::from(path)), endpoint);
    Ok(())
}

pub fn unix_dgram_lookup_path(key: u32, path: &str) -> Option<Arc<UnixDatagramEndpoint>> {
    UNIX_DGRAM_PATHS
        .lock()
        .get(&(key, String::from(path)))
        .cloned()
}

pub fn unix_dgram_unbind_path(key: u32, path: &str, endpoint: &Arc<UnixDatagramEndpoint>) {
    let mut map = UNIX_DGRAM_PATHS.lock();
    let remove = map
        .get(&(key, String::from(path)))
        .map(|current| Arc::ptr_eq(current, endpoint))
        .unwrap_or(false);
    if remove {
        map.remove(&(key, String::from(path)));
    }
}

/// Pathname `AF_UNIX` bindings, scoped by IPC namespace key.
static UNIX_PATHS: SpinLock<BTreeMap<(u32, String), Arc<UnixListener>>> =
    SpinLock::new(BTreeMap::new());

pub fn unix_bind_path(
    key: u32,
    path: &str,
    listener: Arc<UnixListener>,
) -> Result<(), SyscallError> {
    let dgram_map = UNIX_DGRAM_PATHS.lock();
    let mut map = UNIX_PATHS.lock();
    if map.contains_key(&(key, String::from(path)))
        || dgram_map.contains_key(&(key, String::from(path)))
    {
        return Err(SyscallError::AlreadyExists);
    }
    map.insert((key, String::from(path)), listener);
    Ok(())
}

pub fn unix_lookup_path(key: u32, path: &str) -> Option<Arc<UnixListener>> {
    UNIX_PATHS.lock().get(&(key, String::from(path))).cloned()
}

pub fn unix_unbind_path(key: u32, path: &str, listener: &Arc<UnixListener>) {
    let mut map = UNIX_PATHS.lock();
    let remove = map
        .get(&(key, String::from(path)))
        .map(|current| Arc::ptr_eq(current, listener))
        .unwrap_or(false);
    if remove {
        map.remove(&(key, String::from(path)));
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
    /// Read direction of a Unix packet pair (data written by the peer).
    pub unix_packet_read: Option<Arc<UnixPacketQueue>>,
    /// Write direction of a Unix packet pair (data read by the peer).
    pub unix_packet_write: Option<Arc<UnixPacketQueue>>,
    /// Pathname-bound datagram endpoint state (for close cleanup).
    pub unix_dgram: Option<Arc<UnixDatagramEndpoint>>,
    /// Listener state for a pathname-bound `AF_UNIX` socket.
    pub unix_listener: Option<Arc<UnixListener>>,
    /// Bound/connected pathname for `getsockname`/close cleanup.
    pub unix_path: Option<String>,
    /// Peer pathname for connected `AF_UNIX` sockets.
    pub unix_peer_path: Option<String>,
    /// Peer credentials captured at connect/listen/accept time.
    pub unix_peer_creds: Option<ScmCredentials>,
    /// Peer LSM-style security context label.
    pub unix_peer_security: Option<String>,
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
    /// `SO_PASSCRED` socket option.
    pub passcred: bool,
    /// `SO_PASSSEC` socket option.
    pub passsec: bool,
}

impl LinuxSocket {
    pub fn new(kind: SocketKind, nonblock: bool, cloexec: bool) -> Self {
        Self {
            kind,
            state: SocketState::Unbound,
            real_fd: None,
            unix_read: None,
            unix_write: None,
            unix_packet_read: None,
            unix_packet_write: None,
            unix_dgram: None,
            unix_listener: None,
            unix_path: None,
            unix_peer_path: None,
            unix_peer_creds: None,
            unix_peer_security: None,
            local_port: 0,
            peer_addr: [0; 4],
            peer_port: 0,
            nonblock,
            cloexec,
            passcred: false,
            passsec: false,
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
