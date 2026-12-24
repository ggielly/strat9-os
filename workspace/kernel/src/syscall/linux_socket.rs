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

//! Linux socket ABI over the Strat9 `/net` VFS scheme.
//!
//! `socket(2)` reserves a normal process fd by opening the `/dev/null`
//! placeholder and records a [`LinuxSocket`](crate::process::linux_socket)
//! slot under that fd. The Linux read/write/close/poll/fcntl dispatchers
//! inspect this table before the regular VFS path. Once an address is known
//! (`connect`, `bind` + `listen`, UDP `bind`/`connect`), a real handle is
//! opened under `/net/...` and stored in the slot:
//!
//! | Operation | `/net` path |
//! |---|---|
//! | TCP connect | `/net/tcp/connect/<ip>/<port>[/<local_port>]` |
//! | TCP listen (backlog pool) | `/net/tcp/accept/<port>` |
//! | TCP accept | read 8-byte fid, open `/net/tcp/adopt/<fid>` |
//! | UDP bind | `/net/udp/bind/<port>` |
//! | UDP connect | `/net/udp/connect/<ip>/<port>` |
//! | UDP `sendto` without peer | ephemeral `/net/udp/send/<ip>/<port>` |
//!
//! Helper buffers stay in kernel memory; the `/net` path policy is enforced
//! with the same silo unveil rules as every other path.

use alloc::{string::String, sync::Arc, vec::Vec};

use super::error::SyscallError;
use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        current_task_clone,
        linux_socket::{
            unix_bind_path, unix_dgram_bind_path, unix_dgram_lookup_path, unix_dgram_unbind_path,
            unix_lookup_path, unix_unbind_path, LinuxSocket, SocketKind, SocketState,
            UnixAncillary, UnixDatagramEndpoint, UnixFd, UnixListener, UnixPacket, UnixPacketQueue,
            UnixStreamInner,
        },
    },
    vfs::{self, OpenFlags},
};
use core::sync::atomic::{AtomicU32, Ordering};
use strat9_abi::linux::{
    encode_peersec_context, encode_scm_credentials, encode_scm_rights, encode_scm_security,
    encode_sockaddr_un, parse_scm_control_with_security, parse_sockaddr_un,
    parse_tcp_connection_line, LinuxNetPath, ScmCredentials, SockAddrIn, TcpConnState,
    TcpConnectionInfo, AF_UNIX_FAMILY, MSG_CTRUNC_FLAG, SOCKADDR_UN_MAX_LEN, SOL_SOCKET_LEVEL,
    SO_PASSCRED, SO_PASSSEC, SO_PEERCRED, SO_PEERSEC,
};

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_SEQPACKET: u64 = 5;
const SOCK_TYPE_MASK: u64 = 0xf;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_TRUNC_FLAG: u32 = 0x20;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x80000;

const O_RDWR: u64 = 0o2;
const O_NONBLOCK_LINUX: u64 = 0o4000;

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLHUP: i16 = 0x010;
const POLLNVAL: i16 = 0x020;
const POLLFD_SIZE: usize = 8;
const MAX_POLL_FDS: u64 = 1024;

const UDP_HEADER_LEN: usize = 19;
const MAX_DATAGRAM: usize = 65_535;
const MAX_SOCKET_MSG: usize = 65_535;
const EPOLLIN: u32 = 0x001;
const EPOLLOUT: u32 = 0x004;
const EPOLLERR: u32 = 0x008;
const EPOLLHUP: u32 = 0x010;
const EPOLLRDHUP: u32 = 0x2000;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;
const EPOLL_EVENT_SIZE: usize = 12;
const MAX_EPOLL_EVENTS: u64 = 4096;

fn snapshot(fd: u32) -> Option<LinuxSocket> {
    let task = current_task_clone()?;
    let table = task.process.linux_sockets.lock();
    table.get(fd).cloned()
}

fn update<F>(fd: u32, f: F) -> Result<(), SyscallError>
where
    F: FnOnce(&mut LinuxSocket) -> Result<(), SyscallError>,
{
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut table = task.process.linux_sockets.lock();
    let slot = table.get_mut(fd).ok_or(SyscallError::NotASocket)?;
    f(slot)
}

/// Enforces silo path policy and opens a host `/net` or `/dev` path.
fn open_host(path: &str, flags: OpenFlags) -> Result<u32, SyscallError> {
    crate::silo::enforce_path_for_current_task(
        path,
        flags.contains(OpenFlags::READ) || flags.contains(OpenFlags::DIRECTORY),
        flags.contains(OpenFlags::WRITE) || flags.contains(OpenFlags::CREATE),
        false,
    )?;
    vfs::open(path, flags)
}

fn open_net(path: &str, flags: OpenFlags) -> Result<u32, SyscallError> {
    open_host(path, flags)
}

/// Opens an internal `/dev/null` placeholder without applying container
/// path policy: the placeholder is kernel bookkeeping, never user I/O.
fn open_placeholder() -> Result<u32, SyscallError> {
    vfs::open("/dev/null", OpenFlags::READ | OpenFlags::WRITE)
}

fn read_sockaddr_in(addr_ptr: u64, addrlen: u32) -> Result<(u16, [u8; 4]), SyscallError> {
    if addr_ptr == 0 || addrlen < 16 {
        return Err(SyscallError::InvalidArgument);
    }
    let raw = UserSliceRead::new(addr_ptr, 16)?.read_to_vec()?;
    let family = u16::from_le_bytes([raw[0], raw[1]]);
    if family != AF_INET {
        return Err(SyscallError::NotSupported);
    }
    let sa = SockAddrIn::parse(&raw).ok_or(SyscallError::InvalidArgument)?;
    Ok((sa.port, sa.addr))
}

fn write_sockaddr_in(
    addr_ptr: u64,
    addrlen_ptr: u64,
    addr: [u8; 4],
    port: u16,
) -> Result<(), SyscallError> {
    if addrlen_ptr != 0 {
        let len = 16u32;
        UserSliceWrite::new(addrlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
    }
    if addr_ptr != 0 {
        let raw = SockAddrIn {
            family: AF_INET,
            port,
            addr,
        }
        .to_bytes();
        UserSliceWrite::new(addr_ptr, 16)?.copy_from(&raw);
    }
    Ok(())
}

fn read_sockaddr_un(addr_ptr: u64, addrlen: u32) -> Result<String, SyscallError> {
    if addr_ptr == 0 || addrlen < 2 {
        return Err(SyscallError::InvalidArgument);
    }
    let len = core::cmp::min(addrlen as usize, SOCKADDR_UN_MAX_LEN);
    let raw = UserSliceRead::new(addr_ptr, len)?.read_to_vec()?;
    if raw.len() < 2 {
        return Err(SyscallError::InvalidArgument);
    }
    if u16::from_le_bytes([raw[0], raw[1]]) != AF_UNIX_FAMILY {
        return Err(SyscallError::NotSupported);
    }
    let (is_abstract, name) = parse_sockaddr_un(&raw).ok_or(SyscallError::InvalidArgument)?;
    if is_abstract {
        return Ok(alloc::format!("\0{}", name));
    }
    vfs::resolve_and_check_path_for_current_task(name, true, true, false)
}

fn write_sockaddr_un(addr_ptr: u64, addrlen_ptr: u64, path: &str) -> Result<(), SyscallError> {
    let mut raw = [0u8; SOCKADDR_UN_MAX_LEN];
    let total_len = if path.is_empty() {
        raw[0..2].copy_from_slice(&AF_UNIX_FAMILY.to_le_bytes());
        2
    } else {
        encode_sockaddr_un(path, &mut raw).ok_or(SyscallError::InvalidArgument)?
    };
    if addrlen_ptr != 0 {
        let len = total_len as u32;
        UserSliceWrite::new(addrlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
    }
    if addr_ptr != 0 {
        UserSliceWrite::new(addr_ptr, total_len)?.copy_from(&raw[..total_len]);
    }
    Ok(())
}

fn sockaddr_matches(addr: [u8; 4], port: u16) -> bool {
    port != 0 && addr.iter().any(|b| *b != 0)
}

// ── socket / bind / connect / listen / accept ───────────────────────────────

pub fn sys_socket(domain: u64, kind: u64, _protocol: u64) -> Result<u64, SyscallError> {
    let sock_kind = match (domain, kind & SOCK_TYPE_MASK) {
        (d, SOCK_STREAM) if d == u64::from(AF_INET) => SocketKind::Stream,
        (d, SOCK_DGRAM) if d == u64::from(AF_INET) => SocketKind::Datagram,
        (d, SOCK_STREAM) if d == u64::from(AF_UNIX) => SocketKind::UnixStream,
        (d, SOCK_DGRAM) if d == u64::from(AF_UNIX) => SocketKind::UnixDatagram,
        (d, SOCK_RAW) if d == u64::from(AF_UNIX) => SocketKind::UnixRaw,
        (d, SOCK_SEQPACKET) if d == u64::from(AF_UNIX) => SocketKind::UnixSeqpacket,
        (d, _) if d == u64::from(AF_UNIX) || d == u64::from(AF_INET) => {
            return Err(SyscallError::InvalidArgument)
        }
        _ => return Err(SyscallError::NotSupported),
    };
    let nonblock = kind & SOCK_NONBLOCK != 0;
    let cloexec = kind & SOCK_CLOEXEC != 0;
    let fd = open_placeholder()?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    task.process
        .linux_sockets
        .lock()
        .insert(fd, LinuxSocket::new(sock_kind, nonblock, cloexec));
    Ok(fd as u64)
}

static NEXT_EPHEMERAL_PORT: AtomicU32 = AtomicU32::new(40_000);

fn alloc_ephemeral_port() -> u16 {
    let port = NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed);
    if !(40_000..=60_999).contains(&port) {
        NEXT_EPHEMERAL_PORT.store(40_001, Ordering::Relaxed);
        40_000
    } else {
        port as u16
    }
}

/// Reads and parses `/net/tcp/connections`. Returns `None` when the info file
/// is unavailable (callers fall back to assuming success).
fn tcp_connections() -> Option<alloc::vec::Vec<TcpConnectionInfo>> {
    let fd = open_net("/net/tcp/connections", OpenFlags::READ).ok()?;
    let data = vfs::read_all(fd).ok();
    let _ = vfs::close(fd);
    let data = data?;
    if data.len() > 64 * 1024 {
        return None;
    }
    let text = core::str::from_utf8(&data).ok()?;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(info) = parse_tcp_connection_line(line) {
            out.try_reserve(1).ok()?;
            out.push(info);
        }
    }
    Some(out)
}

fn lookup_tcp_connection(
    mut pred: impl FnMut(&TcpConnectionInfo) -> bool,
) -> Option<TcpConnectionInfo> {
    let list = tcp_connections()?;
    list.into_iter().find(|info| pred(info))
}

/// Waits (best-effort) for the TCP connection bound to `local_port` to reach
/// ESTABLISHED. Falls back to success when `/net/tcp/connections` is not
/// exposed by the running network silo.
fn await_tcp_connect(local_port: u16, remote_addr: [u8; 4], remote_port: u16) -> bool {
    let deadline = super::time::current_time_ns().saturating_add(5_000_000_000);
    loop {
        let Some(list) = tcp_connections() else {
            return true;
        };
        if let Some(info) = list
            .iter()
            .find(|info| info.local_port == local_port && info.remote_port == remote_port)
        {
            if info.remote_addr == remote_addr || info.remote_addr == [0; 4] {
                match info.state {
                    TcpConnState::Established => return true,
                    TcpConnState::Closed => return false,
                    _ => {}
                }
            }
        }
        if super::time::current_time_ns() >= deadline {
            return true;
        }
        crate::process::yield_task();
    }
}

fn current_credentials() -> ScmCredentials {
    let Some(task) = current_task_clone() else {
        return ScmCredentials {
            pid: 0,
            uid: 0,
            gid: 0,
        };
    };
    let pid = crate::silo::local_pid_for_current_tgid().unwrap_or(task.tgid) as i32;
    ScmCredentials {
        pid,
        uid: task.uid.load(Ordering::Relaxed),
        gid: task.gid.load(Ordering::Relaxed),
    }
}

fn current_security_context() -> String {
    crate::silo::security_context_for_current_task()
}

fn unix_packet_target(
    slot: &LinuxSocket,
    dest_path: Option<&str>,
) -> Result<Arc<UnixPacketQueue>, SyscallError> {
    let key = crate::silo::current_ipc_namespace_key();
    if let Some(path) = dest_path {
        if !matches!(slot.kind, SocketKind::UnixDatagram | SocketKind::UnixRaw) {
            return Err(SyscallError::NotSupported);
        }
        return unix_dgram_lookup_path(key, path)
            .map(|endpoint| endpoint.queue.clone())
            .ok_or(SyscallError::NotFound);
    }
    if let Some(queue) = slot.unix_packet_write.as_ref() {
        return Ok(queue.clone());
    }
    if let Some(path) = slot.unix_peer_path.as_deref() {
        if matches!(slot.kind, SocketKind::UnixDatagram | SocketKind::UnixRaw) {
            return unix_dgram_lookup_path(key, path)
                .map(|endpoint| endpoint.queue.clone())
                .ok_or(SyscallError::ConnectionRefused);
        }
    }
    Err(SyscallError::NotConnected)
}

fn send_unix_packet_to(
    slot: &LinuxSocket,
    dest_path: Option<&str>,
    data: Vec<u8>,
    rights: Vec<UnixFd>,
    explicit_creds: Option<ScmCredentials>,
    explicit_security: Option<String>,
) -> Result<u64, SyscallError> {
    let queue = unix_packet_target(slot, dest_path)?;
    let creds = explicit_creds.or_else(|| {
        if queue.passcred() {
            Some(current_credentials())
        } else {
            None
        }
    });
    let security = explicit_security.or_else(|| {
        if queue.passsec() {
            Some(current_security_context())
        } else {
            None
        }
    });
    let len = data.len() as u64;
    let packet = UnixPacket {
        data,
        rights,
        creds,
        security,
        source: slot.unix_path.clone(),
    };
    if !queue.push(packet) {
        return Err(SyscallError::Again);
    }
    Ok(len)
}

fn read_user_buffer(buf_ptr: u64, len: u64) -> Result<Vec<u8>, SyscallError> {
    let cap = core::cmp::min(len as usize, MAX_SOCKET_MSG);
    if cap == 0 {
        return Ok(Vec::new());
    }
    Ok(UserSliceRead::new(buf_ptr, cap)?.read_to_vec()?)
}

fn recv_unix_packet_simple(
    slot: &LinuxSocket,
    buf_ptr: u64,
    len: u64,
) -> Result<(u64, Option<RecvSource>), SyscallError> {
    let queue = slot
        .unix_packet_read
        .as_ref()
        .ok_or(SyscallError::NotConnected)?;
    let cap = core::cmp::min(len as usize, MAX_SOCKET_MSG);
    loop {
        if let Some(packet) = queue.pop() {
            let n = core::cmp::min(packet.data.len(), cap);
            if n != 0 {
                UserSliceWrite::new(buf_ptr, n)?.copy_from(&packet.data[..n]);
            }
            let source = RecvSource {
                addr: [0; 4],
                port: 0,
                unix_path: Some(packet.source.unwrap_or_default()),
            };
            return Ok((n as u64, Some(source)));
        }
        if queue.is_eof() {
            return Ok((0, None));
        }
        if slot.nonblock {
            return Err(SyscallError::Again);
        }
        crate::process::yield_task();
    }
}

fn recv_unix_chunk(
    slot: &LinuxSocket,
    cap: usize,
    force_nonblock: bool,
) -> Result<Vec<u8>, SyscallError> {
    let reader = slot.unix_read.as_ref().ok_or(SyscallError::NotConnected)?;
    if cap == 0 {
        return Ok(Vec::new());
    }
    let mut tmp = alloc::vec![0u8; cap];
    loop {
        let n = reader.pop(&mut tmp);
        if n != 0 {
            tmp.truncate(n);
            return Ok(tmp);
        }
        if reader.is_eof() {
            return Ok(Vec::new());
        }
        if slot.nonblock || force_nonblock {
            return Err(SyscallError::Again);
        }
        if crate::process::has_pending_signals() {
            return Err(SyscallError::Interrupted);
        }
        crate::process::yield_task();
    }
}

fn wait_unix_packet(queue: &UnixPacketQueue, nonblock: bool) -> Result<UnixPacket, SyscallError> {
    loop {
        if let Some(packet) = queue.pop() {
            return Ok(packet);
        }
        if queue.is_eof() {
            return Ok(UnixPacket {
                data: Vec::new(),
                rights: Vec::new(),
                creds: None,
                security: None,
                source: None,
            });
        }
        if nonblock {
            return Err(SyscallError::Again);
        }
        if crate::process::has_pending_signals() {
            return Err(SyscallError::Interrupted);
        }
        crate::process::yield_task();
    }
}

pub fn sys_bind(fd: u64, addr_ptr: u64, addrlen: u32) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if matches!(
        slot.kind,
        SocketKind::UnixStream | SocketKind::UnixSeqpacket
    ) {
        if slot.state != SocketState::Unbound {
            return Err(SyscallError::InvalidArgument);
        }
        let path = read_sockaddr_un(addr_ptr, addrlen)?;
        let listener = UnixListener::new(
            path.clone(),
            current_credentials(),
            current_security_context(),
        );
        unix_bind_path(
            crate::silo::current_ipc_namespace_key(),
            &path,
            listener.clone(),
        )?;
        update(fd as u32, |slot| {
            slot.unix_listener = Some(listener);
            slot.unix_path = Some(path);
            slot.state = SocketState::Bound;
            Ok(())
        })?;
        return Ok(0);
    }
    if matches!(slot.kind, SocketKind::UnixDatagram | SocketKind::UnixRaw) {
        if slot.state != SocketState::Unbound {
            return Err(SyscallError::InvalidArgument);
        }
        let path = read_sockaddr_un(addr_ptr, addrlen)?;
        let endpoint = UnixDatagramEndpoint::new(
            path.clone(),
            current_credentials(),
            current_security_context(),
        );
        if slot.passcred {
            endpoint.queue.set_passcred(true);
        }
        if slot.passsec {
            endpoint.queue.set_passsec(true);
        }
        unix_dgram_bind_path(
            crate::silo::current_ipc_namespace_key(),
            &path,
            endpoint.clone(),
        )?;
        let queue = endpoint.queue.clone();
        update(fd as u32, |slot| {
            slot.unix_packet_read = Some(queue);
            slot.unix_dgram = Some(endpoint);
            slot.unix_path = Some(path);
            slot.state = SocketState::Bound;
            Ok(())
        })?;
        return Ok(0);
    }
    let (port, _addr) = read_sockaddr_in(addr_ptr, addrlen)?;
    if port == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    match slot.kind {
        SocketKind::Stream => {
            if slot.state != SocketState::Unbound {
                return Err(SyscallError::InvalidArgument);
            }
            update(fd as u32, |slot| {
                slot.local_port = port;
                slot.state = SocketState::Bound;
                Ok(())
            })?;
            Ok(0)
        }
        SocketKind::Datagram => {
            if slot.real_fd.is_some() {
                return Err(SyscallError::InvalidArgument);
            }
            let path = LinuxNetPath::udp_bind(port).ok_or(SyscallError::InvalidArgument)?;
            let real = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
            update(fd as u32, |slot| {
                slot.local_port = port;
                slot.real_fd = Some(real);
                slot.state = SocketState::Bound;
                Ok(())
            })?;
            Ok(0)
        }
        SocketKind::UnixStream
        | SocketKind::UnixDatagram
        | SocketKind::UnixSeqpacket
        | SocketKind::UnixRaw => unreachable!(),
    }
}

pub fn sys_connect(fd: u64, addr_ptr: u64, addrlen: u32) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if slot.kind == SocketKind::UnixStream {
        if slot.state == SocketState::Connected {
            return Err(SyscallError::AlreadyExists);
        }
        let path = read_sockaddr_un(addr_ptr, addrlen)?;
        let listener = unix_lookup_path(crate::silo::current_ipc_namespace_key(), &path)
            .ok_or(SyscallError::ConnectionRefused)?;
        if !listener.is_listening() {
            return Err(SyscallError::ConnectionRefused);
        }
        let client_to_server = UnixStreamInner::new();
        let server_to_client = UnixStreamInner::new();
        if slot.passcred {
            server_to_client.set_passcred(true);
        }
        if slot.passsec {
            server_to_client.set_passsec(true);
        }
        listener.push(
            (client_to_server.clone(), server_to_client.clone()),
            current_credentials(),
            current_security_context(),
        );
        let peer_creds = listener.owner_creds;
        let peer_security = listener.owner_security.clone();
        update(fd as u32, |slot| {
            slot.unix_read = Some(server_to_client);
            slot.unix_write = Some(client_to_server);
            slot.unix_peer_path = Some(path);
            slot.unix_peer_creds = Some(peer_creds);
            slot.unix_peer_security = Some(peer_security);
            slot.state = SocketState::Connected;
            Ok(())
        })?;
        return Ok(0);
    }
    if slot.kind == SocketKind::UnixSeqpacket {
        if slot.state == SocketState::Connected {
            return Err(SyscallError::AlreadyExists);
        }
        let path = read_sockaddr_un(addr_ptr, addrlen)?;
        let listener = unix_lookup_path(crate::silo::current_ipc_namespace_key(), &path)
            .ok_or(SyscallError::ConnectionRefused)?;
        if !listener.is_listening() {
            return Err(SyscallError::ConnectionRefused);
        }
        let client_to_server = UnixPacketQueue::new();
        let server_to_client = UnixPacketQueue::new();
        if slot.passcred {
            server_to_client.set_passcred(true);
        }
        if slot.passsec {
            server_to_client.set_passsec(true);
        }
        listener.push_packet(
            (client_to_server.clone(), server_to_client.clone()),
            current_credentials(),
            current_security_context(),
        );
        let peer_creds = listener.owner_creds;
        let peer_security = listener.owner_security.clone();
        update(fd as u32, |slot| {
            slot.unix_packet_read = Some(server_to_client);
            slot.unix_packet_write = Some(client_to_server);
            slot.unix_peer_path = Some(path);
            slot.unix_peer_creds = Some(peer_creds);
            slot.unix_peer_security = Some(peer_security);
            slot.state = SocketState::Connected;
            Ok(())
        })?;
        return Ok(0);
    }
    if matches!(slot.kind, SocketKind::UnixDatagram | SocketKind::UnixRaw) {
        if slot.state == SocketState::Connected {
            return Err(SyscallError::AlreadyExists);
        }
        let path = read_sockaddr_un(addr_ptr, addrlen)?;
        let key = crate::silo::current_ipc_namespace_key();
        let endpoint = unix_dgram_lookup_path(key, &path).ok_or(SyscallError::ConnectionRefused)?;
        let peer_creds = endpoint.owner_creds;
        let peer_security = endpoint.owner_security.clone();
        update(fd as u32, |slot| {
            slot.unix_peer_path = Some(path);
            slot.unix_peer_creds = Some(peer_creds);
            slot.unix_peer_security = Some(peer_security);
            slot.state = SocketState::Connected;
            Ok(())
        })?;
        return Ok(0);
    }
    let (port, addr) = read_sockaddr_in(addr_ptr, addrlen)?;
    if port == 0 || !sockaddr_matches(addr, port) {
        return Err(SyscallError::InvalidArgument);
    }
    if slot.state == SocketState::Connected {
        return Err(SyscallError::AlreadyExists);
    }
    match slot.kind {
        SocketKind::Stream => {
            let local_port = if slot.local_port != 0 {
                slot.local_port
            } else {
                alloc_ephemeral_port()
            };
            let path = LinuxNetPath::tcp_connect(addr, port, local_port)
                .ok_or(SyscallError::InvalidArgument)?;
            let real = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
            if !await_tcp_connect(local_port, addr, port) {
                let _ = vfs::close(real);
                return Err(SyscallError::ConnectionRefused);
            }
            update(fd as u32, |slot| {
                slot.real_fd = Some(real);
                slot.local_port = local_port;
                slot.state = SocketState::Connected;
                slot.peer_addr = addr;
                slot.peer_port = port;
                Ok(())
            })?;
            Ok(0)
        }
        SocketKind::Datagram => {
            let path =
                LinuxNetPath::udp_connect(addr, port).ok_or(SyscallError::InvalidArgument)?;
            let real = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
            update(fd as u32, |slot| {
                slot.real_fd = Some(real);
                slot.state = SocketState::Connected;
                slot.peer_addr = addr;
                slot.peer_port = port;
                Ok(())
            })?;
            Ok(0)
        }
        SocketKind::UnixStream
        | SocketKind::UnixDatagram
        | SocketKind::UnixSeqpacket
        | SocketKind::UnixRaw => unreachable!(),
    }
}

pub fn sys_listen(fd: u64, _backlog: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if matches!(
        slot.kind,
        SocketKind::UnixStream | SocketKind::UnixSeqpacket
    ) {
        let listener = slot
            .unix_listener
            .clone()
            .ok_or(SyscallError::InvalidArgument)?;
        if slot.state != SocketState::Bound {
            return Err(SyscallError::InvalidArgument);
        }
        listener.set_listening();
        update(fd as u32, |slot| {
            slot.state = SocketState::Listening;
            Ok(())
        })?;
        return Ok(0);
    }
    if matches!(slot.kind, SocketKind::UnixDatagram | SocketKind::UnixRaw) {
        return Err(SyscallError::NotSupported);
    }
    if slot.kind != SocketKind::Stream || slot.state != SocketState::Bound || slot.local_port == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let path = LinuxNetPath::tcp_accept(slot.local_port).ok_or(SyscallError::InvalidArgument)?;
    let real = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
    update(fd as u32, |slot| {
        slot.real_fd = Some(real);
        slot.state = SocketState::Listening;
        Ok(())
    })?;
    Ok(0)
}

pub fn sys_accept(
    fd: u64,
    addr_ptr: u64,
    addrlen_ptr: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if matches!(
        slot.kind,
        SocketKind::UnixStream | SocketKind::UnixSeqpacket
    ) {
        if slot.state != SocketState::Listening {
            return Err(SyscallError::InvalidArgument);
        }
        let listener = slot
            .unix_listener
            .clone()
            .ok_or(SyscallError::InvalidArgument)?;
        let nonblock = slot.nonblock || (flags & SOCK_NONBLOCK != 0);
        let cloexec = slot.cloexec || (flags & SOCK_CLOEXEC != 0);
        if slot.kind == SocketKind::UnixSeqpacket {
            let (read_queue, write_queue, peer_creds, peer_security) = loop {
                if let Some(pair) = listener.pop_packet() {
                    break pair;
                }
                if nonblock {
                    return Err(SyscallError::Again);
                }
                if crate::process::has_pending_signals() {
                    return Err(SyscallError::Interrupted);
                }
                crate::process::yield_task();
            };
            let placeholder = open_placeholder()?;
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            if slot.passcred {
                read_queue.set_passcred(true);
            }
            if slot.passsec {
                read_queue.set_passsec(true);
            }
            let mut new_slot = LinuxSocket::new(SocketKind::UnixSeqpacket, nonblock, cloexec);
            new_slot.state = SocketState::Connected;
            new_slot.passcred = slot.passcred;
            new_slot.passsec = slot.passsec;
            new_slot.unix_packet_read = Some(read_queue);
            new_slot.unix_packet_write = Some(write_queue);
            new_slot.unix_peer_path = Some(listener.path.clone());
            new_slot.unix_peer_creds = Some(peer_creds);
            new_slot.unix_peer_security = Some(peer_security);
            task.process
                .linux_sockets
                .lock()
                .insert(placeholder, new_slot);
            if addr_ptr != 0 {
                write_sockaddr_un(addr_ptr, addrlen_ptr, &listener.path)?;
            }
            return Ok(placeholder as u64);
        }
        let (read_stream, write_stream, peer_creds, peer_security) = loop {
            if let Some(pair) = listener.pop() {
                break pair;
            }
            if nonblock {
                return Err(SyscallError::Again);
            }
            if crate::process::has_pending_signals() {
                return Err(SyscallError::Interrupted);
            }
            crate::process::yield_task();
        };
        let placeholder = open_placeholder()?;
        let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
        if slot.passcred {
            read_stream.set_passcred(true);
        }
        if slot.passsec {
            read_stream.set_passsec(true);
        }
        let mut new_slot = LinuxSocket::new(SocketKind::UnixStream, nonblock, cloexec);
        new_slot.state = SocketState::Connected;
        new_slot.passcred = slot.passcred;
        new_slot.passsec = slot.passsec;
        new_slot.unix_peer_security = Some(peer_security);
        new_slot.unix_peer_creds = Some(peer_creds);
        new_slot.unix_read = Some(read_stream);
        new_slot.unix_write = Some(write_stream);
        new_slot.unix_peer_path = Some(listener.path.clone());
        task.process
            .linux_sockets
            .lock()
            .insert(placeholder, new_slot);
        if addr_ptr != 0 {
            write_sockaddr_un(addr_ptr, addrlen_ptr, &listener.path)?;
        }
        return Ok(placeholder as u64);
    }
    if slot.kind != SocketKind::Stream || slot.state != SocketState::Listening {
        return Err(SyscallError::InvalidArgument);
    }
    let acceptor = slot.real_fd.ok_or(SyscallError::InvalidArgument)?;
    let nonblock = slot.nonblock || (flags & SOCK_NONBLOCK != 0);
    let cloexec = slot.cloexec || (flags & SOCK_CLOEXEC != 0);

    let mut fid_bytes = [0u8; 8];
    let fid = loop {
        match vfs::read(acceptor, &mut fid_bytes) {
            Ok(8) => break u64::from_le_bytes(fid_bytes),
            Ok(_) => return Err(SyscallError::InvalidArgument),
            Err(SyscallError::Again) => {
                if nonblock {
                    return Err(SyscallError::Again);
                }
                crate::process::yield_task();
            }
            Err(err) => return Err(err),
        }
    };

    let info = lookup_tcp_connection(|info| info.fid == fid);
    let adopt_path = LinuxNetPath::tcp_adopt(fid).ok_or(SyscallError::InvalidArgument)?;
    let connection = open_net(adopt_path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
    let placeholder = match open_placeholder() {
        Ok(fd) => fd,
        Err(err) => {
            let _ = vfs::close(connection);
            return Err(err);
        }
    };
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut new_slot = LinuxSocket::new(SocketKind::Stream, nonblock, cloexec);
    new_slot.state = SocketState::Connected;
    new_slot.real_fd = Some(connection);
    new_slot.local_port = info
        .map(|info| info.local_port)
        .filter(|port| *port != 0)
        .unwrap_or(slot.local_port);
    if let Some(info) = info {
        new_slot.peer_addr = info.remote_addr;
        new_slot.peer_port = info.remote_port;
    }
    let (peer_addr, peer_port) = info
        .map(|info| (info.remote_addr, info.remote_port))
        .unwrap_or(([0, 0, 0, 0], 0));
    task.process
        .linux_sockets
        .lock()
        .insert(placeholder, new_slot);

    write_sockaddr_in(addr_ptr, addrlen_ptr, peer_addr, peer_port)?;
    Ok(placeholder as u64)
}

// ── Socket-aware read / write ────────────────────────────────────────────────

#[derive(Clone, Debug)]
struct RecvSource {
    addr: [u8; 4],
    port: u16,
    unix_path: Option<String>,
}

fn recv_unix(
    slot: &LinuxSocket,
    buf_ptr: u64,
    len: u64,
) -> Result<(u64, Option<RecvSource>), SyscallError> {
    let reader = slot.unix_read.as_ref().ok_or(SyscallError::NotConnected)?;
    let cap = core::cmp::min(len as usize, MAX_SOCKET_MSG);
    if cap == 0 {
        return Ok((0, None));
    }
    let mut tmp = alloc::vec![0u8; cap];
    loop {
        let n = reader.pop(&mut tmp);
        if n != 0 {
            UserSliceWrite::new(buf_ptr, n)?.copy_from(&tmp[..n]);
            return Ok((n as u64, None));
        }
        if reader.is_eof() {
            return Ok((0, None));
        }
        if slot.nonblock {
            return Err(SyscallError::Again);
        }
        crate::process::yield_task();
    }
}

fn recv_socket(fd: u32, buf_ptr: u64, len: u64) -> Result<(u64, Option<RecvSource>), SyscallError> {
    let slot = snapshot(fd).ok_or(SyscallError::NotASocket)?;
    if len == 0 {
        return Ok((0, None));
    }
    match slot.kind {
        SocketKind::UnixStream => recv_unix(&slot, buf_ptr, len),
        SocketKind::UnixDatagram | SocketKind::UnixSeqpacket | SocketKind::UnixRaw => {
            recv_unix_packet_simple(&slot, buf_ptr, len)
        }
        SocketKind::Stream => {
            let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
            if slot.state != SocketState::Connected {
                return Err(SyscallError::NotConnected);
            }
            let n = vfs::sys_read(real, buf_ptr, len)?;
            let source = if slot.peer_port != 0 {
                Some(RecvSource {
                    addr: slot.peer_addr,
                    port: slot.peer_port,
                    unix_path: None,
                })
            } else {
                None
            };
            Ok((n, source))
        }
        SocketKind::Datagram => {
            let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
            let cap = core::cmp::min(len as usize, MAX_DATAGRAM);
            if slot.state == SocketState::Bound {
                // `/net/udp/bind` reads return a 19-byte header + payload.
                let mut kbuf = alloc::vec![0u8; UDP_HEADER_LEN + cap];
                let n = vfs::read(real, &mut kbuf)?;
                if n < UDP_HEADER_LEN {
                    return Err(SyscallError::InvalidArgument);
                }
                let mut addr = [0u8; 4];
                addr.copy_from_slice(&kbuf[1..5]);
                let port = u16::from_be_bytes([kbuf[17], kbuf[18]]);
                let payload_len = core::cmp::min(n - UDP_HEADER_LEN, cap);
                if payload_len != 0 {
                    UserSliceWrite::new(buf_ptr, payload_len)?
                        .copy_from(&kbuf[UDP_HEADER_LEN..UDP_HEADER_LEN + payload_len]);
                }
                Ok((
                    payload_len as u64,
                    Some(RecvSource {
                        addr,
                        port,
                        unix_path: None,
                    }),
                ))
            } else {
                let mut kbuf = alloc::vec![0u8; cap];
                let n = vfs::read(real, &mut kbuf)?;
                if n != 0 {
                    UserSliceWrite::new(buf_ptr, n)?.copy_from(&kbuf[..n]);
                }
                let source = if slot.peer_port != 0 {
                    Some(RecvSource {
                        addr: slot.peer_addr,
                        port: slot.peer_port,
                        unix_path: None,
                    })
                } else {
                    None
                };
                Ok((n as u64, source))
            }
        }
    }
}

/// Socket branch for Linux `read(2)`. `None` means "not a socket fd".
pub fn read_if_socket(fd: u32, buf_ptr: u64, len: u64) -> Option<Result<u64, SyscallError>> {
    snapshot(fd)?;
    Some(recv_socket(fd, buf_ptr, len).map(|(n, _)| n))
}

fn send_stream_or_connected(
    fd: u32,
    buf_ptr: u64,
    len: u64,
) -> Result<(u64, LinuxSocket), SyscallError> {
    let slot = snapshot(fd).ok_or(SyscallError::NotASocket)?;
    match slot.kind {
        SocketKind::UnixStream => {
            let writer = slot.unix_write.as_ref().ok_or(SyscallError::NotConnected)?;
            let cap = core::cmp::min(len as usize, MAX_SOCKET_MSG);
            if cap == 0 {
                return Ok((0, slot));
            }
            let data = UserSliceRead::new(buf_ptr, cap)?.read_to_vec()?;
            let pushed = writer.push(&data, MAX_SOCKET_MSG);
            if pushed == 0 && !data.is_empty() {
                return Err(SyscallError::Again);
            }
            if pushed != 0 {
                let creds = if writer.passcred() {
                    Some(current_credentials())
                } else {
                    None
                };
                let security = if writer.passsec() {
                    Some(current_security_context())
                } else {
                    None
                };
                writer.push_ancillary(UnixAncillary {
                    rights: Vec::new(),
                    creds,
                    security,
                });
            }
            return Ok((pushed as u64, slot));
        }
        SocketKind::UnixSeqpacket => {
            let queue = slot
                .unix_packet_write
                .as_ref()
                .ok_or(SyscallError::NotConnected)?
                .clone();
            let data = read_user_buffer(buf_ptr, len)?;
            let sent = data.len() as u64;
            let creds = if queue.passcred() {
                Some(current_credentials())
            } else {
                None
            };
            let security = if queue.passsec() {
                Some(current_security_context())
            } else {
                None
            };
            let packet = UnixPacket {
                data,
                rights: Vec::new(),
                creds,
                security,
                source: slot.unix_path.clone(),
            };
            if !queue.push(packet) {
                return Err(SyscallError::Again);
            }
            return Ok((sent, slot));
        }
        SocketKind::UnixDatagram | SocketKind::UnixRaw => {
            if slot.unix_packet_write.is_none() && slot.unix_peer_path.is_none() {
                return Err(SyscallError::NotConnected);
            }
            let data = read_user_buffer(buf_ptr, len)?;
            let sent = data.len() as u64;
            send_unix_packet_to(&slot, None, data, Vec::new(), None, None)?;
            return Ok((sent, slot));
        }
        _ => {}
    }
    let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
    if slot.state != SocketState::Connected
        && !(slot.kind == SocketKind::Datagram && slot.state == SocketState::Bound)
    {
        return Err(SyscallError::NotConnected);
    }
    let n = vfs::sys_write(real, buf_ptr, len)?;
    Ok((n, slot))
}

/// Socket branch for Linux `write(2)`. `None` means "not a socket fd".
pub fn write_if_socket(fd: u32, buf_ptr: u64, len: u64) -> Option<Result<u64, SyscallError>> {
    snapshot(fd)?;
    Some(send_stream_or_connected(fd, buf_ptr, len).map(|(n, _)| n))
}

pub fn sys_sendto(
    fd: u64,
    buf_ptr: u64,
    len: u64,
    _flags: u64,
    dest_ptr: u64,
    addrlen: u32,
) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    match slot.kind {
        SocketKind::UnixDatagram | SocketKind::UnixRaw => {
            let dest = if dest_ptr != 0 && addrlen >= 2 {
                Some(read_sockaddr_un(dest_ptr, addrlen)?)
            } else {
                None
            };
            let data = read_user_buffer(buf_ptr, len)?;
            send_unix_packet_to(&slot, dest.as_deref(), data, Vec::new(), None, None)
        }
        SocketKind::UnixSeqpacket => {
            if dest_ptr != 0 && addrlen != 0 {
                return Err(SyscallError::NotSupported);
            }
            let data = read_user_buffer(buf_ptr, len)?;
            send_unix_packet_to(&slot, None, data, Vec::new(), None, None)
        }
        SocketKind::UnixStream => {
            if dest_ptr != 0 && addrlen != 0 {
                return Err(SyscallError::NotSupported);
            }
            let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
            Ok(n)
        }
        SocketKind::Datagram => {
            if dest_ptr != 0 && addrlen != 0 {
                let (port, addr) = read_sockaddr_in(dest_ptr, addrlen)?;
                if port == 0 || !sockaddr_matches(addr, port) {
                    return Err(SyscallError::InvalidArgument);
                }
                if slot.state == SocketState::Connected
                    && slot.peer_port == port
                    && slot.peer_addr == addr
                    && slot.real_fd.is_some()
                {
                    let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
                    return Ok(n);
                }
                let cap = core::cmp::min(len as usize, MAX_DATAGRAM);
                let data = if cap == 0 {
                    Vec::new()
                } else {
                    UserSliceRead::new(buf_ptr, cap)?.read_to_vec()?
                };
                let path =
                    LinuxNetPath::udp_send(addr, port).ok_or(SyscallError::InvalidArgument)?;
                let send_fd = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
                let written = vfs::write(send_fd, &data);
                let _ = vfs::close(send_fd);
                return written.map(|n| n as u64);
            }
            let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
            Ok(n)
        }
        SocketKind::Stream => {
            let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
            Ok(n)
        }
    }
}

pub fn sys_recvfrom(
    fd: u64,
    buf_ptr: u64,
    len: u64,
    _flags: u64,
    src_ptr: u64,
    addrlen_ptr: u64,
) -> Result<u64, SyscallError> {
    let (n, source) = recv_socket(fd as u32, buf_ptr, len)?;
    let kind = snapshot(fd as u32).map(|slot| slot.kind);
    let is_unix = matches!(
        kind,
        Some(
            SocketKind::UnixStream
                | SocketKind::UnixDatagram
                | SocketKind::UnixSeqpacket
                | SocketKind::UnixRaw
        )
    );
    let is_raw = kind == Some(SocketKind::UnixRaw);
    if is_raw {
        if addrlen_ptr != 0 {
            let len = 0u32;
            UserSliceWrite::new(addrlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
        }
    } else if src_ptr != 0 {
        if is_unix {
            let path = source
                .as_ref()
                .and_then(|s| s.unix_path.as_deref())
                .unwrap_or("");
            write_sockaddr_un(src_ptr, addrlen_ptr, path)?;
        } else {
            let (addr, port) = source
                .as_ref()
                .map(|s| (s.addr, s.port))
                .unwrap_or(([0, 0, 0, 0], 0));
            write_sockaddr_in(src_ptr, addrlen_ptr, addr, port)?;
        }
    } else if addrlen_ptr != 0 {
        let len = if is_unix { 2u32 } else { 16u32 };
        UserSliceWrite::new(addrlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
    }
    Ok(n)
}

// ── Socket-aware close / dup / fcntl / poll ──────────────────────────────────

/// Closes a socket fd (slot + backing handles + placeholder). `None` if the
/// fd is not a socket.
pub fn close_if_socket(fd: u32) -> Option<Result<u64, SyscallError>> {
    let task = current_task_clone()?;
    let (matched, real, unix_write, unix_packet_write, unix_listener, unix_dgram, unix_path) = {
        let mut table = task.process.linux_sockets.lock();
        if let Some(slot) = table.remove(fd) {
            (
                true,
                slot.real_fd,
                slot.unix_write,
                slot.unix_packet_write,
                slot.unix_listener,
                slot.unix_dgram,
                slot.unix_path,
            )
        } else if table.epoll_remove(fd).is_some() {
            (true, None, None, None, None, None, None)
        } else {
            (false, None, None, None, None, None, None)
        }
    };
    if !matched {
        return None;
    }
    let key = crate::silo::current_ipc_namespace_key();
    if let (Some(listener), Some(path)) = (unix_listener, unix_path.as_deref()) {
        unix_unbind_path(key, path, &listener);
    }
    if let (Some(endpoint), Some(path)) = (unix_dgram, unix_path.as_deref()) {
        unix_dgram_unbind_path(key, path, &endpoint);
        endpoint.queue.close();
    }
    if let Some(writer) = unix_write {
        writer.close();
    }
    if let Some(writer) = unix_packet_write {
        writer.close();
    }
    if let Some(real) = real {
        let _ = vfs::close(real);
    }
    let result = vfs::close(fd);
    Some(result.map(|_| 0))
}

/// Duplicates a socket fd (`dup`/`dup2`/`dup3`). `None` if not a socket.
/// Duplicate a Linux socket fd into another process's fd table.
///
/// Returns `Ok(None)` when `src_fd` is not a Linux socket in `caller` (the
/// caller then falls back to a regular VFS fd duplication). Returns
/// `Ok(Some(remote_fd))` after installing the placeholder fd, a duplicated
/// backend fd (if any) and the socket slot into `target_process`.
pub fn duplicate_socket_to_process(
    caller: &Arc<crate::process::Task>,
    target_process: &Arc<crate::process::process::Process>,
    src_fd: u32,
    dest: Option<u32>,
    cloexec: bool,
) -> Result<Option<u32>, SyscallError> {
    let slot = {
        let table = caller.process.linux_sockets.lock();
        table.get(src_fd).cloned()
    };
    let Some(mut new_slot) = slot else {
        return Ok(None);
    };
    let placeholder = { caller.process.fd_table.lock().get(src_fd)? };
    if let Some(fd) = dest {
        if fd as usize >= crate::vfs::fd::MAX_FDS {
            return Err(SyscallError::InvalidArgument);
        }
        if let Some(old) = target_process.linux_sockets.lock().remove(fd) {
            if let Some(real) = old.real_fd {
                let _ = target_process.fd_table.lock().remove(real);
            }
        }
    }
    let new_placeholder = {
        let mut table = target_process.fd_table.lock();
        if let Some(fd) = dest {
            let replaced = table.try_insert_at_with_flags(fd, placeholder, cloexec)?;
            drop(table);
            drop(replaced);
            fd
        } else {
            let fd = table.try_insert_with_flags(placeholder, cloexec)?;
            drop(table);
            fd
        }
    };
    if let Some(real) = new_slot.real_fd {
        let real_file = match caller.process.fd_table.lock().get(real) {
            Ok(file) => file,
            Err(err) => {
                let _ = target_process.fd_table.lock().remove(new_placeholder);
                return Err(err);
            }
        };
        match target_process
            .fd_table
            .lock()
            .try_insert_with_flags(real_file, cloexec)
        {
            Ok(dup) => new_slot.real_fd = Some(dup),
            Err(err) => {
                let _ = target_process.fd_table.lock().remove(new_placeholder);
                return Err(err);
            }
        }
    }
    target_process
        .linux_sockets
        .lock()
        .insert(new_placeholder, new_slot);
    Ok(Some(new_placeholder))
}

pub fn dup_if_socket(old_fd: u64, new_fd: Option<u64>) -> Option<Result<u64, SyscallError>> {
    let task = current_task_clone()?;
    let slot = {
        let table = task.process.linux_sockets.lock();
        table.get(old_fd as u32).cloned()?
    };
    Some((|| {
        let new = match new_fd {
            None => vfs::dup(old_fd as u32)?,
            Some(n) if n == old_fd => return Ok(old_fd),
            Some(n) => {
                let n = u32::try_from(n).map_err(|_| SyscallError::InvalidArgument)?;
                if let Some(previous) = task.process.linux_sockets.lock().remove(n) {
                    if let Some(real) = previous.real_fd {
                        let _ = vfs::close(real);
                    }
                }
                vfs::sys_dup2(old_fd as u32, n)? as u32
            }
        };
        let mut new_slot = slot.clone();
        if let Some(real) = slot.real_fd {
            match vfs::dup(real) {
                Ok(dup) => new_slot.real_fd = Some(dup),
                Err(err) => {
                    let _ = vfs::close(new);
                    return Err(err);
                }
            }
        }
        task.process.linux_sockets.lock().insert(new, new_slot);
        Ok(new as u64)
    })())
}

/// Socket branch for `fcntl(2)`. `None` if the fd is not a socket.
pub fn fcntl_if_socket(fd: u64, cmd: u64, arg: u64) -> Option<Result<u64, SyscallError>> {
    const F_GETFD: u64 = 1;
    const F_SETFD: u64 = 2;
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_DUPFD: u64 = 0;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    const FD_CLOEXEC: u64 = 1;

    let slot = snapshot(fd as u32)?;
    Some(match cmd {
        F_GETFD => Ok(if slot.cloexec { FD_CLOEXEC } else { 0 }),
        F_SETFD => update(fd as u32, |slot| {
            slot.cloexec = (arg & FD_CLOEXEC) != 0;
            Ok(())
        })
        .map(|_| 0),
        F_GETFL => {
            let mut flags = O_RDWR;
            if slot.nonblock {
                flags |= O_NONBLOCK_LINUX;
            }
            Ok(flags)
        }
        F_SETFL => update(fd as u32, |slot| {
            slot.nonblock = (arg & O_NONBLOCK_LINUX) != 0;
            Ok(())
        })
        .map(|_| 0),
        F_DUPFD | F_DUPFD_CLOEXEC => match dup_if_socket(fd, None) {
            Some(Ok(new_fd)) => {
                if cmd == F_DUPFD_CLOEXEC {
                    let _ = update(new_fd as u32, |slot| {
                        slot.cloexec = true;
                        Ok(())
                    });
                }
                Ok(new_fd)
            }
            Some(Err(err)) => Err(err),
            None => Err(SyscallError::NotASocket),
        },
        _ => Ok(0),
    })
}

/// Linux `poll(2)` that also understands socket fds.
/// Readiness mask for one fd, shared by `poll` and io_uring `POLL_ADD`.
pub fn poll_fd_events(fd: u32, events: i16) -> i16 {
    let Some(task) = current_task_clone() else {
        return 0;
    };
    let listener_events = {
        let fds = task.process.seccomp_listener_fds.lock();
        fds.iter()
            .find(|(candidate, _)| *candidate == fd)
            .map(|(_, listener)| {
                let mut r = 0i16;
                if events & POLLIN != 0 && listener.has_pending_notification() {
                    r |= POLLIN;
                }
                r & events
            })
    };
    if let Some(r) = listener_events {
        return r;
    }
    let socket_events = task
        .process
        .linux_sockets
        .lock()
        .get(fd)
        .map(|slot| match slot.kind {
            SocketKind::Stream => {
                let mut r = 0i16;
                if slot.state == SocketState::Listening && events & POLLIN != 0 {
                    r |= POLLIN;
                }
                if slot.state == SocketState::Connected {
                    if events & POLLIN != 0 {
                        r |= POLLIN;
                    }
                    if events & POLLOUT != 0 {
                        r |= POLLOUT;
                    }
                }
                r
            }
            SocketKind::UnixStream => {
                let mut r = 0i16;
                if events & POLLIN != 0 {
                    if slot
                        .unix_listener
                        .as_ref()
                        .map(|l| l.has_pending())
                        .unwrap_or(false)
                    {
                        r |= POLLIN;
                    }
                    if let Some(reader) = slot.unix_read.as_ref() {
                        if reader.buffered() != 0 || reader.is_eof() {
                            r |= POLLIN;
                        }
                    }
                }
                if events & POLLOUT != 0 && slot.unix_write.is_some() {
                    r |= POLLOUT;
                }
                r
            }
            SocketKind::UnixDatagram | SocketKind::UnixRaw => {
                let mut r = 0i16;
                if events & POLLIN != 0 {
                    if let Some(queue) = slot.unix_packet_read.as_ref() {
                        if queue.has_pending() || queue.is_eof() {
                            r |= POLLIN;
                        }
                    }
                }
                if events & POLLOUT != 0
                    && (slot.unix_packet_write.is_some()
                        || slot.unix_peer_path.is_some()
                        || slot.unix_path.is_some())
                {
                    r |= POLLOUT;
                }
                r
            }
            SocketKind::UnixSeqpacket => {
                let mut r = 0i16;
                if events & POLLIN != 0 {
                    if slot
                        .unix_listener
                        .as_ref()
                        .map(|l| l.has_pending_packet())
                        .unwrap_or(false)
                    {
                        r |= POLLIN;
                    }
                    if let Some(queue) = slot.unix_packet_read.as_ref() {
                        if queue.has_pending() || queue.is_eof() {
                            r |= POLLIN;
                        }
                    }
                }
                if events & POLLOUT != 0 && slot.unix_packet_write.is_some() {
                    r |= POLLOUT;
                }
                r
            }
            SocketKind::Datagram => {
                let mut r = 0i16;
                if events & POLLIN != 0 {
                    r |= POLLIN;
                }
                if events & POLLOUT != 0 && slot.real_fd.is_some() {
                    r |= POLLOUT;
                }
                r
            }
        });
    match socket_events {
        Some(r) => r & events,
        None => {
            use strat9_abi::data::{
                WAIT_EVENT_HANGUP, WAIT_EVENT_READABLE, WAIT_EVENT_WRITABLE,
            };
            let table = task.process.fd_table.lock();
            match table.get(fd) {
                Ok(file) => {
                    let wait_mask =
                        WAIT_EVENT_READABLE | WAIT_EVENT_WRITABLE | WAIT_EVENT_HANGUP;
                    match file.poll(wait_mask) {
                        Ok(mask) => {
                            let mut r = 0i16;
                            if mask & (WAIT_EVENT_READABLE as u64) != 0 && events & POLLIN != 0 {
                                r |= POLLIN;
                            }
                            if mask & (WAIT_EVENT_WRITABLE as u64) != 0 && events & POLLOUT != 0 {
                                r |= POLLOUT;
                            }
                            if mask & (WAIT_EVENT_HANGUP as u64) != 0 {
                                r |= POLLHUP;
                            }
                            r
                        }
                        Err(SyscallError::NotImplemented) => {
                            let mut r = 0i16;
                            if events & POLLIN != 0 {
                                r |= POLLIN;
                            }
                            if events & POLLOUT != 0 {
                                r |= POLLOUT;
                            }
                            r
                        }
                        Err(_) => 0,
                    }
                }
                Err(_) => POLLNVAL,
            }
        }
    }
}

fn poll_timeout_deadline(timeout_ms: u64) -> Option<u64> {
    let ms = (timeout_ms as u32) as i32;
    if ms < 0 {
        None
    } else {
        Some(super::time::current_time_ns().saturating_add((ms as u64).saturating_mul(1_000_000)))
    }
}

fn timespec_timeout_deadline(timeout_ptr: u64) -> Result<Option<u64>, SyscallError> {
    if timeout_ptr == 0 {
        return Ok(None);
    }
    let raw = UserSliceRead::new(timeout_ptr, 16)?.read_to_vec()?;
    if raw.len() != 16 {
        return Err(SyscallError::Fault);
    }
    let ns = strat9_abi::linux::parse_timespec_ns(&raw).ok_or(SyscallError::InvalidArgument)?;
    Ok(Some(super::time::current_time_ns().saturating_add(ns)))
}

fn wait_linux_socket_event<T>(
    deadline_ns: Option<u64>,
    mut probe: impl FnMut() -> Result<Option<T>, SyscallError>,
) -> Result<Option<T>, SyscallError> {
    let outcome =
        crate::process::linux_socket::unix_wait_queue().wait_until_deadline(deadline_ns, || {
            match probe() {
                Ok(Some(value)) => Some(Ok(Some(value))),
                Ok(None) => {
                    if crate::process::has_pending_signals() {
                        Some(Err(SyscallError::Interrupted))
                    } else {
                        None
                    }
                }
                Err(err) => Some(Err(err)),
            }
        });
    match outcome {
        Some(Ok(value)) => Ok(value),
        Some(Err(err)) => Err(err),
        None => Ok(None),
    }
}

fn poll_impl(fds_ptr: u64, nfds: u64, deadline: Option<u64>) -> Result<u64, SyscallError> {
    if nfds == 0 {
        return Ok(0);
    }
    if nfds > MAX_POLL_FDS {
        return Err(SyscallError::InvalidArgument);
    }
    let n = nfds as usize;
    let byte_len = n * POLLFD_SIZE;
    let mut buf = UserSliceRead::new(fds_ptr, byte_len)?.read_to_vec()?;
    let result = wait_linux_socket_event(deadline, || -> Result<Option<u64>, SyscallError> {
        let mut ready_count = 0u64;
        for i in 0..n {
            let off = i * POLLFD_SIZE;
            let fd = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let events = i16::from_le_bytes([buf[off + 4], buf[off + 5]]);
            let revents = if fd < 0 {
                0i16
            } else {
                poll_fd_events(fd as u32, events)
            };
            let rev = revents.to_le_bytes();
            buf[off + 6] = rev[0];
            buf[off + 7] = rev[1];
            if revents != 0 {
                ready_count += 1;
            }
        }
        UserSliceWrite::new(fds_ptr, byte_len)?.copy_from(&buf);
        if ready_count != 0 {
            Ok(Some(ready_count))
        } else {
            Ok(None)
        }
    })?;
    Ok(result.unwrap_or(0))
}

pub fn sys_poll(fds_ptr: u64, nfds: u64, timeout_ms: u64) -> Result<u64, SyscallError> {
    poll_impl(fds_ptr, nfds, poll_timeout_deadline(timeout_ms))
}

pub fn sys_ppoll(fds_ptr: u64, nfds: u64, timeout_ptr: u64) -> Result<u64, SyscallError> {
    let deadline = timespec_timeout_deadline(timeout_ptr)?;
    poll_impl(fds_ptr, nfds, deadline)
}

// ── Misc socket calls ────────────────────────────────────────────────────────

pub fn sys_getsockname(fd: u64, addr_ptr: u64, addrlen_ptr: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if matches!(
        slot.kind,
        SocketKind::UnixStream
            | SocketKind::UnixDatagram
            | SocketKind::UnixSeqpacket
            | SocketKind::UnixRaw
    ) {
        let path = slot.unix_path.as_deref().unwrap_or("");
        write_sockaddr_un(addr_ptr, addrlen_ptr, path)?;
        return Ok(0);
    }
    write_sockaddr_in(addr_ptr, addrlen_ptr, [0, 0, 0, 0], slot.local_port)?;
    Ok(0)
}

pub fn sys_getpeername(fd: u64, addr_ptr: u64, addrlen_ptr: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if slot.state != SocketState::Connected {
        return Err(SyscallError::NotConnected);
    }
    if matches!(
        slot.kind,
        SocketKind::UnixStream
            | SocketKind::UnixDatagram
            | SocketKind::UnixSeqpacket
            | SocketKind::UnixRaw
    ) {
        let path = slot.unix_peer_path.as_deref().unwrap_or("");
        write_sockaddr_un(addr_ptr, addrlen_ptr, path)?;
        return Ok(0);
    }
    write_sockaddr_in(addr_ptr, addrlen_ptr, slot.peer_addr, slot.peer_port)?;
    Ok(0)
}

pub fn sys_setsockopt(
    fd: u64,
    level: u64,
    optname: u64,
    optval_ptr: u64,
    optlen: u32,
) -> Result<u64, SyscallError> {
    snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PASSCRED {
        if optval_ptr == 0 || optlen < 4 {
            return Err(SyscallError::InvalidArgument);
        }
        let raw = UserSliceRead::new(optval_ptr, 4)?.read_to_vec()?;
        if raw.len() != 4 {
            return Err(SyscallError::Fault);
        }
        let enabled = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
        update(fd as u32, |slot| {
            slot.passcred = enabled;
            if let Some(reader) = slot.unix_read.as_ref() {
                reader.set_passcred(enabled);
            }
            if let Some(reader) = slot.unix_packet_read.as_ref() {
                reader.set_passcred(enabled);
            }
            Ok(())
        })?;
    }
    if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PASSSEC {
        if optval_ptr == 0 || optlen < 4 {
            return Err(SyscallError::InvalidArgument);
        }
        let raw = UserSliceRead::new(optval_ptr, 4)?.read_to_vec()?;
        if raw.len() != 4 {
            return Err(SyscallError::Fault);
        }
        let enabled = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) != 0;
        update(fd as u32, |slot| {
            slot.passsec = enabled;
            if let Some(reader) = slot.unix_read.as_ref() {
                reader.set_passsec(enabled);
            }
            if let Some(reader) = slot.unix_packet_read.as_ref() {
                reader.set_passsec(enabled);
            }
            Ok(())
        })?;
    }
    Ok(0)
}

pub fn sys_getsockopt(
    fd: u64,
    level: u64,
    optname: u64,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PEERSEC {
        let sec = slot
            .unix_peer_security
            .as_deref()
            .ok_or(SyscallError::NotConnected)?;
        if optlen_ptr == 0 {
            return Err(SyscallError::Fault);
        }
        let len_raw = UserSliceRead::new(optlen_ptr, 4)?.read_to_vec()?;
        if len_raw.len() != 4 {
            return Err(SyscallError::Fault);
        }
        let cap = core::cmp::min(
            u32::from_le_bytes([len_raw[0], len_raw[1], len_raw[2], len_raw[3]]) as usize,
            4096,
        );
        let required = sec.len().saturating_add(1);
        if optval_ptr == 0 || cap < required {
            let len = u32::try_from(required).unwrap_or(u32::MAX);
            UserSliceWrite::new(optlen_ptr, 4)?.copy_from(&len.to_le_bytes());
            return Err(SyscallError::Range);
        }
        let mut buf = alloc::vec![0u8; cap];
        let written = encode_peersec_context(sec, &mut buf).ok_or(SyscallError::InvalidArgument)?;
        if UserSliceWrite::new(optval_ptr, written)?.copy_from(&buf[..written]) != written {
            return Err(SyscallError::Fault);
        }
        let len = written as u32;
        UserSliceWrite::new(optlen_ptr, 4)?.copy_from(&len.to_le_bytes());
        return Ok(0);
    }
    if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PEERCRED {
        let creds = slot.unix_peer_creds.ok_or(SyscallError::NotConnected)?;
        if optval_ptr != 0 {
            let mut raw = [0u8; 12];
            raw[0..4].copy_from_slice(&creds.pid.to_le_bytes());
            raw[4..8].copy_from_slice(&creds.uid.to_le_bytes());
            raw[8..12].copy_from_slice(&creds.gid.to_le_bytes());
            UserSliceWrite::new(optval_ptr, 12)?.copy_from(&raw);
        }
        if optlen_ptr != 0 {
            let len = 12u32;
            UserSliceWrite::new(optlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
        }
        return Ok(0);
    }
    let value = if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PASSCRED {
        u32::from(slot.passcred)
    } else if level == SOL_SOCKET_LEVEL as u64 && optname == SO_PASSSEC {
        u32::from(slot.passsec)
    } else {
        0u32
    };
    if optval_ptr != 0 {
        UserSliceWrite::new(optval_ptr, 4)?.copy_from(&value.to_ne_bytes());
    }
    if optlen_ptr != 0 {
        let len = 4u32;
        UserSliceWrite::new(optlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
    }
    Ok(0)
}

pub fn sys_shutdown(fd: u64, _how: u64) -> Result<u64, SyscallError> {
    snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    Ok(0)
}

/// True when `fd` is a Linux socket (slot in the current process table).
pub fn is_socket(fd: u32) -> bool {
    current_task_clone()
        .map(|task| task.process.linux_sockets.lock().contains(fd))
        .unwrap_or(false)
}

/// Marks a socket fd close-on-exec.
pub fn set_cloexec(fd: u32) -> Result<(), SyscallError> {
    update(fd, |slot| {
        slot.cloexec = true;
        Ok(())
    })
}

// ── AF_UNIX socketpair ───────────────────────────────────────────────────────

pub fn sys_socketpair(
    domain: u64,
    kind: u64,
    protocol: u64,
    sv_ptr: u64,
) -> Result<u64, SyscallError> {
    let type_kind = kind & SOCK_TYPE_MASK;
    if domain != u64::from(AF_UNIX)
        || protocol != 0
        || !matches!(
            type_kind,
            SOCK_STREAM | SOCK_DGRAM | SOCK_RAW | SOCK_SEQPACKET
        )
    {
        return Err(SyscallError::NotSupported);
    }
    let nonblock = kind & SOCK_NONBLOCK != 0;
    let cloexec = kind & SOCK_CLOEXEC != 0;

    let p0 = open_placeholder()?;
    let p1 = match open_placeholder() {
        Ok(fd) => fd,
        Err(err) => {
            let _ = vfs::close(p0);
            return Err(err);
        }
    };
    let task = match current_task_clone() {
        Some(task) => task,
        None => {
            let _ = vfs::close(p0);
            let _ = vfs::close(p1);
            return Err(SyscallError::PermissionDenied);
        }
    };
    let peer_creds = current_credentials();
    let peer_security = current_security_context();
    {
        let mut table = task.process.linux_sockets.lock();
        if type_kind == SOCK_STREAM {
            let a_to_b = UnixStreamInner::new();
            let b_to_a = UnixStreamInner::new();
            let mut a = LinuxSocket::new(SocketKind::UnixStream, nonblock, cloexec);
            a.state = SocketState::Connected;
            a.unix_peer_creds = Some(peer_creds);
            a.unix_peer_security = Some(peer_security.clone());
            a.unix_write = Some(a_to_b.clone());
            a.unix_read = Some(b_to_a.clone());
            let mut b = LinuxSocket::new(SocketKind::UnixStream, nonblock, cloexec);
            b.state = SocketState::Connected;
            b.unix_peer_creds = Some(peer_creds);
            b.unix_peer_security = Some(peer_security);
            b.unix_write = Some(b_to_a);
            b.unix_read = Some(a_to_b);
            table.insert(p0, a);
            table.insert(p1, b);
        } else {
            let socket_kind = match type_kind {
                SOCK_DGRAM => SocketKind::UnixDatagram,
                SOCK_RAW => SocketKind::UnixRaw,
                _ => SocketKind::UnixSeqpacket,
            };
            let a_to_b = UnixPacketQueue::new();
            let b_to_a = UnixPacketQueue::new();
            let mut a = LinuxSocket::new(socket_kind, nonblock, cloexec);
            a.state = SocketState::Connected;
            a.unix_peer_creds = Some(peer_creds);
            a.unix_peer_security = Some(peer_security.clone());
            a.unix_packet_write = Some(a_to_b.clone());
            a.unix_packet_read = Some(b_to_a.clone());
            let mut b = LinuxSocket::new(socket_kind, nonblock, cloexec);
            b.state = SocketState::Connected;
            b.unix_peer_creds = Some(peer_creds);
            b.unix_peer_security = Some(peer_security);
            b.unix_packet_write = Some(b_to_a);
            b.unix_packet_read = Some(a_to_b);
            table.insert(p0, a);
            table.insert(p1, b);
        }
    }

    let mut raw = [0u8; 8];
    raw[0..4].copy_from_slice(&p0.to_ne_bytes());
    raw[4..8].copy_from_slice(&p1.to_ne_bytes());
    match UserSliceWrite::new(sv_ptr, 8) {
        Ok(writer) => {
            writer.copy_from(&raw);
        }
        Err(err) => {
            let _ = close_if_socket(p0);
            let _ = close_if_socket(p1);
            return Err(err.into());
        }
    }
    Ok(0)
}

// ── sendmsg / recvmsg ────────────────────────────────────────────────────────

struct MsgHdr {
    name_ptr: u64,
    namelen: u32,
    iov_ptr: u64,
    iovlen: u64,
    control_ptr: u64,
    control_len: u64,
    flags: u32,
}

fn u64_at(raw: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        raw[off],
        raw[off + 1],
        raw[off + 2],
        raw[off + 3],
        raw[off + 4],
        raw[off + 5],
        raw[off + 6],
        raw[off + 7],
    ])
}

fn u32_at(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

fn read_msghdr(ptr: u64) -> Result<MsgHdr, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let raw = UserSliceRead::new(ptr, 56)?.read_to_vec()?;
    if raw.len() != 56 {
        return Err(SyscallError::Fault);
    }
    Ok(MsgHdr {
        name_ptr: u64_at(&raw, 0),
        namelen: u32_at(&raw, 8),
        iov_ptr: u64_at(&raw, 16),
        iovlen: u64_at(&raw, 24),
        control_ptr: u64_at(&raw, 32),
        control_len: u64_at(&raw, 40),
        flags: u32_at(&raw, 48),
    })
}

fn write_msg_result(
    ptr: u64,
    namelen: u32,
    flags: u32,
    control_len: u64,
) -> Result<(), SyscallError> {
    UserSliceWrite::new(ptr.checked_add(8).ok_or(SyscallError::Fault)?, 4)?
        .copy_from(&namelen.to_le_bytes());
    UserSliceWrite::new(ptr.checked_add(40).ok_or(SyscallError::Fault)?, 8)?
        .copy_from(&control_len.to_le_bytes());
    UserSliceWrite::new(ptr.checked_add(48).ok_or(SyscallError::Fault)?, 4)?
        .copy_from(&flags.to_le_bytes());
    Ok(())
}

fn close_simple_fd(fd: u32) {
    if let Some(result) = close_if_socket(fd) {
        let _ = result;
    } else {
        let _ = vfs::sys_close(fd);
    }
}

fn capture_unix_fd(fd: u32) -> Result<UnixFd, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let socket = { task.process.linux_sockets.lock().get(fd).cloned() };
    if let Some(slot) = socket {
        if !matches!(
            slot.kind,
            SocketKind::UnixStream
                | SocketKind::UnixDatagram
                | SocketKind::UnixSeqpacket
                | SocketKind::UnixRaw
        ) {
            return Err(SyscallError::NotSupported);
        }
        return Ok(UnixFd::Socket(slot));
    }
    let file = task.process.fd_table.lock().get(fd)?;
    Ok(UnixFd::File(file))
}

fn install_unix_fd(obj: UnixFd, cloexec: bool) -> Result<u32, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    match obj {
        UnixFd::File(file) => {
            let inserted = {
                let mut table = task.process.fd_table.lock();
                table.insert_with_flags_or_give_back(file, cloexec)
            };
            match inserted {
                Ok(fd) => Ok(fd),
                Err((file, err)) => {
                    drop(file);
                    Err(err)
                }
            }
        }
        UnixFd::Socket(mut slot) => {
            let placeholder = open_placeholder()?;
            slot.cloexec = cloexec;
            task.process.linux_sockets.lock().insert(placeholder, slot);
            if cloexec {
                let _ = task.process.fd_table.lock().set_cloexec(placeholder, true);
            }
            Ok(placeholder)
        }
    }
}

fn parse_unix_control(
    control_ptr: u64,
    control_len: u64,
) -> Result<(Vec<UnixFd>, Option<ScmCredentials>, Option<String>), SyscallError> {
    if control_ptr == 0 || control_len == 0 {
        return Ok((Vec::new(), None, None));
    }
    if control_len > 64 * 1024 {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = UserSliceRead::new(control_ptr, control_len as usize)?.read_to_vec()?;
    let mut raw_fds = [0i32; 64];
    let (count, creds, security) = parse_scm_control_with_security(&bytes, &mut raw_fds)
        .ok_or(SyscallError::InvalidArgument)?;
    let security = match security {
        Some(raw) => Some(String::from(
            core::str::from_utf8(raw).map_err(|_| SyscallError::InvalidArgument)?,
        )),
        None => None,
    };
    let mut out = Vec::new();
    out.try_reserve(count)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for &raw_fd in &raw_fds[..count] {
        out.push(capture_unix_fd(raw_fd as u32)?);
    }
    Ok((out, creds, security))
}

fn write_unix_control(
    control_ptr: u64,
    control_cap: u64,
    fds: Vec<UnixFd>,
    creds: Option<ScmCredentials>,
    security: Option<String>,
    cloexec: bool,
) -> Result<(u64, u32), SyscallError> {
    if fds.len() > 64 {
        drop(fds);
        return Err(SyscallError::InvalidArgument);
    }
    if security.as_ref().map_or(false, |label| label.len() > 4096) {
        drop(fds);
        return Err(SyscallError::InvalidArgument);
    }
    let rights_len = if fds.is_empty() {
        0
    } else {
        ((16 + fds.len() * 4) + 7) & !7
    };
    let creds_len = if creds.is_some() { 32 } else { 0 };
    let sec_len = match security.as_ref() {
        Some(label) => {
            let cmsg_len = 16 + label.len() + 1;
            (cmsg_len + 7) & !7
        }
        None => 0,
    };
    if rights_len == 0 && creds_len == 0 && sec_len == 0 {
        drop(fds);
        return Ok((0, 0));
    }
    let cap = core::cmp::min(control_cap as usize, 1024 * 1024);
    let mut out_flags = 0u32;
    let mut installed: Vec<u32> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    let mut total_len = 0usize;
    let mut truncated = false;
    if rights_len != 0 {
        if !truncated && control_ptr != 0 && cap >= rights_len {
            installed
                .try_reserve(fds.len())
                .map_err(|_| SyscallError::OutOfMemory)?;
            for obj in fds {
                match install_unix_fd(obj, cloexec) {
                    Ok(fd) => installed.push(fd),
                    Err(err) => {
                        for fd in installed {
                            close_simple_fd(fd);
                        }
                        return Err(err);
                    }
                }
            }
            let mut raw_fds = [0i32; 64];
            for (index, fd) in installed.iter().enumerate() {
                raw_fds[index] = *fd as i32;
            }
            let mut rbuf = alloc::vec![0u8; rights_len];
            if encode_scm_rights(&raw_fds[..installed.len()], &mut rbuf).is_none() {
                for fd in installed {
                    close_simple_fd(fd);
                }
                return Err(SyscallError::InvalidArgument);
            }
            buf = rbuf;
            total_len = rights_len;
        } else {
            drop(fds);
            out_flags |= MSG_CTRUNC_FLAG;
            truncated = true;
        }
    } else {
        drop(fds);
    }
    if let Some(cred) = creds {
        let include = !truncated && control_ptr != 0 && cap >= total_len.saturating_add(creds_len);
        if include {
            let mut cbuf = [0u8; 32];
            if encode_scm_credentials(&cred, &mut cbuf).is_none() {
                for fd in installed {
                    close_simple_fd(fd);
                }
                return Err(SyscallError::InvalidArgument);
            }
            if buf.try_reserve(32).is_err() {
                for fd in installed {
                    close_simple_fd(fd);
                }
                return Err(SyscallError::OutOfMemory);
            }
            buf.extend_from_slice(&cbuf);
            total_len += 32;
        } else {
            out_flags |= MSG_CTRUNC_FLAG;
            truncated = true;
        }
    }
    if let Some(label) = security {
        let include = !truncated && control_ptr != 0 && cap >= total_len.saturating_add(sec_len);
        if include {
            let mut sbuf = alloc::vec![0u8; sec_len];
            if encode_scm_security(&label, &mut sbuf).is_none() {
                for fd in installed {
                    close_simple_fd(fd);
                }
                return Err(SyscallError::InvalidArgument);
            }
            if buf.try_reserve(sec_len).is_err() {
                for fd in installed {
                    close_simple_fd(fd);
                }
                return Err(SyscallError::OutOfMemory);
            }
            buf.extend_from_slice(&sbuf);
            total_len += sec_len;
        } else {
            out_flags |= MSG_CTRUNC_FLAG;
        }
    }
    if total_len == 0 {
        return Ok((0, out_flags));
    }
    let user = match UserSliceWrite::new(control_ptr, total_len) {
        Ok(user) => user,
        Err(err) => {
            for fd in installed {
                close_simple_fd(fd);
            }
            return Err(err.into());
        }
    };
    if user.copy_from(&buf) != total_len {
        for fd in installed {
            close_simple_fd(fd);
        }
        return Err(SyscallError::Fault);
    }
    Ok((total_len as u64, out_flags))
}

fn read_iovs(iov_ptr: u64, iovcnt: u64) -> Result<Vec<(u64, u64)>, SyscallError> {
    if iovcnt == 0 {
        return Ok(Vec::new());
    }
    if iov_ptr == 0 || iovcnt > 1024 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut out = Vec::new();
    out.try_reserve(iovcnt as usize)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for idx in 0..iovcnt {
        let addr = iov_ptr
            .checked_add(idx.checked_mul(16).ok_or(SyscallError::Fault)?)
            .ok_or(SyscallError::Fault)?;
        let raw = UserSliceRead::new(addr, 16)?.read_to_vec()?;
        if raw.len() != 16 {
            return Err(SyscallError::Fault);
        }
        out.push((u64_at(&raw, 0), u64_at(&raw, 8)));
    }
    Ok(out)
}

fn gather_iovs(iovs: &[(u64, u64)]) -> Result<Vec<u8>, SyscallError> {
    let mut data = Vec::new();
    for &(base, len) in iovs {
        if len == 0 {
            continue;
        }
        let remaining = MAX_SOCKET_MSG.saturating_sub(data.len());
        if remaining == 0 {
            break;
        }
        let take = core::cmp::min(len as usize, remaining);
        let chunk = UserSliceRead::new(base, take)?.read_to_vec()?;
        data.try_reserve(chunk.len())
            .map_err(|_| SyscallError::OutOfMemory)?;
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn scatter_iovs(iovs: &[(u64, u64)], data: &[u8]) -> Result<usize, SyscallError> {
    let mut copied = 0usize;
    for &(base, len) in iovs {
        if copied >= data.len() || len == 0 {
            break;
        }
        let take = core::cmp::min(len as usize, data.len() - copied);
        UserSliceWrite::new(base, take)?.copy_from(&data[copied..copied + take]);
        copied += take;
    }
    Ok(copied)
}

fn send_datagram_data(
    slot: &LinuxSocket,
    data: &[u8],
    dest: Option<(u16, [u8; 4])>,
) -> Result<u64, SyscallError> {
    let matching_peer = dest
        .map(|(port, addr)| {
            slot.state == SocketState::Connected && slot.peer_port == port && slot.peer_addr == addr
        })
        .unwrap_or(false);
    if (dest.is_none() && slot.state == SocketState::Connected) || matching_peer {
        let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
        return vfs::write(real, data).map(|n| n as u64);
    }
    if let Some((port, addr)) = dest {
        let path = LinuxNetPath::udp_send(addr, port).ok_or(SyscallError::InvalidArgument)?;
        let send_fd = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
        let written = vfs::write(send_fd, data);
        let _ = vfs::close(send_fd);
        return written.map(|n| n as u64);
    }
    // Bound datagram with no destination: `/net/udp/bind` writes to its last
    // received peer.
    let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
    vfs::write(real, data).map(|n| n as u64)
}

pub fn sys_sendmsg(fd: u64, msg_ptr: u64, _flags: u64) -> Result<u64, SyscallError> {
    let hdr = read_msghdr(msg_ptr)?;
    let iovs = read_iovs(hdr.iov_ptr, hdr.iovlen)?;
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    match slot.kind {
        SocketKind::Datagram => {
            let dest = if hdr.name_ptr != 0 && hdr.namelen >= 16 {
                let (port, addr) = read_sockaddr_in(hdr.name_ptr, hdr.namelen)?;
                Some((port, addr))
            } else {
                None
            };
            let data = gather_iovs(&iovs)?;
            send_datagram_data(&slot, &data, dest)
        }
        SocketKind::Stream => {
            if hdr.control_ptr != 0 && hdr.control_len != 0 {
                return Err(SyscallError::NotSupported);
            }
            let mut total = 0u64;
            for &(base, len) in &iovs {
                if len == 0 {
                    continue;
                }
                let n = match write_if_socket(fd as u32, base, len) {
                    Some(result) => result?,
                    None => return Err(SyscallError::NotASocket),
                };
                total += n;
                if n < len {
                    break;
                }
            }
            Ok(total)
        }
        SocketKind::UnixStream => {
            let (rights, explicit_creds, explicit_security) =
                parse_unix_control(hdr.control_ptr, hdr.control_len)?;
            let writer = slot.unix_write.clone().ok_or(SyscallError::NotConnected)?;
            let data = gather_iovs(&iovs)?;
            let sent = if data.is_empty() {
                0
            } else {
                let pushed = writer.push(&data, MAX_SOCKET_MSG);
                if pushed == 0 {
                    return Err(SyscallError::Again);
                }
                pushed as u64
            };
            if sent != 0 {
                let creds = explicit_creds.or_else(|| {
                    if writer.passcred() {
                        Some(current_credentials())
                    } else {
                        None
                    }
                });
                let security = explicit_security.or_else(|| {
                    if writer.passsec() {
                        Some(current_security_context())
                    } else {
                        None
                    }
                });
                writer.push_ancillary(UnixAncillary {
                    rights,
                    creds,
                    security,
                });
            }
            Ok(sent)
        }
        SocketKind::UnixDatagram | SocketKind::UnixRaw => {
            let (rights, creds, security) = parse_unix_control(hdr.control_ptr, hdr.control_len)?;
            let dest = if hdr.name_ptr != 0 && hdr.namelen >= 2 {
                Some(read_sockaddr_un(hdr.name_ptr, hdr.namelen)?)
            } else {
                None
            };
            let data = gather_iovs(&iovs)?;
            send_unix_packet_to(&slot, dest.as_deref(), data, rights, creds, security)
        }
        SocketKind::UnixSeqpacket => {
            if hdr.name_ptr != 0 && hdr.namelen != 0 {
                return Err(SyscallError::NotSupported);
            }
            let (rights, creds, security) = parse_unix_control(hdr.control_ptr, hdr.control_len)?;
            let data = gather_iovs(&iovs)?;
            send_unix_packet_to(&slot, None, data, rights, creds, security)
        }
    }
}

fn recv_datagram(fd: u32, cap: usize) -> Result<(Vec<u8>, Option<RecvSource>), SyscallError> {
    let slot = snapshot(fd).ok_or(SyscallError::NotASocket)?;
    if slot.kind != SocketKind::Datagram {
        return Err(SyscallError::InvalidArgument);
    }
    let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
    if cap == 0 {
        return Ok((Vec::new(), None));
    }
    if slot.state == SocketState::Bound {
        let mut kbuf = alloc::vec![0u8; UDP_HEADER_LEN + cap];
        let n = vfs::read(real, &mut kbuf)?;
        if n < UDP_HEADER_LEN {
            return Err(SyscallError::InvalidArgument);
        }
        let mut addr = [0u8; 4];
        addr.copy_from_slice(&kbuf[1..5]);
        let port = u16::from_be_bytes([kbuf[17], kbuf[18]]);
        let payload_len = core::cmp::min(n - UDP_HEADER_LEN, cap);
        let mut data = Vec::new();
        data.try_reserve(payload_len)
            .map_err(|_| SyscallError::OutOfMemory)?;
        data.extend_from_slice(&kbuf[UDP_HEADER_LEN..UDP_HEADER_LEN + payload_len]);
        Ok((
            data,
            Some(RecvSource {
                addr,
                port,
                unix_path: None,
            }),
        ))
    } else {
        let mut buf = alloc::vec![0u8; cap];
        let n = vfs::read(real, &mut buf)?;
        buf.truncate(n);
        let source = if slot.peer_port != 0 {
            Some(RecvSource {
                addr: slot.peer_addr,
                port: slot.peer_port,
                unix_path: None,
            })
        } else {
            None
        };
        Ok((buf, source))
    }
}

pub fn sys_recvmsg(fd: u64, msg_ptr: u64, flags: u64) -> Result<u64, SyscallError> {
    const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
    let mut hdr = read_msghdr(msg_ptr)?;
    let iovs = read_iovs(hdr.iov_ptr, hdr.iovlen)?;
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    match slot.kind {
        SocketKind::Datagram => {
            let cap = iovs
                .iter()
                .fold(0usize, |acc, (_, len)| {
                    acc.saturating_add((*len as usize).min(MAX_SOCKET_MSG))
                })
                .min(MAX_SOCKET_MSG);
            let (data, source) = recv_datagram(fd as u32, cap)?;
            let copied = scatter_iovs(&iovs, &data)?;
            if hdr.name_ptr != 0 && hdr.namelen >= 16 {
                let (addr, port) = source
                    .as_ref()
                    .map(|s| (s.addr, s.port))
                    .unwrap_or(([0; 4], 0));
                let raw = SockAddrIn {
                    family: AF_INET,
                    port,
                    addr,
                }
                .to_bytes();
                UserSliceWrite::new(hdr.name_ptr, 16)?.copy_from(&raw);
                hdr.namelen = 16;
            }
            write_msg_result(msg_ptr, hdr.namelen, 0, 0)?;
            Ok(copied as u64)
        }
        SocketKind::UnixStream => {
            let reader = slot.unix_read.clone().ok_or(SyscallError::NotConnected)?;
            let cap = iovs
                .iter()
                .fold(0usize, |acc, (_, len)| {
                    acc.saturating_add((*len as usize).min(MAX_SOCKET_MSG))
                })
                .min(MAX_SOCKET_MSG);
            let force_nonblock = (flags & MSG_DONTWAIT) != 0;
            let data = recv_unix_chunk(&slot, cap, force_nonblock)?;
            let copied = scatter_iovs(&iovs, &data)?;
            let ancillary = if copied > 0 {
                reader.pop_ancillary()
            } else {
                None
            };
            let (rights, creds, security) = match ancillary {
                Some(ancillary) => (ancillary.rights, ancillary.creds, ancillary.security),
                None => (Vec::new(), None, None),
            };
            let (control_len, out_flags) = write_unix_control(
                hdr.control_ptr,
                hdr.control_len,
                rights,
                creds,
                security,
                flags & MSG_CMSG_CLOEXEC != 0,
            )?;
            write_msg_result(msg_ptr, hdr.namelen, out_flags, control_len)?;
            Ok(copied as u64)
        }
        SocketKind::UnixDatagram | SocketKind::UnixSeqpacket | SocketKind::UnixRaw => {
            let queue = slot
                .unix_packet_read
                .clone()
                .ok_or(SyscallError::NotConnected)?;
            let nonblock = slot.nonblock || (flags & MSG_DONTWAIT != 0);
            let packet = wait_unix_packet(&queue, nonblock)?;
            let cap = iovs
                .iter()
                .fold(0usize, |acc, (_, len)| {
                    acc.saturating_add((*len as usize).min(MAX_SOCKET_MSG))
                })
                .min(MAX_SOCKET_MSG);
            let copied = if packet.data.len() > cap {
                scatter_iovs(&iovs, &packet.data[..cap])?
            } else {
                scatter_iovs(&iovs, &packet.data)?
            };
            let mut out_flags = 0u32;
            if packet.data.len() > copied {
                out_flags |= MSG_TRUNC_FLAG;
            }
            if slot.kind == SocketKind::UnixRaw {
                hdr.namelen = 0;
            } else if hdr.name_ptr != 0 {
                let path = packet.source.as_deref().unwrap_or("");
                let mut raw = [0u8; SOCKADDR_UN_MAX_LEN];
                let total = if path.is_empty() {
                    raw[0..2].copy_from_slice(&AF_UNIX_FAMILY.to_le_bytes());
                    2usize
                } else {
                    encode_sockaddr_un(path, &mut raw).ok_or(SyscallError::InvalidArgument)?
                };
                let copy_len = core::cmp::min(hdr.namelen as usize, total);
                if copy_len != 0 {
                    UserSliceWrite::new(hdr.name_ptr, copy_len)?.copy_from(&raw[..copy_len]);
                }
                hdr.namelen = total as u32;
            } else {
                hdr.namelen = 0;
            }
            let (control_len, ctrl_flags) = write_unix_control(
                hdr.control_ptr,
                hdr.control_len,
                packet.rights,
                packet.creds,
                packet.security,
                flags & MSG_CMSG_CLOEXEC != 0,
            )?;
            out_flags |= ctrl_flags;
            write_msg_result(msg_ptr, hdr.namelen, out_flags, control_len)?;
            Ok(copied as u64)
        }
        SocketKind::Stream => {
            let real = slot.real_fd.ok_or(SyscallError::NotConnected)?;
            if slot.state != SocketState::Connected {
                return Err(SyscallError::NotConnected);
            }
            let mut total = 0u64;
            for &(base, len) in &iovs {
                if len == 0 {
                    continue;
                }
                let n = vfs::sys_read(real, base, len)?;
                total += n;
                if n < len {
                    break;
                }
            }
            if hdr.name_ptr != 0 && hdr.namelen >= 16 && slot.peer_port != 0 {
                let raw = SockAddrIn {
                    family: AF_INET,
                    port: slot.peer_port,
                    addr: slot.peer_addr,
                }
                .to_bytes();
                UserSliceWrite::new(hdr.name_ptr, 16)?.copy_from(&raw);
                hdr.namelen = 16;
            }
            write_msg_result(msg_ptr, hdr.namelen, 0, 0)?;
            Ok(total)
        }
    }
}

fn write_mmsg_len(base: u64, len: u64) -> Result<(), SyscallError> {
    let ptr = base.checked_add(56).ok_or(SyscallError::Fault)?;
    let n = u32::try_from(len).unwrap_or(u32::MAX);
    UserSliceWrite::new(ptr, 4)?.copy_from(&n.to_ne_bytes());
    Ok(())
}

pub fn sys_sendmmsg(fd: u64, msgvec: u64, vlen: u32, flags: u32) -> Result<u64, SyscallError> {
    if vlen == 0 {
        return Ok(0);
    }
    if vlen > 1024 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut sent = 0u64;
    for i in 0..vlen {
        let base = msgvec
            .checked_add((i as u64).checked_mul(64).ok_or(SyscallError::Fault)?)
            .ok_or(SyscallError::Fault)?;
        match sys_sendmsg(fd, base, flags as u64) {
            Ok(n) => {
                write_mmsg_len(base, n)?;
                sent += 1;
            }
            Err(e) => {
                if sent == 0 {
                    return Err(e);
                }
                break;
            }
        }
    }
    Ok(sent)
}

pub fn sys_recvmmsg(
    fd: u64,
    msgvec: u64,
    vlen: u32,
    flags: u32,
    timeout_ptr: u64,
) -> Result<u64, SyscallError> {
    const MSG_WAITFORONE: u32 = 0x10000;
    if vlen == 0 {
        return Ok(0);
    }
    if vlen > 1024 {
        return Err(SyscallError::InvalidArgument);
    }
    let deadline = if (flags & MSG_DONTWAIT as u32) != 0 {
        Some(super::time::current_time_ns())
    } else {
        timespec_timeout_deadline(timeout_ptr)?
    };
    let mut count = 0u64;
    let mut call_flags = flags;
    while count < vlen as u64 {
        let ready = poll_fd_events(fd as u32, POLLIN) & POLLIN != 0;
        if !ready {
            if count > 0 && (flags & MSG_WAITFORONE) != 0 {
                break;
            }
            if (flags & MSG_DONTWAIT as u32) != 0 {
                if count == 0 {
                    return Err(SyscallError::Again);
                }
                break;
            }
            match wait_linux_socket_event(deadline, || {
                if poll_fd_events(fd as u32, POLLIN) & POLLIN != 0 {
                    Ok(Some(()))
                } else {
                    Ok(None)
                }
            }) {
                Ok(Some(())) => {}
                Ok(None) => {
                    if count == 0 {
                        return Err(SyscallError::Again);
                    }
                    break;
                }
                Err(SyscallError::Interrupted) => {
                    if count == 0 {
                        return Err(SyscallError::Interrupted);
                    }
                    break;
                }
                Err(err) => return Err(err),
            }
        }
        let base = msgvec
            .checked_add(count.checked_mul(64).ok_or(SyscallError::Fault)?)
            .ok_or(SyscallError::Fault)?;
        if (flags & MSG_WAITFORONE) != 0 && count > 0 {
            call_flags |= MSG_DONTWAIT as u32;
        }
        let recv_flags = call_flags | MSG_DONTWAIT as u32;
        match sys_recvmsg(fd, base, recv_flags as u64) {
            Ok(n) => {
                if n == 0 {
                    break;
                }
                write_mmsg_len(base, n)?;
                count += 1;
            }
            Err(SyscallError::Again) => {
                if deadline
                    .map(|d| super::time::current_time_ns() >= d)
                    .unwrap_or(false)
                {
                    if count == 0 {
                        return Err(SyscallError::Again);
                    }
                    break;
                }
                crate::process::yield_task();
            }
            Err(err) => {
                if count == 0 {
                    return Err(err);
                }
                break;
            }
        }
    }
    Ok(count)
}

// ── epoll ────────────────────────────────────────────────────────────────────

fn read_epoll_event(ptr: u64) -> Result<(u32, u64), SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let raw = UserSliceRead::new(ptr, EPOLL_EVENT_SIZE)?.read_to_vec()?;
    if raw.len() != EPOLL_EVENT_SIZE {
        return Err(SyscallError::Fault);
    }
    Ok((u32_at(&raw, 0), u64_at(&raw, 4)))
}

fn write_epoll_event(out: &mut Vec<u8>, events: u32, data: u64) -> Result<(), SyscallError> {
    out.try_reserve(EPOLL_EVENT_SIZE)
        .map_err(|_| SyscallError::OutOfMemory)?;
    let mut raw = [0u8; EPOLL_EVENT_SIZE];
    raw[0..4].copy_from_slice(&events.to_ne_bytes());
    raw[4..12].copy_from_slice(&data.to_le_bytes());
    out.extend_from_slice(&raw);
    Ok(())
}

pub fn sys_epoll_create(_size: u64) -> Result<u64, SyscallError> {
    sys_epoll_create1(0)
}

pub fn sys_epoll_create1(flags: u64) -> Result<u64, SyscallError> {
    const EPOLL_CLOEXEC: u64 = 0o2000000;
    if flags & !EPOLL_CLOEXEC != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let fd = open_placeholder()?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    task.process.linux_sockets.lock().epoll_insert(fd);
    Ok(fd as u64)
}

pub fn sys_epoll_ctl(epfd: u64, op: u64, fd: u64, event_ptr: u64) -> Result<u64, SyscallError> {
    let epfd = u32::try_from(epfd).map_err(|_| SyscallError::BadHandle)?;
    let fd = u32::try_from(fd).map_err(|_| SyscallError::BadHandle)?;
    if epfd == fd {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut table = task.process.linux_sockets.lock();
    if !table.epoll_exists(epfd) {
        return Err(SyscallError::BadHandle);
    }
    match op {
        EPOLL_CTL_ADD => {
            let (events, data) = read_epoll_event(event_ptr)?;
            let target_exists = table.contains(fd) || task.process.fd_table.lock().contains(fd);
            if !target_exists {
                return Err(SyscallError::BadHandle);
            }
            let list = table.epoll_get_mut(epfd).ok_or(SyscallError::BadHandle)?;
            if list.iter().any(|entry| entry.fd == fd) {
                return Err(SyscallError::AlreadyExists);
            }
            if list.len() >= 1024 {
                return Err(SyscallError::NoSpace);
            }
            list.push(crate::process::linux_socket::EpollEntry {
                fd,
                events: events | EPOLLERR | EPOLLHUP,
                data,
            });
            Ok(0)
        }
        EPOLL_CTL_MOD => {
            let (events, data) = read_epoll_event(event_ptr)?;
            let list = table.epoll_get_mut(epfd).ok_or(SyscallError::BadHandle)?;
            let entry = list
                .iter_mut()
                .find(|entry| entry.fd == fd)
                .ok_or(SyscallError::NotFound)?;
            entry.events = events | EPOLLERR | EPOLLHUP;
            entry.data = data;
            Ok(0)
        }
        EPOLL_CTL_DEL => {
            let list = table.epoll_get_mut(epfd).ok_or(SyscallError::BadHandle)?;
            let pos = list
                .iter()
                .position(|entry| entry.fd == fd)
                .ok_or(SyscallError::NotFound)?;
            list.remove(pos);
            Ok(0)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

fn ready_events_for_fd(task: &crate::process::Task, fd: u32, mask: u32) -> u32 {
    let mut rev = 0u32;
    {
        let listener = {
            let fds = task.process.seccomp_listener_fds.lock();
            fds.iter()
                .find(|(candidate, _)| *candidate == fd)
                .map(|(_, listener)| listener.clone())
        };
        if let Some(listener) = listener {
            if mask & EPOLLIN != 0 && listener.has_pending_notification() {
                rev |= EPOLLIN;
            }
            return rev & (mask | EPOLLERR | EPOLLHUP);
        }
    }
    {
        let table = task.process.linux_sockets.lock();
        if let Some(slot) = table.get(fd) {
            match slot.kind {
                SocketKind::Stream => {
                    if slot.state == SocketState::Listening {
                        if mask & EPOLLIN != 0 {
                            rev |= EPOLLIN;
                        }
                    } else if slot.state == SocketState::Connected {
                        if mask & EPOLLIN != 0 {
                            rev |= EPOLLIN;
                        }
                        if mask & EPOLLOUT != 0 {
                            rev |= EPOLLOUT;
                        }
                    }
                }
                SocketKind::UnixStream => {
                    if mask & EPOLLIN != 0 {
                        if let Some(reader) = slot.unix_read.as_ref() {
                            if reader.buffered() != 0 || reader.is_eof() {
                                rev |= EPOLLIN;
                            }
                        }
                    }
                    if mask & EPOLLOUT != 0 && slot.unix_write.is_some() {
                        rev |= EPOLLOUT;
                    }
                }
                SocketKind::UnixDatagram | SocketKind::UnixRaw => {
                    if mask & EPOLLIN != 0 {
                        if let Some(queue) = slot.unix_packet_read.as_ref() {
                            if queue.has_pending() || queue.is_eof() {
                                rev |= EPOLLIN;
                            }
                        }
                    }
                    if mask & EPOLLOUT != 0
                        && (slot.unix_packet_write.is_some()
                            || slot.unix_peer_path.is_some()
                            || slot.unix_path.is_some())
                    {
                        rev |= EPOLLOUT;
                    }
                }
                SocketKind::UnixSeqpacket => {
                    if mask & EPOLLIN != 0 {
                        if slot
                            .unix_listener
                            .as_ref()
                            .map(|l| l.has_pending_packet())
                            .unwrap_or(false)
                        {
                            rev |= EPOLLIN;
                        }
                        if let Some(queue) = slot.unix_packet_read.as_ref() {
                            if queue.has_pending() || queue.is_eof() {
                                rev |= EPOLLIN;
                            }
                        }
                    }
                    if mask & EPOLLOUT != 0 && slot.unix_packet_write.is_some() {
                        rev |= EPOLLOUT;
                    }
                }
                SocketKind::Datagram => {
                    if mask & EPOLLIN != 0 {
                        rev |= EPOLLIN;
                    }
                    if mask & EPOLLOUT != 0 && slot.real_fd.is_some() {
                        rev |= EPOLLOUT;
                    }
                }
            }
            return rev & (mask | EPOLLERR | EPOLLHUP);
        }
    }
    if task.process.fd_table.lock().contains(fd) {
        if mask & EPOLLIN != 0 {
            rev |= EPOLLIN;
        }
        if mask & EPOLLOUT != 0 {
            rev |= EPOLLOUT;
        }
        rev & (mask | EPOLLERR | EPOLLHUP)
    } else {
        EPOLLERR | EPOLLHUP
    }
}

fn epoll_wait_impl(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    deadline: Option<u64>,
) -> Result<u64, SyscallError> {
    if events_ptr == 0 || maxevents == 0 || maxevents > MAX_EPOLL_EVENTS {
        return Err(SyscallError::InvalidArgument);
    }
    let epfd = u32::try_from(epfd).map_err(|_| SyscallError::BadHandle)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let entries = {
        let table = task.process.linux_sockets.lock();
        table
            .epoll_get(epfd)
            .cloned()
            .ok_or(SyscallError::BadHandle)?
    };
    let result = wait_linux_socket_event(deadline, || -> Result<Option<u64>, SyscallError> {
        let mut out: Vec<u8> = Vec::new();
        let mut ready = 0u64;
        for entry in &entries {
            if ready >= maxevents {
                break;
            }
            let revents = ready_events_for_fd(task.as_ref(), entry.fd, entry.events);
            if revents != 0 {
                write_epoll_event(&mut out, revents, entry.data)?;
                ready += 1;
            }
        }
        if ready == 0 {
            return Ok(None);
        }
        UserSliceWrite::new(events_ptr, out.len())?.copy_from(&out);
        Ok(Some(ready))
    })?;
    Ok(result.unwrap_or(0))
}

pub fn sys_epoll_wait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: u64,
) -> Result<u64, SyscallError> {
    epoll_wait_impl(
        epfd,
        events_ptr,
        maxevents,
        poll_timeout_deadline(timeout_ms),
    )
}

pub fn sys_epoll_pwait(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ms: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> Result<u64, SyscallError> {
    sys_epoll_wait(epfd, events_ptr, maxevents, timeout_ms)
}

pub fn sys_epoll_pwait2(
    epfd: u64,
    events_ptr: u64,
    maxevents: u64,
    timeout_ptr: u64,
    _sigmask: u64,
    _sigsetsize: u64,
) -> Result<u64, SyscallError> {
    let deadline = timespec_timeout_deadline(timeout_ptr)?;
    epoll_wait_impl(epfd, events_ptr, maxevents, deadline)
}
