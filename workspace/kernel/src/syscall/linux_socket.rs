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

use alloc::vec::Vec;

use super::error::SyscallError;
use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        current_task_clone,
        linux_socket::{LinuxSocket, SocketKind, SocketState},
    },
    vfs::{self, OpenFlags},
};
use strat9_abi::linux::{LinuxNetPath, SockAddrIn};

const AF_INET: u16 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_TYPE_MASK: u64 = 0xf;
const SOCK_NONBLOCK: u64 = 0x800;
const SOCK_CLOEXEC: u64 = 0x80000;

const O_RDWR: u64 = 0o2;
const O_NONBLOCK_LINUX: u64 = 0o4000;

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLNVAL: i16 = 0x020;
const POLLFD_SIZE: usize = 8;
const MAX_POLL_FDS: u64 = 1024;

const UDP_HEADER_LEN: usize = 19;
const MAX_DATAGRAM: usize = 65_535;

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

fn sockaddr_matches(addr: [u8; 4], port: u16) -> bool {
    port != 0 && addr.iter().any(|b| *b != 0)
}

// ── socket / bind / connect / listen / accept ───────────────────────────────

pub fn sys_socket(domain: u64, kind: u64, _protocol: u64) -> Result<u64, SyscallError> {
    if domain != u64::from(AF_INET) {
        return Err(SyscallError::NotSupported);
    }
    let sock_kind = match kind & SOCK_TYPE_MASK {
        SOCK_STREAM => SocketKind::Stream,
        SOCK_DGRAM => SocketKind::Datagram,
        _ => return Err(SyscallError::InvalidArgument),
    };
    let nonblock = kind & SOCK_NONBLOCK != 0;
    let cloexec = kind & SOCK_CLOEXEC != 0;

    // Reserve a process fd that normal `open` cannot reuse.
    let fd = open_placeholder()?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    task.process
        .linux_sockets
        .lock()
        .insert(fd, LinuxSocket::new(sock_kind, nonblock, cloexec));
    Ok(fd as u64)
}

pub fn sys_bind(fd: u64, addr_ptr: u64, addrlen: u32) -> Result<u64, SyscallError> {
    let (port, _addr) = read_sockaddr_in(addr_ptr, addrlen)?;
    if port == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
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
    }
}

pub fn sys_connect(fd: u64, addr_ptr: u64, addrlen: u32) -> Result<u64, SyscallError> {
    let (port, addr) = read_sockaddr_in(addr_ptr, addrlen)?;
    if port == 0 || !sockaddr_matches(addr, port) {
        return Err(SyscallError::InvalidArgument);
    }
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if slot.state == SocketState::Connected {
        return Err(SyscallError::AlreadyExists);
    }
    match slot.kind {
        SocketKind::Stream => {
            let path = LinuxNetPath::tcp_connect(addr, port, slot.local_port)
                .ok_or(SyscallError::InvalidArgument)?;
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
    }
}

pub fn sys_listen(fd: u64, _backlog: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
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
    new_slot.local_port = slot.local_port;
    task.process
        .linux_sockets
        .lock()
        .insert(placeholder, new_slot);

    write_sockaddr_in(addr_ptr, addrlen_ptr, [0, 0, 0, 0], 0)?;
    Ok(placeholder as u64)
}

// ── Socket-aware read / write ────────────────────────────────────────────────

#[derive(Clone, Copy)]
struct RecvSource {
    addr: [u8; 4],
    port: u16,
}

fn recv_socket(fd: u32, buf_ptr: u64, len: u64) -> Result<(u64, Option<RecvSource>), SyscallError> {
    let slot = snapshot(fd).ok_or(SyscallError::NotASocket)?;
    if len == 0 {
        return Ok((0, None));
    }
    match slot.kind {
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
                Ok((payload_len as u64, Some(RecvSource { addr, port })))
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
    if slot.kind == SocketKind::Datagram && dest_ptr != 0 && addrlen != 0 {
        let (port, addr) = read_sockaddr_in(dest_ptr, addrlen)?;
        if port == 0 || !sockaddr_matches(addr, port) {
            return Err(SyscallError::InvalidArgument);
        }
        // Already connected to the same peer: use the existing handle so the
        // local port stays stable.
        if slot.state == SocketState::Connected
            && slot.peer_port == port
            && slot.peer_addr == addr
            && slot.real_fd.is_some()
        {
            let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
            return Ok(n);
        }
        // Bound sockets can only write to their last peer; for arbitrary
        // destinations open an ephemeral `/net/udp/send` flow for this datagram.
        let cap = core::cmp::min(len as usize, MAX_DATAGRAM);
        let data = if cap == 0 {
            Vec::new()
        } else {
            UserSliceRead::new(buf_ptr, cap)?.read_to_vec()?
        };
        let path = LinuxNetPath::udp_send(addr, port).ok_or(SyscallError::InvalidArgument)?;
        let send_fd = open_net(path.as_str(), OpenFlags::READ | OpenFlags::WRITE)?;
        let written = vfs::write(send_fd, &data);
        let _ = vfs::close(send_fd);
        return written.map(|n| n as u64);
    }
    let (n, _) = send_stream_or_connected(fd as u32, buf_ptr, len)?;
    Ok(n)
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
    if src_ptr != 0 {
        let (addr, port) = source
            .map(|s| (s.addr, s.port))
            .unwrap_or(([0, 0, 0, 0], 0));
        write_sockaddr_in(src_ptr, addrlen_ptr, addr, port)?;
    } else if addrlen_ptr != 0 {
        let len = 16u32;
        UserSliceWrite::new(addrlen_ptr, 4)?.copy_from(&len.to_ne_bytes());
    }
    Ok(n)
}

// ── Socket-aware close / dup / fcntl / poll ──────────────────────────────────

/// Closes a socket fd (slot + backing handles + placeholder). `None` if the
/// fd is not a socket.
pub fn close_if_socket(fd: u32) -> Option<Result<u64, SyscallError>> {
    let task = current_task_clone()?;
    let slot = task.process.linux_sockets.lock().remove(fd)?;
    if let Some(real) = slot.real_fd {
        let _ = vfs::close(real);
    }
    // Close the `/dev/null` placeholder too.
    let result = vfs::close(fd);
    Some(result.map(|_| 0))
}

/// Duplicates a socket fd (`dup`/`dup2`/`dup3`). `None` if not a socket.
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
pub fn sys_poll(fds_ptr: u64, nfds: u64, _timeout_ms: u64) -> Result<u64, SyscallError> {
    if nfds == 0 {
        return Ok(0);
    }
    if nfds > MAX_POLL_FDS {
        return Err(SyscallError::InvalidArgument);
    }
    let n = nfds as usize;
    let byte_len = n * POLLFD_SIZE;
    let mut buf = UserSliceRead::new(fds_ptr, byte_len)?.read_to_vec()?;
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let mut ready_count = 0u64;
    for i in 0..n {
        let off = i * POLLFD_SIZE;
        let fd = i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let events = i16::from_le_bytes([buf[off + 4], buf[off + 5]]);
        let revents = if fd < 0 {
            0i16
        } else {
            let fd_u = fd as u32;
            let socket_events = task
                .process
                .linux_sockets
                .lock()
                .get(fd_u)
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
                    if task.process.fd_table.lock().contains(fd_u) {
                        let mut r = 0i16;
                        if events & POLLIN != 0 {
                            r |= POLLIN;
                        }
                        if events & POLLOUT != 0 {
                            r |= POLLOUT;
                        }
                        r
                    } else {
                        POLLNVAL
                    }
                }
            }
        };
        let rev = revents.to_le_bytes();
        buf[off + 6] = rev[0];
        buf[off + 7] = rev[1];
        if revents != 0 {
            ready_count += 1;
        }
    }
    UserSliceWrite::new(fds_ptr, byte_len)?.copy_from(&buf);
    Ok(ready_count)
}

// ── Misc socket calls ────────────────────────────────────────────────────────

pub fn sys_getsockname(fd: u64, addr_ptr: u64, addrlen_ptr: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    write_sockaddr_in(addr_ptr, addrlen_ptr, [0, 0, 0, 0], slot.local_port)?;
    Ok(0)
}

pub fn sys_getpeername(fd: u64, addr_ptr: u64, addrlen_ptr: u64) -> Result<u64, SyscallError> {
    let slot = snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if slot.state != SocketState::Connected {
        return Err(SyscallError::NotConnected);
    }
    write_sockaddr_in(addr_ptr, addrlen_ptr, slot.peer_addr, slot.peer_port)?;
    Ok(0)
}

pub fn sys_setsockopt(
    fd: u64,
    _level: u64,
    _optname: u64,
    _optval_ptr: u64,
    _optlen: u32,
) -> Result<u64, SyscallError> {
    snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    Ok(0)
}

pub fn sys_getsockopt(
    fd: u64,
    _level: u64,
    _optname: u64,
    optval_ptr: u64,
    optlen_ptr: u64,
) -> Result<u64, SyscallError> {
    snapshot(fd as u32).ok_or(SyscallError::NotASocket)?;
    if optval_ptr != 0 {
        let zero = 0u32;
        UserSliceWrite::new(optval_ptr, 4)?.copy_from(&zero.to_ne_bytes());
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
