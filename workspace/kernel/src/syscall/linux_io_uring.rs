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
//! Linux `io_uring` support (setup, enter, register and ring mmap).
//!
//! The ring pages use the Linux x86_64 layout: SQ ring with
//! head/tail/mask/entries/flags/dropped/array, a separate SQE array, and a
//! CQ ring with head/tail/mask/entries/overflow/cqes. Operations are
//! completed synchronously by `io_uring_enter` for NOP, READV/WRITEV,
//! READ/WRITE, FSYNC and CLOSE; unsupported opcodes complete with `-ENOSYS`.

use alloc::vec::Vec;

use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        current_task_clone,
        linux_io_uring::{
            LinuxIoUring, CQ_CQES_OFF, CQ_ENTRIES_OFF, CQ_HEAD_OFF, CQ_MASK_OFF, CQ_OVERFLOW_OFF,
            CQ_TAIL_OFF, SQ_ARRAY_OFF, SQ_DROPPED_OFF, SQ_ENTRIES_OFF, SQ_FLAGS_OFF, SQ_HEAD_OFF,
            SQ_MASK_OFF, SQ_TAIL_OFF,
        },
    },
    vfs::{self, OpenFlags},
};
use core::sync::atomic::{fence, Ordering};

use super::{error::SyscallError, linux_socket};

const PARAMS_SIZE: usize = 120;
const MAX_REGISTER_ENTRIES: u32 = 1024;

const IORING_OP_NOP: u8 = 0;
const IORING_OP_READV: u8 = 1;
const IORING_OP_WRITEV: u8 = 2;
const IORING_OP_FSYNC: u8 = 3;
const IORING_OP_POLL_ADD: u8 = 6;
const IORING_OP_POLL_REMOVE: u8 = 7;
const IORING_OP_SENDMSG: u8 = 9;
const IORING_OP_RECVMSG: u8 = 10;
const IORING_OP_TIMEOUT: u8 = 11;
const IORING_OP_TIMEOUT_REMOVE: u8 = 12;
const IORING_OP_CLOSE: u8 = 19;
const IORING_OP_READ: u8 = 22;
const IORING_OP_WRITE: u8 = 23;
const IORING_OP_SEND: u8 = 26;
const IORING_OP_RECV: u8 = 27;

const IORING_REGISTER_BUFFERS: u32 = 0;
const IORING_UNREGISTER_BUFFERS: u32 = 1;
const IORING_REGISTER_FILES: u32 = 2;
const IORING_UNREGISTER_FILES: u32 = 3;
const IORING_REGISTER_FILES_UPDATE: u32 = 6;

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn errno_i32(err: SyscallError) -> i32 {
    (err.to_raw() as i64) as i32
}

fn lookup_ring(fd: u32) -> Result<alloc::sync::Arc<LinuxIoUring>, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let ring = task.process.linux_io_urings.lock().get(fd);
    ring.ok_or(SyscallError::BadHandle)
}

fn open_placeholder() -> Result<u32, SyscallError> {
    vfs::open("/dev/null", OpenFlags::READ | OpenFlags::WRITE)
}

/// SYS_IO_URING_SETUP(425): create an io_uring instance and return its fd.
pub fn sys_setup(entries: u64, params_ptr: u64) -> Result<u64, SyscallError> {
    if params_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let entries_u32 = u32::try_from(entries).map_err(|_| SyscallError::InvalidArgument)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let ring = LinuxIoUring::create(task.pid, entries_u32)?;

    let fd = open_placeholder()?;
    task.process.linux_io_urings.lock().insert(fd, ring.clone());

    let mut params = [0u8; PARAMS_SIZE];
    put_u32(&mut params, 0, ring.entries);
    put_u32(&mut params, 4, ring.cq_entries);
    put_u32(&mut params, 8, 0); // flags
    put_u32(&mut params, 12, 0); // sq_thread_cpu
    put_u32(&mut params, 16, 0); // sq_thread_idle
    put_u32(&mut params, 20, 0); // features
    put_u32(&mut params, 24, 0); // wq_fd
                                 // io_sqring_offsets at offset 40.
    put_u32(&mut params, 40, SQ_HEAD_OFF as u32);
    put_u32(&mut params, 44, SQ_TAIL_OFF as u32);
    put_u32(&mut params, 48, SQ_MASK_OFF as u32);
    put_u32(&mut params, 52, SQ_ENTRIES_OFF as u32);
    put_u32(&mut params, 56, SQ_FLAGS_OFF as u32);
    put_u32(&mut params, 60, SQ_DROPPED_OFF as u32);
    put_u32(&mut params, 64, SQ_ARRAY_OFF as u32);
    put_u32(&mut params, 68, 0);
    put_u64(&mut params, 72, 0);
    // io_cqring_offsets at offset 80.
    put_u32(&mut params, 80, CQ_HEAD_OFF as u32);
    put_u32(&mut params, 84, CQ_TAIL_OFF as u32);
    put_u32(&mut params, 88, CQ_MASK_OFF as u32);
    put_u32(&mut params, 92, CQ_ENTRIES_OFF as u32);
    put_u32(&mut params, 96, CQ_OVERFLOW_OFF as u32);
    put_u32(&mut params, 100, CQ_CQES_OFF as u32);
    put_u32(&mut params, 104, 0); // cq flags
    put_u32(&mut params, 108, 0);
    put_u64(&mut params, 112, 0);

    let write_result = (|| -> Result<(), SyscallError> {
        let user = UserSliceWrite::new(params_ptr, PARAMS_SIZE)?;
        if user.copy_from(&params) != PARAMS_SIZE {
            return Err(SyscallError::Fault);
        }
        Ok(())
    })();
    if let Err(err) = write_result {
        let _ = task.process.linux_io_urings.lock().remove(fd);
        let _ = vfs::sys_close(fd);
        return Err(err);
    }
    Ok(fd as u64)
}

fn u32_at(ptr: u64, off: u64) -> u32 {
    unsafe { core::ptr::read_volatile((ptr + off) as *const u32) }
}

fn write_u32_at(ptr: u64, off: u64, value: u32) {
    unsafe {
        core::ptr::write_volatile((ptr + off) as *mut u32, value);
    }
}

fn u64_at_ptr(ptr: u64) -> u64 {
    unsafe { core::ptr::read_volatile(ptr as *const u64) }
}

fn write_cqe(cq_virt: u64, idx: u32, user_data: u64, res: i32, flags: u32) {
    let base = cq_virt + CQ_CQES_OFF + (idx as u64) * 16;
    unsafe {
        core::ptr::write_volatile(base as *mut u64, user_data);
        core::ptr::write_volatile((base + 8) as *mut i32, res);
        core::ptr::write_volatile((base + 12) as *mut u32, flags);
    }
}

fn read_iovs(ptr: u64, count: u32) -> Result<Vec<(u64, u64)>, SyscallError> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if count > 1024 || ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut out = Vec::new();
    out.try_reserve(count as usize)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for i in 0..count {
        let base = ptr.checked_add(i as u64 * 16).ok_or(SyscallError::Fault)?;
        let raw = UserSliceRead::new(base, 16)?.read_to_vec()?;
        let iov_base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let iov_len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        out.push((iov_base, iov_len));
    }
    Ok(out)
}

fn do_rw(sqe: &crate::async_io::ops::AsyncSqe, write: bool) -> i32 {
    let fd = sqe.fd;
    if sqe.off == u64::MAX {
        let r = if write {
            vfs::sys_write(fd, sqe.addr, sqe.len as u64)
        } else {
            vfs::sys_read(fd, sqe.addr, sqe.len as u64)
        };
        return match r {
            Ok(n) => n.min(i32::MAX as u64) as i32,
            Err(e) => errno_i32(e),
        };
    }
    let r = if write {
        vfs::sys_pwrite(fd, sqe.addr, sqe.len as u64, sqe.off)
    } else {
        vfs::sys_pread(fd, sqe.addr, sqe.len as u64, sqe.off)
    };
    match r {
        Ok(n) => n.min(i32::MAX as u64) as i32,
        Err(e) => errno_i32(e),
    }
}

fn do_rwv(sqe: &crate::async_io::ops::AsyncSqe, write: bool) -> i32 {
    let iovs = match read_iovs(sqe.addr, sqe.len) {
        Ok(v) => v,
        Err(e) => return errno_i32(e),
    };
    let mut total = 0u64;
    for (base, len) in iovs {
        if len == 0 {
            continue;
        }
        let r = if sqe.off == u64::MAX {
            if write {
                vfs::sys_write(sqe.fd, base, len)
            } else {
                vfs::sys_read(sqe.fd, base, len)
            }
        } else if write {
            vfs::sys_pwrite(sqe.fd, base, len, sqe.off.saturating_add(total))
        } else {
            vfs::sys_pread(sqe.fd, base, len, sqe.off.saturating_add(total))
        };
        match r {
            Ok(n) => {
                total = total.saturating_add(n);
                if n < len {
                    break;
                }
            }
            Err(e) => {
                if total == 0 {
                    return errno_i32(e);
                }
                break;
            }
        }
    }
    total.min(i32::MAX as u64) as i32
}

fn sys_result(result: Result<u64, SyscallError>) -> i32 {
    match result {
        Ok(n) => n.min(i32::MAX as u64) as i32,
        Err(e) => errno_i32(e),
    }
}

fn parse_timeout_ns(ptr: u64) -> Result<u64, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let raw = UserSliceRead::new(ptr, 16)?.read_to_vec()?;
    let sec = i64::from_le_bytes(raw[0..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(SyscallError::InvalidArgument);
    }
    Ok((sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64))
}

fn dispatch_one(sqe: &crate::async_io::ops::AsyncSqe) -> i32 {
    match sqe.opcode {
        IORING_OP_NOP => 0,
        IORING_OP_READ => do_rw(sqe, false),
        IORING_OP_WRITE => do_rw(sqe, true),
        IORING_OP_READV => do_rwv(sqe, false),
        IORING_OP_WRITEV => do_rwv(sqe, true),
        IORING_OP_POLL_ADD => {
            let events = (sqe.op_flags & 0xffff) as i16;
            linux_socket::poll_fd_events(sqe.fd, events) as i32
        }
        IORING_OP_POLL_REMOVE | IORING_OP_TIMEOUT_REMOVE => 0,
        IORING_OP_SENDMSG => sys_result(linux_socket::sys_sendmsg(
            sqe.fd as u64,
            sqe.addr,
            sqe.op_flags as u64,
        )),
        IORING_OP_RECVMSG => sys_result(linux_socket::sys_recvmsg(
            sqe.fd as u64,
            sqe.addr,
            sqe.op_flags as u64,
        )),
        IORING_OP_SEND => sys_result(linux_socket::sys_sendto(
            sqe.fd as u64,
            sqe.addr,
            sqe.len as u64,
            sqe.op_flags as u64,
            0,
            0,
        )),
        IORING_OP_RECV => sys_result(linux_socket::sys_recvfrom(
            sqe.fd as u64,
            sqe.addr,
            sqe.len as u64,
            sqe.op_flags as u64,
            0,
            0,
        )),
        IORING_OP_FSYNC => match vfs::sys_fsync(sqe.fd) {
            Ok(_) => 0,
            Err(e) => errno_i32(e),
        },
        IORING_OP_CLOSE => {
            let fd = sqe.fd;
            if let Some(result) = linux_socket::close_if_socket(fd) {
                match result {
                    Ok(_) => 0,
                    Err(e) => errno_i32(e),
                }
            } else if let Some(result) = close_if_uring(fd) {
                match result {
                    Ok(_) => 0,
                    Err(e) => errno_i32(e),
                }
            } else {
                match vfs::sys_close(fd) {
                    Ok(_) => 0,
                    Err(e) => errno_i32(e),
                }
            }
        }
        _ => errno_i32(SyscallError::NotImplemented),
    }
}

/// SYS_IO_URING_ENTER(426): submit SQEs and post completions.
pub fn sys_enter(
    fd: u64,
    to_submit: u64,
    min_complete: u64,
    _flags: u64,
    _sig: u64,
) -> Result<u64, SyscallError> {
    const ETIME: i32 = -62;
    let fd = u32::try_from(fd).map_err(|_| SyscallError::BadHandle)?;
    let ring = lookup_ring(fd)?;
    let to_submit = u32::try_from(to_submit).unwrap_or(u32::MAX);
    let min_complete = u32::try_from(min_complete).unwrap_or(u32::MAX);

    let sq_virt = ring.sq_virt();
    let cq_virt = ring.cq_virt();
    let sqes_virt = ring.sqes_virt();

    let sq_head = u32_at(sq_virt, SQ_HEAD_OFF);
    let sq_tail = u32_at(sq_virt, SQ_TAIL_OFF);
    let cq_head = u32_at(cq_virt, CQ_HEAD_OFF);
    let mut cq_tail = u32_at(cq_virt, CQ_TAIL_OFF);

    let sq_mask = ring.entries - 1;
    let cq_mask = ring.cq_entries - 1;
    let mut now = crate::syscall::time::current_time_ns();

    // Deliver expired pending timeouts first.
    for user_data in ring.take_expired_timeouts(now) {
        if cq_tail.wrapping_sub(cq_head) < ring.cq_entries {
            write_cqe(cq_virt, cq_tail & cq_mask, user_data, ETIME, 0);
            cq_tail = cq_tail.wrapping_add(1);
        }
    }

    let available = sq_tail
        .wrapping_sub(sq_head)
        .min(to_submit)
        .min(ring.entries);
    let mut submitted = 0u32;
    for i in 0..available {
        let pos = sq_head.wrapping_add(i) & sq_mask;
        let sqe_index = u32_at(sq_virt, SQ_ARRAY_OFF + (pos as u64) * 4) & sq_mask;
        let sqe_ptr = sqes_virt + (sqe_index as u64) * 64;
        // SAFETY: SQEs live in kernel-owned contiguous frames mapped into the
        // process; the index is masked to the ring geometry above.
        let sqe =
            unsafe { core::ptr::read_volatile(sqe_ptr as *const crate::async_io::ops::AsyncSqe) };
        if sqe.opcode == IORING_OP_TIMEOUT {
            let res = match parse_timeout_ns(sqe.addr) {
                Ok(0) => ETIME,
                Ok(ns) => {
                    ring.add_timeout(sqe.user_data, now.saturating_add(ns));
                    submitted += 1;
                    continue;
                }
                Err(e) => errno_i32(e),
            };
            if cq_tail.wrapping_sub(cq_head) < ring.cq_entries {
                write_cqe(cq_virt, cq_tail & cq_mask, sqe.user_data, res, 0);
                cq_tail = cq_tail.wrapping_add(1);
            }
            submitted += 1;
            continue;
        }
        let res = dispatch_one(&sqe);
        if cq_tail.wrapping_sub(cq_head) < ring.cq_entries {
            write_cqe(cq_virt, cq_tail & cq_mask, sqe.user_data, res, 0);
            cq_tail = cq_tail.wrapping_add(1);
        }
        submitted += 1;
    }

    if min_complete > 0 && cq_tail.wrapping_sub(cq_head) < min_complete {
        if let Some(deadline) = ring.next_timeout_deadline() {
            while now < deadline && !crate::process::has_pending_signals() {
                crate::process::yield_task();
                now = crate::syscall::time::current_time_ns();
            }
            for user_data in ring.take_expired_timeouts(now) {
                if cq_tail.wrapping_sub(cq_head) < ring.cq_entries {
                    write_cqe(cq_virt, cq_tail & cq_mask, user_data, ETIME, 0);
                    cq_tail = cq_tail.wrapping_add(1);
                }
            }
        }
    }

    if submitted != 0 {
        fence(Ordering::Release);
        write_u32_at(sq_virt, SQ_HEAD_OFF, sq_head.wrapping_add(submitted));
    }
    if cq_tail != u32_at(cq_virt, CQ_TAIL_OFF) {
        fence(Ordering::Release);
        write_u32_at(cq_virt, CQ_TAIL_OFF, cq_tail);
    }
    Ok(submitted as u64)
}

/// SYS_IO_URING_REGISTER(427): register buffers/files on the ring.
pub fn sys_register(fd: u64, opcode: u64, arg: u64, nr_args: u64) -> Result<u64, SyscallError> {
    let fd = u32::try_from(fd).map_err(|_| SyscallError::BadHandle)?;
    let ring = lookup_ring(fd)?;
    let opcode = u32::try_from(opcode).map_err(|_| SyscallError::InvalidArgument)?;
    let nr_args = u32::try_from(nr_args).map_err(|_| SyscallError::InvalidArgument)?;
    if nr_args > MAX_REGISTER_ENTRIES {
        return Err(SyscallError::InvalidArgument);
    }
    match opcode {
        IORING_REGISTER_BUFFERS => {
            if nr_args == 0 {
                ring.registered_buffers.lock().clear();
                return Ok(0);
            }
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let iovs = read_iovs(arg, nr_args)?;
            *ring.registered_buffers.lock() = iovs;
            Ok(0)
        }
        IORING_UNREGISTER_BUFFERS => {
            if nr_args != 0 || arg != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            ring.registered_buffers.lock().clear();
            Ok(0)
        }
        IORING_REGISTER_FILES => {
            if nr_args == 0 {
                ring.registered_files.lock().clear();
                return Ok(0);
            }
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let mut files = Vec::new();
            files
                .try_reserve(nr_args as usize)
                .map_err(|_| SyscallError::OutOfMemory)?;
            for i in 0..nr_args {
                let p = arg.checked_add(i as u64 * 4).ok_or(SyscallError::Fault)?;
                let raw = UserSliceRead::new(p, 4)?.read_to_vec()?;
                let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
                files.push(fd);
            }
            *ring.registered_files.lock() = files;
            Ok(0)
        }
        IORING_UNREGISTER_FILES => {
            if nr_args != 0 || arg != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            ring.registered_files.lock().clear();
            Ok(0)
        }
        IORING_REGISTER_FILES_UPDATE => Ok(0),
        _ => Err(SyscallError::NotImplemented),
    }
}

/// Socket-like close path for an io_uring fd. `None` if not a ring fd.
pub fn close_if_uring(fd: u32) -> Option<Result<u64, SyscallError>> {
    let task = current_task_clone()?;
    let ring = task.process.linux_io_urings.lock().remove(fd)?;
    drop(ring);
    Some(vfs::sys_close(fd).map(|_| 0))
}

/// Return physical page addresses and mapping capability ids for `mmap` on a
/// ring fd, if `fd` is one.
pub fn mmap_frames(
    fd: u32,
    offset: u64,
    len: u64,
) -> Result<Option<(Vec<u64>, Vec<crate::capability::CapId>)>, SyscallError> {
    let Some(task) = current_task_clone() else {
        return Ok(None);
    };
    let ring = { task.process.linux_io_urings.lock().get(fd) };
    match ring {
        Some(ring) => ring.frames_for_mmap(offset, len).map(Some),
        None => Ok(None),
    }
}

/// Record the mapping capability ids after `mmap` installed the ring pages.
pub fn note_mapping(fd: u32, caps: Vec<crate::capability::CapId>) {
    let Some(task) = current_task_clone() else {
        return;
    };
    let ring = { task.process.linux_io_urings.lock().get(fd) };
    if let Some(ring) = ring {
        ring.note_mapping(caps);
    }
}
