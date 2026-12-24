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
//! CQ ring with head/tail/mask/entries/overflow/cqes. Submissions complete
//! inline when they can make progress; operations that would block (or carry
//! `IOSQE_ASYNC`) are parked in a per-ring async queue and retried by
//! `io_uring_enter` and by the post-switch deferred worker;
//! `IORING_SETUP_SQPOLL` rings use a dedicated kernel polling thread with
//! `SQ_AFF` affinity and idle/`IORING_SQ_NEED_WAKEUP` sleep-wake semantics.
//! `IORING_SETUP_IOPOLL` READ/WRITE on an `O_DIRECT` `/dev/sda` handle use the
//! AHCI hardware-polled path: submission posts the command and parks the
//! request, and completions are reaped only by
//! `io_uring_enter(..., IORING_ENTER_GETEVENTS, ...)`. Other opcodes (e.g.
//! NOP) and unsupported devices keep the software hold/fail-closed behavior.
//! Linked SQEs,
//! `IORING_OP_LINK_TIMEOUT`, `IORING_OP_ASYNC_CANCEL` and advanced opcodes
//! (`ACCEPT`, `CONNECT`, `OPENAT`, `OPENAT2`, `STATX`) are supported.

use alloc::{sync::{Arc, Weak}, vec::Vec};

use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        current_task_clone,
        linux_io_uring::{
            LinuxIoUring, LinkTimeout, PendingOp, SqpollControl, CQ_CQES_OFF,
            CQ_ENTRIES_OFF, CQ_HEAD_OFF, CQ_MASK_OFF, CQ_OVERFLOW_OFF, CQ_TAIL_OFF, SQ_ARRAY_OFF,
            SQ_DROPPED_OFF, SQ_ENTRIES_OFF, SQ_FLAGS_OFF, SQ_HEAD_OFF, SQ_MASK_OFF, SQ_TAIL_OFF,
        },
    },
    syscall::{error::SyscallError, linux, linux_socket},
    vfs::{self, OpenFlags},
};
use core::sync::atomic::{fence, Ordering};
use strat9_abi::linux::io_uring as uring;

pub use crate::process::linux_io_uring::{has_active_rings, has_sqpoll_rings};

const PARAMS_SIZE: usize = 120;
const MAX_REGISTER_ENTRIES: u32 = 1024;

const ETIME: i32 = -62;
const MSG_DONTWAIT: u32 = 0x40;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;

enum Attempt {
    Done(i32),
    WouldBlock,
    /// Hardware-polled IOPOLL op newly submitted on an AHCI port token.
    Polled(u8, crate::vfs::scheme::DynScheme),
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(buf: &mut [u8], off: usize, value: u64) {
    buf[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

fn read_u32(raw: &[u8], off: usize) -> Option<u32> {
    raw.get(off..off + 4)
        .map(|b| u32::from_le_bytes(b.try_into().unwrap()))
}

fn errno_i32(err: SyscallError) -> i32 {
    (err.to_raw() as i64) as i32
}

fn canceled() -> i32 {
    errno_i32(SyscallError::Canceled)
}

fn not_found() -> i32 {
    errno_i32(SyscallError::NotFound)
}

fn invalid() -> i32 {
    errno_i32(SyscallError::InvalidArgument)
}

fn lookup_ring(fd: u32) -> Result<alloc::sync::Arc<LinuxIoUring>, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let ring = task.process.linux_io_urings.lock().get(fd);
    ring.ok_or(SyscallError::BadHandle)
}

fn open_placeholder() -> Result<u32, SyscallError> {
    vfs::open("/dev/null", OpenFlags::READ | OpenFlags::WRITE)
}

fn cpu_is_online(cpu: u32) -> bool {
    let mut indices = [0usize; crate::arch::percpu::MAX_CPUS];
    let count = crate::arch::percpu::online_cpu_indices(&mut indices);
    indices[..count].iter().any(|index| *index as u32 == cpu)
}

/// SYS_IO_URING_SETUP(425): create an io_uring instance and return its fd.
pub fn sys_setup(entries: u64, params_ptr: u64) -> Result<u64, SyscallError> {
    if params_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let entries_u32 = u32::try_from(entries).map_err(|_| SyscallError::InvalidArgument)?;
    let in_raw = UserSliceRead::new(params_ptr, 40)?.read_to_vec()?;
    let setup_flags = read_u32(&in_raw, 8).ok_or(SyscallError::Fault)?;
    let sq_thread_cpu = read_u32(&in_raw, 12).ok_or(SyscallError::Fault)?;
    let raw_idle = read_u32(&in_raw, 16).ok_or(SyscallError::Fault)?;
    let supported = uring::IORING_SETUP_IOPOLL
        | uring::IORING_SETUP_SQPOLL
        | uring::IORING_SETUP_SQ_AFF;
    if setup_flags & !supported != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let sqpoll = setup_flags & uring::IORING_SETUP_SQPOLL != 0;
    let sq_aff = setup_flags & uring::IORING_SETUP_SQ_AFF != 0;
    if sq_aff && !sqpoll {
        return Err(SyscallError::InvalidArgument);
    }
    let sq_thread_idle = if sqpoll {
        if raw_idle == 0 {
            1000
        } else {
            raw_idle
        }
    } else {
        0
    };
    let sq_thread_cpu = if sqpoll && sq_aff {
        if !cpu_is_online(sq_thread_cpu) {
            return Err(SyscallError::InvalidArgument);
        }
        sq_thread_cpu
    } else {
        0
    };
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let ring = LinuxIoUring::create(
        task.pid,
        entries_u32,
        setup_flags,
        sq_thread_cpu,
        sq_thread_idle,
    )?;
    if let Some(control) = ring.sqpoll_control() {
        let weak = Arc::downgrade(&ring);
        let owner_process = task.process.clone();
        let control_for_tid = control.clone();
        let affinity_cpu = if sq_aff {
            Some(sq_thread_cpu as usize)
        } else {
            None
        };
        let name = alloc::format!("io_uring-sqpoll-{}", ring.id);
        let tid = crate::process::kthread::spawn_with_process(
            &name,
            owner_process,
            crate::process::TaskPriority::Normal,
            affinity_cpu,
            move || sqpoll_thread_main(weak, control),
        )
        .map_err(|_| SyscallError::OutOfMemory)?;
        if let Some(task) = crate::process::get_task_by_id(tid) {
            control_for_tid.set_thread_tid(task.tid as u64);
        }
    }

    let fd = open_placeholder()?;
    task.process.linux_io_urings.lock().insert(fd, ring.clone());

    let mut params = [0u8; PARAMS_SIZE];
    put_u32(&mut params, 0, ring.entries);
    put_u32(&mut params, 4, ring.cq_entries);
    put_u32(&mut params, 8, setup_flags);
    put_u32(&mut params, 12, sq_thread_cpu);
    put_u32(&mut params, 16, sq_thread_idle);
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
    // The SQPOLL kthread may have been created long enough before this point
    // for its idle timer to expire (e.g. slow serial/task creation); arm a
    // fresh activity window and wake it so the first submitted SQEs are not
    // missed while NEED_WAKEUP is set.
    ring.arm_sqpoll_activity();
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

fn write_cqe(cq_virt: u64, idx: u32, user_data: u64, res: i32, flags: u32) {
    let base = cq_virt + CQ_CQES_OFF + (idx as u64) * 16;
    unsafe {
        core::ptr::write_volatile(base as *mut u64, user_data);
        core::ptr::write_volatile((base + 8) as *mut i32, res);
        core::ptr::write_volatile((base + 12) as *mut u32, flags);
    }
}

struct CqWriter<'a> {
    ring: &'a LinuxIoUring,
    cq_virt: u64,
    cq_mask: u32,
    cq_entries: u32,
    cq_head: u32,
    cq_tail: u32,
    hold_iopoll: bool,
}

impl<'a> CqWriter<'a> {
    fn new(ring: &'a LinuxIoUring, reaping_iopoll: bool) -> Self {
        let cq_virt = ring.cq_virt();
        Self {
            ring,
            cq_virt,
            cq_mask: ring.cq_entries - 1,
            cq_entries: ring.cq_entries,
            cq_head: u32_at(cq_virt, CQ_HEAD_OFF),
            cq_tail: u32_at(cq_virt, CQ_TAIL_OFF),
            hold_iopoll: ring.is_iopoll() && !reaping_iopoll,
        }
    }

    fn pending(&self) -> u32 {
        self.cq_tail.wrapping_sub(self.cq_head)
    }

    fn push_raw(&mut self, user_data: u64, res: i32, flags: u32) {
        if self.cq_tail.wrapping_sub(self.cq_head) < self.cq_entries {
            write_cqe(
                self.cq_virt,
                self.cq_tail & self.cq_mask,
                user_data,
                res,
                flags,
            );
            self.cq_tail = self.cq_tail.wrapping_add(1);
        } else {
            let overflow = u32_at(self.cq_virt, CQ_OVERFLOW_OFF).wrapping_add(1);
            write_u32_at(self.cq_virt, CQ_OVERFLOW_OFF, overflow);
        }
    }

    fn push(&mut self, user_data: u64, res: i32, flags: u32) {
        if self.hold_iopoll {
            self.ring
                .deferred_cqes
                .lock()
                .push((user_data, res, flags));
        } else {
            self.push_raw(user_data, res, flags);
        }
    }

    fn flush_deferred(&mut self) {
        let items = {
            let mut guard = self.ring.deferred_cqes.lock();
            core::mem::take(&mut *guard)
        };
        for (user_data, res, flags) in items {
            self.push_raw(user_data, res, flags);
        }
    }

    fn finish(self) {
        if self.cq_tail != u32_at(self.cq_virt, CQ_TAIL_OFF) {
            fence(Ordering::Release);
            write_u32_at(self.cq_virt, CQ_TAIL_OFF, self.cq_tail);
        }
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

fn attempt(result: Result<u64, SyscallError>) -> Attempt {
    match result {
        Ok(n) => Attempt::Done(n.min(i32::MAX as u64) as i32),
        Err(SyscallError::Again) => Attempt::WouldBlock,
        Err(e) => Attempt::Done(errno_i32(e)),
    }
}

fn readiness_blocks(fd: u32, events: i16) -> bool {
    if !linux_socket::is_socket(fd) {
        return false;
    }
    let mask = linux_socket::poll_fd_events(fd, events);
    mask & events == 0
}

fn do_rw(sqe: &crate::async_io::ops::AsyncSqe, write: bool) -> Attempt {
    let fd = sqe.fd;
    if sqe.off == u64::MAX {
        if linux_socket::is_socket(fd) {
            let events = if write { POLLOUT } else { POLLIN };
            if readiness_blocks(fd, events) {
                return Attempt::WouldBlock;
            }
            let r = if write {
                linux::linux_write_one(fd, sqe.addr, sqe.len as u64)
            } else {
                linux::linux_read_one(fd, sqe.addr, sqe.len as u64)
            };
            return attempt(r);
        }
        let r = if write {
            vfs::sys_write(fd, sqe.addr, sqe.len as u64)
        } else {
            vfs::sys_read(fd, sqe.addr, sqe.len as u64)
        };
        return match r {
            Ok(n) => Attempt::Done(n.min(i32::MAX as u64) as i32),
            Err(e) => Attempt::Done(errno_i32(e)),
        };
    }
    let r = if write {
        vfs::sys_pwrite(fd, sqe.addr, sqe.len as u64, sqe.off)
    } else {
        vfs::sys_pread(fd, sqe.addr, sqe.len as u64, sqe.off)
    };
    match r {
        Ok(n) => Attempt::Done(n.min(i32::MAX as u64) as i32),
        Err(e) => Attempt::Done(errno_i32(e)),
    }
}

fn do_rwv(sqe: &crate::async_io::ops::AsyncSqe, write: bool) -> Attempt {
    if sqe.off == u64::MAX && linux_socket::is_socket(sqe.fd) {
        let events = if write { POLLOUT } else { POLLIN };
        if readiness_blocks(sqe.fd, events) {
            return Attempt::WouldBlock;
        }
        let r = if write {
            linux::linux_writev(sqe.fd, sqe.addr, sqe.len as u64)
        } else {
            linux::linux_readv(sqe.fd, sqe.addr, sqe.len as u64)
        };
        return attempt(r);
    }
    let iovs = match read_iovs(sqe.addr, sqe.len) {
        Ok(v) => v,
        Err(e) => return Attempt::Done(errno_i32(e)),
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
                    return match e {
                        SyscallError::Again => Attempt::WouldBlock,
                        other => Attempt::Done(errno_i32(other)),
                    };
                }
                break;
            }
        }
    }
    Attempt::Done(total.min(i32::MAX as u64) as i32)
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

fn resolve_fixed_file(ring: &LinuxIoUring, index: u32) -> Option<u32> {
    match ring
        .registered_files
        .lock()
        .get(index as usize)
        .copied()
    {
        Some(fd) if fd >= 0 => Some(fd as u32),
        _ => None,
    }
}

fn fd_exists(fd: u32) -> bool {
    current_task_clone()
        .map(|task| task.process.fd_table.lock().contains(fd))
        .unwrap_or(false)
}

fn do_fallocate(sqe: &crate::async_io::ops::AsyncSqe) -> Attempt {
    // Linux io_uring FALLOCATE SQE layout (liburing io_uring_prep_fallocate):
    // sqe->len carries the mode flags and sqe->addr carries the length.
    let mode = sqe.len;
    let length = sqe.addr;
    match crate::vfs::fallocate(sqe.fd, mode, sqe.off, length) {
        Ok(()) => Attempt::Done(0),
        Err(err) => Attempt::Done(errno_i32(err)),
    }
}

fn do_splice(
    ring: &LinuxIoUring,
    sqe: &crate::async_io::ops::AsyncSqe,
) -> Attempt {
    let fd_in = if sqe.op_flags & uring::SPLICE_F_FD_IN_FIXED != 0 {
        match resolve_fixed_file(ring, sqe.splice_fd_in) {
            Some(fd) => fd,
            None => return Attempt::Done(errno_i32(SyscallError::BadHandle)),
        }
    } else {
        sqe.splice_fd_in
    };
    let splice_flags = sqe.op_flags & !uring::SPLICE_F_FD_IN_FIXED;
    match crate::vfs::splice(
        fd_in,
        sqe.fd,
        sqe.addr,
        sqe.off,
        sqe.len as usize,
        splice_flags,
    ) {
        Ok(n) => Attempt::Done(n.min(i32::MAX as u64) as i32),
        Err(SyscallError::Again) => {
            if splice_flags & strat9_abi::linux::SPLICE_F_NONBLOCK != 0 {
                Attempt::Done(errno_i32(SyscallError::Again))
            } else {
                Attempt::WouldBlock
            }
        }
        Err(err) => Attempt::Done(errno_i32(err)),
    }
}

fn do_tee(ring: &LinuxIoUring, sqe: &crate::async_io::ops::AsyncSqe) -> Attempt {
    let allowed = strat9_abi::linux::SPLICE_F_MOVE
        | strat9_abi::linux::SPLICE_F_NONBLOCK
        | strat9_abi::linux::SPLICE_F_MORE
        | strat9_abi::linux::SPLICE_F_GIFT;
    let tee_flags = sqe.op_flags & !uring::SPLICE_F_FD_IN_FIXED;
    if tee_flags & !allowed != 0 {
        return Attempt::Done(errno_i32(SyscallError::InvalidArgument));
    }
    let task = match current_task_clone() {
        Some(task) => task,
        None => return Attempt::Done(errno_i32(SyscallError::PermissionDenied)),
    };
    let fd_in = if sqe.op_flags & uring::SPLICE_F_FD_IN_FIXED != 0 {
        match resolve_fixed_file(ring, sqe.splice_fd_in) {
            Some(fd) => fd,
            None => return Attempt::Done(errno_i32(SyscallError::BadHandle)),
        }
    } else {
        sqe.splice_fd_in
    };
    let in_file = match task.process.fd_table.lock().get(fd_in) {
        Ok(file) => file,
        Err(err) => return Attempt::Done(errno_i32(err)),
    };
    let out_file = match task.process.fd_table.lock().get(sqe.fd) {
        Ok(file) => file,
        Err(err) => return Attempt::Done(errno_i32(err)),
    };
    match crate::vfs::pipe_tee_files(&in_file, &out_file, sqe.len as usize) {
        Some(Ok(n)) => Attempt::Done(n.min(i32::MAX as usize) as i32),
        Some(Err(SyscallError::Again)) => {
            if tee_flags & strat9_abi::linux::SPLICE_F_NONBLOCK != 0 {
                Attempt::Done(errno_i32(SyscallError::Again))
            } else {
                Attempt::WouldBlock
            }
        }
        Some(Err(err)) => Attempt::Done(errno_i32(err)),
        None => Attempt::Done(errno_i32(SyscallError::InvalidArgument)),
    }
}

fn apply_files_update(
    ring: &LinuxIoUring,
    offset: u32,
    fds_ptr: u64,
    nr_args: u32,
) -> Result<(), SyscallError> {
    if nr_args == 0 {
        return Ok(());
    }
    if nr_args > MAX_REGISTER_ENTRIES || fds_ptr == 0 {
        return Err(if fds_ptr == 0 {
            SyscallError::Fault
        } else {
            SyscallError::InvalidArgument
        });
    }
    let end = (offset as usize)
        .checked_add(nr_args as usize)
        .ok_or(SyscallError::InvalidArgument)?;
    if end > ring.registered_files.lock().len() {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut updates = Vec::new();
    updates
        .try_reserve(nr_args as usize)
        .map_err(|_| SyscallError::OutOfMemory)?;
    for i in 0..nr_args {
        let p = fds_ptr
            .checked_add(i as u64 * 4)
            .ok_or(SyscallError::Fault)?;
        let raw = UserSliceRead::new(p, 4)?.read_to_vec()?;
        let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        if fd == uring::IORING_REGISTER_FILES_SKIP || fd == -1 {
            updates.push(fd);
        } else if fd >= 0 {
            if !task.process.fd_table.lock().contains(fd as u32) {
                return Err(SyscallError::BadHandle);
            }
            updates.push(fd);
        } else {
            return Err(SyscallError::InvalidArgument);
        }
    }
    let mut files = ring.registered_files.lock();
    if end > files.len() {
        return Err(SyscallError::InvalidArgument);
    }
    for (i, fd) in updates.into_iter().enumerate() {
        if fd != uring::IORING_REGISTER_FILES_SKIP {
            files[offset as usize + i] = fd;
        }
    }
    Ok(())
}

fn fixed_buffer_valid(ring: &LinuxIoUring, sqe: &crate::async_io::ops::AsyncSqe) -> bool {
    let buffers = ring.registered_buffers.lock();
    let Some(&(base, len)) = buffers.get(sqe.buf_index as usize) else {
        return false;
    };
    let Some(end) = sqe.addr.checked_add(sqe.len as u64) else {
        return false;
    };
    let Some(buffer_end) = base.checked_add(len) else {
        return false;
    };
    sqe.addr >= base && end <= buffer_end
}

fn dispatch_iopoll_rw(sqe: &crate::async_io::ops::AsyncSqe, write: bool) -> Attempt {
    let task = match current_task_clone() {
        Some(task) => task,
        None => return Attempt::Done(errno_i32(SyscallError::PermissionDenied)),
    };
    let file = match task.process.fd_table.lock().get(sqe.fd) {
        Ok(file) => file,
        Err(err) => return Attempt::Done(errno_i32(err)),
    };
    let flags = file.open_flags();
    if !flags.contains(OpenFlags::DIRECT) {
        // Linux rejects IOPOLL file I/O without O_DIRECT.
        return Attempt::Done(invalid());
    }
    if (write && !flags.contains(OpenFlags::WRITE))
        || (!write && !flags.contains(OpenFlags::READ))
    {
        return Attempt::Done(errno_i32(SyscallError::PermissionDenied));
    }
    if sqe.off == u64::MAX {
        return Attempt::Done(invalid());
    }
    let len = sqe.len as usize;
    let result = if write {
        file.scheme()
            .polled_write(file.file_id(), sqe.off, sqe.addr, len)
    } else {
        file.scheme()
            .polled_read(file.file_id(), sqe.off, sqe.addr, len)
    };
    match result {
        Ok(crate::vfs::scheme::PolledIoOutcome::Completed(n)) => Attempt::Done(n),
        Ok(crate::vfs::scheme::PolledIoOutcome::InFlight(token)) => match u8::try_from(token) {
            Ok(port) => Attempt::Polled(port, file.scheme().clone()),
            Err(_) => Attempt::Done(invalid()),
        },
        Err(SyscallError::NotImplemented) => {
            Attempt::Done(errno_i32(SyscallError::NotSupported))
        }
        Err(SyscallError::Again) => Attempt::WouldBlock,
        Err(err) => Attempt::Done(errno_i32(err)),
    }
}

fn dispatch_one(ring: &LinuxIoUring, sqe: &crate::async_io::ops::AsyncSqe) -> Attempt {
    let mut effective = *sqe;
    if effective.opcode != uring::IORING_OP_FILES_UPDATE
        && effective.flags & uring::IOSQE_FIXED_FILE != 0
    {
        let fixed_fd = ring
            .registered_files
            .lock()
            .get(effective.fd as usize)
            .copied();
        match fixed_fd {
            Some(fd) if fd >= 0 => {
                effective.fd = fd as u32;
                effective.flags &= !uring::IOSQE_FIXED_FILE;
            }
            _ => return Attempt::Done(errno_i32(SyscallError::BadHandle)),
        }
    }
    let sqe = &effective;
    if ring.is_iopoll() {
        match sqe.opcode {
            uring::IORING_OP_READ => return dispatch_iopoll_rw(sqe, false),
            uring::IORING_OP_WRITE => return dispatch_iopoll_rw(sqe, true),
            uring::IORING_OP_READ_FIXED => {
                if !fixed_buffer_valid(ring, sqe) {
                    return Attempt::Done(errno_i32(SyscallError::Fault));
                }
                return dispatch_iopoll_rw(sqe, false);
            }
            uring::IORING_OP_WRITE_FIXED => {
                if !fixed_buffer_valid(ring, sqe) {
                    return Attempt::Done(errno_i32(SyscallError::Fault));
                }
                return dispatch_iopoll_rw(sqe, true);
            }
            _ => {}
        }
    }
    match sqe.opcode {
        uring::IORING_OP_NOP => Attempt::Done(0),
        uring::IORING_OP_READ_FIXED => {
            if !fixed_buffer_valid(ring, sqe) {
                return Attempt::Done(errno_i32(SyscallError::Fault));
            }
            do_rw(sqe, false)
        }
        uring::IORING_OP_WRITE_FIXED => {
            if !fixed_buffer_valid(ring, sqe) {
                return Attempt::Done(errno_i32(SyscallError::Fault));
            }
            do_rw(sqe, true)
        }
        uring::IORING_OP_READ => do_rw(sqe, false),
        uring::IORING_OP_WRITE => do_rw(sqe, true),
        uring::IORING_OP_READV => do_rwv(sqe, false),
        uring::IORING_OP_WRITEV => do_rwv(sqe, true),
        uring::IORING_OP_POLL_ADD => {
            let events = (sqe.op_flags & 0xffff) as i16;
            let mask = linux_socket::poll_fd_events(sqe.fd, events);
            if events != 0 && mask & events == 0 {
                Attempt::WouldBlock
            } else {
                Attempt::Done(mask as i32)
            }
        }
        uring::IORING_OP_POLL_REMOVE | uring::IORING_OP_TIMEOUT_REMOVE => Attempt::Done(0),
        uring::IORING_OP_SYNC_FILE_RANGE => match vfs::sys_fsync(sqe.fd) {
            Ok(_) => Attempt::Done(0),
            Err(e) => Attempt::Done(errno_i32(e)),
        },
        uring::IORING_OP_FALLOCATE => do_fallocate(sqe),
        uring::IORING_OP_FILES_UPDATE => {
            match apply_files_update(ring, sqe.fd, sqe.addr, sqe.len) {
                Ok(()) => Attempt::Done(0),
                Err(e) => Attempt::Done(errno_i32(e)),
            }
        }
        uring::IORING_OP_FADVISE => {
            if fd_exists(sqe.fd) {
                Attempt::Done(0)
            } else {
                Attempt::Done(errno_i32(SyscallError::BadHandle))
            }
        }
        uring::IORING_OP_MADVISE => Attempt::Done(0),
        uring::IORING_OP_SPLICE => do_splice(ring, sqe),
        uring::IORING_OP_TEE => do_tee(ring, sqe),
        uring::IORING_OP_SHUTDOWN => attempt(linux_socket::sys_shutdown(
            sqe.fd as u64,
            sqe.len as u64,
        )),
        uring::IORING_OP_SENDMSG => {
            if readiness_blocks(sqe.fd, POLLOUT) {
                return Attempt::WouldBlock;
            }
            attempt(linux_socket::sys_sendmsg(
                sqe.fd as u64,
                sqe.addr,
                (sqe.op_flags | MSG_DONTWAIT) as u64,
            ))
        }
        uring::IORING_OP_RECVMSG => {
            if readiness_blocks(sqe.fd, POLLIN) {
                return Attempt::WouldBlock;
            }
            attempt(linux_socket::sys_recvmsg(
                sqe.fd as u64,
                sqe.addr,
                (sqe.op_flags | MSG_DONTWAIT) as u64,
            ))
        }
        uring::IORING_OP_SEND => {
            if readiness_blocks(sqe.fd, POLLOUT) {
                return Attempt::WouldBlock;
            }
            attempt(linux_socket::sys_sendto(
                sqe.fd as u64,
                sqe.addr,
                sqe.len as u64,
                (sqe.op_flags | MSG_DONTWAIT) as u64,
                0,
                0,
            ))
        }
        uring::IORING_OP_RECV => {
            if readiness_blocks(sqe.fd, POLLIN) {
                return Attempt::WouldBlock;
            }
            attempt(linux_socket::sys_recvfrom(
                sqe.fd as u64,
                sqe.addr,
                sqe.len as u64,
                (sqe.op_flags | MSG_DONTWAIT) as u64,
                0,
                0,
            ))
        }
        uring::IORING_OP_ACCEPT => {
            if readiness_blocks(sqe.fd, POLLIN) {
                return Attempt::WouldBlock;
            }
            attempt(linux_socket::sys_accept(
                sqe.fd as u64,
                sqe.addr,
                sqe.off,
                sqe.op_flags as u64,
            ))
        }
        uring::IORING_OP_CONNECT => attempt(linux_socket::sys_connect(
            sqe.fd as u64,
            sqe.addr,
            sqe.off as u32,
        )),
        uring::IORING_OP_OPENAT => attempt(linux::linux_openat(
            sqe.fd as u64,
            sqe.addr,
            sqe.op_flags as u64,
        )),
        uring::IORING_OP_OPENAT2 => attempt(linux::linux_openat2(
            sqe.fd as u64,
            sqe.addr,
            sqe.off,
            sqe.len as u64,
        )),
        uring::IORING_OP_STATX => attempt(linux::linux_statx(
            sqe.fd as u64,
            sqe.addr,
            sqe.op_flags as u64,
            sqe.len as u64,
            sqe.off,
        )),
        uring::IORING_OP_FSYNC => match vfs::sys_fsync(sqe.fd) {
            Ok(_) => Attempt::Done(0),
            Err(e) => Attempt::Done(errno_i32(e)),
        },
        uring::IORING_OP_CLOSE => {
            let fd = sqe.fd;
            if let Some(result) = linux_socket::close_if_socket(fd) {
                match result {
                    Ok(_) => Attempt::Done(0),
                    Err(e) => Attempt::Done(errno_i32(e)),
                }
            } else if let Some(result) = close_if_uring(fd) {
                match result {
                    Ok(_) => Attempt::Done(0),
                    Err(e) => Attempt::Done(errno_i32(e)),
                }
            } else {
                match vfs::sys_close(fd) {
                    Ok(_) => Attempt::Done(0),
                    Err(e) => Attempt::Done(errno_i32(e)),
                }
            }
        }
        _ => Attempt::Done(errno_i32(SyscallError::NotImplemented)),
    }
}

fn is_hw_iopoll_opcode(opcode: u8) -> bool {
    matches!(
        opcode,
        uring::IORING_OP_READ
            | uring::IORING_OP_WRITE
            | uring::IORING_OP_READ_FIXED
            | uring::IORING_OP_WRITE_FIXED
    )
}

fn try_pending(ring: &LinuxIoUring, op: &PendingOp, now: u64) -> Attempt {
    if op.sqe.opcode == uring::IORING_OP_TIMEOUT {
        return match op.deadline_ns {
            Some(deadline) if now >= deadline => Attempt::Done(ETIME),
            _ => Attempt::WouldBlock,
        };
    }
    if let Some(port) = op.polled_port {
        let Some(scheme) = op.polled_scheme.as_ref() else {
            return Attempt::Done(invalid());
        };
        return match scheme.poll_polled_io(port as u64) {
            Ok(Some(res)) => Attempt::Done(res),
            Ok(None) => Attempt::WouldBlock,
            Err(SyscallError::NotImplemented) => {
                Attempt::Done(errno_i32(SyscallError::NotSupported))
            }
            Err(err) => Attempt::Done(errno_i32(err)),
        };
    }
    dispatch_one(ring, &op.sqe)
}

fn retry_pending(
    ring: &LinuxIoUring,
    now: u64,
    cq: &mut CqWriter<'_>,
    reap_iopoll: bool,
) {
    let ops = {
        let mut guard = ring.pending_ops.lock();
        core::mem::take(&mut *guard)
    };
    if ops.is_empty() {
        return;
    }
    let mut remaining: Vec<PendingOp> = Vec::new();
    let mut i = 0usize;
    let mut chain_blocked = false;
    let mut drain_blocked = false;
    let mut earlier_pending = false;
    while i < ops.len() {
        let mut op = ops[i].clone();
        i += 1;
        let has_link =
            op.sqe.flags & (uring::IOSQE_IO_LINK | uring::IOSQE_IO_HARDLINK) != 0;
        let is_drain = op.sqe.flags & uring::IOSQE_IO_DRAIN != 0;
        if chain_blocked {
            remaining.push(op);
            if !has_link {
                chain_blocked = false;
            }
            earlier_pending = true;
            if is_drain {
                drain_blocked = true;
            }
            continue;
        }
        if drain_blocked {
            remaining.push(op);
            earlier_pending = true;
            continue;
        }
        if is_drain && earlier_pending {
            remaining.push(op);
            drain_blocked = true;
            continue;
        }
        // Hardware-polled IOPOLL requests must not be polled or completed
        // outside io_uring_enter(GETEVENTS).
        if !reap_iopoll
            && (op.polled_port.is_some()
                || (ring.is_iopoll() && is_hw_iopoll_opcode(op.sqe.opcode)))
        {
            remaining.push(op);
            earlier_pending = true;
            chain_blocked = has_link;
            if is_drain {
                drain_blocked = true;
            }
            continue;
        }
        if let Some(link) = op.link_timeout {
            if op.polled_port.is_none() && now >= link.deadline_ns {
                cq.push(op.sqe.user_data, canceled(), 0);
                cq.push(link.user_data, ETIME, 0);
                let mut cancel_chain = has_link;
                while cancel_chain && i < ops.len() {
                    let next = ops[i].clone();
                    i += 1;
                    cq.push(next.sqe.user_data, canceled(), 0);
                    if let Some(lt) = next.link_timeout {
                        cq.push(lt.user_data, canceled(), 0);
                    }
                    cancel_chain =
                        next.sqe.flags & (uring::IOSQE_IO_LINK | uring::IOSQE_IO_HARDLINK) != 0;
                }
                continue;
            }
        }
        match try_pending(ring, &op, now) {
            Attempt::WouldBlock => {
                remaining.push(op);
                earlier_pending = true;
                chain_blocked = has_link;
                if is_drain {
                    drain_blocked = true;
                }
            }
            Attempt::Done(res) => {
                let skip = op.sqe.flags & uring::IOSQE_CQE_SKIP_SUCCESS != 0 && res >= 0;
                if !skip {
                    cq.push(op.sqe.user_data, res, 0);
                }
                if let Some(link) = op.link_timeout {
                    cq.push(link.user_data, canceled(), 0);
                }
                if res < 0
                    && op.sqe.flags & uring::IOSQE_IO_LINK != 0
                    && op.sqe.flags & uring::IOSQE_IO_HARDLINK == 0
                {
                    let mut cancel_chain = true;
                    while cancel_chain && i < ops.len() {
                        let next = ops[i].clone();
                        i += 1;
                        cq.push(next.sqe.user_data, canceled(), 0);
                        if let Some(lt) = next.link_timeout {
                            cq.push(lt.user_data, canceled(), 0);
                        }
                        cancel_chain =
                            next.sqe.flags & (uring::IOSQE_IO_LINK | uring::IOSQE_IO_HARDLINK) != 0;
                    }
                    chain_blocked = false;
                }
            }
            Attempt::Polled(port, scheme) => {
                op.polled_port = Some(port);
                op.polled_scheme = Some(scheme);
                remaining.push(op);
                earlier_pending = true;
                chain_blocked = has_link;
                if is_drain {
                    drain_blocked = true;
                }
            }
        }
    }
    if !remaining.is_empty() {
        let mut guard = ring.pending_ops.lock();
        let mut merged = remaining;
        merged.extend(guard.drain(..));
        *guard = merged;
    }
}

fn handle_async_cancel(ring: &LinuxIoUring, sqe: &crate::async_io::ops::AsyncSqe, cq: &mut CqWriter<'_>) -> i32 {
    let target = sqe.addr;
    let removed = {
        let mut guard = ring.pending_ops.lock();
        match guard.iter().position(|op| op.sqe.user_data == target) {
            Some(pos) => {
                // In-flight hardware polled I/O cannot be aborted without
                // losing the DMA/port ownership; leave it for GETEVENTS.
                if guard[pos].polled_port.is_some() {
                    return errno_i32(SyscallError::Busy);
                }
                Some(guard.remove(pos))
            }
            None => None,
        }
    };
    if let Some(op) = removed {
        cq.push(op.sqe.user_data, canceled(), 0);
        if let Some(link) = op.link_timeout {
            cq.push(link.user_data, canceled(), 0);
        }
        return 0;
    }
    not_found()
}

fn empty_pending(sqe: crate::async_io::ops::AsyncSqe) -> PendingOp {
    PendingOp {
        sqe,
        deadline_ns: None,
        link_timeout: None,
        polled_port: None,
        polled_scheme: None,
    }
}

fn process_sqes(
    ring: &LinuxIoUring,
    sq_virt: u64,
    sqes_virt: u64,
    cq: &mut CqWriter<'_>,
    now: u64,
    to_submit: u32,
    defer_async: bool,
) -> u32 {
    let sq_mask = ring.entries - 1;
    let sq_head = u32_at(sq_virt, SQ_HEAD_OFF);
    let sq_tail = u32_at(sq_virt, SQ_TAIL_OFF);
    let available = sq_tail
        .wrapping_sub(sq_head)
        .min(to_submit)
        .min(ring.entries);
    let mut submitted = 0u32;
    let mut new_pending: Vec<PendingOp> = Vec::new();
    let mut blocked_chain_prev: Option<usize> = None;
    let mut cancel_next = false;
    let mut prev_had_link = false;
    let mut prev_success = false;
    let mut prev_failed = false;
    let had_prior_pending = ring.has_pending_ops();
    let mut drain_blocked = false;

    for i in 0..available {
        let pos = sq_head.wrapping_add(i) & sq_mask;
        let sqe_index = u32_at(sq_virt, SQ_ARRAY_OFF + (pos as u64) * 4) & sq_mask;
        let sqe_ptr = sqes_virt + (sqe_index as u64) * 64;
        // SAFETY: SQEs live in kernel-owned contiguous frames mapped into the
        // process; the index is masked to the ring geometry above.
        let sqe =
            unsafe { core::ptr::read_volatile(sqe_ptr as *const crate::async_io::ops::AsyncSqe) };
        submitted += 1;
        let has_link =
            sqe.flags & (uring::IOSQE_IO_LINK | uring::IOSQE_IO_HARDLINK) != 0;
        let hardlink = sqe.flags & uring::IOSQE_IO_HARDLINK != 0;
        let drain_flag = sqe.flags & uring::IOSQE_IO_DRAIN != 0;

        if cancel_next {
            if sqe.opcode == uring::IORING_OP_LINK_TIMEOUT {
                cq.push(sqe.user_data, canceled(), 0);
            } else {
                cq.push(sqe.user_data, canceled(), 0);
            }
            cancel_next = has_link && !hardlink;
            prev_had_link = has_link;
            prev_success = false;
            prev_failed = true;
            blocked_chain_prev = None;
            continue;
        }

        if drain_blocked {
            let idx = new_pending.len();
            new_pending.push(empty_pending(sqe));
            blocked_chain_prev = if has_link { Some(idx) } else { None };
            prev_had_link = has_link;
            prev_success = false;
            prev_failed = false;
            continue;
        }

        if let Some(pidx) = blocked_chain_prev {
            if sqe.opcode == uring::IORING_OP_LINK_TIMEOUT {
                match parse_timeout_ns(sqe.addr) {
                    Ok(ns) => {
                        new_pending[pidx].link_timeout = Some(LinkTimeout {
                            user_data: sqe.user_data,
                            deadline_ns: now.saturating_add(ns),
                        });
                    }
                    Err(e) => {
                        cq.push(sqe.user_data, errno_i32(e), 0);
                    }
                }
                blocked_chain_prev = None;
                prev_had_link = has_link;
                prev_success = false;
                prev_failed = false;
                continue;
            }
            let idx = new_pending.len();
            new_pending.push(empty_pending(sqe));
            if drain_flag {
                drain_blocked = true;
            }
            blocked_chain_prev = if has_link { Some(idx) } else { None };
            prev_had_link = has_link;
            prev_success = false;
            prev_failed = false;
            continue;
        }

        if drain_flag && (had_prior_pending || !new_pending.is_empty()) {
            let idx = new_pending.len();
            new_pending.push(empty_pending(sqe));
            drain_blocked = true;
            blocked_chain_prev = if has_link { Some(idx) } else { None };
            prev_had_link = has_link;
            prev_success = false;
            prev_failed = false;
            continue;
        }

        match sqe.opcode {
            uring::IORING_OP_LINK_TIMEOUT => {
                if !prev_had_link {
                    cq.push(sqe.user_data, invalid(), 0);
                } else {
                    // Previous linked request already completed or failed.
                    cq.push(sqe.user_data, canceled(), 0);
                }
                prev_had_link = has_link;
                prev_success = false;
                prev_failed = false;
                blocked_chain_prev = None;
            }
            uring::IORING_OP_TIMEOUT => {
                match parse_timeout_ns(sqe.addr) {
                    Ok(0) => {
                        let res = ETIME;
                        cq.push(sqe.user_data, res, 0);
                        cancel_next = has_link && !hardlink;
                        prev_had_link = has_link;
                        prev_success = false;
                        prev_failed = true;
                        blocked_chain_prev = None;
                    }
                    Ok(ns) => {
                        let idx = new_pending.len();
                        let mut op = empty_pending(sqe);
                        op.deadline_ns = Some(now.saturating_add(ns));
                        new_pending.push(op);
                        if drain_flag {
                            drain_blocked = true;
                        }
                        blocked_chain_prev = if has_link { Some(idx) } else { None };
                        prev_had_link = has_link;
                        prev_success = false;
                        prev_failed = false;
                    }
                    Err(e) => {
                        cq.push(sqe.user_data, errno_i32(e), 0);
                        cancel_next = has_link && !hardlink;
                        prev_had_link = has_link;
                        prev_success = false;
                        prev_failed = true;
                        blocked_chain_prev = None;
                    }
                }
            }
            uring::IORING_OP_ASYNC_CANCEL => {
                let res = handle_async_cancel(ring, &sqe, cq);
                let skip = sqe.flags & uring::IOSQE_CQE_SKIP_SUCCESS != 0 && res >= 0;
                if !skip {
                    cq.push(sqe.user_data, res, 0);
                }
                cancel_next = res < 0 && has_link && !hardlink;
                prev_had_link = has_link;
                prev_success = res >= 0;
                prev_failed = res < 0;
                blocked_chain_prev = None;
            }
            uring::IORING_OP_TIMEOUT_REMOVE => {
                let target = sqe.addr;
                let mut polled_busy = false;
                let removed = {
                    let mut guard = ring.pending_ops.lock();
                    match guard.iter().position(|op| op.sqe.user_data == target) {
                        Some(pos) => {
                            if guard[pos].polled_port.is_some() {
                                polled_busy = true;
                                None
                            } else {
                                Some(guard.remove(pos))
                            }
                        }
                        None => None,
                    }
                };
                let res = if polled_busy {
                    errno_i32(SyscallError::Busy)
                } else {
                    match removed {
                        Some(op) => {
                            cq.push(op.sqe.user_data, canceled(), 0);
                            if let Some(link) = op.link_timeout {
                                cq.push(link.user_data, canceled(), 0);
                            }
                            0
                        }
                        None => not_found(),
                    }
                };
                cq.push(sqe.user_data, res, 0);
                cancel_next = res < 0 && has_link && !hardlink;
                prev_had_link = has_link;
                prev_success = res >= 0;
                prev_failed = res < 0;
                blocked_chain_prev = None;
            }
            _ => {
                let defer = defer_async && sqe.flags & uring::IOSQE_ASYNC != 0;
                if defer {
                    let idx = new_pending.len();
                    new_pending.push(empty_pending(sqe));
                    if drain_flag {
                        drain_blocked = true;
                    }
                    blocked_chain_prev = if has_link { Some(idx) } else { None };
                    prev_had_link = has_link;
                    prev_success = false;
                    prev_failed = false;
                } else {
                    match dispatch_one(ring, &sqe) {
                        Attempt::WouldBlock => {
                            let idx = new_pending.len();
                            new_pending.push(empty_pending(sqe));
                            if drain_flag {
                                drain_blocked = true;
                            }
                            blocked_chain_prev = if has_link { Some(idx) } else { None };
                            prev_had_link = has_link;
                            prev_success = false;
                            prev_failed = false;
                        }
                        Attempt::Done(res) => {
                            let skip =
                                sqe.flags & uring::IOSQE_CQE_SKIP_SUCCESS != 0 && res >= 0;
                            if !skip {
                                cq.push(sqe.user_data, res, 0);
                            }
                            cancel_next = res < 0 && has_link && !hardlink;
                            prev_had_link = has_link;
                            prev_success = res >= 0;
                            prev_failed = res < 0;
                            blocked_chain_prev = None;
                        }
                        Attempt::Polled(port, scheme) => {
                            let idx = new_pending.len();
                            let mut op = empty_pending(sqe);
                            op.polled_port = Some(port);
                            op.polled_scheme = Some(scheme);
                            new_pending.push(op);
                            if drain_flag {
                                drain_blocked = true;
                            }
                            blocked_chain_prev = if has_link { Some(idx) } else { None };
                            prev_had_link = has_link;
                            prev_success = false;
                            prev_failed = false;
                        }
                    }
                }
            }
        }
    }

    if !new_pending.is_empty() {
        ring.pending_ops.lock().extend(new_pending);
    }
    if submitted != 0 {
        fence(Ordering::Release);
        write_u32_at(sq_virt, SQ_HEAD_OFF, sq_head.wrapping_add(submitted));
    }
    submitted
}

/// SYS_IO_URING_ENTER(426): submit SQEs and post completions.
pub fn sys_enter(
    fd: u64,
    to_submit: u64,
    min_complete: u64,
    flags: u64,
    _sig: u64,
) -> Result<u64, SyscallError> {
    let fd = u32::try_from(fd).map_err(|_| SyscallError::BadHandle)?;
    let ring = lookup_ring(fd)?;
    let flags = u32::try_from(flags).map_err(|_| SyscallError::InvalidArgument)?;
    if ring.is_enter_active() {
        return Err(SyscallError::Busy);
    }
    ring.set_enter_active(true);
    let to_submit = u32::try_from(to_submit).unwrap_or(u32::MAX);
    let min_complete = u32::try_from(min_complete).unwrap_or(u32::MAX);
    let reaping_iopoll = ring.is_iopoll() && flags & uring::IORING_ENTER_GETEVENTS != 0;
    let sq_virt = ring.sq_virt();
    let sqes_virt = ring.sqes_virt();
    let mut now = crate::syscall::time::current_time_ns();
    let mut cq = CqWriter::new(&ring, reaping_iopoll);
    if reaping_iopoll {
        cq.flush_deferred();
    }
    retry_pending(&ring, now, &mut cq, reaping_iopoll);

    let mut submitted = 0u32;
    if ring.is_sqpoll() {
        let wake = flags & uring::IORING_ENTER_SQ_WAKEUP != 0;
        let sq_flags = u32_at(sq_virt, SQ_FLAGS_OFF);
        if wake {
            write_u32_at(sq_virt, SQ_FLAGS_OFF, sq_flags & !uring::IORING_SQ_NEED_WAKEUP);
            ring.mark_sq_activity(now);
            if let Some(control) = ring.sqpoll_control() {
                control.kick();
            }
            // Pure wakeup returns immediately; completion waits let the
            // enter path drive the ring while the kthread is paused.
            if min_complete > 0 {
                submitted = process_sqes(
                    &ring,
                    sq_virt,
                    sqes_virt,
                    &mut cq,
                    now,
                    u32::MAX,
                    false,
                );
            }
        } else if sq_flags & uring::IORING_SQ_NEED_WAKEUP == 0
            && (to_submit > 0 || min_complete > 0)
        {
            submitted = process_sqes(
                &ring,
                sq_virt,
                sqes_virt,
                &mut cq,
                now,
                if to_submit == 0 { u32::MAX } else { to_submit },
                false,
            );
        }
        if submitted != 0 {
            ring.mark_sq_activity(now);
        }
    } else {
        submitted = process_sqes(
            &ring,
            sq_virt,
            sqes_virt,
            &mut cq,
            now,
            to_submit,
            true,
        );
    }

    if reaping_iopoll {
        // Poll hardware completions for IOPOLL SQEs submitted in this call.
        retry_pending(&ring, now, &mut cq, true);
    }

    if min_complete > 0 {
        let mut spins = 0u32;
        while cq.pending() < min_complete {
            retry_pending(&ring, now, &mut cq, reaping_iopoll);
            if cq.pending() >= min_complete {
                break;
            }
            if crate::process::has_pending_signals() {
                break;
            }
            if !ring.has_pending_ops() {
                break;
            }
            if let Some(deadline) = ring.next_deadline() {
                if now < deadline {
                    crate::process::yield_task();
                    now = crate::syscall::time::current_time_ns();
                    continue;
                }
            }
            spins = spins.saturating_add(1);
            if spins > 100_000 {
                break;
            }
            crate::process::yield_task();
            now = crate::syscall::time::current_time_ns();
        }
    }
    if reaping_iopoll {
        cq.flush_deferred();
    }
    cq.finish();
    ring.set_enter_active(false);
    Ok(submitted as u64)
}

/// Retry pending completions for non-SQPOLL rings owned by the current task.
/// Called from the post-switch deferred worker. Never yields.
fn auto_drive_ring(ring: &LinuxIoUring, now: u64) {
    // IOPOLL completions must only be reaped by io_uring_enter(GETEVENTS).
    if ring.is_enter_active()
        || ring.is_sqpoll()
        || ring.is_iopoll()
        || !ring.has_pending_ops()
    {
        return;
    }
    let mut cq = CqWriter::new(ring, false);
    retry_pending(ring, now, &mut cq, false);
    cq.finish();
}

/// Dedicated `IORING_SETUP_SQPOLL` kernel polling thread.
///
/// Runs in the ring owner's borrowed process context, consumes posted SQEs
/// and retries pending async requests. When the ring is idle for
/// `sq_thread_idle` ms it sets `IORING_SQ_NEED_WAKEUP` and sleeps until an
/// `IORING_ENTER_SQ_WAKEUP` kick or ring teardown.
fn sqpoll_thread_main(weak: Weak<LinuxIoUring>, control: Arc<SqpollControl>) {
    loop {
        if control.should_stop() {
            break;
        }
        let Some(ring) = weak.upgrade() else {
            break;
        };
        let mut now = crate::syscall::time::current_time_ns();
        if !ring.is_enter_active() {
            let mut cq = CqWriter::new(&ring, false);
            retry_pending(&ring, now, &mut cq, false);
            let sq_virt = ring.sq_virt();
            let sq_flags = u32_at(sq_virt, SQ_FLAGS_OFF);
            if sq_flags & uring::IORING_SQ_NEED_WAKEUP == 0 {
                let submitted = process_sqes(
                    &ring,
                    sq_virt,
                    ring.sqes_virt(),
                    &mut cq,
                    now,
                    u32::MAX,
                    false,
                );
                if submitted != 0 {
                    ring.mark_sq_activity(now);
                }
            }
            cq.finish();
        }
        if ring.is_enter_active() {
            drop(ring);
            crate::process::yield_task();
            continue;
        }
        now = crate::syscall::time::current_time_ns();
        let sq_virt = ring.sq_virt();
        let sq_head = u32_at(sq_virt, SQ_HEAD_OFF);
        let sq_tail = u32_at(sq_virt, SQ_TAIL_OFF);
        let sq_flags = u32_at(sq_virt, SQ_FLAGS_OFF);
        let idle_ns = (ring.sq_thread_idle as u64)
            .max(1)
            .saturating_mul(1_000_000);
        let no_work = sq_head == sq_tail && !ring.has_pending_ops();
        if no_work && now.saturating_sub(ring.last_sq_activity()) >= idle_ns {
            let seq = control.wake_seq();
            if sq_head == u32_at(sq_virt, SQ_HEAD_OFF)
                && sq_tail == u32_at(sq_virt, SQ_TAIL_OFF)
                && !ring.has_pending_ops()
                && !control.should_stop()
            {
                write_u32_at(
                    sq_virt,
                    SQ_FLAGS_OFF,
                    sq_flags | uring::IORING_SQ_NEED_WAKEUP,
                );
                if control.should_stop()
                    || control.wake_seq() != seq
                    || u32_at(sq_virt, SQ_TAIL_OFF) != sq_head
                {
                    drop(ring);
                    continue;
                }
                drop(ring);
                control.wait_for_wake(seq);
                if control.should_stop() {
                    break;
                }
                if let Some(ring) = weak.upgrade() {
                    ring.mark_sq_activity(crate::syscall::time::current_time_ns());
                }
                continue;
            }
        }
        drop(ring);
        crate::process::yield_task();
    }
}

/// Deferred-work entry point: retry async requests for non-SQPOLL rings owned
/// by the current task. SQPOLL rings are driven by their dedicated kthread.
pub fn process_current_task_rings() {
    if !has_active_rings() {
        return;
    }
    let Some(task) = current_task_clone() else {
        return;
    };
    let rings = { task.process.linux_io_urings.lock().snapshot() };
    if rings.is_empty() {
        return;
    }
    let now = crate::syscall::time::current_time_ns();
    for ring in rings {
        auto_drive_ring(&ring, now);
    }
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
        0 => {
            // IORING_REGISTER_BUFFERS
            if nr_args == 0 {
                ring.registered_buffers.lock().clear();
                return Ok(0);
            }
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let iovs = read_iovs(arg, nr_args)?;
            for &(base, len) in &iovs {
                if len != 0 && base.checked_add(len).is_none() {
                    return Err(SyscallError::InvalidArgument);
                }
            }
            *ring.registered_buffers.lock() = iovs;
            Ok(0)
        }
        1 => {
            // IORING_UNREGISTER_BUFFERS
            if nr_args != 0 || arg != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            ring.registered_buffers.lock().clear();
            Ok(0)
        }
        2 => {
            // IORING_REGISTER_FILES
            if nr_args == 0 {
                ring.registered_files.lock().clear();
                return Ok(0);
            }
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            let mut files = Vec::new();
            files
                .try_reserve(nr_args as usize)
                .map_err(|_| SyscallError::OutOfMemory)?;
            for i in 0..nr_args {
                let p = arg.checked_add(i as u64 * 4).ok_or(SyscallError::Fault)?;
                let raw = UserSliceRead::new(p, 4)?.read_to_vec()?;
                let fd = i32::from_le_bytes(raw[0..4].try_into().unwrap());
                if fd == -1 {
                    files.push(-1);
                } else if fd >= 0 {
                    if !task.process.fd_table.lock().contains(fd as u32) {
                        return Err(SyscallError::BadHandle);
                    }
                    files.push(fd);
                } else {
                    return Err(SyscallError::InvalidArgument);
                }
            }
            *ring.registered_files.lock() = files;
            Ok(0)
        }
        3 => {
            // IORING_UNREGISTER_FILES
            if nr_args != 0 || arg != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            ring.registered_files.lock().clear();
            Ok(0)
        }
        6 => {
            // IORING_REGISTER_FILES_UPDATE
            if nr_args == 0 {
                return Ok(0);
            }
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let raw = UserSliceRead::new(arg, 16)?.read_to_vec()?;
            if raw.len() != 16 {
                return Err(SyscallError::Fault);
            }
            let offset = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            let resv = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let fds_ptr = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if resv != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            if fds_ptr == 0 {
                return Err(SyscallError::Fault);
            }
            apply_files_update(&ring, offset, fds_ptr, nr_args)?;
            Ok(0)
        }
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
