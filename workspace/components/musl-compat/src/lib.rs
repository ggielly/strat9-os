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

// `no_std` in production; the unit tests (path formatting, sockaddr
// marshalling, state transitions) run on the host test harness.
#![cfg_attr(not(test), no_std)]

mod errno;
mod netpath;
mod poll;
mod sockaddr;
mod socket;

use crate::errno::{EFAULT, EINVAL, ENAMETOOLONG, ENOENT, ENOSYS, EOPNOTSUPP};
use strat9_abi::{flag::posix_oflags_to_strat9, syscall::*};
use strat9_syscall::{syscall0, syscall1, syscall2, syscall3, syscall4, syscall5, syscall6};

// === raw syscall helpers (return i64 for musl C ABI) ===============================

#[inline(always)]
pub(crate) fn raw0(nr: usize) -> i64 {
    unsafe {
        match syscall0(nr) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw1(nr: usize, a1: usize) -> i64 {
    unsafe {
        match syscall1(nr, a1) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw2(nr: usize, a1: usize, a2: usize) -> i64 {
    unsafe {
        match syscall2(nr, a1, a2) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw3(nr: usize, a1: usize, a2: usize, a3: usize) -> i64 {
    unsafe {
        match syscall3(nr, a1, a2, a3) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw4(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> i64 {
    unsafe {
        match syscall4(nr, a1, a2, a3, a4) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw5(nr: usize, a1: usize, a2: usize, a3: usize, a4: usize, a5: usize) -> i64 {
    unsafe {
        match syscall5(nr, a1, a2, a3, a4, a5) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

#[inline(always)]
pub(crate) fn raw6(
    nr: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
) -> i64 {
    unsafe {
        match syscall6(nr, a1, a2, a3, a4, a5, a6) {
            Ok(v) => v as i64,
            Err(e) => -(e.to_errno() as i64),
        }
    }
}

// === Linux clone flags ================================================

// Clone flag constants matching Linux <linux/sched.h> on x86_64.
#[allow(dead_code)] // Linux ABI compatibility.
const CLONE_VM: usize = 0x00000100;
const CLONE_THREAD: usize = 0x00010000;
#[allow(dead_code)] // Linux ABI compatibility.
const CLONE_SIGHAND: usize = 0x00000800;
#[allow(dead_code)] // Linux ABI compatibility.
const CLONE_SETTLS: usize = 0x00080000;
const CLONE_PARENT_SETTID: usize = 0x00100000;
#[allow(dead_code)] // Linux ABI compatibility.
const CLONE_CHILD_CLEARTID: usize = 0x00200000;
const CLONE_CHILD_SETTID: usize = 0x02000000;

// === Linux futex operation constants ==================================

const FUTEX_WAIT: usize = 0;
const FUTEX_WAKE: usize = 1;
const FUTEX_REQUEUE: usize = 3;
const FUTEX_CMP_REQUEUE: usize = 4;
const FUTEX_WAKE_OP: usize = 5;
const FUTEX_PRIVATE_FLAG: usize = 128;

// === arch_prctl sub-commands

const ARCH_SET_FS: usize = 0x1002;
const ARCH_GET_FS: usize = 0x1003;

// === Delta ABI constants ==============================================

const AT_FDCWD: i64 = -100;
const AT_EMPTY_PATH: u32 = 0x1000;
const POSIX_O_CLOEXEC: u32 = 0o2000000;
const LINUX_F_DUPFD: usize = 0;
const LINUX_F_SETFD: usize = 2;
const LINUX_FD_CLOEXEC: usize = 1;
const LINUX_F_DUPFD_CLOEXEC: usize = 1030;
const MAX_USER_PATH: usize = 4096;
const KERNEL_FILESTAT_SIZE: usize = 112;
const LINUX_STAT_SIZE: usize = 144;
const LINUX_SS_DISABLE: i32 = 2;

// === Linux syscall numbers used by musl internally ==================================
// See sdk/musl/arch/x86_64/bits/syscall.h.in for the full list.
//
// We define the ones we actually handle; the rest fall through to the
// default -ENOSYS branch.

const LNR_read: i64 = 0;
const LNR_write: i64 = 1;
const LNR_open: i64 = 2;
const LNR_close: i64 = 3;
const LNR_stat: i64 = 4;
const LNR_fstat: i64 = 5;
const LNR_lstat: i64 = 6;
const LNR_poll: i64 = 7;
const LNR_lseek: i64 = 8;
const LNR_mmap: i64 = 9;
const LNR_mprotect: i64 = 10;
const LNR_munmap: i64 = 11;
const LNR_brk: i64 = 12;
const LNR_rt_sigaction: i64 = 13;
const LNR_rt_sigprocmask: i64 = 14;
const LNR_rt_sigreturn: i64 = 15;
const LNR_ioctl: i64 = 16;
const LNR_pread64: i64 = 17;
const LNR_pwrite64: i64 = 18;
const LNR_readv: i64 = 19;
const LNR_writev: i64 = 20;
const LNR_access: i64 = 21;
const LNR_pipe: i64 = 22;
const LNR_sched_yield: i64 = 24;
const LNR_mremap: i64 = 25;
const LNR_dup: i64 = 32;
const LNR_dup2: i64 = 33;
const LNR_pause: i64 = 34;
const LNR_nanosleep: i64 = 35;
const LNR_getitimer: i64 = 36;
const LNR_setitimer: i64 = 38;
const LNR_getpid: i64 = 39;
const LNR_socket: i64 = 41;
const LNR_connect: i64 = 42;
const LNR_accept: i64 = 43;
const LNR_sendto: i64 = 44;
const LNR_recvfrom: i64 = 45;
const LNR_sendmsg: i64 = 46;
const LNR_recvmsg: i64 = 47;
const LNR_shutdown: i64 = 48;
const LNR_bind: i64 = 49;
const LNR_listen: i64 = 50;
const LNR_getsockname: i64 = 51;
const LNR_getpeername: i64 = 52;
const LNR_socketpair: i64 = 53;
const LNR_setsockopt: i64 = 54;
const LNR_getsockopt: i64 = 55;
const LNR_clone: i64 = 56;
const LNR_fork: i64 = 57;
const LNR_execve: i64 = 59;
const LNR_exit: i64 = 60;
const LNR_wait4: i64 = 61;
const LNR_kill: i64 = 62;
const LNR_uname: i64 = 63;
const LNR_fcntl: i64 = 72;
const LNR_fsync: i64 = 74;
const LNR_fdatasync: i64 = 75;
const LNR_truncate: i64 = 76;
const LNR_ftruncate: i64 = 77;
const LNR_getdents: i64 = 78;
const LNR_getcwd: i64 = 79;
const LNR_chdir: i64 = 80;
const LNR_fchdir: i64 = 81;
const LNR_rename: i64 = 82;
const LNR_mkdir: i64 = 83;
const LNR_rmdir: i64 = 84;
const LNR_link: i64 = 86;
const LNR_unlink: i64 = 87;
const LNR_symlink: i64 = 88;
const LNR_readlink: i64 = 89;
const LNR_chmod: i64 = 90;
const LNR_fchmod: i64 = 91;
const LNR_umask: i64 = 95;
const LNR_getuid: i64 = 102;
const LNR_getgid: i64 = 104;
const LNR_setuid: i64 = 105;
const LNR_setgid: i64 = 106;
const LNR_geteuid: i64 = 107;
const LNR_getegid: i64 = 108;
const LNR_setpgid: i64 = 109;
const LNR_getppid: i64 = 110;
const LNR_getpgrp: i64 = 111;
const LNR_setsid: i64 = 112;
const LNR_getpgid: i64 = 121;
const LNR_getsid: i64 = 124;
const LNR_rt_sigpending: i64 = 127;
const LNR_rt_sigtimedwait: i64 = 128;
const LNR_rt_sigsuspend: i64 = 130;
const LNR_sigaltstack: i64 = 131;
const LNR_arch_prctl: i64 = 158;
const LNR_gettid: i64 = 186;
const LNR_tkill: i64 = 200;
const LNR_futex: i64 = 202;
const LNR_epoll_create: i64 = 213;
const LNR_getdents64: i64 = 217;
const LNR_set_tid_address: i64 = 218;
const LNR_clock_gettime: i64 = 228;
const LNR_clock_getres: i64 = 229;
const LNR_clock_nanosleep: i64 = 230;
const LNR_exit_group: i64 = 231;
const LNR_epoll_wait: i64 = 232;
const LNR_epoll_ctl: i64 = 233;
const LNR_tgkill: i64 = 234;
const LNR_openat: i64 = 257;
const LNR_mkdirat: i64 = 258;
const LNR_newfstatat: i64 = 262;
const LNR_unlinkat: i64 = 263;
const LNR_renameat: i64 = 264;
const LNR_readlinkat: i64 = 267;
const LNR_faccessat: i64 = 269;
const LNR_pselect6: i64 = 270;
const LNR_ppoll: i64 = 271;
const LNR_set_robust_list: i64 = 273;
const LNR_get_robust_list: i64 = 274;
const LNR_utimensat: i64 = 280;
const LNR_epoll_pwait: i64 = 281;
const LNR_accept4: i64 = 288;
const LNR_epoll_create1: i64 = 291;
const LNR_getrandom: i64 = 318;
const LNR_statx: i64 = 332;
const LNR_faccessat2: i64 = 439;

// === Linux <-> Strat9 marshalling helpers ==================================

/// Read a NUL-terminated Linux path string from user memory.
///
/// The shim runs in the caller's address space; invalid non-NUL pointers are
/// a documented limitation (like the other raw shim copies).
unsafe fn cstr_len(ptr: usize) -> Result<usize, i64> {
    if ptr == 0 {
        return Err(EFAULT);
    }
    let mut len = 0usize;
    while len < MAX_USER_PATH {
        let byte = unsafe { core::ptr::read_volatile((ptr as *const u8).add(len)) };
        if byte == 0 {
            return Ok(len);
        }
        len += 1;
    }
    Err(ENAMETOOLONG)
}

/// Return `dirfd` replaced by `AT_FDCWD` for absolute paths, mirroring
/// POSIX's rule that `dirfd` is ignored when the path starts with `/`.
fn normalize_dirfd(dirfd: usize, path: usize, len: usize) -> usize {
    if len > 0 && unsafe { core::ptr::read_volatile(path as *const u8) == b'/' } {
        AT_FDCWD as usize
    } else {
        dirfd
    }
}

/// Native `OpenFlags` has no `FD_CLOEXEC` bit; apply POSIX `O_CLOEXEC` via
/// `fcntl` after a successful open.
fn apply_cloexec(fd: i64, posix_flags: u32) -> i64 {
    if fd >= 0 && posix_flags & POSIX_O_CLOEXEC != 0 {
        let _ = raw3(
            SYS_FCNTL,
            fd as usize,
            LINUX_F_SETFD,
            LINUX_FD_CLOEXEC,
        );
    }
    fd
}

#[inline]
fn read_u32_ne(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ])
}

#[inline]
fn read_u64_ne(buf: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

/// Convert the kernel `FileStat` wire layout (112 bytes) into Linux x86_64
/// `struct stat` (144 bytes).
fn translate_filestat(kernel: &[u8; KERNEL_FILESTAT_SIZE]) -> [u8; LINUX_STAT_SIZE] {
    let mut out = [0u8; LINUX_STAT_SIZE];
    out[0..8].copy_from_slice(&kernel[0..8]); // st_dev
    out[8..16].copy_from_slice(&kernel[8..16]); // st_ino
    out[16..24].copy_from_slice(&(read_u32_ne(kernel, 20) as u64).to_ne_bytes()); // st_nlink
    out[24..28].copy_from_slice(&kernel[16..20]); // st_mode
    out[28..32].copy_from_slice(&kernel[24..28]); // st_uid
    out[32..36].copy_from_slice(&kernel[28..32]); // st_gid
    out[40..48].copy_from_slice(&kernel[32..40]); // st_rdev
    out[48..56].copy_from_slice(&kernel[40..48]); // st_size
    out[56..64].copy_from_slice(&kernel[48..56]); // st_blksize
    out[64..72].copy_from_slice(&kernel[56..64]); // st_blocks
    out[72..88].copy_from_slice(&kernel[64..80]); // st_atim
    out[88..104].copy_from_slice(&kernel[80..96]); // st_mtim
    out[104..120].copy_from_slice(&kernel[96..112]); // st_ctim
    out
}

unsafe fn write_linux_stat(stat_ptr: usize, kernel: &[u8; KERNEL_FILESTAT_SIZE]) -> i64 {
    if stat_ptr == 0 {
        return -EFAULT;
    }
    let out = translate_filestat(kernel);
    unsafe {
        core::ptr::copy_nonoverlapping(out.as_ptr(), stat_ptr as *mut u8, LINUX_STAT_SIZE);
    }
    0
}

unsafe fn linux_fstat(fd: usize, stat_ptr: usize) -> i64 {
    if stat_ptr == 0 {
        return -EFAULT;
    }
    let mut kernel = [0u8; KERNEL_FILESTAT_SIZE];
    let r = raw2(SYS_FSTAT, fd, kernel.as_mut_ptr() as usize);
    if r < 0 {
        return r;
    }
    unsafe { write_linux_stat(stat_ptr, &kernel) }
}

unsafe fn linux_stat(path: usize, stat_ptr: usize) -> i64 {
    if stat_ptr == 0 {
        return -EFAULT;
    }
    let len = match unsafe { cstr_len(path) } {
        Ok(len) => len,
        Err(e) => return -e,
    };
    if len == 0 {
        return -ENOENT;
    }
    let mut kernel = [0u8; KERNEL_FILESTAT_SIZE];
    let r = raw3(SYS_STAT, path, len, kernel.as_mut_ptr() as usize);
    if r < 0 {
        return r;
    }
    unsafe { write_linux_stat(stat_ptr, &kernel) }
}

unsafe fn linux_fstatat(dirfd: usize, path: usize, stat_ptr: usize, flags: usize) -> i64 {
    if stat_ptr == 0 {
        return -EFAULT;
    }
    let len = match unsafe { cstr_len(path) } {
        Ok(len) => len,
        Err(e) => return -e,
    };
    if len == 0 {
        if flags & AT_EMPTY_PATH as usize != 0 {
            return unsafe { linux_fstat(dirfd, stat_ptr) };
        }
        return -ENOENT;
    }
    let dirfd = normalize_dirfd(dirfd, path, len);
    let mut kernel = [0u8; KERNEL_FILESTAT_SIZE];
    let r = raw4(SYS_FSTATAT, dirfd, path, len, kernel.as_mut_ptr() as usize);
    if r < 0 {
        return r;
    }
    unsafe { write_linux_stat(stat_ptr, &kernel) }
}

/// Convert a Linux x86_64 `stack_t` to the kernel's 24-byte `SigStackRaw`.
fn stack_linux_to_native(raw: &[u8; 24]) -> Result<[u8; 24], i64> {
    let sp = read_u64_ne(raw, 0);
    let flags = i32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let size = read_u64_ne(raw, 16);
    if flags & !LINUX_SS_DISABLE != 0 {
        return Err(-EINVAL);
    }
    let native_flags = if flags & LINUX_SS_DISABLE != 0 { 1i32 } else { 0 };
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&sp.to_ne_bytes());
    out[8..12].copy_from_slice(&native_flags.to_ne_bytes());
    out[12..16].copy_from_slice(&((size & 0xFFFF_FFFF) as u32).to_ne_bytes());
    out[16..20].copy_from_slice(&((size >> 32) as u32).to_ne_bytes());
    Ok(out)
}

/// Convert the kernel's native `SigStackRaw` to a Linux x86_64 `stack_t`.
fn stack_native_to_linux(native: &[u8; 24]) -> [u8; 24] {
    let sp = read_u64_ne(native, 0);
    let nflags = i32::from_ne_bytes([native[8], native[9], native[10], native[11]]);
    let lo = read_u32_ne(native, 12) as u64;
    let hi = read_u32_ne(native, 16) as u64;
    let size = lo | (hi << 32);
    let flags = if nflags & 1 != 0 { LINUX_SS_DISABLE } else { 0 };
    let mut out = [0u8; 24];
    out[0..8].copy_from_slice(&sp.to_ne_bytes());
    out[8..12].copy_from_slice(&flags.to_ne_bytes());
    out[16..24].copy_from_slice(&size.to_ne_bytes());
    out
}

unsafe fn do_sigaltstack(ss_ptr: usize, old_ptr: usize) -> i64 {
    let new_native: Option<[u8; 24]> = if ss_ptr != 0 {
        let mut raw = [0u8; 24];
        unsafe {
            core::ptr::copy_nonoverlapping(ss_ptr as *const u8, raw.as_mut_ptr(), 24);
        }
        match stack_linux_to_native(&raw) {
            Ok(native) => Some(native),
            Err(e) => return -e,
        }
    } else {
        None
    };
    let new_arg = new_native
        .as_ref()
        .map_or(0, |native| native.as_ptr() as usize);
    let mut old_native = [0u8; 24];
    let old_arg = if old_ptr != 0 {
        old_native.as_mut_ptr() as usize
    } else {
        0
    };
    let r = raw2(SYS_SIGALTSTACK, new_arg, old_arg);
    if r < 0 {
        return r;
    }
    if old_ptr != 0 {
        let linux = stack_native_to_linux(&old_native);
        unsafe {
            core::ptr::copy_nonoverlapping(linux.as_ptr(), old_ptr as *mut u8, 24);
        }
    }
    0
}

/// Read the kernel's packed dirent stream and rewrite it as Linux
/// `linux_dirent64` records. Entries that do not fit in the caller buffer are
/// returned to the directory fd's byte offset so the next call can replay
/// them (the kernel reports its own native record byte sizes).
unsafe fn do_getdents(fd: usize, dirp: usize, count: usize) -> i64 {
    if dirp == 0 {
        return -EFAULT;
    }
    if count == 0 {
        return -EINVAL;
    }
    const SCRATCH: usize = 4096;
    let cap = core::cmp::min(count, SCRATCH);
    let start = raw3(SYS_LSEEK, fd, 0, 1); // SEEK_CUR
    if start < 0 {
        return start;
    }
    let mut kernel_buf = [0u8; SCRATCH];
    let n = raw3(
        SYS_GETDENTS,
        fd,
        kernel_buf.as_mut_ptr() as usize,
        cap,
    );
    if n <= 0 {
        return n;
    }
    let n = n as usize;
    let mut src = 0usize;
    let mut out = 0usize;
    while src + 12 <= n {
        let ino = read_u64_ne(&kernel_buf, src);
        let file_type = kernel_buf[src + 8];
        let name_len = u16::from_ne_bytes([kernel_buf[src + 9], kernel_buf[src + 10]]) as usize;
        let name_start = src + 12;
        let next = match name_start.checked_add(name_len).and_then(|v| v.checked_add(1)) {
            Some(next) if next <= n => next,
            _ => break,
        };
        let reclen = (19 + name_len + 1 + 7) & !7;
        if out + reclen > count {
            break;
        }
        let dst = (dirp + out) as *mut u8;
        unsafe {
            core::ptr::write_unaligned(dst as *mut u64, ino);
            core::ptr::write_unaligned((dst.add(8)) as *mut i64, 0);
            core::ptr::write_unaligned((dst.add(16)) as *mut u16, reclen as u16);
            core::ptr::write(dst.add(18), file_type);
            core::ptr::copy_nonoverlapping(
                kernel_buf.as_ptr().add(name_start),
                dst.add(19),
                name_len,
            );
            core::ptr::write_bytes(dst.add(19 + name_len), 0, reclen - 19 - name_len);
        }
        out += reclen;
        src = next;
    }
    if out == 0 {
        // Put the unconsumed record back at the head of the dir stream.
        let _ = raw3(SYS_LSEEK, fd, start as usize, 0);
        return -EINVAL;
    }
    if src < n {
        // Rewind the kernel's native stream position to the unread record.
        let _ = raw3(SYS_LSEEK, fd, start as usize + src, 0);
    }
    out as i64
}

/// Parse a Linux timespec (relative timeout) into nanoseconds for the kernel
/// futex ABI. `ptr == 0` means no timeout. A zero duration is mapped to 1 ns
/// because the kernel reserves 0 for "wait forever".
fn parse_timespec_ns(raw: &[u8; 16]) -> Result<u64, i64> {
    let sec = i64::from_ne_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let nsec = i64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(-EINVAL);
    }
    let ns = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    Ok(if ns == 0 { 1 } else { ns })
}

unsafe fn futex_timeout_ns(ptr: usize) -> Result<u64, i64> {
    if ptr == 0 {
        return Ok(0);
    }
    let mut raw = [0u8; 16];
    unsafe {
        core::ptr::copy_nonoverlapping(ptr as *const u8, raw.as_mut_ptr(), 16);
    }
    parse_timespec_ns(&raw)
}

/// Linux `tkill(tid, sig)` resolves the thread group from the caller's
/// `getpid` and forwards to the native `SYS_TGKILL` (which now validates the
/// caller's permission). Musl uses this for same-process thread signals.
unsafe fn do_tkill(tid: i64, sig: i64) -> i64 {
    if tid <= 0 || tid > u32::MAX as i64 || !(0..=u32::MAX as i64).contains(&sig) {
        return -EINVAL;
    }
    let tgid = raw0(SYS_GETPID);
    if tgid < 0 {
        return tgid;
    }
    raw3(SYS_TGKILL, tgid as usize, tid as usize, sig as usize)
}

// === dispatcher ============================================================

/// Main entry point called from musl's `__syscallN` stubs.
///
/// Translates Linux syscall numbers to Strat9 native syscall numbers,
/// performs any necessary argument conversions, and returns the result
/// as a raw i64 (positive = success, negative = -errno).
///
/// # Safety
/// Called from musl C code. All pointer arguments are passed through
/// unchanged.  The raw* helpers internally handle the unsafe syscall boundary.
#[no_mangle]
pub unsafe extern "C" fn strat9_syscall_dispatcher(
    n: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
    a6: i64,
) -> i64 {
    let a1u = a1 as usize;
    let a2u = a2 as usize;
    let a3u = a3 as usize;
    let a4u = a4 as usize;
    let a5u = a5 as usize;
    let a6u = a6 as usize;

    // SAFETY: the raw* helpers internally contain their own `unsafe {}`
    // blocks around the actual `syscall` instruction.  This function is
    // itself declared `unsafe` because it is called from musl C code.
    match n {
        LNR_read => match socket::read(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None => raw3(SYS_READ, a1u, a2u, a3u),
        },
        LNR_write => match socket::write(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None => raw3(SYS_WRITE, a1u, a2u, a3u),
        },
        LNR_readv => match socket::readv(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None => -ENOSYS,
        },
        LNR_writev => match socket::writev(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None => -ENOSYS,
        },
        LNR_open => {
            // Linux open(path, flags, mode) => native open(path, path_len, flags)
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            let sf = posix_oflags_to_strat9(a2 as u32);
            let fd = raw3(SYS_OPEN, a1u, len, sf.bits() as usize);
            apply_cloexec(fd, a2 as u32)
        }
        LNR_close => match socket::close(a1 as i32) {
            Some(r) => r,
            None => raw1(SYS_CLOSE, a1u),
        },
        LNR_lseek => raw3(SYS_LSEEK, a1u, a2u, a3u),
        LNR_pread64 => raw4(SYS_PREAD, a1u, a2u, a3u, a4u),
        LNR_pwrite64 => raw4(SYS_PWRITE, a1u, a2u, a3u, a4u),
        LNR_fstat => match socket::fstat(a1 as i32, a2u) {
            Some(r) => r,
            None => unsafe { linux_fstat(a1u, a2u) },
        },
        LNR_stat => unsafe { linux_stat(a1u, a2u) },
        LNR_lstat => unsafe { linux_stat(a1u, a2u) }, // no symlinks in Strat9
        LNR_access => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            raw3(SYS_ACCESS, a1u, len, a2u)
        }
        LNR_pipe => raw1(SYS_PIPE, a1u),
        LNR_dup => match socket::dup(a1 as i32) {
            Some(r) => r,
            None => raw1(SYS_DUP, a1u),
        },
        LNR_dup2 => match socket::dup2(a1 as i32, a2 as i32) {
            Some(r) => r,
            None => raw2(SYS_DUP2, a1u, a2u),
        },
        LNR_ioctl => match socket::ioctl(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None => raw3(SYS_IOCTL, a1u, a2u, a3u),
        },
        LNR_fcntl => match socket::fcntl(a1 as i32, a2u, a3u) {
            Some(r) => r,
            None if a2u == LINUX_F_DUPFD_CLOEXEC => {
                let fd = raw3(SYS_FCNTL, a1u, LINUX_F_DUPFD, a3u);
                apply_cloexec(fd, POSIX_O_CLOEXEC)
            }
            None => raw3(SYS_FCNTL, a1u, a2u, a3u),
        },
        LNR_fsync => raw1(SYS_FSYNC, a1u),
        LNR_fdatasync => raw1(SYS_FDATASYNC, a1u),
        LNR_truncate => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            raw3(SYS_TRUNCATE, a1u, len, a2u)
        }
        LNR_ftruncate => raw2(SYS_FTRUNCATE, a1u, a2u),
        LNR_getdents | LNR_getdents64 => unsafe { do_getdents(a1u, a2u, a3u) },
        // poll/select are emulated for socket fds (the kernel's poll only
        // validates fds and ignores the timeout).
        LNR_poll => poll::poll(a1u, a2u, a3 as i32),
        LNR_ppoll => poll::ppoll(a1u, a2u, a3u),
        LNR_pselect6 => poll::pselect6(a1u, a2u, a3u, a4u, a5u, a6u),
        LNR_statx => match socket::statx(a1 as i32, a2u, a3 as u32, a5u) {
            Some(r) => r,
            None => -ENOSYS,
        },

        // === *at() syscalls ================================================
        LNR_openat => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            let dirfd = normalize_dirfd(a1u, a2u, len);
            let sf = posix_oflags_to_strat9(a3 as u32);
            let fd = raw4(SYS_OPENAT, dirfd, a2u, len, sf.bits() as usize);
            apply_cloexec(fd, a3 as u32)
        }
        LNR_mkdirat => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            let dirfd = normalize_dirfd(a1u, a2u, len);
            raw4(SYS_MKDIRAT, dirfd, a2u, len, a3u)
        }
        LNR_newfstatat => unsafe { linux_fstatat(a1u, a2u, a3u, a4u) },
        LNR_unlinkat => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            let dirfd = normalize_dirfd(a1u, a2u, len);
            raw4(SYS_UNLINKAT, dirfd, a2u, len, a3u)
        }
        LNR_renameat => {
            let old_len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let new_len = match unsafe { cstr_len(a4u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if old_len == 0 || new_len == 0 {
                return -ENOENT;
            }
            let old_dirfd = normalize_dirfd(a1u, a2u, old_len);
            let new_dirfd = normalize_dirfd(a3u, a4u, new_len);
            raw6(SYS_RENAMEAT, old_dirfd, a2u, old_len, new_dirfd, a4u, new_len)
        }
        LNR_readlinkat => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            let dirfd = normalize_dirfd(a1u, a2u, len);
            raw5(SYS_READLINKAT, dirfd, a2u, len, a3u, a4u)
        }
        LNR_faccessat => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let dirfd = normalize_dirfd(a1u, a2u, len);
            raw5(SYS_FACCESSAT, dirfd, a2u, len, a3u, 0)
        }
        LNR_faccessat2 => {
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let dirfd = normalize_dirfd(a1u, a2u, len);
            raw5(SYS_FACCESSAT, dirfd, a2u, len, a3u, a4u)
        }
        LNR_utimensat => {
            if a1 != AT_FDCWD {
                return -EOPNOTSUPP;
            }
            let len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw4(SYS_UTIMENSAT, a2u, len, a3u, a4u)
        }

        // === Directory ops ================================================
        LNR_getcwd => raw2(SYS_GETCWD, a1u, a2u),
        LNR_chdir => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw2(SYS_CHDIR, a1u, len)
        }
        LNR_fchdir => raw1(SYS_FCHDIR, a1u),
        LNR_rename => {
            let old_len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let new_len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if old_len == 0 || new_len == 0 {
                return -ENOENT;
            }
            raw4(SYS_RENAME, a1u, old_len, a2u, new_len)
        }
        LNR_mkdir => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw3(SYS_MKDIR, a1u, len, a2u)
        }
        LNR_rmdir => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw2(SYS_RMDIR, a1u, len)
        }
        LNR_link => {
            let old_len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let new_len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if old_len == 0 || new_len == 0 {
                return -ENOENT;
            }
            raw4(SYS_LINK, a1u, old_len, a2u, new_len)
        }
        LNR_unlink => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw2(SYS_UNLINK, a1u, len)
        }
        LNR_symlink => {
            let target_len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            let link_len = match unsafe { cstr_len(a2u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if link_len == 0 {
                return -ENOENT;
            }
            raw4(SYS_SYMLINK, a1u, target_len, a2u, link_len)
        }
        LNR_readlink => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw4(SYS_READLINK, a1u, len, a2u, a3u)
        }
        LNR_chmod => {
            let len = match unsafe { cstr_len(a1u) } {
                Ok(len) => len,
                Err(e) => return -e,
            };
            if len == 0 {
                return -ENOENT;
            }
            raw3(SYS_CHMOD, a1u, len, a2u)
        }
        LNR_fchmod => raw2(SYS_FCHMOD, a1u, a2u),
        LNR_umask => raw1(SYS_UMASK, a1u),

        // === Memory management ================================================
        LNR_mmap => raw6(
            SYS_MMAP, a1u, a2u, a3u, /* prot */
            a4u, /* flags */
            a5u, /* fd */
            a6u, /* offset */
        ),
        LNR_munmap => raw2(SYS_MUNMAP, a1u, a2u),
        LNR_mprotect => raw3(SYS_MPROTECT, a1u, a2u, a3u),
        LNR_brk => raw1(SYS_BRK, a1u),
        LNR_mremap => raw4(SYS_MREMAP, a1u, a2u, a3u, a4u),

        // === Process / thread ================================================
        LNR_exit => {
            raw1(SYS_PROC_EXIT, a1u);
            loop {}
        }
        LNR_exit_group => {
            raw1(SYS_EXIT_GROUP, a1u);
            loop {}
        }
        LNR_sched_yield => raw0(SYS_PROC_YIELD),
        LNR_getpid => raw0(SYS_GETPID),
        LNR_getppid => raw0(SYS_GETPPID),
        LNR_gettid => raw0(SYS_GETTID),
        LNR_getuid => raw0(SYS_GETUID),
        LNR_geteuid => raw0(SYS_GETEUID),
        LNR_getgid => raw0(SYS_GETGID),
        LNR_getegid => raw0(SYS_GETEGID),
        LNR_setuid => raw1(SYS_SETUID, a1u),
        LNR_setgid => raw1(SYS_SETGID, a1u),
        LNR_setpgid => raw2(SYS_SETPGID, a1u, a2u),
        LNR_getpgid => raw1(SYS_GETPGID, a1u),
        LNR_getpgrp => raw0(SYS_GETPGRP),
        LNR_setsid => raw0(SYS_SETSID),
        LNR_getsid => raw1(SYS_GETSID, a1u),
        LNR_fork => {
            let r = raw0(SYS_PROC_FORK);
            if r == 0 {
                // Child: only one thread exists, a lock held at fork time
                // would never be released.
                socket::after_fork_child();
            }
            r
        }
        LNR_execve => raw3(SYS_PROC_EXECVE, a1u, a2u, a3u),
        LNR_wait4 => raw4(SYS_PROC_WAITPID, a1u, a2u, a3u, a4u),
        LNR_uname => raw1(SYS_UNAME, a1u),
        LNR_pause => raw1(SYS_SIGSUSPEND, 0), // pause() ≈ sigsuspend(NULL)
        LNR_kill => raw2(SYS_KILL, a1u, a2u),

        // === Threading =====================================================
        LNR_clone => {
            // Linux clone(flags, stack, ptid, tls, ctid, func) => Strat9 fork/thread_create
            let flags = a1u;
            let result = if (flags & CLONE_THREAD) != 0 {
                // Thread creation: read arg from child stack (stored by musl's __clone)
                let child_stack = a2u;
                let arg = unsafe { core::ptr::read_unaligned(child_stack as *const usize) };
                raw5(SYS_THREAD_CREATE, a6u, child_stack, arg, 0, a4u)
            } else {
                // Fork: clone with no CLONE_THREAD means process creation.
                let r = raw0(SYS_PROC_FORK);
                if r == 0 {
                    socket::after_fork_child();
                }
                r
            };

            // Post-syscall flag handling (runs in parent)
            if result > 0 {
                let child_tid = result as u32;
                // CLONE_PARENT_SETTID: write child TID to *ptid (a3)
                if (flags & CLONE_PARENT_SETTID) != 0 && a3u != 0 {
                    unsafe {
                        *(a3u as *mut u32) = child_tid;
                    }
                }
                // CLONE_CHILD_SETTID: write child TID to *ctid (a5)
                if (flags & CLONE_CHILD_SETTID) != 0 && a5u != 0 {
                    unsafe {
                        *(a5u as *mut u32) = child_tid;
                    }
                }
            }
            result
        }
        LNR_tkill => unsafe { do_tkill(a1, a2) },
        LNR_tgkill => raw3(SYS_TGKILL, a1u, a2u, a3u),

        // === Signals =======================================================
        LNR_rt_sigaction => raw4(SYS_SIGACTION, a1u, a2u, a3u, a4u),
        LNR_rt_sigprocmask => raw4(SYS_SIGPROCMASK, a1u, a2u, a3u, a4u),
        LNR_rt_sigreturn => raw0(SYS_RT_SIGRETURN),
        LNR_rt_sigpending => raw2(SYS_SIGPENDING, a1u, a2u),
        LNR_rt_sigtimedwait => raw4(SYS_SIGTIMEDWAIT, a1u, a2u, a3u, a4u),
        LNR_rt_sigsuspend => raw2(SYS_SIGSUSPEND, a1u, a2u),
        LNR_sigaltstack => unsafe { do_sigaltstack(a1u, a2u) },

        // === Time ==========================================================
        LNR_nanosleep => raw2(SYS_NANOSLEEP, a1u, a2u),
        LNR_clock_gettime => raw2(SYS_CLOCK_GETTIME, a1u, a2u),
        LNR_clock_getres => {
            if a1u > 1 {
                return -EINVAL;
            }
            if a2u != 0 {
                let ts: [i64; 2] = [0, 1];
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        ts.as_ptr() as *const u8,
                        a2u as *mut u8,
                        16,
                    );
                }
            }
            0
        }
        LNR_clock_nanosleep => raw4(SYS_CLOCK_NANOSLEEP, a1u, a2u, a3u, a4u),
        LNR_getitimer => raw2(SYS_GETITIMER, a1u, a2u),
        LNR_setitimer => raw3(SYS_SETITIMER, a1u, a2u, a3u),

        // === Futex ==========================================================
        LNR_futex => {
            // Linux futex(uaddr, futex_op, val, timeout, uaddr2, val3)
            let op = a2u & !FUTEX_PRIVATE_FLAG; // strip PRIVATE flag
            match op {
                FUTEX_WAIT => {
                    let timeout_ns = match unsafe { futex_timeout_ns(a4u) } {
                        Ok(ns) => ns,
                        Err(e) => return -e,
                    };
                    raw3(SYS_FUTEX_WAIT, a1u, a3u, timeout_ns as usize)
                }
                FUTEX_WAKE => raw2(SYS_FUTEX_WAKE, a1u, a3u),
                // Linux: val=a3 (nr_wake), timeout=a4 (nr_requeue), uaddr2=a5.
                FUTEX_REQUEUE => raw4(SYS_FUTEX_REQUEUE, a1u, a3u, a4u, a5u),
                // Linux: val=a3 (nr_wake), timeout=a4 (nr_requeue),
                // uaddr2=a5, val3=a6 (expected).
                FUTEX_CMP_REQUEUE => {
                    raw5(SYS_FUTEX_CMP_REQUEUE, a1u, a3u, a4u, a5u, a6u)
                }
                // Linux: val=a3 (nr_wake1), timeout=a4 (nr_wake2),
                // uaddr2=a5, val3=a6 (encoded op).
                FUTEX_WAKE_OP => raw5(SYS_FUTEX_WAKE_OP, a1u, a3u, a4u, a5u, a6u),
                _ => -ENOSYS,
            }
        }

        // === Networking over the /net VFS scheme ===========================
        //
        // /net exposes files (see socket.rs for the full design): socket()
        // returns a placeholder fd tracked by the shim, and the /net fids
        // are opened lazily by connect/bind/listen. read/write/close/dup/
        // fcntl are intercepted above so the placeholder is never used for
        // I/O on a socket.
        LNR_socket => socket::socket(a1 as i32, a2 as i32, a3 as i32),
        LNR_socketpair => socket::socketpair(a1 as i32, a2 as i32, a3 as i32, a4u),
        LNR_bind => socket::bind(a1 as i32, a2u, a3 as u32),
        LNR_connect => socket::connect(a1 as i32, a2u, a3 as u32),
        LNR_listen => socket::listen(a1 as i32, a2 as i32),
        LNR_accept => socket::accept(a1 as i32, a2u, a3u, 0),
        LNR_accept4 => socket::accept(a1 as i32, a2u, a3u, a4 as u32),
        LNR_sendto => socket::sendto(a1 as i32, a2u, a3u, a4 as u32, a5u, a6 as u32),
        LNR_recvfrom => socket::recvfrom(a1 as i32, a2u, a3u, a4 as u32, a5u, a6u),
        LNR_sendmsg => socket::sendmsg(a1 as i32, a2u, a3 as u32),
        LNR_recvmsg => socket::recvmsg(a1 as i32, a2u, a3 as u32),
        LNR_shutdown => socket::shutdown(a1 as i32, a2u),
        LNR_getsockname => socket::getsockname(a1 as i32, a2u, a3u),
        LNR_getpeername => socket::getpeername(a1 as i32, a2u, a3u),
        LNR_setsockopt => socket::setsockopt(a1 as i32, a2 as i32, a3 as i32, a4u, a5 as u32),
        LNR_getsockopt => socket::getsockopt(a1 as i32, a2 as i32, a3 as i32, a4u, a5u),

        // === epoll =========================================================
        LNR_epoll_create => socket::epoll_create(a1 as i32),
        LNR_epoll_create1 => socket::epoll_create1(a1 as u32),
        LNR_epoll_ctl => socket::epoll_ctl(a1 as i32, a2 as i32, a3 as i32, a4u),
        LNR_epoll_wait | LNR_epoll_pwait => {
            socket::epoll_pwait(a1 as i32, a2u, a3u, a4 as i32)
        }

        // === Linux-specific thread init (critical for musl) ===
        LNR_set_tid_address => raw1(SYS_SET_TID_ADDRESS, a1u),
        LNR_set_robust_list => raw2(SYS_SET_ROBUST_LIST, a1u, a2u),
        LNR_get_robust_list => raw3(SYS_GET_ROBUST_LIST, a1u, a2u, a3u),
        LNR_arch_prctl => match a1u {
            ARCH_SET_FS => raw2(SYS_ARCH_PRCTL, a1u, a2u),
            ARCH_GET_FS => raw2(SYS_ARCH_PRCTL, a1u, a2u),
            _ => -EINVAL,
        },

        // === Random ==========================================================
        LNR_getrandom => raw3(SYS_GETRANDOM, a1u, a2u, a3u),

        // === Unknown / unimplemented ========================================
        _ => -ENOSYS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cstr_len_reads_local_string() {
        let s = b"hello\0tail";
        assert_eq!(unsafe { cstr_len(s.as_ptr() as usize) }, Ok(5));
        assert_eq!(unsafe { cstr_len(0) }, Err(EFAULT));
    }

    #[test]
    fn translate_filestat_matches_linux_stat_layout() {
        let mut k = [0u8; KERNEL_FILESTAT_SIZE];
        k[0..8].copy_from_slice(&0x11u64.to_ne_bytes()); // dev
        k[8..16].copy_from_slice(&0x22u64.to_ne_bytes()); // ino
        k[16..20].copy_from_slice(&0o100644u32.to_ne_bytes()); // mode
        k[20..24].copy_from_slice(&7u32.to_ne_bytes()); // nlink
        k[24..28].copy_from_slice(&1000u32.to_ne_bytes()); // uid
        k[28..32].copy_from_slice(&2000u32.to_ne_bytes()); // gid
        k[32..40].copy_from_slice(&0x33u64.to_ne_bytes()); // rdev
        k[40..48].copy_from_slice(&0x4444u64.to_ne_bytes()); // size
        k[48..56].copy_from_slice(&4096u64.to_ne_bytes()); // blksize
        k[56..64].copy_from_slice(&8u64.to_ne_bytes()); // blocks
        k[64..80].copy_from_slice(&[1u8; 16]); // atim
        k[80..96].copy_from_slice(&[2u8; 16]); // mtim
        k[96..112].copy_from_slice(&[3u8; 16]); // ctim

        let out = translate_filestat(&k);
        assert_eq!(read_u64_ne(&out, 0), 0x11);
        assert_eq!(read_u64_ne(&out, 8), 0x22);
        assert_eq!(read_u64_ne(&out, 16), 7);
        assert_eq!(read_u32_ne(&out, 24), 0o100644);
        assert_eq!(read_u32_ne(&out, 28), 1000);
        assert_eq!(read_u32_ne(&out, 32), 2000);
        assert_eq!(read_u64_ne(&out, 40), 0x33);
        assert_eq!(read_u64_ne(&out, 48), 0x4444);
        assert_eq!(read_u64_ne(&out, 56), 4096);
        assert_eq!(read_u64_ne(&out, 64), 8);
        assert_eq!(&out[72..88], &[1u8; 16]);
        assert_eq!(&out[88..104], &[2u8; 16]);
        assert_eq!(&out[104..120], &[3u8; 16]);
    }

    #[test]
    fn stack_t_roundtrips_between_linux_and_native_layouts() {
        let mut linux = [0u8; 24];
        linux[0..8].copy_from_slice(&0x1234u64.to_ne_bytes());
        linux[8..12].copy_from_slice(&0i32.to_ne_bytes());
        linux[16..24].copy_from_slice(&8192u64.to_ne_bytes());
        let native = stack_linux_to_native(&linux).unwrap();
        assert_eq!(read_u64_ne(&native, 0), 0x1234);
        assert_eq!(read_u32_ne(&native, 12) as u64, 8192);
        let back = stack_native_to_linux(&native);
        assert_eq!(read_u64_ne(&back, 0), 0x1234);
        assert_eq!(i32::from_ne_bytes(back[8..12].try_into().unwrap()), 0);
        assert_eq!(read_u64_ne(&back, 16), 8192);

        let mut disabled = [0u8; 24];
        disabled[8..12].copy_from_slice(&LINUX_SS_DISABLE.to_ne_bytes());
        let native_disabled = stack_linux_to_native(&disabled).unwrap();
        assert_eq!(read_u32_ne(&native_disabled, 8), 1);
        let back_disabled = stack_native_to_linux(&native_disabled);
        assert_eq!(
            i32::from_ne_bytes(back_disabled[8..12].try_into().unwrap()),
            LINUX_SS_DISABLE
        );
        // SS_ONSTACK is input-invalid.
        let mut onstack = [0u8; 24];
        onstack[8..12].copy_from_slice(&1i32.to_ne_bytes());
        assert_eq!(stack_linux_to_native(&onstack), Err(-EINVAL));
    }

    #[test]
    fn linux_dirent64_reclen_is_eight_byte_aligned() {
        assert_eq!((19 + 1 + 1 + 7) & !7, 24);
        assert_eq!((19 + 8 + 1 + 7) & !7, 32);
        assert_eq!((19 + 14 + 1 + 7) & !7, 40);
    }

    #[test]
    fn futex_timeout_conversion_and_validation() {
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&1i64.to_ne_bytes());
        raw[8..16].copy_from_slice(&500_000_000i64.to_ne_bytes());
        assert_eq!(parse_timespec_ns(&raw), Ok(1_500_000_000));

        let zero = [0u8; 16];
        assert_eq!(parse_timespec_ns(&zero), Ok(1));

        let mut negative = [0u8; 16];
        negative[0..8].copy_from_slice(&(-1i64).to_ne_bytes());
        assert_eq!(parse_timespec_ns(&negative), Err(-EINVAL));

        let mut bad_nsec = [0u8; 16];
        bad_nsec[8..16].copy_from_slice(&1_000_000_000i64.to_ne_bytes());
        assert_eq!(parse_timespec_ns(&bad_nsec), Err(-EINVAL));
    }

    #[test]
    fn normalize_dirfd_ignores_directory_for_absolute_paths() {
        let rel = b"x\0";
        let abs = b"/x\0";
        assert_eq!(normalize_dirfd(5, rel.as_ptr() as usize, 1), 5);
        assert_eq!(
            normalize_dirfd(5, abs.as_ptr() as usize, 2),
            AT_FDCWD as usize
        );
    }
}

// panic_handler is provided by the binary crate (e.g. strate-net).
// musl-compat is a library; it must not define its own #[panic_handler].
