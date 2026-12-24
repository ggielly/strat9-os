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

//! Linux x86_64 syscall ABI personality.
//!
//! Processes whose [`ProcessAbi`](crate::process::ProcessAbi) is `Linux` enter
//! the kernel through the same `SYSCALL` instruction but are routed here with
//! the Linux x86_64 syscall numbers and wire layouts. The handlers translate
//! each call onto the existing Strat9 primitives (VFS, memory, signals,
//! scheduler) so silo path policy, capabilities and memory accounting keep
//! applying unchanged.
//!
//! The Linux personality is opt-in (`SYS_PROC_SET_ABI` or
//! `SILO_FLAG_LINUX_ABI`) and one-way. Calls without a Linux translation
//! return `-ENOSYS`; nothing falls back to the native dispatcher, whose
//! numbers overlap (`read` is 0 on Linux, `SYS_NULL` on Strat9).
//!
//! Covered today: file I/O and metadata (`statx`, `openat2`), memory (`mmap`,
//! `brk`, ...), process lifecycle (`fork`, `clone`/`clone3` threads, `execve`,
//! `wait4`, groups, credentials), signals, futexes, timers, TLS, `rseq`, and
//! BSD sockets over `/net` with `sendmsg`/`recvmsg`/`sendmmsg`/`recvmmsg` and
//! epoll, `io_uring` (async queue, linked timeouts, SQPOLL/IOPOLL,
//! ACCEPT/CONNECT/OPENAT), `SCM_RIGHTS`, `AF_UNIX` pathname binding and classic
//! BPF seccomp filters (`prctl`/`seccomp`).

use super::{error::SyscallError, SyscallFrame};
use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        block_current_task, current_task_clone, current_task_id, get_child_task_id_by_pid,
        has_pending_signals,
        scheduler::{try_wait_child, WaitChildResult},
    },
    syscall::numbers::AT_FDCWD,
    vfs::{self, OpenFlags},
};
use alloc::{string::String, vec::Vec};
use core::sync::atomic::Ordering;
use strat9_abi::{
    flag::posix_oflags_to_strat9,
    linux::{
        self as labi, dirent64_reclen, nr, strat9_open_flags_to_linux, write_dirent64,
        LinuxCloneArgs, LinuxStat, LinuxStatx, LinuxTimeVal, LinuxUtsName, LINUX_CLONE_ARGS_SIZE,
        LINUX_CLONE_ARGS_SIZE_VER0, LINUX_OPEN_HOW_SIZE, LINUX_RSEQ_SIZE,
    },
};

/// Maximum number of iovecs accepted by `readv`/`writev`.
const MAX_IOV: usize = 1024;
/// Linux `O_CLOEXEC` (not part of the Strat9 `OpenFlags` bitset).
const O_CLOEXEC: u32 = 0o2000000;
/// Linux `MAP_ANONYMOUS` (shared with Strat9 so the call can pass it through).
const LINUX_MAP_ANONYMOUS: u32 = labi::MAP_ANONYMOUS;
/// Dispatches one Linux x86_64 syscall using the register frame.
///
/// The caller (`__strat9_syscall_dispatch`) has already selected this path
/// from the current process ABI. Returns the value to place in `RAX`
/// (negative values are `-errno`).
pub fn dispatch(frame: &mut SyscallFrame) -> Result<u64, SyscallError> {
    let nr = frame.rax;
    if nr != nr::IO_URING_ENTER
        && nr != nr::IO_URING_SETUP
        && super::linux_io_uring::has_sqpoll_rings()
    {
        super::linux_io_uring::drive_sqpoll_for_current_task();
    }
    if let Some(blocked) = crate::silo::enforce_seccomp_current(frame)? {
        return Ok(blocked);
    }
    let a1 = frame.rdi;
    let a2 = frame.rsi;
    let a3 = frame.rdx;
    let a4 = frame.r10;
    let a5 = frame.r8;
    let a6 = frame.r9;

    match nr {
        // ── File I/O ─────────────────────────────────────────────────────
        nr::READ => linux_read_one(a1 as u32, a2, a3),
        nr::WRITE => linux_write_one(a1 as u32, a2, a3),
        nr::OPEN => linux_open(a1, a2),
        nr::OPENAT => linux_openat(a1, a2, a3),
        nr::OPENAT2 => linux_openat2(a1, a2, a3, a4),
        nr::CLOSE => {
            let fd = a1 as u32;
            if let Some(result) = crate::process::seccomp_notify::close_listener_fd(fd) {
                result
            } else {
                match super::linux_io_uring::close_if_uring(fd) {
                    Some(result) => result,
                    None => match super::linux_socket::close_if_socket(fd) {
                        Some(result) => result,
                        None => vfs::sys_close(fd),
                    },
                }
            }
        }
        nr::LSEEK => vfs::sys_lseek(a1 as u32, a2 as i64, a3 as u32),
        nr::IOCTL => linux_ioctl(a1, a2, a3),
        nr::PREAD64 => vfs::sys_pread(a1 as u32, a2, a3, a4),
        nr::PWRITE64 => vfs::sys_pwrite(a1 as u32, a2, a3, a4),
        nr::READV => linux_readv(a1 as u32, a2, a3),
        nr::WRITEV => linux_writev(a1 as u32, a2, a3),
        nr::STAT | nr::LSTAT => linux_stat_path(a1, a2),
        nr::FSTAT => linux_fstat(a1 as u32, a2),
        nr::NEWFSTATAT => linux_fstatat(a1, a2, a3),
        nr::STATX => linux_statx(a1, a2, a3, a4, a5),
        nr::POLL => super::linux_socket::sys_poll(a1, a2, a3),
        nr::PPOLL => super::linux_socket::sys_ppoll(a1, a2, a3),
        nr::FCNTL => linux_fcntl(a1, a2, a3),
        nr::FLOCK => Ok(0),
        nr::FSYNC => vfs::sys_fsync(a1 as u32),
        nr::FDATASYNC => vfs::sys_fdatasync(a1 as u32),
        nr::SPLICE => linux_splice(a1, a2, a3, a4, a5, a6),
        nr::TEE => linux_tee(a1, a2, a3, a4),
        nr::FALLOCATE => vfs::fallocate(a1 as u32, a2 as u32, a3, a4).map(|_| 0),
        nr::TRUNCATE => {
            let path = read_path(a1)?;
            let abs = vfs::resolve_and_check_path_for_current_task(&path, false, true, false)?;
            vfs::truncate(&abs, a2)?;
            Ok(0)
        }
        nr::FTRUNCATE => vfs::sys_ftruncate(a1 as u32, a2),
        nr::GETDENTS64 => linux_getdents64(a1 as u32, a2, a3),
        nr::GETDENTS => linux_getdents64(a1 as u32, a2, a3),
        nr::GETCWD => vfs::sys_getcwd(a1, a2),
        nr::CHDIR => {
            let path = read_path(a1)?;
            vfs::sys_chdir(a1, path.len() as u64)
        }
        nr::FCHDIR => vfs::sys_fchdir(a1 as u32),
        nr::RENAME => linux_two_paths(a1, a2, |old_abs, new_abs| vfs::rename(old_abs, new_abs)),
        nr::MKDIR => linux_one_path(a1, |abs| vfs::mkdir(abs, a2 as u32)),
        nr::RMDIR => linux_one_path_w(a1, |abs| vfs::unlink(abs)),
        nr::UNLINK => linux_one_path_w(a1, |abs| vfs::unlink(abs)),
        nr::LINK => linux_two_paths(a1, a2, |old_abs, new_abs| vfs::link(old_abs, new_abs)),
        nr::SYMLINK => linux_symlink(a1, a2),
        nr::READLINK => linux_readlink(a1, a2, a3),
        nr::CHMOD => linux_one_path(a1, |abs| vfs::chmod(abs, a2 as u32)),
        nr::FCHMOD => vfs::sys_fchmod(a1 as u32, a2),
        nr::UMASK => vfs::sys_umask(a1),
        nr::ACCESS => {
            let path = read_path(a1)?;
            vfs::sys_access(a1, path.len() as u64, a2)
        }
        nr::FACCESSAT | nr::FACCESSAT2 => {
            let path = read_path(a2)?;
            vfs::sys_faccessat(linux_dirfd(a1), a2, path.len() as u64, a3, 0)
        }
        nr::UTIMENSAT => {
            if linux_dirfd(a1) != AT_FDCWD as u64 {
                return Err(SyscallError::NotSupported);
            }
            let path = read_path(a2)?;
            vfs::sys_utimensat(a2, path.len() as u64, a3, a4)
        }
        nr::DUP => match super::linux_socket::dup_if_socket(a1, None) {
            Some(result) => result,
            None => vfs::sys_dup(a1 as u32),
        },
        nr::DUP2 => match super::linux_socket::dup_if_socket(a1, Some(a2)) {
            Some(result) => result,
            None => vfs::sys_dup2(a1 as u32, a2 as u32),
        },
        nr::DUP3 => {
            if a1 == a2 {
                return Err(SyscallError::InvalidArgument);
            }
            let result = match super::linux_socket::dup_if_socket(a1, Some(a2)) {
                Some(result) => result?,
                None => vfs::sys_dup2(a1 as u32, a2 as u32)?,
            };
            if a3 & 0o2000000 != 0 {
                let _ = super::linux_socket::set_cloexec(result as u32);
            }
            Ok(result)
        }
        nr::PIPE | nr::PIPE2 => vfs::sys_pipe(a1),
        // ── Sockets over /net ────────────────────────────────────────────
        nr::SOCKET => super::linux_socket::sys_socket(a1, a2, a3),
        nr::CONNECT => super::linux_socket::sys_connect(a1, a2, a3 as u32),
        nr::BIND => super::linux_socket::sys_bind(a1, a2, a3 as u32),
        nr::LISTEN => super::linux_socket::sys_listen(a1, a2),
        nr::ACCEPT | nr::ACCEPT4 => {
            super::linux_socket::sys_accept(a1, a2, a3, if nr == nr::ACCEPT4 { a4 } else { 0 })
        }
        nr::SENDTO => super::linux_socket::sys_sendto(a1, a2, a3, a4, a5, a6 as u32),
        nr::RECVFROM => super::linux_socket::sys_recvfrom(a1, a2, a3, a4, a5, a6),
        nr::GETSOCKNAME => super::linux_socket::sys_getsockname(a1, a2, a3),
        nr::GETPEERNAME => super::linux_socket::sys_getpeername(a1, a2, a3),
        nr::SETSOCKOPT => super::linux_socket::sys_setsockopt(a1, a2, a3, a4, a5 as u32),
        nr::GETSOCKOPT => super::linux_socket::sys_getsockopt(a1, a2, a3, a4, a5),
        nr::SHUTDOWN => super::linux_socket::sys_shutdown(a1, a2),
        nr::SOCKETPAIR => super::linux_socket::sys_socketpair(a1, a2, a3, a4),
        nr::SENDMSG => super::linux_socket::sys_sendmsg(a1, a2, a3),
        nr::RECVMSG => super::linux_socket::sys_recvmsg(a1, a2, a3),
        nr::SENDMMSG => super::linux_socket::sys_sendmmsg(a1, a2, a3 as u32, a4 as u32),
        nr::RECVMMSG => super::linux_socket::sys_recvmmsg(a1, a2, a3 as u32, a4 as u32, a5),
        nr::EPOLL_CREATE => super::linux_socket::sys_epoll_create(a1),
        nr::EPOLL_CREATE1 => super::linux_socket::sys_epoll_create1(a1),
        nr::EPOLL_CTL => super::linux_socket::sys_epoll_ctl(a1, a2, a3, a4),
        nr::EPOLL_WAIT => super::linux_socket::sys_epoll_wait(a1, a2, a3, a4),
        nr::EPOLL_PWAIT => super::linux_socket::sys_epoll_pwait(a1, a2, a3, a4, a5, a6),
        nr::EPOLL_PWAIT2 => super::linux_socket::sys_epoll_pwait2(a1, a2, a3, a4, a5, a6),
        nr::GETTIMEOFDAY => linux_gettimeofday(a1, a2),
        nr::IO_URING_SETUP => super::linux_io_uring::sys_setup(a1, a2),
        nr::IO_URING_ENTER => super::linux_io_uring::sys_enter(a1, a2, a3, a4, a5),
        nr::IO_URING_REGISTER => super::linux_io_uring::sys_register(a1, a2, a3, a4),

        // ── Memory ───────────────────────────────────────────────────────
        nr::MMAP => {
            let flags = labi::linux_mmap_flags_to_strat9(a4 as u32);
            let fd_arg = if flags & LINUX_MAP_ANONYMOUS != 0 {
                0
            } else {
                a5
            };
            super::mmap::sys_mmap(a1, a2, a3 as u32, flags, fd_arg, a6)
        }
        nr::MPROTECT => super::mmap::sys_mprotect(a1, a2, a3),
        nr::MUNMAP => super::mmap::sys_munmap(a1, a2),
        nr::BRK => super::mmap::sys_brk(a1),
        nr::MREMAP => super::mmap::sys_mremap(a1, a2, a3, a4),
        nr::MADVISE => Ok(0),

        // ── Process and threads ─────────────────────────────────────────
        nr::GETPID => linux_getpid(),
        nr::GETTID => linux_gettid(),
        nr::GETPPID => linux_getppid(),
        nr::GETPGRP => super::process::sys_getpgrp().map(localize_global_pid),
        nr::GETPGID => linux_getpgid(a1 as i64),
        nr::SETPGID => linux_setpgid(a1 as i64, a2 as i64),
        nr::SETSID => super::process::sys_setsid().map(localize_global_pid),
        nr::GETSID => linux_getsid(a1 as i64),
        nr::GETUID => linux_getuid(),
        nr::GETEUID => linux_geteuid(),
        nr::GETGID => linux_getgid(),
        nr::GETEGID => linux_getegid(),
        nr::SETUID => linux_setuid(a1),
        nr::SETGID => linux_setgid(a1),
        nr::UNAME => linux_uname(a1),
        nr::ARCH_PRCTL => super::process::sys_arch_prctl(a1, a2),
        nr::SET_TID_ADDRESS => super::process::sys_set_tid_address(a1),
        nr::SET_ROBUST_LIST => super::robust_list::sys_set_robust_list(a1, a2 as usize),
        nr::GET_ROBUST_LIST => super::robust_list::sys_get_robust_list(a1 as i64, a2, a3),
        nr::FORK | nr::VFORK => linux_fork(frame),
        nr::CLONE => linux_clone(frame, a1, a2, a3, a4, a5),
        nr::CLONE3 => linux_clone3(frame, a1, a2),
        nr::EXECVE => super::exec::sys_execve(frame, a1, a2, a3),
        nr::EXIT => crate::process::scheduler::exit_current_task(a1 as i32),
        nr::EXIT_GROUP => super::process::sys_exit_group(a1),
        nr::WAIT4 => linux_wait4(a1 as i64, a2, a3, a4),
        nr::WAITID => linux_waitid(a1 as u32, a2 as u64, a3, a4 as u32, a5),
        nr::KILL => linux_kill(a1 as i64, a2 as u32),
        nr::TKILL => linux_tkill(a1, a2),
        nr::TGKILL => linux_tgkill(a1, a2, a3),

        // ── Signals ──────────────────────────────────────────────────────
        nr::RT_SIGACTION => {
            if a4 != 8 {
                return Err(SyscallError::InvalidArgument);
            }
            super::signal::sys_sigaction(a1, a2, a3)
        }
        nr::RT_SIGPROCMASK => {
            if a4 != 8 {
                return Err(SyscallError::InvalidArgument);
            }
            super::dispatcher::sys_sigprocmask(a1 as i32, a2, a3)
        }
        nr::RT_SIGRETURN => super::signal::sys_rt_sigreturn(frame),
        nr::RT_SIGPENDING => super::signal::sys_sigpending(a1),
        nr::RT_SIGSUSPEND => super::signal::sys_sigsuspend(a1),
        nr::RT_SIGTIMEDWAIT => super::signal::sys_sigtimedwait(a1, a2, a3),
        nr::SIGALTSTACK => super::signal::sys_sigaltstack(a1, a2),
        nr::GETITIMER => super::signal::sys_getitimer(a1 as u32, a2),
        nr::SETITIMER => super::signal::sys_setitimer(a1 as u32, a2, a3),
        nr::FUTEX => linux_futex(a1, a2 as u32, a3, a4),
        nr::SCHED_YIELD => {
            crate::process::yield_task();
            Ok(0)
        }
        nr::NANOSLEEP => super::time::sys_nanosleep(a1, a2),
        nr::CLOCK_GETTIME => super::time::sys_clock_gettime(a1 as u32, a2),
        nr::RSEQ => linux_rseq(a1, a2, a3, a4),
        nr::CLOCK_GETRES => linux_clock_getres(a1 as u32, a2),
        nr::CLOCK_NANOSLEEP => super::time::sys_clock_nanosleep(a1 as u32, a2 as i32, a3, a4),
        nr::GETRANDOM => super::random::sys_getrandom(a1, a2 as usize, a3 as u32),
        nr::PRCTL => linux_prctl(a1, a2, a3, a4, a5),
        nr::PERSONALITY => Ok(0),
        nr::SECCOMP => linux_seccomp(a1, a2, a3),
        nr::GETRLIMIT => linux_getrlimit(a1 as u32, a2),
        nr::SETRLIMIT => Ok(0),
        nr::PRLIMIT64 => linux_prlimit64(a1, a2 as u32, a3, a4),
        nr::TIME => linux_time(a1),
        nr::GETCPU => linux_getcpu(a1, a2, a3),
        nr::SCHED_GETAFFINITY => linux_sched_getaffinity(a1, a2, a3),
        nr::SCHED_SETAFFINITY => linux_sched_setaffinity(a1, a2, a3),

        _ => Err(SyscallError::NotImplemented),
    }
}

fn read_user_u64(ptr: u64) -> Result<u64, SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let raw = UserSliceRead::new(ptr, 8)?.read_to_vec()?;
    if raw.len() != 8 {
        return Err(SyscallError::Fault);
    }
    Ok(u64::from_le_bytes(raw[..8].try_into().unwrap()))
}

fn write_user_u64(ptr: u64, value: u64) -> Result<(), SyscallError> {
    if ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let bytes = value.to_le_bytes();
    if UserSliceWrite::new(ptr, 8)?.copy_from(&bytes) != 8 {
        return Err(SyscallError::Fault);
    }
    Ok(())
}

fn linux_splice(
    fd_in: u64,
    off_in_ptr: u64,
    fd_out: u64,
    off_out_ptr: u64,
    len: u64,
    flags: u64,
) -> Result<u64, SyscallError> {
    let fd_in = u32::try_from(fd_in).map_err(|_| SyscallError::BadHandle)?;
    let fd_out = u32::try_from(fd_out).map_err(|_| SyscallError::BadHandle)?;
    let flags = u32::try_from(flags).map_err(|_| SyscallError::InvalidArgument)?;
    let off_in = if off_in_ptr == 0 {
        u64::MAX
    } else {
        read_user_u64(off_in_ptr)?
    };
    let off_out = if off_out_ptr == 0 {
        u64::MAX
    } else {
        read_user_u64(off_out_ptr)?
    };
    let nonblock = flags & strat9_abi::linux::SPLICE_F_NONBLOCK != 0;
    loop {
        match vfs::splice(fd_in, fd_out, off_in, off_out, len as usize, flags) {
            Ok(n) => {
                if off_in_ptr != 0 {
                    let next = off_in.checked_add(n).ok_or(SyscallError::InvalidArgument)?;
                    write_user_u64(off_in_ptr, next)?;
                }
                if off_out_ptr != 0 {
                    let next = off_out.checked_add(n).ok_or(SyscallError::InvalidArgument)?;
                    write_user_u64(off_out_ptr, next)?;
                }
                return Ok(n);
            }
            Err(SyscallError::Again) if !nonblock => {
                if has_pending_signals() {
                    return Err(SyscallError::Interrupted);
                }
                crate::process::yield_task();
            }
            Err(err) => return Err(err),
        }
    }
}

fn linux_tee(fd_in: u64, fd_out: u64, len: u64, flags: u64) -> Result<u64, SyscallError> {
    let fd_in = u32::try_from(fd_in).map_err(|_| SyscallError::BadHandle)?;
    let fd_out = u32::try_from(fd_out).map_err(|_| SyscallError::BadHandle)?;
    let flags = u32::try_from(flags).map_err(|_| SyscallError::InvalidArgument)?;
    let allowed = strat9_abi::linux::SPLICE_F_MOVE
        | strat9_abi::linux::SPLICE_F_NONBLOCK
        | strat9_abi::linux::SPLICE_F_MORE
        | strat9_abi::linux::SPLICE_F_GIFT;
    if flags & !allowed != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let nonblock = flags & strat9_abi::linux::SPLICE_F_NONBLOCK != 0;
    loop {
        match vfs::tee_fds(fd_in, fd_out, len as usize) {
            Ok(n) => return Ok(n),
            Err(SyscallError::Again) if !nonblock => {
                if has_pending_signals() {
                    return Err(SyscallError::Interrupted);
                }
                crate::process::yield_task();
            }
            Err(err) => return Err(err),
        }
    }
}

// ── Seccomp ──────────────────────────────────────────────────────────────────

/// Loads and validates one classic BPF seccomp program from userspace.
fn install_seccomp_filter(prog_ptr: u64, flags: u64) -> Result<Option<u32>, SyscallError> {
    if flags
        & !(labi::SECCOMP_FILTER_FLAG_TSYNC
            | labi::SECCOMP_FILTER_FLAG_LOG
            | labi::SECCOMP_FILTER_FLAG_NEW_LISTENER)
        != 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if task.process.seccomp_strict.load(Ordering::Relaxed) {
        return Err(SyscallError::InvalidArgument);
    }
    if !task.process.no_new_privs.load(Ordering::Relaxed) {
        return Err(SyscallError::AccessDenied);
    }
    if prog_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let header = UserSliceRead::new(prog_ptr, labi::SOCK_FPROG_SIZE)?.read_to_vec()?;
    if header.len() != labi::SOCK_FPROG_SIZE {
        return Err(SyscallError::Fault);
    }
    let len = u16::from_le_bytes([header[0], header[1]]) as usize;
    if len == 0 || len > labi::SECCOMP_FILTER_MAX_INSNS {
        return Err(SyscallError::InvalidArgument);
    }
    let filter_ptr = u64::from_le_bytes([
        header[labi::SOCK_FPROG_FILTER_OFFSET],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 1],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 2],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 3],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 4],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 5],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 6],
        header[labi::SOCK_FPROG_FILTER_OFFSET + 7],
    ]);
    if filter_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let byte_len = len
        .checked_mul(labi::SECCOMP_FILTER_INSN_SIZE)
        .ok_or(SyscallError::InvalidArgument)?;
    let filter = UserSliceRead::new(filter_ptr, byte_len)?.read_to_vec()?;
    if filter.len() != byte_len || !labi::validate_seccomp_filter(&filter) {
        return Err(SyscallError::InvalidArgument);
    }
    let want_listener = flags & labi::SECCOMP_FILTER_FLAG_NEW_LISTENER != 0;
    let listener = if want_listener {
        Some(crate::process::seccomp_notify::SeccompListener::new())
    } else {
        None
    };
    let listener_fd = if want_listener {
        Some(vfs::open("/dev/null", OpenFlags::READ | OpenFlags::WRITE)?)
    } else {
        None
    };
    // Linux clone(CLONE_THREAD) tasks share the parent's `Process` (address
    // space, fd table and seccomp filter stack), so `TSYNC` propagation to
    // every thread in the group is immediate when the shared filter is pushed.
    let mut filters = task.process.seccomp_filters.lock();
    if filters.len() >= 32 {
        if let Some(fd) = listener_fd {
            let _ = vfs::sys_close(fd);
        }
        return Err(SyscallError::InvalidArgument);
    }
    if filters.try_reserve(1).is_err() {
        if let Some(fd) = listener_fd {
            let _ = vfs::sys_close(fd);
        }
        return Err(SyscallError::OutOfMemory);
    }
    filters.push(crate::process::seccomp_notify::SeccompFilter::new(
        filter,
        listener.clone(),
    ));
    drop(filters);
    if let Some(fd) = listener_fd {
        let listener = listener.expect("listener allocated above");
        task.process
            .seccomp_listener_fds
            .lock()
            .push((fd, listener));
        let _ = set_cloexec(fd);
        Ok(Some(fd))
    } else {
        Ok(None)
    }
}

fn linux_ioctl(fd: u64, request: u64, arg: u64) -> Result<u64, SyscallError> {
    let fd = u32::try_from(fd).map_err(|_| SyscallError::BadHandle)?;
    let listener =
        crate::process::seccomp_notify::listener_for_fd(fd).ok_or(SyscallError::NotImplemented)?;
    match request {
        labi::SECCOMP_IOCTL_NOTIF_RECV => {
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let notif = listener.recv()?;
            let wire = labi::SeccompNotif {
                id: notif.id,
                pid: notif.pid,
                flags: 0,
                data: notif.data,
            };
            let bytes = wire.to_bytes();
            if UserSliceWrite::new(arg, bytes.len())?.copy_from(&bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
            Ok(0)
        }
        labi::SECCOMP_IOCTL_NOTIF_SEND => {
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let raw = UserSliceRead::new(arg, labi::SECCOMP_NOTIF_RESP_SIZE)?.read_to_vec()?;
            if raw.len() != labi::SECCOMP_NOTIF_RESP_SIZE {
                return Err(SyscallError::Fault);
            }
            let resp =
                labi::SeccompNotifResp::from_bytes(&raw).ok_or(SyscallError::InvalidArgument)?;
            listener.send_response(resp)?;
            Ok(0)
        }
        labi::SECCOMP_IOCTL_NOTIF_ID_VALID => {
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let raw = UserSliceRead::new(arg, 8)?.read_to_vec()?;
            if raw.len() != 8 {
                return Err(SyscallError::Fault);
            }
            let id = u64::from_le_bytes(raw[..8].try_into().unwrap());
            if listener.id_valid(id) {
                Ok(0)
            } else {
                Err(SyscallError::NotFound)
            }
        }
        labi::SECCOMP_IOCTL_NOTIF_ADDFD => {
            if arg == 0 {
                return Err(SyscallError::Fault);
            }
            let raw =
                UserSliceRead::new(arg, labi::SECCOMP_NOTIF_ADDFD_SIZE)?.read_to_vec()?;
            if raw.len() != labi::SECCOMP_NOTIF_ADDFD_SIZE {
                return Err(SyscallError::Fault);
            }
            let addfd = labi::SeccompNotifAddfd::from_bytes(&raw)
                .ok_or(SyscallError::InvalidArgument)?;
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            let remote_fd = listener.addfd(&task, addfd)?;
            Ok(remote_fd as u64)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

fn set_seccomp_strict() -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    if !task.process.seccomp_filters.lock().is_empty() {
        return Err(SyscallError::InvalidArgument);
    }
    task.process.seccomp_strict.store(true, Ordering::Relaxed);
    Ok(())
}

fn linux_prctl(
    option: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> Result<u64, SyscallError> {
    match option {
        labi::PR_SET_NO_NEW_PRIVS => {
            if arg2 != 1 || arg3 != 0 || arg4 != 0 || arg5 != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            task.process.no_new_privs.store(true, Ordering::Relaxed);
            Ok(0)
        }
        labi::PR_GET_NO_NEW_PRIVS => {
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            Ok(if task.process.no_new_privs.load(Ordering::Relaxed) {
                1
            } else {
                0
            })
        }
        labi::PR_SET_SECCOMP => match arg2 {
            labi::SECCOMP_MODE_FILTER => {
                let _ = install_seccomp_filter(arg3, 0)?;
                Ok(0)
            }
            labi::SECCOMP_MODE_STRICT => {
                set_seccomp_strict()?;
                Ok(0)
            }
            _ => Err(SyscallError::InvalidArgument),
        },
        labi::PR_GET_SECCOMP => {
            let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
            let mode = if task.process.seccomp_strict.load(Ordering::Relaxed) {
                1
            } else if task.process.seccomp_filters.lock().is_empty() {
                0
            } else {
                2
            };
            Ok(mode)
        }
        _ => Ok(0),
    }
}

fn linux_seccomp(operation: u64, flags: u64, args: u64) -> Result<u64, SyscallError> {
    match operation {
        labi::SECCOMP_SET_MODE_FILTER => {
            let fd = install_seccomp_filter(args, flags)?;
            Ok(fd.map(|fd| fd as u64).unwrap_or(0))
        }
        labi::SECCOMP_SET_MODE_STRICT => {
            if flags != 0 {
                return Err(SyscallError::InvalidArgument);
            }
            set_seccomp_strict()?;
            Ok(0)
        }
        labi::SECCOMP_GET_ACTION_AVAIL => {
            if flags != 0 || args == 0 {
                return Err(SyscallError::InvalidArgument);
            }
            let raw = UserSliceRead::new(args, 4)?.read_to_vec()?;
            if raw.len() != 4 {
                return Err(SyscallError::Fault);
            }
            let action = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            match action {
                labi::SECCOMP_RET_ALLOW
                | labi::SECCOMP_RET_ERRNO
                | labi::SECCOMP_RET_TRAP
                | labi::SECCOMP_RET_TRACE
                | labi::SECCOMP_RET_USER_NOTIF
                | labi::SECCOMP_RET_KILL_PROCESS
                | labi::SECCOMP_RET_KILL_THREAD
                | labi::SECCOMP_RET_LOG => Ok(0),
                _ => Err(SyscallError::NotSupported),
            }
        }
        labi::SECCOMP_GET_NOTIF_SIZES => {
            if flags != 0 || args == 0 {
                return Err(SyscallError::InvalidArgument);
            }
            let bytes = labi::seccomp_notif_sizes_bytes();
            if UserSliceWrite::new(args, bytes.len())?.copy_from(&bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
            Ok(0)
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

// ── Paths ────────────────────────────────────────────────────────────────────

/// Reads a NUL-terminated Linux path from userspace.
fn read_path(ptr: u64) -> Result<String, SyscallError> {
    vfs::read_user_path(ptr, 0)
}

fn set_cloexec(fd: u32) -> Result<(), SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let mut table = task.process.fd_table.lock();
    table.set_cloexec(fd, true)
}

fn linux_open(path_ptr: u64, linux_flags: u64) -> Result<u64, SyscallError> {
    let path = read_path(path_ptr)?;
    let flags = posix_oflags_to_strat9(linux_flags as u32);
    let want_read = flags.contains(OpenFlags::READ) || flags.contains(OpenFlags::DIRECTORY);
    let want_write = flags.contains(OpenFlags::WRITE)
        || flags.contains(OpenFlags::CREATE)
        || flags.contains(OpenFlags::TRUNCATE)
        || flags.contains(OpenFlags::APPEND);
    let abs = vfs::resolve_and_check_path_for_current_task(&path, want_read, want_write, false)?;
    let fd = vfs::open(&abs, flags)?;
    if (linux_flags as u32) & O_CLOEXEC != 0 {
        set_cloexec(fd)?;
    }
    Ok(fd as u64)
}

pub(crate) fn linux_openat(dir_fd: u64, path_ptr: u64, linux_flags: u64) -> Result<u64, SyscallError> {
    let path = read_path(path_ptr)?;
    let flags = posix_oflags_to_strat9(linux_flags as u32);
    let fd = vfs::open_at(linux_dirfd(dir_fd), &path, flags)?;
    if (linux_flags as u32) & O_CLOEXEC != 0 {
        set_cloexec(fd)?;
    }
    Ok(fd as u64)
}

/// Normalize a Linux `dirfd` register argument (which may be zero-extended
/// 32-bit `-100` or sign-extended) to the kernel's 64-bit `AT_FDCWD` sentinel.
#[inline]
fn linux_dirfd(arg: u64) -> u64 {
    (arg as u32 as i32 as i64) as u64
}

#[inline]
fn le_u64(raw: &[u8], off: usize) -> Option<u64> {
    raw.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

pub(crate) fn linux_openat2(dir_fd: u64, path_ptr: u64, how_ptr: u64, size: u64) -> Result<u64, SyscallError> {
    let size_usize = usize::try_from(size).map_err(|_| SyscallError::InvalidArgument)?;
    if size_usize < LINUX_OPEN_HOW_SIZE || size_usize > 4096 || how_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let raw = UserSliceRead::new(how_ptr, LINUX_OPEN_HOW_SIZE)?.read_to_vec()?;
    let flags = le_u64(&raw, 0).ok_or(SyscallError::Fault)?;
    let mode = le_u64(&raw, 8).ok_or(SyscallError::Fault)?;
    let resolve = le_u64(&raw, 16).ok_or(SyscallError::Fault)?;

    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_NOCTTY: u64 = 0o400;
    const O_TRUNC: u64 = 0o1000;
    const O_APPEND: u64 = 0o2000;
    const O_NONBLOCK: u64 = 0o4000;
    const O_DSYNC: u64 = 0o10000;
    const O_DIRECT: u64 = 0o40000;
    const O_LARGEFILE: u64 = 0o100000;
    const O_DIRECTORY: u64 = 0o200000;
    const O_NOFOLLOW: u64 = 0o400000;
    const O_NOATIME: u64 = 0o1000000;
    const O_CLOEXEC_U64: u64 = 0o2000000;
    const O_SYNC_BITS: u64 = 0o4010000;
    const O_PATH: u64 = 0o10000000;
    const KNOWN_FLAGS: u64 = 0o3
        | O_CREAT
        | O_EXCL
        | O_NOCTTY
        | O_TRUNC
        | O_APPEND
        | O_NONBLOCK
        | O_DSYNC
        | O_DIRECT
        | O_LARGEFILE
        | O_DIRECTORY
        | O_NOFOLLOW
        | O_NOATIME
        | O_CLOEXEC_U64
        | O_SYNC_BITS
        | O_PATH;
    if flags & !KNOWN_FLAGS != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if (flags & O_CREAT) == 0 && mode != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if mode & !0o7777 != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let resolve_known = labi::RESOLVE_NO_XDEV
        | labi::RESOLVE_NO_MAGICLINKS
        | labi::RESOLVE_NO_SYMLINKS
        | labi::RESOLVE_BENEATH
        | labi::RESOLVE_IN_ROOT
        | labi::RESOLVE_CACHED;
    if resolve & !resolve_known != 0
        || (resolve & labi::RESOLVE_BENEATH != 0 && resolve & labi::RESOLVE_IN_ROOT != 0)
    {
        return Err(SyscallError::InvalidArgument);
    }

    let path = read_path(path_ptr)?;
    let converted = posix_oflags_to_strat9(flags as u32);
    let fd = vfs::open_at2(linux_dirfd(dir_fd), &path, converted, resolve)?;
    if flags & O_CREAT != 0 && mode != 0 {
        let _ = vfs::sys_fchmod(fd, mode & 0o7777);
    }
    if flags & O_CLOEXEC_U64 != 0 {
        set_cloexec(fd)?;
    }
    Ok(fd as u64)
}

pub(crate) fn linux_statx(
    dir_fd: u64,
    path_ptr: u64,
    flags: u64,
    _mask: u64,
    statx_ptr: u64,
) -> Result<u64, SyscallError> {
    if statx_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    const AT_NO_AUTOMOUNT: u64 = 0x800;
    const AT_STATX_SYNC_TYPE: u64 = 0x6000;
    let allowed =
        labi::AT_SYMLINK_NOFOLLOW | labi::AT_EMPTY_PATH | AT_NO_AUTOMOUNT | AT_STATX_SYNC_TYPE;
    if flags & !allowed != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let path = read_path(path_ptr)?;
    let dir = linux_dirfd(dir_fd);
    let st = if path.is_empty() && flags & labi::AT_EMPTY_PATH != 0 {
        if dir == AT_FDCWD as u64 {
            vfs::fstat_at(AT_FDCWD as u64, ".")?
        } else {
            let fd = u32::try_from(dir).map_err(|_| SyscallError::BadHandle)?;
            if super::linux_socket::is_socket(fd) {
                let mut st = crate::vfs::FileStat::zeroed();
                st.st_mode = 0o140000 | 0o777;
                st.st_nlink = 1;
                st
            } else {
                vfs::fstat(fd)?
            }
        }
    } else if path.is_empty() && flags & labi::AT_EMPTY_PATH == 0 {
        return Err(SyscallError::NotFound);
    } else {
        vfs::fstat_at(dir, &path)?
    };
    let statx = LinuxStatx::from_file_stat(&st);
    UserSliceWrite::new(statx_ptr, LinuxStatx::SIZE)?.copy_from(statx.wire_bytes());
    Ok(0)
}

fn linux_one_path(
    ptr: u64,
    f: impl FnOnce(&str) -> Result<(), SyscallError>,
) -> Result<u64, SyscallError> {
    let path = read_path(ptr)?;
    let abs = vfs::resolve_and_check_path_for_current_task(&path, false, true, false)?;
    f(&abs)?;
    Ok(0)
}

fn linux_one_path_w(
    ptr: u64,
    f: impl FnOnce(&str) -> Result<(), SyscallError>,
) -> Result<u64, SyscallError> {
    linux_one_path(ptr, f)
}

fn linux_two_paths(
    old_ptr: u64,
    new_ptr: u64,
    f: impl FnOnce(&str, &str) -> Result<(), SyscallError>,
) -> Result<u64, SyscallError> {
    let old = read_path(old_ptr)?;
    let new = read_path(new_ptr)?;
    let old_abs = vfs::resolve_and_check_path_for_current_task(&old, true, false, false)?;
    let new_abs = vfs::resolve_and_check_path_for_current_task(&new, false, true, false)?;
    f(&old_abs, &new_abs)?;
    Ok(0)
}

fn linux_symlink(target_ptr: u64, link_ptr: u64) -> Result<u64, SyscallError> {
    let target = read_path(target_ptr)?;
    let link = read_path(link_ptr)?;
    let link_abs = vfs::resolve_and_check_path_for_current_task(&link, false, true, false)?;
    vfs::symlink(&target, &link_abs)?;
    Ok(0)
}

fn linux_readlink(path_ptr: u64, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    let path = read_path(path_ptr)?;
    let abs = vfs::resolve_and_check_path_for_current_task(&path, true, false, false)?;
    let target = vfs::readlink(&abs)?;
    let bytes = target.as_bytes();
    let n = bytes.len().min(buf_len as usize);
    if n != 0 {
        UserSliceWrite::new(buf_ptr, n)?.copy_from(&bytes[..n]);
    }
    Ok(n as u64)
}

// ── Metadata ─────────────────────────────────────────────────────────────────

fn write_linux_stat(ptr: u64, st: &crate::vfs::FileStat) -> Result<u64, SyscallError> {
    let linux = LinuxStat::from_file_stat(st);
    UserSliceWrite::new(ptr, LinuxStat::SIZE)?.copy_from(linux.wire_bytes());
    Ok(0)
}

fn linux_stat_path(path_ptr: u64, stat_ptr: u64) -> Result<u64, SyscallError> {
    let path = read_path(path_ptr)?;
    let st = vfs::fstat_at(AT_FDCWD as u64, &path)?;
    write_linux_stat(stat_ptr, &st)
}

fn linux_fstat(fd: u32, stat_ptr: u64) -> Result<u64, SyscallError> {
    if super::linux_socket::is_socket(fd) {
        let mut st = crate::vfs::FileStat::zeroed();
        st.st_mode = 0o140000 | 0o777;
        st.st_nlink = 1;
        return write_linux_stat(stat_ptr, &st);
    }
    let st = vfs::fstat(fd)?;
    write_linux_stat(stat_ptr, &st)
}

fn linux_fstatat(dir_fd: u64, path_ptr: u64, stat_ptr: u64) -> Result<u64, SyscallError> {
    let path = read_path(path_ptr)?;
    let st = vfs::fstat_at(linux_dirfd(dir_fd), &path)?;
    write_linux_stat(stat_ptr, &st)
}

fn linux_getdents64(fd: u32, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let file = task.process.fd_table.lock().get(fd)?;
    let entries = file.readdir()?;
    let start = core::cmp::min(file.tell() as usize, entries.len());
    let max = buf_len as usize;
    let mut out: Vec<u8> = Vec::new();
    let mut emitted = 0usize;
    for entry in entries.iter().skip(start) {
        let reclen = dirent64_reclen(entry.name.len());
        if out.len() + reclen > max {
            break;
        }
        let mut tmp = [0u8; 280];
        let n = write_dirent64(
            &mut tmp[..reclen],
            entry.ino,
            (start + emitted + 1) as i64,
            entry.file_type,
            entry.name.as_bytes(),
        )
        .ok_or(SyscallError::InvalidArgument)?;
        out.extend_from_slice(&tmp[..n]);
        emitted += 1;
    }
    if !out.is_empty() {
        UserSliceWrite::new(buf_ptr, out.len())?.copy_from(&out);
        file.seek((start + emitted) as u64)?;
    }
    Ok(out.len() as u64)
}

// ── Vectored I/O ─────────────────────────────────────────────────────────────

fn read_iovecs(iov_ptr: u64, iovcnt: u64) -> Result<Vec<(u64, u64)>, SyscallError> {
    if iovcnt == 0 {
        return Ok(Vec::new());
    }
    if iovcnt > MAX_IOV as u64 || iov_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let mut out = Vec::with_capacity(iovcnt as usize);
    for i in 0..iovcnt {
        let addr = iov_ptr.checked_add(i * 16).ok_or(SyscallError::Fault)?;
        let user = UserSliceRead::new(addr, 16)?;
        let mut buf = [0u8; 16];
        let _ = user.copy_to(&mut buf);
        let base = u64::from_ne_bytes(buf[0..8].try_into().unwrap());
        let len = u64::from_ne_bytes(buf[8..16].try_into().unwrap());
        out.push((base, len));
    }
    Ok(out)
}

pub(crate) fn linux_read_one(fd: u32, buf_ptr: u64, len: u64) -> Result<u64, SyscallError> {
    match super::linux_socket::read_if_socket(fd, buf_ptr, len) {
        Some(result) => result,
        None => vfs::sys_read(fd, buf_ptr, len),
    }
}

pub(crate) fn linux_write_one(fd: u32, buf_ptr: u64, len: u64) -> Result<u64, SyscallError> {
    match super::linux_socket::write_if_socket(fd, buf_ptr, len) {
        Some(result) => result,
        None => vfs::sys_write(fd, buf_ptr, len),
    }
}

pub(crate) fn linux_writev(fd: u32, iov_ptr: u64, iovcnt: u64) -> Result<u64, SyscallError> {
    let mut total = 0u64;
    for (base, len) in read_iovecs(iov_ptr, iovcnt)? {
        if len == 0 {
            continue;
        }
        let n = linux_write_one(fd, base, len)?;
        total += n;
        if n < len {
            break;
        }
    }
    Ok(total)
}

pub(crate) fn linux_readv(fd: u32, iov_ptr: u64, iovcnt: u64) -> Result<u64, SyscallError> {
    let mut total = 0u64;
    for (base, len) in read_iovecs(iov_ptr, iovcnt)? {
        if len == 0 {
            continue;
        }
        let n = linux_read_one(fd, base, len)?;
        total += n;
        if n < len {
            break;
        }
    }
    Ok(total)
}

// ── Process helpers ──────────────────────────────────────────────────────────

/// True when the calling task belongs to a silo with a PID namespace.
fn in_pid_namespace() -> bool {
    crate::silo::local_pid_for_current_task().is_some()
}

/// Translate a container-local PID to the kernel-global PID (identity when
/// the current silo has no PID namespace).
fn translate_local_pid(pid: u64) -> Result<u64, SyscallError> {
    if pid == 0 {
        return Ok(0);
    }
    let local = u32::try_from(pid).map_err(|_| SyscallError::InvalidArgument)?;
    crate::silo::global_pid_for_local_pid(local)
        .map(|global| global as u64)
        .ok_or(SyscallError::NoSuchProcess)
}

/// Translate a kernel-global PID back to the current silo's local PID.
fn localize_global_pid(global: u64) -> u64 {
    let Ok(pid) = u32::try_from(global) else {
        return global;
    };
    crate::silo::local_pid_for_global_pid(pid)
        .map(|local| local as u64)
        .unwrap_or(global)
}

fn linux_getuid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host = task.uid.load(Ordering::Relaxed);
    Ok(crate::silo::translate_uid_from_host(host) as u64)
}

fn linux_geteuid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host = task.euid.load(Ordering::Relaxed);
    Ok(crate::silo::translate_uid_from_host(host) as u64)
}

fn linux_getgid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host = task.gid.load(Ordering::Relaxed);
    Ok(crate::silo::translate_gid_from_host(host) as u64)
}

fn linux_getegid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host = task.egid.load(Ordering::Relaxed);
    Ok(crate::silo::translate_gid_from_host(host) as u64)
}

fn linux_setuid(uid: u64) -> Result<u64, SyscallError> {
    if uid > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host_uid = crate::silo::translate_uid_to_host(uid as u32)?;
    let host_euid = task.euid.load(Ordering::Relaxed);
    let cur_host_uid = task.uid.load(Ordering::Relaxed);
    let privileged = crate::silo::host_uid_is_namespace_root(host_euid);
    if !privileged && host_uid != cur_host_uid && host_uid != host_euid {
        return Err(SyscallError::PermissionDenied);
    }
    task.uid.store(host_uid, Ordering::Relaxed);
    task.euid.store(host_uid, Ordering::Relaxed);
    Ok(0)
}

fn linux_setgid(gid: u64) -> Result<u64, SyscallError> {
    if gid > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let host_gid = crate::silo::translate_gid_to_host(gid as u32)?;
    let host_euid = task.euid.load(Ordering::Relaxed);
    let cur_host_gid = task.gid.load(Ordering::Relaxed);
    let cur_host_egid = task.egid.load(Ordering::Relaxed);
    let privileged = crate::silo::host_uid_is_namespace_root(host_euid);
    if !privileged && host_gid != cur_host_gid && host_gid != cur_host_egid {
        return Err(SyscallError::PermissionDenied);
    }
    task.gid.store(host_gid, Ordering::Relaxed);
    task.egid.store(host_gid, Ordering::Relaxed);
    Ok(0)
}

fn linux_getpid() -> Result<u64, SyscallError> {
    if let Some(local) = crate::silo::local_pid_for_current_tgid() {
        Ok(local as u64)
    } else {
        super::process::sys_getpid()
    }
}

fn linux_gettid() -> Result<u64, SyscallError> {
    if let Some(local) = crate::silo::local_pid_for_current_task() {
        Ok(local as u64)
    } else {
        super::process::sys_gettid()
    }
}

fn linux_getppid() -> Result<u64, SyscallError> {
    if crate::silo::local_pid_for_current_task().is_some() {
        Ok(crate::silo::local_ppid_for_current_task().unwrap_or(0) as u64)
    } else {
        super::process::sys_getppid()
    }
}

fn linux_getpgid(pid: i64) -> Result<u64, SyscallError> {
    let pid = if pid > 0 {
        translate_local_pid(pid as u64)? as i64
    } else {
        pid
    };
    super::process::sys_getpgid(pid).map(localize_global_pid)
}

fn linux_setpgid(pid: i64, pgid: i64) -> Result<u64, SyscallError> {
    let pid = if pid > 0 {
        translate_local_pid(pid as u64)? as i64
    } else {
        pid
    };
    let pgid = if pgid > 0 {
        translate_local_pid(pgid as u64)? as i64
    } else {
        pgid
    };
    super::process::sys_setpgid(pid, pgid)
}

fn linux_getsid(pid: i64) -> Result<u64, SyscallError> {
    let pid = if pid > 0 {
        translate_local_pid(pid as u64)? as i64
    } else {
        pid
    };
    super::process::sys_getsid(pid).map(localize_global_pid)
}

fn linux_fork(frame: &SyscallFrame) -> Result<u64, SyscallError> {
    let result = super::fork::sys_fork(frame)?;
    Ok(localize_global_pid(result.child_pid as u64))
}

fn linux_kill(pid: i64, signal: u32) -> Result<u64, SyscallError> {
    if pid > 0 {
        let global =
            translate_local_pid(pid as u64).map_err(|_| SyscallError::NoSuchProcess)? as i64;
        super::signal::sys_kill(global, signal)
    } else if in_pid_namespace() {
        // Group/broadcast signals are not translated across PID namespaces.
        Err(SyscallError::PermissionDenied)
    } else {
        super::signal::sys_kill(pid, signal)
    }
}

fn translate_local_tid(tid: u64) -> Result<u64, SyscallError> {
    if tid == 0 {
        return Ok(0);
    }
    let local = u32::try_from(tid).map_err(|_| SyscallError::InvalidArgument)?;
    crate::silo::global_tid_for_local_pid(local)
        .map(|global| global as u64)
        .ok_or(SyscallError::NoSuchProcess)
}

fn linux_tkill(tid: u64, signal: u64) -> Result<u64, SyscallError> {
    let global_tid = translate_local_tid(tid).map_err(|_| SyscallError::NoSuchProcess)?;
    let global_tgid = current_global_tgid();
    super::process::sys_tgkill(global_tgid, global_tid, signal)
}

fn current_global_tgid() -> u64 {
    current_task_clone()
        .map(|task| task.tgid as u64)
        .unwrap_or(0)
}

fn linux_tgkill(tgid: u64, tid: u64, signal: u64) -> Result<u64, SyscallError> {
    let global_tgid = translate_local_pid(tgid).map_err(|_| SyscallError::NoSuchProcess)?;
    let global_tid = translate_local_tid(tid).map_err(|_| SyscallError::NoSuchProcess)?;
    super::process::sys_tgkill(global_tgid, global_tid, signal)
}

fn linux_uname(uts_ptr: u64) -> Result<u64, SyscallError> {
    let (hostname, domainname) = crate::silo::uts_for_current_task().unwrap_or_default();
    let host: &[u8] = if hostname.is_empty() {
        b"localhost"
    } else {
        hostname.as_bytes()
    };
    let domain: &[u8] = if domainname.is_empty() {
        b"localdomain"
    } else {
        domainname.as_bytes()
    };
    let uts = LinuxUtsName::new(b"Linux", host, b"0.1.0", b"Strat9-OS", b"x86_64", domain);
    UserSliceWrite::new(uts_ptr, strat9_abi::linux::LINUX_UTSNAME_SIZE)?
        .copy_from(uts.wire_bytes());
    Ok(0)
}

fn linux_clone(
    frame: &mut SyscallFrame,
    flags: u64,
    stack: u64,
    parent_tid: u64,
    child_tid: u64,
    tls: u64,
) -> Result<u64, SyscallError> {
    let parent = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // A clone without CLONE_VM is a fork-like process creation.
    if flags & labi::CLONE_VM == 0 {
        let result = super::fork::sys_fork(frame)?;
        if flags & labi::CLONE_PARENT_SETTID != 0 {
            if parent_tid == 0 {
                return Err(SyscallError::Fault);
            }
            let tid = result.child_pid as u32;
            UserSliceWrite::new(parent_tid, 4)?.copy_from(&tid.to_ne_bytes());
        }
        return Ok(localize_global_pid(result.child_pid as u64));
    }

    if parent.is_kernel() {
        return Err(SyscallError::PermissionDenied);
    }
    let supported = labi::CLONE_VM
        | labi::CLONE_FS
        | labi::CLONE_FILES
        | labi::CLONE_SIGHAND
        | labi::CLONE_THREAD
        | labi::CLONE_SYSVSEM
        | labi::CLONE_SETTLS
        | labi::CLONE_PARENT_SETTID
        | labi::CLONE_CHILD_SETTID
        | labi::CLONE_CHILD_CLEARTID
        | labi::CLONE_DETACHED
        | labi::CLONE_UNTRACED
        | labi::CLONE_PARENT;
    let unsupported_ns = labi::CLONE_NEWNS
        | labi::CLONE_NEWCGROUP
        | labi::CLONE_NEWUTS
        | labi::CLONE_NEWIPC
        | labi::CLONE_NEWUSER
        | labi::CLONE_NEWPID
        | labi::CLONE_NEWNET
        | labi::CLONE_IO
        | labi::CLONE_PIDFD;
    if flags & !(supported | unsupported_ns) != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if flags & unsupported_ns != 0 {
        return Err(SyscallError::NotImplemented);
    }
    // Shared-VM clone is implemented for threads sharing this process.
    if flags & labi::CLONE_THREAD == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if stack == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let clear_ptr = if flags & labi::CLONE_CHILD_CLEARTID != 0 {
        if child_tid == 0 {
            return Err(SyscallError::Fault);
        }
        let _ = UserSliceWrite::new(child_tid, 4)?;
        child_tid
    } else {
        0
    };
    if flags & labi::CLONE_PARENT_SETTID != 0 {
        if parent_tid == 0 {
            return Err(SyscallError::Fault);
        }
        let _ = UserSliceWrite::new(parent_tid, 4)?;
    }
    if flags & labi::CLONE_CHILD_SETTID != 0 {
        if child_tid == 0 {
            return Err(SyscallError::Fault);
        }
        let _ = UserSliceWrite::new(child_tid, 4)?;
    }
    let tls_base = if flags & labi::CLONE_SETTLS != 0 {
        Some(tls)
    } else {
        None
    };
    let child = crate::process::thread_ops::create_clone_thread_task(
        &parent, frame, stack, tls_base, clear_ptr,
    )?;
    let tid_value = child.tid;
    if flags & labi::CLONE_PARENT_SETTID != 0 {
        UserSliceWrite::new(parent_tid, 4)?.copy_from(&tid_value.to_ne_bytes());
    }
    if flags & labi::CLONE_CHILD_SETTID != 0 {
        UserSliceWrite::new(child_tid, 4)?.copy_from(&tid_value.to_ne_bytes());
    }
    if let Err(error) = crate::silo::add_child_task_to_silo(parent.id, child.clone()) {
        crate::process::thread_ops::free_thread_bootstrap_ctx(&child);
        return Err(error);
    }
    Ok(tid_value as u64)
}

fn linux_clone3(frame: &mut SyscallFrame, args_ptr: u64, size: u64) -> Result<u64, SyscallError> {
    let size_usize = usize::try_from(size).map_err(|_| SyscallError::InvalidArgument)?;
    if args_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    if size_usize < LINUX_CLONE_ARGS_SIZE_VER0 || size_usize > 4096 {
        return Err(SyscallError::InvalidArgument);
    }
    let copy_len = core::cmp::min(size_usize, LINUX_CLONE_ARGS_SIZE);
    let raw = UserSliceRead::new(args_ptr, copy_len)?.read_to_vec()?;
    let field = |off: usize| le_u64(&raw, off).unwrap_or(0);
    let args = LinuxCloneArgs {
        flags: field(0),
        pidfd: field(8),
        child_tid: field(16),
        parent_tid: field(24),
        exit_signal: field(32),
        stack: field(40),
        stack_size: field(48),
        tls: field(56),
        set_tid: field(64),
        set_tid_size: field(72),
        cgroup: field(80),
    };
    if args.set_tid != 0 || args.set_tid_size != 0 || args.cgroup != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if args.flags & labi::CLONE_PIDFD != 0 {
        return Err(SyscallError::NotImplemented);
    }
    let child_stack = if args.stack != 0 {
        if args.stack_size == 0 {
            return Err(SyscallError::InvalidArgument);
        }
        args.stack
            .checked_add(args.stack_size)
            .ok_or(SyscallError::InvalidArgument)?
    } else if args.stack_size != 0 {
        return Err(SyscallError::InvalidArgument);
    } else {
        0
    };
    linux_clone(
        frame,
        args.flags,
        child_stack,
        args.parent_tid,
        args.child_tid,
        args.tls,
    )
}

/// Refresh the registered Linux `struct rseq` CPU ids for the current task
/// when it is scheduled on a different CPU. Called at context-switch safe
/// points (after the new address space is active).
pub(crate) fn sync_current_rseq_cpu() {
    let Some(task) = current_task_clone() else {
        return;
    };
    let ptr = task.rseq_ptr.load(core::sync::atomic::Ordering::Acquire);
    if ptr == 0 {
        return;
    }
    let cpu = crate::arch::percpu::current_cpu_index() as u32;
    if task.rseq_cpu.load(core::sync::atomic::Ordering::Relaxed) == cpu {
        return;
    }
    let mut cpu_ids = [0u8; 8];
    cpu_ids[0..4].copy_from_slice(&cpu.to_le_bytes());
    cpu_ids[4..8].copy_from_slice(&cpu.to_le_bytes());
    if let Ok(slice) = UserSliceWrite::new(ptr, cpu_ids.len()) {
        if slice.copy_from(&cpu_ids) == cpu_ids.len() {
            task.rseq_cpu
                .store(cpu, core::sync::atomic::Ordering::Release);
        }
    }
}

fn linux_rseq(ptr: u64, len: u64, flags: u64, sig: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    if ptr == 0 {
        if len == 0 && flags == 0 && sig == 0 {
            task.rseq_ptr
                .store(0, core::sync::atomic::Ordering::Release);
            return Ok(0);
        }
        return Err(SyscallError::InvalidArgument);
    }
    if len != LINUX_RSEQ_SIZE as u64 || flags != 0 || sig != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if (ptr & 0x1f) != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if task.rseq_ptr.load(core::sync::atomic::Ordering::Acquire) != 0 {
        return Err(SyscallError::Busy);
    }
    if ptr >= crate::memory::userslice::USER_SPACE_END {
        return Err(SyscallError::Fault);
    }
    let cpu = crate::arch::percpu::current_cpu_index() as u32;
    let mut cpu_ids = [0u8; 8];
    cpu_ids[0..4].copy_from_slice(&cpu.to_le_bytes());
    cpu_ids[4..8].copy_from_slice(&cpu.to_le_bytes());
    UserSliceWrite::new(ptr, cpu_ids.len())?.copy_from(&cpu_ids);
    task.rseq_ptr
        .store(ptr, core::sync::atomic::Ordering::Release);
    task.rseq_cpu
        .store(cpu, core::sync::atomic::Ordering::Release);
    Ok(0)
}

fn linux_wait4(
    pid: i64,
    status_ptr: u64,
    options: u64,
    rusage_ptr: u64,
) -> Result<u64, SyscallError> {
    let wait_pid = if pid > 0 {
        translate_local_pid(pid as u64).map_err(|_| SyscallError::NoChildren)? as i64
    } else {
        pid
    };
    let result = super::wait::sys_waitpid(wait_pid, status_ptr, options as u32)?;
    let result = localize_global_pid(result);
    if rusage_ptr != 0 {
        // Linux `struct rusage` is 144 bytes on x86_64; no fields are tracked
        // yet, so report an empty usage record rather than failing the wait.
        let zeros = [0u8; 144];
        UserSliceWrite::new(rusage_ptr, zeros.len())?.copy_from(&zeros);
    }
    Ok(result)
}

fn write_siginfo(
    infop: u64,
    signo: i32,
    code: i32,
    pid: i32,
    uid: u32,
    status: i32,
) -> Result<(), SyscallError> {
    let mut info = [0u8; 128];
    info[0..4].copy_from_slice(&signo.to_le_bytes());
    info[4..8].copy_from_slice(&0i32.to_le_bytes());
    info[8..12].copy_from_slice(&code.to_le_bytes());
    info[16..20].copy_from_slice(&pid.to_le_bytes());
    info[20..24].copy_from_slice(&uid.to_le_bytes());
    info[24..28].copy_from_slice(&status.to_le_bytes());
    let user = UserSliceWrite::new(infop, info.len())?;
    if user.copy_from(&info) != info.len() {
        return Err(SyscallError::Fault);
    }
    Ok(())
}

fn linux_waitid(
    idtype: u32,
    id: u64,
    infop: u64,
    options: u32,
    rusage_ptr: u64,
) -> Result<u64, SyscallError> {
    const P_ALL: u32 = 0;
    const P_PID: u32 = 1;
    const WNOHANG: u32 = 1;
    const WEXITED: u32 = 4;
    const WNOWAIT: u32 = 0x0100_0000;
    if options & !(WNOHANG | WEXITED | 2 | 8) != 0 || options & WNOWAIT != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if options & WEXITED == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if infop == 0 {
        return Err(SyscallError::Fault);
    }
    let parent_id = current_task_id().ok_or(SyscallError::Fault)?;
    let target = match idtype {
        P_ALL => None,
        P_PID => {
            let local = u32::try_from(id).map_err(|_| SyscallError::InvalidArgument)?;
            let global = translate_local_pid(local as u64)?;
            let global = u32::try_from(global).map_err(|_| SyscallError::InvalidArgument)?;
            Some(get_child_task_id_by_pid(parent_id, global).ok_or(SyscallError::NoChildren)?)
        }
        _ => return Err(SyscallError::InvalidArgument),
    };
    let wnohang = options & WNOHANG != 0;
    let result = loop {
        match try_wait_child(parent_id, target) {
            WaitChildResult::Reaped { pid, status, .. } => break Some((pid, status)),
            WaitChildResult::NoChildren => return Err(SyscallError::NoChildren),
            WaitChildResult::StillRunning => {
                if wnohang {
                    break None;
                }
                if has_pending_signals() {
                    return Err(SyscallError::Interrupted);
                }
                block_current_task();
            }
        }
    };
    match result {
        Some((pid, status)) => {
            let uid = current_task_clone()
                .map(|task| task.uid.load(core::sync::atomic::Ordering::Relaxed))
                .unwrap_or(0);
            write_siginfo(
                infop,
                17, // SIGCHLD
                1,  // CLD_EXITED
                localize_global_pid(pid as u64) as i32,
                uid,
                status & 0xff,
            )?;
        }
        None => {
            write_siginfo(infop, 0, 0, 0, 0, 0)?;
        }
    }
    if rusage_ptr != 0 {
        let zeros = [0u8; 144];
        let user = UserSliceWrite::new(rusage_ptr, zeros.len())?;
        if user.copy_from(&zeros) != zeros.len() {
            return Err(SyscallError::Fault);
        }
    }
    Ok(0)
}

fn linux_getcpu(cpu_ptr: u64, node_ptr: u64, _cache_ptr: u64) -> Result<u64, SyscallError> {
    if cpu_ptr != 0 {
        let cpu = crate::arch::percpu::current_cpu_index() as u32;
        let user = UserSliceWrite::new(cpu_ptr, 4)?;
        if user.copy_from(&cpu.to_le_bytes()) != 4 {
            return Err(SyscallError::Fault);
        }
    }
    if node_ptr != 0 {
        let node = 0u32;
        let user = UserSliceWrite::new(node_ptr, 4)?;
        if user.copy_from(&node.to_le_bytes()) != 4 {
            return Err(SyscallError::Fault);
        }
    }
    Ok(0)
}

fn linux_gettimeofday(tv_ptr: u64, tz_ptr: u64) -> Result<u64, SyscallError> {
    let ns = super::time::realtime_ns();
    let secs = (ns / 1_000_000_000) as i64;
    let usecs = ((ns % 1_000_000_000) / 1_000) as i64;
    if tv_ptr != 0 {
        let tv = LinuxTimeVal {
            tv_sec: secs,
            tv_usec: usecs,
        };
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&tv.tv_sec.to_ne_bytes());
        bytes[8..16].copy_from_slice(&tv.tv_usec.to_ne_bytes());
        UserSliceWrite::new(tv_ptr, 16)?.copy_from(&bytes);
    }
    if tz_ptr != 0 {
        let zeros = [0u8; 8];
        UserSliceWrite::new(tz_ptr, zeros.len())?.copy_from(&zeros);
    }
    Ok(0)
}

fn linux_clock_getres(clock_id: u32, res_ptr: u64) -> Result<u64, SyscallError> {
    if !matches!(clock_id, 0 | 1 | 7) {
        return Err(SyscallError::InvalidArgument);
    }
    if res_ptr != 0 {
        let mut bytes = [0u8; 16];
        // tv_sec = 0, tv_nsec = 1 (1 ns resolution).
        bytes[0..8].copy_from_slice(&0i64.to_ne_bytes());
        bytes[8..16].copy_from_slice(&1i64.to_ne_bytes());
        UserSliceWrite::new(res_ptr, 16)?.copy_from(&bytes);
    }
    Ok(0)
}

fn linux_getrlimit(_resource: u32, rlim_ptr: u64) -> Result<u64, SyscallError> {
    if rlim_ptr != 0 {
        // { rlim_cur: RLIM_INFINITY, rlim_max: RLIM_INFINITY }
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[8..16].copy_from_slice(&u64::MAX.to_ne_bytes());
        UserSliceWrite::new(rlim_ptr, 16)?.copy_from(&bytes);
    }
    Ok(0)
}

fn linux_fcntl(fd: u64, cmd: u64, arg: u64) -> Result<u64, SyscallError> {
    if let Some(result) = super::linux_socket::fcntl_if_socket(fd, cmd, arg) {
        return result;
    }
    const F_GETFL: u64 = 3;
    const F_SETFL: u64 = 4;
    const F_DUPFD_CLOEXEC: u64 = 1030;
    match cmd {
        F_GETFL => {
            let bits = super::fcntl::sys_fcntl(fd, F_GETFL, 0)?;
            let flags = OpenFlags::from_bits_truncate(bits as u32);
            Ok(strat9_open_flags_to_linux(flags) as u64)
        }
        F_SETFL => {
            let flags = posix_oflags_to_strat9(arg as u32);
            super::fcntl::sys_fcntl(fd, F_SETFL, flags.bits() as u64)
        }
        F_DUPFD_CLOEXEC => {
            let new_fd = super::fcntl::sys_fcntl(fd, super::fcntl::F_DUPFD, arg)?;
            set_cloexec(new_fd as u32)?;
            Ok(new_fd)
        }
        _ => super::fcntl::sys_fcntl(fd, cmd, arg),
    }
}

/// Pure futex operation decoding shared by the Linux personality.
const FUTEX_WAIT: u32 = 0;
const FUTEX_WAKE: u32 = 1;
const FUTEX_PRIVATE_FLAG: u32 = 128;

fn linux_futex(addr: u64, op: u32, val: u64, timeout_ptr: u64) -> Result<u64, SyscallError> {
    let cmd = op & !FUTEX_PRIVATE_FLAG;
    match cmd {
        FUTEX_WAIT => {
            let timeout_ns = if timeout_ptr != 0 {
                // Linux passes a relative `struct timespec`.
                let user = UserSliceRead::new(timeout_ptr, 16)?;
                let mut buf = [0u8; 16];
                let _ = user.copy_to(&mut buf);
                let sec = i64::from_ne_bytes(buf[0..8].try_into().unwrap());
                let nsec = i64::from_ne_bytes(buf[8..16].try_into().unwrap());
                if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
                    return Err(SyscallError::InvalidArgument);
                }
                (sec as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(nsec as u64)
            } else {
                0
            };
            super::futex::sys_futex_wait(addr, val as u32, timeout_ns)
        }
        FUTEX_WAKE => super::futex::sys_futex_wake(addr, val as u32),
        _ => Err(SyscallError::NotImplemented),
    }
}

fn linux_prlimit64(
    _pid: u64,
    _resource: u32,
    new_limit_ptr: u64,
    old_limit_ptr: u64,
) -> Result<u64, SyscallError> {
    if new_limit_ptr != 0 {
        // No per-process rlimit model exists yet; refuse changes explicitly
        // instead of pretending they were applied.
        return Err(SyscallError::PermissionDenied);
    }
    if old_limit_ptr != 0 {
        let mut bytes = [0u8; 16];
        bytes[0..8].copy_from_slice(&u64::MAX.to_ne_bytes());
        bytes[8..16].copy_from_slice(&u64::MAX.to_ne_bytes());
        UserSliceWrite::new(old_limit_ptr, 16)?.copy_from(&bytes);
    }
    Ok(0)
}

fn linux_time(tloc: u64) -> Result<u64, SyscallError> {
    let secs = (super::time::realtime_ns() / 1_000_000_000) as i64;
    if tloc != 0 {
        UserSliceWrite::new(tloc, 8)?.copy_from(&secs.to_ne_bytes());
    }
    Ok(secs as u64)
}

fn linux_sched_getaffinity(pid: u64, cpusetsize: u64, mask_ptr: u64) -> Result<u64, SyscallError> {
    if pid != 0 {
        return Err(SyscallError::NotImplemented);
    }
    if mask_ptr == 0 || cpusetsize == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let mask = super::sched::sys_sched_getaffinity()?;
    let len = core::cmp::min(cpusetsize, 8) as usize;
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&mask.to_ne_bytes());
    UserSliceWrite::new(mask_ptr, len)?.copy_from(&bytes[..len]);
    Ok(0)
}

fn linux_sched_setaffinity(pid: u64, cpusetsize: u64, mask_ptr: u64) -> Result<u64, SyscallError> {
    if pid != 0 {
        return Err(SyscallError::NotImplemented);
    }
    if mask_ptr == 0 || cpusetsize == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let len = core::cmp::min(cpusetsize, 8) as usize;
    let user = UserSliceRead::new(mask_ptr, len)?;
    let mut bytes = [0u8; 8];
    let _ = user.copy_to(&mut bytes[..len]);
    let mask = u64::from_ne_bytes(bytes);
    super::sched::sys_sched_setaffinity(mask)
}
