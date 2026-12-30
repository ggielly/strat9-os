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

//! Strat9-OS syscall dispatcher
//!
//! Routes syscall numbers to handler functions and converts results to RAX values.
//! Called from the naked `syscall_entry` assembly with a pointer to `SyscallFrame`.
//!
//! The main dispatch function is `__strat9_syscall_dispatch`, which matches on
//! the syscall number and calls the appropriate handler. Each handler returns a
//! `Result<u64, SyscallError>`, which is converted to a raw value in RAX.
//!
//! Handler implementations live in sibling modules (`net`, `volume`, `ipc_port`,
//! `ipc_ring`, `semaphore`, `pci`, `chan`, `debug`, etc.). Only the routing
//! logic and a handful of capability / process / file-io helpers remain here.
//
//

use crate::ipc::{channel, port, semaphore, shared_ring, ChanId, PortId, RingId, SemId};

use super::{
    chan, debug, error::SyscallError, exec::sys_execve, fork::sys_fork, iommu, ipc_port, ipc_ring,
    ipc_v2, net, numbers::*, pci, privilege as priv_sys, process as proc_sys, sched,
    semaphore as sem_handler, trace, transport, volume, SyscallFrame,
};
#[cfg(target_arch = "x86_64")]
use super::vmm;
use crate::{
    async_io::syscall as async_sys,
    capability::{release_capability, CapId, CapPermissions, ResourceType},
    memory::{UserSliceRead, UserSliceReadWrite, UserSliceWrite},
    process::current_task_clone,
    silo,
};
/// One-shot diagnostic flag to confirm syscalls reach the dispatcher.
static SYSCALL_DIAG_DONE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Rate-limit counter for the per-syscall ENTER trace (avoid flooding FORCE_LOCK under SMP).
/// Prints first 20 dispatches unconditionally, then every 10 000.
static SYSCALL_TRACE_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Main dispatch function called from `syscall_entry` assembly.
///
/// # Arguments
/// * `frame` - Pointer to the SyscallFrame on the kernel stack.
///
/// # Returns
/// The value to place in RAX (positive = success, negative = error).
///
/// # Safety
/// Called from naked assembly. `frame` must be a valid pointer to a
/// `SyscallFrame` on the current kernel stack.
#[no_mangle]
pub extern "C" fn __strat9_syscall_dispatch(frame: &mut SyscallFrame) -> u64 {
    let syscall_num = frame.rax as usize;
    let arg1 = frame.rdi;
    let arg2 = frame.rsi;
    let arg3 = frame.rdx;

    // One-shot diagnostic: confirm first syscall reaches the dispatcher.
    if !SYSCALL_DIAG_DONE.swap(true, core::sync::atomic::Ordering::Relaxed) {
        crate::e9_println!(
            "[syscall-FIRST] nr={} rip={:#x} tid={:?}",
            syscall_num,
            frame.rcx,
            crate::process::current_task_id().map(|t| t.as_u64())
        );
    }
    let arg4 = frame.r10;
    let arg5 = frame.r8;
    let arg6 = frame.r9;

    // Syscall tracing. The mask is checked first so the common (disabled)
    // path does not even take the scheduler lock to build a context.
    let trace_ctx = if crate::trace::enabled(crate::trace::category::SYSCALL_ALL) {
        crate::process::current_task_clone()
            .map(|t| crate::trace::TraceTaskCtx::from_task(t.as_ref()))
            .unwrap_or_else(crate::trace::TraceTaskCtx::empty)
    } else {
        crate::trace::TraceTaskCtx::empty()
    };
    if crate::trace::enabled(crate::trace::category::SYSCALL_ENTER) {
        crate::trace::record(
            crate::trace::category::SYSCALL_ENTER,
            crate::trace::TraceKind::SyscallEnter,
            0,
            trace_ctx,
            0,
            0,
            syscall_num as u64,
            0,
        );
    }

    // Rate-limited trace with relaxed-count optimisation.
    //
    // Most syscalls never log. We avoid the expensive `lock xadd` (atomic
    // RMW) by only doing it near sampling points. In the common case we use
    // a plain `store(Relaxed)`.
    // The count drifts slightly under SMP, but I think
    // for diagnostic sampling that is perfectly acceptable...
    // TODO : need review and refactor here. Not happy with the state
    //
    // First 20 calls logged unconditionally, then one sample every 10 000.
    {
        let n = SYSCALL_TRACE_COUNT.load(core::sync::atomic::Ordering::Relaxed);
        if n < 20 || n % 10_000 == 0 || n == u64::MAX {
            // Near a sampling point: synchronise with an accurate RMW.
            let n = SYSCALL_TRACE_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            if n < 20 || n % 10_000 == 0 {
                if let Some(tid) = crate::process::current_task_id() {
                    crate::e9_println!(
                        "[syscall] ENTER n={} tid={} nr={} arg1={:#x} arg2={:#x} rip={:#x} cpu={}",
                        n,
                        tid,
                        syscall_num,
                        arg1,
                        arg2,
                        frame.rcx,
                        crate::arch::percpu::current_cpu_index()
                    );
                }
            }
        } else {
            // Fast path: relaxed store avoids the `lock` bus stall entirely.
            // A race between cores may lose an increment. Harmless for sampling.
            SYSCALL_TRACE_COUNT.store(n + 1, core::sync::atomic::Ordering::Relaxed);
        }
    }

    let result = (|| -> Result<u64, SyscallError> {
        // ABI selection: a process that opted into the Linux personality uses
        // the Linux x86_64 number space from here on. Numbers overlap (0 is
        // SYS_NULL on Strat9, read(2) on Linux), so there is no fallback.
        let linux_abi = current_task_clone()
            .map(|task| task.process.is_linux_abi())
            .unwrap_or(false);
        if linux_abi {
            return super::linux::dispatch(frame);
        }
        match syscall_num {
        SYS_NULL => sys_null(),
        SYS_HANDLE_DUPLICATE => sys_handle_duplicate(arg1, arg2),
        SYS_HANDLE_CLOSE => sys_handle_close(arg1),
        SYS_HANDLE_WAIT => sys_handle_wait(arg1, arg2),
        SYS_HANDLE_GRANT => sys_handle_grant(arg1, arg2),
        SYS_HANDLE_GRANT_TO => {
            let rights = u32::try_from(arg3).map_err(|_| SyscallError::InvalidArgument)?;
            sys_handle_grant_to(arg1, arg2, rights)
        }
        SYS_HANDLE_REVOKE => sys_handle_revoke(arg1),
        SYS_HANDLE_INFO => sys_handle_info(arg1, arg2),
        SYS_HANDLE_WAIT_MANY => sys_handle_wait_many(arg1, arg2, arg3),

        // Memory management (block 100-199)
        SYS_MMAP => {
            let prot = u32::try_from(arg3).map_err(|_| SyscallError::InvalidArgument)?;
            let flags = u32::try_from(arg4).map_err(|_| SyscallError::InvalidArgument)?;
            super::mmap::sys_mmap(arg1, arg2, prot, flags, arg5, arg6)
        }
        SYS_MUNMAP => super::mmap::sys_munmap(arg1, arg2),
        SYS_BRK => super::mmap::sys_brk(arg1),
        SYS_MREMAP => super::mmap::sys_mremap(arg1, arg2, arg3, arg4),
        SYS_MPROTECT => super::mmap::sys_mprotect(arg1, arg2, arg3),
        SYS_MEM_REGION_EXPORT => super::mmap::sys_mem_region_export(arg1),
        SYS_MEM_REGION_MAP => super::mmap::sys_mem_region_map(arg1, arg2, arg3),
        SYS_MEM_REGION_INFO => super::mmap::sys_mem_region_info(arg1, arg2),
        SYS_MLOCK => super::mmap::sys_mlock(arg1, arg2),
        SYS_MUNLOCK => super::mmap::sys_munlock(arg1, arg2),

        // Process management (block 300-399)
        SYS_PROC_EXIT => sys_proc_exit(arg1),
        SYS_PROC_YIELD => sys_proc_yield(),
        SYS_PROC_FORK => sys_fork(frame).map(|result| result.child_pid as u64),
        SYS_PROC_GETPID | SYS_GETPID => proc_sys::sys_getpid(),
        SYS_PROC_GETPPID => proc_sys::sys_getppid(),
        SYS_GETTID => proc_sys::sys_gettid(),
        SYS_PROC_WAITPID => {
            let options = u32::try_from(arg3).map_err(|_| SyscallError::InvalidArgument)?;
            super::wait::sys_waitpid(arg1 as i64, arg2, options).map(|pid| pid as u64)
        }
        SYS_PROC_WAIT => super::wait::sys_wait(arg1),
        SYS_PROC_EXECVE => sys_execve(frame, arg1, arg2, arg3),
        SYS_PROC_SET_ABI => proc_sys::sys_set_abi(arg1),

        // File I/O (block 400-499)
        SYS_FCNTL => super::fcntl::sys_fcntl(arg1, arg2, arg3),
        SYS_SETPGID => proc_sys::sys_setpgid(arg1 as i64, arg2 as i64),
        SYS_GETPGID => proc_sys::sys_getpgid(arg1 as i64),
        SYS_SETSID => proc_sys::sys_setsid(),
        SYS_GETPGRP => proc_sys::sys_getpgrp(),
        SYS_GETSID => proc_sys::sys_getsid(arg1 as i64),

        SYS_GETUID => proc_sys::sys_getuid(),
        SYS_GETEUID => proc_sys::sys_geteuid(),
        SYS_GETGID => proc_sys::sys_getgid(),
        SYS_GETEGID => proc_sys::sys_getegid(),
        SYS_SETUID => proc_sys::sys_setuid(arg1),
        SYS_SETGID => proc_sys::sys_setgid(arg1),
        SYS_THREAD_CREATE => proc_sys::sys_thread_create(frame, arg1, arg2, arg3, arg4, frame.r8),
        SYS_THREAD_JOIN => proc_sys::sys_thread_join(arg1, arg2, arg3),
        SYS_THREAD_EXIT => proc_sys::sys_thread_exit(arg1),
        SYS_UNAME => sys_uname(arg1),
        //  Scheduling (345-349) ================================================
        SYS_SCHED_SET => sched::sys_sched_set(arg1, arg2),
        SYS_SCHED_GET => sched::sys_sched_get(),
        SYS_SCHED_SETAFFINITY => sched::sys_sched_setaffinity(arg1),
        SYS_SCHED_GETAFFINITY => sched::sys_sched_getaffinity(),
        SYS_SCHED_INFO => sched::sys_sched_info(arg1),
        //  Thread lifecycle (333-334) ===========================================
        SYS_SET_TID_ADDRESS => proc_sys::sys_set_tid_address(arg1),
        SYS_EXIT_GROUP => proc_sys::sys_exit_group(arg1),
        //  Architecture-specific (350) ==========================================
        SYS_ARCH_PRCTL => proc_sys::sys_arch_prctl(arg1, arg2),

        //  tgkill (352) =========================================
        SYS_TGKILL => proc_sys::sys_tgkill(arg1, arg2, arg3),
        SYS_RT_SIGRETURN => super::signal::sys_rt_sigreturn(frame),
        // Futex syscalls (400-409) ========================================
        SYS_FUTEX_WAIT => super::futex::sys_futex_wait(arg1, arg2 as u32, arg3),
        SYS_FUTEX_WAKE => super::futex::sys_futex_wake(arg1, arg2 as u32),
        SYS_FUTEX_REQUEUE => super::futex::sys_futex_requeue(arg1, arg2 as u32, arg3 as u32, arg4),
        SYS_FUTEX_CMP_REQUEUE => super::futex::sys_futex_cmp_requeue(
            arg1,
            arg2 as u32,
            arg3 as u32,
            arg4,
            frame.r8 as u32,
        ),
        SYS_FUTEX_WAKE_OP => {
            super::futex::sys_futex_wake_op(arg1, arg2 as u32, arg3 as u32, arg4, frame.r8 as u32)
        }
        SYS_KILL => {
            let signum = u32::try_from(arg2).map_err(|_| SyscallError::InvalidArgument)?;
            super::signal::sys_kill(arg1 as i64, signum)
        }
        SYS_SIGPROCMASK => {
            let how = i32::try_from(arg1).map_err(|_| SyscallError::InvalidArgument)?;
            sys_sigprocmask(how, arg2, arg3)
        }
        SYS_SIGACTION => super::signal::sys_sigaction(arg1, arg2, arg3),
        SYS_SIGALTSTACK => super::signal::sys_sigaltstack(arg1, arg2),
        SYS_SIGPENDING => super::signal::sys_sigpending(arg1),
        SYS_SIGSUSPEND => super::signal::sys_sigsuspend(arg1),
        SYS_SIGTIMEDWAIT => super::signal::sys_sigtimedwait(arg1, arg2, arg3),
        SYS_SIGQUEUE => {
            let signum = u32::try_from(arg2).map_err(|_| SyscallError::InvalidArgument)?;
            super::signal::sys_sigqueue(arg1 as i64, signum, arg3)
        }
        SYS_KILLPG => {
            let signum = u32::try_from(arg2).map_err(|_| SyscallError::InvalidArgument)?;
            super::signal::sys_killpg(arg1, signum)
        }
        SYS_GETITIMER => {
            let which = u32::try_from(arg1).map_err(|_| SyscallError::InvalidArgument)?;
            super::signal::sys_getitimer(which, arg2)
        }
        SYS_SETITIMER => {
            let which = u32::try_from(arg1).map_err(|_| SyscallError::InvalidArgument)?;
            super::signal::sys_setitimer(which, arg2, arg3)
        }

        // IPC port syscalls ================================================
        SYS_IPC_CREATE_PORT => ipc_port::sys_ipc_create_port(arg1),
        SYS_IPC_SEND => ipc_port::sys_ipc_send(arg1, arg2),
        SYS_IPC_SEND_TIMEOUT => ipc_port::sys_ipc_send_timeout(arg1, arg2, arg3),
        SYS_IPC_TRY_SEND => ipc_port::sys_ipc_try_send(arg1, arg2),
        SYS_IPC_RECV => ipc_port::sys_ipc_recv(arg1, arg2),
        SYS_IPC_RECV_TIMEOUT => ipc_port::sys_ipc_recv_timeout(arg1, arg2, arg3),
        SYS_IPC_TRY_RECV => ipc_port::sys_ipc_try_recv(arg1, arg2),
        SYS_IPC_CONNECT => ipc_port::sys_ipc_connect(arg1, arg2),
        SYS_IPC_CALL => ipc_port::sys_ipc_call(arg1, arg2),
        SYS_IPC_CALL_TIMEOUT => ipc_port::sys_ipc_call_timeout(arg1, arg2, arg3),
        SYS_IPC_REPLY => ipc_port::sys_ipc_reply(arg1),
        SYS_IPC_BIND_PORT => ipc_port::sys_ipc_bind_port(arg1, arg2, arg3),
        SYS_IPC_UNBIND_PORT => ipc_port::sys_ipc_unbind_port(arg1, arg2),

        // IPC ring-buffer syscalls ==========================================
        SYS_IPC_RING_CREATE => ipc_ring::sys_ipc_ring_create(arg1),
        SYS_IPC_RING_MAP => ipc_ring::sys_ipc_ring_map(arg1, arg2),

        // Semaphore syscalls ================================================
        SYS_SEM_CREATE => sem_handler::sys_sem_create(arg1),
        SYS_SEM_WAIT => sem_handler::sys_sem_wait(arg1),
        SYS_SEM_WAIT_TIMEOUT => sem_handler::sys_sem_wait_timeout(arg1, arg2),
        SYS_SEM_TRYWAIT => sem_handler::sys_sem_trywait(arg1),
        SYS_SEM_POST => sem_handler::sys_sem_post(arg1),
        SYS_SEM_CLOSE => sem_handler::sys_sem_close(arg1),

        // Async I/O syscalls (250-254) ======================================
        SYS_ASYNC_SETUP => async_sys::sys_async_setup(arg1, arg2),
        SYS_ASYNC_ENTER => async_sys::sys_async_enter(arg1, arg2, arg3, arg4),
        SYS_ASYNC_CANCEL => async_sys::sys_async_cancel(arg1, arg2, arg3),
        SYS_ASYNC_MAP => async_sys::sys_async_map(arg1, arg2),
        SYS_ASYNC_DESTROY => async_sys::sys_async_destroy(arg1, arg2),

        // Transport syscalls (260-264) ======================================
        SYS_TRANSPORT_CREATE => transport::sys_transport_create(arg1, arg2),
        SYS_TRANSPORT_SEND => transport::sys_transport_send(arg1, arg2, arg3),
        SYS_TRANSPORT_RECV => transport::sys_transport_recv(arg1, arg2, arg3),
        SYS_TRANSPORT_CLOSE => transport::sys_transport_close(arg1),
        SYS_TRANSPORT_INFO => transport::sys_transport_info(arg1, arg2),

        // IPC ABI v2 (270-280) ==============================================
        SYS_EP_CREATE => with_proc(|p| ipc_v2::sys_ep_create(p, arg1, arg2)),
        SYS_IPC_MINT => with_proc(|p| ipc_v2::sys_ipc_mint(p, arg1, arg2, arg3)),
        SYS_EP_SEND => with_proc(|p| ipc_v2::sys_ep_send(p, arg1, arg2, arg3, arg4)),
        SYS_EP_CALL => with_proc(|p| ipc_v2::sys_ep_call(p, arg1, arg2, arg3, arg4, arg5)),
        SYS_EP_RECV => with_proc(|p| ipc_v2::sys_ep_recv(p, arg1, arg2, arg3, arg4)),
        SYS_EP_REPLY => with_proc(|p| ipc_v2::sys_ep_reply(p, arg1, arg2)),
        SYS_EP_REPLY_RECV => {
            with_proc(|p| ipc_v2::sys_ep_reply_recv(p, arg1, arg2, arg3, arg4, arg5, frame.r9))
        }
        SYS_EP_BIND_NOTIF => with_proc(|p| ipc_v2::sys_ep_bind_notif(p, arg1, arg2)),
        SYS_NOTIF_CREATE => with_proc(|p| ipc_v2::sys_notif_create(p, arg1)),
        SYS_NOTIF_SIGNAL => with_proc(|p| ipc_v2::sys_notif_signal(p, arg1, arg2)),
        SYS_NOTIF_WAIT => with_proc(|p| ipc_v2::sys_notif_wait(p, arg1, arg2, arg3, arg4)),
        SYS_NS_BIND => with_proc(|p| ipc_v2::sys_ns_bind(p, arg1, arg2, arg3, arg4)),
        SYS_NS_LOOKUP => with_proc(|p| ipc_v2::sys_ns_lookup(p, arg1, arg2, arg3)),
        SYS_NS_UNBIND => with_proc(|p| ipc_v2::sys_ns_unbind(p, arg1, arg2)),
        SYS_MEMOBJ_CREATE => with_proc(|p| ipc_v2::sys_memobj_create(p, arg1, arg2)),
        SYS_MEMOBJ_MAP => with_proc(|p| ipc_v2::sys_memobj_map(p, arg1, arg2, arg3, arg4, arg5)),
        n if SYS_IPC_V2_RESERVED.contains(&n) => Err(SyscallError::NotImplemented),

        // PCI syscalls ======================================================
        SYS_PCI_ENUM => pci::sys_pci_enum(arg1, arg2, arg3),
        SYS_PCI_CFG_READ => pci::sys_pci_cfg_read(arg1, arg2, arg3),
        SYS_PCI_CFG_WRITE => pci::sys_pci_cfg_write(arg1, arg2, arg3, arg4),
        SYS_PCI_RESCAN => pci::sys_pci_rescan(),

        // Typed MPMC sync-channel (IPC-02) ==================================
        SYS_CHAN_CREATE => chan::sys_chan_create(arg1),
        SYS_CHAN_SEND => chan::sys_chan_send(arg1, arg2),
        SYS_CHAN_SEND_TIMEOUT => chan::sys_chan_send_timeout(arg1, arg2, arg3),
        SYS_CHAN_RECV => chan::sys_chan_recv(arg1, arg2),
        SYS_CHAN_RECV_TIMEOUT => chan::sys_chan_recv_timeout(arg1, arg2, arg3),
        SYS_CHAN_TRY_RECV => chan::sys_chan_try_recv(arg1, arg2),
        SYS_CHAN_CLOSE => chan::sys_chan_close(arg1),
        SYS_MODULE_LOAD => {
            priv_sys::require_privilege(crate::privilege::Privilege::ModuleLoad, "module_load")?;
            silo::sys_module_load(arg1, arg2)
        }
        SYS_MODULE_UNLOAD => {
            priv_sys::require_privilege(crate::privilege::Privilege::ModuleLoad, "module_unload")?;
            silo::sys_module_unload(arg1)
        }
        SYS_MODULE_GET_SYMBOL => silo::sys_module_get_symbol(arg1, arg2),
        SYS_MODULE_QUERY => silo::sys_module_query(arg1, arg2),
        SYS_OPEN => sys_open(arg1, arg2, arg3),
        SYS_WRITE => sys_write(arg1, arg2, arg3),
        SYS_READ => sys_read(arg1, arg2, arg3),
        SYS_CLOSE => sys_close(arg1),
        SYS_LSEEK => sys_lseek(arg1, arg2, arg3),
        SYS_FSTAT => sys_fstat(arg1, arg2),
        SYS_STAT => sys_stat(arg1, arg2, arg3),
        SYS_ACCESS => crate::vfs::sys_access(arg1, arg2, arg3),
        SYS_GETDENTS => sys_getdents(arg1, arg2, arg3),
        SYS_PIPE => sys_pipe(arg1),
        SYS_DUP => sys_dup(arg1),
        SYS_DUP2 => sys_dup2(arg1, arg2),

        // VFS syscalls (440-455)  ========================================
        SYS_CHDIR => crate::vfs::sys_chdir(arg1, arg2),
        SYS_FCHDIR => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_fchdir(fd)
        }
        SYS_GETCWD => crate::vfs::sys_getcwd(arg1, arg2),
        SYS_IOCTL => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_ioctl(fd, arg2, arg3)
        }
        SYS_UMASK => crate::vfs::sys_umask(arg1),
        SYS_UNLINK => crate::vfs::sys_unlink(arg1, arg2),
        SYS_RMDIR => crate::vfs::sys_rmdir(arg1, arg2),
        SYS_MKDIR => crate::vfs::sys_mkdir(arg1, arg2, arg3),
        SYS_RENAME => crate::vfs::sys_rename(arg1, arg2, arg3, arg4),
        SYS_LINK => crate::vfs::sys_link(arg1, arg2, arg3, arg4),
        SYS_SYMLINK => crate::vfs::sys_symlink(arg1, arg2, arg3, arg4),
        SYS_READLINK => crate::vfs::sys_readlink(arg1, arg2, arg3, arg4),
        SYS_CHMOD => crate::vfs::sys_chmod(arg1, arg2, arg3),
        SYS_FCHMOD => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_fchmod(fd, arg2)
        }
        SYS_TRUNCATE => crate::vfs::sys_truncate(arg1, arg2, arg3),
        SYS_FTRUNCATE => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_ftruncate(fd, arg2)
        }
        SYS_PREAD => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_pread(fd, arg2, arg3, arg4)
        }
        SYS_PWRITE => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_pwrite(fd, arg2, arg3, arg4)
        }
        SYS_FSYNC => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_fsync(fd)
        }
        SYS_FDATASYNC => {
            let fd = fd32(arg1)?;
            crate::vfs::sys_fdatasync(fd)
        }
        SYS_POLL => super::poll::sys_poll(arg1, arg2, arg3),
        SYS_PPOLL => super::poll::sys_ppoll(arg1, arg2, arg3),

        // *at() syscalls : FD-relative path resolution ======================
        SYS_OPENAT => crate::vfs::sys_openat(arg1, arg2, arg3, arg4),
        SYS_FSTATAT => crate::vfs::sys_fstatat(arg1, arg2, arg3, arg4),
        SYS_UNLINKAT => {
            if arg1 != crate::syscall::numbers::AT_FDCWD as u64 {
                Err(SyscallError::NotSupported)
            } else {
                // Accept the Linux AT_REMOVEDIR bit (0x200) and the native
                // UnlinkFlags::REMOVEDIR constant.
                let removedir =
                    0x200u64 | strat9_abi::flag::UnlinkFlags::REMOVEDIR.bits() as u64;
                if arg4 == 0 {
                    crate::vfs::sys_unlink(arg2, arg3)
                } else if arg4 & !removedir == 0 && arg4 & removedir != 0 {
                    crate::vfs::sys_rmdir(arg2, arg3)
                } else {
                    Err(SyscallError::InvalidArgument)
                }
            }
        }
        SYS_RENAMEAT => {
            if arg1 != crate::syscall::numbers::AT_FDCWD as u64
                || arg4 != crate::syscall::numbers::AT_FDCWD as u64
            {
                Err(SyscallError::NotSupported)
            } else {
                crate::vfs::sys_rename(arg2, arg3, arg5, arg6)
            }
        }
        SYS_MKDIRAT => {
            if arg1 != crate::syscall::numbers::AT_FDCWD as u64 {
                Err(SyscallError::NotSupported)
            } else {
                crate::vfs::sys_mkdir(arg2, arg3, arg4)
            }
        }
        SYS_READLINKAT => {
            if arg1 != crate::syscall::numbers::AT_FDCWD as u64 {
                Err(SyscallError::NotSupported)
            } else {
                crate::vfs::sys_readlink(arg2, arg3, arg4, arg5)
            }
        }
        SYS_FACCESSAT => crate::vfs::sys_faccessat(arg1, arg2, arg3, arg4, arg5),
        SYS_UTIMENSAT => crate::vfs::sys_utimensat(arg1, arg2, arg3, arg4),

        // Network syscalls (470-489) ========================================
        SYS_NET_RECV => net::sys_net_recv(arg1, arg2),
        SYS_NET_SEND => net::sys_net_send(arg1, arg2),
        SYS_NET_INFO => net::sys_net_info(arg1, arg2),
        SYS_NET_OPEN => net::sys_net_open(),
        SYS_NET_REGISTER => net::sys_net_register(),
        SYS_NET_QUEUE_MAP => net::sys_net_queue_map(arg1, arg2, arg3),
        SYS_NET_KICK => net::sys_net_kick(arg1, arg2),
        SYS_NET_IRQ_BIND => net::sys_net_irq_bind(arg1, arg2, arg3),
        SYS_NET_LINK => net::sys_net_link(arg1, arg2),
        SYS_NET_RX_BATCH => net::sys_net_rx_batch(arg1, arg2, arg3),
        SYS_NET_TX_BATCH => net::sys_net_tx_batch(arg1, arg2, arg3),
        SYS_NET_QUEUE_INFO => net::sys_net_queue_info(arg1, arg2, arg3),
        SYS_NET_EVENT_WAIT => net::sys_net_event_wait(arg1, arg2, arg3),
        SYS_NET_FEATURES => net::sys_net_features(arg1, arg2, arg3),
        SYS_NET_TX_PUBLISH => net::sys_net_tx_publish(arg1, arg2),
        SYS_NET_DEVICE_EVENT => net::sys_net_device_event(arg1),
        SYS_NET_QUIESCE => net::sys_net_quiesce(arg1),
        SYS_NET_RESUME => net::sys_net_resume(arg1),
        SYS_NET_QUEUE_UNMAP => net::sys_net_queue_unmap(arg1, arg2),

        // IOMMU / DMA isolation (520-539) ==================================
        SYS_IOMMU_INFO => iommu::sys_iommu_info(arg1),
        SYS_IOMMU_DOMAIN_CREATE => iommu::sys_iommu_domain_create(arg1),
        SYS_IOMMU_DOMAIN_DESTROY => iommu::sys_iommu_domain_destroy(arg1),
        SYS_IOMMU_MAP => iommu::sys_iommu_map(arg1, arg2),
        SYS_IOMMU_UNMAP => iommu::sys_iommu_unmap(arg1, arg2, arg3),
        SYS_IOMMU_TRANSLATE => iommu::sys_iommu_translate(arg1, arg2),
        SYS_IOMMU_ACTIVATE => iommu::sys_iommu_activate(),
        SYS_IOMMU_DOMAIN_INFO => iommu::sys_iommu_domain_info(arg1, arg2),
        SYS_IOMMU_FAULT_NEXT => iommu::sys_iommu_fault_next(arg1),
        SYS_IOMMU_DOMAIN_CTL => iommu::sys_iommu_domain_ctl(arg1, arg2, arg3),
        SYS_IOMMU_MAP_BATCH => iommu::sys_iommu_map_batch(arg1, arg2, arg3),
        SYS_IOMMU_UNMAP_BATCH => iommu::sys_iommu_unmap_batch(arg1, arg2, arg3),
        SYS_IOMMU_STATS => iommu::sys_iommu_stats(arg1),
        SYS_IOMMU_GROUPS => iommu::sys_iommu_groups(arg1, arg2),
        SYS_IOMMU_RESERVED => iommu::sys_iommu_reserved(arg1, arg2),
        SYS_PCI_MSI_ALLOC => iommu::sys_pci_msi_alloc(arg1, arg2, arg3),
        SYS_PCI_MSI_FREE => iommu::sys_pci_msi_free(arg1),

        // Virtualization s9vm (560-579) ====================================
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_CREATE => vmm::sys_vmm_create(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DESTROY => vmm::sys_vmm_destroy(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MAP_MEM => vmm::sys_vmm_map_mem(arg1, arg2, arg3, arg4, frame.r8),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_REGS => vmm::sys_vmm_set_regs(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_GET_REGS => vmm::sys_vmm_get_regs(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_RUN => vmm::sys_vmm_run(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_INJECT_IRQ => vmm::sys_vmm_inject_irq(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_EXIT_HANDLER => vmm::sys_vmm_exit_handler(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_IRQ_WAIT => vmm::sys_vmm_irq_wait(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_INFO => vmm::sys_vmm_info(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_CREATE_VCPU => vmm::sys_vmm_create_vcpu(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DESTROY_VCPU => vmm::sys_vmm_destroy_vcpu(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MAP_IOMMU => vmm::sys_vmm_map_iommu(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_CPUID_POLICY => vmm::sys_vmm_set_cpuid_policy(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_PAUSE => vmm::sys_vmm_pause(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_RESUME => vmm::sys_vmm_resume(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_AFFINITY => vmm::sys_vmm_set_affinity(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_INJECT_NMI => vmm::sys_vmm_inject_nmi(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DEBUG_DUMP => vmm::sys_vmm_debug_dump(arg1),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_EXIT_COMPLETE => vmm::sys_vmm_exit_complete(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_CONSOLE_INPUT => vmm::sys_vmm_console_input(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_CONSOLE_OUTPUT => vmm::sys_vmm_console_output(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_BOOT_INFO => vmm::sys_vmm_boot_info(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_LIST => vmm::sys_vmm_list(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_STATS => vmm::sys_vmm_stats(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_LOAD_IMAGE => vmm::sys_vmm_load_image(arg1, arg2, arg3, arg4, arg5),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_ACPI => vmm::sys_vmm_acpi(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_VCPU_LIST => vmm::sys_vmm_vcpu_list(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_VCPU_REGS => vmm::sys_vmm_vcpu_regs(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_BOOT_PARAMS => vmm::sys_vmm_boot_params(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_LOAD_MODULE => vmm::sys_vmm_load_module(arg1, arg2, arg3, arg4),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_CMDLINE => vmm::sys_vmm_set_cmdline(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_LOAD_DISK => vmm::sys_vmm_load_disk(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SNAPSHOT_EXPORT => vmm::sys_vmm_snapshot_export(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SNAPSHOT_IMPORT => vmm::sys_vmm_snapshot_import(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_POST_INTERRUPT => vmm::sys_vmm_post_interrupt(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_APICV_INFO => vmm::sys_vmm_apicv_info(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_IOMMU_PASSTHROUGH => vmm::sys_vmm_iommu_passthrough(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_APICV_HW => vmm::sys_vmm_set_apicv_hw(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_SET_VCPU_TSC_OFFSET => vmm::sys_vmm_set_vcpu_tsc_offset(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MIG_OPEN => vmm::sys_vmm_mig_open(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MIG_CTL => vmm::sys_vmm_mig_ctl(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MIG_READ => vmm::sys_vmm_mig_read(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MIG_WRITE => vmm::sys_vmm_mig_write(arg1, arg2, arg3),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_MIG_STATUS => vmm::sys_vmm_mig_status(arg1, arg2),
        SYS_VMM_DISPLAY_INFO => vmm::sys_vmm_display_info(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DISPLAY_READ => vmm::sys_vmm_display_read(arg1, arg2, arg3, arg4),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DISPLAY_INPUT => vmm::sys_vmm_display_input(arg1, arg2, arg3, arg4),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DISK_BEGIN => vmm::sys_vmm_disk_begin(arg1, arg2),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_DISK_WRITE => vmm::sys_vmm_disk_write(arg1, arg2, arg3, arg4),
        #[cfg(target_arch = "x86_64")]
        SYS_VMM_LOAD_LINUX => vmm::sys_vmm_load_linux(arg1, arg2, arg3),

        // Storage syscalls (600-699) ========================================
        SYS_VOLUME_READ => volume::sys_volume_read(arg1, arg2, arg3, arg4),
        SYS_VOLUME_WRITE => volume::sys_volume_write(arg1, arg2, arg3, arg4),
        SYS_VOLUME_INFO => volume::sys_volume_info(arg1),
        SYS_CLOCK_GETTIME => {
            let clock_id = u32::try_from(arg1).map_err(|_| SyscallError::InvalidArgument)?;
            super::time::sys_clock_gettime(clock_id, arg2)
        }
        SYS_NANOSLEEP => super::time::sys_nanosleep(arg1, arg2),
        SYS_CLOCK_NANOSLEEP => {
            let clock_id = u32::try_from(arg1).map_err(|_| SyscallError::InvalidArgument)?;
            let flags = i32::try_from(arg2).map_err(|_| SyscallError::InvalidArgument)?;
            super::time::sys_clock_nanosleep(clock_id, flags, arg3, arg4)
        }
        SYS_DEBUG_LOG => {
            priv_sys::require_privilege(crate::privilege::Privilege::Debug, "debug_log")?;
            debug::sys_debug_log(arg1, arg2)
        }
        SYS_GETRANDOM => {
            let flags = u32::try_from(arg3).map_err(|_| SyscallError::InvalidArgument)?;
            super::random::sys_getrandom(arg1, arg2 as usize, flags)
        }
        SYS_TRACE_CTL => trace::sys_trace_ctl(arg1, arg2),
        SYS_TRACE_READ => trace::sys_trace_read(arg1, arg2, arg3),
        SYS_SET_ROBUST_LIST => super::robust_list::sys_set_robust_list(arg1, arg2 as usize),
        SYS_GET_ROBUST_LIST => super::robust_list::sys_get_robust_list(arg1 as i64, arg2, arg3),
        //  Action privileges (612-615) ==========================================
        SYS_PRIV_QUERY => priv_sys::sys_priv_query(arg1),
        SYS_PRIV_RAISE => priv_sys::sys_priv_raise(arg1),
        SYS_PRIV_LOWER => priv_sys::sys_priv_lower(arg1),
        SYS_PRIV_DROP => priv_sys::sys_priv_drop(arg1),

        // Silo management (700-799) ========================================
        SYS_SILO_CREATE => silo::sys_silo_create(arg1),
        SYS_SILO_CONFIG => silo::sys_silo_config(arg1, arg2),
        SYS_SILO_ATTACH_MODULE => silo::sys_silo_attach_module(arg1, arg2),
        SYS_SILO_START => silo::sys_silo_start(arg1),
        SYS_SILO_START_NAMED => silo::sys_silo_start_named(arg1, arg2, arg3),
        SYS_SILO_STOP => silo::sys_silo_stop(arg1),
        SYS_SILO_KILL => silo::sys_silo_kill(arg1),
        SYS_SILO_EVENT_NEXT => silo::sys_silo_event_next(arg1),
        SYS_SILO_SUSPEND => silo::sys_silo_suspend(arg1),
        SYS_SILO_RESUME => silo::sys_silo_resume(arg1),
        SYS_SILO_PLEDGE => silo::sys_silo_pledge(arg1),
        SYS_SILO_UNVEIL => silo::sys_silo_unveil(arg1, arg2, arg3),
        SYS_SILO_ENTER_SANDBOX => silo::sys_silo_enter_sandbox(),
        SYS_SILO_RENAME => silo::sys_silo_rename(arg1, arg2, arg3),
        SYS_SILO_DESTROY => silo::sys_silo_destroy(arg1),
        SYS_SILO_GRANT => silo::sys_silo_grant(arg1, arg2, arg3),
        SYS_SILO_GRANT_RESET => silo::sys_silo_grant_reset(arg1),
        SYS_SILO_SET_LAUNCH => silo::sys_silo_set_launch(arg1, arg2),

        // Architecture-specific (900-999) =========================================
        SYS_ABI_VERSION => {
            Ok(((strat9_abi::ABI_VERSION_MAJOR as u64) << 16)
                | (strat9_abi::ABI_VERSION_MINOR as u64))
        }
        SYS_GETCMDLINE => crate::boot::cmdline::sys_getcmdline(arg1, arg2),
        SYS_REBOOT => {
            priv_sys::require_privilege(crate::privilege::Privilege::Reboot, "reboot")?;
            crate::power::sys_reboot(arg1)
        }
        _ => {
            log::warn!("Unknown syscall: {} (0x{:x})", syscall_num, syscall_num);
            Err(SyscallError::NotImplemented)
        }
        }
    })();
    //=============================================================================================================================

    if crate::trace::enabled(crate::trace::category::SYSCALL_EXIT) {
        let raw_result = match result {
            Ok(value) => value,
            Err(error) => error.to_raw(),
        };
        crate::trace::record(
            crate::trace::category::SYSCALL_EXIT,
            crate::trace::TraceKind::SyscallExit,
            0,
            trace_ctx,
            0,
            0,
            syscall_num as u64,
            raw_result,
        );
    }

    match result {
        Ok(val) => {
            if syscall_num == SYS_PROC_FORK {
                crate::serial_println!("[syscall] FORK returning Ok({})", val);
            }
            frame.rax = val;
        }
        Err(e) => {
            if syscall_num == SYS_PROC_FORK {
                crate::serial_println!("[syscall] FORK returning err");
            }
            frame.rax = e.to_raw();
        }
    }

    // Signal delivery gate. The per-CPU `signal_pending` word is a tagged,
    // one-shot hint: `(task_id << 1) | 1`, with 0 meaning "no hint". The
    // common path (empty hint) performs a single atomic swap and takes NO
    // scheduler lock. Only when a hint is present do we resolve the current
    // task id (non-blocking try-lock) and check the authoritative pending set.
    // A mismatch (hint for another task) is restored so that task still sees
    // it when it runs here.
    if let Some(hint_id) = crate::arch::percpu::take_signal_hint_current() {
        match crate::process::current_task_id_try() {
            Some(cur) if cur.as_u64() == hint_id => {
                if crate::process::signal::has_pending_signals() {
                    crate::process::signal::deliver_pending_signal(frame);
                    // Re-arm if more signals remain: only one hint is stored.
                    if crate::process::signal::has_pending_signals() {
                        crate::arch::percpu::set_signal_pending_current_for_task(hint_id);
                    }
                }
            }
            _ => crate::arch::percpu::restore_signal_hint_current(hint_id),
        }
    }

    frame.rax
}

/// Alias used by the `call {dispatch}` in syscall_entry.
/// Re-exports `__strat9_syscall_dispatch` under the symbol the assembly expects.
#[no_mangle]
pub extern "C" fn dispatch(frame: &mut SyscallFrame) -> u64 {
    __strat9_syscall_dispatch(frame)
}

// ============================================================
// Syscall handlers
// ============================================================

/// Narrow a file-descriptor syscall argument without silently aliasing a
/// different (valid) descriptor through truncation.
#[inline]
fn fd32(fd: u64) -> Result<u32, SyscallError> {
    u32::try_from(fd).map_err(|_| SyscallError::BadHandle)
}

/// SYS_NULL (0): Ping/test syscall. Returns magic value 0x57A79 ("STRAT9").
fn sys_null() -> Result<u64, SyscallError> {
    Ok(0x57A79)
}

/// Run a v2 IPC handler with the current process.
fn with_proc<F>(f: F) -> Result<u64, SyscallError>
where
    F: FnOnce(&crate::process::process::Process) -> Result<u64, SyscallError>,
{
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    f(&task.process)
}

/// SYS_HANDLE_CLOSE (2): Close a handle.
///
/// Applies to v2 handles (§13) as well as v1 `CapId`s. A v2 handle is a
/// generation-tagged table entry, not a `CapId`, so the v2 table is tried
/// before the v1 capability gate; `HandleTable::remove` already applied the
/// object-side effects.
fn sys_handle_close(handle: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    match task
        .process
        .ipc_v2
        .lock()
        .remove(strat9_abi::ipc_v2::Handle::from_raw(handle))
    {
        Ok(_entry) => return Ok(0),
        Err(SyscallError::BadHandle) => {}
        Err(error) => return Err(error),
    }
    crate::silo::enforce_cap_for_current_task(handle)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    if let Some(cap) = caps.remove(CapId::from_raw(handle)) {
        release_capability(&cap, Some(task.id));
        log::trace!("syscall: HANDLE_CLOSE({})", handle);
        Ok(0)
    } else {
        Err(SyscallError::BadHandle)
    }
}

pub(crate) fn insert_capability_with_retention(
    caps: &crate::capability::CapabilityTable,
    cap: crate::capability::Capability,
) -> Result<CapId, SyscallError> {
    let id = caps.insert(cap);
    if let Some(inserted) = caps.get(id) {
        if inserted.resource_type == ResourceType::MemoryRegion {
            if let Err(error) =
                crate::memory::memory_region_registry().retain_handle(inserted.resource as u64, id)
            {
                let _ = caps.remove(id);
                return Err(match error {
                    crate::memory::RegionCapError::NotFound => SyscallError::BadHandle,
                    crate::memory::RegionCapError::InvalidRegion
                    | crate::memory::RegionCapError::IncompleteRegion
                    | crate::memory::RegionCapError::InvalidAddress => {
                        SyscallError::InvalidArgument
                    }
                    crate::memory::RegionCapError::PermissionDenied => {
                        SyscallError::PermissionDenied
                    }
                    crate::memory::RegionCapError::OutOfMemory => SyscallError::OutOfMemory,
                    crate::memory::RegionCapError::InconsistentState => SyscallError::IoError,
                });
            }
        }
    }
    Ok(id)
}

/// SYS_HANDLE_DUPLICATE (1): duplicate a handle.
///
/// `rights` is the v2 rights mask (`RIGHTS_SAME` keeps all, otherwise
/// `requested & source`). It also applies to v2 handles (§13); the v1 path
/// ignores it and keeps its grant semantics.
fn sys_handle_duplicate(handle: u64, rights: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    {
        let mut table = task.process.ipc_v2.lock();
        match table.resolve(
            strat9_abi::ipc_v2::Handle::from_raw(handle),
            strat9_abi::ipc_v2::RIGHT_DUPLICATE,
        ) {
            Ok(_) => {
                let rights = u32::try_from(rights).map_err(|_| SyscallError::InvalidArgument)?;
                let dup =
                    table.duplicate(strat9_abi::ipc_v2::Handle::from_raw(handle), rights)?;
                return Ok(dup.raw());
            }
            Err(SyscallError::BadHandle) => {}
            Err(error) => return Err(error),
        }
    }
    crate::silo::enforce_cap_for_current_task(handle)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let dup = caps
        .duplicate(CapId::from_raw(handle))
        .ok_or(SyscallError::PermissionDenied)?;
    let id = insert_capability_with_retention(caps, dup)?;
    Ok(id.as_u64())
}

const HANDLE_EVENT_READABLE: u64 = 1 << 0;
const HANDLE_EVENT_WRITABLE: u64 = 1 << 1;
const HANDLE_EVENT_HANGUP: u64 = 1 << 2;

/// Performs the poll handle events operation.
fn poll_handle_events(handle: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get(CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;

    match cap.resource_type {
        ResourceType::Semaphore => {
            if !cap.permissions.read {
                return Err(SyscallError::PermissionDenied);
            }
            let sem = semaphore::get_semaphore(SemId::from_u64(cap.resource as u64))
                .ok_or(SyscallError::BadHandle)?;
            if sem.is_destroyed() {
                return Err(SyscallError::Pipe);
            }
            if sem.count() > 0 {
                Ok(HANDLE_EVENT_READABLE)
            } else {
                Ok(0)
            }
        }
        ResourceType::IpcPort => {
            let port = port::get_port(PortId::from_u64(cap.resource as u64))
                .ok_or(SyscallError::BadHandle)?;
            if port.is_destroyed() {
                return Err(SyscallError::Pipe);
            }
            let mut events = 0u64;
            if cap.permissions.read && port.has_messages() {
                events |= HANDLE_EVENT_READABLE;
            }
            if cap.permissions.write && port.can_send() {
                events |= HANDLE_EVENT_WRITABLE;
            }
            if events == 0 && !cap.permissions.read && !cap.permissions.write {
                return Err(SyscallError::PermissionDenied);
            }
            Ok(events)
        }
        ResourceType::Channel => {
            let chan = channel::get_channel(ChanId::from_u64(cap.resource as u64))
                .ok_or(SyscallError::BadHandle)?;
            if chan.is_destroyed() {
                return Err(SyscallError::Pipe);
            }
            let mut events = 0u64;
            if cap.permissions.read && !chan.is_empty() {
                events |= HANDLE_EVENT_READABLE;
            }
            if cap.permissions.write && chan.can_send() {
                events |= HANDLE_EVENT_WRITABLE;
            }
            if events == 0 && !cap.permissions.read && !cap.permissions.write {
                return Err(SyscallError::PermissionDenied);
            }
            Ok(events)
        }
        ResourceType::SharedRing => {
            let _ = shared_ring::get_ring(RingId::from_u64(cap.resource as u64))
                .ok_or(SyscallError::BadHandle)?;
            let mut events = 0u64;
            if cap.permissions.read {
                events |= HANDLE_EVENT_READABLE;
            }
            if cap.permissions.write {
                events |= HANDLE_EVENT_WRITABLE;
            }
            if events == 0 {
                return Err(SyscallError::PermissionDenied);
            }
            Ok(events)
        }
        ResourceType::IpcTransport => {
            let tid = crate::ipc::transport::TransportId::from_u64(cap.resource as u64);
            let endpoint = crate::syscall::transport::TRANSPORT_MANAGER
                .get_endpoint(tid)
                .ok_or(SyscallError::BadHandle)?;
            let mut events = 0u64;
            if cap.permissions.read && endpoint.has_data() {
                events |= HANDLE_EVENT_READABLE;
            }
            if cap.permissions.write && endpoint.has_space() {
                events |= HANDLE_EVENT_WRITABLE;
            }
            if events == 0 && !cap.permissions.read && !cap.permissions.write {
                return Err(SyscallError::PermissionDenied);
            }
            Ok(events)
        }
        _ => Err(SyscallError::NotSupported),
    }
}

/// Polls `probe` until it returns `Ok`, waking on `wait_queues` readiness or
/// re-polling every 10 ms while blocked.
///
/// `timeout_ns` is 0 for a single non-blocking probe, `u64::MAX` to wait
/// forever. No lock is held across the block: `probe` re-acquires what it
/// needs on each attempt. The 10 ms deadline stays as the fallback for
/// sources without a wait queue and for timer resolution.
fn wait_for_ready<T>(
    timeout_ns: u64,
    wait_queues: &[&crate::sync::WaitQueue],
    probe: impl Fn() -> Result<T, SyscallError>,
) -> Result<T, SyscallError> {
    if timeout_ns == 0 {
        return probe();
    }

    let deadline = if timeout_ns == u64::MAX {
        None
    } else {
        Some(crate::syscall::time::current_time_ns().saturating_add(timeout_ns))
    };

    loop {
        match probe() {
            Ok(ready) => return Ok(ready),
            Err(SyscallError::Again) => {}
            // Any other error (bad handle, permission denied, I/O fault) is
            // final: retrying until timeout/forever would turn it into a hang.
            Err(error) => return Err(error),
        }

        if crate::process::has_pending_signals() {
            return Err(SyscallError::Interrupted);
        }

        let now = crate::syscall::time::current_time_ns();
        let wake_ns = if let Some(deadline_ns) = deadline {
            if now >= deadline_ns {
                return Err(SyscallError::TimedOut);
            }
            core::cmp::min(deadline_ns, now.saturating_add(10_000_000))
        } else {
            now.saturating_add(10_000_000)
        };

        let mut check = || {
            if crate::process::has_pending_signals() {
                return Some(Err(SyscallError::Interrupted));
            }
            match probe() {
                Ok(ready) => Some(Ok(ready)),
                Err(SyscallError::Again) => None,
                Err(error) => Some(Err(error)),
            }
        };
        if let Some(result) = crate::sync::waitqueue::wait_until_deadline_any(
            wait_queues,
            Some(wake_ns),
            &mut check,
        ) {
            return result;
        }
    }
}

/// Performs the sys handle wait operation.
fn sys_handle_wait(handle: u64, timeout_ns: u64) -> Result<u64, SyscallError> {
    crate::silo::enforce_cap_for_current_task(handle)?;

    // Keep the resolved Arc<Port> alive while its wait queue is borrowed.
    let mut port_hold: alloc::vec::Vec<alloc::sync::Arc<port::Port>> = alloc::vec::Vec::new();
    if let Some(task) = current_task_clone() {
        // SAFETY: syscall context; this task's capability table is live.
        let caps = unsafe { &*task.process.capabilities.get() };
        if let Some(cap) = caps.get(CapId::from_raw(handle)) {
            if cap.resource_type == ResourceType::IpcPort {
                if let Some(port) = port::get_port(PortId::from_u64(cap.resource as u64)) {
                    port_hold.push(port);
                }
            }
        }
    }
    let wait_queues: alloc::vec::Vec<&crate::sync::WaitQueue> =
        port_hold.iter().map(|port| port.poll_waitq()).collect();

    wait_for_ready(timeout_ns, &wait_queues, || {
        let events = poll_handle_events(handle)?;
        if events != 0 {
            Ok(events)
        } else {
            Err(SyscallError::Again)
        }
    })
}

/// `size_of::<WaitSource>()`: kind(u32) + events(u32) + id(u64) + revents(u64).
const WAIT_SOURCE_SIZE: usize = 24;
/// Upper bound on entries accepted by one `SYS_HANDLE_WAIT_MANY` call.
const WAIT_SOURCE_MAX: u64 = 64;

/// Decodes one `WaitSource` entry from its little-endian wire form.
fn wait_source_from_bytes(bytes: &[u8]) -> strat9_abi::data::WaitSource {
    strat9_abi::data::WaitSource {
        kind: u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        events: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        id: u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        revents: 0,
    }
}

/// SYS_HANDLE_WAIT_MANY (7): wait for readiness on handles and file
/// descriptors at once.
///
/// Returns the index of the first ready entry after writing its `revents`,
/// or `-ETIMEDOUT` when the timeout expires.
fn sys_handle_wait_many(list_ptr: u64, count: u64, timeout_ns: u64) -> Result<u64, SyscallError> {
    use strat9_abi::data::{WAIT_EVENT_HANGUP, WAIT_SOURCE_FD, WAIT_SOURCE_HANDLE};

    if count == 0 || count > WAIT_SOURCE_MAX || list_ptr == 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let byte_len = count as usize * WAIT_SOURCE_SIZE;
    let list = UserSliceReadWrite::new(list_ptr, byte_len)?;

    let mut raw = alloc::vec![0u8; byte_len];
    if list.copy_to(&mut raw) != byte_len {
        return Err(SyscallError::Fault);
    }
    let mut sources = alloc::vec::Vec::with_capacity(count as usize);
    for entry in raw.chunks_exact(WAIT_SOURCE_SIZE) {
        sources.push(wait_source_from_bytes(entry));
    }

    // Pre-resolve the wait queues once for this wait call, keeping the
    // resolved Arc<Port>s alive while the slices borrow their queues.
    let mut port_hold: alloc::vec::Vec<alloc::sync::Arc<port::Port>> = alloc::vec::Vec::new();
    let mut wait_queues: alloc::vec::Vec<&crate::sync::WaitQueue> = alloc::vec::Vec::new();
    let wait_task = current_task_clone();
    for source in &sources {
        match source.kind {
            WAIT_SOURCE_HANDLE => {
                if let Some(task) = wait_task.as_ref() {
                    // SAFETY: syscall context; this task's capability table is live.
                    let caps = unsafe { &*task.process.capabilities.get() };
                    if let Some(cap) = caps.get(CapId::from_raw(source.id)) {
                        if cap.resource_type == ResourceType::IpcPort {
                            if let Some(port) =
                                port::get_port(PortId::from_u64(cap.resource as u64))
                            {
                                port_hold.push(port);
                            }
                        }
                    }
                }
            }
            WAIT_SOURCE_FD => {
                if let Some(task) = wait_task.as_ref() {
                    if let Ok(fd) = u32::try_from(source.id) {
                        let file = task.process.fd_table.lock().get(fd);
                        if let Ok(file) = file {
                            if let Some(queue) = file.poll_waitq() {
                                wait_queues.push(queue);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    for port in &port_hold {
        wait_queues.push(port.poll_waitq());
    }

    let check_ready = || -> Result<usize, SyscallError> {
        for (i, source) in sources.iter().enumerate() {
            let revents = match source.kind {
                WAIT_SOURCE_HANDLE => {
                    // SYS_HANDLE_WAIT enforces the silo capability policy;
                    // this batched path must enforce the same boundary.
                    crate::silo::enforce_cap_for_current_task(source.id)?;
                    match poll_handle_events(source.id) {
                        Ok(events) => events,
                        // A port/channel whose owner died is a hangup, not a
                        // failure of the whole wait: let the caller drop it.
                        Err(SyscallError::BadHandle | SyscallError::Pipe)
                            if source.events & WAIT_EVENT_HANGUP != 0 =>
                        {
                            HANDLE_EVENT_HANGUP
                        }
                        Err(error) => return Err(error),
                    }
                }
                WAIT_SOURCE_FD => {
                    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
                    let fd = u32::try_from(source.id).map_err(|_| SyscallError::InvalidArgument)?;
                    let file = task.process.fd_table.lock().get(fd);
                    match file.and_then(|file| file.poll(source.events)) {
                        Ok(events) => events,
                        Err(SyscallError::BadHandle | SyscallError::Pipe)
                            if source.events & WAIT_EVENT_HANGUP != 0 =>
                        {
                            HANDLE_EVENT_HANGUP
                        }
                        Err(error) => return Err(error),
                    }
                }
                _ => return Err(SyscallError::InvalidArgument),
            } & (source.events as u64);
            if revents != 0 {
                // revents is the last field of the 24-byte entry.
                let out_addr = list_ptr
                    .checked_add((i * WAIT_SOURCE_SIZE + WAIT_SOURCE_SIZE - 8) as u64)
                    .ok_or(SyscallError::Fault)?;
                let out = UserSliceWrite::new(out_addr, core::mem::size_of::<u64>())?;
                let bytes = revents.to_le_bytes();
                if out.copy_from(&bytes) != bytes.len() {
                    return Err(SyscallError::Fault);
                }
                return Ok(i);
            }
        }
        Err(SyscallError::Again)
    };

    wait_for_ready(timeout_ns, &wait_queues, check_ready).map(|index| index as u64)
}

/// Performs the sys handle grant operation.
fn sys_handle_grant(handle: u64, target_pid: u64) -> Result<u64, SyscallError> {
    crate::silo::enforce_cap_for_current_task(handle)?;
    crate::silo::enforce_silo_may_grant()?;
    let pid = u32::try_from(target_pid).map_err(|_| SyscallError::InvalidArgument)?;

    let source = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let granted = {
        let source_caps = unsafe { &*source.process.capabilities.get() };
        let cap = source_caps
            .get(CapId::from_raw(handle))
            .ok_or(SyscallError::BadHandle)?;
        if !cap.permissions.grant {
            return Err(SyscallError::PermissionDenied);
        }
        let mut dup = cap.clone();
        dup.id = CapId::new();
        dup
    };

    let target = crate::process::get_task_by_pid(pid).ok_or(SyscallError::NotFound)?;
    let target_caps = unsafe { &*target.process.capabilities.get() };
    let new_id = insert_capability_with_retention(target_caps, granted)?;
    Ok(new_id.as_u64())
}

/// Grant `handle` to the owner of the IPC port `endpoint`, with `rights`.
///
/// The target is resolved from the kernel port registry, never from a
/// caller-supplied PID: a stale or reused PID cannot redirect the grant. The
/// granted rights are the intersection of `rights` and the source handle's
/// rights, so this call can only narrow a capability.
fn sys_handle_grant_to(handle: u64, endpoint: u64, rights: u32) -> Result<u64, SyscallError> {
    if rights == 0 || rights & !CAP_RIGHT_ALL != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    crate::silo::enforce_cap_for_current_task(handle)?;
    crate::silo::enforce_silo_may_grant()?;

    let source = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let (granted, owner) = {
        let caps = unsafe { &*source.process.capabilities.get() };
        let cap = caps
            .get(CapId::from_raw(handle))
            .ok_or(SyscallError::BadHandle)?;
        if !cap.permissions.grant {
            return Err(SyscallError::PermissionDenied);
        }
        let endpoint_cap = caps
            .get(CapId::from_raw(endpoint))
            .ok_or(SyscallError::BadHandle)?;
        if endpoint_cap.resource_type != ResourceType::IpcPort {
            return Err(SyscallError::BadHandle);
        }
        let port = crate::ipc::port::get_port(PortId::from_u64(endpoint_cap.resource as u64))
            .ok_or(SyscallError::BadHandle)?;
        let narrowed = CapPermissions {
            read: rights & CAP_RIGHT_READ != 0,
            write: rights & CAP_RIGHT_WRITE != 0,
            execute: rights & CAP_RIGHT_EXECUTE != 0,
            grant: rights & CAP_RIGHT_GRANT != 0,
            revoke: rights & CAP_RIGHT_REVOKE != 0,
        };
        let mut dup = cap.clone();
        dup.id = CapId::new();
        dup.permissions = dup.permissions.intersection(&narrowed);
        (dup, port.owner)
    };

    let target = crate::process::get_task_by_id(owner).ok_or(SyscallError::NotFound)?;
    let target_caps = unsafe { &*target.process.capabilities.get() };
    let new_id = insert_capability_with_retention(target_caps, granted)?;
    Ok(new_id.as_u64())
}

/// Performs the sys handle revoke operation.
fn sys_handle_revoke(handle: u64) -> Result<u64, SyscallError> {
    crate::silo::enforce_cap_for_current_task(handle)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let caps = unsafe { &*task.process.capabilities.get() };

    {
        let cap = caps
            .get(CapId::from_raw(handle))
            .ok_or(SyscallError::BadHandle)?;
        if !cap.permissions.revoke {
            return Err(SyscallError::PermissionDenied);
        }
    }

    let cap = caps
        .remove(CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;
    release_capability(&cap, Some(task.id));
    Ok(0)
}

use strat9_abi::data::HandleInfo as HandleInfoAbi;

/// Performs the cap perm bits operation.
fn cap_perm_bits(p: CapPermissions) -> u32 {
    (if p.read { 1 } else { 0 })
        | (if p.write { 1 << 1 } else { 0 })
        | (if p.execute { 1 << 2 } else { 0 })
        | (if p.grant { 1 << 3 } else { 0 })
        | (if p.revoke { 1 << 4 } else { 0 })
}

/// Performs the resource type code operation.
fn resource_type_code(rt: ResourceType) -> u32 {
    match rt {
        ResourceType::MemoryRegion => 1,
        ResourceType::IoPortRange => 2,
        ResourceType::InterruptLine => 3,
        ResourceType::IpcPort => 4,
        ResourceType::Channel => 5,
        ResourceType::SharedRing => 6,
        ResourceType::Semaphore => 7,
        ResourceType::Device => 8,
        ResourceType::AddressSpace => 9,
        ResourceType::Silo => 10,
        ResourceType::Module => 11,
        ResourceType::File => 12,
        ResourceType::Nic => 13,
        ResourceType::FileSystem => 14,
        ResourceType::Console => 15,
        ResourceType::Keyboard => 16,
        ResourceType::Volume => 17,
        ResourceType::Namespace => 18,
        ResourceType::IpcTransport => 19,
        ResourceType::IommuDomain => 20,
        ResourceType::DmaBuffer => 21,
        ResourceType::IrqCookie => 22,
        ResourceType::Vmm => 23,
        ResourceType::Vcpu => 24,
        ResourceType::VmmMigration => 25,
    }
}

/// Performs the sys handle info operation.
fn sys_handle_info(handle: u64, out_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    // v2 handles (§13): report effective rights and object type. The object
    // type code is offset by 100 to stay clear of the v1 `ResourceType` codes.
    let v2_entry = {
        let table = task.process.ipc_v2.lock();
        table.resolve(
            strat9_abi::ipc_v2::Handle::from_raw(handle),
            strat9_abi::ipc_v2::RIGHT_INSPECT,
        )
    };
    match v2_entry {
        Ok(entry) => {
            if out_ptr == 0 {
                return Err(SyscallError::Fault);
            }
            let info = HandleInfoAbi {
                resource_type: 100 + entry.obj.obj_type(),
                permissions: entry.rights,
                resource: 0,
            };
            let user = UserSliceWrite::new(out_ptr, core::mem::size_of::<HandleInfoAbi>())?;
            let bytes = unsafe {
                core::slice::from_raw_parts(
                    &info as *const HandleInfoAbi as *const u8,
                    core::mem::size_of::<HandleInfoAbi>(),
                )
            };
            if user.copy_from(bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
            return Ok(0);
        }
        Err(SyscallError::BadHandle) => {}
        Err(error) => return Err(error),
    }
    crate::silo::enforce_cap_for_current_task(handle)?;
    if out_ptr == 0 {
        return Err(SyscallError::Fault);
    }
    let caps = unsafe { &*task.process.capabilities.get() };
    let cap = caps
        .get(CapId::from_raw(handle))
        .ok_or(SyscallError::BadHandle)?;

    let info = HandleInfoAbi {
        resource_type: resource_type_code(cap.resource_type),
        permissions: cap_perm_bits(cap.permissions),
        resource: cap.resource as u64,
    };
    let user = UserSliceWrite::new(out_ptr, core::mem::size_of::<HandleInfoAbi>())?;
    let bytes = unsafe {
        core::slice::from_raw_parts(
            &info as *const HandleInfoAbi as *const u8,
            core::mem::size_of::<HandleInfoAbi>(),
        )
    };
    if user.copy_from(bytes) != bytes.len() {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// SYS_PROC_EXIT (300): Exit the current task.
///
/// Marks the task as Dead and yields. This function never returns to the caller.
fn sys_proc_exit(exit_code: u64) -> Result<u64, SyscallError> {
    log::info!("syscall: PROC_EXIT(code={})", exit_code);

    // Mark current task as Dead and yield. The scheduler won't re-queue dead tasks.
    // exit_current_task() diverges (-> !), so this function never returns.
    crate::process::scheduler::exit_current_task(exit_code as i32)
}

/// SYS_PROC_YIELD (301): Yield the current time slice.
fn sys_proc_yield() -> Result<u64, SyscallError> {
    crate::process::yield_task();
    Ok(0)
}

/// SYS_SIGPROCMASK (321): Examine and change blocked signals.
///
/// arg1 = how (0=BLOCK, 1=UNBLOCK, 2=SETMASK), arg2 = set_ptr (new mask), arg3 = oldset_ptr (old mask out)
pub(crate) fn sys_sigprocmask(how: i32, set_ptr: u64, oldset_ptr: u64) -> Result<u64, SyscallError> {
    use crate::process::current_task_clone;

    const SIG_BLOCK: i32 = 0;
    const SIG_UNBLOCK: i32 = 1;
    const SIG_SETMASK: i32 = 2;

    if !matches!(how, SIG_BLOCK | SIG_UNBLOCK | SIG_SETMASK) {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    let blocked = &task.blocked_signals;

    // Validate both user buffers before mutating the signal mask.
    let old_out = if oldset_ptr != 0 {
        Some(UserSliceWrite::new(oldset_ptr, 8)?)
    } else {
        None
    };
    let new_mask = if set_ptr != 0 {
        let user = UserSliceRead::new(set_ptr, 8)?;
        let mut buf = [0u8; 8];
        if user.copy_to(&mut buf) != buf.len() {
            return Err(SyscallError::Fault);
        }
        Some(u64::from_ne_bytes(buf))
    } else {
        None
    };

    let old_mask = blocked.get_mask();

    if let Some(new_mask) = new_mask {
        let updated_mask = match how {
            SIG_BLOCK => old_mask | new_mask,
            SIG_UNBLOCK => old_mask & !new_mask,
            SIG_SETMASK => new_mask,
            _ => unreachable!(),
        };
        blocked.set_mask(updated_mask);
    }

    if let Some(user) = old_out {
        let bytes = old_mask.to_ne_bytes();
        if user.copy_from(&bytes) != bytes.len() {
            return Err(SyscallError::Fault);
        }
    }

    Ok(0)
}

/// Performs the sys uname operation.
fn sys_uname(uts_ptr: u64) -> Result<u64, SyscallError> {
    const UTS_FIELD_LEN: usize = 65;
    const UTS_TOTAL_LEN: usize = UTS_FIELD_LEN * 6;

    if uts_ptr == 0 {
        return Err(SyscallError::Fault);
    }

    /// Writes field.
    fn write_field(dst: &mut [u8], src: &[u8]) {
        let n = core::cmp::min(src.len(), dst.len().saturating_sub(1));
        if n > 0 {
            dst[..n].copy_from_slice(&src[..n]);
        }
        dst[n] = 0;
    }

    let mut uts = [0u8; UTS_TOTAL_LEN];
    write_field(&mut uts[..UTS_FIELD_LEN], b"Strat9");
    write_field(&mut uts[1 * UTS_FIELD_LEN..2 * UTS_FIELD_LEN], b"localhost");
    write_field(&mut uts[2 * UTS_FIELD_LEN..3 * UTS_FIELD_LEN], b"0.1.0");
    write_field(&mut uts[3 * UTS_FIELD_LEN..4 * UTS_FIELD_LEN], b"Strat9-OS");
    write_field(&mut uts[4 * UTS_FIELD_LEN..5 * UTS_FIELD_LEN], b"x86_64");
    write_field(
        &mut uts[5 * UTS_FIELD_LEN..6 * UTS_FIELD_LEN],
        b"localdomain",
    );

    let user = UserSliceWrite::new(uts_ptr, UTS_TOTAL_LEN)?;
    if user.copy_from(&uts) != UTS_TOTAL_LEN {
        return Err(SyscallError::Fault);
    }
    Ok(0)
}

/// SYS_WRITE (404): Write bytes to a file descriptor.
fn sys_write(fd: u64, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_write(fd32(fd)?, buf_ptr, buf_len)
}

/// SYS_OPEN (403): Open a path from the minimal in-kernel namespace.
fn sys_open(path_ptr: u64, path_len: u64, flags: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_open(path_ptr, path_len, flags)
}

/// SYS_READ (405): Read bytes from a handle.
fn sys_read(fd: u64, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_read(fd32(fd)?, buf_ptr, buf_len)
}

/// SYS_CLOSE (406): Close a handle (fd).
fn sys_close(fd: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_close(fd32(fd)?)
}

/// SYS_LSEEK (407): Seek in a file.
fn sys_lseek(fd: u64, offset: u64, whence: u64) -> Result<u64, SyscallError> {
    let whence = u32::try_from(whence).map_err(|_| SyscallError::InvalidArgument)?;
    crate::vfs::sys_lseek(fd32(fd)?, offset as i64, whence)
}

/// SYS_FSTAT (408): Get metadata of an open file.
fn sys_fstat(fd: u64, stat_ptr: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_fstat(fd32(fd)?, stat_ptr)
}

/// SYS_STAT (409): Get metadata by path.
fn sys_stat(path_ptr: u64, path_len: u64, stat_ptr: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_stat(path_ptr, path_len, stat_ptr)
}

/// SYS_GETDENTS (430): Read directory entries, advancing the directory fd's
/// byte offset so repeated calls stream entries and eventually return 0.
fn sys_getdents(fd: u64, buf_ptr: u64, buf_len: u64) -> Result<u64, SyscallError> {
    let fd = fd32(fd)?;
    if buf_len == 0 {
        return Ok(0);
    }
    let buf_size = usize::try_from(buf_len).map_err(|_| SyscallError::InvalidArgument)?;
    let entries = crate::vfs::getdents(fd)?;
    let start = crate::vfs::tell(fd)?;
    let mut stream_pos = 0u64;
    let mut out_off = 0usize;
    let mut new_offset = start;
    for entry in &entries {
        let name_bytes = entry.name.as_bytes();
        let name_len = core::cmp::min(name_bytes.len(), 255);
        let entry_size = 12 + name_len + 1;
        let entry_start = stream_pos;
        stream_pos = stream_pos
            .checked_add(entry_size as u64)
            .ok_or(SyscallError::InvalidArgument)?;
        if entry_start < start {
            continue;
        }
        if out_off + entry_size > buf_size {
            break;
        }
        let mut kbuf = [0u8; 268];
        kbuf[0..8].copy_from_slice(&entry.ino.to_le_bytes());
        kbuf[8] = entry.file_type;
        kbuf[9..11].copy_from_slice(&(name_len as u16).to_le_bytes());
        kbuf[11] = 0;
        kbuf[12..12 + name_len].copy_from_slice(&name_bytes[..name_len]);
        kbuf[12 + name_len] = 0;
        let addr = buf_ptr
            .checked_add(out_off as u64)
            .ok_or(SyscallError::Fault)?;
        let user = crate::memory::UserSliceWrite::new(addr, entry_size)?;
        if user.copy_from(&kbuf[..entry_size]) != entry_size {
            return Err(SyscallError::Fault);
        }
        out_off += entry_size;
        new_offset = stream_pos;
    }
    if new_offset > start {
        crate::vfs::seek(fd, new_offset)?;
    }
    Ok(out_off as u64)
}

/// SYS_PIPE (431): Create a pipe pair.
fn sys_pipe(fds_ptr: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_pipe(fds_ptr)
}

/// SYS_DUP (432): Duplicate a file descriptor.
fn sys_dup(old_fd: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_dup(fd32(old_fd)?)
}

/// SYS_DUP2 (433): Duplicate fd to a specific number.
fn sys_dup2(old_fd: u64, new_fd: u64) -> Result<u64, SyscallError> {
    crate::vfs::sys_dup2(fd32(old_fd)?, fd32(new_fd)?)
}
