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

//! Process and thread management syscalls.
//!
//! Implements PID/TID retrieval per the Strat9-OS ABI.
//!
//! The thread lifecycle syscalls (`SYS_THREAD_CREATE/JOIN/EXIT`) are thin
//! wrappers over the internal helpers in [`crate::process::thread_ops`],
//! shared verbatim with the `/thread` VFS scheme.

use super::{error::SyscallError, SyscallFrame};
use crate::process::{
    create_session, current_pgid, current_task_clone, current_task_id, current_tid, get_parent_pid,
    get_pgid_by_pid, get_sid_by_pid, get_task_ids_in_tgid, kill_task, set_process_group,
    thread_ops,
};
use core::sync::atomic::Ordering;

/// SYS_GETPID (311): Return current process ID.
///
/// In Strat9, each task has a unique ID, so getpid returns the TaskId.
pub fn sys_getpid() -> Result<u64, SyscallError> {
    current_task_clone()
        .map(|task| task.tgid as u64)
        .ok_or(SyscallError::Fault)
}

/// SYS_GETTID (312): Return current thread ID.
///
/// In the current single-threaded silo model, TID == PID.
pub fn sys_gettid() -> Result<u64, SyscallError> {
    current_tid()
        .map(|tid| tid as u64)
        .ok_or(SyscallError::Fault)
}

/// SYS_THREAD_CREATE (341): create a userspace thread sharing current process resources.
pub fn sys_thread_create(
    frame: &SyscallFrame,
    entry: u64,
    stack_top: u64,
    arg0: u64,
    flags: u64,
    tls_base: u64,
) -> Result<u64, SyscallError> {
    // The child's TLS base is installed into FS_BASE on context switch;
    // reject a non-canonical address before it can #GP in ring 0.
    if !super::canonical_user_addr(tls_base) {
        return Err(SyscallError::InvalidArgument);
    }
    let child = thread_ops::create_user_thread(
        thread_ops::UserEntryContext::from_frame(frame),
        entry,
        stack_top,
        arg0,
        flags,
        tls_base,
    )?;
    Ok(child.tid as u64)
}

/// SYS_THREAD_JOIN (342): wait for a thread created by the current task.
pub fn sys_thread_join(tid: u64, status_ptr: u64, flags: u64) -> Result<u64, SyscallError> {
    if flags != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    let wait_tid = u32::try_from(tid).map_err(|_| SyscallError::InvalidArgument)?;
    // Validate the status destination before reaping: a bad pointer must not
    // consume the join result and lose the child's status.
    if status_ptr != 0 {
        crate::memory::UserSliceWrite::new(status_ptr, 4)
            .map_err(|_| SyscallError::Fault)?;
    }
    let (joined_tid, status) = thread_ops::join_task(wait_tid)?;
    if status_ptr != 0 {
        let bytes = (status as i32).to_ne_bytes();
        let out =
            crate::memory::UserSliceWrite::new(status_ptr, 4).map_err(|_| SyscallError::Fault)?;
        if out.copy_from(&bytes) != bytes.len() {
            return Err(SyscallError::Fault);
        }
    }
    Ok(joined_tid as u64)
}

/// SYS_THREAD_EXIT (343): exit only the current thread.
pub fn sys_thread_exit(exit_code: u64) -> Result<u64, SyscallError> {
    // Linux exit/exit_group codes are 32-bit integers; passing -1 via a
    // sign-extended register must not turn into EINVAL and leave the thread
    // stuck in its retry loop.
    let code = exit_code as u32 as i32;
    thread_ops::exit_current_thread(code)
}

/// SYS_PROC_GETPPID/SYS_GETPPID (309): Return parent process ID.
pub fn sys_getppid() -> Result<u64, SyscallError> {
    let child = current_task_id().ok_or(SyscallError::Fault)?;
    Ok(get_parent_pid(child).map(|p| p as u64).unwrap_or(0))
}

/// SYS_GETPGID (318): Return process group id for `pid` (`0` = caller).
pub fn sys_getpgid(pid: i64) -> Result<u64, SyscallError> {
    if pid < 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if pid == 0 {
        return current_pgid()
            .map(|pgid| pgid as u64)
            .ok_or(SyscallError::Fault);
    }
    let pid = u32::try_from(pid).map_err(|_| SyscallError::InvalidArgument)?;
    get_pgid_by_pid(pid)
        .map(|pgid| pgid as u64)
        .ok_or(SyscallError::NotFound)
}

/// POSIX getpgrp wrapper (equivalent to getpgid(0)).
pub fn sys_getpgrp() -> Result<u64, SyscallError> {
    current_pgid()
        .map(|pgid| pgid as u64)
        .ok_or(SyscallError::Fault)
}

/// SYS_GETSID (332): Return session id for `pid` (`0` = caller).
pub fn sys_getsid(pid: i64) -> Result<u64, SyscallError> {
    if pid < 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if pid == 0 {
        return crate::process::current_sid()
            .map(|sid| sid as u64)
            .ok_or(SyscallError::Fault);
    }
    let pid = u32::try_from(pid).map_err(|_| SyscallError::InvalidArgument)?;
    get_sid_by_pid(pid)
        .map(|sid| sid as u64)
        .ok_or(SyscallError::NotFound)
}

/// SYS_SETPGID (317): set process group id.
pub fn sys_setpgid(pid: i64, pgid: i64) -> Result<u64, SyscallError> {
    if pid < 0 || pgid < 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let caller = current_task_id().ok_or(SyscallError::Fault)?;
    let target_pid = if pid == 0 {
        None
    } else {
        Some(u32::try_from(pid).map_err(|_| SyscallError::InvalidArgument)?)
    };
    let new_pgid = if pgid == 0 {
        None
    } else {
        Some(u32::try_from(pgid).map_err(|_| SyscallError::InvalidArgument)?)
    };
    let final_pgid = set_process_group(caller, target_pid, new_pgid)?;
    Ok(final_pgid as u64)
}

/// SYS_SETSID (319): create a new session.
pub fn sys_setsid() -> Result<u64, SyscallError> {
    let caller = current_task_id().ok_or(SyscallError::Fault)?;
    create_session(caller).map(|sid| sid as u64)
}

// ========== Credentials ==============================

/// SYS_GETUID (335): Return real user id.
pub fn sys_getuid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    Ok(task.uid.load(Ordering::Relaxed) as u64)
}

/// SYS_GETEUID (336): Return effective user id.
pub fn sys_geteuid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    Ok(task.euid.load(Ordering::Relaxed) as u64)
}

/// SYS_GETGID (337): Return real group id.
pub fn sys_getgid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    Ok(task.gid.load(Ordering::Relaxed) as u64)
}

/// SYS_GETEGID (338): Return effective group id.
pub fn sys_getegid() -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    Ok(task.egid.load(Ordering::Relaxed) as u64)
}

/// SYS_SETUID (339): Set real and effective user id (simplified: no capabilities check).
pub fn sys_setuid(uid: u64) -> Result<u64, SyscallError> {
    if uid > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    // Privileged (uid==0) can set anything; unprivileged can only set to current uid/euid.
    let euid = task.euid.load(Ordering::Relaxed);
    let cur_uid = task.uid.load(Ordering::Relaxed);
    if euid != 0 && uid as u32 != cur_uid && uid as u32 != euid {
        return Err(SyscallError::PermissionDenied);
    }
    task.uid.store(uid as u32, Ordering::Relaxed);
    task.euid.store(uid as u32, Ordering::Relaxed);
    Ok(0)
}

/// SYS_SETGID (340): Set real and effective group id (simplified).
pub fn sys_setgid(gid: u64) -> Result<u64, SyscallError> {
    if gid > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    let euid = task.euid.load(Ordering::Relaxed);
    let cur_gid = task.gid.load(Ordering::Relaxed);
    let egid = task.egid.load(Ordering::Relaxed);
    if euid != 0 && gid as u32 != cur_gid && gid as u32 != egid {
        return Err(SyscallError::PermissionDenied);
    }
    task.gid.store(gid as u32, Ordering::Relaxed);
    task.egid.store(gid as u32, Ordering::Relaxed);
    Ok(0)
}

// ========== Thread lifecycle helpers ================================================================================================================================================================

/// SYS_SET_TID_ADDRESS (333): Store `tidptr` in the task; return current TID.
///
/// The kernel will write 0 to `tidptr` and call futex_wake when the thread
/// exits. This is the mechanism used by pthreads for thread join.
pub fn sys_set_tid_address(tidptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    task.clear_child_tid.store(tidptr, Ordering::Relaxed);
    Ok(task.tid as u64)
}

/// SYS_EXIT_GROUP (334): Exit all threads in the thread group.
pub fn sys_exit_group(exit_code: u64) -> Result<u64, SyscallError> {
    let current = current_task_clone().ok_or(SyscallError::Fault)?;
    for sibling_id in get_task_ids_in_tgid(current.tgid) {
        if sibling_id != current.id {
            let _ = kill_task(sibling_id);
        }
    }

    // Diverges : never returns.
    crate::process::scheduler::exit_current_task(exit_code as i32)
}

/// SYS_PROC_SET_ABI (313): select the syscall ABI personality of this process.
///
/// Only a single-threaded native process may switch to the Linux ABI. The
/// transition is one-way: once Linux, the process cannot return to the native
/// number space (the personality is also preserved across `execve`).
pub fn sys_set_abi(abi: u64) -> Result<u64, SyscallError> {
    use crate::process::ProcessAbi;
    use strat9_abi::syscall::{PROC_ABI_LINUX, PROC_ABI_NATIVE};

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    match abi {
        PROC_ABI_LINUX => {
            if task.process.abi() == ProcessAbi::Linux {
                return Ok(0);
            }
            if get_task_ids_in_tgid(task.tgid).len() > 1 {
                return Err(SyscallError::Busy);
            }
            task.process.set_abi(ProcessAbi::Linux);
            Ok(0)
        }
        PROC_ABI_NATIVE => {
            if task.process.abi() == ProcessAbi::Native {
                Ok(0)
            } else {
                Err(SyscallError::InvalidArgument)
            }
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

// ========== Architecture-specific ==========================================================================================================================================================================

/// x86_64 arch_prctl operation codes (Linux-compatible).
const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;

/// MSR addresses for FS base.
const MSR_FS_BASE: u32 = 0xC000_0100;

/// SYS_ARCH_PRCTL (350): Architecture-specific process settings.
///
/// Supported operations:
/// - `ARCH_SET_FS` (0x1002): Set user-space FS.base (Thread Local Storage).
/// - `ARCH_GET_FS` (0x1003): Read current FS.base into *arg.
///
/// `ARCH_SET_GS`/`ARCH_GET_GS` are rejected: the kernel does not carry a
/// per-task user GS base across context switches, and the GS_BASE MSR holds
/// the kernel per-CPU base while in ring 0 (writing it from a syscall would
/// corrupt SWAPGS and leak the kernel GS base).
#[cfg(target_arch = "x86_64")]
pub fn sys_arch_prctl(code: u64, addr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::Fault)?;
    match code {
        ARCH_SET_FS => {
            // A non-canonical FS base raises #GP on WRMSR in ring 0.
            if !super::canonical_user_addr(addr) {
                return Err(SyscallError::InvalidArgument);
            }
            // Store in task struct (so it survives context switches).
            task.user_fs_base.store(addr, Ordering::Relaxed);
            // Write to MSR immediately : we are the current task.
            unsafe { wrmsr(MSR_FS_BASE, addr) };
            Ok(0)
        }
        ARCH_GET_FS => {
            let base = task.user_fs_base.load(Ordering::Relaxed);
            // Write the 8-byte value back to the provided user pointer.
            use crate::memory::UserSliceWrite;
            let out = UserSliceWrite::new(addr, 8).map_err(|_| SyscallError::Fault)?;
            let bytes = base.to_ne_bytes();
            if out.copy_from(&bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
            Ok(0)
        }
        ARCH_SET_GS | ARCH_GET_GS => Err(SyscallError::NotSupported),
        _ => Err(SyscallError::InvalidArgument),
    }
}

/// Segment-base controls are x86-specific and have no RISC-V equivalent.
#[cfg(target_arch = "riscv64")]
pub fn sys_arch_prctl(_code: u64, _addr: u64) -> Result<u64, SyscallError> {
    Err(SyscallError::NotSupported)
}

/// Write a 64-bit value to an MSR.
///
/// # Safety
/// Must only be called with valid MSR addresses. Misuse causes a #GP.
#[inline]
#[cfg(target_arch = "x86_64")]
unsafe fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

/// Read a 64-bit value from an MSR.
///
/// # Safety
/// Must only be called with valid MSR addresses.
#[inline]
#[cfg(target_arch = "x86_64")]
#[allow(dead_code)]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nostack, preserves_flags),
        );
    }
    lo as u64 | ((hi as u64) << 32)
}

// ========== tgkill ==================================================

/// SYS_TGKILL (352): Send a signal to a specific thread in a thread group.
///
/// In the current single-threaded model, tgid and tid both map to a single
/// task (pid == tid == tgid). We verify both match before delivering.
pub fn sys_tgkill(tgid: u64, tid: u64, signum: u64) -> Result<u64, SyscallError> {
    use crate::process::{get_task_by_id, get_task_id_by_tid, send_signal, Signal};

    // Narrow each argument explicitly so high bits cannot alias another
    // process/thread or bypass the signal range check.
    let tgid = u32::try_from(tgid).map_err(|_| SyscallError::InvalidArgument)?;
    let tid = u32::try_from(tid).map_err(|_| SyscallError::InvalidArgument)?;
    let signum = u32::try_from(signum).map_err(|_| SyscallError::InvalidArgument)?;
    if signum >= 64 {
        return Err(SyscallError::InvalidArgument);
    }

    let sender = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let target_id = get_task_id_by_tid(tid).ok_or(SyscallError::NotFound)?;
    let task = get_task_by_id(target_id).ok_or(SyscallError::NotFound)?;
    if task.tgid != tgid {
        return Err(SyscallError::NotFound);
    }
    // Same permission rule as kill(2): otherwise any process could signal
    // another user's thread through tgkill/tkill.
    if !super::signal::has_kill_permission(&sender, target_id)? {
        return Err(SyscallError::PermissionDenied);
    }

    if signum == 0 {
        return Ok(0); // existence check only
    }

    let sig = Signal::from_u32(signum).ok_or(SyscallError::InvalidArgument)?;
    send_signal(target_id, sig)?;
    Ok(0)
}
