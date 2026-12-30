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

//! Signal-related syscall handlers for Strat9-OS.

use super::error::SyscallError;
use crate::{
    memory::{UserSliceRead, UserSliceWrite},
    process::{
        current_pgid, current_task_clone, current_task_id, get_all_tasks, get_task_by_id,
        get_task_id_by_pid, get_task_ids_in_pgid,
        signal::{SigActionData, SigStack, Signal},
        TaskId,
    },
};

/// Performs the sys sigaction operation.
pub fn sys_sigaction(signum: u64, act_ptr: u64, oact_ptr: u64) -> Result<u64, SyscallError> {
    use core::mem;

    // Validate the full 64-bit argument before narrowing: indexing the action
    // table with a truncated-but-unchecked `signum` would let a huge value
    // reach an arbitrary offset past the 64-entry array.
    let signum = u32::try_from(signum).map_err(|_| SyscallError::InvalidArgument)?;
    let signal = Signal::from_u32(signum).ok_or(SyscallError::InvalidArgument)?;
    if signal.is_uncatchable() {
        return Err(SyscallError::InvalidArgument);
    }
    let index = signal.as_u32() as usize;
    if index >= 64 {
        return Err(SyscallError::InvalidArgument);
    }

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // Copy the new action in first: a faulting `act_ptr` must not leave a
    // partially written `oact_ptr` or a half-updated disposition behind.
    let new_action = if act_ptr != 0 {
        let user = UserSliceRead::new(act_ptr, mem::size_of::<SigActionRaw>())?;
        let bytes = user.read_to_vec()?;
        if bytes.len() != mem::size_of::<SigActionRaw>() {
            return Err(SyscallError::InvalidArgument);
        }
        let raw = SigActionRaw::from_bytes(&bytes);
        Some(SigActionData {
            handler: raw.sa_handler,
            flags: raw.sa_flags,
            restorer: raw.sa_restorer,
            mask: raw.sa_mask,
        })
    } else {
        None
    };

    unsafe {
        let actions = &mut *task.process.signal_actions.get();
        let old = actions[index];

        if oact_ptr != 0 {
            let raw = SigActionRaw {
                sa_handler: old.handler,
                sa_flags: old.flags,
                sa_restorer: old.restorer,
                sa_mask: old.mask,
            };
            let user = UserSliceWrite::new(oact_ptr, mem::size_of::<SigActionRaw>())?;
            let bytes = raw.to_bytes();
            if user.copy_from(&bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
        }

        if let Some(action) = new_action {
            actions[index] = action;
        }
    }

    Ok(0)
}

/// Raw representation of struct sigaction for userspace
#[repr(C)]
struct SigActionRaw {
    sa_handler: u64,
    sa_flags: u64,
    sa_restorer: u64,
    sa_mask: u64,
}

impl SigActionRaw {
    /// Converts this to bytes.
    fn to_bytes(&self) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(&self.sa_handler.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.sa_flags.to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.sa_restorer.to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.sa_mask.to_ne_bytes());
        bytes
    }

    /// Builds this from bytes.
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            sa_handler: u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            sa_flags: u64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
            sa_restorer: u64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            sa_mask: u64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
        }
    }
}

/// SYS_SIGALTSTACK (323): Set/get signal alternate stack.
///
/// arg1 = ss_ptr (new stack), arg2 = old_ss_ptr (old stack out)
pub fn sys_sigaltstack(ss_ptr: u64, old_ss_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // Native ABI uses bit 0 for SS_DISABLE (see components/strate-silo-test);
    // reject unknown flag bits instead of silently treating them as enabled.
    let ss_disable: i32 = 1;
    let update: Option<Option<SigStack>> = if ss_ptr != 0 {
        let user = UserSliceRead::new(ss_ptr, 24)?;
        let bytes = user.read_to_vec()?;
        if bytes.len() != 24 {
            return Err(SyscallError::InvalidArgument);
        }
        let raw = SigStackRaw::from_bytes(&bytes);
        if raw.ss_flags & !ss_disable != 0 {
            return Err(SyscallError::InvalidArgument);
        }
        if raw.ss_flags & ss_disable != 0 {
            Some(None)
        } else {
            if raw.ss_sp == 0 || raw.ss_size == 0 {
                return Err(SyscallError::InvalidArgument);
            }
            Some(Some(SigStack {
                ss_sp: raw.ss_sp,
                ss_flags: raw.ss_flags,
                ss_size: raw.ss_size,
            }))
        }
    } else {
        None
    };

    // SAFETY: We have a reference to the task.
    unsafe {
        let stack = &mut *task.signal_stack.get();

        // Write the old stack only after the new value has been validated.
        if old_ss_ptr != 0 {
            let user = UserSliceWrite::new(old_ss_ptr, 24)?; // sizeof(SigStack)
            let raw = match stack {
                Some(s) => SigStackRaw {
                    ss_sp: s.ss_sp,
                    ss_flags: s.ss_flags,
                    ss_size: s.ss_size,
                },
                None => SigStackRaw {
                    ss_sp: 0,
                    ss_flags: ss_disable,
                    ss_size: 0,
                },
            };
            let bytes = raw.to_bytes();
            if user.copy_from(&bytes) != bytes.len() {
                return Err(SyscallError::Fault);
            }
        }

        if let Some(new_stack) = update {
            *stack = new_stack;
        }
    }

    Ok(0)
}

#[repr(C)]
struct SigStackRaw {
    ss_sp: u64,
    ss_flags: i32,
    ss_size: usize,
}

impl SigStackRaw {
    /// Converts this to bytes.
    fn to_bytes(&self) -> [u8; 24] {
        let mut bytes = [0u8; 24];
        bytes[0..8].copy_from_slice(&self.ss_sp.to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.ss_flags.to_ne_bytes());
        bytes[12..16].copy_from_slice(&(self.ss_size as u32).to_ne_bytes());
        bytes[16..20].copy_from_slice(&((self.ss_size >> 32) as u32).to_ne_bytes());
        bytes
    }

    /// Builds this from bytes.
    fn from_bytes(bytes: &[u8]) -> Self {
        Self {
            ss_sp: u64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            ss_flags: i32::from_ne_bytes(bytes[8..12].try_into().unwrap()),
            ss_size: (u32::from_ne_bytes(bytes[12..16].try_into().unwrap()) as usize)
                | ((u32::from_ne_bytes(bytes[16..20].try_into().unwrap()) as usize) << 32),
        }
    }
}

/// SYS_SIGPENDING (324): Check for pending signals.
///
/// arg1 = set_ptr (output signal set)
pub fn sys_sigpending(set_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // We have a reference to the task.
    let pending = &task.pending_signals;
    let mask = pending.get_mask();

    if set_ptr != 0 {
        let user = UserSliceWrite::new(set_ptr, 8)?;
        let bytes = mask.to_ne_bytes();
        if user.copy_from(&bytes) != bytes.len() {
            return Err(SyscallError::Fault);
        }
    }

    Ok(0)
}

/// SYS_SIGSUSPEND (325): Wait for signals.
///
/// arg1 = mask_ptr (temporary signal mask)
/// Returns EINTR if a signal was caught
pub fn sys_sigsuspend(mask_ptr: u64) -> Result<u64, SyscallError> {
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // We have a reference to the task.
    // Save the old mask
    let blocked = &task.blocked_signals;
    let old_mask = blocked.get_mask();

    // Validate and copy the temporary mask before changing process state.
    let new_mask = if mask_ptr != 0 {
        let user = UserSliceRead::new(mask_ptr, 8)?;
        let mut buf = [0u8; 8];
        if user.copy_to(&mut buf) != buf.len() {
            return Err(SyscallError::Fault);
        }
        Some(u64::from_ne_bytes(buf))
    } else {
        None
    };

    if let Some(mask) = new_mask {
        blocked.set_mask(mask);
    }

    // A signal may already be pending (or arrive between mask update and
    // block); check before sleeping so sigsuspend can never sleep forever on
    // an already-deliverable signal.
    while !crate::process::has_pending_signals() {
        crate::process::block_current_task();
    }

    // Restore the old mask
    blocked.set_mask(old_mask);

    // If we get here, we were woken by a signal
    Err(SyscallError::Interrupted)
}

/// SYS_SIGTIMEDWAIT (326): Wait for signals with timeout.
///
/// arg1 = set_ptr (signal set to wait for), arg2 = siginfo_ptr (output), arg3 = timeout_ptr
pub fn sys_sigtimedwait(
    set_ptr: u64,
    _siginfo_ptr: u64,
    _timeout_ptr: u64,
) -> Result<u64, SyscallError> {
    // TODO: Implement proper timed wait
    // For now, just check if any signal in the set is pending

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    // We have a reference to the task.
    let pending = &task.pending_signals;
    let blocked = &task.blocked_signals;

    // Read the signal set to wait for
    if set_ptr != 0 {
        let user = UserSliceRead::new(set_ptr, 8)?;
        let mut buf = [0u8; 8];
        if user.copy_to(&mut buf) != buf.len() {
            return Err(SyscallError::Fault);
        }
        let wait_mask = u64::from_ne_bytes(buf);

        // Check if any signal in wait_mask is pending and not blocked
        let pending_mask = pending.get_mask();
        let blocked_mask = blocked.get_mask();
        let deliverable = pending_mask & wait_mask & !blocked_mask;

        if deliverable != 0 {
            // Return the lowest signal number
            let signal_num = deliverable.trailing_zeros() + 1;
            let Some(signal) = Signal::from_u32(signal_num) else {
                return Err(SyscallError::InvalidArgument);
            };
            if pending.try_consume(signal) {
                return Ok(signal_num as u64);
            }
        }
    }

    // No signal pending - would need to implement timeout wait
    Err(SyscallError::Interrupted)
}

/// SYS_SIGQUEUE (327): Send signal with value to a task.
///
/// arg1 = pid, arg2 = signum, arg3 = sigval_ptr
pub fn sys_sigqueue(pid: i64, signum: u32, _sigval_ptr: u64) -> Result<u64, SyscallError> {
    // TODO: store sigval with the pending signal record.
    sys_kill(pid, signum)
}

/// SYS_KILLPG (328): Send signal to process group.
///
/// arg1 = pgrp, arg2 = signum
pub fn sys_killpg(pgrp: u64, signum: u32) -> Result<u64, SyscallError> {
    if pgrp == 0 || pgrp > u32::MAX as u64 {
        return Err(SyscallError::InvalidArgument);
    }
    sys_kill(-(pgrp as i64), signum)
}

/// SYS_KILL (320): POSIX kill semantics by pid/group.
pub fn sys_kill(pid: i64, signum: u32) -> Result<u64, SyscallError> {
    let targets = resolve_kill_targets(pid)?;
    let sender = current_task_clone().ok_or(SyscallError::Fault)?;
    if signum == 0 {
        // Existence + permission check only.
        for target in &targets {
            if !has_kill_permission(&sender, *target)? {
                return Err(SyscallError::PermissionDenied);
            }
        }
        return Ok(0);
    }

    let signal = Signal::from_u32(signum).ok_or(SyscallError::InvalidArgument)?;
    let mut delivered = 0usize;
    for target in targets {
        if !has_kill_permission(&sender, target)? {
            continue;
        }
        crate::process::send_signal(target, signal)?;
        delivered += 1;
    }
    if delivered == 0 {
        return Err(SyscallError::PermissionDenied);
    }
    Ok(0)
}

/// Returns whether kill permission is available.
pub(crate) fn has_kill_permission(
    sender: &alloc::sync::Arc<crate::process::Task>,
    target_id: TaskId,
) -> Result<bool, SyscallError> {
    let target = get_task_by_id(target_id).ok_or(SyscallError::NotFound)?;

    let sender_euid = sender.euid.load(core::sync::atomic::Ordering::Relaxed);
    if sender_euid == 0 {
        return Ok(true);
    }

    let sender_uid = sender.uid.load(core::sync::atomic::Ordering::Relaxed);
    let target_uid = target.uid.load(core::sync::atomic::Ordering::Relaxed);
    let target_euid = target.euid.load(core::sync::atomic::Ordering::Relaxed);
    Ok(sender_uid == target_uid
        || sender_uid == target_euid
        || sender_euid == target_uid
        || sender_euid == target_euid)
}

/// Performs the resolve kill targets operation.
fn resolve_kill_targets(pid: i64) -> Result<alloc::vec::Vec<TaskId>, SyscallError> {
    use alloc::vec::Vec;

    let mut targets = Vec::new();
    match pid {
        p if p > 0 => {
            let p = u32::try_from(p).map_err(|_| SyscallError::InvalidArgument)?;
            let target = get_task_id_by_pid(p).ok_or(SyscallError::NotFound)?;
            targets.push(target);
        }
        0 => {
            let pgid = current_pgid().ok_or(SyscallError::Fault)?;
            targets = get_task_ids_in_pgid(pgid);
        }
        -1 => {
            let me = current_task_id();
            if let Some(tasks) = get_all_tasks() {
                for task in tasks {
                    if task.is_kernel() {
                        continue;
                    }
                    if Some(task.id) == me {
                        continue;
                    }
                    targets.push(task.id);
                }
            }
        }
        p => {
            let pgid = p.checked_neg().ok_or(SyscallError::InvalidArgument)?;
            let pgid = u32::try_from(pgid).map_err(|_| SyscallError::InvalidArgument)?;
            targets = get_task_ids_in_pgid(pgid);
        }
    }

    if targets.is_empty() {
        return Err(SyscallError::NotFound);
    }
    Ok(targets)
}

/// SYS_GETITIMER (329): Get interval timer value.
///
/// arg1 = which (ITIMER_REAL/VIRTUAL/PROF), arg2 = value_ptr (output)
pub fn sys_getitimer(which: u32, value_ptr: u64) -> Result<u64, SyscallError> {
    use crate::process::timer::{ITimerVal, ITimerWhich};
    use core::mem;

    let which = ITimerWhich::from_u32(which).ok_or(SyscallError::InvalidArgument)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    let current_time_ns = if which == ITimerWhich::Real {
        crate::syscall::time::current_time_ns()
    } else {
        task.run_time_ns.load(core::sync::atomic::Ordering::Relaxed)
    };

    let timer = task.itimers.get(which);
    let value = timer.get(current_time_ns);

    if value_ptr != 0 {
        let user = UserSliceWrite::new(value_ptr, mem::size_of::<ITimerVal>())?;
        let bytes = itimerval_to_bytes(&value);
        if user.copy_from(&bytes) != bytes.len() {
            return Err(SyscallError::Fault);
        }
    }

    Ok(0)
}

/// SYS_SETITIMER (330): Set interval timer value.
///
/// arg1 = which (ITIMER_REAL/VIRTUAL/PROF), arg2 = new_value_ptr, arg3 = old_value_ptr (output)
pub fn sys_setitimer(
    which: u32,
    new_value_ptr: u64,
    old_value_ptr: u64,
) -> Result<u64, SyscallError> {
    use crate::process::timer::{ITimerVal, ITimerWhich};
    use core::mem;

    let which = ITimerWhich::from_u32(which).ok_or(SyscallError::InvalidArgument)?;
    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;

    let current_time_ns = crate::syscall::time::current_time_ns();

    let timer = task.itimers.get(which);

    // Read and validate the new value before writing the old one: an EFAULT
    // or EINVAL must not partially update the timer or its output buffer.
    let new_value = if new_value_ptr != 0 {
        let user = UserSliceRead::new(new_value_ptr, mem::size_of::<ITimerVal>())?;
        let bytes = user.read_to_vec()?;
        if bytes.len() != mem::size_of::<ITimerVal>() {
            return Err(SyscallError::InvalidArgument);
        }
        let new_value = itimerval_from_bytes(&bytes);
        let valid = |sec: i64, usec: i64| sec >= 0 && (0..1_000_000).contains(&usec);
        if !valid(new_value.it_interval.tv_sec, new_value.it_interval.tv_usec)
            || !valid(new_value.it_value.tv_sec, new_value.it_value.tv_usec)
        {
            return Err(SyscallError::InvalidArgument);
        }
        Some(new_value)
    } else {
        None
    };

    if old_value_ptr != 0 {
        let old_bytes = itimerval_to_bytes(&timer.get(current_time_ns));
        let user = UserSliceWrite::new(old_value_ptr, mem::size_of::<ITimerVal>())?;
        if user.copy_from(&old_bytes) != old_bytes.len() {
            return Err(SyscallError::Fault);
        }
    }

    if let Some(new_value) = new_value {
        let base_ns = if which == ITimerWhich::Real {
            current_time_ns
        } else {
            task.run_time_ns.load(core::sync::atomic::Ordering::Relaxed)
        };
        timer.set(&new_value, base_ns);
        if which == ITimerWhich::Real {
            crate::process::timeout::arm_itimer_real(&task);
        }
    }

    Ok(0)
}

/// Convert ITimerVal to bytes
fn itimerval_to_bytes(val: &crate::process::timer::ITimerVal) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    // it_interval
    bytes[0..8].copy_from_slice(&val.it_interval.tv_sec.to_ne_bytes());
    bytes[8..16].copy_from_slice(&val.it_interval.tv_usec.to_ne_bytes());
    // it_value
    bytes[16..24].copy_from_slice(&val.it_value.tv_sec.to_ne_bytes());
    bytes[24..32].copy_from_slice(&val.it_value.tv_usec.to_ne_bytes());
    bytes
}

/// Convert bytes to ITimerVal
fn itimerval_from_bytes(bytes: &[u8]) -> crate::process::timer::ITimerVal {
    use crate::process::timer::{ITimerVal, TimeVal};
    ITimerVal {
        it_interval: TimeVal {
            tv_sec: i64::from_ne_bytes(bytes[0..8].try_into().unwrap()),
            tv_usec: i64::from_ne_bytes(bytes[8..16].try_into().unwrap()),
        },
        it_value: TimeVal {
            tv_sec: i64::from_ne_bytes(bytes[16..24].try_into().unwrap()),
            tv_usec: i64::from_ne_bytes(bytes[24..32].try_into().unwrap()),
        },
    }
}

/// Performs the sys rt sigreturn operation.
pub fn sys_rt_sigreturn(frame: &mut super::SyscallFrame) -> Result<u64, SyscallError> {
    use crate::process::signal::{SignalFrame, SIGNAL_FRAME_MAGIC};

    let task = current_task_clone().ok_or(SyscallError::PermissionDenied)?;
    let user_rsp = frame.iret_rsp;

    let frame_size = core::mem::size_of::<SignalFrame>();
    // x86_64: `ret` from the handler popped the restorer, so back up 8 bytes
    // to the frame start. riscv64: the restorer is in `ra`, sp already points
    // at the frame.
    #[cfg(target_arch = "x86_64")]
    let sig_frame_addr = user_rsp.checked_sub(8).ok_or(SyscallError::Fault)?;
    #[cfg(target_arch = "riscv64")]
    let sig_frame_addr = user_rsp;

    let user = UserSliceRead::new(sig_frame_addr, frame_size)?;
    let bytes = user.read_to_vec()?;
    if bytes.len() != frame_size {
        return Err(SyscallError::Fault);
    }

    // SAFETY: SignalFrame is repr(C) and matches the byte layout
    let sig_frame: SignalFrame =
        unsafe { core::ptr::read_unaligned(bytes.as_ptr() as *const SignalFrame) };

    if sig_frame.magic != SIGNAL_FRAME_MAGIC {
        log::warn!("[sigreturn] bad magic, killing");
        crate::process::kill_task(task.id);
        return Err(SyscallError::Fault);
    }

    // The frame is user-controlled memory. Validate the instruction and stack
    // pointers and strip privileged RFLAGS bits before they reach IRETQ: an
    // arbitrary IOPL would otherwise be installed by the kernel on return to
    // ring 3 (port I/O privilege escalation) and NT/VM/reserved bits can
    // fault in ring 0 during IRET.
    #[cfg(target_arch = "x86_64")]
    {
        if !super::canonical_user_addr(sig_frame.rip)
            || !super::canonical_user_addr(sig_frame.rsp)
        {
            return Err(SyscallError::Fault);
        }
    }

    task.blocked_signals.set_mask(sig_frame.saved_mask);

    #[cfg(target_arch = "x86_64")]
    {
        // User-visible arithmetic/status flags plus IF and AC; force IF=1,
        // clear IOPL/NT/VM/RF and any reserved high bits.
        const USER_RFLAGS_MASK: u64 = 0x1 | 0x4 | 0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x800
            | 0x40_000 | 0x20_0000;
        frame.iret_rip = sig_frame.rip;
        frame.iret_rsp = sig_frame.rsp;
        frame.iret_rflags = (sig_frame.rflags & USER_RFLAGS_MASK) | 0x200;
        frame.rax = sig_frame.rax;
        frame.rcx = sig_frame.rcx;
        frame.rdx = sig_frame.rdx;
        frame.rbx = sig_frame.rbx;
        frame.rbp = sig_frame.rbp;
        frame.rsi = sig_frame.rsi;
        frame.rdi = sig_frame.rdi;
        frame.r8 = sig_frame.r8;
        frame.r9 = sig_frame.r9;
        frame.r10 = sig_frame.r10;
        frame.r11 = sig_frame.r11;
        frame.r12 = sig_frame.r12;
        frame.r13 = sig_frame.r13;
        frame.r14 = sig_frame.r14;
        frame.r15 = sig_frame.r15;
    }

    #[cfg(target_arch = "riscv64")]
    {
        // Restore the complete RISC-V register file into the trap frame that
        // `sret` will resume, then resynchronise the SyscallFrame projection
        // so the trap return path writes the same values back. The user frame
        // also carries sstatus: force U-mode return (SPP=0), interrupts
        // enabled on return (SPIE=1), and clear supervisor-only permission
        // controls (SUM/MXR) so the restored CSR cannot grant ring-0 access.
        let restored = crate::arch::riscv64::trap::with_current_trap_frame(|tf| {
            sig_frame.restore(tf);
            let sstatus = (tf.sstatus as u64)
                & !((1u64 << 8) | (1u64 << 18) | (1u64 << 19));
            tf.sstatus = ((sstatus | (1u64 << 5)) as usize) & !1usize;
            (
                tf.sepc, tf.sp, tf.sstatus, tf.a0, tf.a1, tf.a2, tf.a3, tf.a4, tf.a5,
            )
        });
        match restored {
            Some((sepc, sp, sstatus, a0, a1, a2, a3, a4, a5)) => {
                frame.iret_rip = sepc as u64;
                frame.iret_rsp = sp as u64;
                frame.iret_rflags = (((sstatus >> 5) & 1) << 9) as u64;
                frame.rax = a0 as u64;
                frame.rdi = a0 as u64;
                frame.rsi = a1 as u64;
                frame.rdx = a2 as u64;
                frame.r10 = a3 as u64;
                frame.r8 = a4 as u64;
                frame.r9 = a5 as u64;
            }
            None => return Err(SyscallError::Fault),
        }
    }

    Ok(frame.rax)
}
