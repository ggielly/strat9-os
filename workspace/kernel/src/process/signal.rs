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

//! Signal handling for Strat9-OS.
//!
//! Provides basic signal infrastructure for POSIX compatibility.
//! Implements signal delivery, masking, and handling.

use core::sync::atomic::{AtomicU64, Ordering};

/// Signal numbers (POSIX-compatible).
///
/// Standard POSIX signal numbers for compatibility with userspace libc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Signal {
    /// Hangup detected on controlling terminal
    SIGHUP = 1,
    /// Interrupt from keyboard (Ctrl+C)
    SIGINT = 2,
    /// Quit from keyboard (Ctrl+\)
    SIGQUIT = 3,
    /// Illegal instruction
    SIGILL = 4,
    /// Trace/breakpoint trap
    SIGTRAP = 5,
    /// Abort signal
    SIGABRT = 6,
    /// Bus error (bad memory access)
    SIGBUS = 7,
    /// Floating-point exception
    SIGFPE = 8,
    /// Kill signal (cannot be caught or ignored)
    SIGKILL = 9,
    /// User-defined signal 1
    SIGUSR1 = 10,
    /// Segmentation fault
    SIGSEGV = 11,
    /// User-defined signal 2
    SIGUSR2 = 12,
    /// Broken pipe
    SIGPIPE = 13,
    /// Timer signal
    SIGALRM = 14,
    /// Termination signal
    SIGTERM = 15,
    /// Child stopped or terminated
    SIGCHLD = 17,
    /// Continue if stopped
    SIGCONT = 18,
    /// Stop process (cannot be caught or ignored)
    SIGSTOP = 19,
    /// Stop typed at terminal
    SIGTSTP = 20,
    /// Background read attempt
    SIGTTIN = 21,
    /// Background write attempt
    SIGTTOU = 22,
    /// Urgent data on socket
    SIGURG = 23,
    /// CPU time limit exceeded
    SIGXCPU = 24,
    /// File size limit exceeded
    SIGXFSZ = 25,
    /// Virtual timer expired
    SIGVTALRM = 26,
    /// Profiling timer expired
    SIGPROF = 27,
    /// Window size changed
    SIGWINCH = 28,
    /// I/O possible on socket
    SIGIO = 29,
    /// Power failure
    SIGPWR = 30,
    /// Bad system call
    SIGSYS = 31,
}

impl Signal {
    /// Convert a signal number to a Signal enum.
    pub fn from_u32(num: u32) -> Option<Self> {
        match num {
            1 => Some(Signal::SIGHUP),
            2 => Some(Signal::SIGINT),
            3 => Some(Signal::SIGQUIT),
            4 => Some(Signal::SIGILL),
            5 => Some(Signal::SIGTRAP),
            6 => Some(Signal::SIGABRT),
            7 => Some(Signal::SIGBUS),
            8 => Some(Signal::SIGFPE),
            9 => Some(Signal::SIGKILL),
            10 => Some(Signal::SIGUSR1),
            11 => Some(Signal::SIGSEGV),
            12 => Some(Signal::SIGUSR2),
            13 => Some(Signal::SIGPIPE),
            14 => Some(Signal::SIGALRM),
            15 => Some(Signal::SIGTERM),
            17 => Some(Signal::SIGCHLD),
            18 => Some(Signal::SIGCONT),
            19 => Some(Signal::SIGSTOP),
            20 => Some(Signal::SIGTSTP),
            21 => Some(Signal::SIGTTIN),
            22 => Some(Signal::SIGTTOU),
            23 => Some(Signal::SIGURG),
            24 => Some(Signal::SIGXCPU),
            25 => Some(Signal::SIGXFSZ),
            26 => Some(Signal::SIGVTALRM),
            27 => Some(Signal::SIGPROF),
            28 => Some(Signal::SIGWINCH),
            29 => Some(Signal::SIGIO),
            30 => Some(Signal::SIGPWR),
            31 => Some(Signal::SIGSYS),
            _ => None,
        }
    }

    /// Convert Signal to its numeric value.
    pub fn as_u32(self) -> u32 {
        self as u32
    }

    /// Check if this signal cannot be caught or blocked.
    pub fn is_uncatchable(self) -> bool {
        matches!(self, Signal::SIGKILL | Signal::SIGSTOP)
    }

    /// Get the bit position for this signal in a signal mask.
    pub fn bit(self) -> u64 {
        1u64 << (self.as_u32() - 1)
    }
}

/// Signal mask constants
pub const SIGNAL_MASK_SIZE: usize = 8; // u64 = 64 bits, enough for signals 1-64
pub const SIGNAL_MAX: u32 = 64;

/// How to modify the signal mask
pub const SIG_BLOCK: i32 = 0;
pub const SIG_UNBLOCK: i32 = 1;
pub const SIG_SETMASK: i32 = 2;

/// A set of signals represented as a bitmask.
///
/// Uses atomic operations for lock-free signal delivery.
#[derive(Debug)]
pub struct SignalSet {
    mask: AtomicU64,
}

impl Clone for SignalSet {
    /// Performs the clone operation.
    fn clone(&self) -> Self {
        Self::from_mask(self.get_mask())
    }
}

impl SignalSet {
    /// Create an empty signal set.
    pub const fn new() -> Self {
        Self {
            mask: AtomicU64::new(0),
        }
    }

    /// Create a signal set from a raw mask value.
    pub const fn from_mask(mask: u64) -> Self {
        Self {
            mask: AtomicU64::new(mask),
        }
    }

    /// Add a signal to the set.
    pub fn add(&self, signal: Signal) {
        let bit = signal.bit();
        self.mask.fetch_or(bit, Ordering::Release);
    }

    /// Remove a signal from the set.
    pub fn remove(&self, signal: Signal) {
        let bit = !signal.bit();
        self.mask.fetch_and(bit, Ordering::AcqRel);
    }

    /// Check if a signal is in the set.
    pub fn contains(&self, signal: Signal) -> bool {
        let bit = signal.bit();
        (self.mask.load(Ordering::Acquire) & bit) != 0
    }

    /// Check if the set is empty.
    pub fn is_empty(&self) -> bool {
        self.mask.load(Ordering::Acquire) == 0
    }

    /// Get the raw mask value.
    pub fn get_mask(&self) -> u64 {
        self.mask.load(Ordering::Acquire)
    }

    /// Set the raw mask value.
    pub fn set_mask(&self, mask: u64) {
        self.mask.store(mask, Ordering::Release);
    }

    /// Clear all signals.
    pub fn clear(&self) {
        self.mask.store(0, Ordering::Release);
    }

    /// Get the next pending signal (lowest numbered).
    pub fn next_pending(&self) -> Option<Signal> {
        let pending = self.mask.load(Ordering::Acquire);
        if pending == 0 {
            return None;
        }
        let signal_num = pending.trailing_zeros() + 1;
        Signal::from_u32(signal_num)
    }

    /// Pending signals that are deliverable: not blocked, plus SIGKILL and
    /// SIGSTOP which POSIX never allows to be blocked.
    #[inline]
    fn deliverable_mask(pending: u64, blocked_mask: u64) -> u64 {
        let uncatchable = Signal::SIGKILL.bit() | Signal::SIGSTOP.bit();
        pending & (!blocked_mask | uncatchable)
    }

    /// Get signals that are in self but not in blocked.
    pub fn unblocked(&self, blocked: &SignalSet) -> u64 {
        let pending = self.mask.load(Ordering::Acquire);
        let blocked_mask = blocked.mask.load(Ordering::Acquire);
        Self::deliverable_mask(pending, blocked_mask)
    }

    /// Atomically consume one pending unblocked signal (CAS loop).
    pub fn consume_one_unblocked(&self, blocked: &SignalSet) -> Option<Signal> {
        loop {
            let pending = self.mask.load(Ordering::Acquire);
            let blocked_mask = blocked.mask.load(Ordering::Acquire);
            let unblocked = Self::deliverable_mask(pending, blocked_mask);
            if unblocked == 0 {
                return None;
            }
            let lowest_bit = unblocked & unblocked.wrapping_neg();
            let new_pending = pending & !lowest_bit;
            match self.mask.compare_exchange_weak(
                pending,
                new_pending,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let signal_num = lowest_bit.trailing_zeros() + 1;
                    return Signal::from_u32(signal_num);
                }
                Err(_) => continue,
            }
        }
    }

    /// Peek the next pending unblocked signal without consuming it.
    pub fn peek_one_unblocked(&self, blocked: &SignalSet) -> Option<Signal> {
        let pending = self.mask.load(Ordering::Acquire);
        let blocked_mask = blocked.mask.load(Ordering::Acquire);
        let unblocked = Self::deliverable_mask(pending, blocked_mask);
        if unblocked == 0 {
            return None;
        }
        let signal_num = unblocked.trailing_zeros() + 1;
        Signal::from_u32(signal_num)
    }

    /// Try to consume a specific pending signal.
    pub fn try_consume(&self, signal: Signal) -> bool {
        let bit = signal.bit();
        loop {
            let pending = self.mask.load(Ordering::Acquire);
            if (pending & bit) == 0 {
                return false;
            }
            let new_pending = pending & !bit;
            match self.mask.compare_exchange_weak(
                pending,
                new_pending,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(_) => continue,
            }
        }
    }
}

/// Signal action flags
pub const SA_NOCLDSTOP: u32 = 1 << 0;
pub const SA_NOCLDWAIT: u32 = 1 << 1;
pub const SA_SIGINFO: u32 = 1 << 2;
pub const SA_RESTORER: u32 = 1 << 3;
pub const SA_ONSTACK: u32 = 1 << 4;
pub const SA_RESTART: u32 = 1 << 5;
pub const SA_NODEFER: u32 = 1 << 6;
pub const SA_RESETHAND: u32 = 1 << 7;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct SigActionData {
    pub handler: u64,
    pub flags: u64,
    pub restorer: u64,
    pub mask: u64,
}

impl SigActionData {
    /// Builds a default instance.
    pub const fn default() -> Self {
        Self {
            handler: SIG_DFL,
            flags: 0,
            restorer: 0,
            mask: 0,
        }
    }

    /// Returns whether default.
    pub fn is_default(&self) -> bool {
        self.handler == SIG_DFL
    }
    /// Returns whether ignore.
    pub fn is_ignore(&self) -> bool {
        self.handler == SIG_IGN
    }
    /// Returns whether user handler.
    pub fn is_user_handler(&self) -> bool {
        self.handler > 1
    }
}

impl Default for SigActionData {
    /// Builds a default instance.
    fn default() -> Self {
        Self::default()
    }
}

/// Kernel-generated siginfo payload associated with a pending signal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SignalInfo {
    pub code: i32,
    pub syscall_nr: i32,
    pub arch: u32,
    pub call_addr: u64,
    pub pid: i32,
    pub uid: u32,
}

impl SignalInfo {
    /// Build a `SIGSYS` siginfo for `SECCOMP_RET_TRAP` (`si_code=SYS_SECCOMP`).
    pub fn seccomp_sigsys(syscall_nr: i32, call_addr: u64) -> Self {
        Self {
            code: 1, // SYS_SECCOMP
            syscall_nr,
            arch: strat9_abi::linux::AUDIT_ARCH_X86_64,
            call_addr,
            pid: 0,
            uid: 0,
        }
    }

    /// Serialize a Linux x86_64 `siginfo_t` (128 bytes).
    pub fn to_siginfo_bytes(&self, signo: u32) -> [u8; 128] {
        let mut out = [0u8; 128];
        out[0..4].copy_from_slice(&(signo as i32).to_le_bytes());
        out[4..8].copy_from_slice(&0i32.to_le_bytes());
        out[8..12].copy_from_slice(&self.code.to_le_bytes());
        if self.code == 1 {
            out[16..24].copy_from_slice(&self.call_addr.to_le_bytes());
            out[24..28].copy_from_slice(&self.syscall_nr.to_le_bytes());
            out[28..32].copy_from_slice(&self.arch.to_le_bytes());
        } else {
            out[16..20].copy_from_slice(&self.pid.to_le_bytes());
            out[20..24].copy_from_slice(&self.uid.to_le_bytes());
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultAction {
    Term,
    Core,
    Stop,
    Cont,
    Ign,
}

impl Signal {
    /// Performs the default action operation.
    pub fn default_action(self) -> DefaultAction {
        match self {
            Signal::SIGHUP
            | Signal::SIGINT
            | Signal::SIGPIPE
            | Signal::SIGALRM
            | Signal::SIGTERM
            | Signal::SIGUSR1
            | Signal::SIGUSR2
            | Signal::SIGPROF
            | Signal::SIGVTALRM
            | Signal::SIGIO
            | Signal::SIGPWR
            | Signal::SIGSYS => DefaultAction::Term,

            Signal::SIGQUIT
            | Signal::SIGILL
            | Signal::SIGABRT
            | Signal::SIGFPE
            | Signal::SIGSEGV
            | Signal::SIGBUS
            | Signal::SIGTRAP
            | Signal::SIGXCPU
            | Signal::SIGXFSZ => DefaultAction::Core,

            Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU => {
                DefaultAction::Stop
            }

            Signal::SIGCONT => DefaultAction::Cont,

            Signal::SIGCHLD | Signal::SIGURG | Signal::SIGWINCH => DefaultAction::Ign,

            Signal::SIGKILL => DefaultAction::Term,
        }
    }
}

pub const SIGNAL_FRAME_MAGIC: u64 = 0x5354_5239_5349_4700;

/// Register context saved on the user stack when a signal handler runs.
///
/// The layout follows the architecture's return frame: on x86_64 the iret
/// frame plus the general purpose registers; on riscv64 all 31 GPRs plus
/// `sepc`/`sstatus`, restored by `SYS_RT_SIGRETURN`.
#[cfg(target_arch = "x86_64")]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct SignalFrame {
    pub restorer: u64,
    pub signo: u64,
    pub saved_mask: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub magic: u64,
}

/// RISC-V register context saved on the user stack.
///
/// `regs[i - 1]` holds `x{i}` (x0 is hardwired zero); `sepc`/`sstatus` and
/// the interrupted `sp` complete the resumable context.
#[cfg(target_arch = "riscv64")]
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct SignalFrame {
    pub restorer: u64,
    pub signo: u64,
    pub saved_mask: u64,
    pub sepc: u64,
    pub sstatus: u64,
    pub sp: u64,
    /// x1..x31, indexed by register number minus one.
    pub regs: [u64; 31],
    pub magic: u64,
}

#[cfg(target_arch = "riscv64")]
impl SignalFrame {
    /// Snapshot the U-mode register file of `tf`.
    pub fn capture(tf: &crate::arch::riscv64::trap::TrapFrame) -> Self {
        let mut regs = [0u64; 31];
        let gprs = [
            tf.ra, tf.sp, tf.gp, tf.tp, tf.t0, tf.t1, tf.t2, tf.s0, tf.s1, tf.a0, tf.a1, tf.a2,
            tf.a3, tf.a4, tf.a5, tf.a6, tf.a7, tf.s2, tf.s3, tf.s4, tf.s5, tf.s6, tf.s7, tf.s8,
            tf.s9, tf.s10, tf.s11, tf.t3, tf.t4, tf.t5, tf.t6,
        ];
        for (slot, value) in regs.iter_mut().zip(gprs) {
            *slot = value as u64;
        }
        Self {
            restorer: 0,
            signo: 0,
            saved_mask: 0,
            sepc: tf.sepc as u64,
            sstatus: tf.sstatus as u64,
            sp: tf.sp as u64,
            regs,
            magic: SIGNAL_FRAME_MAGIC,
        }
    }

    /// Restore the register file saved by [`SignalFrame::capture`].
    pub fn restore(&self, tf: &mut crate::arch::riscv64::trap::TrapFrame) {
        let r = |i: usize| self.regs[i - 1] as usize;
        tf.ra = r(1);
        tf.sp = r(2);
        tf.gp = r(3);
        tf.tp = r(4);
        tf.t0 = r(5);
        tf.t1 = r(6);
        tf.t2 = r(7);
        tf.s0 = r(8);
        tf.s1 = r(9);
        tf.a0 = r(10);
        tf.a1 = r(11);
        tf.a2 = r(12);
        tf.a3 = r(13);
        tf.a4 = r(14);
        tf.a5 = r(15);
        tf.a6 = r(16);
        tf.a7 = r(17);
        tf.s2 = r(18);
        tf.s3 = r(19);
        tf.s4 = r(20);
        tf.s5 = r(21);
        tf.s6 = r(22);
        tf.s7 = r(23);
        tf.s8 = r(24);
        tf.s9 = r(25);
        tf.s10 = r(26);
        tf.s11 = r(27);
        tf.t3 = r(28);
        tf.t4 = r(29);
        tf.t5 = r(30);
        tf.t6 = r(31);
        // `sp` in the register file is authoritative for the resumed context.
        tf.sp = self.sp as usize;
        tf.sepc = self.sepc as usize;
        tf.sstatus = self.sstatus as usize;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignalDeliveryMode {
    Normal,
    InterruptReturn,
}

/// Count of signals deferred on the interrupt-return path because their
/// default action (Term/Core/Stop) or missing restorer requires a task-switch
/// or kill, which is not safe from timer-IRQ context.  Exposed for diagnostics.
pub static SIGNAL_IRQ_DEFERRED_COUNT: AtomicU64 = AtomicU64::new(0);

/// Handle a signal frame that cannot be placed on the user stack without
/// unsigned underflow. In interrupt-return context, leave the signal pending
/// and defer to the normal return path; otherwise kill the task.
fn deliver_signal_stack_fault(
    task: &crate::process::Task,
    signal: Signal,
    mode: SignalDeliveryMode,
) -> bool {
    if mode == SignalDeliveryMode::InterruptReturn {
        task.irq_signal_delivery_blocked
            .store(true, Ordering::Release);
        task.pending_signals.add(signal);
        false
    } else {
        log::warn!(
            "[signal] cannot build signal frame for pid {} on SIG{}: killing",
            task.pid,
            signal.as_u32()
        );
        crate::process::kill_task(task.id);
        true
    }
}

fn deliver_pending_signal_inner(
    frame: &mut crate::syscall::SyscallFrame,
    mode: SignalDeliveryMode,
) -> bool {
    let task = match crate::process::current_task_clone() {
        Some(t) => t,
        None => return false,
    };

    if task.is_kernel() {
        return false;
    }

    if mode == SignalDeliveryMode::InterruptReturn
        && task.irq_signal_delivery_blocked.load(Ordering::Acquire)
    {
        return false;
    }

    if mode == SignalDeliveryMode::Normal {
        task.irq_signal_delivery_blocked
            .store(false, Ordering::Release);
    }

    // A task runs on exactly one CPU at a time, so there is no concurrent
    // signal-consumption path executing on behalf of the same task. Signal
    // senders may still add new bits concurrently, so try_consume remains the
    // authority for actually claiming the signal selected by the peek.
    // Consume ignored/default-ignored/stopped signals in a loop so a
    // catchable signal queued behind them (e.g. SIGSYS after SIGCHLD) is
    // delivered on this return-to-user instead of being deferred forever by
    // callers that only invoke delivery once per syscall.
    let (signal, action) = loop {
        let signal = match task
            .pending_signals
            .peek_one_unblocked(&task.blocked_signals)
        {
            Some(s) => s,
            None => return false,
        };

        let action = unsafe {
            let actions = &*task.process.signal_actions.get();
            actions[signal.as_u32() as usize]
        };

        if action.is_ignore() {
            if !task.pending_signals.try_consume(signal) {
                return false;
            }
            continue;
        }

        if action.is_default() {
            match signal.default_action() {
                DefaultAction::Ign | DefaultAction::Cont => {
                    if !task.pending_signals.try_consume(signal) {
                        return false;
                    }
                    continue;
                }
                DefaultAction::Stop => {
                    if mode == SignalDeliveryMode::InterruptReturn {
                        // Stop requires task suspension : not safe from IRQ context.
                        // Leave the signal pending; the syscall-return path will deliver it.
                        task.irq_signal_delivery_blocked
                            .store(true, Ordering::Release);
                        SIGNAL_IRQ_DEFERRED_COUNT.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    if !task.pending_signals.try_consume(signal) {
                        return false;
                    }
                    continue;
                }
                DefaultAction::Term | DefaultAction::Core => {
                    if mode == SignalDeliveryMode::InterruptReturn {
                        // kill_task requires a scheduler operation : not safe from IRQ context.
                        // Leave the signal pending; the syscall-return path will deliver it.
                        task.irq_signal_delivery_blocked
                            .store(true, Ordering::Release);
                        SIGNAL_IRQ_DEFERRED_COUNT.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    if !task.pending_signals.try_consume(signal) {
                        return false;
                    }
                    log::info!(
                        "[signal] killing pid {} on SIG{}",
                        task.pid,
                        signal.as_u32()
                    );
                    // Default term/core is a normal task exit: go through the full
                    // exit path so fds, IPC ports, namespace bindings and deferred
                    // silo cleanup are released before the dead task is switched out.
                    crate::process::scheduler::exit_current_task(128 + signal.as_u32() as i32);
                }
            }
        }
        break (signal, action);
    };

    let handler = action.handler;
    let restorer = action.restorer;
    let sig_mask = action.mask;
    let flags = action.flags;

    if restorer == 0 {
        if mode == SignalDeliveryMode::InterruptReturn {
            // Cannot safely kill from IRQ context; leave signal pending.
            task.irq_signal_delivery_blocked
                .store(true, Ordering::Release);
            SIGNAL_IRQ_DEFERRED_COUNT.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        if !task.pending_signals.try_consume(signal) {
            return false;
        }
        log::warn!("[signal] no restorer for SIG{}, killing", signal.as_u32());
        crate::process::kill_task(task.id);
        return true;
    }

    if !task.pending_signals.try_consume(signal) {
        return false;
    }

    let user_rsp = frame.iret_rsp;
    let siginfo_mode = flags & (SA_SIGINFO as u64) != 0;
    let frame_size = core::mem::size_of::<SignalFrame>() as u64;
    let extra_size = if siginfo_mode { 1104u64 } else { 0u64 };
    let Some(reserved) = frame_size.checked_add(extra_size) else {
        return deliver_signal_stack_fault(task.as_ref(), signal, mode);
    };
    let signal_idx = signal.as_u32() as usize;
    let pending_info = if siginfo_mode {
        task.pending_siginfo.lock()[signal_idx]
    } else {
        None
    };

    #[cfg(target_arch = "x86_64")]
    let (new_rsp, siginfo_addr, ucontext_addr, sig_frame) = {
        let Some(aligned) = user_rsp.checked_sub(reserved).map(|v| v & !0xF) else {
            return deliver_signal_stack_fault(task.as_ref(), signal, mode);
        };
        let Some(new_rsp) = aligned.checked_sub(8) else {
            return deliver_signal_stack_fault(task.as_ref(), signal, mode);
        };
        let siginfo_addr = if siginfo_mode {
            new_rsp.checked_add(frame_size).unwrap_or(0)
        } else {
            0
        };
        let ucontext_addr = if siginfo_mode {
            siginfo_addr
                .checked_add(128)
                .map(|v| (v.saturating_add(15)) & !0xF)
                .unwrap_or(0)
        } else {
            0
        };
        let sig_frame = SignalFrame {
            restorer,
            signo: signal.as_u32() as u64,
            saved_mask: task.blocked_signals.get_mask(),
            rip: frame.iret_rip,
            rsp: frame.iret_rsp,
            rflags: frame.iret_rflags,
            rax: frame.rax,
            rcx: frame.rcx,
            rdx: frame.rdx,
            rbx: frame.rbx,
            rbp: frame.rbp,
            rsi: frame.rsi,
            rdi: frame.rdi,
            r8: frame.r8,
            r9: frame.r9,
            r10: frame.r10,
            r11: frame.r11,
            r12: frame.r12,
            r13: frame.r13,
            r14: frame.r14,
            r15: frame.r15,
            magic: SIGNAL_FRAME_MAGIC,
        };
        (new_rsp, siginfo_addr, ucontext_addr, sig_frame)
    };

    #[cfg(target_arch = "riscv64")]
    let (new_rsp, siginfo_addr, ucontext_addr, sig_frame) = {
        // The handler runs with sp pointing at the frame itself; the restorer
        // is reached through `ra` (a `ret`), so -- unlike x86_64 -- there is
        // no return address to skip over when recovering the frame.
        let Some(new_rsp) = user_rsp.checked_sub(reserved).map(|v| v & !0xF) else {
            return deliver_signal_stack_fault(task.as_ref(), signal, mode);
        };
        let siginfo_addr = if siginfo_mode {
            new_rsp.checked_add(frame_size).unwrap_or(0)
        } else {
            0
        };
        let ucontext_addr = if siginfo_mode {
            siginfo_addr
                .checked_add(128)
                .map(|v| (v.saturating_add(15)) & !0xF)
                .unwrap_or(0)
        } else {
            0
        };
        let mut sig_frame = match crate::arch::riscv64::trap::with_current_trap_frame(|tf| {
            SignalFrame::capture(tf)
        }) {
            Some(f) => f,
            None => {
                // No U-mode trap frame is published: cannot save the
                // register file, so leave the signal pending.
                task.irq_signal_delivery_blocked
                    .store(true, Ordering::Release);
                task.pending_signals.add(signal);
                return false;
            }
        };
        sig_frame.restorer = restorer;
        sig_frame.signo = signal.as_u32() as u64;
        sig_frame.saved_mask = task.blocked_signals.get_mask();
        (new_rsp, siginfo_addr, ucontext_addr, sig_frame)
    };

    let bytes: &[u8] = unsafe {
        core::slice::from_raw_parts(
            &sig_frame as *const SignalFrame as *const u8,
            core::mem::size_of::<SignalFrame>(),
        )
    };

    let write_ok = match crate::memory::UserSliceWrite::new(new_rsp, bytes.len()) {
        Ok(slice) => slice.copy_from(bytes) == bytes.len(),
        Err(_) => false,
    };
    let mut write_ok = write_ok;
    if write_ok && siginfo_mode {
        let info = pending_info.unwrap_or_default();
        let sig_info = info.to_siginfo_bytes(signal.as_u32());
        write_ok = match crate::memory::UserSliceWrite::new(siginfo_addr, sig_info.len()) {
            Ok(slice) => slice.copy_from(&sig_info) == sig_info.len(),
            Err(_) => false,
        };
        if write_ok {
            let zeros = [0u8; 256];
            let mut off = 0u64;
            while off < 968 {
                let n = core::cmp::min(zeros.len(), (968 - off) as usize);
                match crate::memory::UserSliceWrite::new(ucontext_addr.saturating_add(off), n) {
                    Ok(slice) if slice.copy_from(&zeros[..n]) == n => {}
                    _ => {
                        write_ok = false;
                        break;
                    }
                }
                off += n as u64;
            }
        }
    }
    if !write_ok {
        if mode == SignalDeliveryMode::InterruptReturn {
            task.irq_signal_delivery_blocked
                .store(true, Ordering::Release);
            task.pending_signals.add(signal);
            return false;
        }
        log::warn!("[signal] fault writing signal frame, killing");
        crate::process::kill_task(task.id);
        return true;
    }
    if siginfo_mode {
        task.pending_siginfo.lock()[signal_idx] = None;
    }

    // Block signals specified in sa_mask, plus the signal itself (unless SA_NODEFER)
    let mut new_mask = task.blocked_signals.get_mask() | sig_mask;
    if flags & (SA_NODEFER as u64) == 0 {
        new_mask |= signal.bit();
    }
    task.blocked_signals.set_mask(new_mask);

    // SA_RESETHAND: reset handler to SIG_DFL after delivery
    if flags & (SA_RESETHAND as u64) != 0 {
        unsafe {
            let actions = &mut *task.process.signal_actions.get();
            actions[signal.as_u32() as usize] = SigActionData::default();
        }
    }

    frame.iret_rip = handler;
    frame.iret_rsp = new_rsp;
    frame.rdi = signal.as_u32() as u64;
    frame.rsi = siginfo_addr;
    frame.rdx = ucontext_addr;
    #[cfg(target_arch = "riscv64")]
    {
        // RISC-V returns from the handler through `ra`, not the stack:
        // place the restorer there so `SYS_RT_SIGRETURN` runs after the
        // handler's final `ret`.
        //
        // The handler's first argument is `a0`, which is also the syscall
        // return register (the syscall number lives in `a7`). The return
        // value of the interrupted syscall is discarded when a handler
        // runs, so publish `signo` through `rax`: the trap return path
        // copies it into `a0`.
        frame.rax = signal.as_u32() as u64;
        let _ = crate::arch::riscv64::trap::with_current_trap_frame(|tf| {
            tf.ra = restorer as usize;
        });
    }

    true
}

/// Performs the deliver pending signal operation.
pub fn deliver_pending_signal(frame: &mut crate::syscall::SyscallFrame) -> bool {
    deliver_pending_signal_inner(frame, SignalDeliveryMode::Normal)
}

/// Deliver a pending signal on the IRQ-return path to Ring 3.
///
/// Only one signal is delivered per call (the lowest-numbered unblocked one).
/// Signals whose default action is Term, Core, or Stop, and signals without a
/// restorer, are **deferred** : they remain pending and are delivered on the
/// next syscall-return path, which is safe to kill or suspend the task.
/// The deferral count is tracked in [`SIGNAL_IRQ_DEFERRED_COUNT`].
///
/// This mirrors Linux's `do_notify_resume()` called from `ret_from_intr`.
pub fn deliver_pending_signal_on_interrupt_return(
    frame: &mut crate::syscall::SyscallFrame,
) -> bool {
    deliver_pending_signal_inner(frame, SignalDeliveryMode::InterruptReturn)
}

/// Signal alternate stack
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct SigStack {
    /// Stack base address
    pub ss_sp: u64,
    /// Stack flags
    pub ss_flags: i32,
    /// Stack size
    pub ss_size: usize,
}

/// Send a signal to a task.
///
/// # Arguments
///
/// - `target`: Task ID to send the signal to
/// - `signal`: Signal to send
///
/// # Returns
///
/// - `Ok(())` if the signal was delivered
/// - `Err(InvalidArgument)` if the task doesn't exist or signal is invalid
pub fn send_signal(
    target: crate::process::TaskId,
    signal: Signal,
) -> Result<(), crate::syscall::error::SyscallError> {
    enqueue_signal(target, signal, None)
}

/// Send a signal with an associated kernel siginfo payload (`SA_SIGINFO`).
pub fn send_signal_with_info(
    target: crate::process::TaskId,
    signal: Signal,
    info: SignalInfo,
) -> Result<(), crate::syscall::error::SyscallError> {
    enqueue_signal(target, signal, Some(info))
}

fn enqueue_signal(
    target: crate::process::TaskId,
    signal: Signal,
    info: Option<SignalInfo>,
) -> Result<(), crate::syscall::error::SyscallError> {
    use crate::{process::get_task_by_id, syscall::error::SyscallError};

    // SIGKILL and SIGSTOP cannot be ignored
    if signal.is_uncatchable() {
        // Still deliver them
    }

    let task = get_task_by_id(target).ok_or(SyscallError::InvalidArgument)?;
    {
        let mut table = task.pending_siginfo.lock();
        let idx = signal.as_u32() as usize;
        if idx < table.len() {
            table[idx] = info;
        }
    }

    // Add signal to the task's pending set.
    // We have a reference to the task, so it's safe to access its fields.
    let pending = &task.pending_signals;
    pending.add(signal);

    // Fast-path hint: if the signal targets the task currently running on
    // this CPU, set the tagged per-CPU `signal_pending` hint so the syscall
    // dispatcher can cheaply detect it via `gs:[...]` without taking the
    // scheduler lock. For a task living on another (online) CPU, tag that
    // CPU's hint and send a reschedule IPI so it is not delayed until its
    // next syscall. A spurious IPI is harmless (the handler is idempotent);
    // `last_cpu` may be stale, so treat any unexpected value as "no target"
    // rather than panicking.
    let target_id = target.as_u64();
    if crate::process::current_task_id() == Some(target) {
        crate::arch::percpu::set_signal_pending_current_for_task(target_id);
    } else {
        let last = task.last_cpu.load(core::sync::atomic::Ordering::Relaxed);
        let current_cpu = crate::arch::percpu::current_cpu_index();
        if last != usize::MAX && last != current_cpu && crate::arch::percpu::is_online(last) {
            // The target may be running or runnable on that other CPU. Arm
            // its hint without clobbering one already armed for another task;
            // the scheduler re-arms the target whenever it is picked.
            crate::arch::percpu::arm_signal_pending_for_cpu(last, target_id);
            if crate::arch::apic::is_initialized() {
                if let Some(apic_id) = crate::arch::percpu::apic_id_by_cpu_index(last) {
                    crate::arch::apic::send_resched_ipi(apic_id);
                }
            }
        }
        // Same-CPU (non-current) and never-scheduled targets are armed by
        // the scheduler when picked; see arm_signal_hint_for_scheduled.
    }

    // Wake the task unconditionally when the signal is deliverable. State
    // may transition from Running to Blocked concurrently; wake_task is
    // idempotent and sets wake_pending when the target is not in
    // BLOCKED_TASKS yet, closing the lost-wakeup race with blocking syscalls.
    if signal.is_uncatchable() || !task.blocked_signals.contains(signal) {
        crate::process::wake_task(target);
    }

    Ok(())
}

/// Check if the current task has any pending signal that would actually be
/// delivered.
///
/// Used by blocking syscalls to determine if they should return EINTR.
/// Signals with an ignore disposition (SIG_IGN or a default-ignore signal such
/// as SIGCHLD) are excluded: they are consumed by the delivery path on return
/// to userspace and must not spuriously interrupt waits.
pub fn has_pending_signals() -> bool {
    use crate::process::current_task_clone;

    if let Some(task) = current_task_clone() {
        let pending = task.pending_signals.unblocked(&task.blocked_signals);
        if pending == 0 {
            return false;
        }
        // SAFETY: signal_actions is per-process and only mutated under the
        // process lock; reading it here mirrors the delivery path below.
        let actions = unsafe { &*task.process.signal_actions.get() };
        for bit in 1..64u32 {
            if pending & (1u64 << bit) == 0 {
                continue;
            }
            let Some(signal) = Signal::from_u32(bit) else {
                continue;
            };
            let action = actions[bit as usize];
            if action.is_ignore() {
                continue;
            }
            if action.is_default()
                && matches!(
                    signal.default_action(),
                    DefaultAction::Ign | DefaultAction::Cont
                )
            {
                continue;
            }
            return true;
        }
        false
    } else {
        false
    }
}

/// Consume the next pending signal.
///
/// Atomically removes the signal from the pending set and returns it.
pub fn consume_next_signal() -> Option<Signal> {
    use crate::process::current_task_clone;

    if let Some(task) = current_task_clone() {
        task.pending_signals
            .consume_one_unblocked(&task.blocked_signals)
    } else {
        None
    }
}
