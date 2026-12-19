//! S-mode trap handling for the riscv64 port.
//!
//! Two entry points are installed in `stvec` depending on the privilege the
//! CPU will execute in next (see `boot/trap64.S`):
//!
//! - [`riscv_trap_entry`]: ordinary S-mode traps (timer, PLIC, kernel
//!   faults). The frame is pushed on the interrupted kernel stack exactly as
//!   before the Ring 3 work started.
//! - [`riscv_user_trap_entry`]: traps taken from U-mode. The entry switches
//!   to the current task's kernel stack (via `sscratch`, which holds the
//!   `PerCpu` pointer while in S-mode), saves a complete frame (including
//!   `sp`, `sepc`, `sstatus`), dispatches `ecall` to the kernel syscall
//!   dispatcher and returns with `sret`.
//!
//! `stvec` is switched back to the kernel entry at the very start of the
//! U-mode entry and to the U-mode entry just before every `sret` to
//! userspace, so a trap is always handled on the correct stack.
use core::{
    arch::asm,
    sync::atomic::{AtomicU64, Ordering},
};

/// Complete user register frame pushed by both entry stubs.
///
/// Field order matches the `sd` sequence in `boot/trap64.S`:
/// `x1..x31`, then `sstatus`, `sepc`, `scause`, `stval`, then one padding
/// word (used by the U-mode entry to keep the `PerCpu` pointer).
#[repr(C)]
pub(crate) struct TrapFrame {
    pub ra: usize,
    pub sp: usize,
    pub gp: usize,
    pub tp: usize,
    pub t0: usize,
    pub t1: usize,
    pub t2: usize,
    pub s0: usize,
    pub s1: usize,
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
    pub a6: usize,
    pub a7: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
    pub t3: usize,
    pub t4: usize,
    pub t5: usize,
    pub t6: usize,
    pub sstatus: usize,
    pub sepc: usize,
    pub scause: usize,
    pub stval: usize,
    pub padding: usize,
}

pub(crate) const TRAP_FRAME_SIZE: usize = core::mem::size_of::<TrapFrame>();
const _: () = assert!(TRAP_FRAME_SIZE == 288);

impl TrapFrame {
    /// True when the trap was taken from U-mode (sstatus.SPP == 0).
    #[inline]
    fn from_user(&self) -> bool {
        self.sstatus & SSTATUS_SPP == 0
    }

    /// User-visible RFLAGS equivalent: only IF (bit 9) is meaningful, mapped
    /// from sstatus.SPIE (bit 5). The rest of the shared kernel code treats
    /// this value as the x86 RFLAGS field of a syscall frame.
    #[inline]
    fn user_rflags(&self) -> usize {
        ((self.sstatus >> 5) & 1) << 9
    }
}

/// sstatus bits used by the trap code.
const SSTATUS_SIE: usize = 1 << 1;
const SSTATUS_SPIE: usize = 1 << 5;
const SSTATUS_SPP: usize = 1 << 8;

/// scause values.
const SCAUSE_INTERRUPT: usize = 1 << (usize::BITS - 1);
const SCAUSE_SUPERVISOR_TIMER: usize = 5;
const SCAUSE_SUPERVISOR_EXTERNAL: usize = 9;
const SCAUSE_ECALL_FROM_U: usize = 8;

extern "C" {
    /// S-mode trap entry (see `boot/trap64.S`).
    fn riscv_trap_entry();
    /// U-mode trap entry (see `boot/trap64.S`).
    fn riscv_user_trap_entry();
}

/// Install the S-mode trap entry. Called once during boot.
pub fn init() {
    unsafe {
        asm!(
            "csrw stvec, {0}",
            in(reg) riscv_trap_entry as *const () as usize,
            options(nostack)
        );
    }
}

/// Point `stvec` at the U-mode entry. Must be called before every `sret`
/// into userspace (the trap return path does it in assembly).
pub fn prepare_user_entry() {
    unsafe {
        asm!(
            "csrw stvec, {0}",
            in(reg) riscv_user_trap_entry as *const () as usize,
            options(nostack)
        );
    }
}

/// Point `stvec` back at the S-mode entry (used by tests/diagnostics).
pub fn prepare_kernel_entry() {
    unsafe {
        asm!(
            "csrw stvec, {0}",
            in(reg) riscv_trap_entry as *const () as usize,
            options(nostack)
        );
    }
}

// ---------------------------------------------------------------------------
// Current U-mode trap frame
// ---------------------------------------------------------------------------
//
// The shared signal code (`process::signal`, `syscall::signal`) needs the full
// RISC-V register file, which the x86-shaped `SyscallFrame` does not carry.
// The syscall dispatch below publishes the trap frame here for its duration.
//
// This is a single global because the riscv64 port is single-hart today
// (percpu::cpu_count() == 1). The value is saved/restored around the
// dispatch, so it stays correct across blocking syscalls and task switches:
// a suspended dispatch resumes with its own pointer. A future SMP port must
// move this slot into `PerCpu`.
static CURRENT_TRAP_FRAME: AtomicU64 = AtomicU64::new(0);

/// Borrow of the trap frame of the syscall currently being dispatched.
pub(crate) fn with_current_trap_frame<R>(f: impl FnOnce(&mut TrapFrame) -> R) -> Option<R> {
    let ptr = CURRENT_TRAP_FRAME.load(Ordering::Acquire) as *mut TrapFrame;
    if ptr.is_null() {
        None
    } else {
        // SAFETY: the pointer is published only around `syscall::dispatch`
        // on this CPU, where the frame lives on the current kernel stack and
        // is not aliased by any other Rust reference.
        Some(f(unsafe { &mut *ptr }))
    }
}

// ---------------------------------------------------------------------------
// Rust trap handler
// ---------------------------------------------------------------------------

/// Common Rust handler called by both entry stubs with the saved frame.
#[no_mangle]
pub(crate) extern "C" fn riscv_trap_handler(frame: *mut TrapFrame) {
    // SAFETY: both entry stubs pass a pointer to a complete frame on the
    // kernel stack that outlives this call.
    let frame = unsafe { &mut *frame };
    let is_interrupt = frame.scause & SCAUSE_INTERRUPT != 0;
    let code = frame.scause & !SCAUSE_INTERRUPT;
    if is_interrupt && code == SCAUSE_SUPERVISOR_TIMER {
        super::timer::handle_interrupt();
        return;
    }
    if is_interrupt && code == SCAUSE_SUPERVISOR_EXTERNAL {
        super::plic::handle_interrupt();
        return;
    }

    if !is_interrupt && code == SCAUSE_ECALL_FROM_U && frame.from_user() {
        handle_user_syscall(frame);
        return;
    }

    super::serial::_print(format_args!(
        "[strat9] trap{} scause={:#x} sepc={:#x} stval={:#x} sstatus={:#x}\r\n",
        if frame.from_user() { " (U-mode)" } else { "" },
        frame.scause,
        frame.sepc,
        frame.stval,
        frame.sstatus
    ));
    super::cli();
    loop {
        unsafe {
            asm!("wfi", options(nomem, nostack));
        }
    }
}

/// Bridge an `ecall` from U-mode into the architecture-neutral syscall
/// dispatcher.
///
/// The dispatcher consumes the x86-shaped [`crate::syscall::SyscallFrame`]:
/// this function projects the RISC-V register file onto it (psABI: number in
/// `a7`, args in `a0`-`a5`, return in `a0`) and projects the result back.
fn handle_user_syscall(frame: &mut TrapFrame) {
    // `ecall` is a 4-byte instruction (also with the C extension): resume
    // after it. The dispatcher may override sepc (signal handler, execve).
    frame.sepc = frame.sepc.wrapping_add(4);

    let mut sf = syscall_frame_from_trap(frame);
    let previous = CURRENT_TRAP_FRAME.swap(frame as *mut TrapFrame as u64, Ordering::AcqRel);
    let _ = crate::syscall::dispatch(&mut sf);
    CURRENT_TRAP_FRAME.store(previous, Ordering::Release);
    apply_syscall_frame(frame, &sf);
}

/// Project a RISC-V trap frame onto the shared `SyscallFrame`.
fn syscall_frame_from_trap(frame: &TrapFrame) -> crate::syscall::SyscallFrame {
    crate::syscall::SyscallFrame {
        // RISC-V registers not consumed by the dispatcher start at zero.
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        r11: frame.sstatus as u64,
        r10: frame.a3 as u64, // arg 4
        r9: frame.a5 as u64,  // arg 6
        r8: frame.a4 as u64,  // arg 5
        rsi: frame.a1 as u64, // arg 2
        rdi: frame.a0 as u64, // arg 1
        rdx: frame.a2 as u64, // arg 3
        rcx: frame.sepc as u64,
        rax: frame.a7 as u64, // syscall number / return value
        iret_rip: frame.sepc as u64,
        iret_cs: 0,
        iret_rflags: frame.user_rflags() as u64,
        iret_rsp: frame.sp as u64,
        iret_ss: 0,
    }
}

/// Project the (possibly handler-modified) `SyscallFrame` back onto the trap
/// frame that will be resumed by `sret`.
fn apply_syscall_frame(frame: &mut TrapFrame, sf: &crate::syscall::SyscallFrame) {
    frame.a0 = sf.rax as usize;
    frame.a1 = sf.rsi as usize;
    frame.a2 = sf.rdx as usize;
    frame.a3 = sf.r10 as usize;
    frame.a4 = sf.r8 as usize;
    frame.a5 = sf.r9 as usize;

    frame.sepc = sf.iret_rip as usize;
    frame.sp = sf.iret_rsp as usize;

    // Return to U-mode: SPP = 0, and sstatus.SPIE mirrors the IF bit of the
    // (possibly rewritten) user RFLAGS. SIE is always 0 in S-mode.
    let spie = ((sf.iret_rflags >> 9) & 1) as usize;
    frame.sstatus = (frame.sstatus & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SPIE)) | (spie << 5);
}
