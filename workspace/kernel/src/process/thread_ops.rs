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

//! Thread lifecycle operations shared by the syscall layer and `/thread` VFS scheme.
//!
//! Extracted from `syscall/process.rs` so that both `SYS_THREAD_CREATE/JOIN/EXIT`
//! and the Plan 9 style `/thread/*` scheme forward to the exact same internal
//! implementation (no duplicated WaitQueue, no duplicated validation).
//!
//! Also owns the **kernel-owned user stack** bookkeeping: threads created via
//! `/thread/create` get their user stack allocated and mapped by the kernel,
//! which reclaims it deterministically when the thread dies. Threads created
//! through raw `SYS_THREAD_CREATE` keep providing their own stack and leave
//! the field untouched.

use super::{
    block_current_task, current_task_clone, current_task_id, current_tid, get_child_task_id_by_tid,
    get_task_id_by_tid, kill_task,
    task::{CpuContext, ExtendedState, KernelStack, SyncUnsafeCell, Task},
    try_wait_child, WaitChildResult,
};
use crate::{
    memory::address_space::{VmaFlags, VmaPageSize, VmaType},
    syscall::{error::SyscallError, SyscallFrame},
};
use alloc::{boxed::Box, sync::Arc};
use core::{
    mem::offset_of,
    sync::atomic::{AtomicU64, Ordering},
};

// ============================================================================
// Kernel-owned user stack accounting (leak-proofing / verification)
// ============================================================================

/// Total number of kernel-owned user stacks ever allocated.
static KERNEL_USER_STACKS_ALLOCATED: AtomicU64 = AtomicU64::new(0);
/// Number of kernel-owned user stacks currently alive (allocated - reclaimed).
static KERNEL_USER_STACKS_ACTIVE: AtomicU64 = AtomicU64::new(0);

/// Snapshot of kernel-owned user stack counters `(allocated_total, active)`.
///
/// Exposed through `/thread/stats` for the zero-leak regression test.
pub fn kernel_user_stack_stats() -> (u64, u64) {
    (
        KERNEL_USER_STACKS_ALLOCATED.load(Ordering::Relaxed),
        KERNEL_USER_STACKS_ACTIVE.load(Ordering::Relaxed),
    )
}

/// Bounds of a kernel-owned user stack request.
pub const THREAD_MIN_STACK_BYTES: u64 = 4 * 1024;
pub const THREAD_MAX_STACK_BYTES: u64 = 16 * 1024 * 1024;
/// Default size when the caller passes `stack_size == 0`.
pub const THREAD_DEFAULT_STACK_BYTES: u64 = 64 * 1024;

#[inline]
const fn page_align_up(addr: u64) -> u64 {
    addr.wrapping_add(4095) & !4095u64
}

/// Allocate and lazily map a user stack in the parent process address space.
///
/// Returns `(vaddr_base, aligned_size)`; the initial RSP is the top of the
/// region. Pages are demand-paged (`reserve_region`) exactly like `sys_mmap`.
fn alloc_kernel_user_stack(parent: &Arc<Task>, requested: u64) -> Result<(u64, u64), SyscallError> {
    let size = if requested == 0 {
        THREAD_DEFAULT_STACK_BYTES
    } else {
        page_align_up(requested.clamp(THREAD_MIN_STACK_BYTES, THREAD_MAX_STACK_BYTES))
    };
    let n_pages = (size / 4096) as usize;

    let addr_space = parent.process.address_space_arc();
    let base = addr_space
        .find_free_vma_range(crate::kaslr::mmap_base(), n_pages, VmaPageSize::Small)
        .ok_or(SyscallError::OutOfMemory)?;
    addr_space
        .reserve_region(
            base,
            n_pages,
            VmaFlags {
                readable: true,
                writable: true,
                executable: false,
                user_accessible: true,
            },
            VmaType::Anonymous,
            VmaPageSize::Small,
        )
        .map_err(|_| SyscallError::OutOfMemory)?;

    // Advance the mmap hint past the new mapping (atomically forward-only).
    let _ = parent
        .process
        .mmap_hint
        .fetch_max(base + n_pages as u64 * 4096, Ordering::Relaxed);

    KERNEL_USER_STACKS_ALLOCATED.fetch_add(1, Ordering::Relaxed);
    KERNEL_USER_STACKS_ACTIVE.fetch_add(1, Ordering::Relaxed);

    Ok((base, size))
}

/// Reclaim the kernel-owned user stack of `task`, if any.
///
/// Idempotent: the mapping is `take()`n from the task so repeated calls from
/// both the exit path and the reap path are safe. Called from
/// `exit_current_task` (normal exit) and `cleanup_task_resources`
/// (forced kills / reaping).
pub fn reclaim_kernel_user_stack(task: &Arc<Task>) {
    let Some((base, size)) = task.take_kernel_stack_user() else {
        return;
    };
    let addr_space = task.process.address_space_arc();
    if !addr_space.is_kernel() {
        // The address space may already be torn down (whole-process exit);
        // unmapping a stale range is harmless, so errors are ignored.
        let _ = addr_space.unmap_range(base, size);
    }
    KERNEL_USER_STACKS_ACTIVE.fetch_sub(1, Ordering::Relaxed);
}

// ============================================================================
// Userspace entry bootstrap (moved verbatim from syscall/process.rs)
// ============================================================================

#[repr(C)]
#[derive(Clone, Copy)]
struct ThreadUserContext {
    r15: u64,
    r14: u64,
    r13: u64,
    r12: u64,
    rbp: u64,
    rbx: u64,
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rsi: u64,
    rdi: u64,
    rdx: u64,
    rcx: u64,
    entry: u64,
    stack_top: u64,
    user_cs: u64,
    user_rflags: u64,
    user_ss: u64,
}

const THREAD_OFF_R15: usize = offset_of!(ThreadUserContext, r15);
const THREAD_OFF_R14: usize = offset_of!(ThreadUserContext, r14);
const THREAD_OFF_R13: usize = offset_of!(ThreadUserContext, r13);
const THREAD_OFF_R12: usize = offset_of!(ThreadUserContext, r12);
const THREAD_OFF_RBP: usize = offset_of!(ThreadUserContext, rbp);
const THREAD_OFF_RBX: usize = offset_of!(ThreadUserContext, rbx);
const THREAD_OFF_R11: usize = offset_of!(ThreadUserContext, r11);
const THREAD_OFF_R10: usize = offset_of!(ThreadUserContext, r10);
const THREAD_OFF_R9: usize = offset_of!(ThreadUserContext, r9);
const THREAD_OFF_R8: usize = offset_of!(ThreadUserContext, r8);
const THREAD_OFF_RSI: usize = offset_of!(ThreadUserContext, rsi);
const THREAD_OFF_RDI: usize = offset_of!(ThreadUserContext, rdi);
const THREAD_OFF_RDX: usize = offset_of!(ThreadUserContext, rdx);
const THREAD_OFF_RCX: usize = offset_of!(ThreadUserContext, rcx);
const THREAD_OFF_ENTRY: usize = offset_of!(ThreadUserContext, entry);
const THREAD_OFF_STACK_TOP: usize = offset_of!(ThreadUserContext, stack_top);
const THREAD_OFF_USER_CS: usize = offset_of!(ThreadUserContext, user_cs);
const THREAD_OFF_USER_RFLAGS: usize = offset_of!(ThreadUserContext, user_rflags);
const THREAD_OFF_USER_SS: usize = offset_of!(ThreadUserContext, user_ss);

impl ThreadUserContext {
    fn new(
        entry: u64,
        stack_top: u64,
        arg0: u64,
        user_cs: u64,
        user_rflags: u64,
        user_ss: u64,
    ) -> Self {
        Self {
            r15: 0,
            r14: 0,
            r13: 0,
            r12: 0,
            rbp: 0,
            rbx: 0,
            r11: 0,
            r10: 0,
            r9: 0,
            r8: 0,
            rsi: 0,
            rdi: arg0,
            rdx: 0,
            rcx: 0,
            entry,
            stack_top,
            user_cs,
            user_rflags,
            user_ss,
        }
    }

    fn from_syscall_frame(frame: &SyscallFrame, child_stack: u64) -> Self {
        Self {
            r15: frame.r15,
            r14: frame.r14,
            r13: frame.r13,
            r12: frame.r12,
            rbp: frame.rbp,
            rbx: frame.rbx,
            r11: frame.r11,
            r10: frame.r10,
            r9: frame.r9,
            r8: frame.r8,
            rsi: frame.rsi,
            rdi: frame.rdi,
            rdx: frame.rdx,
            rcx: frame.rcx,
            entry: frame.iret_rip,
            stack_top: child_stack,
            user_cs: frame.iret_cs,
            user_rflags: frame.iret_rflags,
            user_ss: frame.iret_ss,
        }
    }
}

/// Performs the thread child start operation.
extern "C" fn thread_child_start(ctx_ptr: u64) -> ! {
    // SAFETY: `ctx_ptr` is allocated with Box::into_raw in `build_user_thread_task`
    // and passed as immutable bootstrap data for this task only.
    let boxed = unsafe { Box::from_raw(ctx_ptr as *mut ThreadUserContext) };
    let ctx = *boxed;
    // On RISC-V the trap vector must point at the U-mode entry before the
    // first `sret` to userspace (stvec is otherwise still the S-mode entry).
    #[cfg(target_arch = "riscv64")]
    crate::arch::riscv64::trap::prepare_user_entry();
    // SAFETY: Assembly routine performs an iretq into userspace with validated context.
    unsafe { thread_iret_from_ctx(&ctx as *const ThreadUserContext) }
}

/// Reclaim the Box<ThreadUserContext> stored in a child task's start frame
/// when the task is aborted before it ever runs.
pub(crate) fn free_thread_bootstrap_ctx(task: &Task) {
    // SAFETY: task was built by build_user_thread_task and has never been
    // scheduled, so its initial frame still holds the raw Box pointer in r13.
    unsafe {
        let ctx = &*task.context.get();
        let frame = ctx.saved_rsp as *mut u64;
        let ptr = *frame.add(2);
        if ptr != 0 {
            *frame.add(2) = 0;
            drop(Box::from_raw(ptr as *mut ThreadUserContext));
        }
    }
}

/// Performs the thread iret from ctx operation.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn thread_iret_from_ctx(_ctx: *const ThreadUserContext) -> ! {
    core::arch::naked_asm!(
        // Mask IRQs before touching GS. The user RFLAGS frame re-enables IF.
        "cli",
        "mov rsi, rdi",
        // Build iret frame FIRST (SS, RSP, RFLAGS, CS, RIP).
        "mov r8, [rsi + {off_user_ss}]",
        "push r8",
        "mov r8, [rsi + {off_stack_top}]",
        "push r8",
        "mov r8, [rsi + {off_user_rflags}]",
        "push r8",
        "mov r8, [rsi + {off_user_cs}]",
        "push r8",
        "mov r8, [rsi + {off_entry}]",
        "push r8",
        // Restore all general-purpose registers; child return value is 0.
        "mov r15, [rsi + {off_r15}]",
        "mov r14, [rsi + {off_r14}]",
        "mov r13, [rsi + {off_r13}]",
        "mov r12, [rsi + {off_r12}]",
        "mov rbp, [rsi + {off_rbp}]",
        "mov rbx, [rsi + {off_rbx}]",
        "mov r11, [rsi + {off_r11}]",
        "mov r10, [rsi + {off_r10}]",
        "mov r9,  [rsi + {off_r9}]",
        "mov r8,  [rsi + {off_r8}]",
        "mov rdx, [rsi + {off_rdx}]",
        "mov rcx, [rsi + {off_rcx}]",
        "mov rdi, [rsi + {off_rdi}]",
        "xor rax, rax",
        "mov rsi, [rsi + {off_rsi}]",
        "swapgs",
        "iretq",
        off_r15 = const THREAD_OFF_R15,
        off_r14 = const THREAD_OFF_R14,
        off_r13 = const THREAD_OFF_R13,
        off_r12 = const THREAD_OFF_R12,
        off_rbp = const THREAD_OFF_RBP,
        off_rbx = const THREAD_OFF_RBX,
        off_r11 = const THREAD_OFF_R11,
        off_r10 = const THREAD_OFF_R10,
        off_r9 = const THREAD_OFF_R9,
        off_r8 = const THREAD_OFF_R8,
        off_rsi = const THREAD_OFF_RSI,
        off_rdi = const THREAD_OFF_RDI,
        off_rdx = const THREAD_OFF_RDX,
        off_rcx = const THREAD_OFF_RCX,
        off_entry = const THREAD_OFF_ENTRY,
        off_stack_top = const THREAD_OFF_STACK_TOP,
        off_user_cs = const THREAD_OFF_USER_CS,
        off_user_rflags = const THREAD_OFF_USER_RFLAGS,
        off_user_ss = const THREAD_OFF_USER_SS,
    );
}

/// RISC-V variant: enter U-mode with `sret`.
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
unsafe extern "C" fn thread_iret_from_ctx(_ctx: *const ThreadUserContext) -> ! {
    core::arch::naked_asm!(
        // a0 = ctx. Map RFLAGS.IF (bit 9) onto sstatus.SPIE (bit 5).
        "ld t0, {off_user_rflags}(a0)",
        "srli t0, t0, 9",
        "andi t0, t0, 1",
        "slli t0, t0, 5",
        // sstatus: SPP = 0 (return to U-mode), SPIE = previous IF.
        "csrr t1, sstatus",
        "li t2, -257", // ~(1 << 8)
        "and t1, t1, t2",
        "li t2, -33", // ~(1 << 5)
        "and t1, t1, t2",
        "or t1, t1, t0",
        "csrw sstatus, t1",
        "csrci sstatus, 0x2",
        "ld t1, {off_entry}(a0)",
        "csrw sepc, t1",
        "ld sp, {off_stack_top}(a0)",
        "ld t1, {off_rdi}(a0)",
        "mv a0, t1",
        "sret",
        off_entry = const THREAD_OFF_ENTRY,
        off_stack_top = const THREAD_OFF_STACK_TOP,
        off_rdi = const THREAD_OFF_RDI,
        off_user_rflags = const THREAD_OFF_USER_RFLAGS,
    );
}

/// Caller's userspace segment/flag state used to seed the child iret frame.
#[derive(Debug, Clone, Copy)]
pub struct UserEntryContext {
    pub cs: u64,
    pub rflags: u64,
    pub ss: u64,
}

impl UserEntryContext {
    /// Build the context from a syscall frame (dispatcher path).
    pub fn from_frame(frame: &SyscallFrame) -> Self {
        UserEntryContext {
            cs: frame.iret_cs,
            rflags: frame.iret_rflags,
            ss: frame.iret_ss,
        }
    }

    /// Build a synthetic ring-3 context from the GDT (scheme path, where the
    /// caller's frame is not passed down through the VFS layer).
    pub fn ring3() -> Self {
        UserEntryContext {
            cs: crate::arch::x86_64::gdt::user_code_selector().0 as u64,
            rflags: 0x202, // IF set + reserved bit 1
            ss: crate::arch::x86_64::gdt::user_data_selector().0 as u64,
        }
    }
}

/// Performs the build user thread task operation.
fn build_user_thread_task(
    parent: &Arc<Task>,
    bootstrap_ctx: Box<ThreadUserContext>,
    tls_base: u64,
) -> Result<Arc<Task>, SyscallError> {
    let kernel_stack =
        KernelStack::allocate(Task::DEFAULT_STACK_SIZE).map_err(|_| SyscallError::OutOfMemory)?;
    let context = CpuContext::new(thread_child_start as *const () as u64, &kernel_stack);
    let (pid, tid, _) = Task::allocate_process_ids();

    let parent_fpu = unsafe { &*parent.fpu_state.get() };
    let mut child_fpu = ExtendedState::new();
    child_fpu.copy_from(parent_fpu);
    let interrupt_frame = SyscallFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        r11: bootstrap_ctx.user_rflags,
        r10: 0,
        r9: 0,
        r8: 0,
        rsi: 0,
        rdi: bootstrap_ctx.rdi,
        rdx: 0,
        rcx: bootstrap_ctx.entry,
        rax: 0,
        iret_rip: bootstrap_ctx.entry,
        iret_cs: bootstrap_ctx.user_cs,
        iret_rflags: bootstrap_ctx.user_rflags,
        iret_rsp: bootstrap_ctx.stack_top,
        iret_ss: bootstrap_ctx.user_ss,
    };

    let task = Arc::new(Task {
        id: crate::process::TaskId::new(),
        pid,
        tid,
        tgid: parent.tgid,
        pgid: core::sync::atomic::AtomicU32::new(parent.pgid.load(Ordering::Relaxed)),
        sid: core::sync::atomic::AtomicU32::new(parent.sid.load(Ordering::Relaxed)),
        uid: core::sync::atomic::AtomicU32::new(parent.uid.load(Ordering::Relaxed)),
        euid: core::sync::atomic::AtomicU32::new(parent.euid.load(Ordering::Relaxed)),
        gid: core::sync::atomic::AtomicU32::new(parent.gid.load(Ordering::Relaxed)),
        egid: core::sync::atomic::AtomicU32::new(parent.egid.load(Ordering::Relaxed)),
        silo_id: core::sync::atomic::AtomicU32::new(0),
        state: core::sync::atomic::AtomicU8::new(crate::process::TaskState::Ready as u8),
        priority: parent.priority,
        context: SyncUnsafeCell::new(context),
        resume_kind: SyncUnsafeCell::new(crate::process::task::ResumeKind::RetFrame),
        interrupt_rsp: core::sync::atomic::AtomicU64::new(0),
        kernel_stack,
        user_stack: None,
        stack_canary: core::sync::atomic::AtomicU64::new(0),
        stack_canary_addr: core::sync::atomic::AtomicU64::new(0),
        kernel_stack_user: SyncUnsafeCell::new(None),
        name: alloc::string::String::from("user-thread"),
        process: parent.process.clone(),
        pending_signals: crate::process::signal::SignalSet::new(),
        pending_siginfo: crate::sync::SpinLock::new([None; 64]),
        is_kthread: core::sync::atomic::AtomicBool::new(false),
        blocked_signals: parent.blocked_signals.clone(),
        irq_signal_delivery_blocked: core::sync::atomic::AtomicBool::new(false),
        cleanup_on_drop: core::sync::atomic::AtomicBool::new(false),
        rseq_ptr: core::sync::atomic::AtomicU64::new(0),
        rseq_cpu: core::sync::atomic::AtomicU32::new(u32::MAX),
        signal_stack: SyncUnsafeCell::new(None),
        itimers: crate::process::timer::ITimers::new(),
        itimer_real_timer: core::sync::atomic::AtomicU64::new(0),
        wake_pending: core::sync::atomic::AtomicBool::new(false),
        wake_deadline_ns: core::sync::atomic::AtomicU64::new(0),
wake_timer: core::sync::atomic::AtomicU64::new(0),
        run_time_ns: core::sync::atomic::AtomicU64::new(0),
        created_ns: crate::sync::scheduler_clock_ns(),
        blocked_ns_total: core::sync::atomic::AtomicU64::new(0),
        block_started_ns: core::sync::atomic::AtomicU64::new(0),
        trampoline_entry: core::sync::atomic::AtomicU64::new(0),
        trampoline_stack_top: core::sync::atomic::AtomicU64::new(0),
        trampoline_arg0: core::sync::atomic::AtomicU64::new(0),
        ticks: core::sync::atomic::AtomicU64::new(0),
        sched_policy: core::sync::atomic::AtomicU32::new(parent.sched_policy().to_raw()),
        privileges: crate::sync::SpinLock::new(parent.privilege_state()),
        home_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        last_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        affinity_mask: core::sync::atomic::AtomicU64::new(
            parent.affinity_mask.load(Ordering::Relaxed),
        ),
        vruntime: core::sync::atomic::AtomicU64::new(parent.vruntime()),
        fair_rq_generation: core::sync::atomic::AtomicU64::new(0),
        fair_on_rq: core::sync::atomic::AtomicBool::new(false),
        clear_child_tid: core::sync::atomic::AtomicU64::new(0),
        robust_list_head: core::sync::atomic::AtomicU64::new(0),
        robust_list_len: core::sync::atomic::AtomicUsize::new(0),
        user_fs_base: core::sync::atomic::AtomicU64::new(tls_base),
        fpu_state: SyncUnsafeCell::new(child_fpu),
        xcr0_mask: core::sync::atomic::AtomicU64::new(parent.xcr0_mask.load(Ordering::Relaxed)),
        rt_link: intrusive_collections::LinkedListLink::new(),
        fair_link: intrusive_collections::RBTreeLink::new(),
        fair_id_link: intrusive_collections::RBTreeLink::new(),
        idle_link: intrusive_collections::RBTreeLink::new(),
        rt_budget_remaining: core::sync::atomic::AtomicU64::new(
            parent.rt_budget_remaining.load(Ordering::Relaxed),
        ),
        rt_budget_period_start: core::sync::atomic::AtomicU64::new(
            parent.rt_budget_period_start.load(Ordering::Relaxed),
        ),
        rt_degraded: core::sync::atomic::AtomicBool::new(
            parent.rt_degraded.load(Ordering::Relaxed),
        ),
        rt_overruns: core::sync::atomic::AtomicU64::new(0),
        fair_wait_ticks: core::sync::atomic::AtomicU64::new(0),
        fair_rq_weight: core::sync::atomic::AtomicU64::new(0),
    });

    // CpuContext initial stack layout: r15, r14, r13(arg), r12(entry), rbp, rbx, ret
    // Seed r13 with bootstrap context pointer for `thread_child_start`.
    unsafe {
        let ctx = &mut *task.context.get();
        let frame = ctx.saved_rsp as *mut u64;
        *frame.add(2) = Box::into_raw(bootstrap_ctx) as u64;
    }

    task.seed_interrupt_frame(interrupt_frame);

    Ok(task)
}

// ============================================================================
// Public helpers (shared by dispatcher syscalls and the /thread scheme)
// ============================================================================

const USER_TOP_EXCLUSIVE: u64 = crate::memory::userslice::USER_SPACE_END;

/// Core of `SYS_THREAD_CREATE` and `/thread/create`.
///
/// Validates arguments with the exact same rules as the raw syscall, builds
/// the child task, registers it as a child of the current task, and returns
/// it (the caller decides what to expose: TID via syscall return value, or
/// kernel-owned stack + TID via the scheme).
///
/// `stack_top` is supplied by the caller (raw path). For the scheme path use
/// [`create_user_thread_with_kernel_stack`] instead, which allocates the
/// user stack in the kernel.
pub fn create_user_thread(
    entry_ctx: UserEntryContext,
    entry: u64,
    stack_top: u64,
    arg0: u64,
    flags: u64,
    tls_base: u64,
) -> Result<Arc<Task>, SyscallError> {
    if flags != 0 {
        return Err(SyscallError::InvalidArgument);
    }

    if entry == 0
        || stack_top == 0
        || entry >= USER_TOP_EXCLUSIVE
        || stack_top >= USER_TOP_EXCLUSIVE
        || (stack_top & 0x7) != 0
    // 8-byte alignment (x86_64 entry: 8 mod 16 is valid)
    {
        return Err(SyscallError::InvalidArgument);
    }
    let expected_cs = crate::arch::x86_64::gdt::user_code_selector().0 as u64;
    let expected_ss = crate::arch::x86_64::gdt::user_data_selector().0 as u64;
    if entry_ctx.cs != expected_cs || entry_ctx.ss != expected_ss {
        return Err(SyscallError::InvalidArgument);
    }

    let parent = current_task_clone().ok_or(SyscallError::Fault)?;
    if parent.is_kernel() {
        return Err(SyscallError::PermissionDenied);
    }

    let user_rflags = sanitize_user_rflags(entry_ctx.rflags);
    let user_ctx = Box::new(ThreadUserContext::new(
        entry,
        stack_top,
        arg0,
        entry_ctx.cs,
        user_rflags,
        entry_ctx.ss,
    ));

    let child = build_user_thread_task(&parent, user_ctx, tls_base)?;
    if let Err(error) = crate::silo::add_child_task_to_silo(parent.id, child.clone()) {
        free_thread_bootstrap_ctx(&child);
        return Err(error);
    }
    Ok(child)
}

/// Build a Linux `clone(CLONE_VM|CLONE_THREAD)` child that resumes the
/// parent's syscall-return RIP with `child_stack` as RSP, RAX=0, and the
/// parent's GPRs (Linux clone child contract). The child shares `parent`'s
/// `Process` (address space, fd table, signal actions).
pub fn create_clone_thread_task(
    parent: &Arc<Task>,
    frame: &SyscallFrame,
    child_stack: u64,
    tls_base: Option<u64>,
    child_tid_clear_ptr: u64,
) -> Result<Arc<Task>, SyscallError> {
    if child_stack == 0 || child_stack >= USER_TOP_EXCLUSIVE || (child_stack & 0x7) != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    let expected_cs = crate::arch::x86_64::gdt::user_code_selector().0 as u64;
    let expected_ss = crate::arch::x86_64::gdt::user_data_selector().0 as u64;
    if frame.iret_cs != expected_cs || frame.iret_ss != expected_ss {
        return Err(SyscallError::InvalidArgument);
    }
    let mut ctx = ThreadUserContext::from_syscall_frame(frame, child_stack);
    ctx.user_rflags = sanitize_user_rflags(ctx.user_rflags);
    let effective_tls = tls_base.unwrap_or_else(|| parent.user_fs_base.load(Ordering::Relaxed));
    let child = build_user_thread_task(parent, Box::new(ctx), effective_tls)?;
    if child_tid_clear_ptr != 0 {
        child
            .clear_child_tid
            .store(child_tid_clear_ptr, Ordering::Relaxed);
    }
    Ok(child)
}

/// `/thread/create` variant: the kernel allocates and owns the user stack.
///
/// Same validation rules as [`create_user_thread`] except `stack_size` replaces
/// `stack_top`. On success the child carries a `kernel_stack_user` mapping that
/// is reclaimed automatically when the thread dies (making `detach()` free of
/// any userspace cleanup).
pub fn create_user_thread_with_kernel_stack(
    entry_ctx: UserEntryContext,
    entry: u64,
    stack_size: u64,
    arg0: u64,
    tls_base: u64,
) -> Result<Arc<Task>, SyscallError> {
    if entry == 0 || entry >= USER_TOP_EXCLUSIVE {
        return Err(SyscallError::InvalidArgument);
    }
    if arg0 != 0 && arg0 >= USER_TOP_EXCLUSIVE {
        return Err(SyscallError::InvalidArgument);
    }
    if tls_base != 0 && tls_base >= USER_TOP_EXCLUSIVE {
        return Err(SyscallError::InvalidArgument);
    }

    let parent = current_task_clone().ok_or(SyscallError::Fault)?;
    if parent.is_kernel() {
        return Err(SyscallError::PermissionDenied);
    }

    let (stack_base, stack_len) = alloc_kernel_user_stack(&parent, stack_size)?;
    let stack_top = match stack_base.checked_add(stack_len) {
        Some(top) => top,
        None => {
            let _ = parent
                .process
                .address_space_arc()
                .unmap_range(stack_base, stack_len);
            KERNEL_USER_STACKS_ALLOCATED.fetch_sub(1, Ordering::Relaxed);
            KERNEL_USER_STACKS_ACTIVE.fetch_sub(1, Ordering::Relaxed);
            return Err(SyscallError::OutOfMemory);
        }
    };

    let child = match create_user_thread_inner(&parent, entry_ctx, entry, stack_top, arg0, tls_base)
    {
        Ok(child) => child,
        Err(e) => {
            // Roll back the mapping on failure.
            let _ = parent
                .process
                .address_space_arc()
                .unmap_range(stack_base, stack_len);
            KERNEL_USER_STACKS_ALLOCATED.fetch_sub(1, Ordering::Relaxed);
            KERNEL_USER_STACKS_ACTIVE.fetch_sub(1, Ordering::Relaxed);
            return Err(e);
        }
    };
    child.set_kernel_stack_user(stack_base, stack_len);

    if let Err(error) = crate::silo::add_child_task_to_silo(parent.id, child.clone()) {
        reclaim_kernel_user_stack(&child);
        free_thread_bootstrap_ctx(&child);
        return Err(error);
    }
    Ok(child)
}

/// Keep user-mode flags but clear ring-0-only IOPL/NT and force IF/reserved.
fn sanitize_user_rflags(rflags: u64) -> u64 {
    (rflags & !((3 << 12) | (1 << 14))) | (1 << 9) | (1 << 1)
}

fn create_user_thread_inner(
    parent: &Arc<Task>,
    entry_ctx: UserEntryContext,
    entry: u64,
    stack_top: u64,
    arg0: u64,
    tls_base: u64,
) -> Result<Arc<Task>, SyscallError> {
    let expected_cs = crate::arch::x86_64::gdt::user_code_selector().0 as u64;
    let expected_ss = crate::arch::x86_64::gdt::user_data_selector().0 as u64;
    if entry_ctx.cs != expected_cs || entry_ctx.ss != expected_ss {
        return Err(SyscallError::InvalidArgument);
    }
    let user_ctx = Box::new(ThreadUserContext::new(
        entry,
        stack_top,
        arg0,
        entry_ctx.cs,
        sanitize_user_rflags(entry_ctx.rflags),
        entry_ctx.ss,
    ));
    build_user_thread_task(parent, user_ctx, tls_base)
}

/// Core of `SYS_THREAD_JOIN` and `/thread/join/<tid>`.
///
/// Blocking reap loop: only children of the calling task can be joined,
/// self-join is `EINVAL`, absent or already-reaped targets yield `ENOENT`.
/// Returns `(tid, exit_code)`.
pub fn join_task(wait_tid: u32) -> Result<(u32, i32), SyscallError> {
    let current = current_task_clone().ok_or(SyscallError::Fault)?;
    if wait_tid == current.tid {
        return Err(SyscallError::InvalidArgument);
    }

    let parent_id = current_task_id().ok_or(SyscallError::Fault)?;
    let child_id = get_child_task_id_by_tid(parent_id, wait_tid).ok_or(SyscallError::NotFound)?;

    loop {
        match try_wait_child(parent_id, Some(child_id)) {
            WaitChildResult::Reaped { status, .. } => return Ok((wait_tid, status)),
            WaitChildResult::NoChildren => return Err(SyscallError::NotFound),
            WaitChildResult::StillRunning => block_current_task(),
        }
    }
}

/// Core of `SYS_THREAD_EXIT` and `/thread/exit`.
///
/// Terminates only the calling thread; never returns.
pub fn exit_current_thread(code: i32) -> ! {
    crate::process::scheduler::exit_current_task(code)
}

/// Kill a thread by TID, restricted to threads of the caller's own process.
///
/// Errors: `ESRCH` when the TID does not exist, `EPERM` when the target lives
/// in another thread group (mirrors the parent/child restriction of join).
pub fn kill_thread(caller_tid: u32, target_tid: u32) -> Result<(), SyscallError> {
    let caller = current_task_clone().ok_or(SyscallError::Fault)?;
    if caller.tid != caller_tid {
        return Err(SyscallError::InvalidArgument);
    }
    if target_tid == caller.tid {
        // Killing yourself is exit(), not kill(): refuse explicitly.
        return Err(SyscallError::InvalidArgument);
    }
    let target_id = get_task_id_by_tid(target_tid).ok_or(SyscallError::NoSuchProcess)?;
    let target = super::get_task_by_id(target_id).ok_or(SyscallError::NoSuchProcess)?;
    if target.tgid != caller.tgid {
        return Err(SyscallError::PermissionDenied);
    }
    if !kill_task(target_id) {
        return Err(SyscallError::NoSuchProcess);
    }
    Ok(())
}

/// Current TID of the calling task (scheme `/thread/current` fast path).
pub fn current_thread_tid() -> Result<u32, SyscallError> {
    current_tid().ok_or(SyscallError::Fault)
}
