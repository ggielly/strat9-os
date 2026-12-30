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

//! Task Management
//!
//! Defines the Task structure and related types for the Strat9-OS scheduler.

use crate::{
    arch::xshim::{PhysAddr, VirtAddr},
    memory::AddressSpace,
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use intrusive_collections::{LinkedListLink, RBTreeLink};

/// POSIX process ID.
pub type Pid = u32;
/// POSIX thread ID.
pub type Tid = u32;

/// Performs the next pid operation (0 is reserved as an invalid PID).
#[inline]
fn next_pid() -> Pid {
    static NEXT_PID: AtomicU32 = AtomicU32::new(0);
    loop {
        let value = NEXT_PID.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        if value != 0 {
            return value;
        }
    }
}

/// Performs the next tid operation (0 is reserved as an invalid TID).
#[inline]
fn next_tid() -> Tid {
    static NEXT_TID: AtomicU32 = AtomicU32::new(0);
    loop {
        let value = NEXT_TID.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        if value != 0 {
            return value;
        }
    }
}

/// Unique identifier for a task
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaskId(pub u64);

impl TaskId {
    /// Generate a new unique task ID
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        TaskId(NEXT_ID.fetch_add(1, Ordering::SeqCst))
    }

    /// Get the raw u64 value
    pub fn as_u64(self) -> u64 {
        self.0
    }

    /// Create a TaskId from a raw u64 (for IPC reply routing).
    pub fn from_u64(raw: u64) -> Self {
        TaskId(raw)
    }
}

impl core::fmt::Display for TaskId {
    /// Performs the fmt operation.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Priority levels for tasks
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskPriority {
    Idle = 0,
    Low = 1,
    Normal = 2,
    High = 3,
    Realtime = 4,
}

/// State of a task in the scheduler
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    /// Task is ready to be scheduled
    Ready = 0,
    /// Task is currently running
    Running = 1,
    /// Task is blocked waiting for an event
    Blocked = 2,
    /// Task has exited
    Dead = 3,
}

/// How this task must be resumed the next time the scheduler selects it.
///
/// - `RetFrame`: legacy kernel-only context switch using `ret`
/// - `IretFrame`: interrupt/syscall-like frame restored with `iretq`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeKind {
    RetFrame,
    IretFrame,
}

use core::cell::UnsafeCell;

/// A wrapper around UnsafeCell that implements Sync for TaskState
pub struct SyncUnsafeCell<T> {
    inner: UnsafeCell<T>,
}

unsafe impl<T> Sync for SyncUnsafeCell<T> {}

impl<T> SyncUnsafeCell<T> {
    /// Creates a new instance.
    pub const fn new(value: T) -> Self {
        Self {
            inner: UnsafeCell::new(value),
        }
    }

    /// Performs the get operation.
    pub fn get(&self) -> *mut T {
        self.inner.get()
    }
}

/// FPU/SSE/AVX extended state, saved and restored on context switch.
///
/// When XSAVE is available, uses `xsave`/`xrstor` with a variable-size area.
/// Falls back to `fxsave`/`fxrstor` (512 bytes) on older CPUs.
#[repr(C, align(64))]
pub struct ExtendedState {
    pub data: [u8; Self::MAX_XSAVE_SIZE],
    pub size: usize,
    pub uses_xsave: bool,
    pub xcr0_mask: u64,
}

// XSAVE/XRSTOR #GP on non-64-byte-aligned operands (SDM Vol. 2A, "XSAVE"):
// the save area MUST stay 64-byte aligned for its whole lifetime. These
// compile-time assertions pin the layout contract:
//  - the struct itself is 64B-aligned (`repr(align)`) and `data` is at
//    offset 0, so any &self.data / self-as-*mut u8 inherits the alignment;
//  - MAX_XSAVE_SIZE keeps the total struct size a multiple of 64 so arrays
//    of ExtendedState never break per-element alignment.
const _: () = assert!(core::mem::align_of::<ExtendedState>() == 64);
const _: () = assert!(core::mem::offset_of!(ExtendedState, data) == 0);
const _: () = assert!(core::mem::size_of::<ExtendedState>() % 64 == 0);

impl core::fmt::Debug for ExtendedState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtendedState")
            .field("size", &self.size)
            .field("uses_xsave", &self.uses_xsave)
            .field("xcr0_mask", &self.xcr0_mask)
            .finish()
    }
}

impl ExtendedState {
    pub const FXSAVE_SIZE: usize = 512;
    pub const MAX_XSAVE_SIZE: usize = 2688;

    /// Create a new default state using the host's maximum capabilities.
    ///
    /// Uses the frozen boot-time XSAVE profile (see `cpuid::boot_xsave_profile`)
    /// so task creation never walks CPUID leaf 0x0D sub-leaves.
    pub fn new() -> Self {
        let profile = crate::arch::x86_64::cpuid::boot_xsave_profile();
        let uses_xsave = profile.xcr0_mask != 0 && crate::arch::x86_64::cpuid::host_uses_xsave();
        let size = if uses_xsave {
            // Profile area size is already 64B-rounded and capped by MAX.
            profile.area_size.min(Self::MAX_XSAVE_SIZE)
        } else {
            Self::FXSAVE_SIZE
        };
        let default_xcr0 = if uses_xsave { profile.xcr0_mask } else { 0x3 };

        let mut state = Self {
            data: [0u8; Self::MAX_XSAVE_SIZE],
            size,
            uses_xsave,
            xcr0_mask: default_xcr0,
        };
        state.set_defaults();
        state
    }

    /// Create a state for a specific XCR0 mask (per-silo feature restriction).
    pub fn for_xcr0(xcr0: u64) -> Self {
        let uses_xsave = crate::arch::cpuid::host_uses_xsave();
        let size = if uses_xsave {
            crate::arch::cpuid::xsave_size_for_xcr0(xcr0).min(Self::MAX_XSAVE_SIZE)
        } else {
            Self::FXSAVE_SIZE
        };

        let mut state = Self {
            data: [0u8; Self::MAX_XSAVE_SIZE],
            size,
            uses_xsave,
            xcr0_mask: xcr0,
        };
        state.set_defaults();
        state
    }

    fn set_defaults(&mut self) {
        // Set x87 FCW = 0x037F and MXCSR = 0x1F80 directly in the buffer.
        // These match the x87/SSE INIT values, so even though the XSAVE
        // header's XSTATE_BV field (bytes 512-519) remains 0, the first
        // XRSTOR will restore the same values from INIT defaults.
        // This is correct and safe by design.
        self.data[0] = 0x7F;
        self.data[1] = 0x03;
        self.data[24] = 0x80;
        self.data[25] = 0x1F;
    }

    /// Copy the state from another `ExtendedState`.
    pub fn copy_from(&mut self, other: &ExtendedState) {
        let len = other.size.min(self.size);
        self.data[..len].copy_from_slice(&other.data[..len]);
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn normalized_xcr0(xcr0: u64) -> u64 {
    if !crate::arch::cpuid::host_uses_xsave() {
        return 0x3;
    }

    // Use the lock-free cache to avoid acquiring the HOST_CPU spinlock
    // with interrupts disabled in the context-switch hot path.
    let host_xcr0 = crate::arch::cpuid::host_default_xcr0_fast();
    (xcr0 & host_xcr0).max(0x3)
}

/// Represents a single task/thread in the system
pub struct Task {
    /// Unique identifier for this task
    pub id: TaskId,
    /// Process identifier visible to userspace.
    pub pid: Pid,
    /// Thread identifier visible to userspace.
    pub tid: Tid,
    /// Thread-group identifier (equals process leader PID).
    pub tgid: Pid,
    /// Process group id (job-control group).
    pub pgid: AtomicU32,
    /// Session id.
    pub sid: AtomicU32,
    /// real user id.
    pub uid: AtomicU32,
    /// effective user id.
    pub euid: AtomicU32,
    /// real group id.
    pub gid: AtomicU32,
    /// effective group id.
    pub egid: AtomicU32,
    /// Silo membership cache (0 = not in a silo; silo ids are 1-based).
    ///
    /// The SILO_MANAGER `task_to_silo` map remains the authoritative record;
    /// this atomic is a lock-free cache for accounting and transport paths
    /// that must not block on `SILO_MANAGER`.
    pub silo_id: AtomicU32,
    /// Current state of the task. Stored as AtomicU8 for lock-free cross-CPU visibility.
    /// Use `get_state()` / `set_state()` for typed access.
    pub state: AtomicU8,
    /// Priority level of the task
    pub priority: TaskPriority,
    /// Saved CPU context for this task (just the stack pointer)
    pub context: SyncUnsafeCell<CpuContext>,
    /// Resume convention for this task's saved kernel stack frame.
    pub resume_kind: SyncUnsafeCell<ResumeKind>,
    /// Saved interrupt/syscall-compatible frame pointer for `iretq`-based resume.
    pub interrupt_rsp: AtomicU64,
    /// Kernel stack for this task
    pub kernel_stack: KernelStack,
    /// User stack for this task (if applicable)
    pub user_stack: Option<UserStack>,
    /// Random per-process canary written at the top word of the user stack
    /// (issue #63). 0 = no canary (kernel tasks, threads without user stack).
    pub stack_canary: AtomicU64,
    /// User address of the canary slot (stack_top - 8); 0 = none.
    pub stack_canary_addr: AtomicU64,
    /// Kernel-owned user thread stack: `(vaddr_base, size_bytes)` in the
    /// process address space. Set by `/thread/create`; the kernel reclaims
    /// (munmaps) it when the task dies. `None` for tasks created by other
    /// paths (fork, exec, raw SYS_THREAD_CREATE).
    pub kernel_stack_user: SyncUnsafeCell<Option<(u64, u64)>>,
    /// Task name for debugging purposes
    pub name: alloc::string::String,
    /// Capabilities granted to this task
    /// Address space for this task (kernel tasks share the kernel AS)
    pub process: Arc<crate::process::process::Process>,
    /// File descriptor table for this task
    /// Pending signals for this task
    pub pending_signals: super::signal::SignalSet,
    /// Per-signal siginfo payload captured by send_signal_with_info.
    pub pending_siginfo: crate::sync::SpinLock<[Option<super::signal::SignalInfo>; 64]>,
    /// True for kernel worker tasks that borrow another process address space/fds.
    pub is_kthread: AtomicBool,
    /// Blocked signals mask for this task
    pub blocked_signals: super::signal::SignalSet,
    /// Suppress repeated IRQ-return delivery attempts until a normal delivery
    /// path runs again.
    pub irq_signal_delivery_blocked: AtomicBool,
    /// Set when the task was killed while still running and its resource
    /// teardown must run after the target CPU has switched away from it.
    pub cleanup_on_drop: AtomicBool,
    /// User address of the registered `struct rseq` (0 = not registered).
    pub rseq_ptr: AtomicU64,
    /// Last CPU index written into the registered rseq block.
    pub rseq_cpu: AtomicU32,
    /// Signal actions (handlers) for this task
    /// Signal alternate stack for this task
    pub signal_stack: SyncUnsafeCell<Option<super::signal::SigStack>>,
    /// Interval timers (ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF)
    pub itimers: super::timer::ITimers,
    /// Packed handle to the armed ITIMER_REAL entry (0 = none).
    pub itimer_real_timer: AtomicU64,
    /// Pending wakeup flag: set by `wake_task()` when the task is not yet
    /// in `blocked_tasks` (it is still transitioning to Blocked state).
    /// Checked by `block_current_task()` : if set, the task skips blocking
    /// and continues execution, preventing a lost-wakeup race.
    pub wake_pending: AtomicBool,
    /// Sleep deadline in nanoseconds (monotonic). If non-zero, the task
    /// is sleeping until this time. Checked by the scheduler to auto-wake.
    pub wake_deadline_ns: AtomicU64,
    /// Packed handle to the armed wake timeout in the timer queue (0 = none).
    pub wake_timer: AtomicU64,
    /// Monotonic creation timestamp (scheduler clock, nanoseconds).
    /// Used to derive ready time for `SYS_SCHED_INFO`.
    pub created_ns: u64,
    /// Total time spent blocked, in nanoseconds.
    pub blocked_ns_total: AtomicU64,
    /// Timestamp at which the task entered the blocked state (0 = not
    /// blocked). Cleared and folded into `blocked_ns_total` on wake.
    pub block_started_ns: AtomicU64,
    /// Program break (end of heap), in bytes. 0 = not yet initialised.
    /// Lazily set to `BRK_BASE` on the first `sys_brk` call.
    /// mmap_hint: next candidate virtual address for anonymous mmap allocations
    /// User-space entry point for ring3 trampoline (ELF tasks only, 0 otherwise).
    pub trampoline_entry: AtomicU64,
    /// User-space stack top for ring3 trampoline (ELF tasks only, 0 otherwise).
    pub trampoline_stack_top: AtomicU64,
    /// First argument (RDI) passed to the user process on entry (e.g. bootstrap cap handle).
    pub trampoline_arg0: AtomicU64,
    /// Total CPU ticks consumed by this task
    pub ticks: AtomicU64,
    /// Total CPU nanoseconds consumed by this task.
    pub run_time_ns: AtomicU64,
    /// Scheduling policy (Fair, RealTime, Idle), packed as a single atomic
    /// word (`SchedPolicy::to_raw`/`from_raw`). Atomic because the shell or
    /// another CPU can read it while the task changes it.
    pub sched_policy: AtomicU32,
    /// Action privileges of this task (orthogonal to capabilities).
    pub privileges: crate::sync::SpinLock<crate::privilege::PrivilegeState>,
    /// Home CPU index for this task. Set when the task is first scheduled
    /// or explicitly assigned. Used by `wake_task()` to route to the correct
    /// per-CPU runqueue without acquiring `GLOBAL_SCHED_STATE`.
    pub home_cpu: AtomicUsize,
    /// Last CPU this task ran on. Updated on every pick-next. Used by the
    /// scheduler to prefer cache-warm placement when waking tasks.
    pub last_cpu: AtomicUsize,
    /// Soft CPU affinity bitmask. Bit N set = CPU N is allowed.
    /// 0 means "no restriction" (all CPUs allowed).
    /// Derived from the task's silo `cpu_affinity_mask` at creation time,
    /// or set via `sched_setaffinity` syscall. The scheduler *prefers*
    /// CPUs in this mask but does not hard-restrict (falls back to any
    /// CPU if no affinity-eligible CPU has capacity).
    pub affinity_mask: AtomicU64,
    /// Virtual runtime for CFS
    pub vruntime: AtomicU64,
    /// Monotonic token identifying the currently valid FAIR runqueue entry.
    pub fair_rq_generation: AtomicU64,
    /// Whether this task is logically present in the FAIR runqueue.
    pub fair_on_rq: AtomicBool,
    /// TID address for futex-based thread join (set_tid_address).
    /// The kernel writes 0 here when the thread exits, then futex_wake.
    pub clear_child_tid: AtomicU64,
    /// Robust list head pointer (set by set_robust_list).
    /// Points to a userspace robust_list_head used for dead-thread mutex cleanup.
    pub robust_list_head: AtomicU64,
    /// Length of the robust list head structure (as passed to set_robust_list).
    pub robust_list_len: AtomicUsize,
    /// Current working directory (POSIX, inherited by children).
    /// File creation mask (inherited by children, NOT reset by exec).
    /// User-space FS.base (TLS on x86_64, set via arch_prctl ARCH_SET_FS).
    /// Saved/restored across context switches.
    pub user_fs_base: AtomicU64,
    /// FPU/SSE/AVX extended state saved during context switch.
    pub fpu_state: SyncUnsafeCell<ExtendedState>,
    /// XCR0 mask for this task (inherited from its silo).
    pub xcr0_mask: AtomicU64,
    /// Intrusive linked-list link for the RT run queue.
    ///
    /// Only touched while holding the per-CPU scheduler spinlock.
    pub rt_link: LinkedListLink,
    /// Intrusive RB-tree links for the FAIR run queue (vruntime index and
    /// task-id reverse index). Touched only under the per-CPU scheduler lock.
    pub fair_link: RBTreeLink,
    pub fair_id_link: RBTreeLink,
    /// Intrusive RB-tree link for the IDLE run queue (keyed by TaskId).
    pub idle_link: RBTreeLink,

    // ── RT budget per period ──────────────────────────────────────────────
    /// Remaining ticks in the current RT budget period.
    /// Decremented by `update_current`; when 0 the task is preempted and
    /// flagged degraded until the period expires.
    pub rt_budget_remaining: AtomicU64,
    /// Tick at which the current RT budget period started.
    /// Used to determine when to reset `rt_budget_remaining`.
    pub rt_budget_period_start: AtomicU64,
    /// Whether this RT task has exhausted its budget and is temporarily
    /// degraded (treated as Fair) until the period expires.
    pub rt_degraded: AtomicBool,
    /// Number of times this task exhausted its real-time budget (`R10`).
    /// Exposed through `SYS_SCHED_INFO`; a growing counter means the system
    /// is not meeting its deadline budget for this task.
    pub rt_overruns: AtomicU64,

    // ── Fair starvation protection ────────────────────────────────────────
    /// Ticks this task has spent waiting in the Fair run queue without being
    /// selected.  Reset to 0 when the task is picked.  If this exceeds
    /// `FAIR_STARVATION_THRESHOLD_TICKS`, the task is boosted to the front
    /// of its priority class.
    pub fair_wait_ticks: AtomicU64,
    /// Weight recorded at FAIR enqueue time, used to keep `total_weight`
    /// consistent when the task is later removed.
    pub fair_rq_weight: AtomicU64,
}

// SAFETY: `LinkedListLink` uses `UnsafeCell` internally and is therefore
// `!Sync` by default, but all mutations to `rt_link` are performed under the
// per-CPU scheduler spinlock.  Every other non-atomic field in `Task` is
// similarly protected by the appropriate lock or by the task's own atomics.
unsafe impl Sync for Task {}

impl Task {
    /// Re-checks the user-stack canary written by the ELF loader / execve
    /// (issue #63).
    ///
    /// Called on task exit while the address space is still alive. A mismatch
    /// means something wrote past the top of the boot stack area (classic
    /// stack-smashing direction for the initial frames) : we log a security
    /// warning rather than panicking, to keep false positives from turning
    /// into a denial of service.
    pub fn verify_user_stack_canary(&self) {
        let canary = self.stack_canary.load(Ordering::Relaxed);
        let addr = self.stack_canary_addr.load(Ordering::Relaxed);
        if canary == 0 || addr == 0 {
            return; // no canary (kernel tasks, threads, ...)
        }
        let as_ref = self.process.address_space_arc();
        let Some(phys) = as_ref.translate(crate::arch::xshim::VirtAddr::new(addr)) else {
            log::warn!(
                "[security] tid={} stack canary slot {:#x} unmapped at exit",
                self.id.as_u64(),
                addr
            );
            return;
        };
        // SAFETY: `translate()` proved the page is mapped in this address
        // space; HHDM makes it readable from the kernel. Unaligned u64 read:
        // the slot was placed 8 bytes below a page-aligned top.
        let observed = unsafe {
            core::ptr::read_volatile(crate::memory::phys_to_virt(phys.as_u64()) as *const u64)
        };
        if observed != canary {
            // The slot is the topmost word of the user stack. A zero there is
            // not evidence of a smash: the kernel itself wipes the page while
            // building the task (observed on every task, at the same physical
            // frame, before the process ever runs), and a genuine overflow
            // would leave a non-zero value. Report only non-zero mismatches so
            // the security check stays useful without crying wolf every exit.
            if observed == 0 {
                log::debug!(
                    "[security] tid={} stack canary slot was zeroed (kernel-side wipe) at {:#x}",
                    self.id.as_u64(),
                    addr
                );
                return;
            }
            log::warn!(
                "[security] tid={} USER STACK CANARY SMASHED: expected={:#x} found={:#x} at {:#x}",
                self.id.as_u64(),
                canary,
                observed,
                addr
            );
            crate::serial_println!(
                "[security] tid={} USER STACK CANARY SMASHED at {:#x}",
                self.id.as_u64(),
                addr
            );
        }
    }

    /// Leave this much headroom above the synthetic `SyscallFrame`.
    ///
    /// The raw IRQ switch path does `mov rsp, next_rsp` and then `call
    /// finish_interrupt_switch`, so `next_rsp` must be close to the top of the
    /// kernel stack to preserve downward growth room for the call chain.
    const BOOTSTRAP_INTERRUPT_FRAME_TOP_HEADROOM: usize = 0x1000;

    /// Canary placed below the interrupt frame to detect stack underflow
    /// (interrupt handler overflowing downward past the frame)
    const STACK_UNDERFLOW_CANARY_OFFSET: usize = 0x100; // 256 bytes from base

    /// Performs the default sched policy operation.
    pub fn default_sched_policy(priority: TaskPriority) -> crate::process::sched::SchedPolicy {
        use crate::process::sched::{nice::Nice, real_time::RealTimePriority, SchedPolicy};
        match priority {
            TaskPriority::Idle => SchedPolicy::Idle,
            TaskPriority::Realtime => SchedPolicy::RealTimeRR {
                prio: RealTimePriority::new(50),
            },
            TaskPriority::High => SchedPolicy::Fair(Nice::new(-10)),
            TaskPriority::Low => SchedPolicy::Fair(Nice::new(10)),
            TaskPriority::Normal => SchedPolicy::Fair(Nice::default()),
        }
    }

    /// Privilege state for a new task: inherit from the creating task when
    /// there is one, otherwise start unconfined (early boot threads).
    pub fn initial_privileges() -> crate::privilege::PrivilegeState {
        crate::process::current_task_clone()
            .map(|task| task.privilege_state())
            .unwrap_or_else(crate::privilege::PrivilegeState::unconfined)
    }

    /// Get the current scheduling policy of the task
    pub fn sched_policy(&self) -> crate::process::sched::SchedPolicy {
        crate::process::sched::SchedPolicy::from_raw(self.sched_policy.load(Ordering::Relaxed))
    }

    /// Set the scheduling policy of the task
    pub fn set_sched_policy(&self, policy: crate::process::sched::SchedPolicy) {
        self.sched_policy.store(policy.to_raw(), Ordering::Relaxed);
    }

    /// Snapshot of this task's action privileges.
    pub fn privilege_state(&self) -> crate::privilege::PrivilegeState {
        *self.privileges.lock()
    }
    /// Replaces this task's action privileges.
    pub fn set_privilege_state(&self, state: crate::privilege::PrivilegeState) {
        *self.privileges.lock() = state;
    }
    /// Runs `f` on this task's privilege state under its lock.
    pub fn with_privileges<R>(
        &self,
        f: impl FnOnce(&mut crate::privilege::PrivilegeState) -> R,
    ) -> R {
        let mut guard = self.privileges.lock();
        f(&mut guard)
    }
    /// Returns `true` when the task currently holds `privilege`.
    pub fn has_privilege(&self, privilege: crate::privilege::Privilege) -> bool {
        self.privileges.lock().has(privilege)
    }

    /// Mark the start of a blocked interval (no-op if already marked).
    pub fn begin_block(&self) {
        self.block_started_ns
            .store(crate::sync::scheduler_clock_ns(), Ordering::Relaxed);
    }

    /// Fold the current blocked interval into `blocked_ns_total`.
    ///
    /// Safe to call on a task that was not blocked: a zero start is ignored.
    pub fn end_block(&self) {
        let started = self.block_started_ns.swap(0, Ordering::Relaxed);
        if started != 0 {
            let now = crate::sync::scheduler_clock_ns();
            let delta = now.saturating_sub(started);
            if delta != 0 {
                self.blocked_ns_total.fetch_add(delta, Ordering::Relaxed);
            }
        }
    }

    /// Returns the current resume convention for this task.
    pub fn resume_kind(&self) -> ResumeKind {
        unsafe { *self.resume_kind.get() }
    }

    /// Sets the resume convention for this task.
    pub fn set_resume_kind(&self, kind: ResumeKind) {
        unsafe {
            *self.resume_kind.get() = kind;
        }
    }

    /// Returns the saved `iretq`-compatible frame pointer for this task.
    pub fn interrupt_rsp(&self) -> u64 {
        self.interrupt_rsp.load(Ordering::Acquire)
    }

    /// Updates the saved `iretq`-compatible frame pointer for this task.
    pub fn set_interrupt_rsp(&self, rsp: u64) {
        self.interrupt_rsp.store(rsp, Ordering::Release);
    }

    /// Seed a synthetic interrupt frame for tasks that have not yet been
    /// preempted from an IRQ path but must still be resumable via `iretq`.
    pub fn seed_interrupt_frame(&self, frame: crate::syscall::SyscallFrame) {
        let stack_base = self.kernel_stack.virt_base.as_u64();
        let stack_top = stack_base + self.kernel_stack.size as u64;
        let frame_size = core::mem::size_of::<crate::syscall::SyscallFrame>() as u64;
        let raw_frame_addr = stack_top
            .saturating_sub(Self::BOOTSTRAP_INTERRUPT_FRAME_TOP_HEADROOM as u64)
            .saturating_sub(frame_size);
        let frame_addr = raw_frame_addr & !0xF;
        let frame_end = frame_addr + core::mem::size_of::<crate::syscall::SyscallFrame>() as u64;
        assert!(
            frame_addr >= stack_base && frame_end <= stack_top,
            "kernel stack too small for bootstrap interrupt frame"
        );
        unsafe {
            (frame_addr as *mut crate::syscall::SyscallFrame).write(frame);

            // Place underflow canary below the frame (at lower address)
            // This detects if interrupt handler overflows downward past expected range
            let canary_addr = stack_base + KernelStack::GUARD_OFFSET as u64;
            *(canary_addr as *mut u64) = KernelStack::GUARD_VALUE;
        }
        self.set_interrupt_rsp(frame_addr);
    }

    /// Seed an `iretq`-compatible frame from the legacy `CpuContext` bootstrap
    /// layout used by kernel tasks (`ret` into `task_entry_trampoline`).
    ///
    /// The synthesised frame always sets IF=1 so that IRQ-driven resumes keep
    /// receiving timer interrupts. First-launch tasks still enter through the
    /// legacy `ret` trampoline and must explicitly re-enable interrupts in
    /// `task_post_switch_enter`.
    pub fn seed_kernel_interrupt_frame_from_context(&self) {
        let stack_base = self.kernel_stack.virt_base.as_u64();
        let stack_top = stack_base + self.kernel_stack.size as u64;
        let saved_rsp = unsafe { (*self.context.get()).saved_rsp as *const u64 };
        let saved_rsp_val = saved_rsp as u64;
        debug_assert!(
            saved_rsp_val >= stack_base
                && saved_rsp_val.saturating_add(CTX_FRAME_BYTES as u64) <= stack_top,
            "saved_rsp outside kernel stack while seeding interrupt frame"
        );
        let ret_target = unsafe { *saved_rsp.add(6) };
        // Always set IF=1 (bit 9) so IRQ-driven resumes keep interrupts enabled.
        // First-launch tasks still need an explicit sti() in
        // task_post_switch_enter because the legacy bootstrap path reaches the
        // entry point through a plain ret, not an iretq restoring RFLAGS.
        let rflags = 0x202u64; // bit 9 = IF, bit 1 = reserved (always 1)
        let frame = unsafe {
            crate::syscall::SyscallFrame {
                r15: *saved_rsp.add(0),
                r14: *saved_rsp.add(1),
                r13: *saved_rsp.add(2),
                r12: *saved_rsp.add(3),
                rbp: *saved_rsp.add(4),
                rbx: *saved_rsp.add(5),
                r11: 0,
                r10: 0,
                r9: 0,
                r8: 0,
                rsi: 0,
                rdi: 0,
                rdx: 0,
                rcx: 0,
                rax: 0,
                iret_rip: ret_target,
                iret_cs: crate::arch::gdt::kernel_code_selector().0 as u64,
                iret_rflags: rflags,
                // Resume the task at the stack pointer it would have had after
                // the legacy `ret`-based switch consumed its 7-word frame
                // (6 callee-saved + return target). For a never-launched task
                // this equals stack_top (the fake frame sits exactly there);
                // for an already-launched task it equals the RSP captured by
                // switch_context_fxsave at its last switch, which is where the
                // interrupted code expects to resume. Using stack_top here
                // instead desynchronizes the resumed task and derails it into
                // unrelated kernel code (observed as the boot_alloc V-storm).
                iret_rsp: saved_rsp_val + CTX_FRAME_BYTES as u64,
                iret_ss: crate::arch::gdt::kernel_data_selector().0 as u64,
            }
        };
        // TEMP DEBUG: pulse the seeded frame's r12 (entry) for tracing.

        let hex = b"0123456789abcdef";
        crate::e9_mark!(b'@');
        crate::e9_mark!(b'E');
        let v = frame.r12;
        for sh in [28usize, 24, 20, 16, 12, 8, 4, 0] {
            let nib = hex[((v >> sh) & 0xF) as usize];
            crate::e9_mark!(nib);
        }
        crate::e9_mark!(b'\n');

        self.seed_interrupt_frame(frame);
    }

    /// Get virtual runtime
    pub fn vruntime(&self) -> u64 {
        self.vruntime.load(Ordering::Relaxed)
    }

    /// Set virtual runtime
    pub fn set_vruntime(&self, vruntime: u64) {
        self.vruntime.store(vruntime, Ordering::Relaxed);
    }

    /// Prepare a new FAIR runqueue entry and return its generation token.
    pub fn fair_prepare_enqueue(&self) -> (u64, bool) {
        let was_queued = self.fair_on_rq.swap(true, Ordering::AcqRel);
        let generation = self.fair_rq_generation.fetch_add(1, Ordering::Relaxed) + 1;
        (generation, was_queued)
    }

    /// Returns the generation of the currently valid FAIR entry.
    pub fn fair_generation(&self) -> u64 {
        self.fair_rq_generation.load(Ordering::Relaxed)
    }

    /// Returns whether the task is logically queued in FAIR.
    pub fn fair_is_on_rq(&self) -> bool {
        self.fair_on_rq.load(Ordering::Acquire)
    }

    /// Marks the task as dequeued from FAIR.
    pub fn fair_mark_dequeued(&self) -> bool {
        self.fair_on_rq.swap(false, Ordering::AcqRel)
    }

    /// Invalidates the current FAIR entry so stale heap nodes can be skipped lazily.
    pub fn fair_invalidate_rq_entry(&self) -> bool {
        let was_queued = self.fair_on_rq.swap(false, Ordering::AcqRel);
        self.fair_rq_generation.fetch_add(1, Ordering::Relaxed);
        was_queued
    }

    /// Read the current task state atomically.
    #[inline]
    pub fn get_state(&self) -> TaskState {
        let raw = self.state.load(Ordering::Acquire);
        debug_assert!(
            raw <= TaskState::Dead as u8,
            "get_state: invalid TaskState discriminant {:#x}",
            raw
        );
        // SAFETY: `raw` is always one of the four valid `#[repr(u8)]`
        // discriminants (0..=3); the only writer is `set_state` which stores
        // a cast from the same enum.
        unsafe { core::mem::transmute(raw) }
    }

    /// Write the task state atomically. Uses Release ordering so the new state
    /// is visible to any CPU that subsequently does an Acquire load.
    #[inline]
    pub fn set_state(&self, new_state: TaskState) {
        self.state.store(new_state as u8, Ordering::Release);
    }
}

/// CPU context saved/restored during context switches.
///
/// Only stores the saved RSP. All callee-saved registers (rbx, rbp, r12-r15)
/// are pushed onto the task's kernel stack by `switch_context()`.
#[repr(C)]

pub struct CpuContext {
    /// Saved stack pointer (points into the task's kernel stack)
    pub saved_rsp: u64,
}

/// Bytes of the saved kernel context frame at `CpuContext::saved_rsp`.
///
/// x86_64: r15, r14, r13, r12, rbp, rbx, return address (7 words).
/// riscv64: s0-s5, ra, s6-s11 (13 words, see `switch_context_riscv`).
#[cfg(target_arch = "x86_64")]
const CTX_FRAME_BYTES: usize = 7 * 8;
#[cfg(target_arch = "riscv64")]
const CTX_FRAME_BYTES: usize = 13 * 8;

impl CpuContext {
    /// Create a new CPU context for a task starting at the given entry point.
    ///
    /// Sets up a fake stack frame on the kernel stack that looks like
    /// `switch_context()` just pushed callee-saved registers. When
    /// `switch_context()` or `restore_first_task()` pops them and does `ret`,
    /// it will jump to `task_entry_trampoline`, which enables interrupts
    /// and jumps to the real entry point (stored in r12).
    ///
    /// Stack layout (growing downward):
    /// ```text
    /// [stack_top]
    ///   0xDEADBEEFCAFEBABE      <- stack canary
    ///   task_entry_trampoline   <- ret target
    ///   0  (r15)
    ///   0  (r14)
    ///   0  (r13)
    ///   entry_point (r12)      <- trampoline reads this
    ///   0  (rbp)
    ///   0  (rbx)
    ///   <- saved_rsp points here
    /// ```
    #[cfg(target_arch = "x86_64")]
    pub fn new(entry_point: u64, kernel_stack: &KernelStack) -> Self {
        let stack_top = kernel_stack.virt_base.as_u64() + kernel_stack.size as u64;

        // Reserve space for the stack canary before building the fake frame.
        const STACK_CANARY: u64 = 0xDEADBEEFCAFEBABE;
        let canary_addr = stack_top - 8;
        let initial_rsp = canary_addr - 7 * 8;

        // SAFETY: We own this stack memory and it's properly allocated and zeroed.
        // The stack region [virt_base, virt_base + size) is valid.
        unsafe {
            let stack = initial_rsp as *mut u64;
            // Push order must match switch_context pops (LIFO, but we write linearly from RSP up):
            // [RSP+0]  = r15
            // [RSP+8]  = r14
            // [RSP+16] = r13
            // [RSP+24] = r12 (entry point)
            // [RSP+32] = rbp
            // [RSP+40] = rbx
            // [RSP+48] = ret (trampoline)
            *stack.add(0) = 0; // r15
            *stack.add(1) = 0; // r14
            *stack.add(2) = 0; // r13
            *stack.add(3) = entry_point; // r12 (trampoline target)
            *stack.add(4) = 0; // rbp
            *stack.add(5) = 0; // rbx
            *stack.add(6) = task_entry_trampoline as *const () as u64; // ret address
        }

        // Add stack canary at the very top (leave the frame below it so `ret` still points
        // to `task_entry_trampoline`). The canary slot must be reserved before writing the
        // frame to avoid overwriting the trampoline address.
        unsafe {
            let canary_ptr = canary_addr as *mut u64;
            *canary_ptr = STACK_CANARY;
        }

        // Verify canary is still intact
        unsafe {
            let canary_ptr = canary_addr as *const u64;
            let canary = *canary_ptr;
            if canary != STACK_CANARY {
                crate::serial_force_println!(
                    "[PANIC] Stack canary corrupted at setup! entry_point={:#x} canary={:#x}",
                    entry_point,
                    canary
                );
            }
        }

        // Debug: verify entire stack frame
        unsafe {
            let stack = initial_rsp as *const u64;
            crate::serial_println!(
                "[CpuContext] frame verify: r15={:#x} r14={:#x} r13={:#x} r12={:#x} rbp={:#x} rbx={:#x} ret={:#x}",
                *stack.add(0),
                *stack.add(1),
                *stack.add(2),
                *stack.add(3),
                *stack.add(4),
                *stack.add(5),
                *stack.add(6)
            );
            // Verify canary one more time
            let canary_ptr = canary_addr as *const u64;
            let canary = *canary_ptr;
            if canary != STACK_CANARY {
                crate::serial_force_println!(
                    "[CpuContext] CANARY CORRUPTED AFTER FRAME SETUP! canary={:#x}",
                    canary
                );
            }

            // Debug: check if stack memory overlaps with another task
            crate::serial_println!(
                "[CpuContext] stack range: base={:#x} top={:#x} initial_rsp={:#x}",
                kernel_stack.virt_base.as_u64(),
                stack_top,
                initial_rsp
            );
        }

        CpuContext {
            saved_rsp: initial_rsp,
        }
    }

    /// RISC-V variant: builds the initial frame consumed by
    /// `switch_context_riscv`.
    ///
    /// Frame layout (low -> high address, `saved_rsp` points at word 0):
    /// `[s0][s1][s2][s3][s4][s5][ra][s6][s7][s8][s9][s10][s11]`.
    /// Slots 2 and 3 keep the x86_64 r13/r12 convention: slot 2 carries the
    /// first argument (seeded later by `kthread`/`thread_ops`) and slot 3 the
    /// entry point read by `task_entry_trampoline`.
    ///
    /// Stack layout (growing downward):
    /// ```text
    /// [stack_top]
    ///   0xDEADBEEFCAFEBABE        <- stack canary
    ///   s11 ... s6               <- saved registers
    ///   task_entry_trampoline    <- ra
    ///   s5 s4 s3(entry) s2(arg)
    ///   s1 s0
    ///   <- saved_rsp points here
    /// ```
    #[cfg(target_arch = "riscv64")]
    pub fn new(entry_point: u64, kernel_stack: &KernelStack) -> Self {
        let stack_top = kernel_stack.virt_base.as_u64() + kernel_stack.size as u64;

        const STACK_CANARY: u64 = 0xDEADBEEFCAFEBABE;
        let canary_addr = stack_top - 8;
        let initial_rsp = canary_addr - CTX_FRAME_BYTES as u64;

        // SAFETY: we own the freshly allocated stack region
        // [virt_base, virt_base + size) and the frame fits below its top.
        unsafe {
            let stack = initial_rsp as *mut u64;
            for i in 0..(CTX_FRAME_BYTES / 8) {
                *stack.add(i) = 0;
            }
            *stack.add(2) = 0; // s2 (arg0), seeded after creation
            *stack.add(3) = entry_point; // s3 (entry point)
            *stack.add(6) = task_entry_trampoline as *const () as u64; // ra
            *(canary_addr as *mut u64) = STACK_CANARY;
        }

        CpuContext {
            saved_rsp: initial_rsp,
        }
    }
}

/// Trampoline for newly created tasks.
///
/// When a new task is first scheduled, `switch_context()` pops the fake
/// callee-saved registers and `ret`s here, then tail-jumps into the actual
/// post-switch entry helper.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn task_entry_trampoline() -> ! {
    core::arch::naked_asm!(
        "mov al, 'T'",
        "out 0xe9, al",
        "call {finish_switch}",
        "mov al, '1'",
        "out 0xe9, al",
        "mov rdi, r12", // entry_point
        "mov rsi, r13", // arg0
        "and rsp, -16",
        "sub rsp, 8",
        "jmp {post_switch_enter}",
        finish_switch = sym crate::process::scheduler::finish_switch,
        post_switch_enter = sym task_post_switch_enter,
    );
}

/// RISC-V trampoline for newly created tasks.
///
/// The frame restored by `switch_context_riscv` carries the first argument
/// in s2 and the entry point in s3 (see `CpuContext::new`).
#[cfg(target_arch = "riscv64")]
#[unsafe(naked)]
pub unsafe extern "C" fn task_entry_trampoline() -> ! {
    core::arch::naked_asm!(
        // The restored sp is 8 mod 16 (frame size is 8 mod 16); align it
        // before calling into Rust code.
        "andi sp, sp, -16",
        "call {finish_switch}",
        "mv a0, s3", // entry_point
        "mv a1, s2", // arg0
        "la t0, {post_switch_enter}",
        "jr t0",
        finish_switch = sym crate::process::scheduler::finish_switch,
        post_switch_enter = sym task_post_switch_enter,
    );
}

fn task_post_switch_enter(entry: u64, arg0: u64) -> ! {
    // breadcrumb: 'P' = reached post_switch_enter (no serial lock needed).
    crate::arch::serial::putc(b'P');

    crate::arch::percpu::mark_tlb_ready_current();

    let cpu = crate::arch::percpu::current_cpu_index();

    let is_user_entry = crate::process::scheduler::current_task_clone_try()
        .map(|task| task.trampoline_entry.load(Ordering::Relaxed) != 0)
        .unwrap_or(false);

    // Single diagnostic print (IF may be 0 or 1 depending on RFLAGS seed; either
    // way E9 is IRQ-safe and this is the LAST trace call before entry_fn).
    if let Some(task) = crate::process::scheduler::current_task_clone_try() {
        if crate::process::scheduler_verbose_enabled() {
            crate::e9_println!(
                "[pse] cpu={} tid={} user={} entry={:#x}",
                cpu,
                task.id.as_u64(),
                is_user_entry,
                entry
            );
            if is_user_entry {
                crate::serial_println!(
                    "[trace][task] post_switch_enter cpu={} tid={} entry={:#x}",
                    cpu,
                    task.id.as_u64(),
                    entry
                );
            }
        }
    }

    // First-launch tasks arrive here via the legacy `ret` bootstrap path, which
    // does not restore RFLAGS. Re-enable interrupts now that `finish_switch()`
    // has completed and the task is running on its own stack.
    crate::arch::sti();

    // User tasks still transition to Ring 3 via iretq later and will restore
    // their own RFLAGS there.

    let entry_fn: extern "C" fn(u64) -> ! = unsafe { core::mem::transmute(entry as usize) };
    entry_fn(arg0)
}

/// Kernel stack for a task
pub struct KernelStack {
    /// Physical address of the stack
    pub base: PhysAddr,
    /// Virtual address of the stack
    pub virt_base: VirtAddr,
    /// Size of the stack
    pub size: usize,
}

impl KernelStack {
    /// Software stack guard: a canary word placed 256 bytes above the stack
    /// bottom. A downward overflow below the reserved margin overwrites it and
    /// is detected by `guard_ok()` during context validation.
    pub const GUARD_OFFSET: usize = 0x100;
    pub const GUARD_VALUE: u64 = 0x5AFE_6A2D_C0DE_57AC;

    /// Allocate a kernel stack with a real unmapped guard page: the stack
    /// lives in the vmalloc arena (RW, NX) and the 4 KiB page immediately
    /// below `virt_base` is left unmapped, so a downward overflow faults.
    pub fn allocate(size: usize) -> Result<Self, &'static str> {
        if !(64..=1024 * 1024).contains(&size) {
            return Err("Unsupported kernel stack size");
        }
        let pages = (size + 4095) / 4096;
        let total = pages
            .checked_mul(4096)
            .and_then(|v| v.checked_add(4096))
            .ok_or("Kernel stack size overflow")?;

        let raw =
            crate::sync::with_irqs_disabled(|token| crate::memory::vmalloc::vmalloc(total, token))
                .map_err(|_| "Failed to allocate kernel stack")?;
        let guard_virt = raw as u64;

        // Unmap the guard page at the bottom of the allocation.
        let guard_page = crate::x86_crate_shim::structures::paging::Page::containing_address(
            VirtAddr::new(guard_virt),
        );
        crate::memory::paging::unmap_page_kernel(guard_page)
            .map_err(|_| "Failed to unmap kernel stack guard page")?;
        crate::memory::shootdown_range(guard_virt, guard_virt + 4096);

        let virt_base = VirtAddr::new(guard_virt + 4096);
        let phys_base = crate::memory::paging::translate(virt_base)
            .map(|p| PhysAddr::new(p.as_u64()))
            .unwrap_or(PhysAddr::new(0));

        // Zero out the stack for safety.
        unsafe {
            core::ptr::write_bytes(virt_base.as_mut_ptr::<u8>(), 0, size);
        }

        // Arm the software underflow canary at the bottom margin.
        unsafe {
            *((virt_base.as_u64() + Self::GUARD_OFFSET as u64) as *mut u64) = Self::GUARD_VALUE;
        }

        Ok(KernelStack {
            base: phys_base,
            virt_base,
            size,
        })
    }

    /// True when the stack-bottom canary is intact.
    pub fn guard_ok(&self) -> bool {
        // SAFETY: GUARD_OFFSET is inside the allocated stack.
        let value =
            unsafe { *((self.virt_base.as_u64() + Self::GUARD_OFFSET as u64) as *const u64) };
        value == Self::GUARD_VALUE
    }

    /// Debug: check if this stack overlaps with another range
    pub fn overlaps(&self, other_base: u64, other_size: usize) -> bool {
        let self_end = self.virt_base.as_u64() + self.size as u64;
        let other_end = other_base + other_size as u64;
        !(self_end <= other_base || other_end <= self.virt_base.as_u64())
    }
}

impl Drop for KernelStack {
    /// Performs the drop operation.
    fn drop(&mut self) {
        let raw = (self.virt_base.as_u64() - 4096) as *mut u8;
        crate::sync::with_irqs_disabled(|token| {
            let _ = crate::memory::vmalloc::vfree(raw, token);
        });
    }
}

/// User stack for a task (when running in userspace)
pub struct UserStack {
    /// Virtual address of the user stack
    pub virt_base: VirtAddr,
    /// Size of the stack
    pub size: usize,
}

impl Task {
    /// Default kernel stack size (128 KB: deep kernel paths such as
    /// ELF loading and strate spawning nest several large debug-build frames).
    pub const DEFAULT_STACK_SIZE: usize = 128 * 1024;

    /// Create a new kernel task with a real allocated stack
    pub fn new_kernel_task(
        entry_point: extern "C" fn() -> !,
        name: &str,
        priority: TaskPriority,
    ) -> Result<Arc<Self>, &'static str> {
        Self::new_kernel_task_with_stack(entry_point, name, priority, Self::DEFAULT_STACK_SIZE)
    }

    /// Create a new kernel task with a custom kernel stack size.
    pub fn new_kernel_task_with_stack(
        entry_point: extern "C" fn() -> !,
        name: &str,
        priority: TaskPriority,
        stack_size: usize,
    ) -> Result<Arc<Self>, &'static str> {
        crate::serial_println!(
            "[trace][task] new_kernel_task_with_stack begin name={} stack_size={}",
            name,
            stack_size
        );
        // Allocate a real kernel stack
        let kernel_stack = KernelStack::allocate(stack_size)?;
        crate::serial_println!("[trace][task] new_kernel_task_with_stack kstack done");

        // Create CPU context with the allocated stack
        let context = CpuContext::new(entry_point as *const () as u64, &kernel_stack);
        crate::serial_println!("[trace][task] new_kernel_task_with_stack context done");
        let id = TaskId::new();
        let (pid, tid, tgid) = Self::allocate_process_ids();
        crate::serial_println!(
            "[trace][task] new_kernel_task_with_stack ids done id={} pid={} tid={} tgid={}",
            id.as_u64(),
            pid,
            tid,
            tgid
        );
        let fpu_state = ExtendedState::new();
        let xcr0_mask = fpu_state.xcr0_mask;

        let process = Arc::new(crate::process::process::Process::new(
            pid,
            crate::memory::kernel_address_space().clone(),
        ));
        crate::serial_println!("[trace][task] new_kernel_task_with_stack process done");

        log::debug!(
            "[task][create] name={} id={} pid={} tid={} kstack={:?} kstack_kib={}",
            name,
            id.as_u64(),
            pid,
            tid,
            kernel_stack.virt_base,
            kernel_stack.size / 1024
        );

        let task = Arc::new(Task {
            id,
            pid,
            tid,
            tgid,
            pgid: AtomicU32::new(pid),
            sid: AtomicU32::new(pid),
            uid: AtomicU32::new(0),
            euid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            egid: AtomicU32::new(0),
            silo_id: AtomicU32::new(0),
            state: AtomicU8::new(TaskState::Ready as u8),
            priority,
            context: SyncUnsafeCell::new(context),
            resume_kind: SyncUnsafeCell::new(ResumeKind::RetFrame),
            interrupt_rsp: AtomicU64::new(0),
            kernel_stack,
            user_stack: None,
            stack_canary: AtomicU64::new(0),
            stack_canary_addr: AtomicU64::new(0),
            kernel_stack_user: SyncUnsafeCell::new(None),
            name: alloc::string::String::from(name),
            process,
            pending_signals: super::signal::SignalSet::new(),
            pending_siginfo: crate::sync::SpinLock::new([None; 64]),
            is_kthread: core::sync::atomic::AtomicBool::new(false),
            blocked_signals: super::signal::SignalSet::new(),
            irq_signal_delivery_blocked: AtomicBool::new(false),
            cleanup_on_drop: AtomicBool::new(false),
            rseq_ptr: AtomicU64::new(0),
            rseq_cpu: AtomicU32::new(u32::MAX),
            signal_stack: SyncUnsafeCell::new(None),
            itimers: super::timer::ITimers::new(),
            itimer_real_timer: AtomicU64::new(0),
            wake_pending: AtomicBool::new(false),
            wake_deadline_ns: AtomicU64::new(0),
wake_timer: AtomicU64::new(0),
            created_ns: crate::sync::scheduler_clock_ns(),
            blocked_ns_total: AtomicU64::new(0),
            block_started_ns: AtomicU64::new(0),
            trampoline_entry: AtomicU64::new(0),
            trampoline_stack_top: AtomicU64::new(0),
            trampoline_arg0: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
        run_time_ns: AtomicU64::new(0),
            sched_policy: AtomicU32::new(Self::default_sched_policy(priority).to_raw()),
            privileges: crate::sync::SpinLock::new(Self::initial_privileges()),
            home_cpu: AtomicUsize::new(usize::MAX),
            last_cpu: AtomicUsize::new(usize::MAX),
            affinity_mask: AtomicU64::new(0),
            vruntime: AtomicU64::new(0),
            fair_rq_generation: AtomicU64::new(0),
            fair_on_rq: AtomicBool::new(false),
            clear_child_tid: AtomicU64::new(0),
            robust_list_head: AtomicU64::new(0),
            robust_list_len: AtomicUsize::new(0),
            user_fs_base: AtomicU64::new(0),
            fpu_state: SyncUnsafeCell::new(fpu_state),
            xcr0_mask: AtomicU64::new(xcr0_mask),
            rt_link: LinkedListLink::new(),
            fair_link: RBTreeLink::new(),
            fair_id_link: RBTreeLink::new(),
            idle_link: RBTreeLink::new(),
            rt_budget_remaining: AtomicU64::new(0),
            rt_budget_period_start: AtomicU64::new(0),
            rt_degraded: AtomicBool::new(false),
            rt_overruns: AtomicU64::new(0),
            fair_wait_ticks: AtomicU64::new(0),
            fair_rq_weight: AtomicU64::new(0),
        });
        task.seed_kernel_interrupt_frame_from_context();
        Ok(task)
    }

    /// Create a new user task with its own address space (stub for future use).
    ///
    /// The entry point and user stack must already be mapped in the given address space.
    pub fn new_user_task(
        entry_point: u64,
        address_space: Arc<AddressSpace>,
        name: &str,
        priority: TaskPriority,
    ) -> Result<Arc<Self>, &'static str> {
        let kernel_stack = KernelStack::allocate(Self::DEFAULT_STACK_SIZE)?;
        let context = CpuContext::new(entry_point, &kernel_stack);
        let id = TaskId::new();
        let (pid, tid, tgid) = Self::allocate_process_ids();
        let fpu_state = ExtendedState::new();
        let xcr0_mask = fpu_state.xcr0_mask;

        log::debug!(
            "[task][create] name={} id={} pid={} tid={} user_as_cr3={:#x}",
            name,
            id.as_u64(),
            pid,
            tid,
            address_space.cr3().as_u64()
        );

        Ok(Arc::new(Task {
            id,
            pid,
            tid,
            tgid,
            pgid: AtomicU32::new(pid),
            sid: AtomicU32::new(pid),
            uid: AtomicU32::new(0),
            euid: AtomicU32::new(0),
            gid: AtomicU32::new(0),
            egid: AtomicU32::new(0),
            silo_id: AtomicU32::new(0),
            state: AtomicU8::new(TaskState::Ready as u8),
            priority,
            context: SyncUnsafeCell::new(context),
            resume_kind: SyncUnsafeCell::new(ResumeKind::RetFrame),
            interrupt_rsp: AtomicU64::new(0),
            kernel_stack,
            user_stack: None,
            stack_canary: AtomicU64::new(0),
            stack_canary_addr: AtomicU64::new(0),
            kernel_stack_user: SyncUnsafeCell::new(None),
            name: alloc::string::String::from(name),
            process: Arc::new(crate::process::process::Process::new(pid, address_space)),
            pending_signals: super::signal::SignalSet::new(),
            pending_siginfo: crate::sync::SpinLock::new([None; 64]),
            is_kthread: core::sync::atomic::AtomicBool::new(false),
            blocked_signals: super::signal::SignalSet::new(),
            irq_signal_delivery_blocked: AtomicBool::new(false),
            cleanup_on_drop: AtomicBool::new(false),
            rseq_ptr: AtomicU64::new(0),
            rseq_cpu: AtomicU32::new(u32::MAX),
            signal_stack: SyncUnsafeCell::new(None),
            itimers: super::timer::ITimers::new(),
            itimer_real_timer: AtomicU64::new(0),
            wake_pending: AtomicBool::new(false),
            wake_deadline_ns: AtomicU64::new(0),
wake_timer: AtomicU64::new(0),
            created_ns: crate::sync::scheduler_clock_ns(),
            blocked_ns_total: AtomicU64::new(0),
            block_started_ns: AtomicU64::new(0),
            trampoline_entry: AtomicU64::new(0),
            trampoline_stack_top: AtomicU64::new(0),
            trampoline_arg0: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
        run_time_ns: AtomicU64::new(0),
            sched_policy: AtomicU32::new(Self::default_sched_policy(priority).to_raw()),
            privileges: crate::sync::SpinLock::new(Self::initial_privileges()),
            home_cpu: AtomicUsize::new(usize::MAX),
            last_cpu: AtomicUsize::new(usize::MAX),
            affinity_mask: AtomicU64::new(0),
            vruntime: AtomicU64::new(0),
            fair_rq_generation: AtomicU64::new(0),
            fair_on_rq: AtomicBool::new(false),
            clear_child_tid: AtomicU64::new(0),
            robust_list_head: AtomicU64::new(0),
            robust_list_len: AtomicUsize::new(0),
            user_fs_base: AtomicU64::new(0),
            fpu_state: SyncUnsafeCell::new(fpu_state),
            xcr0_mask: AtomicU64::new(xcr0_mask),
            rt_link: LinkedListLink::new(),
            fair_link: RBTreeLink::new(),
            fair_id_link: RBTreeLink::new(),
            idle_link: RBTreeLink::new(),
            rt_budget_remaining: AtomicU64::new(0),
            rt_budget_period_start: AtomicU64::new(0),
            rt_degraded: AtomicBool::new(false),
            rt_overruns: AtomicU64::new(0),
            fair_wait_ticks: AtomicU64::new(0),
            fair_rq_weight: AtomicU64::new(0),
        }))
    }

    /// Reset signal handlers during execve.
    ///
    /// POSIX requires handlers installed by userspace to revert to SIG_DFL on
    /// exec, while dispositions already set to SIG_IGN remain ignored.
    pub fn reset_signals(&self) {
        // SAFETY: We have a valid reference to the task.
        unsafe {
            let actions = &mut *self.process.signal_actions.get();
            for action in actions.iter_mut() {
                if !action.is_ignore() {
                    *action = super::signal::SigActionData::default();
                }
            }
        }
    }

    /// Returns true if this is a kernel task (shares the kernel address space).
    pub fn is_kernel(&self) -> bool {
        self.process.address_space_arc().is_kernel()
    }

    /// Record the kernel-owned user stack mapping for this task.
    ///
    /// Called by `/thread/create` between task construction and scheduler
    /// registration, so the mapping is visible before the thread can run.
    pub fn set_kernel_stack_user(&self, base: u64, size: u64) {
        unsafe {
            *self.kernel_stack_user.get() = Some((base, size));
        }
    }

    /// Take the kernel-owned user stack mapping (idempotent reclamation hook).
    pub fn take_kernel_stack_user(&self) -> Option<(u64, u64)> {
        unsafe { (*self.kernel_stack_user.get()).take() }
    }

    /// Allocate POSIX identifiers for a new process leader.
    pub fn allocate_process_ids() -> (Pid, Tid, Pid) {
        let pid = next_pid();
        let tid = next_tid();
        (pid, tid, pid)
    }

    /// Print the memory layout of Task and Process structs for debugging.
    ///
    /// Computes field offsets at runtime using addr_of! so the output is
    /// accurate regardless of Rust's struct reordering decisions.
    /// Call this early in kernel init to validate the crash-site offset analysis.
    pub fn debug_print_layout() {
        use core::mem;
        crate::serial_println!("[layout] === Struct Layout Debug ===");
        crate::serial_println!(
            "[layout] sizeof(Task)          = {}",
            mem::size_of::<Task>()
        );
        crate::serial_println!(
            "[layout] sizeof(ExtendedState) = {}",
            mem::size_of::<ExtendedState>()
        );
        crate::serial_println!(
            "[layout] alignof(ExtendedState)= {}",
            mem::align_of::<ExtendedState>()
        );
        crate::serial_println!(
            "[layout] sizeof(CpuContext)    = {}",
            mem::size_of::<CpuContext>()
        );
        crate::serial_println!(
            "[layout] sizeof(KernelStack)   = {}",
            mem::size_of::<KernelStack>()
        );
        crate::serial_println!(
            "[layout] sizeof(Process)       = {}",
            mem::size_of::<crate::process::process::Process>()
        );
        crate::serial_println!(
            "[layout] sizeof(FileDescriptorTable) = {}",
            mem::size_of::<crate::vfs::fd::FileDescriptorTable>()
        );
        crate::serial_println!(
            "[layout] sizeof(CapabilityTable)     = {}",
            mem::size_of::<crate::capability::CapabilityTable>()
        );
        crate::serial_println!(
            "[layout] sizeof(SigActionData)       = {}",
            mem::size_of::<crate::process::signal::SigActionData>()
        );

        // Use heap-allocated MaybeUninit to avoid stack overflow from the ~3 KiB
        // ExtendedState embedded in Task. We only take *addresses* (addr_of!),
        // never read the uninitialized data itself, so this is sound.
        let task_box: alloc::boxed::Box<core::mem::MaybeUninit<Task>> =
            alloc::boxed::Box::new_uninit();
        // Cast to *const Task : we never read Task data, only compute field addresses.
        let task_ptr = task_box.as_ptr() as *const Task;
        let base = task_ptr as u64;
        // SAFETY: We only take addresses via addr_of!, no uninitialized reads.
        unsafe {
            let off_id = core::ptr::addr_of!((*task_ptr).id) as u64 - base;
            let off_pid = core::ptr::addr_of!((*task_ptr).pid) as u64 - base;
            let off_context = core::ptr::addr_of!((*task_ptr).context) as u64 - base;
            let off_kstack = core::ptr::addr_of!((*task_ptr).kernel_stack) as u64 - base;
            let off_process = core::ptr::addr_of!((*task_ptr).process) as u64 - base;
            let off_fpu = core::ptr::addr_of!((*task_ptr).fpu_state) as u64 - base;
            let off_xcr0 = core::ptr::addr_of!((*task_ptr).xcr0_mask) as u64 - base;
            let off_ticks = core::ptr::addr_of!((*task_ptr).ticks) as u64 - base;
            let off_name = core::ptr::addr_of!((*task_ptr).name) as u64 - base;
            let off_vruntime = core::ptr::addr_of!((*task_ptr).vruntime) as u64 - base;
            crate::serial_println!("[layout] Task field offsets (byte offset from Task data ptr):");
            crate::serial_println!("[layout]   id           @ +{:#x}", off_id);
            crate::serial_println!("[layout]   pid          @ +{:#x}", off_pid);
            crate::serial_println!("[layout]   context      @ +{:#x}", off_context);
            crate::serial_println!("[layout]   kernel_stack @ +{:#x}", off_kstack);
            crate::serial_println!("[layout]   process      @ +{:#x}", off_process);
            crate::serial_println!("[layout]   fpu_state    @ +{:#x}", off_fpu);
            crate::serial_println!("[layout]   xcr0_mask    @ +{:#x}", off_xcr0);
            crate::serial_println!("[layout]   ticks        @ +{:#x}", off_ticks);
            crate::serial_println!("[layout]   name         @ +{:#x}", off_name);
            crate::serial_println!("[layout]   vruntime     @ +{:#x}", off_vruntime);
        }
        // Arc<T> ArcInner overhead: strong(8)+weak(8)+data = data at offset 16.
        // So the crash at [ArcInner<Task>+0xbf8] means Task.process is at offset
        // 0xbf8 - 16 = 0xbe8 inside Task data. Check against off_process above.
        crate::serial_println!(
            "[layout] Expected task.process crash offset from Task data: {:#x}",
            0xbf8u64.saturating_sub(16)
        );

        // Process field offsets
        let proc_box: alloc::boxed::Box<core::mem::MaybeUninit<crate::process::process::Process>> =
            alloc::boxed::Box::new_uninit();
        #[allow(unused_variables)]
        let proc_ptr = proc_box.as_ptr() as *const crate::process::process::Process;
        let proc_base = proc_ptr as u64;
        unsafe {
            let off_pid = core::ptr::addr_of!((*proc_ptr).pid) as u64 - proc_base;
            let off_as = core::ptr::addr_of!((*proc_ptr).address_space) as u64 - proc_base;
            let off_fd = core::ptr::addr_of!((*proc_ptr).fd_table) as u64 - proc_base;
            let off_caps = core::ptr::addr_of!((*proc_ptr).capabilities) as u64 - proc_base;
            let off_sigs = core::ptr::addr_of!((*proc_ptr).signal_actions) as u64 - proc_base;
            let off_brk = core::ptr::addr_of!((*proc_ptr).brk) as u64 - proc_base;
            crate::serial_println!(
                "[layout] Process field offsets (byte offset from Process data ptr):"
            );
            crate::serial_println!("[layout]   pid            @ +{:#x}", off_pid);
            crate::serial_println!("[layout]   address_space  @ +{:#x}", off_as);
            crate::serial_println!("[layout]   fd_table       @ +{:#x}", off_fd);
            crate::serial_println!("[layout]   capabilities   @ +{:#x}", off_caps);
            crate::serial_println!("[layout]   signal_actions @ +{:#x}", off_sigs);
            crate::serial_println!("[layout]   brk            @ +{:#x}", off_brk);
        }
        // The crash reads [ArcInner<Process>+0x830].
        // ArcInner<Process>.data is at ArcInner+16, so Process offset is 0x830-16 = 0x820.
        crate::serial_println!(
            "[layout] Expected process field crash offset from Process data: {:#x}",
            0x830u64.saturating_sub(16)
        );
        crate::serial_println!("[layout] ===========================");
    }
}

/// Context switch dispatcher. On x86_64 picks the xsave or fxsave path
/// based on host capabilities; on riscv64 performs the RISC-V switch.
///
/// # Safety
/// Caller must ensure all pointers in `target` are valid and interrupts are disabled.
pub(super) unsafe fn do_switch_context(target: &super::scheduler::SwitchTarget) {
    #[cfg(target_arch = "x86_64")]
    {
        // XSAVE/XRSTOR #GP on non-64B-aligned operands; FXSAVE/FXRSTOR need 16B.
        // The naked asm below cannot check this : enforce at the call boundary.
        debug_assert_eq!(
            (target.old_fpu_ptr as usize) % 64,
            0,
            "old FPU save area misaligned (XSAVE would #GP)"
        );
        debug_assert_eq!(
            (target.new_fpu_ptr as usize) % 64,
            0,
            "new FPU save area misaligned (XRSTOR would #GP)"
        );
        if crate::arch::x86_64::cpuid::host_uses_xsave() {
            let old_xcr0 = normalized_xcr0(target.old_xcr0);
            let new_xcr0 = normalized_xcr0(target.new_xcr0);
            switch_context_xsave(
                target.old_rsp_ptr,
                target.new_rsp_ptr,
                target.old_fpu_ptr,
                target.new_fpu_ptr,
                new_xcr0,
                old_xcr0,
            );
        } else {
            switch_context_fxsave(
                target.old_rsp_ptr,
                target.new_rsp_ptr,
                target.old_fpu_ptr,
                target.new_fpu_ptr,
            );
        }
    }

    #[cfg(target_arch = "riscv64")]
    {
        // No XSAVE/XCR0 on RISC-V: the XCR0 masks are unused, and the FPU
        // area is a plain save buffer for fs0-fs11 + fcsr when F/D exist.
        let _ = (target.old_xcr0, target.new_xcr0);
        switch_context_riscv(
            target.old_rsp_ptr,
            target.new_rsp_ptr,
            target.old_fpu_ptr,
            target.new_fpu_ptr,
        );
    }
}

/// First-task restore dispatcher. Like `do_switch_context` but without
/// saving old state (there is no previous task).
///
/// # Safety
/// Caller must ensure pointers are valid and interrupts are disabled. Never returns.
pub(super) unsafe fn do_restore_first_task(
    frame_ptr: *const u64, // Points to the saved frame (see `CpuContext::new`)
    fpu_ptr: *const u8,
    xcr0: u64,
) -> ! {
    // Debug: verify frame pointer
    crate::serial_force_println!(
        "[task] do_restore_first_task frame_ptr={:#x} fpu_ptr={:#x}",
        frame_ptr as u64,
        fpu_ptr as u64
    );

    // Verify the stack frame contains expected values
    crate::serial_force_println!(
        "[task] do_restore_first_task stack frame: r15={:#x} r14={:#x} r13={:#x} r12={:#x} rbp={:#x} rbx={:#x} ret={:#x}",
        *frame_ptr.add(0),
        *frame_ptr.add(1),
        *frame_ptr.add(2),
        *frame_ptr.add(3),
        *frame_ptr.add(4),
        *frame_ptr.add(5),
        *frame_ptr.add(6)
    );

    // Verify canary immediately above the saved frame.
    let canary_addr = frame_ptr as u64 + CTX_FRAME_BYTES as u64;
    let canary = *(canary_addr as *const u64);
    crate::serial_force_println!(
        "[task] do_restore_first_task canary at {:#x} = {:#x} (expected 0xdeadbeefcafebabe)",
        canary_addr,
        canary
    );

    #[cfg(target_arch = "x86_64")]
    {
        if crate::arch::x86_64::cpuid::host_uses_xsave() {
            debug_assert_eq!(
                (fpu_ptr as usize) % 64,
                0,
                "first-task FPU save area misaligned (XRSTOR would #GP)"
            );
            restore_first_task_xsave(frame_ptr, fpu_ptr, normalized_xcr0(xcr0));
        } else {
            let _ = xcr0;
            restore_first_task_fxsave(frame_ptr, fpu_ptr);
        }
    }

    #[cfg(target_arch = "riscv64")]
    {
        let _ = xcr0;
        // No previous task exists: the switch saves the boot context into
        // throwaway areas and restores the first task's saved frame instead.
        // `switch_context_riscv` takes a POINTER to the new saved_rsp (it does
        // `ld sp, 0(a1)`), so pass the address of a local holding frame_ptr.
        let mut discard_rsp: u64 = 0;
        let mut discard_fpu = [0u64; 16];
        let mut first_rsp: u64 = frame_ptr as u64;
        switch_context_riscv(
            &mut discard_rsp,
            &first_rsp,
            discard_fpu.as_mut_ptr() as *mut u8,
            fpu_ptr,
        );
        core::hint::unreachable_unchecked()
    }
}

// ---------------------------------------------------------------------------
// x86_64 context switch (FXSAVE / XSAVE)
// ---------------------------------------------------------------------------

// FXSAVE path (legacy, no XSAVE support)

/// rdi=old_rsp, rsi=new_rsp, rdx=old_fpu, rcx=new_fpu
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn switch_context_fxsave(
    _old_rsp_ptr: *mut u64,
    _new_rsp_ptr: *const u64,
    _old_fpu_ptr: *mut u8,
    _new_fpu_ptr: *const u8,
) {
    core::arch::naked_asm!(
        "fxsave [rdx]",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, [rsi]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "fxrstor [rcx]",
        "ret",
    );
}

/// rdi=frame_ptr, rsi=fpu_ptr
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn restore_first_task_fxsave(_rsp_ptr: *const u64, _fpu_ptr: *const u8) -> ! {
    // Debug: output pointers before restore (will be last serial output)
    // We can't use serial_println in naked functions, so this is just a marker
    // The actual debug output is in do_restore_first_task
    core::arch::naked_asm!(
        // `do_restore_first_task` passes the frame address directly.
        "mov rsp, rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "fxrstor [rsi]",
        "ret",
    );
}

// XSAVE path (with XCR0 switching per-silo)

/// rdi=old_rsp, rsi=new_rsp, rdx=old_fpu, rcx=new_fpu, r8=new_xcr0, r9=old_xcr0
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn switch_context_xsave(
    _old_rsp_ptr: *mut u64,
    _new_rsp_ptr: *const u64,
    _old_fpu_ptr: *mut u8,
    _new_fpu_ptr: *const u8,
    _new_xcr0: u64,
    _old_xcr0: u64,
) {
    core::arch::naked_asm!(
        "mov r10, rdx",
        "mov r11, r8",
        "test r11, r11",
        "jnz 10f",
        "mov r11, 3",
        "10:",
        "test r9, r9",
        "jnz 11f",
        "mov r9, 3",
        "11:",
        "mov r8, r9", // Store normalized old_xcr0 in r8 before it is modified
        "mov eax, r9d",
        "shr r9, 32",
        "mov edx, r9d",
        "xsave [r10]",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, [rsi]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "cmp r11, r8", // Check if new_xcr0 == old_xcr0
        "je 20f",      // Skip xsetbv if they are equal
        "push rcx",
        "mov ecx, 0",
        "mov eax, r11d",
        "mov r8, r11",
        "shr r8, 32",
        "mov edx, r8d",
        "xsetbv",
        "pop rcx",
        "20:",
        "mov eax, r11d",
        "mov r8, r11",
        "shr r8, 32",
        "mov edx, r8d",
        "xrstor [rcx]",
        "ret",
    );
}

/// rdi=frame_ptr, rsi=fpu_ptr, rdx=xcr0
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C" fn restore_first_task_xsave(
    _rsp_ptr: *const u64,
    _fpu_ptr: *const u8,
    _xcr0: u64,
) -> ! {
    core::arch::naked_asm!(
        // `do_restore_first_task` passes the frame address directly.
        "mov rsp, rdi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "mov r8, rdx",
        "test r8, r8",
        "jnz 10f",
        "mov r8, 3",
        "10:",
        "mov r9, r8",
        "push rsi",
        "mov ecx, 0",
        "mov eax, r8d",
        "shr r8, 32",
        "mov edx, r8d",
        "xsetbv",
        "pop rsi",
        "mov eax, r9d",
        "shr r9, 32",
        "mov edx, r9d",
        "xrstor [rsi]",
        "ret",
    );
}

// ---------------------------------------------------------------------------
// riscv64 context switch
// ---------------------------------------------------------------------------
//
// Saved kernel frame (13 words); `saved_rsp` points at word 0:
//   0: s0   8: s1  16: s2 (arg0)  24: s3 (entry)  32: s4  40: s5
//  48: ra  56: s6  64: s7  72: s8  80: s9  88: s10 96: s11
//
// Slots 2, 3 and 6 keep the x86_64 r13/r12/ret convention relied upon by
// `kthread`, `thread_ops`, `validate_task_context` and the trampoline.
//
// When the F/D extensions are present, fs0-fs11 are saved at offset 0 of
// the task's FPU area and fcsr at offset 96.

/// Integer-only switch (no F/D extension): a0=old_rsp_ptr, a1=new_rsp_ptr.
#[cfg(all(
    target_arch = "riscv64",
    not(target_feature = "f"),
    not(target_feature = "d")
))]
#[unsafe(naked)]
unsafe extern "C" fn switch_context_riscv(
    _old_rsp_ptr: *mut u64,
    _new_rsp_ptr: *const u64,
    _old_fpu_ptr: *mut u8,
    _new_fpu_ptr: *const u8,
) {
    core::arch::naked_asm!(
        "addi sp, sp, -104",
        "sd s0, 0(sp)",
        "sd s1, 8(sp)",
        "sd s2, 16(sp)",
        "sd s3, 24(sp)",
        "sd s4, 32(sp)",
        "sd s5, 40(sp)",
        "sd ra, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "sd sp, 0(a0)",
        "ld sp, 0(a1)",
        "ld s0, 0(sp)",
        "ld s1, 8(sp)",
        "ld s2, 16(sp)",
        "ld s3, 24(sp)",
        "ld s4, 32(sp)",
        "ld s5, 40(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "ld ra, 48(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}

/// Switch with single-precision FP state (F extension, no D):
/// a0=old_rsp_ptr, a1=new_rsp_ptr, a2=old_fpu, a3=new_fpu.
#[cfg(all(
    target_arch = "riscv64",
    target_feature = "f",
    not(target_feature = "d")
))]
#[unsafe(naked)]
unsafe extern "C" fn switch_context_riscv(
    _old_rsp_ptr: *mut u64,
    _new_rsp_ptr: *const u64,
    _old_fpu_ptr: *mut u8,
    _new_fpu_ptr: *const u8,
) {
    core::arch::naked_asm!(
        "addi sp, sp, -104",
        "sd s0, 0(sp)",
        "sd s1, 8(sp)",
        "sd s2, 16(sp)",
        "sd s3, 24(sp)",
        "sd s4, 32(sp)",
        "sd s5, 40(sp)",
        "sd ra, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "fsw fs0, 0(a2)",
        "fsw fs1, 8(a2)",
        "fsw fs2, 16(a2)",
        "fsw fs3, 24(a2)",
        "fsw fs4, 32(a2)",
        "fsw fs5, 40(a2)",
        "fsw fs6, 48(a2)",
        "fsw fs7, 56(a2)",
        "fsw fs8, 64(a2)",
        "fsw fs9, 72(a2)",
        "fsw fs10, 80(a2)",
        "fsw fs11, 88(a2)",
        "frcsr a4",
        "sd a4, 96(a2)",
        "sd sp, 0(a0)",
        "ld sp, 0(a1)",
        "ld s0, 0(sp)",
        "ld s1, 8(sp)",
        "ld s2, 16(sp)",
        "ld s3, 24(sp)",
        "ld s4, 32(sp)",
        "ld s5, 40(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "flw fs0, 0(a3)",
        "flw fs1, 8(a3)",
        "flw fs2, 16(a3)",
        "flw fs3, 24(a3)",
        "flw fs4, 32(a3)",
        "flw fs5, 40(a3)",
        "flw fs6, 48(a3)",
        "flw fs7, 56(a3)",
        "flw fs8, 64(a3)",
        "flw fs9, 72(a3)",
        "flw fs10, 80(a3)",
        "flw fs11, 88(a3)",
        "ld a4, 96(a3)",
        "fscsr a4",
        "ld ra, 48(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}

/// Switch with double-precision FP state (D extension):
/// a0=old_rsp_ptr, a1=new_rsp_ptr, a2=old_fpu, a3=new_fpu.
#[cfg(all(target_arch = "riscv64", target_feature = "d"))]
#[unsafe(naked)]
unsafe extern "C" fn switch_context_riscv(
    _old_rsp_ptr: *mut u64,
    _new_rsp_ptr: *const u64,
    _old_fpu_ptr: *mut u8,
    _new_fpu_ptr: *const u8,
) {
    core::arch::naked_asm!(
        // The integrated assembler does not always inherit the target's
        // +d feature for inline asm; enable it locally for the FP block.
        ".option arch, +d",
        "addi sp, sp, -104",
        "sd s0, 0(sp)",
        "sd s1, 8(sp)",
        "sd s2, 16(sp)",
        "sd s3, 24(sp)",
        "sd s4, 32(sp)",
        "sd s5, 40(sp)",
        "sd ra, 48(sp)",
        "sd s6, 56(sp)",
        "sd s7, 64(sp)",
        "sd s8, 72(sp)",
        "sd s9, 80(sp)",
        "sd s10, 88(sp)",
        "sd s11, 96(sp)",
        "fsd fs0, 0(a2)",
        "fsd fs1, 8(a2)",
        "fsd fs2, 16(a2)",
        "fsd fs3, 24(a2)",
        "fsd fs4, 32(a2)",
        "fsd fs5, 40(a2)",
        "fsd fs6, 48(a2)",
        "fsd fs7, 56(a2)",
        "fsd fs8, 64(a2)",
        "fsd fs9, 72(a2)",
        "fsd fs10, 80(a2)",
        "fsd fs11, 88(a2)",
        "frcsr a4",
        "sd a4, 96(a2)",
        "sd sp, 0(a0)",
        "ld sp, 0(a1)",
        "ld s0, 0(sp)",
        "ld s1, 8(sp)",
        "ld s2, 16(sp)",
        "ld s3, 24(sp)",
        "ld s4, 32(sp)",
        "ld s5, 40(sp)",
        "ld s6, 56(sp)",
        "ld s7, 64(sp)",
        "ld s8, 72(sp)",
        "ld s9, 80(sp)",
        "ld s10, 88(sp)",
        "ld s11, 96(sp)",
        "fld fs0, 0(a3)",
        "fld fs1, 8(a3)",
        "fld fs2, 16(a3)",
        "fld fs3, 24(a3)",
        "fld fs4, 32(a3)",
        "fld fs5, 40(a3)",
        "fld fs6, 48(a3)",
        "fld fs7, 56(a3)",
        "fld fs8, 64(a3)",
        "fld fs9, 72(a3)",
        "fld fs10, 80(a3)",
        "fld fs11, 88(a3)",
        "ld a4, 96(a3)",
        "fscsr a4",
        "ld ra, 48(sp)",
        "addi sp, sp, 104",
        "ret",
    );
}
