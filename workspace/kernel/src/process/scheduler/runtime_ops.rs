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

use super::*;

static FINISH_INTERRUPT_TRACE_BUDGET: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(32);

/// Put the current task to sleep until at least `ticks` scheduler ticks pass.
/// Unlike `yield_task`, this removes the task from the runnable queue while it
/// waits, so periodic kernel workers do not keep a CPU busy when idle.
pub fn sleep_current_task_ticks(ticks: u64) {
    if ticks == 0 {
        yield_task();
        return;
    }
    sleep_ns(ticks.saturating_mul(crate::arch::timer::NS_PER_TICK));
}

/// Sleep the current task for at least `duration_ns` nanoseconds.
pub fn sleep_ns(duration_ns: u64) {
    if duration_ns == 0 {
        yield_task();
        return;
    }
    let Some(task) = current_task_clone() else {
        yield_task();
        return;
    };
    let deadline = super::now_ns().saturating_add(duration_ns);
    crate::process::timeout::arm(&task, deadline);
    while super::now_ns() < deadline {
        block_current_task();
    }
    crate::process::timeout::disarm(&task);
}

/// Initialize the scheduler
pub fn init_scheduler() {
    // Build scheduler state only for CPUs that are actually online. Indexing
    // `0..cpu_count` is wrong: CPU indices are sparse, so that range can
    // include offline slots and omit live ones.
    let mut online = [0usize; crate::arch::percpu::MAX_CPUS];
    let mut cpu_count = crate::arch::percpu::online_cpu_indices(&mut online);
    if cpu_count == 0 {
        // The BSP (0) is always online; keep the scheduler usable if the mask
        // is not published yet.
        online[0] = 0;
        cpu_count = 1;
    }
    crate::serial_println!(
        "[trace][sched] init_scheduler enter online_cpus={}",
        cpu_count
    );
    // Build the scheduler outside the global scheduler lock to avoid
    // lock-order inversions (`GLOBAL_SCHED_STATE -> allocator`) during task/stack
    // allocation in `GlobalSchedState::new`.
    let new_sched = GlobalSchedState::new();
    // Initialize per-CPU scheduler state for each online CPU.
    for &i in &online[..cpu_count] {
        let cpu_sched = super::core_impl::create_cpu_scheduler(i);
        *LOCAL_SCHEDULERS[i].lock() = Some(cpu_sched);
    }
    crate::serial_println!("[trace][sched] init_scheduler new() done");

    // Race/corruption diagnostic: register scheduler lock for E9 LOCK-A/LOCK-R traces.
    crate::sync::debug_set_trace_lock_addr(debug_scheduler_lock_addr());

    let mut scheduler = GLOBAL_SCHED_STATE.lock();
    *scheduler = Some(new_sched);
    drop(scheduler); // Release the lock

    // Only initialize legacy PIT if APIC timer is not active
    if !timer::is_apic_timer_active() {
        timer::init_pit(timer::TIMER_HZ as u32);
        log::info!("Scheduler: using legacy PIT timer ({}Hz)", timer::TIMER_HZ);
    } else {
        log::info!("Scheduler: using APIC timer ({}Hz)", timer::TIMER_HZ);
    }
    crate::serial_println!("[trace][sched] init_scheduler exit");
}

/// Add a task to the scheduler
pub fn add_task(task: Arc<Task>) {
    let tid = task.id;
    // Task creation can be frequent (watchdog respawns, exec). Keep the
    // diagnostics but only emit them when scheduler tracing is requested.
    let verbose = crate::process::scheduler_verbose_enabled();
    if verbose {
        crate::serial_force_println!(
            "[trace][sched] add_task enter tid={} name={}",
            tid.as_u64(),
            task.name
        );
        crate::serial_force_println!(
            "[trace][sched] lock addrs sched={:#x} slab={:#x} buddy={:#x}",
            crate::process::scheduler::debug_scheduler_lock_addr(),
            crate::memory::heap::debug_slab_lock_addr(),
            crate::memory::buddy::debug_buddy_lock_addr()
        );
    }
    let mut spins = 0usize;
    let mut scheduler = loop {
        if let Some(guard) = GLOBAL_SCHED_STATE.try_lock() {
            break guard;
        }
        spins = spins.saturating_add(1);
        if spins == 2_000_000 {
            crate::serial_force_println!(
                "[trace][sched] add_task waiting lock tid={} owner_cpu={}",
                tid.as_u64(),
                GLOBAL_SCHED_STATE.owner_cpu()
            );
            spins = 0;
        }
        core::hint::spin_loop();
    };
    let ipi_to_cpu = if let Some(ref mut sched) = *scheduler {
        if verbose {
            crate::serial_force_println!(
                "[trace][sched] add_task lock acquired tid={}",
                tid.as_u64()
            );
            crate::serial_force_println!(
                "[trace][sched] add_task scheduler present tid={}",
                tid.as_u64()
            );
        }
        let ipi = sched.add_task(task);
        if verbose {
            crate::serial_force_println!("[trace][sched] add_task done tid={}", tid.as_u64());
        }
        ipi
    } else {
        if verbose {
            crate::serial_force_println!(
                "[trace][sched] add_task scheduler missing tid={}",
                tid.as_u64()
            );
        }
        None
    };
    drop(scheduler);
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
}

/// Add a task and register a parent/child relation.
pub fn add_task_with_parent(task: Arc<Task>, parent: TaskId) {
    let ipi_to_cpu = {
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            sched.add_task_with_parent(task, parent)
        } else {
            None
        }
    };
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
}

/// Start the scheduler (called from kernel_main)
///
/// Picks the first task and starts running it. Never returns.
pub fn schedule() -> ! {
    let cpu_index = current_cpu_index();
    schedule_on_cpu(cpu_index)
}

/// Performs the schedule on cpu operation.
pub fn schedule_on_cpu(cpu_index: usize) -> ! {
    crate::e9_println!("BD-ENTER cpu={}", cpu_index);
    // TEMP DEBUG raw pulse: BD-ENTER via raw marks too (formatted E9 may be silent).

    crate::e9_mark!(b'B');
    crate::e9_mark!(b'D');

    // Disable interrupts for the entire critical section.
    //
    // On the BSP, IF may be 1 (interrupts were enabled in Phase 9).
    // Without CLI, a timer interrupt between `pick_next_task` (which sets
    // `current_task`) and `restore_first_task` would let `maybe_preempt()`
    // call `switch_context` on the *init stack*, corrupting the task's
    // `saved_rsp` and creating an infinite loop.
    //
    // APs already arrive here with IF=0 (from the trampoline), but the
    // explicit CLI makes the contract clear for all callers.
    //
    // Interrupts are re-enabled by the RFLAGS seed (0x202, IF=1) stored in
    // each task's bootstrap interrupt frame, so no explicit sti() is needed.
    crate::arch::cli();

    // APs may arrive here before the BSP has called init_scheduler().
    // Spin-wait (releasing the lock each iteration) until the scheduler
    // is initialized, then pick the first task.
    let mut wait_iters: u64 = 0;
    let first_task = loop {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref _sched) = *scheduler {
            if wait_iters > 0 {
                crate::e9_println!("BD first_task cpu={} waited={}", cpu_index, wait_iters);
            }
            drop(scheduler);
            // Pick first task via LOCAL per-CPU state. CPU indices are sparse:
            // never assume `cpu_index` is backed by a scheduler slot.
            let idx = if super::cpu_has_scheduler(cpu_index) {
                cpu_index
            } else if super::cpu_has_scheduler(0) {
                log::error!(
                    "[sched] schedule_on_cpu: cpu {} is offline or uninitialized; falling back to cpu 0",
                    cpu_index
                );
                0
            } else {
                // No usable scheduler anywhere: halt this CPU instead of
                // spinning forever on a dead slot.
                log::error!(
                    "[sched] schedule_on_cpu: no online CPU has a scheduler (cpu={})",
                    cpu_index
                );
                loop {
                    crate::arch::hlt();
                }
            };

            crate::e9_mark!(b'M');

            lockdep_acquire(LockRank::Local, Some(idx));
            let mut local = LOCAL_SCHEDULERS[idx].lock();

            crate::e9_mark!(b'N');

            if let Some(ref mut cpu) = *local {
                let task = super::core_impl::pick_next_task_local(cpu, idx);
                drop(local);
                lockdep_release(LockRank::Local);
                break task;
            }
            // LOCAL not ready yet : drop and spin, but never silently.
            drop(local);
            lockdep_release(LockRank::Local);
            wait_iters = wait_iters.saturating_add(1);
            if wait_iters == 1 || (wait_iters % 1_000_000 == 0 && wait_iters > 0) {
                log::error!(
                    "[sched] schedule_on_cpu: cpu {} scheduler slot empty; retrying",
                    idx
                );
            }
            core::hint::spin_loop();
            continue;
        }
        // Drop lock before spinning so the BSP can initialize the scheduler.
        drop(scheduler);
        wait_iters = wait_iters.saturating_add(1);
        if wait_iters == 1 || (wait_iters % 1_000_000 == 0 && wait_iters > 0) {
            crate::e9_println!("BD-WAIT cpu={} iters={}", cpu_index, wait_iters);
        }
        core::hint::spin_loop();
    }; // Lock is released here before jumping to first task

    crate::e9_mark!(b'R');

    super::task_ops::flush_deferred_silo_cleanups();

    crate::e9_mark!(b'r');

    // NOTE: serial_force_println! (formatted format_args!) hangs in this kernel build
    // (known vtable issue). Raw E9 marks only in the scheduler hot path.

    // Set TSS.rsp0 and SYSCALL kernel RSP for the first task
    {
        let stack_top =
            first_task.kernel_stack.virt_base.as_u64() + first_task.kernel_stack.size as u64;
        crate::arch::tss::set_kernel_stack(crate::arch::xshim::VirtAddr::new(stack_top));
        crate::arch::syscall::set_kernel_rsp(stack_top);

        crate::e9_mark!(b'S');

        crate::serial_force_println!(
            "[trace][sched] schedule_on_cpu stacks set cpu={} rsp0={:#x}",
            cpu_index,
            stack_top
        );
    }

    // Switch to the first task's address space (no-op for kernel tasks)
    // SAFETY: The first task's address space is valid (kernel AS at boot).

    crate::e9_mark!(b'U');

    if let Err(e) = validate_task_context(&first_task) {
        panic!(
            "scheduler: invalid first task '{}' (id={:?}): {}",
            first_task.name, first_task.id, e
        );
    }
    crate::serial_force_println!(
        "[trace][sched] schedule_on_cpu first_task ctx valid cpu={} tid={}",
        cpu_index,
        first_task.id.as_u64()
    );
    unsafe {
        first_task.process.address_space_arc().switch_to();
    }

    crate::e9_mark!(b'K');

    // Jump to the first task (never returns)
    // SAFETY: The context was set up by CpuContext::new with a valid stack frame.
    // Interrupts are disabled; the trampoline's `sti` re-enables them.

    unsafe {
        crate::e9_mark!(b'L');
        // Pass the stack frame pointer (saved_rsp points TO the frame, not the context struct)
        let frame_ptr = (*first_task.context.get()).saved_rsp as *const u64;
        crate::process::task::do_restore_first_task(
            frame_ptr,
            first_task.fpu_state.get() as *const u8,
            first_task
                .xcr0_mask
                .load(core::sync::atomic::Ordering::Relaxed),
        );
    }
}

/// Called immediately after a context switch completes (in the new task's context).
/// This safely re-queues the previously running task now that its state is fully saved.
///
/// Mirrors Redox switch_finish_hook: minimal work, no serial (avoids lock contention).
pub fn finish_switch() {
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::CTX_SWITCH_TSC,
        &super::perf_counters::CTX_SWITCH_COUNT,
    );
    let cpu_index = current_cpu_index();
    let mut task_to_drop: (Option<Arc<Task>>, Option<Arc<Task>>) = (None, None);
    {
        // Lock order: LOCAL only (rank 4).
        // The LOCAL lock is expected to be free here: it was released before
        // the context switch and this CPU has IRQs disabled. A bounded wait
        // turns a stuck/corrupted lock into a diagnosable panic instead of a
        // silent hang (mirrors finish_interrupt_switch).
        const MAX_FS_SPINS: usize = 50_000_000;
        let mut spins = 0usize;
        let mut guard = loop {
            if let Some(g) = LOCAL_SCHEDULERS[cpu_index].try_lock_no_irqsave() {
                break g;
            }
            spins = spins.saturating_add(1);
            if spins >= MAX_FS_SPINS {
                crate::e9_println!(
                    "[BUG] finish_switch: LOCAL lock not released after {} spins, cpu={}",
                    spins,
                    cpu_index
                );
                panic!(
                    "finish_switch: LOCAL lock stuck after {} spins on cpu {}",
                    spins, cpu_index
                );
            }
            if spins % 1_000_000 == 0 {
                #[cfg(target_arch = "x86_64")]
                crate::e9_mark!(b'W');
            }
            core::hint::spin_loop();
        };
        if let Some(ref mut cpu) = *guard {
            if let Some(ref task) = cpu.current_task {
                unsafe { task.process.address_space_arc().switch_to() };
            }
            let (drop_task, stale_requeue) = super::core_impl::drain_post_switch_local(cpu, true);
            task_to_drop = (drop_task, stale_requeue);
        }
    }

    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    crate::syscall::linux::sync_current_rseq_cpu();

    // Process deferred work raised by the timer interrupt.
    // This is a safe point: we're on the new task's kernel stack with no
    // scheduler locks held. Deferred work items (interval timers, wake
    // deadlines, per-task accounting) acquire locks internally via try_lock.
    super::deferred_work::process_deferred_work();

    // Debug invariant check after every context switch completes.
    // Uses try_lock to avoid blocking; validates that task containers
    // are consistent (no task in two places, no orphaned zombies, etc.).
    super::validate_scheduler_invariants();

    let (drop_task, stale_requeue) = task_to_drop;
    super::task_ops::defer_or_drop_dead_task(drop_task);
    super::task_ops::defer_or_drop_dead_task(stale_requeue);
    super::task_ops::flush_deferred_silo_cleanups();
}

/// Finalize a preemption-driven switch once the raw timer stub has already
/// moved onto the next task's kernel stack.
///
/// This mirrors Redox's `switch_finish_hook` and Maestro's `switch_finish`:
/// requeue/drop of the old task happens only after the architectural switch is
/// complete, so another CPU cannot steal the old task while its FPU/stack state
/// is still in flight.
pub fn finish_interrupt_switch() {
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::CTX_SWITCH_TSC,
        &super::perf_counters::CTX_SWITCH_COUNT,
    );
    let cpu_index = current_cpu_index();
    let should_trace = FINISH_INTERRUPT_TRACE_BUDGET
        .try_update(
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Relaxed,
            |budget| budget.checked_sub(1),
        )
        .is_ok();
    let entry_rsp0 = crate::arch::tss::kernel_stack_for(cpu_index)
        .map(|addr| addr.as_u64())
        .unwrap_or(0);
    if should_trace {
        crate::e9_println!("[ifs-enter] cpu={} rsp0={:#x}", cpu_index, entry_rsp0);
    }

    // Spin until GLOBAL_SCHED_STATE is available (released by maybe_preempt_from_interrupt
    // before returning to this assembly stub).  We must not block with IRQs enabled
    // because we are still inside the timer interrupt handler.  try_lock_no_irqsave
    // requires IRQs already disabled, which is guaranteed here.
    //
    // The spin is bounded: if the lock is not released within MAX_IFS_SPINS
    // iterations something is fundamentally broken (holder deadlocked, or
    // lock corruption).  Panic so we get a stack trace instead of a silent
    // hang.
    // This is around few seconds on recent CPU.

    // Use LOCAL lock : no spinning on GLOBAL_SCHED_STATE. The LOCAL lock for this CPU
    // is released quickly by maybe_preempt_from_interrupt before we get here.
    const MAX_IFS_SPINS: usize = 50_000_000;
    let mut task_to_drop: (Option<Arc<Task>>, Option<Arc<Task>>) = (None, None);
    let mut spins = 0usize;
    loop {
        if let Some(mut guard) = LOCAL_SCHEDULERS[cpu_index].try_lock_no_irqsave() {
            if let Some(ref mut cpu) = *guard {
                // REQUEUE OLD TASK FIRST (while current AS is still active/stable).
                // `take_drop: true` so the dead task's `Arc` (and its kernel
                // stack) is not retained forever; it is dropped after the LOCAL
                // guard is released, below.
                task_to_drop = super::core_impl::drain_post_switch_local(cpu, true);

                // NOW SWITCH TO NEW ADDRESS SPACE
                if let Some(ref task) = cpu.current_task {
                    let task_stack_top =
                        task.kernel_stack.virt_base.as_u64() + task.kernel_stack.size as u64;
                    if should_trace {
                        crate::e9_println!(
                            "[ifs-task] cpu={} tid={} rsp0={:#x} expected={:#x}",
                            cpu_index,
                            task.id.as_u64(),
                            entry_rsp0,
                            task_stack_top
                        );
                    }
                    if should_trace && entry_rsp0 != 0 && entry_rsp0 != task_stack_top {
                        crate::e9_println!(
                            "[ifs-rsp0-mismatch] cpu={} tid={} rsp0={:#x} expected={:#x}",
                            cpu_index,
                            task.id.as_u64(),
                            entry_rsp0,
                            task_stack_top
                        );
                    }
                    unsafe { task.process.address_space_arc().switch_to() };
                }
            }
            break;
        }
        spins = spins.saturating_add(1);
        if spins >= MAX_IFS_SPINS {
            crate::e9_println!(
                "[BUG] finish_interrupt_switch: LOCAL lock not released after {} spins, cpu={}",
                spins,
                cpu_index
            );
            panic!(
                "finish_interrupt_switch: LOCAL lock stuck after {} spins on cpu {}",
                spins, cpu_index
            );
        }
        core::hint::spin_loop();
    }

    crate::syscall::linux::sync_current_rseq_cpu();

    // Process deferred work raised by the timer interrupt.
    // Safe point: we're on the new task's kernel stack with no scheduler
    // locks held. This handles interval timers, wake deadlines, and
    // per-task accounting that were deferred from the hardirq handler.
    super::deferred_work::process_deferred_work();

    // No scheduler lock held here: safe to drop the old task's `Arc` (its
    // kernel stack is freed by `KernelStack::drop`). Killed-while-running
    // tasks are deferred to the normal cleanup drain.
    let (drop_task, stale_requeue) = task_to_drop;
    super::task_ops::defer_or_drop_dead_task(drop_task);
    super::task_ops::defer_or_drop_dead_task(stale_requeue);
    super::task_ops::flush_deferred_silo_cleanups();
}

/// Yield the current task to allow other tasks to run (cooperative).
///
/// Disables interrupts around the scheduler lock to prevent deadlock
/// with the timer handler's `maybe_preempt()`.
///
/// Returns immediately (no-op) if preemption is disabled on this CPU.
pub fn yield_task() {
    // Respect the preemption guard: if a `PreemptGuard` is held, do nothing.
    if !percpu::is_preemptible() {
        return;
    }
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::SCHED_YIELD_TSC,
        &super::perf_counters::SCHED_YIELD_COUNT,
    );

    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();

    // Lock order: LOCAL only (rank 4).
    let switch_target = {
        lockdep_acquire(LockRank::Local, Some(cpu_index));
        let mut local = LOCAL_SCHEDULERS[cpu_index].lock();
        let target = if let Some(ref mut cpu) = *local {
            super::core_impl::yield_cpu_local(cpu, cpu_index)
        } else {
            None
        };
        lockdep_release(LockRank::Local);
        target
    }; // Lock released here, before the actual context switch

    if let Some(ref target) = switch_target {
        // SAFETY: no scheduler locks held, interrupts disabled.
        unsafe {
            crate::process::task::do_switch_context(target);
        }
        // finish_switch() processes deferred work internally.
        finish_switch();
    }

    restore_flags(saved_flags);
}

/// Force a context switch away from the current task, unconditionally.
///
/// Unlike [`yield_task`], this function **ignores the preemption guard**.
/// It must only be called from [`super::task_ops::exit_current_task`] after:
///
/// 1. The task has been marked [`TaskState::Dead`].
/// 2. All scheduler locks have been released.
/// 3. No spinlock-guarded per-CPU data is being accessed by this task.
///
/// At that point the preempt_count is irrelevant : the task will never run
/// again, so bypassing the guard is both safe and necessary to prevent the
/// dead task from spinning in a `hlt()` loop.
pub fn yield_dead_task() {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();

    let switch_target = {
        lockdep_acquire(LockRank::Local, Some(cpu_index));
        let mut local = LOCAL_SCHEDULERS[cpu_index].lock();
        let target = if let Some(ref mut cpu) = *local {
            super::core_impl::yield_cpu_local(cpu, cpu_index)
        } else {
            None
        };
        drop(local);
        lockdep_release(LockRank::Local);
        target
    }; // Lock released before the context switch.

    if let Some(ref target) = switch_target {
        // SAFETY: Pointers are valid (Arc<Task> contexts kept alive by the
        // scheduler).  Interrupts are disabled via save_flags_and_cli().
        unsafe {
            crate::process::task::do_switch_context(target);
        }
        finish_switch();
    }

    restore_flags(saved_flags);
}

#[inline]
fn interrupt_frame_fits(task: &Arc<Task>, rsp: u64) -> bool {
    let stack_base = task.kernel_stack.virt_base.as_u64();
    let stack_top = stack_base + task.kernel_stack.size as u64;
    let frame_size = core::mem::size_of::<crate::syscall::SyscallFrame>() as u64;
    rsp & 7 == 0 && rsp >= stack_base && rsp.saturating_add(frame_size) <= stack_top
}

#[derive(Clone, Copy)]
struct IretFrameInfo {
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

/// Read the hardware return portion of a saved SyscallFrame. The caller must
/// first prove that the complete frame lies inside the task's kernel stack.
#[inline]
fn read_iret_frame(rsp: u64) -> IretFrameInfo {
    let word = |index: usize| unsafe { core::ptr::read_unaligned((rsp as *const u64).add(index)) };
    IretFrameInfo {
        rip: word(15),
        cs: word(16),
        rflags: word(17),
        rsp: word(18),
        ss: word(19),
    }
}

/// Validate an interrupt frame saved by the Ring-3 LAPIC timer path before
/// the naked trampoline pivots stacks and executes IRETQ.
fn validate_iret_frame(frame: IretFrameInfo) -> Result<(), &'static str> {
    let user_top = 0x0000_8000_0000_0000u64;
    if frame.rip == 0 || frame.rip >= user_top {
        return Err("iret RIP is not a nonzero user-canonical address");
    }
    if frame.rsp == 0 || frame.rsp >= user_top {
        return Err("iret RSP is not a nonzero user-canonical address");
    }
    if frame.cs != crate::arch::gdt::user_code_selector().0 as u64 {
        return Err("iret CS is not the current CPU's user code selector");
    }
    if frame.ss != crate::arch::gdt::user_data_selector().0 as u64 {
        return Err("iret SS is not the current CPU's user data selector");
    }
    if frame.rflags & 0x2 == 0 {
        return Err("iret RFLAGS reserved bit 1 is clear");
    }
    Ok(())
}

/// Called from the timer interrupt handler (or a resched IPI) to potentially
/// preempt the current task.
///
/// This is safe to call from interrupt context because:
/// 1. IF is already cleared by the CPU when entering the interrupt.
/// 2. We use `try_lock()` - if the scheduler is already locked
///    (e.g., `yield_task()` is in progress), we simply skip preemption
///    for this tick.
/// 3. We honour the `PreemptGuard`: if preemption is disabled, we return.
pub fn maybe_preempt() {
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::SCHED_PREEMPT_TSC,
        &super::perf_counters::SCHED_PREEMPT_COUNT,
    );
    let cpu_index = current_cpu_index();
    if cpu_is_valid(cpu_index) {
        RESCHED_IPI_PENDING[cpu_index].store(false, Ordering::Release);
    }

    // Honour the preemption guard - never preempt a section that asked for it.
    if !percpu::is_preemptible() {
        return;
    }

    // Lock order: LOCAL only (rank 4). No GLOBAL, BLOCKED, or IDENTITY.
    let switch_target = {
        lockdep_acquire(LockRank::Local, Some(cpu_index));
        let mut guard = match LOCAL_SCHEDULERS[cpu_index].try_lock_no_irqsave() {
            Some(g) => g,
            None => {
                lockdep_release(LockRank::Local);
                note_try_lock_fail_on_cpu(cpu_index);
                return;
            }
        };
        let cpu = match guard.as_mut() {
            Some(c) => c,
            None => {
                lockdep_release(LockRank::Local);
                return;
            }
        };
        if take_force_resched_hint(cpu_index) {
            cpu.need_resched = true;
        }
        if cpu.current_task.is_none() || !cpu.need_resched {
            lockdep_release(LockRank::Local);
            return;
        }
        if let Some(current) = cpu.current_task.as_ref() {
            sched_trace(format_args!(
                "cpu={} preempt request task={} rt_delta={}",
                cpu_index,
                current.id.as_u64(),
                cpu.current_runtime.period_delta_ns
            ));
        }
        cpu.need_resched = false;
        let target = super::core_impl::yield_cpu_local(cpu, cpu_index);
        lockdep_release(LockRank::Local);
        target
    }; // LOCAL lock released here

    if let Some(ref target) = switch_target {
        if cpu_is_valid(cpu_index) {
            if !FIRST_PREEMPT_LOGGED[cpu_index].swap(true, Ordering::Relaxed) {
                let _preempt_n = CPU_PREEMPT_COUNT[cpu_index].load(Ordering::Relaxed);
            }
            CPU_PREEMPT_COUNT[cpu_index].fetch_add(1, Ordering::Relaxed);
        }
        // SAFETY: no scheduler locks held, no allocation, no IPI.
        unsafe {
            crate::process::task::do_switch_context(target);
        }
        finish_switch();
    }
}

/// Interrupt-aware preemption path.
///
/// Unlike the legacy `ret`-based scheduler path, the full interrupted user
/// context is already materialized as a `SyscallFrame` on the current kernel
/// stack. This lets us save the outgoing task immediately, select the next
/// runnable task under the scheduler lock, and return an `iretq`-compatible
/// frame pointer for the raw timer stub.
pub fn maybe_preempt_from_interrupt(
    cpu_index: usize,
    current_frame: &mut crate::syscall::SyscallFrame,
) -> Option<crate::arch::idt::InterruptReturnDecision> {
    if cpu_is_valid(cpu_index) {
        RESCHED_IPI_PENDING[cpu_index].store(false, Ordering::Release);
    }

    if !percpu::is_preemptible() {
        return None;
    }

    let current_frame_rsp = current_frame as *mut crate::syscall::SyscallFrame as u64;
    let mut _task_to_drop: Option<Arc<Task>> = None;

    // Lock order: LOCAL only (rank 4). No GLOBAL, BLOCKED, or IDENTITY.
    lockdep_acquire(LockRank::Local, Some(cpu_index));
    let decision = {
        let mut guard = match LOCAL_SCHEDULERS[cpu_index].try_lock_no_irqsave() {
            Some(g) => g,
            None => {
                lockdep_release(LockRank::Local);
                note_try_lock_fail_on_cpu(cpu_index);
                return None;
            }
        };
        let cpu = match guard.as_mut() {
            Some(c) => c,
            None => {
                lockdep_release(LockRank::Local);
                return None;
            }
        };

        if take_force_resched_hint(cpu_index) {
            cpu.need_resched = true;
        }
        if cpu.current_task.is_none() || !cpu.need_resched {
            lockdep_release(LockRank::Local);
            return None;
        }

        let current = match cpu.current_task.as_ref() {
            Some(t) => t.clone(),
            None => {
                #[cfg(target_arch = "x86_64")]
                crate::e9_mark!(b'X');
                lockdep_release(LockRank::Local);
                return None;
            }
        };
        current.set_resume_kind(crate::process::task::ResumeKind::IretFrame);
        current.set_interrupt_rsp(current_frame_rsp);

        let next = super::core_impl::pick_next_task_local(cpu, cpu_index);

        if Arc::ptr_eq(&current, &next) {
            cpu.need_resched = false;
            _task_to_drop = cpu.task_to_drop.take();
            // No context switch: return current task's FPU area for save/restore.
            let current_fpu = current.fpu_state.get() as *mut u8;
            let cur_xcr0 = current.xcr0_mask.load(Ordering::Relaxed);
            Some(crate::arch::idt::InterruptReturnDecision {
                next_rsp: 0,
                old_fpu: current_fpu,
                new_fpu: current_fpu,
                old_xcr0: cur_xcr0,
                new_xcr0: cur_xcr0,
                use_xsave: crate::arch::cpuid::host_uses_xsave() as u64,
            })
        } else {
            let next_rsp = next.interrupt_rsp();
            if next.resume_kind() == crate::process::task::ResumeKind::RetFrame {
                // TEMP: do NOT seed synthetic frames from the IRQ path yet.
                // Resuming a synthetic frame from the raw timer stub derails the
                // resumed task (observed: it re-runs boot_alloc init/validate code
                // in a tight IRQs-off loop, starving the timer). Leave first-launch
                // tasks to the legacy ret-based scheduler path; only tasks with a
                // REAL iret frame (previously preempted from Ring 3) switch here.
                crate::e9_mark!(b'S');
                cpu.need_resched = false;
                _task_to_drop = cpu.task_to_drop.take();
                if let Some(prev) = cpu.task_to_requeue.take() {
                    prev.set_state(TaskState::Running);
                    let class = cpu.class_table.class_for_task(&prev);
                    cpu.current_task = Some(prev.clone());
                    super::publish_current_task(cpu_index, &prev, class);
                } else {
                    current.set_state(TaskState::Running);
                    let class = cpu.class_table.class_for_task(&current);
                    cpu.current_task = Some(current.clone());
                    super::publish_current_task(cpu_index, &current, class);
                }
                next.set_state(TaskState::Ready);
                let class = cpu.class_table.class_for_task(&next);
                cpu.class_rqs.enqueue(class, next);
                let current_fpu = current.fpu_state.get() as *mut u8;
                let cur_xcr0 = current.xcr0_mask.load(Ordering::Relaxed);
                lockdep_release(LockRank::Local);
                return Some(crate::arch::idt::InterruptReturnDecision {
                    next_rsp: 0,
                    old_fpu: current_fpu,
                    new_fpu: current_fpu,
                    old_xcr0: cur_xcr0,
                    new_xcr0: cur_xcr0,
                    use_xsave: crate::arch::cpuid::host_uses_xsave() as u64,
                });
            }
            let fits = next_rsp != 0 && interrupt_frame_fits(&next, next_rsp);
            let iret_frame = if fits {
                Some(read_iret_frame(next_rsp))
            } else {
                None
            };
            let invalid_reason = if next_rsp == 0 {
                Some("missing saved interrupt frame")
            } else if !fits {
                Some("saved interrupt frame is outside or misaligned in kernel stack")
            } else {
                iret_frame.and_then(|frame| validate_iret_frame(frame).err())
            };
            if let Some(reason) = invalid_reason {
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    core::arch::asm!("mov al, 'A'; out 0xe9, al", out("al") _)
                };
                if let Some(frame) = iret_frame {
                    crate::serial_force_println!(
                        "[sched-iret] reject task='{}' id={} cpu={} frame={:#018x} reason={} rip={:#018x} cs={:#06x} rflags={:#018x} rsp={:#018x} ss={:#06x}",
                        next.name,
                        next.id.as_u64(),
                        cpu_index,
                        next_rsp,
                        reason,
                        frame.rip,
                        frame.cs,
                        frame.rflags,
                        frame.rsp,
                        frame.ss,
                    );
                } else {
                    crate::serial_force_println!(
                        "[sched-iret] reject task='{}' id={} cpu={} frame={:#018x} reason={} (frame fields unreadable)",
                        next.name,
                        next.id.as_u64(),
                        cpu_index,
                        next_rsp,
                        reason,
                    );
                }
                let is_idle_fallback = Arc::ptr_eq(&next, &cpu.idle_task);
                _task_to_drop = cpu.task_to_drop.take();

                if let Some(prev) = cpu.task_to_requeue.take() {
                    prev.set_state(TaskState::Running);
                    let class = cpu.class_table.class_for_task(&prev);
                    cpu.current_task = Some(prev.clone());
                    super::publish_current_task(cpu_index, &prev, class);
                } else {
                    current.set_state(TaskState::Running);
                    let class = cpu.class_table.class_for_task(&current);
                    cpu.current_task = Some(current.clone());
                    super::publish_current_task(cpu_index, &current, class);
                }

                if !is_idle_fallback {
                    next.set_state(TaskState::Ready);
                    let class = cpu.class_table.class_for_task(&next);
                    cpu.class_rqs.enqueue(class, next);
                }
                // Abort switch: return current task's FPU area for save/restore.
                let current_fpu = current.fpu_state.get() as *mut u8;
                let cur_xcr0 = current.xcr0_mask.load(Ordering::Relaxed);
                lockdep_release(LockRank::Local);
                return Some(crate::arch::idt::InterruptReturnDecision {
                    next_rsp: 0,
                    old_fpu: current_fpu,
                    new_fpu: current_fpu,
                    old_xcr0: cur_xcr0,
                    new_xcr0: cur_xcr0,
                    use_xsave: crate::arch::cpuid::host_uses_xsave() as u64,
                });
            } else {
                next.set_resume_kind(crate::process::task::ResumeKind::IretFrame);
                cpu.need_resched = false;
                // Do NOT drain `task_to_requeue` / `task_to_drop` here.
                // The raw timer stub still has to save the outgoing FPU state and
                // pivot onto the next task's stack. Defer that finalization to
                // `finish_interrupt_switch()` on the new stack.

                let stack_top =
                    next.kernel_stack.virt_base.as_u64() + next.kernel_stack.size as u64;

                crate::arch::tss::set_kernel_stack(crate::arch::xshim::VirtAddr::new(stack_top));
                crate::arch::syscall::set_kernel_rsp(stack_top);

                let old_fpu = current.fpu_state.get() as *mut u8;
                let new_fpu = next.fpu_state.get() as *const u8;
                let old_xcr0 = current.xcr0_mask.load(Ordering::Relaxed);
                let new_xcr0 = next.xcr0_mask.load(Ordering::Relaxed);

                Some(crate::arch::idt::InterruptReturnDecision {
                    next_rsp,
                    old_fpu,
                    new_fpu,
                    old_xcr0,
                    new_xcr0,
                    use_xsave: crate::arch::cpuid::host_uses_xsave() as u64,
                })
            }
        }
    };
    lockdep_release(LockRank::Local);
    // LOCAL lock released here

    if decision.is_some() && cpu_is_valid(cpu_index) {
        CPU_PREEMPT_COUNT[cpu_index].fetch_add(1, Ordering::Relaxed);
    }
    super::task_ops::defer_or_drop_dead_task(_task_to_drop.take());

    decision
}

/// Enable or disable verbose scheduler tracing.
pub fn set_verbose(enabled: bool) {
    SCHED_VERBOSE.store(enabled, Ordering::Relaxed);
    log::info!(
        "[sched][trace] verbose={}",
        if enabled { "on" } else { "off" }
    );
}

/// Return current verbose tracing state.
pub fn verbose_enabled() -> bool {
    SCHED_VERBOSE.load(Ordering::Relaxed)
}

/// Return the scheduler class-table currently in use.
pub fn class_table() -> crate::process::sched::SchedClassTable {
    let saved_flags = save_flags_and_cli();
    let out = {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            sched.class_table
        } else {
            crate::process::sched::SchedClassTable::default()
        }
    };
    restore_flags(saved_flags);
    out
}

/// Configure scheduler class pick/steal order at runtime.
///
/// ## Lock order
///
/// GLOBAL (rank 1) → LOCAL[cpu] (rank 4), sequentially for each CPU.
/// No BLOCKED or IDENTITY locks needed.  IPIs are sent after all locks
/// are released.
///
/// ## Contention note
///
/// GLOBAL is held while iterating all LOCALs.  This blocks cold-path
/// operations (fork, exit, wake) on other CPUs for the duration.
/// Acceptable since class table reconfiguration is infrequent.  Hot-path
/// `try_lock` on GLOBAL (e.g., `steal_task_local`) will skip rather than
/// block.
pub fn configure_class_table(table: crate::process::sched::SchedClassTable) -> bool {
    if !table.validate() {
        return false;
    }
    let saved_flags = save_flags_and_cli();
    let mut ipi_targets = [false; crate::arch::percpu::MAX_CPUS];
    let my_cpu = current_cpu_index();

    // Lock order: GLOBAL (rank 1) → LOCAL[cpu] (rank 4), sequentially.
    lockdep_acquire(LockRank::Global, None);
    let applied = {
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            let prev = sched.class_table;
            sched.class_table = table;
            for cpu_idx in 0..crate::arch::percpu::MAX_CPUS {
                if !super::cpu_is_online(cpu_idx) {
                    continue;
                }
                lockdep_acquire(LockRank::Local, Some(cpu_idx));
                if let Some(ref mut local_cpu) = *LOCAL_SCHEDULERS[cpu_idx].lock() {
                    local_cpu.class_table = table;
                    local_cpu.need_resched = true;
                }
                lockdep_release(LockRank::Local);
                if cpu_idx != my_cpu && cpu_is_valid(cpu_idx) {
                    ipi_targets[cpu_idx] = true;
                }
            }
            if prev.policy_map() != sched.class_table.policy_map() {
                sched.migrate_ready_tasks_for_new_class_table();
            }
            true
        } else {
            false
        }
    }; // GLOBAL released here
    lockdep_release(LockRank::Global);
    restore_flags(saved_flags);
    // IPIs sent after all locks released : never under a scheduler lock.
    for (cpu, send) in ipi_targets.iter().copied().enumerate() {
        if send {
            send_resched_ipi_to_cpu(cpu);
        }
    }
    applied
}

/// Dump per-cpu scheduler queues for tracing/debug.
pub fn log_state(label: &str) {
    let saved_flags = save_flags_and_cli();
    let scheduler = GLOBAL_SCHED_STATE.lock();
    if let Some(ref sched) = *scheduler {
        let pick = sched.class_table.pick_order();
        let steal = sched.class_table.steal_order();
        log::info!(
            "[sched][state] label={} class_table.pick=[{},{},{}] class_table.steal=[{},{}]",
            label,
            pick[0].as_str(),
            pick[1].as_str(),
            pick[2].as_str(),
            steal[0].as_str(),
            steal[1].as_str()
        );
        // Read the blocked registry once for the whole report: acquiring it
        // inside the LOCAL loop would invert the lock order (LOCAL rank 5 →
        // BLOCKED rank 4).
        let blocked_len = super::BLOCKED_TASKS.lock().len();
        for cpu_id in 0..crate::arch::percpu::MAX_CPUS {
            if !super::cpu_is_online(cpu_id) {
                continue;
            }
            use crate::process::sched::SchedClassRq;
            let local_guard = LOCAL_SCHEDULERS[cpu_id].lock();
            if let Some(ref cpu) = *local_guard {
                let current = cpu
                    .current_task
                    .as_ref()
                    .map(|t| t.id.as_u64())
                    .unwrap_or(u64::MAX);
                log::info!(
                    "[sched][state] label={} cpu={} current={} rq_rt={} rq_fair={} rq_idle={} blocked={} need_resched={}",
                    label,
                    cpu_id,
                    current,
                    cpu.class_rqs.real_time.len(),
                    cpu.class_rqs.fair.len(),
                    cpu.class_rqs.idle.len(),
                    blocked_len,
                    cpu.need_resched
                );
            }
        }
    }
    drop(scheduler);

    // Deferred work metrics (lock-free, read after GLOBAL_SCHED_STATE is released).
    let dw = super::deferred_work::metrics_snapshot();
    for cpu_id in 0..crate::arch::percpu::MAX_CPUS {
        if !super::cpu_is_online(cpu_id) {
            continue;
        }
        log::info!(
            "[sched][state] label={} cpu={} dwork_raised={} dwork_processed={}",
            label,
            cpu_id,
            dw.raised[cpu_id],
            dw.processed[cpu_id],
        );
    }

    restore_flags(saved_flags);
}

/// Structured scheduler state snapshot for shell/top/debug tooling.
pub fn state_snapshot() -> SchedulerStateSnapshot {
    let dw = super::deferred_work::metrics_snapshot();
    let mut out = SchedulerStateSnapshot {
        initialized: false,
        boot_phase: 0,
        cpu_count: 0,
        pick_order: [
            crate::process::sched::SchedClassId::RealTime,
            crate::process::sched::SchedClassId::Fair,
            crate::process::sched::SchedClassId::Idle,
        ],
        steal_order: [
            crate::process::sched::SchedClassId::Fair,
            crate::process::sched::SchedClassId::RealTime,
        ],
        blocked_tasks: 0,
        current_task: [u64::MAX; crate::arch::percpu::MAX_CPUS],
        rq_rt: [0; crate::arch::percpu::MAX_CPUS],
        rq_fair: [0; crate::arch::percpu::MAX_CPUS],
        rq_idle: [0; crate::arch::percpu::MAX_CPUS],
        need_resched: [false; crate::arch::percpu::MAX_CPUS],
        deferred_work_raised: dw.raised,
        deferred_work_processed: dw.processed,
    };

    let saved_flags = save_flags_and_cli();
    {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            use crate::process::sched::SchedClassRq;
            let cpu_count = active_cpu_count().min(crate::arch::percpu::MAX_CPUS);
            out.initialized = true;
            out.boot_phase = if cpu_count > 0 { 2 } else { 1 };
            out.cpu_count = cpu_count;
            out.pick_order = *sched.class_table.pick_order();
            out.steal_order = *sched.class_table.steal_order();
            out.blocked_tasks = super::BLOCKED_TASKS.lock().len();
            for i in 0..crate::arch::percpu::MAX_CPUS {
                if !super::cpu_is_online(i) {
                    continue;
                }
                let local_guard = LOCAL_SCHEDULERS[i].lock();
                if let Some(ref cpu) = *local_guard {
                    out.current_task[i] = cpu
                        .current_task
                        .as_ref()
                        .map(|t| t.id.as_u64())
                        .unwrap_or(u64::MAX);
                    out.rq_rt[i] = cpu.class_rqs.real_time.len();
                    out.rq_fair[i] = cpu.class_rqs.fair.len();
                    out.rq_idle[i] = cpu.class_rqs.idle.len();
                    out.need_resched[i] = cpu.need_resched;
                }
            }
        }
    }
    restore_flags(saved_flags);
    out
}

/// The main function for the idle task
pub(super) extern "C" fn idle_task_main() -> ! {
    let cpu = crate::arch::percpu::current_cpu_index();
    crate::serial_force_println!("[trace][sched] idle_task_main start cpu={}", cpu);

    // The NIC hotplug watchdog must not become one of the first fair tasks:
    // it is a periodic kernel thread and the scheduler bootstrap expects the
    // first BSP task to be the init task (or idle). Start it lazily once the
    // scheduler is actually running, from CPU0's idle context.
    static HOTPLUG_STARTED: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    if cpu == 0 && !HOTPLUG_STARTED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        if let Err(e) = crate::hardware::nic::hotplug::start_watchdog() {
            crate::serial_force_println!("[sched] failed to start NIC hotplug watchdog: {}", e);
        }
    }

    loop {
        // Process any deferred work before halting. This ensures that
        // timer ticks raised during interrupt context get processed even
        // when the CPU has no other runnable tasks.
        super::deferred_work::process_deferred_work();

        // Interrupt-driven preemption cannot start a task that has never run:
        // it has no iret frame yet, and the IRQ path deliberately refuses to
        // fabricate one. On a CPU whose only context is idle, nothing else
        // would ever pick such a task, so boot-time silos queued on this CPU
        // would stay Ready forever (observed: APs with fair tasks queued,
        // sw=0/pre=0 in `scheduler metrics`). Yield explicitly before halting
        // so the ret-based path can launch them.
        yield_task();

        crate::arch::cli();
        // Isolate the runqueue check from interrupts so a task requeued after a
        // switch to idle cannot be missed before the timer is stopped.
        if super::timer_ops::cpu_has_runnable_work(cpu) {
            crate::arch::sti();
            continue;
        }
        super::timer_ops::enter_idle_cpu(cpu);
        // Be explicit on SMP: never rely on inherited IF state.
        // If IF=0, HLT can deadlock that CPU forever.
        crate::arch::sti();

        // Halt until next interrupt (saves power, timer will wake us)
        crate::arch::hlt();
    }
}
