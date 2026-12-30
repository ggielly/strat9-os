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
use core::sync::atomic::{AtomicBool, AtomicU64};

// One-shot bootstrap nudge: ensure each CPU requests at least one preemption
// after entering Ring 3. This breaks "first task runs forever" scenarios when
// class accounting has not yet accumulated enough runtime to trigger resched.
static FIRST_TICK_FORCE_RESCHED: [AtomicBool; crate::arch::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; crate::arch::percpu::MAX_CPUS];

// Per-CPU local tick counter (incremented every timer tick, independent of
// the BSP-only global TICK_COUNT). Used for periodic force-resched below.
static CPU_LOCAL_TICKS: [AtomicU64; crate::arch::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::percpu::MAX_CPUS];

static NEXT_TICK_NS: [AtomicU64; crate::arch::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::percpu::MAX_CPUS];

static MISSED_TICKS: [AtomicU64; crate::arch::percpu::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::arch::percpu::MAX_CPUS];
static TICK_EPOCH_NS: AtomicU64 = AtomicU64::new(0);
static TICK_EPOCH_SET: AtomicBool = AtomicBool::new(false);

const MIN_DELTA_NS: u64 = 20_000;

pub fn timer_start_cpu(cpu: usize) {
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return;
    }
    crate::timer_queue::ensure_cpu(cpu);
    let now = now_ns();
    if TICK_EPOCH_SET
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_ok()
    {
        TICK_EPOCH_NS.store(now, Ordering::Release);
    }
    let ncpus = super::active_cpu_count().max(1) as u64;
    let offset = (cpu as u64 % ncpus).saturating_mul(crate::arch::timer::NS_PER_TICK / ncpus);
    let next = now
        .saturating_add(crate::arch::timer::NS_PER_TICK)
        .saturating_add(offset);
    NEXT_TICK_NS[cpu].store(next, Ordering::Release);
    rearm_cpu(cpu, now, false);
}

fn rearm_cpu(cpu: usize, now: u64, skip_due: bool) {
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return;
    }
    let next_timer = if skip_due {
        crate::timer_queue::next_after(cpu, now)
    } else {
        crate::timer_queue::next_deadline(cpu)
    };
    if crate::arch::timer::clock_is_fine()
        && super::CPU_IDLE_ACTIVE[cpu].load(Ordering::Acquire)
    {
        match next_timer {
            Some(deadline) if deadline > now => crate::arch::timer::program_deadline(deadline),
            Some(_) => crate::arch::timer::program_deadline(now.saturating_add(MIN_DELTA_NS)),
            None => crate::arch::timer::stop_local_timer(),
        }
        return;
    }
    let tick = NEXT_TICK_NS[cpu].load(Ordering::Acquire);
    if tick == 0 {
        return;
    }
    let mut target = match next_timer {
        Some(deadline) if deadline < tick => deadline,
        _ => tick,
    };
    if target <= now {
        target = now.saturating_add(MIN_DELTA_NS);
    }
    if target != 0 {
        crate::arch::timer::program_deadline(target);
    }
}

pub fn rearm_current_cpu() {
    let cpu = current_cpu_index();
    let now = now_ns();
    rearm_cpu(cpu, now, false);
}

pub fn rearm_cpu_index(cpu: usize) {
    let now = now_ns();
    rearm_cpu(cpu, now, false);
}

pub fn enter_idle_cpu(cpu: usize) {
    if cpu >= crate::arch::percpu::MAX_CPUS || !crate::arch::timer::clock_is_fine() {
        return;
    }
    super::CPU_IDLE_ACTIVE[cpu].store(true, Ordering::Release);
    rearm_cpu(cpu, now_ns(), false);
}

pub fn resume_cpu_from_idle(cpu: usize) {
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return;
    }
    let now = now_ns();
    super::CPU_IDLE_ACTIVE[cpu].store(false, Ordering::Release);
    NEXT_TICK_NS[cpu].store(
        now.saturating_add(crate::arch::timer::NS_PER_TICK),
        Ordering::Release,
    );
    rearm_cpu(cpu, now, false);
}

/// True when this CPU still has runnable work or a just-preempted task waiting
/// to be requeued. Interrupts must be disabled by the caller.
pub fn cpu_has_runnable_work(cpu: usize) -> bool {
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return false;
    }
    match super::LOCAL_SCHEDULERS[cpu].try_lock_no_irqsave() {
        Some(guard) => guard.as_ref().map_or(true, |sched| {
            sched.class_rqs.runnable_len() > 0 || sched.task_to_requeue.is_some()
        }),
        None => true,
    }
}

pub fn rearm_cpu_remote(cpu: usize) {
    if cpu < crate::arch::percpu::MAX_CPUS
        && cpu != current_cpu_index()
        && cpu_is_valid(cpu)
    {
        super::send_resched_ipi_to_cpu(cpu);
    }
}

pub fn missed_ticks(cpu: usize) -> u64 {
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return 0;
    }
    MISSED_TICKS[cpu].load(Ordering::Relaxed)
}

/// Entry point for the LAPIC timer interrupt. Returns true when a tick ran.
pub fn timer_irq_handler() -> bool {
    let cpu = current_cpu_index();
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return false;
    }
    let mut ticked = false;
    let now = now_ns();
    let fine = crate::arch::timer::clock_is_fine();
    let idle = fine && super::CPU_IDLE_ACTIVE[cpu].load(Ordering::Acquire);
    if !fine {
        // Without a usable TSC, monotonic_ns() is COARSE_TICKS which only
        // advances in timer_tick(); run it so the fallback clock ticks.
        timer_tick();
        ticked = true;
    } else if idle {
        NEXT_TICK_NS[cpu].store(
            now.saturating_add(crate::arch::timer::NS_PER_TICK),
            Ordering::Release,
        );
    } else {
        let mut next = NEXT_TICK_NS[cpu].load(Ordering::Acquire);
        if next == 0 {
            next = now.saturating_add(crate::arch::timer::NS_PER_TICK);
        }
        let mut due = 0u32;
        while now >= next && due < 32 {
            timer_tick();
            ticked = true;
            next = next.saturating_add(crate::arch::timer::NS_PER_TICK);
            due += 1;
        }
        if now >= next {
            let missed = (now - next) / crate::arch::timer::NS_PER_TICK + 1;
            MISSED_TICKS[cpu].fetch_add(missed, Ordering::Relaxed);
            next = now.saturating_add(crate::arch::timer::NS_PER_TICK);
            timer_tick();
            ticked = true;
        }
        NEXT_TICK_NS[cpu].store(next, Ordering::Release);
    }
    crate::timer_queue::expire(cpu, now);
    rearm_cpu(cpu, now, true);
    super::deferred_work::raise_deferred_work(super::deferred_work::DeferredWork::Timers);
    ticked
}

/// Deferred timer processing: drain due callbacks then rearm.
pub fn timer_bh() {
    let cpu = current_cpu_index();
    let now = now_ns();
    crate::timer_queue::expire(cpu, now);
    if crate::process::timeout::overflow_count() != 0 {
        check_wake_deadlines(now);
    }
    rearm_cpu(cpu, now_ns(), false);
}

// Force a reschedule at least every N ticks per CPU, regardless of GLOBAL_SCHED_STATE
// lock availability. This guarantees kernel tasks (shell, idle) get CPU time
// even if timer_tick consistently loses the scheduler lock race with the other CPU.
const PERIODIC_RESCHED_TICKS: u64 = crate::arch::timer::TIMER_HZ / 20;

/// Timer interrupt handler - called from interrupt context.
///
/// Increments the global tick counter unconditionally on BSP so wall-clock
/// time never drifts even when the scheduler lock is contended. Secondary
/// bookkeeping (interval timers, wake deadlines, per-task accounting) is
/// deferred when the lock is unavailable.
///
/// Lock discipline: `tick_all_timers` and `check_wake_deadlines` each acquire
/// the scheduler lock themselves via `try_lock`. The per-task block below uses
/// its own `try_lock`. These are separate acquisitions by design - the inner
/// functions must not be called while the outer lock is held (that would deadlock).
pub fn timer_tick() {
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::IRQ_TIMER_TSC,
        &super::perf_counters::IRQ_TIMER_COUNT,
    );

    let cpu_idx = crate::arch::percpu::current_cpu_index();
    if cpu_idx < crate::arch::percpu::MAX_CPUS {
        crate::timer_queue::expire(cpu_idx, now_ns());
    }


    if cpu_idx == 0 {
        crate::arch::timer::coarse_tick();
    }

    // Per-CPU local tick counter (all CPUs, not just BSP).
    let local_tick = if cpu_is_valid(cpu_idx) {
        CPU_LOCAL_TICKS[cpu_idx].fetch_add(1, Ordering::Relaxed) + 1
    } else {
        0
    };

    // Lock-free bootstrap nudge: first local timer tick requests one resched
    // without touching GLOBAL_SCHED_STATE. This avoids pathological boot windows where
    // another CPU holds GLOBAL_SCHED_STATE and this CPU would otherwise defer the first
    // `need_resched` update indefinitely.
    if cpu_is_valid(cpu_idx) && !FIRST_TICK_FORCE_RESCHED[cpu_idx].swap(true, Ordering::AcqRel) {
        request_force_resched_hint(cpu_idx);
    }

    // Periodic force-resched: guarantee every CPU reschedules at least every
    // PERIODIC_RESCHED_TICKS ticks. This prevents starvation of kernel tasks
    // when timer_tick fails to acquire the scheduler lock repeatedly, or when
    // FairClassRq::update_current returns false (e.g., single-task queue).
    if cpu_is_valid(cpu_idx) && local_tick > 0 && local_tick % PERIODIC_RESCHED_TICKS == 0 {
        request_force_resched_hint(cpu_idx);
    }

    // Deferred tick processing: raise work items for processing at safe points
    // (finish_switch, finish_interrupt_switch, idle loop). This moves heavy
    // lock-acquiring work out of hardirq context, reducing IRQ latency.
    //
    // What remains in hardirq (lock-free only):
    //   - Counter increments (lock-free atomics)
    //   - FORCE_RESCHED_HINT (lock-free)
    //   - Force-resched hint every PERIODIC_RESCHED_TICKS (50 ms)
    if cpu_idx == 0 {
        let tick = ticks();
        // Heavy EC accesses must not run in the timer interrupt : defer
        // them to a safe point.  The NIC watchdog also runs there so it
        // cannot contend with the NIC IRQ handler.
        if tick % (crate::arch::timer::TIMER_HZ * 2) == 0 {
            super::deferred_work::raise_deferred_work(
                super::deferred_work::DeferredWork::ThermalPoll,
            );
        }
        if tick % crate::arch::timer::TIMER_HZ == 0 {
            super::deferred_work::raise_deferred_work(
                super::deferred_work::DeferredWork::NicPoll,
            );
        }
    }

    // Raise deferred work for all tick processing.
    // Timer processing (interval timers, wake deadlines) was previously done
    // inline on the BSP. Now ALL CPUs raise their own deferred work, and the
    // processing happens at safe points on each CPU independently.
    super::deferred_work::raise_tick_deferred_work();
    if crate::syscall::linux_io_uring::has_active_rings() {
        super::deferred_work::raise_deferred_work(super::deferred_work::DeferredWork::IoUring);
    }
}

/// Check wake deadlines for all tasks and wake up those whose sleep has expired.
///
/// Called from timer_tick() with interrupts disabled.
/// Uses try_lock() to avoid deadlock if called while scheduler lock is held.
///
/// # Lock discipline
///
/// The `BLOCKED_TASKS` lock is held **only** during the scan + re-enqueue phase.
/// The lock is explicitly dropped before sending IPIs (which may acquire
/// per-CPU data) and before any `Arc<Task>` drop (which reaches
/// `KernelStack::drop => free_frames => buddy_alloc.lock()`).
///
/// To guarantee this, every `Arc<Task>` removed from `blocked_tasks` is
/// moved into the `deferred_drops` array. Those Arcs are dropped after the
/// guard goes out of scope, ensuring `free_frames` is never called while the
/// scheduler lock is held.
pub(super) fn check_wake_deadlines(current_time_ns: u64) {
    let mut ipi_targets = [false; crate::arch::percpu::MAX_CPUS];
    let my_cpu = current_cpu_index();

    const BATCH: usize = 128;
    lockdep_acquire(LockRank::Blocked, None);
    let mut blocked = match super::BLOCKED_TASKS.try_lock_no_irqsave() {
        Some(guard) => guard,
        None => {
            lockdep_release(LockRank::Blocked);
            return;
        }
    };

    let mut to_wake = [TaskId::from_u64(0); BATCH];
    let mut count = 0usize;
    for (id, task) in blocked.iter() {
        if task.wake_timer.load(Ordering::Acquire) != 0 {
            continue;
        }
        let deadline = task.wake_deadline_ns.load(Ordering::Relaxed);
        if deadline != 0 && current_time_ns >= deadline {
            if count < BATCH {
                to_wake[count] = *id;
                count += 1;
            } else {
                break;
            }
        }
    }

    for id in to_wake.iter().copied().take(count) {
        if let Some(blocked_task) = blocked.remove(&id) {
            blocked_task.end_block();
            if crate::trace::enabled(crate::trace::category::SCHED_WAKE) {
                crate::trace::record(
                    crate::trace::category::SCHED_WAKE,
                    crate::trace::TraceKind::SchedWake,
                    0,
                    crate::trace::TraceTaskCtx::from_task(blocked_task.as_ref()),
                    0,
                    0,
                    blocked_task.id.as_u64(),
                    0,
                );
            }
            let deadline = blocked_task.wake_deadline_ns.swap(0, Ordering::Relaxed);
            blocked_task.set_state(TaskState::Ready);

            let last = blocked_task.last_cpu.load(Ordering::Relaxed);
            let home = blocked_task.home_cpu.load(Ordering::Relaxed);
            let cpu = super::placement_cpu_try(last, home);
            if let Some(placed) =
                super::core_impl::enqueue_ready_on_any_cpu(&blocked_task, cpu)
            {
                if placed != my_cpu && cpu_is_valid(placed) {
                    ipi_targets[placed] = true;
                }
            } else {
                // No local scheduler available: restore the deadline and
                // blocked state so a later tick retries the wake.
                blocked_task.wake_deadline_ns.store(deadline, Ordering::Relaxed);
                blocked_task.set_state(TaskState::Blocked);
                blocked_task.begin_block();
                blocked.insert(id, blocked_task);
            }
        }
    }
    lockdep_release(LockRank::Blocked);
    drop(blocked);

    for (cpu, send) in ipi_targets.iter().copied().enumerate() {
        if send {
            send_resched_ipi_to_cpu(cpu);
        }
    }
}

/// Get the current tick count derived from the monotonic clock.
pub fn ticks() -> u64 {
    if !TICK_EPOCH_SET.load(Ordering::Acquire) {
        return 0;
    }
    let epoch = TICK_EPOCH_NS.load(Ordering::Acquire);
    now_ns()
        .saturating_sub(epoch)
        / crate::arch::timer::NS_PER_TICK
}

/// Monotonic nanosecond clock shared by every CPU.
///
/// This is the clock for scheduling decisions, wake deadlines and userspace
/// timeouts. Unlike [`ticks`] (advanced only by the BSP), it is derived from a
/// system-wide counter (invariant TSC on x86_64, the `time` CSR on RISC-V), so
/// a stalled or busy BSP cannot freeze time for the other CPUs.
#[inline]
pub fn now_ns() -> u64 {
    crate::arch::timer::monotonic_ns()
}

/// Get a list of all tasks in the system (for timer checking).
/// Returns None if scheduler is not initialized or currently locked.
pub fn get_all_tasks() -> Option<alloc::vec::Vec<Arc<Task>>> {
    use alloc::vec::Vec;
    let scheduler = match GLOBAL_SCHED_STATE.try_lock() {
        Some(guard) => guard,
        None => {
            note_try_lock_fail();
            return None;
        }
    };
    if let Some(ref sched) = *scheduler {
        let mut tasks = Vec::with_capacity(sched.all_tasks.len());
        for (_, task) in sched.all_tasks.iter() {
            tasks.push(task.clone());
        }
        Some(tasks)
    } else {
        None
    }
}

/// Return the number of registered tasks, without cloning the task list.
///
/// This is intended for lightweight shell and status reporting. It blocks
/// until the registry lock is available, matching the scheduler's other
/// cold-path queries.
pub fn task_count() -> usize {
    let scheduler = GLOBAL_SCHED_STATE.lock();
    scheduler
        .as_ref()
        .map(|sched| sched.all_tasks.len())
        .unwrap_or(0)
}
