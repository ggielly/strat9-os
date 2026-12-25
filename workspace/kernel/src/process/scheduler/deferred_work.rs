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

//! Deferred work queue : softirq-equivalent for Strat9-OS.
//!
//! Moves heavy tick processing out of the hardirq handler into safe
//! execution contexts (post-switch, idle loop, syscall return).
//!
//! # Design
//!
//! Each CPU has a lock-free `AtomicU32` bitmask of pending work items.
//! The hardirq timer handler calls `raise_deferred_work()` which sets bits
//! atomically : no locks, no allocation, O(1) cost.
//!
//! Processing happens at safe points where IRQs may be re-enabled and
//! scheduler locks can be acquired without deadlock:
//!
//! - `finish_switch()` : after cooperative context switch completes
//! - `finish_interrupt_switch()` : after interrupt-driven switch completes
//! - `idle_task_main()` : idle loop before HLT
//!
//! # What stays in hardirq
//!
//! - TICK_COUNT, CPU_TOTAL_TICKS, CPU_LOCAL_TICKS increments (lock-free)
//! - FORCE_RESCHED_HINT setting (lock-free)
//! - speaker_tick, n3_watchdog_tick (minimal)
//! - EOI (must be immediate)
//!
//! # What moves to deferred
//!
//! - `tick_all_timers()` : interval timer processing
//! - `check_wake_deadlines()` : deadline-based wakeups
//! - Per-task Fair class accounting (runnable_len, tick_update_wait)

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Work item types that can be deferred from hardirq context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DeferredWork {
    /// Process interval timers (ITIMER_REAL, ITIMER_VIRTUAL, ITIMER_PROF).
    IntervalTimers = 1 << 0,
    /// Check wake deadlines and wake expired tasks.
    WakeDeadlines = 1 << 1,
    /// Per-task Fair class accounting (runnable_len, tick_update_wait).
    PerTaskAccounting = 1 << 2,
    /// Poll NICs (link watchdog, TX reclaim). Never in hardirq: the
    /// drivers take locks that the NIC IRQ handler also takes.
    NicPoll = 1 << 3,
    /// Poll the thermal/EC state. EC transactions can spin for a long
    /// time, so they must not run in the timer interrupt.
    ThermalPoll = 1 << 4,
    /// Retry pending Linux `io_uring` async requests and drive SQPOLL rings.
    IoUring = 1 << 5,
}

/// Minimum ticks between two NIC watchdog passes.
///
/// `process_deferred_work()` runs on every context switch and in the idle
/// loop, so raising a work item per tick would call `poll_all()` on every CPU
/// on every switch. `poll_all()` takes the NIC registry lock and the per-queue
/// spinlocks (`refill_rx_queue` locks two), which on a 4-CPU box is enough
/// lock traffic to starve the shell. The watchdog only covers a stalled
/// device, so once per second is plenty.
const NIC_POLL_INTERVAL_TICKS: u64 = crate::arch::timer::TIMER_HZ;

static NEXT_NIC_POLL_TICK: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(u64::MAX);

/// Per-CPU deferred work state.
struct DeferredWorkCpu {
    /// Pending work bitmask (set by raise, cleared by process).
    pending: AtomicU32,
    /// Whether processing is currently in progress (prevents re-entrance).
    processing: AtomicBool,
    /// Total work items raised (for metrics).
    raised_count: AtomicU32,
    /// Total work items processed (for metrics).
    processed_count: AtomicU32,
}

impl DeferredWorkCpu {
    const fn new() -> Self {
        Self {
            pending: AtomicU32::new(0),
            processing: AtomicBool::new(false),
            raised_count: AtomicU32::new(0),
            processed_count: AtomicU32::new(0),
        }
    }
}

/// Per-CPU deferred work queues.
static DEFERRED_WORK: [DeferredWorkCpu; crate::arch::percpu::MAX_CPUS] =
    [const { DeferredWorkCpu::new() }; crate::arch::percpu::MAX_CPUS];

// ---------------------------------------------------------------------------
// Raise (called from hardirq context)
// ---------------------------------------------------------------------------

/// Raise deferred work items for the current CPU.
///
/// Called from the timer interrupt handler to signal that heavy processing
/// should happen at the next safe point. This is lock-free and O(1).
///
/// # Safety
///
/// Safe to call from any context (including hardirq with interrupts disabled).
pub fn raise_deferred_work(work: DeferredWork) {
    let cpu = crate::arch::percpu::current_cpu_index();
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return;
    }
    DEFERRED_WORK[cpu]
        .pending
        .fetch_or(work as u32, Ordering::Release);
    DEFERRED_WORK[cpu]
        .raised_count
        .fetch_add(1, Ordering::Relaxed);
}

/// Raise all tick-related deferred work items for the current CPU.
///
/// Convenience function called from `timer_tick()` to defer all heavy
/// processing that was previously done inline in hardirq.
pub fn raise_tick_deferred_work() {
    raise_deferred_work(DeferredWork::IntervalTimers);
    raise_deferred_work(DeferredWork::WakeDeadlines);
    raise_deferred_work(DeferredWork::PerTaskAccounting);
}

/// Run the NIC watchdog at a fixed low rate, on one CPU only.
///
/// Kept out of `raise_tick_deferred_work()`: `process_deferred_work()` runs on
/// every context switch and in every idle loop, so a per-tick item would reach
/// `poll_all()` hundreds of times per second across all CPUs and contend on
/// the NIC locks. BSP-only also avoids four CPUs polling the same device.
pub fn maybe_poll_nic() {
    if crate::arch::percpu::current_cpu_index() != 0 {
        return;
    }
    let tick = super::ticks();
    match NEXT_NIC_POLL_TICK.compare_exchange(
        u64::MAX,
        tick.saturating_add(NIC_POLL_INTERVAL_TICKS),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        Ok(_) => {}
        Err(deadline) => {
            let now = super::ticks();
            if now < deadline {
                return;
            }
            let _ = NEXT_NIC_POLL_TICK.compare_exchange(
                deadline,
                now.saturating_add(NIC_POLL_INTERVAL_TICKS),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            crate::hardware::nic::poll_all();
        }
    }
}

// ---------------------------------------------------------------------------
// Process (called from safe context)
// ---------------------------------------------------------------------------

/// Process deferred work items for the current CPU.
///
/// Called from safe contexts: finish_switch, finish_interrupt_switch,
/// idle loop entry, etc. Drains the pending bitmask and executes each
/// work item with interrupts potentially re-enabled.
///
/// Returns `true` if any work was processed.
pub fn process_deferred_work() -> bool {
    let cpu = crate::arch::percpu::current_cpu_index();
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return false;
    }

    let work_cpu = &DEFERRED_WORK[cpu];

    // Fast path: nothing pending.
    let pending = work_cpu.pending.swap(0, Ordering::AcqRel);
    if pending == 0 {
        return false;
    }

    // Only measure actual work processing, not the fast-path no-op.
    let _perf = super::perf_counters::PerfScope::new(
        &super::perf_counters::DEFERRED_WORK_TSC,
        &super::perf_counters::DEFERRED_WORK_COUNT,
    );

    // Prevent re-entrance (e.g., if a work item triggers a reschedule
    // that re-enters this path).
    if work_cpu.processing.swap(true, Ordering::AcqRel) {
        // Re-raise the items we could not process. Do NOT clear `processing`:
        // it belongs to the invocation that is still running (clearing it
        // here would let a third call process concurrently on this CPU).
        work_cpu.pending.fetch_or(pending, Ordering::Release);
        return false;
    }

    work_cpu.processed_count.fetch_add(1, Ordering::Relaxed);

    // Process scheduler work with IRQs masked: the helpers use
    // `try_lock_no_irqsave` (which fails closed when IRQs are enabled), and
    // callers such as the idle loop may reach here with IF=1.
    crate::sync::with_irqs_disabled(|_| {
        if pending & DeferredWork::IntervalTimers as u32 != 0 {
            let current_time_ns = super::now_ns();
            crate::process::timer::tick_all_timers(current_time_ns);
        }

        if pending & DeferredWork::WakeDeadlines as u32 != 0 {
            let current_time_ns = super::now_ns();
            super::timer_ops::check_wake_deadlines(current_time_ns);
        }

        if pending & DeferredWork::PerTaskAccounting as u32 != 0 {
            process_per_task_accounting();
        }
    });

    if pending & DeferredWork::PerTaskAccounting as u32 != 0 {
        super::silo_cpu::tick_sweep();
    }

    if pending & DeferredWork::IoUring as u32 != 0 {
        crate::syscall::linux_io_uring::process_current_task_rings();
    }

    if pending & DeferredWork::NicPoll as u32 != 0 {
        crate::hardware::nic::poll_all();
    }

    if pending & DeferredWork::ThermalPoll as u32 != 0 {
        crate::hardware::thermal::poll();
    }

    // Rate-limited and BSP-only: see maybe_poll_nic().
    maybe_poll_nic();

    work_cpu.processing.store(false, Ordering::Release);
    true
}

/// Process per-task Fair class accounting for the current CPU.
///
/// This is the deferred version of the per-task block that was previously
/// inline in `timer_tick()`. Acquires LOCAL_SCHEDULERS[cpu] via try_lock.
fn process_per_task_accounting() {
    use super::LOCAL_SCHEDULERS;

    let cpu_idx = crate::arch::percpu::current_cpu_index();
    if !super::cpu_is_valid(cpu_idx) {
        return;
    }

    const TICK_LOCK_RETRIES: usize = 3;
    for attempt in 0..TICK_LOCK_RETRIES {
        if let Some(mut guard) = LOCAL_SCHEDULERS[cpu_idx].try_lock_no_irqsave() {
            let mut account: Option<(alloc::sync::Arc<crate::process::Task>, crate::process::sched::SchedClassId)> = None;
            if let Some(ref mut cpu) = *guard {
                let should_resched = if let Some(ref current_task) = cpu.current_task {
                    // CPU-class runtime (idle/rt/fair) and per-task tick
                    // accounting happen in the timer hardirq, NOT here: this
                    // path is raised through a coalescing bitmask, so it runs at
                    // most once per batch of ticks and used to starve both the
                    // idle counter and `task.ticks`.
                    cpu.current_runtime.update();
                    let class = cpu.class_table.class_for_task(current_task);
                    let resched = cpu.class_rqs.update_current(
                        &cpu.current_runtime,
                        current_task,
                        false,
                        &cpu.class_table,
                    );
                    account = Some((current_task.clone(), class));
                    resched
                } else {
                    false
                };
                // Increment Fair starvation counters for all queued tasks.
                cpu.class_rqs.tick_update_wait();
                if should_resched {
                    cpu.need_resched = true;
                }
            }
            drop(guard);
            // Charge the running task to its silo after releasing LOCAL, so
            // the silo manager lock (try_lock) cannot invert the lock order.
            if let Some((task, class)) = account {
                super::silo_cpu::account_tick(&task, class);
            }
            return;
        }
        if attempt == TICK_LOCK_RETRIES - 1 {
            super::note_try_lock_fail_on_cpu(cpu_idx);
        }
    }
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

/// Snapshot of deferred work metrics across all CPUs.
pub struct DeferredWorkMetrics {
    pub cpu_count: usize,
    pub raised: [u32; crate::arch::percpu::MAX_CPUS],
    pub processed: [u32; crate::arch::percpu::MAX_CPUS],
    pub pending: [u32; crate::arch::percpu::MAX_CPUS],
}

/// Take a snapshot of deferred work metrics.
pub fn metrics_snapshot() -> DeferredWorkMetrics {
    let n = super::active_cpu_count();
    let mut raised = [0u32; crate::arch::percpu::MAX_CPUS];
    let mut processed = [0u32; crate::arch::percpu::MAX_CPUS];
    let mut pending = [0u32; crate::arch::percpu::MAX_CPUS];
    for i in 0..crate::arch::percpu::MAX_CPUS {
        if !super::cpu_is_online(i) {
            continue;
        }
        raised[i] = DEFERRED_WORK[i].raised_count.load(Ordering::Relaxed);
        processed[i] = DEFERRED_WORK[i].processed_count.load(Ordering::Relaxed);
        pending[i] = DEFERRED_WORK[i].pending.load(Ordering::Relaxed);
    }
    DeferredWorkMetrics {
        cpu_count: n,
        raised,
        processed,
        pending,
    }
}

/// Reset deferred work metrics.
pub fn reset_metrics() {
    for i in 0..crate::arch::percpu::MAX_CPUS {
        if !super::cpu_is_online(i) {
            continue;
        }
        DEFERRED_WORK[i].raised_count.store(0, Ordering::Relaxed);
        DEFERRED_WORK[i].processed_count.store(0, Ordering::Relaxed);
    }
}

/// Check if there is pending deferred work on the current CPU.
#[inline]
pub fn has_pending() -> bool {
    let cpu = crate::arch::percpu::current_cpu_index();
    if cpu >= crate::arch::percpu::MAX_CPUS {
        return false;
    }
    DEFERRED_WORK[cpu].pending.load(Ordering::Acquire) != 0
}
