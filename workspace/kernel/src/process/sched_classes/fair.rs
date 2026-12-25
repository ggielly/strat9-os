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

// SPDX-License-Identifier: MPL-2.0

use super::{CurrentRuntime, SchedClassRq};
use crate::{arch::timer::NS_PER_TICK, process::task::Task};
use alloc::sync::Arc;
use core::sync::atomic::Ordering;
use intrusive_collections::{intrusive_adapter, KeyAdapter, RBTree, RBTreeLink};

const WEIGHT_0: u64 = 1024;

/// Base time slice per task in ticks for the CFS fair scheduler.
///
/// At TIMER_HZ=100 (10 ms/tick):
///   BASE_SLICE_TICKS = 1 -> 1 tick = 10 ms per task (matches `quantum_ms: 10`)
const BASE_SLICE_TICKS: u64 = 1;

/// Fair starvation threshold in ticks.
///
/// A Fair task that has waited this many ticks without being selected is
/// boosted ahead of the vruntime order.  At TIMER_HZ=100 this bounds wakeup
/// latency: with the old value of 100, a task woken by a 10 ms timer only ran
/// after ~1 second, which made every telnetd read/write round-trip take a
/// second.  2 ticks (20 ms) keeps the scheduler responsive while still
/// preferring the vruntime order whenever it is usable.
const FAIR_STARVATION_THRESHOLD_TICKS: u64 = 2;

/// Performs the nice to weight operation.
pub const fn nice_to_weight(nice: super::nice::Nice) -> u64 {
    const FACTOR_NUMERATOR: u64 = 5;
    const FACTOR_DENOMINATOR: u64 = 4;

    const NICE_TO_WEIGHT: [u64; 40] = const {
        let mut ret = [0; 40];
        let mut index = 0;
        let mut nice = super::nice::NiceValue::MIN.get();
        while nice <= super::nice::NiceValue::MAX.get() {
            ret[index] = match nice {
                0 => WEIGHT_0,
                nice @ 1.. => {
                    let numerator = FACTOR_DENOMINATOR.pow(nice as u32);
                    let denominator = FACTOR_NUMERATOR.pow(nice as u32);
                    WEIGHT_0 * numerator / denominator
                }
                nice => {
                    let numerator = FACTOR_NUMERATOR.pow((-nice) as u32);
                    let denominator = FACTOR_DENOMINATOR.pow((-nice) as u32);
                    WEIGHT_0 * numerator / denominator
                }
            };
            index += 1;
            nice += 1;
        }
        ret
    };

    NICE_TO_WEIGHT[(nice.value().get() + 20) as usize]
}

/// Effective CFS weight of a task: its nice weight scaled by the shares of
/// the silo it belongs to (silo CPU shares).  A task whose silo is not yet
/// resolved keeps the default shares and therefore the plain nice weight.
fn effective_weight(task: &Task, nice: super::nice::Nice) -> u64 {
    let base = nice_to_weight(nice);
    crate::process::scheduler::silo_cpu::scale_weight(
        base,
        crate::process::scheduler::silo_cpu::share_factor(task),
    )
}

/// Per-CPU run queue for the Completely Fair Scheduler.
///
/// Uses two intrusive RB-trees (zero heap allocation while the scheduler lock
/// is held) for O(log n) operations:
///
/// - `entities`: primary tree keyed by `(vruntime, task_id)` : the minimum
///   entry is always the next task to schedule.
/// - `by_id`: reverse index keyed by `task_id` : enables O(log n) removal by
///   task ID in `remove()` without scanning `entities`.
///
/// The tree links live in the `Task` control block (`fair_link`,
/// `fair_id_link`), mirroring the intrusive RT run queue. Insert and removal
/// never touch the heap allocator, satisfying the scheduler locking contract.
pub struct FairClassRq {
    /// Primary index: ordered by `(vruntime, task_id)` so `front()` yields the
    /// task with the smallest vruntime. `task_id` makes keys unique when two
    /// tasks share the same vruntime.
    entities: RBTree<FairEntityAdapter>,
    /// Reverse index keyed by `task_id` for O(log n) removal by ID.
    by_id: RBTree<FairIdAdapter>,
    min_vruntime: u64,
    total_weight: u64,
    runnable_count: usize,
}

intrusive_adapter!(FairEntityAdapter = Arc<Task>: Task { fair_link: RBTreeLink });

impl<'a> KeyAdapter<'a> for FairEntityAdapter {
    type Key = (u64, u64);

    fn get_key(&self, task: &'a Task) -> Self::Key {
        (task.vruntime(), task.id.as_u64())
    }
}

intrusive_adapter!(FairIdAdapter = Arc<Task>: Task { fair_id_link: RBTreeLink });

impl<'a> KeyAdapter<'a> for FairIdAdapter {
    type Key = u64;

    fn get_key(&self, task: &'a Task) -> Self::Key {
        task.id.as_u64()
    }
}

impl FairClassRq {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            entities: RBTree::new(FairEntityAdapter::new()),
            by_id: RBTree::new(FairIdAdapter::new()),
            min_vruntime: 0,
            total_weight: 0,
            runnable_count: 0,
        }
    }

    /// Total scheduling period in ticks.
    ///
    /// `BASE_SLICE_TICKS * (nr_runnable + 1)` : each runnable task gets at
    /// least one full `BASE_SLICE_TICKS` per round.  `+1` accounts for the
    /// currently-running task that is not counted in `runnable_count`.
    fn period(&self) -> u64 {
        let count = (self.runnable_count + 1) as u64;
        (BASE_SLICE_TICKS * count).max(BASE_SLICE_TICKS)
    }

    /// Virtual-time slice: the vruntime budget for the current task.
    fn vtime_slice(&self) -> u64 {
        self.period() / (self.runnable_count + 1) as u64
    }

    /// Wall-clock time slice scaled by `cur_weight` relative to total weight.
    fn time_slice(&self, cur_weight: u64) -> u64 {
        let denom = self.total_weight + cur_weight;
        if denom == 0 {
            return self.period();
        }
        self.period() * cur_weight / denom
    }
}

impl SchedClassRq for FairClassRq {
    /// Enqueues a task onto the run queue.
    ///
    /// Clamps `vruntime` to `min_vruntime` so waking tasks do not receive an
    /// unfair head start over tasks that have been waiting.  O(log n) and
    /// allocation-free.
    fn enqueue(&mut self, task: Arc<Task>) {
        // The class table may deliberately route a Fair-policy task into the
        // Fair class under a custom policy map. Fall back to nice 0 instead of
        // silently dropping the task from the runqueue.
        let nice = match task.sched_policy() {
            super::SchedPolicy::Fair(nice) => nice,
            _ => super::nice::Nice::default(),
        };
        let task_id = task.id.as_u64();

        if self.by_id.find(&task_id).get().is_some() {
            return;
        }

        let weight = effective_weight(&task, nice);
        let mut vruntime = task.vruntime();
        if vruntime < self.min_vruntime {
            vruntime = self.min_vruntime;
        }
        task.set_vruntime(vruntime);
        task.fair_prepare_enqueue();
        // Reset starvation counter: task just arrived, hasn't waited yet.
        task.fair_wait_ticks.store(0, Ordering::Relaxed);
        task.fair_rq_weight.store(weight, Ordering::Relaxed);

        let _ = self.entities.insert(task.clone());
        let _ = self.by_id.insert(task);
        self.total_weight += weight;
        self.runnable_count += 1;
    }

    /// Returns the number of tasks currently on the run queue.
    fn len(&self) -> usize {
        self.runnable_count
    }

    /// Picks the next task to run: the one with the smallest vruntime,
    /// unless a starved task exists (waited > threshold), in which case
    /// the starved task is boosted ahead.
    ///
    /// O(n) starvation scan + O(log n) normal pick.  The scan is bounded
    /// by the number of Fair tasks (typically small).
    fn pick_next(&mut self) -> Option<Arc<Task>> {
        // Check for starved tasks: any task with fair_wait_ticks >= threshold
        // is boosted ahead of normal vruntime ordering.  Tasks whose silo is
        // throttled (CPU bandwidth quota exhausted) are skipped until the
        // next period replenishes the budget.
        let mut starved_key: Option<(u64, u64)> = None;
        let mut starved_wait: u64 = 0;
        let mut first_allowed: Option<(u64, u64)> = None;
        for task in self.entities.iter() {
            if crate::process::scheduler::silo_cpu::task_throttled(task) {
                continue;
            }
            let key = (task.vruntime(), task.id.as_u64());
            if first_allowed.is_none() {
                first_allowed = Some(key);
            }
            let wait = task.fair_wait_ticks.load(Ordering::Relaxed);
            if wait >= FAIR_STARVATION_THRESHOLD_TICKS && wait > starved_wait {
                starved_key = Some(key);
                starved_wait = wait;
            }
        }

        let key = if let Some(sk) = starved_key {
            sk
        } else {
            // Normal path: pick minimum vruntime among allowed tasks.
            first_allowed?
        };

        let task = self.entities.find_mut(&key).remove()?;
        let _ = self.by_id.find_mut(&key.1).remove();
        let weight = task.fair_rq_weight.load(Ordering::Relaxed);
        task.fair_mark_dequeued();
        task.fair_wait_ticks.store(0, Ordering::Relaxed);
        self.total_weight = self.total_weight.saturating_sub(weight);
        self.runnable_count = self.runnable_count.saturating_sub(1);
        Some(task)
    }

    /// Updates the vruntime of the currently-running task and decides whether
    /// it should be preempted.
    ///
    /// Returns `true` if the task has exhausted its time slice or its vruntime
    /// has overtaken the leftmost task's vruntime by more than `vtime_slice`.
    fn update_current(&mut self, rt: &CurrentRuntime, task: &Task, is_yield: bool) -> bool {
        if is_yield {
            return true;
        }
        if let super::SchedPolicy::Fair(nice) = task.sched_policy() {
            let weight = effective_weight(task, nice);
            let delta_vruntime = if weight == 0 {
                0
            } else {
                rt.delta_ns.saturating_mul(WEIGHT_0) / weight
            };
            let vruntime = task.vruntime().saturating_add(delta_vruntime);
            task.set_vruntime(vruntime);

            // The leftmost entry is the tree front.
            let leftmost_vruntime = self.entities.front().get().map(|t| t.vruntime());
            self.min_vruntime = match leftmost_vruntime {
                Some(lv) => vruntime.min(lv),
                None => vruntime,
            };

            // Silo CPU bandwidth exhausted: preempt until replenished.
            if crate::process::scheduler::silo_cpu::task_throttled(task) {
                return true;
            }

            // No other runnable task : keep running.
            if leftmost_vruntime.is_none() {
                return false;
            }

            rt.period_delta_ns > self.time_slice(weight).saturating_mul(NS_PER_TICK)
                || vruntime
                    > self
                        .min_vruntime
                        .saturating_add(self.vtime_slice().saturating_mul(NS_PER_TICK))
        } else {
            false
        }
    }

    /// Removes the task identified by `task_id` from the run queue.
    ///
    /// Uses the `by_id` reverse index for O(log n) lookup, then removes both
    /// entries.  Allocation-free.  Returns `true` if the task was present.
    fn remove(&mut self, task_id: crate::process::TaskId) -> bool {
        let id = task_id.as_u64();
        let Some(key) = self.by_id.find(&id).get().map(|task| (task.vruntime(), id)) else {
            return false;
        };
        if let Some(task) = self.entities.find_mut(&key).remove() {
            let _ = self.by_id.find_mut(&id).remove();
            task.fair_invalidate_rq_entry();
            let weight = task.fair_rq_weight.load(Ordering::Relaxed);
            self.total_weight = self.total_weight.saturating_sub(weight);
            self.runnable_count = self.runnable_count.saturating_sub(1);
            true
        } else {
            debug_assert!(
                false,
                "FairClassRq: by_id/entities out of sync for task {:?}",
                task_id
            );
            false
        }
    }

    /// Increment `fair_wait_ticks` for every queued task.  Called once per
    /// timer tick from the LOCAL lock handler.
    fn tick_update_wait(&mut self) {
        for task in self.entities.iter() {
            task.fair_wait_ticks.fetch_add(1, Ordering::Relaxed);
        }
    }
}
