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

use super::{runtime_ops::idle_task_main, *};

/// Create a `SchedulerCpu` for the given CPU index (creates its idle task).
pub(super) fn create_cpu_scheduler(cpu_idx: usize) -> SchedulerCpu {
    crate::serial_println!(
        "[trace][sched] create_cpu_scheduler cpu={} create idle begin",
        cpu_idx
    );
    let idle_task = Task::new_kernel_task(idle_task_main, "idle", TaskPriority::Idle)
        .expect("Failed to create idle task");
    crate::serial_println!(
        "[trace][sched] create_cpu_scheduler cpu={} create idle done id={}",
        cpu_idx,
        idle_task.id.as_u64()
    );
    idle_task.set_sched_policy(crate::process::sched::SchedPolicy::Idle);
    let mut class_rqs = PerCpuClassRqSet::new();
    class_rqs.enqueue(crate::process::sched::SchedClassId::Idle, idle_task.clone());
    SchedulerCpu {
        class_rqs,
        current_task: None,
        current_runtime: crate::process::sched::CurrentRuntime::new(),
        idle_task,
        task_to_requeue: None,
        task_to_drop: None,
        need_resched: false,
        class_table: crate::process::sched::SchedClassTable::default(),
    }
}

/// Enqueue a ready task on `cpu`'s local run queue. Returns `false` if that
/// CPU is offline or its scheduler slot is not initialized.
///
/// Caller must not already hold a LOCAL lock; BLOCKED/GLOBAL locks are allowed
/// (BLOCKED rank 3 -> LOCAL rank 4, GLOBAL rank 1 -> LOCAL rank 4).
pub(super) fn enqueue_ready_on_cpu(task: &Arc<Task>, cpu: usize) -> bool {
    if !cpu_is_online(cpu) {
        return false;
    }
    lockdep_acquire(LockRank::Local, Some(cpu));
    let placed = {
        let mut guard = LOCAL_SCHEDULERS[cpu].lock();
        if let Some(ref mut local_cpu) = *guard {
            let class = local_cpu.class_table.class_for_task(task);
            local_cpu.class_rqs.enqueue(class, task.clone());
            local_cpu.need_resched = true;
            true
        } else {
            false
        }
    };
    lockdep_release(LockRank::Local);
    placed
}

/// Enqueue a ready task on `preferred` if possible, otherwise on the
/// current CPU or any online CPU with an initialized local scheduler.
/// Returns the CPU actually used, or `None` if no scheduler is available.
pub(super) fn enqueue_ready_on_any_cpu(task: &Arc<Task>, preferred: usize) -> Option<usize> {
    if enqueue_ready_on_cpu(task, preferred) {
        return Some(preferred);
    }
    let current = current_cpu_index();
    if current != preferred && enqueue_ready_on_cpu(task, current) {
        return Some(current);
    }
    for cpu in 0..crate::arch::percpu::MAX_CPUS {
        if cpu == preferred || cpu == current || !cpu_is_online(cpu) {
            continue;
        }
        if enqueue_ready_on_cpu(task, cpu) {
            return Some(cpu);
        }
    }
    None
}

impl GlobalSchedState {
    /// Create a new global scheduler state (no per-CPU runqueues : those live in LOCAL_SCHEDULERS).
    pub fn new() -> Self {
        crate::serial_println!("[trace][sched] GlobalSchedState::new enter");
        GlobalSchedState {
            all_tasks: BTreeMap::new(),
            task_cpu: BTreeMap::new(),
            wake_deadlines: BTreeMap::new(),
            wake_deadline_of: BTreeMap::new(),
            zombies: BTreeMap::new(),
            class_table: crate::process::sched::SchedClassTable::default(),
        }
    }

    /// Performs the member add operation.
    pub(crate) fn member_add(
        map: &mut BTreeMap<Pid, alloc::vec::Vec<TaskId>>,
        key: Pid,
        task_id: TaskId,
    ) {
        let members = map.entry(key).or_default();
        if !members.iter().any(|id| *id == task_id) {
            members.push(task_id);
        }
    }

    /// Performs the member remove operation.
    pub(crate) fn member_remove(
        map: &mut BTreeMap<Pid, alloc::vec::Vec<TaskId>>,
        key: Pid,
        task_id: TaskId,
    ) {
        let mut clear = false;
        if let Some(members) = map.get_mut(&key) {
            members.retain(|id| *id != task_id);
            clear = members.is_empty();
        }
        if clear {
            map.remove(&key);
        }
    }

    /// Performs the register identity locked operation.
    pub(crate) fn register_identity_locked(identity: &mut SchedIdentity, task: &Arc<Task>) {
        let task_id = task.id;
        let pid = task.pid;
        let pgid = task.pgid.load(Ordering::Relaxed);
        let sid = task.sid.load(Ordering::Relaxed);
        let verbose = crate::process::scheduler_verbose_enabled();
        if verbose {
            crate::serial_println!(
                "[trace][sched] register_identity enter tid={} pid={} pgid={} sid={}",
                task_id.as_u64(),
                pid,
                pgid,
                sid
            );
        }
        identity.pid_to_pgid.insert(pid, pgid);
        if verbose {
            crate::serial_println!(
                "[trace][sched] register_identity pid_to_pgid inserted pid={}",
                pid
            );
        }
        identity.pid_to_sid.insert(pid, sid);
        if verbose {
            crate::serial_println!(
                "[trace][sched] register_identity pid_to_sid inserted pid={}",
                pid
            );
        }
        Self::member_add(&mut identity.pgid_members, pgid, task_id);
        Self::member_add(&mut identity.sid_members, sid, task_id);
        if crate::process::scheduler_verbose_enabled() {
            crate::serial_println!(
                "[trace][sched] register_identity done tid={}",
                task_id.as_u64()
            );
        }
    }

    /// Performs the unregister identity locked operation.
    pub(crate) fn unregister_identity_locked(
        identity: &mut SchedIdentity,
        task_id: TaskId,
        pid: Pid,
        tid: Tid,
    ) {
        identity.pid_to_task.remove(&pid);
        identity.tid_to_task.remove(&tid);
        if let Some(pgid) = identity.pid_to_pgid.remove(&pid) {
            Self::member_remove(&mut identity.pgid_members, pgid, task_id);
        }
        if let Some(sid) = identity.pid_to_sid.remove(&pid) {
            Self::member_remove(&mut identity.sid_members, sid, task_id);
        }
    }

    /// Add a task to the scheduler
    pub fn add_task(&mut self, task: Arc<Task>) -> Option<usize> {
        let cpu_index = self.select_cpu_for_task(&task);
        self.add_task_on_cpu(task, cpu_index)
    }

    /// Performs the add task with parent operation.
    pub fn add_task_with_parent(&mut self, task: Arc<Task>, parent: TaskId) -> Option<usize> {
        let child = task.id;
        let cpu_index = self.select_cpu_for_task(&task);
        let ipi = self.add_task_on_cpu(task, cpu_index);
        {
            let mut identity = SCHED_IDENTITY.write();
            identity.parent_of.insert(child, parent);
            identity.children_of.entry(parent).or_default().push(child);
        }
        ipi
    }

    /// Performs the add task on cpu operation.
    fn add_task_on_cpu(&mut self, task: Arc<Task>, cpu_index: usize) -> Option<usize> {
        let task_id = task.id;
        if crate::process::scheduler_verbose_enabled() {
            crate::serial_println!(
                "[trace][sched] add_task_on_cpu enter tid={} cpu={}",
                task_id.as_u64(),
                cpu_index
            );
        }
        task.set_state(TaskState::Ready);

        self.insert_all_task_locked(task_id, task.clone());
        self.task_cpu.insert(task_id, cpu_index);
        task.home_cpu
            .store(cpu_index, core::sync::atomic::Ordering::Relaxed);

        // Lock order: IDENTITY write (rank 2). Caller holds GLOBAL (rank 1).
        lockdep_acquire(LockRank::IdentityW, None);
        {
            let mut identity = SCHED_IDENTITY.write();
            identity.pid_to_task.insert(task.pid, task_id);
            identity.tid_to_task.insert(task.tid, task_id);
            Self::register_identity_locked(&mut identity, &task);
        }
        lockdep_release(LockRank::IdentityW);

        // Lock order: LOCAL (rank 4). Caller holds GLOBAL (rank 1).
        //
        // A CPU selected by the load balancer may not have a local scheduler
        // yet (an application processor that has not been brought online, or a
        // CPU whose scheduler is being reinitialised). Silently keeping the
        // task in `all_tasks` without queueing it makes it **runnable but never
        // scheduled**: a task waiting for it blocks forever. Fall back to the
        // boot CPU, and report the situation instead of hanging.
        let mut target_cpu = cpu_index;
        let mut placed = false;
        for attempt in [cpu_index, 0usize] {
            lockdep_acquire(LockRank::Local, Some(attempt));
            {
                let mut guard = LOCAL_SCHEDULERS[attempt].lock();
                if let Some(ref mut local_cpu) = *guard {
                    let class = self.class_table.class_for_task(&task);
                    local_cpu.class_rqs.enqueue(class, task.clone());
                    local_cpu.need_resched = true;
                    target_cpu = attempt;
                    placed = true;
                }
            }
            lockdep_release(LockRank::Local);
            if placed {
                break;
            }
        }
        if !placed {
            log::warn!(
                "[sched] no local scheduler for task {} (preferred cpu {}): task not queued",
                task_id.as_u64(),
                cpu_index
            );
        } else if target_cpu != cpu_index {
            self.task_cpu.insert(task_id, target_cpu);
            task.home_cpu
                .store(target_cpu, core::sync::atomic::Ordering::Relaxed);
            log::warn!(
                "[sched] preferred cpu {} has no scheduler for task {}: queued on cpu {}",
                cpu_index,
                task_id.as_u64(),
                target_cpu
            );
        }

        sched_trace(format_args!(
            "enqueue task={} cpu={}",
            task_id.as_u64(),
            target_cpu
        ));
        if target_cpu != current_cpu_index() {
            Some(target_cpu)
        } else {
            None
        }
    }

    pub(super) fn insert_all_task_locked(&mut self, task_id: TaskId, task: Arc<Task>) {
        assert_eq!(
            task.id,
            task_id,
            "scheduler corruption: insert_all_task_locked task.id={} != task_id={}",
            task.id.as_u64(),
            task_id.as_u64()
        );
        if self.all_tasks.contains_key(&task_id) {
            crate::arch::serial::putc(b'D');
            crate::serial_force_println!(
                "[RACE] insert_all_task_locked: duplicate tid={} all_tasks={}",
                task_id.as_u64(),
                self.all_tasks.len(),
            );
            panic!(
                "scheduler corruption: duplicate insert_all_task_locked tid={}",
                task_id.as_u64()
            );
        }
        self.all_tasks.insert(task_id, task);
    }

    pub(super) fn remove_all_task_locked(&mut self, task_id: TaskId) -> Option<Arc<Task>> {
        self.all_tasks.remove(&task_id)
    }

    /// Performs the clear task wake deadline locked operation.
    pub fn clear_task_wake_deadline_locked(&mut self, id: TaskId) -> bool {
        if let Some(task) = self.all_tasks.get(&id) {
            task.wake_deadline_ns.store(0, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Sets task wake deadline locked.
    pub fn set_task_wake_deadline_locked(&mut self, id: TaskId, deadline: u64) -> bool {
        if deadline == 0 {
            return self.clear_task_wake_deadline_locked(id);
        }
        if let Some(task) = self.all_tasks.get(&id) {
            task.wake_deadline_ns.store(deadline, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Performs the wake task locked operation.
    ///
    /// Returns `(was_woken, ipi_cpu)`. The caller must send a resched IPI to
    /// `ipi_cpu` after releasing the scheduler lock.
    ///
    /// NOTE: `blocked_tasks` lives in the separate `BLOCKED_TASKS` lock.
    /// This method handles waking the task directly if it is already in `BLOCKED_TASKS`,
    /// or setting `wake_pending` as a fallback if the task is still transitioning to Blocked.
    pub fn wake_task_locked(&mut self, id: TaskId) -> (bool, Option<usize>) {
        // Lock order: BLOCKED (rank 3) -> LOCAL (rank 4). Caller holds GLOBAL (rank 1).
        let mut woken = false;
        let mut ipi_cpu = None;
        {
            lockdep_acquire(LockRank::Blocked, None);
            let mut blocked = super::BLOCKED_TASKS.lock();
            if let Some(task) = blocked.remove(&id) {
                task.end_block();
                if crate::trace::enabled(crate::trace::category::SCHED_WAKE) {
                    crate::trace::record(
                        crate::trace::category::SCHED_WAKE,
                        crate::trace::TraceKind::SchedWake,
                        0,
                        crate::trace::TraceTaskCtx::from_task(task.as_ref()),
                        0,
                        0,
                        task.id.as_u64(),
                        0,
                    );
                }
                task.set_state(TaskState::Ready);

                // --- CPU placement: prefer last_cpu (cache warmth), then home_cpu ---
                let last = task.last_cpu.load(Ordering::Relaxed);
                let home = task.home_cpu.load(Ordering::Relaxed);
                let cpu_index = super::placement_cpu(last, home);

                if let Some(placed) = enqueue_ready_on_any_cpu(&task, cpu_index) {
                    if placed != current_cpu_index() {
                        ipi_cpu = Some(placed);
                    }
                    woken = true;
                } else {
                    task.set_state(TaskState::Blocked);
                    task.begin_block();
                    blocked.insert(task.id, task);
                }
            }
            // Fallback: task not yet in BLOCKED_TASKS (still transitioning to
            // Blocked). Keep the BLOCKED lock held while setting wake_pending
            // so a concurrent block_current_task() cannot miss it.
            else if let Some(task) = self.all_tasks.get(&id) {
                task.wake_pending
                    .store(true, core::sync::atomic::Ordering::Release);
                woken = true;
            }
            lockdep_release(LockRank::Blocked);
            drop(blocked);
        }

        (woken, ipi_cpu)
    }

    /// Attempts to reap child locked.
    /// If `target` is `Some(tid)`, only reaps that child; otherwise, reaps any child.
    /// Returns `WaitChildResult` indicating the outcome.
    /// Must be called with the scheduler lock held.
    ///
    pub fn try_reap_child_locked(
        &mut self,
        parent: TaskId,
        target: Option<TaskId>,
    ) -> (WaitChildResult, Option<Arc<Task>>) {
        // First, check children under SCHED_IDENTITY lock.
        let target_is_child = {
            let identity = SCHED_IDENTITY.read();
            let Some(children_view) = identity.children_of.get(&parent) else {
                return (WaitChildResult::NoChildren, None);
            };

            if children_view.is_empty() {
                return (WaitChildResult::NoChildren, None);
            }

            let target_is_child = if let Some(target_id) = target {
                children_view.iter().any(|&id| id == target_id)
            } else {
                true
            };
            target_is_child
        };

        if !target_is_child {
            return (WaitChildResult::NoChildren, None);
        }

        // Find the zombie child : re-check children under SCHED_IDENTITY.
        let zombie = {
            let identity = SCHED_IDENTITY.read();
            let children = match identity.children_of.get(&parent) {
                Some(c) => c.clone(),
                None => return (WaitChildResult::NoChildren, None),
            };
            children
                .iter()
                .copied()
                .find(|id| target.map_or(true, |t| t == *id) && self.zombies.contains_key(id))
        };

        if let Some(child) = zombie {
            let (status, child_pid) = self.zombies.remove(&child).unwrap_or((0, 0));
            // Remove from all_tasks now so that pick_next_task (if it races with
            // reaping) will see was_registered=false and skip cleanup. Resource
            // cleanup is returned to the caller to run outside the scheduler lock.
            let reaped_task = self.remove_all_task_locked(child);
            let child_tid = reaped_task.as_ref().map(|t| t.tid);
            if child_pid != 0 {
                if let Some(tid) = child_tid {
                    let mut identity = SCHED_IDENTITY.write();
                    Self::unregister_identity_locked(&mut identity, child, child_pid, tid);
                }
            }
            {
                let mut identity = SCHED_IDENTITY.write();
                if let Some(children) = identity.children_of.get_mut(&parent) {
                    children.retain(|&id| id != child);
                    if children.is_empty() {
                        identity.children_of.remove(&parent);
                    }
                }
                identity.parent_of.remove(&child);
            }
            return (
                WaitChildResult::Reaped {
                    child,
                    pid: child_pid,
                    status,
                },
                reaped_task,
            );
        }

        (WaitChildResult::StillRunning, None)
    }

    /// Select the least-loaded CPU for a newly created task.
    ///
    /// Called with `GLOBAL_SCHED_STATE` held.  Acquires each LOCAL sequentially.
    /// Lock order: GLOBAL (held) → LOCAL[cpu] (rank 4).  Never two LOCALs simultaneously.
    ///
    /// Placement strategy:
    /// 1. Early boot (all idle): CPU 0.
    /// 2. Soft affinity: prefer CPUs in the task's `affinity_mask` (from silo config).
    ///    Tie-break with `last_cpu` (cache warmth).  If no affinity-eligible CPU
    ///    has strictly lower load, fall back to unrestricted search.
    /// 3. Unrestricted: pick the globally least-loaded CPU.
    fn select_cpu_for_task(&self, task: &Task) -> usize {
        // Only online CPUs participate; a sparse/dead slot must be ignored
        // rather than counted as idle (or as busy).
        let mut all_idle = true;
        for i in 0..crate::arch::percpu::MAX_CPUS {
            if !super::cpu_is_online(i) {
                continue;
            }
            lockdep_acquire(LockRank::Local, Some(i));
            let idle = LOCAL_SCHEDULERS[i]
                .lock()
                .as_ref()
                .map(|cpu| cpu.current_task.is_none())
                .unwrap_or(false);
            lockdep_release(LockRank::Local);
            if !idle {
                all_idle = false;
                break;
            }
        }
        if all_idle {
            if crate::process::scheduler_verbose_enabled() {
                crate::serial_println!("[trace][sched] select_cpu_for_task early-boot best=0");
            }
            return 0;
        }

        let affinity = task.affinity_mask.load(Ordering::Relaxed);
        let last = task.last_cpu.load(Ordering::Relaxed);
        let has_affinity = affinity != 0;

        // Pass 1: find least-loaded CPU among affinity-eligible CPUs.
        let mut best_aff = None;
        let mut best_aff_load = usize::MAX;
        let mut best_aff_last = None; // best among those matching last_cpu
        let mut best_aff_last_load = usize::MAX;

        for idx in 0..crate::arch::percpu::MAX_CPUS {
            if !super::cpu_is_online(idx) {
                continue;
            }
            let eligible = if has_affinity {
                (affinity & (1u64 << idx)) != 0
            } else {
                true
            };
            if !eligible {
                continue;
            }
            lockdep_acquire(LockRank::Local, Some(idx));
            let load = {
                let guard = LOCAL_SCHEDULERS[idx].lock();
                if let Some(ref cpu) = *guard {
                    let mut l = cpu.class_rqs.runnable_len();
                    if let Some(current) = cpu.current_task.as_ref() {
                        if self.class_table.class_for_task(current)
                            != crate::process::sched::SchedClassId::Idle
                        {
                            l += 1;
                        }
                    }
                    l
                } else {
                    0
                }
            };
            lockdep_release(LockRank::Local);

            if load < best_aff_load {
                best_aff = Some(idx);
                best_aff_load = load;
            }
            // Prefer last_cpu when loads are equal (cache warmth).
            if idx == last && load <= best_aff_last_load {
                best_aff_last = Some(idx);
                best_aff_last_load = load;
            }
        }

        // If we have an affinity-eligible candidate, prefer it.
        // Use last_cpu tie-breaker when loads are equal.
        if let Some(aff_cpu) = best_aff {
            // If last_cpu is also eligible and has equal or lower load, prefer it.
            if let Some(lc) = best_aff_last {
                if best_aff_last_load <= best_aff_load {
                    if crate::process::scheduler_verbose_enabled() {
                        crate::serial_println!(
                            "[trace][sched] select_cpu_for_task affinity+last_cpu cpu={} load={}",
                            lc,
                            best_aff_last_load
                        );
                    }
                    return lc;
                }
            }
            if crate::process::scheduler_verbose_enabled() {
                crate::serial_println!(
                    "[trace][sched] select_cpu_for_task affinity cpu={} load={}",
                    aff_cpu,
                    best_aff_load
                );
            }
            return aff_cpu;
        }

        // Pass 2 (fallback): unrestricted least-loaded.
        let mut best = 0usize;
        let mut best_load = usize::MAX;
        for idx in 0..crate::arch::percpu::MAX_CPUS {
            if !super::cpu_is_online(idx) {
                continue;
            }
            lockdep_acquire(LockRank::Local, Some(idx));
            let load = {
                let guard = LOCAL_SCHEDULERS[idx].lock();
                if let Some(ref cpu) = *guard {
                    let mut l = cpu.class_rqs.runnable_len();
                    if let Some(current) = cpu.current_task.as_ref() {
                        if self.class_table.class_for_task(current)
                            != crate::process::sched::SchedClassId::Idle
                        {
                            l += 1;
                        }
                    }
                    l
                } else {
                    0
                }
            };
            lockdep_release(LockRank::Local);
            if load < best_load {
                best = idx;
                best_load = load;
            }
        }
        if crate::process::scheduler_verbose_enabled() {
            crate::serial_println!(
                "[trace][sched] select_cpu_for_task fallback best={} load={}",
                best,
                best_load
            );
        }
        best
    }

    /// Migrate all ready tasks to match the current class table.
    ///
    /// Called with `GLOBAL_SCHED_STATE` held.  Acquires each `LOCAL_SCHEDULERS[cpu]`
    /// sequentially (never two at once).  Lock order: GLOBAL (held) → LOCAL[cpu] (rank 4).
    pub fn migrate_ready_tasks_for_new_class_table(&mut self) {
        let mut ready: Vec<(TaskId, Arc<Task>, usize)> = Vec::new();
        for (id, task) in self.all_tasks.iter() {
            let state = task.get_state();
            if state != TaskState::Ready {
                continue;
            }
            let cpu = self.task_cpu.get(id).copied().unwrap_or(0);
            ready.push((*id, task.clone(), cpu));
        }

        for (id, task, cpu_idx) in ready {
            lockdep_acquire(LockRank::Local, Some(cpu_idx));
            let mut guard = LOCAL_SCHEDULERS[cpu_idx].lock();
            let Some(ref mut cpu) = *guard else {
                lockdep_release(LockRank::Local);
                continue;
            };
            if cpu.class_rqs.remove(id) {
                let class = self.class_table.class_for_task(&task);
                cpu.class_rqs.enqueue(class, task);
                cpu.need_resched = true;
            }
            lockdep_release(LockRank::Local);
        }
    }
}

//  Per-CPU hot-path helpers
//
// These functions operate primarily on `SchedulerCpu` (acquired via
// `LOCAL_SCHEDULERS[cpu_index]`).  Most never touch the global `SCHEDULER`
// lock.  The one exception is `steal_task_local`, which does a **non-blocking**
// `GLOBAL_SCHED_STATE.try_lock_no_irqsave()` to update `task_cpu` after a successful
// steal.  This is an intentional lock-order inversion (LOCAL held, then GLOBAL
// attempted) that is safe because the try-lock never blocks : if GLOBAL_SCHED_STATE is
// contended, we simply skip stealing.  Because lockdep ranks GLOBAL above LOCAL it
// would panic on this inversion, so this single acquisition uses
// `lockdep_acquire_try` (records the lock, skips the rank-order assertion).
//
// Lock order for steal: own LOCAL held => try_lock GLOBAL => try_lock sibling
// LOCALs.  Never blocking-wait, so no deadlock possible.

/// Steal a task from the busiest sibling CPU using per-CPU LOCAL locks.
///
/// Called with `cpu` borrowed from `LOCAL_SCHEDULERS[cpu_index]` (our own
/// LOCAL lock already held). Uses `try_lock_no_irqsave` on sibling entries :
/// if a sibling or the global scheduler state is contended, we skip stealing
/// rather than waiting.
pub(super) fn steal_task_local(cpu: &mut SchedulerCpu, cpu_index: usize) -> Option<Arc<Task>> {
    let now_tick = TICK_COUNT.load(Ordering::Relaxed);
    if now_tick < LAST_STEAL_TICK[cpu_index].load(Ordering::Relaxed) + STEAL_COOLDOWN_TICKS {
        return None;
    }
    lockdep_assert_held(LockRank::Local);

    // Best-effort only: if a cold path is holding the global scheduler, skip
    // stealing instead of blocking the hot path.
    let mut scheduler = match GLOBAL_SCHED_STATE.try_lock_no_irqsave() {
        Some(g) => g,
        None => return None,
    };
    lockdep_acquire_try(LockRank::Global, None);
    let result = steal_task_inner(&mut scheduler, cpu, cpu_index, now_tick);
    lockdep_release(LockRank::Global);
    result
}

/// Inner implementation of steal, separated for clean lockdep release.
fn steal_task_inner(
    scheduler: &mut Option<GlobalSchedState>,
    cpu: &mut SchedulerCpu,
    cpu_index: usize,
    now_tick: u64,
) -> Option<Arc<Task>> {
    let sched = scheduler.as_mut()?;

    let my_load = cpu.class_rqs.runnable_len();

    let mut best_cpu = None;
    let mut best_load = 0usize;

    for i in 0..crate::arch::percpu::MAX_CPUS {
        if i == cpu_index || !super::cpu_is_online(i) {
            continue;
        }
        // try_lock_no_irqsave: returns immediately if contended (no deadlock).
        if let Some(guard) = LOCAL_SCHEDULERS[i].try_lock_no_irqsave() {
            if let Some(ref sib) = *guard {
                let load = sib.class_rqs.runnable_len();
                if load > best_load {
                    best_load = load;
                    best_cpu = Some(i);
                }
            }
        }
    }

    if best_load < my_load.saturating_add(STEAL_IMBALANCE_MIN) {
        return None;
    }
    let steal_from = best_cpu?;

    // Re-acquire the sibling lock to perform the steal.
    if let Some(mut guard) = LOCAL_SCHEDULERS[steal_from].try_lock_no_irqsave() {
        if let Some(ref mut sib) = *guard {
            if sib.class_rqs.runnable_len() < 2 {
                return None;
            }
            if let Some(task) = sib.class_rqs.steal_candidate(&sib.class_table) {
                // Soft affinity check: skip if the stealing CPU is not in the
                // task's affinity mask.  Re-enqueue on the source to avoid
                // dropping the task.
                let affinity = task.affinity_mask.load(Ordering::Relaxed);
                if affinity != 0 && (affinity & (1u64 << cpu_index)) == 0 {
                    // Re-enqueue on source CPU.
                    let class = sib.class_table.class_for_task(&task);
                    sib.class_rqs.enqueue(class, task);
                    return None;
                }
                sched.task_cpu.insert(task.id, cpu_index);
                task.home_cpu
                    .store(cpu_index, core::sync::atomic::Ordering::Relaxed);
                if cpu_is_valid(cpu_index) {
                    CPU_STEAL_IN_COUNT[cpu_index].fetch_add(1, Ordering::Relaxed);
                }
                if cpu_is_valid(steal_from) {
                    CPU_STEAL_OUT_COUNT[steal_from].fetch_add(1, Ordering::Relaxed);
                }
                LAST_STEAL_TICK[cpu_index].store(now_tick, Ordering::Relaxed);
                return Some(task);
            }
        }
    }
    None
}

/// Pick the next task using only per-CPU LOCAL state.
///
/// Handles current task disposition (re-queue, drop-for-cleanup, or ignore if
/// Blocked), then picks from the local class_rqs, falls back to work-stealing,
/// and finally returns the idle task.
///
/// **Dead tasks**: if the current task is Dead, it goes into `task_to_drop`.
/// Global map cleanup (`all_tasks`, `task_cpu`, etc.) must have been performed
/// by the caller (e.g., `exit_current_task`) BEFORE reaching this point.
pub(super) fn pick_next_task_local(cpu: &mut SchedulerCpu, cpu_index: usize) -> Arc<Task> {
    // Step 1: dispose of the current task.
    if let Some(task) = cpu.current_task.take() {
        match task.get_state() {
            TaskState::Running => {
                task.set_state(TaskState::Ready);
                if !Arc::ptr_eq(&task, &cpu.idle_task) {
                    // Defer re-queue to finish_switch (not yet safe to enqueue :
                    // another CPU could steal it before our context is saved).
                    cpu.task_to_requeue = Some(task);
                }
            }
            TaskState::Dead => {
                // Global maps already cleaned by exit_current_task / kill_task.
                // Defer the Arc drop so KernelStack::drop => buddy_alloc runs
                // outside any lock.
                cpu.task_to_drop = Some(task);
            }
            TaskState::Blocked | TaskState::Ready => {
                // Blocked: moved to blocked_tasks by block_current_task : do nothing.
                // Ready: shouldn't normally occur for current_task; safe to ignore.
            }
        }
    }

    // Step 2: pick from local class_rqs.
    // No e9 breadcrumbs here: this runs on every context switch, and a raw
    // `out 0xe9` per branch turns a busy system into an I/O storm.
    let next = if let Some(next) = cpu.class_rqs.pick_next(&cpu.class_table) {
        next
    } else {
        // Step 3: local queues empty : try work-stealing before idle.
        if let Some(stolen) = steal_task_local(cpu, cpu_index) {
            stolen
        } else {
            // Step 4: idle fallback.
            cpu.idle_task.clone()
        }
    };

    next.set_state(TaskState::Running);
    next.last_cpu.store(cpu_index, Ordering::Relaxed);
    let has_pending = next.pending_signals.unblocked(&next.blocked_signals) != 0;
    crate::arch::percpu::arm_signal_hint_for_scheduled(
        cpu_index,
        next.id.as_u64(),
        has_pending,
    );
    let class = cpu.class_table.class_for_task(&next);
    cpu.current_task = Some(next.clone());
    super::publish_current_task(cpu_index, &next, class);
    cpu.current_runtime = crate::process::sched::CurrentRuntime::new();
    next
}

/// Prepare a LOCAL-only context switch.
///
/// Updates the TSS, SYSCALL RSP, and CR3 for the next task. Returns the
/// raw pointer pair needed by `do_switch_context`.
///
/// Returns `None` if there is no task to switch to (same task or invalid context).
pub(super) fn yield_cpu_local(cpu: &mut SchedulerCpu, cpu_index: usize) -> Option<SwitchTarget> {
    let current = cpu.current_task.as_ref()?.clone();

    let next = pick_next_task_local(cpu, cpu_index);

    if Arc::ptr_eq(&current, &next) {
        return None;
    }
    if cpu_is_valid(cpu_index) {
        CPU_SWITCH_COUNT[cpu_index].fetch_add(1, Ordering::Relaxed);
    }

    if let Err(e) = validate_task_context(&next) {
        let bad_rsp = unsafe { (*next.context.get()).saved_rsp };
        let stk_base = next.kernel_stack.virt_base.as_u64();
        let stk_top = stk_base + next.kernel_stack.size as u64;
        crate::serial_println!(
            "[sched-local] WARN: invalid ctx task='{}' id={} cpu={}: {} \
             rsp={:#x} stack=[{:#x}..{:#x}] : restoring current",
            next.name,
            next.id.as_u64(),
            cpu_index,
            e,
            bad_rsp,
            stk_base,
            stk_top,
        );

        // Restore invariants: undo what pick_next_task_local mutated.
        let is_idle = Arc::ptr_eq(&next, &cpu.idle_task);
        drop(cpu.task_to_drop.take());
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
        if !is_idle {
            next.set_state(TaskState::Ready);
            let class = cpu.class_table.class_for_task(&next);
            cpu.class_rqs.enqueue(class, next);
        }
        return None;
    }

    // Update TSS.rsp0 and SYSCALL kernel RSP for the new task.
    let stack_top = next.kernel_stack.virt_base.as_u64() + next.kernel_stack.size as u64;
    crate::arch::tss::set_kernel_stack(crate::arch::xshim::VirtAddr::new(stack_top));
    crate::arch::syscall::set_kernel_rsp(stack_top);

    // The outgoing task is about to be saved by `do_switch_context`, i.e. as a
    // ret-based switch frame in `context.saved_rsp`. Any iret frame it may have
    // had (from an earlier Ring-3 preemption) becomes DEAD here: that area of
    // its kernel stack will be overwritten by the blocking syscall/IRQ activity
    // before the task runs again. Leaving `ResumeKind::IretFrame` + a stale
    // `interrupt_rsp` lets the timer path later "resume" it by popping 15 GPRs
    // and iretq-ing into whatever now lives there (observed: wild jump to a
    // user stack address / small data value -> kernel instruction fetch fault).
    current.set_resume_kind(crate::process::task::ResumeKind::RetFrame);
    current.set_interrupt_rsp(0);

    // Switch CR3 if the new task has a different address space.
    // SAFETY: The new task's address space has a valid PML4 with the kernel half mapped.
    unsafe {
        next.process.address_space_arc().switch_to();
    }

    Some(SwitchTarget {
        old_rsp_ptr: unsafe { &raw mut (*current.context.get()).saved_rsp },
        new_rsp_ptr: unsafe { &raw const (*next.context.get()).saved_rsp },
        old_fpu_ptr: current.fpu_state.get() as *mut u8,
        new_fpu_ptr: next.fpu_state.get() as *const u8,
        old_xcr0: current
            .xcr0_mask
            .load(core::sync::atomic::Ordering::Relaxed),
        new_xcr0: next.xcr0_mask.load(core::sync::atomic::Ordering::Relaxed),
    })
}

/// Post-switch cleanup using only LOCAL state: re-enqueue the previous task
/// and optionally extract the task-to-drop for deferred deallocation.
///
/// Returns `(task_to_drop, stale_requeue)`.  `stale_requeue` is a task that was
/// staged in `task_to_requeue` but whose state changed (Dead/Blocked) while it
/// was in flight; it must **not** be re-enqueued, and is handed back so the
/// caller can drop its `Arc` after releasing the LOCAL lock.
pub(super) fn drain_post_switch_local(
    cpu: &mut SchedulerCpu,
    take_drop: bool,
) -> (Option<Arc<Task>>, Option<Arc<Task>>) {
    // Re-publish before anything can be deallocated: the previous task may be
    // dropped below (last `Arc`), and the timer hardirq must not chase its
    // `ticks` pointer afterwards.
    if let Some(current) = cpu.current_task.as_ref() {
        let class = cpu.class_table.class_for_task(current);
        super::publish_current_task(crate::arch::percpu::current_cpu_index(), current, class);
    }
    let task_to_drop = if take_drop {
        cpu.task_to_drop.take()
    } else {
        None
    };
    let mut stale_requeue = None;
    if let Some(task) = cpu.task_to_requeue.take() {
        // Only a runnable task may go back on a run queue.  A concurrent
        // kill/suspend can flip the state while it sits in `task_to_requeue`;
        // re-enqueuing it would resurrect a Dead/Blocked task (double RT
        // insertion / list corruption).
        match task.get_state() {
            TaskState::Ready | TaskState::Running => {
                let class = cpu.class_table.class_for_task(&task);
                cpu.class_rqs.enqueue(class, task);
            }
            _ => stale_requeue = Some(task),
        }
    }
    (task_to_drop, stale_requeue)
}
