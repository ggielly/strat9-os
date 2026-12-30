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

use super::{runtime_ops::finish_switch, *};
use crate::{memory::UserSliceWrite, sync::FixedQueue};

const PENDING_SILO_CLEANUPS_CAPACITY: usize = 256;

static PENDING_SILO_CLEANUPS: SpinLock<FixedQueue<TaskId, PENDING_SILO_CLEANUPS_CAPACITY>> =
    SpinLock::new(FixedQueue::new());

/// Dead tasks killed while still running whose resource teardown must happen
/// only after the target CPU has switched away from them.
static PENDING_TASK_CLEANUPS: SpinLock<FixedQueue<Arc<Task>, PENDING_SILO_CLEANUPS_CAPACITY>> =
    SpinLock::new(FixedQueue::new());

/// Queues resource teardown for a dead task once it is no longer current, or
/// drops it directly when no teardown was requested.
pub(crate) fn defer_or_drop_dead_task(task: Option<Arc<Task>>) {
    let Some(task) = task else {
        return;
    };
    if task.cleanup_on_drop.swap(false, Ordering::AcqRel) {
        let mut guard = PENDING_TASK_CLEANUPS.lock();
        let rejected = guard.push_back(task).err();
        drop(guard);
        if rejected.is_some() {
            log::error!("[sched] pending task cleanup queue full; resources leaked");
        }
    }
}

/// Thread groups whose namespace/VFS bindings must be released at a safe
/// point (the reap path holds the scheduler lock, where VFS access is
/// forbidden).
static PENDING_BINDING_CLEANUPS: SpinLock<FixedQueue<Pid, PENDING_SILO_CLEANUPS_CAPACITY>> =
    SpinLock::new(FixedQueue::new());

/// Mark the current task as Dead and yield to the scheduler.
///
/// Called by SYS_PROC_EXIT. The task will not be re-queued because
/// `pick_next_task()` only re-queues tasks in `Running` state.
/// This function does not return.
pub fn exit_current_task(exit_code: i32) -> ! {
    // -- clear_child_tid (POSIX pthread join) --
    // Must happen BEFORE we drop the address space - write 0 to the TID pointer
    // and do a futex_wake so any waiting pthread_join() can proceed.
    if let Some(task) = current_task_clone() {
        let tidptr = task
            .clear_child_tid
            .load(core::sync::atomic::Ordering::Relaxed);
        if tidptr != 0 {
            let zero = 0u32.to_ne_bytes();
            // POSIX clear_child_tid targets a userspace u32; keep the existing
            // alignment check for futex semantics, but validate the mapping via
            // UserSliceWrite instead of dereferencing the raw userspace pointer.
            if (tidptr & 3) == 0 {
                if let Ok(user) = UserSliceWrite::new(tidptr, zero.len()) {
                    user.copy_from(&zero);
                }
                // Futex wake: wake all threads waiting on this address (e.g. pthread_join).
                let _ = crate::syscall::futex::sys_futex_wake(tidptr, u32::MAX);
            }
        }

        // -- robust_list (clean up held mutexes) --
        // Walk the robust list and mark any held futexes as FUTEX_OWNER_DIED,
        // then wake waiters. Prevents deadlocks when a thread dies holding a mutex.
        crate::syscall::robust_list::cleanup_robust_list(&task);

        // -- user-stack canary check (issue #63) --
        // The address space is still alive here (it dies with the Process
        // Arc later), so the top-of-stack word can still be read.
        task.verify_user_stack_canary();

        // -- kernel-owned user stack (/thread/create) --
        // Reclaim the user stack the kernel allocated for this thread. Done
        // while still the running task so the address space is current on
        // this CPU; idempotent with the cleanup_task_resources path.
        crate::process::thread_ops::reclaim_kernel_user_stack(&task);

        // -- descriptors (POSIX: closed when the last thread exits) --
        // The fd table is shared by the whole thread group, so only the last
        // thread may close it. Closing here (not at reap) releases pipe ends
        // so peers waiting for EOF can proceed while we are still a zombie.
        if !task.is_kthread.load(core::sync::atomic::Ordering::Relaxed)
        && crate::process::get_task_ids_in_tgid(task.tgid).len() <= 1
    {
            // SAFETY: last thread of the process; no other thread can
            // concurrently access the shared descriptor table.
            {
                let detached = task.process.fd_table.lock().take_all();
                drop(detached);
            };

            // -- IPC ports served by this process --
            // Tear them down now, not when the parent finally reaps the
            // zombie: a scheme server that exits (or panics) while its
            // parent never calls wait() would otherwise leave its mount
            // pointing at a live-looking port that nobody serves, and every
            // client of that scheme (`ls /bus`, `stat /net`, ...) would block
            // forever. Queued/pending callers get an error reply instead.
            // Idempotent with `cleanup_task_resources` at reap time.
            crate::ipc::port::cleanup_ports_for_task(task.id);

            // -- namespace/VFS bindings owned by this thread group --
            // Drop them now so a crashed client cannot leave an EEXIST path
            // behind for its next incarnation. Idempotent with the reap-time
            // cleanup below; bounded by the binding/mount table sizes.
            crate::namespace::release_owned_by(task.tgid);
            crate::vfs::unmount_owned_by(task.tgid);
        }
    }

    let cpu_index = current_cpu_index();
    let mut parent_to_signal: Option<TaskId> = None;
    let mut ipi_to_cpu: Option<usize> = None;
    let mut terminated_task: Option<TaskId> = None;
    {
        let saved_flags = save_flags_and_cli();
        // Lock order: GLOBAL (rank 1) -> IDENTITY write (rank 2).
        lockdep_acquire(LockRank::Global, None);
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        let current = {
            lockdep_acquire(LockRank::Local, Some(cpu_index));
            let local = LOCAL_SCHEDULERS[cpu_index].lock();
            let task = local.as_ref().and_then(|cpu| cpu.current_task.clone());
            lockdep_release(LockRank::Local);
            drop(local);
            task
        };
        if let Some(ref mut sched) = *scheduler {
            if let Some(current) = current {
                let current_id = current.id;
                let current_pid = current.pid;
                terminated_task = Some(current_id);
                // Serialize the Dead transition with block/suspend (BLOCKED ->
                // LOCAL, under GLOBAL) and drop any stale blocked entry a
                // racing suspend could have installed.
                lockdep_acquire(LockRank::Blocked, None);
                let mut blocked = super::BLOCKED_TASKS.lock();
                lockdep_acquire(LockRank::Local, Some(cpu_index));
                {
                    let mut local = LOCAL_SCHEDULERS[cpu_index].lock();
                    if let Some(ref cpu) = *local {
                        if let Some(ref cur) = cpu.current_task {
                            if cur.id == current_id {
                                cur.set_state(TaskState::Dead);
                            }
                        }
                    }
                }
                lockdep_release(LockRank::Local);
                if let Some(stale) = blocked.remove(&current_id) {
                    stale.end_block();
                }
                lockdep_release(LockRank::Blocked);
                drop(blocked);
                let parent = {
                    lockdep_acquire(LockRank::IdentityR, None);
                    let identity = SCHED_IDENTITY.read();
                    let p = identity.parent_of.get(&current_id).copied();
                    lockdep_release(LockRank::IdentityR);
                    drop(identity);
                    p
                };
                let _ = sched.clear_task_wake_deadline_locked(current_id);
    crate::process::timeout::disarm(&current);
    crate::process::timeout::disarm_itimer_real(&current);
                // Drop any per-CPU signal hint still tagged with this task so
                // it cannot force the scheduler-lock fallback on another CPU.
                crate::arch::percpu::clear_signal_hint_for_task(current_id.as_u64());
                current.set_state(TaskState::Dead);
                sched.task_cpu.remove(&current_id);
                {
                    lockdep_acquire(LockRank::IdentityW, None);
                    let mut identity = SCHED_IDENTITY.write();
                    GlobalSchedState::unregister_identity_locked(
                        &mut identity,
                        current_id,
                        current_pid,
                        current.tid,
                    );
                    identity.parent_of.remove(&current_id);
                    lockdep_release(LockRank::IdentityW);
                    drop(identity);
                }

                {
                    lockdep_acquire(LockRank::IdentityW, None);
                    let mut identity = SCHED_IDENTITY.write();
                    ipi_to_cpu = reparent_children(sched, &mut identity, current_id);
                    lockdep_release(LockRank::IdentityW);
                    drop(identity);
                }

                if parent.is_some() {
                    sched.zombies.insert(current_id, (exit_code, current_pid));
                }
                if let Some(parent_id) = parent {
                    let (_, ipi_wake) = sched.wake_task_locked(parent_id);
                    if ipi_to_cpu.is_none() {
                        ipi_to_cpu = ipi_wake;
                    }
                    parent_to_signal = Some(parent_id);
                }
            }
        }
        lockdep_release(LockRank::Global);
        drop(scheduler);
        restore_flags(saved_flags);
    }
    if let Some(task_id) = terminated_task {
        queue_silo_cleanup(task_id);
    }
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }

    if let Some(parent_id) = parent_to_signal {
        // Must happen outside scheduler lock to avoid lock recursion.
        let _ =
            crate::process::signal::send_signal(parent_id, crate::process::signal::Signal::SIGCHLD);
    }

    // Yield to pick the next task. Since we're Dead, we won't come back.
    // Use yield_dead_task() which bypasses the PreemptGuard check : the task
    // is already marked Dead and will never run again, so the guard is irrelevant.
    // Using yield_task() here would silently return if a PreemptGuard is active,
    // leaving the dead task spinning in the hlt() loop below.
    yield_dead_task();

    // Safety net - should never reach here
    loop {
        crate::arch::hlt();
    }
}

/// Get the current task's ID (if any task is running).
pub fn current_task_id() -> Option<TaskId> {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();
    let id = LOCAL_SCHEDULERS[cpu_index]
        .lock()
        .as_ref()
        .and_then(|cpu| cpu.current_task.as_ref().map(|t| t.id));
    restore_flags(saved_flags);
    id
}

/// Get the current task's ID without blocking (safe for exceptions).
pub fn current_task_id_try() -> Option<TaskId> {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();
    let id = LOCAL_SCHEDULERS[cpu_index]
        .try_lock_no_irqsave()
        .and_then(|guard| {
            guard
                .as_ref()
                .and_then(|cpu| cpu.current_task.as_ref().map(|t| t.id))
        });
    restore_flags(saved_flags);
    id
}

/// Get the current process ID (POSIX pid).
pub fn current_pid() -> Option<Pid> {
    current_task_clone().map(|t| t.pid)
}

/// Get the current thread ID (POSIX tid).
pub fn current_tid() -> Option<Tid> {
    current_task_clone().map(|t| t.tid)
}

/// Get the current process group id.
pub fn current_pgid() -> Option<Pid> {
    current_task_clone().map(|t| t.pgid.load(Ordering::Relaxed))
}

/// Get the current session id.
pub fn current_sid() -> Option<Pid> {
    current_task_clone().map(|t| t.sid.load(Ordering::Relaxed))
}

/// Get the current task (cloned Arc), if any.
#[track_caller]
pub fn current_task_clone() -> Option<Arc<Task>> {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();
    let caller = core::panic::Location::caller();
    let task = LOCAL_SCHEDULERS[cpu_index].lock().as_ref().and_then(|cpu| {
        let arc = cpu.current_task.as_ref()?;
        let strong = Arc::strong_count(arc);
        // Heuristic only: strong_count can move concurrently, so this is a
        // diagnostic signal for suspicious scheduler state, not a formal
        // corruption proof. Keep the warning but do not mutate scheduler state.
        if strong == 0 || strong > (isize::MAX as usize) / 2 {
            let ptr = Arc::as_ptr(arc) as *const u8;
            crate::serial_println!(
                "[sched] suspicious Arc refcount (heuristic): cpu={} strong={:#x} ptr={:p} caller={}:{}",
                cpu_index,
                strong,
                ptr,
                caller.file(),
                caller.line(),
            );
        }
        Some(arc.clone())
    });
    restore_flags(saved_flags);
    task
}

/// Best-effort, non-blocking variant of [`current_task_clone`].
///
/// Returns `None` when the scheduler lock is contended.
/// Useful in cleanup paths where blocking on `GLOBAL_SCHED_STATE.lock()` could deadlock.
#[track_caller]
pub fn current_task_clone_try() -> Option<Arc<Task>> {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();
    let caller = core::panic::Location::caller();
    let task = LOCAL_SCHEDULERS[cpu_index]
        .try_lock_no_irqsave()
        .and_then(|guard| {
            guard.as_ref().and_then(|cpu| {
                let arc = cpu.current_task.as_ref()?;
                let strong = Arc::strong_count(arc);
                // Heuristic only: strong_count can move concurrently, so this is a
                // diagnostic signal for suspicious scheduler state, not a formal
                // corruption proof.
                if strong == 0 || strong > (isize::MAX as usize) / 2 {
                    let ptr = Arc::as_ptr(arc) as *const u8;
                    crate::serial_println!(
                        "[sched] suspicious Arc refcount (heuristic): cpu={} strong={:#x} ptr={:p} caller={}:{}",
                        cpu_index,
                        strong,
                        ptr,
                        caller.file(),
                        caller.line(),
                    );
                }
                Some(arc.clone())
            })
        });
    restore_flags(saved_flags);
    task
}

/// Debug-only blocking variant used to diagnose early ring3 entry stalls.
///
/// Spins with `try_lock()` so we can emit progress logs instead of blocking
/// silently on `GLOBAL_SCHED_STATE.lock()`.
pub fn current_task_clone_spin_debug(trace_label: &str) -> Option<Arc<Task>> {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();
    let mut spins = 0usize;
    let result = loop {
        if let Some(guard) = LOCAL_SCHEDULERS[cpu_index].try_lock_no_irqsave() {
            break guard.as_ref().and_then(|cpu| {
                if cpu.current_task.is_none() {
                    debug_trace_putc(b'N');
                    return None;
                }
                let arc = cpu.current_task.as_ref().unwrap();
                let strong = Arc::strong_count(arc);
                // Racy, pifometric diagnostic only: strong_count can move
                // concurrently, so this is a heuristic for suspicious
                // scheduler state, not a formal corruption proof.
                if strong == 0 || strong > (isize::MAX as usize) / 2 {
                    let ptr = Arc::as_ptr(arc) as *const u8;
                    crate::serial_force_println!(
                        "[trace][sched] {} suspicious current_task heuristic cpu={} strong={:#x} ptr={:p}",
                        trace_label,
                        cpu_index,
                        strong,
                        ptr,
                    );
                }
                Some(arc.clone())
            });
        }

        spins = spins.saturating_add(1);
        if spins == 2_000_000 {
            crate::serial_force_println!(
                "[trace][sched] {} waiting current_task cpu={} owner_cpu={}",
                trace_label,
                cpu_index,
                GLOBAL_SCHED_STATE.owner_cpu()
            );
            spins = 0;
        }
        core::hint::spin_loop();
    };
    restore_flags(saved_flags);
    result
}

/// Resolve a POSIX pid to internal TaskId.
pub fn get_task_id_by_pid(pid: Pid) -> Option<TaskId> {
    SCHED_IDENTITY.read().pid_to_task.get(&pid).copied()
}

/// Resolve a POSIX pid to the corresponding task.
pub fn get_task_by_pid(pid: Pid) -> Option<Arc<Task>> {
    let tid = get_task_id_by_pid(pid)?;
    get_task_by_id(tid)
}

/// Resolve a direct child of `parent` by POSIX pid.
///
/// Unlike the global pid index, this remains valid after the child has called
/// exit and before it is reaped, because the task object stays in `all_tasks`
/// until waitpid consumes the zombie.
///
/// Lock order: `GLOBAL_SCHED_STATE` before `SCHED_IDENTITY` (see module docs).
pub fn get_child_task_id_by_pid(parent: TaskId, pid: Pid) -> Option<TaskId> {
    let saved_flags = save_flags_and_cli();
    let out = {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            let children = {
                let identity = SCHED_IDENTITY.read();
                identity
                    .children_of
                    .get(&parent)
                    .cloned()
                    .unwrap_or_default()
            };
            if children.is_empty() {
                None
            } else {
                children.iter().copied().find(|child_id| {
                    sched
                        .all_tasks
                        .get(child_id)
                        .map(|task| task.pid == pid)
                        .unwrap_or(false)
                })
            }
        } else {
            None
        }
    };
    restore_flags(saved_flags);
    out
}

/// Resolve a POSIX tid to the corresponding internal task id.
pub fn get_task_id_by_tid(tid: Tid) -> Option<TaskId> {
    let identity = SCHED_IDENTITY.read();
    identity
        .tid_to_task
        .get(&tid)
        .copied()
        .or_else(|| identity.pid_to_task.get(&(tid as Pid)).copied())
}

/// Resolve a direct child of `parent` by POSIX tid.
///
/// This remains valid for dead-but-not-yet-reaped threads because it scans the
/// caller's child set and the retained task object instead of relying on the
/// global tid index removed during exit.
///
/// Lock order: `GLOBAL_SCHED_STATE` before `SCHED_IDENTITY` (see module docs).
pub fn get_child_task_id_by_tid(parent: TaskId, tid: Tid) -> Option<TaskId> {
    let saved_flags = save_flags_and_cli();
    let out = {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            let children = {
                let identity = SCHED_IDENTITY.read();
                identity
                    .children_of
                    .get(&parent)
                    .cloned()
                    .unwrap_or_default()
            };
            if children.is_empty() {
                None
            } else {
                children.iter().copied().find(|child_id| {
                    sched
                        .all_tasks
                        .get(child_id)
                        .map(|task| task.tid == tid)
                        .unwrap_or(false)
                })
            }
        } else {
            None
        }
    };
    restore_flags(saved_flags);
    out
}

/// Resolve a PID to the current process group id.
pub fn get_pgid_by_pid(pid: Pid) -> Option<Pid> {
    SCHED_IDENTITY.read().pid_to_pgid.get(&pid).copied()
}

/// Resolve a PID to the current session id.
pub fn get_sid_by_pid(pid: Pid) -> Option<Pid> {
    SCHED_IDENTITY.read().pid_to_sid.get(&pid).copied()
}

/// Collect task IDs that currently belong to process group `pgid`.
pub fn get_task_ids_in_pgid(pgid: Pid) -> alloc::vec::Vec<TaskId> {
    use alloc::vec::Vec;
    SCHED_IDENTITY
        .read()
        .pgid_members
        .get(&pgid)
        .cloned()
        .unwrap_or_else(Vec::new)
}

/// Collect task IDs that currently belong to thread group `tgid`.
pub fn get_task_ids_in_tgid(tgid: Pid) -> alloc::vec::Vec<TaskId> {
    use alloc::vec::Vec;
    let saved_flags = save_flags_and_cli();
    let out = {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            sched
                .all_tasks
                .values()
                .filter(|task| task.tgid == tgid)
                .map(|task| task.id)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        }
    };
    restore_flags(saved_flags);
    out
}

/// True when at least one task of thread group `tgid` is still tracked.
///
/// Dead-owner detection for namespace bindings: a reaped tgid owns nothing.
pub fn tgid_is_alive(tgid: Pid) -> bool {
    let saved_flags = save_flags_and_cli();
    let alive = GLOBAL_SCHED_STATE
        .lock()
        .as_ref()
        .is_some_and(|sched| sched.all_tasks.values().any(|task| task.tgid == tgid));
    restore_flags(saved_flags);
    alive
}

/// Set process group id for `target_pid` (or current if `None`).
pub fn set_process_group(
    requester: TaskId,
    target_pid: Option<Pid>,
    new_pgid: Option<Pid>,
) -> Result<Pid, crate::syscall::error::SyscallError> {
    use crate::syscall::error::SyscallError;

    let saved_flags = save_flags_and_cli();
    let result = (|| -> Result<Pid, SyscallError> {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        let sched = scheduler.as_ref().ok_or(SyscallError::Fault)?;

        let requester_task = sched
            .all_tasks
            .get(&requester)
            .cloned()
            .ok_or(SyscallError::Fault)?;
        let requester_sid = requester_task.sid.load(Ordering::Relaxed);

        let target_id = match target_pid {
            None => requester,
            Some(pid) => SCHED_IDENTITY
                .read()
                .pid_to_task
                .get(&pid)
                .copied()
                .ok_or(SyscallError::NotFound)?,
        };

        if target_id != requester {
            let is_child = SCHED_IDENTITY
                .read()
                .children_of
                .get(&requester)
                .map(|children| children.iter().any(|child| *child == target_id))
                .unwrap_or(false);
            if !is_child {
                return Err(SyscallError::PermissionDenied);
            }
        }

        let target_task = sched
            .all_tasks
            .get(&target_id)
            .cloned()
            .ok_or(SyscallError::NotFound)?;
        let target_pid_value = target_task.pid;
        let target_sid = target_task.sid.load(Ordering::Relaxed);

        if target_sid != requester_sid {
            return Err(SyscallError::PermissionDenied);
        }

        if target_pid_value == target_sid {
            return Err(SyscallError::PermissionDenied);
        }

        let desired_pgid = new_pgid.unwrap_or(target_pid_value);
        if desired_pgid != target_pid_value {
            let group_leader_tid = SCHED_IDENTITY
                .read()
                .pid_to_task
                .get(&desired_pgid)
                .copied()
                .ok_or(SyscallError::NotFound)?;
            let group_leader = sched
                .all_tasks
                .get(&group_leader_tid)
                .ok_or(SyscallError::NotFound)?;
            if group_leader.sid.load(Ordering::Relaxed) != target_sid {
                return Err(SyscallError::PermissionDenied);
            }
        }

        // Mutate identity maps under SCHED_IDENTITY lock while still holding GLOBAL_SCHED_STATE.
        let old_pgid = target_task.pgid.load(Ordering::Relaxed);
        let actual_new_pgid = new_pgid.unwrap_or(target_task.pid);
        target_task.pgid.store(actual_new_pgid, Ordering::Relaxed);
        {
            let mut identity = SCHED_IDENTITY.write();
            GlobalSchedState::member_remove(&mut identity.pgid_members, old_pgid, target_id);
            GlobalSchedState::member_add(&mut identity.pgid_members, actual_new_pgid, target_id);
            identity
                .pid_to_pgid
                .insert(target_task.pid, actual_new_pgid);
        }
        Ok(actual_new_pgid)
    })();
    restore_flags(saved_flags);
    result
}

/// Create a new session for the calling task.
pub fn create_session(requester: TaskId) -> Result<Pid, crate::syscall::error::SyscallError> {
    use crate::syscall::error::SyscallError;

    let saved_flags = save_flags_and_cli();
    let result = (|| -> Result<Pid, SyscallError> {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        let sched = scheduler.as_ref().ok_or(SyscallError::Fault)?;
        let requester_task = sched
            .all_tasks
            .get(&requester)
            .cloned()
            .ok_or(SyscallError::Fault)?;

        let pid = requester_task.pid;
        if requester_task.pgid.load(Ordering::Relaxed) == pid {
            return Err(SyscallError::PermissionDenied);
        }

        let old_sid = requester_task.sid.load(Ordering::Relaxed);
        let old_pgid = requester_task.pgid.load(Ordering::Relaxed);
        requester_task.sid.store(pid, Ordering::Relaxed);
        requester_task.pgid.store(pid, Ordering::Relaxed);
        {
            let mut identity = SCHED_IDENTITY.write();
            GlobalSchedState::member_remove(&mut identity.sid_members, old_sid, requester);
            GlobalSchedState::member_remove(&mut identity.pgid_members, old_pgid, requester);
            GlobalSchedState::member_add(&mut identity.sid_members, pid, requester);
            GlobalSchedState::member_add(&mut identity.pgid_members, pid, requester);
            identity.pid_to_sid.insert(pid, pid);
            identity.pid_to_pgid.insert(pid, pid);
        }
        Ok(pid)
    })();
    restore_flags(saved_flags);
    result
}

/// Get a task by its TaskId (if still registered).
pub fn get_task_by_id(id: TaskId) -> Option<Arc<Task>> {
    let saved_flags = save_flags_and_cli();
    let task = {
        let scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref sched) = *scheduler {
            sched.all_tasks.get(&id).cloned()
        } else {
            None
        }
    };
    restore_flags(saved_flags);
    task
}

/// Update a task scheduling policy and requeue if needed.
pub fn set_task_sched_policy(id: TaskId, policy: crate::process::sched::SchedPolicy) -> bool {
    let saved_flags = save_flags_and_cli();
    let mut ipi_to_cpu: Option<usize> = None;
    let updated = {
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            let cpu_index = sched.task_cpu.get(&id).copied().unwrap_or(0);
            let task = match sched.all_tasks.get(&id).cloned() {
                Some(t) => t,
                None => {
                    // Restore the interrupt state before bailing out: an early
                    // return through the lock guard alone would leave IRQs
                    // disabled on this CPU.
                    drop(scheduler);
                    restore_flags(saved_flags);
                    return false;
                }
            };
            task.set_sched_policy(policy);
            let class = sched.class_table.class_for_task(&task);

            if let Some(ref mut local_cpu) = *LOCAL_SCHEDULERS[cpu_index].lock() {
                // If task is queued in ready classes, migrate it to the new class.
                if local_cpu.class_rqs.remove(id) {
                    local_cpu.class_rqs.enqueue(class, task.clone());
                }
                local_cpu.need_resched = true;
            }
            if cpu_index != current_cpu_index() {
                ipi_to_cpu = Some(cpu_index);
            }
            sched_trace(format_args!(
                "set_policy task={} cpu={} policy={:?}",
                id.as_u64(),
                cpu_index,
                policy
            ));
            true
        } else {
            false
        }
    };
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
    restore_flags(saved_flags);
    updated
}

/// Get parent task ID for a child task.
pub fn get_parent_id(child: TaskId) -> Option<TaskId> {
    SCHED_IDENTITY.read().parent_of.get(&child).copied()
}

/// Get parent process ID for a child task.
pub fn get_parent_pid(child: TaskId) -> Option<Pid> {
    let parent_tid = get_parent_id(child)?;
    let parent = get_task_by_id(parent_tid)?;
    Some(parent.pid)
}

/// Try to reap a zombie child.
///
/// `target=None` means "any child".
pub fn try_wait_child(parent: TaskId, target: Option<TaskId>) -> WaitChildResult {
    let saved_flags = save_flags_and_cli();
    let (result, cleanup_task) = {
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            sched.try_reap_child_locked(parent, target)
        } else {
            (WaitChildResult::NoChildren, None)
        }
    };
    restore_flags(saved_flags);
    if let Some(task) = cleanup_task {
        // Resource teardown (ports, VFS bindings, address space) may allocate
        // or take VFS/IPC locks: run it after releasing the scheduler lock.
        cleanup_task_resources(&task);
    }
    result
}

/// Block the current task and yield to the scheduler.
///
/// The current task is moved from Running to Blocked state and placed
/// in the `blocked_tasks` map. It will not be re-scheduled until
/// `wake_task(id)` is called.
///
/// ## Lock design
///
/// This function acquires **only** the `BLOCKED_TASKS` lock + the current
/// CPU's `LOCAL_SCHEDULERS[cpu]` lock. It does **not** touch
/// `GLOBAL_SCHED_STATE`, avoiding contention with cold-path operations
/// (fork, exit, kill).
///
/// ## Lost-wakeup prevention
///
/// Before actually blocking, this function checks the task's `wake_pending`
/// flag. If a concurrent `wake_task()` fired between the moment the task
/// added itself to a `WaitQueue` and this call, the flag will be set and
/// the function returns immediately without blocking.
///
/// Must NOT be called with interrupts disabled or while holding the
/// scheduler lock (this function acquires both).
pub fn block_current_task() {
    let saved_flags = save_flags_and_cli();
    let cpu_index = current_cpu_index();

    let switch_target = {
        // Lock order: BLOCKED (rank 3) -> LOCAL (rank 4).
        lockdep_acquire(LockRank::Blocked, None);
        let mut blocked = super::BLOCKED_TASKS.lock();
        lockdep_acquire(LockRank::Local, Some(cpu_index));
        let mut local = LOCAL_SCHEDULERS[cpu_index].lock();
        let out = if let Some(ref mut cpu) = *local {
            if let Some(ref current) = cpu.current_task {
                if current.get_state() == TaskState::Dead {
                    // A kill raced us while we were entering block: yield as a
                    // dead task instead of resurrecting it into BLOCKED_TASKS.
                    super::core_impl::yield_cpu_local(cpu, cpu_index)
                } else if current
                    .wake_pending
                    .swap(false, core::sync::atomic::Ordering::AcqRel)
                {
                    // Pending wakeup consumed - do not block.
                    None
                } else {
                    current.set_state(TaskState::Blocked);
                    current.begin_block();
                    if crate::trace::enabled(crate::trace::category::SCHED_BLOCK) {
                        crate::trace::record(
                            crate::trace::category::SCHED_BLOCK,
                            crate::trace::TraceKind::SchedBlock,
                            0,
                            crate::trace::TraceTaskCtx::from_task(current.as_ref()),
                            0,
                            0,
                            current.id.as_u64(),
                            0,
                        );
                    }
                    // Record home CPU so wake_task can route without GLOBAL.
                    current
                        .home_cpu
                        .store(cpu_index, core::sync::atomic::Ordering::Relaxed);
                    blocked.insert(current.id, current.clone());
                    super::core_impl::yield_cpu_local(cpu, cpu_index)
                }
            } else {
                None
            }
        } else {
            None
        };
        lockdep_release(LockRank::Local);
        drop(local);
        lockdep_release(LockRank::Blocked);
        drop(blocked);
        out
    }; // Locks released

    if let Some(ref target) = switch_target {
        // SAFETY: no scheduler locks held, no allocation, no IPI.
        unsafe {
            crate::process::task::do_switch_context(target);
        }
        finish_switch();
    }

    restore_flags(saved_flags);
}

/// Wake a blocked task by its ID.
///
/// Moves the task from `blocked_tasks` to the ready queue and sets its
/// state to Ready. Returns `true` if the task was found and woken.
///
/// ## Lock design
///
/// The primary path (task found in `BLOCKED_TASKS`) acquires **only** the
/// `BLOCKED_TASKS` lock + the target CPU's `LOCAL_SCHEDULERS[cpu]` lock.
/// It does **not** touch `GLOBAL_SCHED_STATE`, avoiding contention with
/// cold-path operations (fork, exit, kill).
///
/// ## Lost-wakeup prevention
///
/// If the task is not yet in `blocked_tasks` (it is still transitioning
/// from Ready -> Blocked inside `block_current_task()`), this function sets
/// the task's `wake_pending` flag so that `block_current_task()` will see
/// the pending wakeup and return immediately without actually blocking.
pub fn wake_task(id: TaskId) -> bool {
    wake_task_with(id, false, None)
}

pub fn wake_task_deadline(id: TaskId, deadline_ns: u64) -> bool {
    wake_task_with(id, false, Some(deadline_ns))
}

/// Like [`wake_task`], but place the woken task on the **calling** CPU when
/// its affinity allows it (directed wakeup).
///
/// Used by the IPC v2 call fast path (N3, spec §10): the server is enqueued
/// on the caller's CPU, without an IPI, and runs as soon as the caller
/// blocks waiting for the reply; the reply wakes the caller back the same
/// way. This is a placement hint, not a scheduling-context donation: the
/// local scheduler class still decides when the woken task runs.
pub fn wake_task_here(id: TaskId) -> bool {
    wake_task_with(id, true, None)
}

fn wake_task_with(id: TaskId, here: bool, expected_deadline: Option<u64>) -> bool {
    let saved_flags = save_flags_and_cli();

    // --- Primary path: task is in BLOCKED_TASKS ---
    // Lock order: BLOCKED (rank 3) -> LOCAL (rank 4).
    let mut ipi_cpu: Option<usize> = None;
    let mut woken = false;

    {
        lockdep_acquire(LockRank::Blocked, None);
        let mut blocked = super::BLOCKED_TASKS.lock();
        let mut deadline_matches = true;
        if let Some(expected) = expected_deadline {
            deadline_matches = blocked
                .get(&id)
                .map(|t| t.wake_deadline_ns.load(core::sync::atomic::Ordering::Relaxed) == expected)
                .unwrap_or(false);
        }
        if let Some(task) = if deadline_matches {
            blocked.remove(&id)
        } else {
            None
        } {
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

            // --- CPU placement: directed (this CPU), else last_cpu, then home_cpu ---
            let last = task.last_cpu.load(core::sync::atomic::Ordering::Relaxed);
            let home = task.home_cpu.load(core::sync::atomic::Ordering::Relaxed);
            let here_cpu = current_cpu_index();
            let affinity = task
                .affinity_mask
                .load(core::sync::atomic::Ordering::Relaxed);
            let here_allowed =
                affinity == 0 || (here_cpu < 64 && affinity & (1u64 << here_cpu) != 0);
            let cpu_index = if here && here_allowed {
                here_cpu
            } else {
                super::placement_cpu(last, home)
            };

            if let Some(placed) = super::core_impl::enqueue_ready_on_any_cpu(&task, cpu_index) {
                if placed != here_cpu {
                    ipi_cpu = Some(placed);
                }
                woken = true;
            } else {
                // No local scheduler anywhere: restore blocked state so the
                // wake can be retried instead of losing the task.
                task.set_state(TaskState::Blocked);
                task.begin_block();
                blocked.insert(task.id, task);
            }
        }
        lockdep_release(LockRank::Blocked);
        drop(blocked);
    } // BLOCKED_TASKS lock released

    if woken {
        if let Some(ci) = ipi_cpu {
            send_resched_ipi_to_cpu(ci);
        }
        restore_flags(saved_flags);
        return true;
    }

    // === Fallback path: task not yet in BLOCKED_TASKS =================================
    // Lock order: GLOBAL (rank 1) -> BLOCKED (rank 3) -> LOCAL (rank 4).
    {
        lockdep_acquire(LockRank::Global, None);
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            let deadline_matches = match expected_deadline {
                Some(expected) => sched
                    .all_tasks
                    .get(&id)
                    .map(|t| {
                        t.wake_deadline_ns
                            .load(core::sync::atomic::Ordering::Relaxed)
                            == expected
                    })
                    .unwrap_or(false),
                None => true,
            };
            if deadline_matches {
                let (fallback_woken, fallback_ipi) = sched.wake_task_locked(id);
                woken = fallback_woken;
                if ipi_cpu.is_none() {
                    ipi_cpu = fallback_ipi;
                }
            }
        }
        lockdep_release(LockRank::Global);
    }

    if let Some(ci) = ipi_cpu {
        send_resched_ipi_to_cpu(ci);
    }
    restore_flags(saved_flags);
    woken
}

/// Sets task wake deadline.
pub fn set_task_wake_deadline(id: TaskId, deadline_ns: u64) -> bool {
    let saved_flags = save_flags_and_cli();
    let out = {
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            sched.set_task_wake_deadline_locked(id, deadline_ns)
        } else {
            false
        }
    };
    restore_flags(saved_flags);
    out
}

/// Performs the clear task wake deadline operation.
pub fn clear_task_wake_deadline(id: TaskId) -> bool {
    set_task_wake_deadline(id, 0)
}

/// Suspend a task by ID (best-effort).
///
/// Moves the task to the blocked map and marks it Blocked.
/// - If the task is the *current* task on *this* CPU, a context switch is
///   performed immediately.
/// - If the task is the *current* task on *another* CPU, an IPI is sent to
///   trigger preemption on that CPU. The task will not be re-queued at the
///   next tick because its state is Blocked.
///
/// ## Lock order
///
/// Canonical: BLOCKED (rank 3) → LOCAL (rank 4).
/// First path (current task): re-acquires LOCAL only for yield_cpu_local,
/// after BLOCKED has been released.
/// Ready-queue path: acquires LOCAL to remove, releases it, then acquires
/// BLOCKED to insert : this is safe because LOCAL is fully released before
/// BLOCKED is acquired (no nesting).
pub fn suspend_task(id: TaskId) -> bool {
    let saved_flags = save_flags_and_cli();
    let mut switch_target: Option<SwitchTarget> = None;
    let mut suspended = false;
    let mut ipi_to_cpu: Option<usize> = None;
    let my_cpu = current_cpu_index();
    let known_task = get_task_by_id(id);
    let mut current_cpu: Option<usize> = None;

    {
        // Hold BLOCKED across the current/ready-queue inspection and insertion
        // so a concurrent wake cannot set wake_pending and be lost between the
        // state change and the blocked-map insert. Lock order: BLOCKED (rank 3)
        // -> LOCAL (rank 4), one LOCAL at a time.
        lockdep_acquire(LockRank::Blocked, None);
        let mut blocked = super::BLOCKED_TASKS.lock();
        if blocked.contains_key(&id) {
            suspended = true;
        } else {
            // Path 1: current task on some CPU.
            for ci in 0..crate::arch::percpu::MAX_CPUS {
                if !super::cpu_is_online(ci) {
                    continue;
                }
                lockdep_acquire(LockRank::Local, Some(ci));
                let mut local = LOCAL_SCHEDULERS[ci].lock();
                let found = if let Some(ref mut cpu) = *local {
                    if let Some(ref current) = cpu.current_task {
                        if current.id == id && current.get_state() != TaskState::Dead {
                            current.set_state(TaskState::Blocked);
                            current
                                .home_cpu
                                .store(ci, core::sync::atomic::Ordering::Relaxed);
                            current.begin_block();
                            blocked.insert(id, current.clone());
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                } else {
                    false
                };
                drop(local);
                lockdep_release(LockRank::Local);
                if found {
                    current_cpu = Some(ci);
                    suspended = true;
                    break;
                }
            }

            // Path 2: ready queue (task is not running anywhere).
            if !suspended {
                if let Some(task) = known_task {
                    for ci in 0..crate::arch::percpu::MAX_CPUS {
                        if !super::cpu_is_online(ci) {
                            continue;
                        }
                        lockdep_acquire(LockRank::Local, Some(ci));
                        let removed = {
                            let mut local = LOCAL_SCHEDULERS[ci].lock();
                            if let Some(ref mut cpu) = *local {
                                cpu.class_rqs.remove(id)
                            } else {
                                false
                            }
                        };
                        lockdep_release(LockRank::Local);
                        if removed {
                            task.set_state(TaskState::Blocked);
                            task.home_cpu
                                .store(ci, core::sync::atomic::Ordering::Relaxed);
                            task.begin_block();
                            blocked.insert(task.id, task);
                            suspended = true;
                            break;
                        }
                    }
                }
            }
        }
        lockdep_release(LockRank::Blocked);
        drop(blocked);
    }

    if suspended {
        if let Some(ci) = current_cpu {
            if ci == my_cpu {
                // Re-acquire LOCAL (rank 4) to yield. Safe because IRQs
                // are disabled and BLOCKED is released.
                lockdep_acquire(LockRank::Local, Some(ci));
                let mut local = LOCAL_SCHEDULERS[ci].lock();
                if let Some(ref mut cpu) = *local {
                    switch_target = super::core_impl::yield_cpu_local(cpu, ci);
                }
                lockdep_release(LockRank::Local);
            } else {
                ipi_to_cpu = Some(ci);
            }
        }
    }

    if let Some(ref target) = switch_target {
        unsafe {
            crate::process::task::do_switch_context(target);
        }
        finish_switch();
    }
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
    restore_flags(saved_flags);
    suspended
}

/// Resume a previously suspended task by ID.
///
/// Moves the task from blocked to ready queue and marks it Ready.
///
/// ## Lock order
///
/// BLOCKED (rank 3) → release → LOCAL (rank 4).  No nesting:
/// BLOCKED is fully released before LOCAL is acquired.
pub fn resume_task(id: TaskId) -> bool {
    let saved_flags = save_flags_and_cli();
    let mut ipi_to_cpu: Option<usize> = None;

    let mut task_to_enqueue: Option<Arc<Task>> = None;
    {
        // Lock order: BLOCKED (rank 3).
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
            // --- CPU placement: prefer last_cpu, then home_cpu ---
            let last = task.last_cpu.load(core::sync::atomic::Ordering::Relaxed);
            let home = task.home_cpu.load(core::sync::atomic::Ordering::Relaxed);
            let cpu_index = super::placement_cpu(last, home);
            if let Some(placed) =
                super::core_impl::enqueue_ready_on_any_cpu(&task, cpu_index)
            {
                lockdep_release(LockRank::Blocked);
                drop(blocked);
                if placed != current_cpu_index() {
                    ipi_to_cpu = Some(placed);
                }
                task_to_enqueue = Some(task);
            } else {
                task.set_state(TaskState::Blocked);
                task.begin_block();
                blocked.insert(task.id, task);
                lockdep_release(LockRank::Blocked);
                drop(blocked);
            }
        } else {
            lockdep_release(LockRank::Blocked);
            drop(blocked);
        }
    }

    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
    restore_flags(saved_flags);
    task_to_enqueue.is_some()
}

/// Kill a task by ID (best-effort).
///
/// - Ready / blocked tasks are removed and marked Dead immediately.
/// - If the task is the *current* task on *this* CPU, a context switch is
///   performed immediately.
/// - If the task is the *current* task on *another* CPU, an IPI triggers
///   preemption on that CPU; the task will not be re-queued because its
///   state is Dead.
///
/// Returns `true` if the task was found and killed.
pub fn kill_task(id: TaskId) -> bool {
    let pid = crate::process::get_task_by_id(id)
        .map(|t| t.pid)
        .unwrap_or(0);
    crate::audit::log(
        crate::audit::AuditCategory::Process,
        pid,
        crate::silo::task_silo_id(id).unwrap_or(0),
        alloc::format!("kill_task tid={}", id.as_u64()),
    );
    let saved_flags = save_flags_and_cli();

    let mut switch_target: Option<SwitchTarget> = None;
    let mut killed = false;
    let mut ipi_to_cpu: Option<usize> = None;
    let mut parent_to_signal: Option<TaskId> = None;
    let mut cleanup_task: Option<Arc<Task>> = None;

    {
        lockdep_acquire(LockRank::Global, None);
        let mut scheduler = GLOBAL_SCHED_STATE.lock();
        if let Some(ref mut sched) = *scheduler {
            const FORCED_KILL_EXIT_CODE: i32 = 1;
            let my_cpu = current_cpu_index();

            // Check if the task is the current task on any CPU.
            // The Dead transition is performed *while* that CPU's LOCAL lock is
            // held and `current_task` is re-read under the guard, so a
            // concurrent switch on the target observes Dead and drops the task
            // instead of requeueing it.
            let mut running_hit: Option<(usize, Arc<Task>)> = None;
            for ci in 0..crate::arch::percpu::MAX_CPUS {
                if !super::cpu_is_online(ci) {
                    continue;
                }
                lockdep_acquire(LockRank::Local, Some(ci));
                let hit = LOCAL_SCHEDULERS[ci].lock().as_ref().and_then(|cpu| {
                    cpu.current_task.as_ref().and_then(|t| {
                        if t.id != id {
                            return None;
                        }
                        if t.get_state() == TaskState::Dead {
                            return Some(None);
                        }
                        t.set_state(TaskState::Dead);
                        Some(Some(t.clone()))
                    })
                });
                lockdep_release(LockRank::Local);
                match hit {
                    Some(Some(current)) => {
                        running_hit = Some((ci, current));
                        break;
                    }
                    // Found as current but already Dead: stop scanning.
                    Some(None) => break,
                    None => {}
                }
            }
            if let Some((ci, current)) = running_hit {
                let task_pid = current.pid;
                let _ = sched.clear_task_wake_deadline_locked(id);
                crate::arch::percpu::clear_signal_hint_for_task(id.as_u64());
                // A racing suspend may have parked the running task in the
                // blocked map; remove it now that the task is Dead.
                lockdep_acquire(LockRank::Blocked, None);
                if let Some(stale) = super::BLOCKED_TASKS.lock().remove(&id) {
                    stale.end_block();
                }
                lockdep_release(LockRank::Blocked);
                sched.task_cpu.remove(&id);
                let _ = sched.remove_all_task_locked(id);
                current.cleanup_on_drop.store(true, Ordering::Release);
                // Single identity write: unregister + reparent + remove parent.
                {
                    lockdep_acquire(LockRank::IdentityW, None);
                    let mut identity = SCHED_IDENTITY.write();
                    GlobalSchedState::unregister_identity_locked(
                        &mut identity,
                        id,
                        task_pid,
                        current.tid,
                    );
                    identity.parent_of.remove(&current.id);
                    lockdep_release(LockRank::IdentityW);
                    drop(identity);
                }
                // reparent_children needs a separate identity write since it
                // also needs sched.zombies check : but we can merge if we
                // pass a pre-built identity. For now keep separate.
                let (parent, ipi_death) = {
                    lockdep_acquire(LockRank::IdentityW, None);
                    let mut identity = SCHED_IDENTITY.write();
                    let result = reparent_children(sched, &mut identity, id);
                    // re-check parent after reparent may have removed it
                    let parent = identity.parent_of.get(&id).copied();
                    lockdep_release(LockRank::IdentityW);
                    drop(identity);
                    if let Some(parent_id) = parent {
                        sched.zombies.insert(id, (FORCED_KILL_EXIT_CODE, task_pid));
                        let (_, ipi_wake) = sched.wake_task_locked(parent_id);
                        (Some(parent_id), result.or(ipi_wake))
                    } else {
                        // Parent was not in identity, but might still need zombie entry
                        // if the task had a parent. Use reparent result as signal.
                        (None, result)
                    }
                };
                parent_to_signal = parent;
                killed = true;
                if ci == my_cpu {
                    lockdep_acquire(LockRank::Local, Some(ci));
                    let mut local = LOCAL_SCHEDULERS[ci].lock();
                    if let Some(ref mut cpu) = *local {
                        switch_target = super::core_impl::yield_cpu_local(cpu, ci);
                    }
                    lockdep_release(LockRank::Local);
                    drop(local);
                } else {
                    ipi_to_cpu = Some(ci);
                }
                if ipi_to_cpu.is_none() {
                    ipi_to_cpu = ipi_death;
                }
            }

            // Remove from ready queues.
            if !killed {
                let mut removed_from_ready = false;
                for ci in 0..crate::arch::percpu::MAX_CPUS {
                    if !super::cpu_is_online(ci) {
                        continue;
                    }
                    lockdep_acquire(LockRank::Local, Some(ci));
                    let removed = {
                        let mut local = LOCAL_SCHEDULERS[ci].lock();
                        if let Some(ref mut cpu) = *local {
                            cpu.class_rqs.remove(id)
                        } else {
                            false
                        }
                    };
                    lockdep_release(LockRank::Local);
                    if removed {
                        removed_from_ready = true;
                        break;
                    }
                }
                if removed_from_ready {
                    let _ = sched.clear_task_wake_deadline_locked(id);
                    if let Some(task) = sched.remove_all_task_locked(id) {
                        let task_pid = task.pid;
                        crate::arch::percpu::clear_signal_hint_for_task(id.as_u64());
                        task.set_state(TaskState::Dead);
                        sched.task_cpu.remove(&id);
                        {
                            lockdep_acquire(LockRank::IdentityW, None);
                            let mut identity = SCHED_IDENTITY.write();
                            GlobalSchedState::unregister_identity_locked(
                                &mut identity,
                                id,
                                task_pid,
                                task.tid,
                            );
                            lockdep_release(LockRank::IdentityW);
                            drop(identity);
                        }
                        let (parent, ipi_death) =
                            finalize_forced_death(sched, id, FORCED_KILL_EXIT_CODE, task_pid);
                        parent_to_signal = parent;
                        if ipi_to_cpu.is_none() {
                            ipi_to_cpu = ipi_death;
                        }
                        cleanup_task = Some(task);
                    }
                    killed = true;
                }
            }

            // Remove from blocked map.
            if !killed {
                lockdep_acquire(LockRank::Blocked, None);
                let removed_blocked = {
                    let mut blocked = super::BLOCKED_TASKS.lock();
                    blocked.remove(&id)
                };
                lockdep_release(LockRank::Blocked);
                if let Some(task) = removed_blocked {
                    task.end_block();
                    let task_pid = task.pid;
                    let _ = sched.clear_task_wake_deadline_locked(id);
                    crate::arch::percpu::clear_signal_hint_for_task(id.as_u64());
                    task.set_state(TaskState::Dead);
                    let _ = sched.remove_all_task_locked(id);
                    sched.task_cpu.remove(&id);
                    {
                        lockdep_acquire(LockRank::IdentityW, None);
                        let mut identity = SCHED_IDENTITY.write();
                        GlobalSchedState::unregister_identity_locked(
                            &mut identity,
                            id,
                            task_pid,
                            task.tid,
                        );
                        lockdep_release(LockRank::IdentityW);
                        drop(identity);
                    }
                    let (parent, ipi_death) =
                        finalize_forced_death(sched, id, FORCED_KILL_EXIT_CODE, task_pid);
                    parent_to_signal = parent;
                    if ipi_to_cpu.is_none() {
                        ipi_to_cpu = ipi_death;
                    }
                    cleanup_task = Some(task);
                    killed = true;
                }
            }
        }
        lockdep_release(LockRank::Global);
    } // scheduler lock released

    if switch_target.is_some() {
        // Self-kill: switch away with IRQs still masked; the dead task never
        // resumes and the next task restores its own flag state.
        if let Some(ref target) = switch_target {
            unsafe {
                crate::process::task::do_switch_context(target);
            }
            finish_switch();
        }
        if let Some(ci) = ipi_to_cpu {
            send_resched_ipi_to_cpu(ci);
        }
        if let Some(parent_id) = parent_to_signal {
            let _ = crate::process::signal::send_signal(
                parent_id,
                crate::process::signal::Signal::SIGCHLD,
            );
        }
        restore_flags(saved_flags);
        return killed;
    }

    // Non-current kill: restore IRQs before resource teardown (which may take
    // VFS/IPC/memory locks) and before IPI/signal delivery.
    restore_flags(saved_flags);
    if let Some(task) = cleanup_task {
        cleanup_task_resources(&task);
        drop(task);
    }
    if let Some(ci) = ipi_to_cpu {
        send_resched_ipi_to_cpu(ci);
    }
    if let Some(parent_id) = parent_to_signal {
        // Must happen outside scheduler lock to avoid lock recursion.
        let _ =
            crate::process::signal::send_signal(parent_id, crate::process::signal::Signal::SIGCHLD);
    }
    killed
}

/// Performs the finalize forced death operation.
///
/// Lock order: caller holds GLOBAL_SCHED_STATE (rank 1).
/// This function acquires SCHED_IDENTITY write (rank 2) exactly once.
fn finalize_forced_death(
    sched: &mut GlobalSchedState,
    task_id: TaskId,
    exit_code: i32,
    task_pid: Pid,
) -> (Option<TaskId>, Option<usize>) {
    // Single SCHED_IDENTITY.write() for all identity mutations.
    lockdep_acquire(LockRank::IdentityW, None);
    let mut identity = SCHED_IDENTITY.write();
    let ipi_reparent = reparent_children(sched, &mut identity, task_id);
    let parent = identity.parent_of.remove(&task_id);
    lockdep_release(LockRank::IdentityW);
    drop(identity);

    if let Some(parent_id) = parent {
        sched.zombies.insert(task_id, (exit_code, task_pid));
        let (_, ipi_wake) = sched.wake_task_locked(parent_id);
        (Some(parent_id), ipi_reparent.or(ipi_wake))
    } else {
        (None, ipi_reparent)
    }
}

/// Performs the reparent children operation.
/// Reparent children of a dying task to PID 1 (init), or drop parent links
/// if PID 1 is not available.
///
/// # Orphan policy
///
/// - **PID 1 exists:** Orphans are reparented to init, which is responsible
///   for reaping them. This matches standard Unix semantics.
/// - **PID 1 does not exist:** Parent links are dropped entirely. Orphans
///   become parentless : they continue running but cannot be `wait()`-ed on.
///   This avoids the nondeterministic fallback of adopting an arbitrary task
///   (which might be short-lived or unsuitable for reaping).
/// - **PID 1 is the dying task:** Same as above : parent links are dropped.
fn reparent_children(
    sched: &mut GlobalSchedState,
    identity: &mut SchedIdentity,
    dying: TaskId,
) -> Option<usize> {
    let children = match identity.children_of.remove(&dying) {
        Some(c) => c,
        None => return None,
    };

    // Preferred reaper: PID 1 (standard init process).
    let init_id = identity.pid_to_task.get(&1).copied();

    let Some(init_id) = init_id else {
        // No PID 1: drop parent links. Orphans become parentless.
        for child in &children {
            identity.parent_of.remove(child);
        }
        return None;
    };
    if init_id == dying {
        // PID 1 is dying : cannot reparent to self. Drop parent links.
        for child in &children {
            identity.parent_of.remove(child);
        }
        return None;
    }

    let mut has_zombie = false;
    let init_children = identity.children_of.entry(init_id).or_default();
    for child in children {
        if !has_zombie && sched.zombies.contains_key(&child) {
            has_zombie = true;
        }
        identity.parent_of.insert(child, init_id);
        init_children.push(child);
    }
    if has_zombie {
        let (_, ipi) = sched.wake_task_locked(init_id);
        ipi
    } else {
        None
    }
}

/// Performs the cleanup task resources operation.
///
/// Called when a task exits or is killed to release ports, capabilities,
/// and user address space mappings.
///
/// # Safety
/// Must be called with the scheduler lock held and the task no longer
/// accessible from any global map (all_tasks, current_task, etc.).
fn queue_silo_cleanup(task_id: TaskId) {
    let mut guard = PENDING_SILO_CLEANUPS.lock();
    // Last-resort trade-off: if the deferred queue is full we drop the entry
    // (log only) instead of panicking the kernel when many tasks die at once.
    // The authoritative silo map entry remains until `on_task_terminated` runs,
    // so this never corrupts silo membership accounting.
    if let Err(_) = guard.push_back(task_id) {
        log::error!(
            "[silo] pending cleanup queue full; task {} cleanup deferred/dropped",
            task_id.as_u64()
        );
    }
}

pub fn flush_deferred_silo_cleanups() {
    let mut tasks = FixedQueue::<Arc<Task>, PENDING_SILO_CLEANUPS_CAPACITY>::new();
    if let Some(mut guard) = PENDING_TASK_CLEANUPS.try_lock() {
        core::mem::swap(&mut *guard, &mut tasks);
    }
    while let Some(task) = tasks.pop_front() {
        cleanup_task_resources(&task);
    }

    // Binding owners are queued only from the reap path, which holds the
    // scheduler lock; release the mount/namespace tables outside any lock.
    let mut bindings = FixedQueue::<Pid, PENDING_SILO_CLEANUPS_CAPACITY>::new();
    if let Some(mut guard) = PENDING_BINDING_CLEANUPS.try_lock() {
        core::mem::swap(&mut *guard, &mut bindings);
    }
    while let Some(tgid) = bindings.pop_front() {
        crate::namespace::release_owned_by(tgid);
        crate::vfs::unmount_owned_by(tgid);
    }

    if let Some(mut guard) = PENDING_SILO_CLEANUPS.try_lock() {
        if !guard.is_empty() {
            let mut drained = FixedQueue::<TaskId, PENDING_SILO_CLEANUPS_CAPACITY>::new();
            core::mem::swap(&mut *guard, &mut drained);
            drop(guard);
            while let Some(task_id) = drained.pop_front() {
                crate::silo::on_task_terminated(task_id);
            }
        }
    }

    // VMM destruction may sleep. The scheduler lock and both cleanup queues
    // have been released above, so deferred world/vCPU teardown is safe here.
    #[cfg(target_arch = "x86_64")]
    crate::syscall::vmm::drain_pending_destruction();
}

pub(crate) fn cleanup_task_resources(task: &Arc<Task>) {
    crate::ipc::port::cleanup_ports_for_task(task.id);
    // Cancel calls owned by this task; a late server reply must fail EPIPE.
    crate::ipc::v2::cleanup_for_task(task.id);
    queue_silo_cleanup(task.id);

    // Kernel-owned user stack (/thread/create): reclaim if not already done
    // by exit_current_task. take()-based, so this is a cheap no-op otherwise.
    crate::process::thread_ops::reclaim_kernel_user_stack(task);

    // SAFETY: strong_count is racy (a concurrent get_task_by_id may temporarily
    // hold an extra Arc ref). Worst case: cleanup is deferred until the last ref
    // drops elsewhere - no resource leak, just delayed release.
    let is_last_process_ref = Arc::strong_count(&task.process) == 1;
    if !is_last_process_ref {
        return;
    }

    // Last reference to the process: release every v2 handle it holds.
    crate::ipc::v2::cleanup_process(&task.process);

    // Namespace/VFS bindings owned by this thread group (normally already
    // released by `exit_current_task`; queued here for kill/reap paths, which
    // run under the scheduler lock where VFS access is forbidden).
    let mut queued = PENDING_BINDING_CLEANUPS.lock();
    if queued.push_back(task.tgid).is_err() {
        log::error!(
            "[ipc] pending binding cleanup queue full; tgid {} bindings leaked",
            task.tgid
        );
    }

    unsafe {
        {
            let detached = task.process.fd_table.lock().take_all();
            drop(detached);
        }
        let capabilities = (&*task.process.capabilities.get()).take_all();
        for capability in &capabilities {
            crate::capability::release_capability(capability, Some(task.id));
        }
        // Drop the lock-free silo cache: the authoritative map entry is
        // removed asynchronously by `on_task_terminated`.
        task.silo_id.store(0, Ordering::Relaxed);
    }

    let as_ref = task.process.address_space_arc();
    if !as_ref.is_kernel() && Arc::strong_count(&as_ref) == 1 {
        as_ref.unmap_all_user_regions();
    }
}

/// Trace putc routed to the arch serial backend (replaces port 0xE9 debug).
#[inline]
pub(crate) fn debug_trace_putc(c: u8) {
    crate::arch::serial::_print(format_args!("{}", c as char));
}
