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

//! Wait queue and condition variable for blocking/waking tasks.
//!
//! ## Overview
//!
//! A [`WaitQueue`] holds a FIFO list of [`TaskId`]s waiting for an event.
//! When a task calls [`WaitQueue::wait`], it is blocked (removed from the
//! scheduler's ready queue) until another task calls [`WaitQueue::wake_one`]
//! or [`WaitQueue::wake_all`].
//!
//! [`WaitQueue::wait_until`] is the preferred primitive: it atomically checks
//! a caller-supplied condition before blocking, preventing the classical
//! lost-wakeup race:
//!
//! ```text
//! Incorrect (racy) pattern:
//!   if !condition() { queue.wait(); }   ← wakeup between check and wait is lost
//!
//! Correct pattern (what wait_until does internally):
//!   loop {
//!       hold waiters lock
//!       check condition => return if true
//!       push self to waiters (lock still held)
//!       release waiters lock
//!       block_current_task()            ← wake_pending flag handles late wakeups
//!       // woken => re-check condition
//!   }
//! ```
//!
//! ## Lost-wakeup guarantee
//!
//! Even the simple [`WaitQueue::wait`] is safe: the scheduler's `wake_pending`
//! flag (set by `wake_task()` when the target is not yet in `blocked_tasks`)
//! ensures that a `wake_one()` that races with the transition to Blocked state
//! is never silently dropped.
//!
//! ## [`WaitCondition`]
//!
//! A higher-level wrapper that stores the condition closure alongside the
//! queue, inspired by Theseus's `wait_condition` crate. Useful when the
//! same condition is shared across multiple call sites.
//!
//! ## Phase 0 notes
//!
//! Waiters are stored in an unbounded [`Vec`] rather than a fixed-capacity
//! queue, so a userspace-reachable waiter count can never trigger a panic.
//! Registration (`Vec::push`) may allocate under the waiters lock, but only
//! in task context : never in an IRQ : and `wake_one`/`wake_all` never
//! allocate. Externally woken waiters are removed by their own `retain` on
//! return and `wake_one` skips stale (already-unblocked) entries.
//!
//! Timeouts: [`WaitQueue::wait_until_deadline`] arms the task's
//! `wake_deadline_ns` (the mechanism `nanosleep` uses); the timer tick wakes
//! the task once the deadline passes. Resolution is one scheduler tick.

use crate::{
    process::{block_current_task, current_task_id, wake_task, TaskId},
    sync::SpinLock,
};
use alloc::collections::VecDeque;

/// Monotonic time on the clock `check_wake_deadlines` compares against.
///
/// Deadlines passed to [`WaitQueue::wait_until_deadline`] must be expressed on
/// this clock, otherwise the timer wake and the expiry check disagree.
#[inline]
pub fn scheduler_clock_ns() -> u64 {
    crate::process::scheduler::now_ns()
}

/// Convert a relative timeout (nanoseconds) to an absolute deadline on the
/// scheduler clock.
///
/// `timeout_ns == 0` means "no timeout" and yields `None`; this is the
/// convention shared by every timed blocking syscall (`SYS_IPC_*`,
/// `SYS_CHAN_*`, `SYS_SEM_WAIT`), so callers that do not pass a timeout
/// keep the historical wait-forever behaviour.
#[inline]
pub fn deadline_after_ns(timeout_ns: u64) -> Option<u64> {
    if timeout_ns == 0 {
        None
    } else {
        Some(scheduler_clock_ns().saturating_add(timeout_ns))
    }
}

//  WaitQueue ========================================

/// A FIFO queue of tasks waiting for an event.
///
/// See the [module documentation](self) for usage notes and the lost-wakeup
/// guarantee.
pub struct WaitQueue {
    /// FIFO of waiters. `VecDeque` so the wake path (`pop_front`) is O(1);
    /// cancellation/self-removal is the only O(n) operation left.
    waiters: SpinLock<VecDeque<TaskId>>,
}

impl WaitQueue {
    /// Create a new empty wait queue.
    pub const fn new() -> Self {
        WaitQueue {
            waiters: SpinLock::new(VecDeque::new()),
        }
    }

    /// Block the calling task until explicitly woken.
    ///
    /// Prefer [`wait_until`](Self::wait_until) when you have a condition to
    /// test, to avoid spurious-wakeup loops and to benefit from the
    /// compile-time condition guarantee.
    ///
    /// # Panics
    ///
    /// Panics if called outside of a task context (no current task).
    pub fn wait(&self) {
        let id = current_task_id().expect("WaitQueue::wait called with no current task");

        // Add ourselves to the waiter list *before* blocking.
        // A concurrent wake_one() that pops our id will call wake_task(id);
        // the wake_pending flag in the scheduler handles the case where
        // block_current_task() has not been reached yet.
        {
            let mut waiters = self.waiters.lock();
            if !waiters.contains(&id) {
                waiters.push_back(id);
            }
        }

        // Block : returns when wake_task(id) is called (or immediately if
        // wake_pending was already set by a racing wake_one()).
        block_current_task();

        // Remove ourselves: we may have been woken externally (signal, direct
        // wake_task, timeout) without having been popped by wake_one/wake_all,
        // which would otherwise leave a stale entry.
        self.waiters.lock().retain(|&w| w != id);
    }

    /// Block the calling task until `condition()` returns `Some(T)`.
    ///
    /// The condition is evaluated before registering, after registering and
    /// after every wakeup; the scheduler's `wake_pending` flag closes the
    /// window between the post-registration check and `block_current_task()`.
    /// Conditions therefore run without the waiters lock held and may call
    /// back into the queue.
    ///
    /// The task is re-woken for every notification and re-evaluates the
    /// condition; spurious wakeups are impossible because the condition is
    /// always re-checked before the next sleep.
    ///
    /// # Panics
    ///
    /// Panics if called outside of a task context (no current task).
    pub fn wait_until<F, T>(&self, condition: F) -> T
    where
        F: FnMut() -> Option<T>,
    {
        match self.wait_until_deadline(None, condition) {
            Some(value) => value,
            // `wait_until_deadline` only returns `None` when a deadline is set.
            None => unreachable!("wait_until_deadline(None, ..) timed out"),
        }
    }

    /// Like [`wait_until`](Self::wait_until), but gives up at `deadline_ns`.
    ///
    /// `deadline_ns` is absolute, on the scheduler clock
    /// (`now_ns()`, the clock `check_wake_deadlines` compares
    /// against). `None` waits forever.
    ///
    /// Returns `Some(value)` as soon as `condition()` yields a value, or
    /// `None` once the deadline has passed. The condition is always evaluated
    /// one last time after the deadline, under the waiters lock, so an event
    /// that raced with the timeout is never lost: a caller that gets `None`
    /// knows the condition was still false at expiry.
    ///
    /// The timeout reuses the scheduler's `wake_deadline_ns` mechanism (the
    /// one `nanosleep` relies on): the timer tick wakes blocked tasks whose
    /// deadline has passed, so resolution is one scheduler tick.
    ///
    /// # Panics
    ///
    /// Panics if called outside of a task context (no current task).
    pub fn wait_until_deadline<F, T>(&self, deadline_ns: Option<u64>, condition: F) -> Option<T>
    where
        F: FnMut() -> Option<T>,
    {
        wait_until_deadline_any(&[self], deadline_ns, condition)
    }

    /// Like [`wake_one`](Self::wake_one), but enqueue the woken task on the
    /// calling CPU when its affinity allows (directed wakeup, IPC v2 N3).
    pub fn wake_one_here(&self) -> bool {
        loop {
            let id = {
                let mut waiters = self.waiters.lock();
                match waiters.pop_front() {
                    Some(id) => id,
                    None => return false,
                }
            };
            if crate::process::wake_task_here(id) {
                return true;
            }
        }
    }

    /// Wake the first waiting task (FIFO order).
    ///
    /// Returns `true` if a task was successfully woken, `false` if the queue
    /// was empty or contained only stale entries. Stale entries (tasks that
    /// were already unblocked externally) are skipped rather than consuming a
    /// wakeup.
    pub fn wake_one(&self) -> bool {
        loop {
            let id = {
                let mut waiters = self.waiters.lock();
                match waiters.pop_front() {
                    Some(id) => id,
                    None => return false,
                }
            };

            if wake_task(id) {
                return true;
            }
            // Stale / no longer blocked: try the next entry.
        }
    }

    /// Wake all waiting tasks.
    ///
    /// Returns the number of tasks that were actually woken.
    pub fn wake_all(&self) -> usize {
        let mut count = 0;
        loop {
            let id = {
                let mut waiters = self.waiters.lock();
                match waiters.pop_front() {
                    Some(id) => id,
                    None => break,
                }
            };

            if wake_task(id) {
                count += 1;
            }
        }
        count
    }

    /// Best-effort IRQ-safe wake all: never blocks or allocates.
    ///
    /// The waiters list is taken with `try_lock`; if it is contended, the
    /// waiter's post-registration re-probe and fallback timeout cover the
    /// missed notification. Safe for the wait-queue lock in IRQ context;
    /// `wake_task` is the existing wake primitive used by device IRQ handlers.
    pub fn wake_all_try(&self) -> usize {
        let mut count = 0;
        loop {
            let id = {
                let mut waiters = match self.waiters.try_lock() {
                    Some(guard) => guard,
                    None => break,
                };
                match waiters.pop_front() {
                    Some(id) => id,
                    None => break,
                }
            };
            if wake_task(id) {
                count += 1;
            }
        }
        count
    }

    /// Remove `id` from the waiter list if present.
    ///
    /// Used for external cancellation (signal, timeout, direct wake) so a
    /// task that never re-enters `wait`/`wait_until` does not leave a stale
    /// entry behind.
    pub fn remove(&self, id: TaskId) {
        self.waiters.lock().retain(|&w| w != id);
    }

    /// Returns the number of tasks currently registered in this queue.
    pub fn waiter_count(&self) -> usize {
        self.waiters.lock().len()
    }
}

/// Block the calling task until `condition()` returns `Some(T)` on any of
/// `queues`, or until `deadline_ns` (absolute, scheduler clock) passes.
///
/// Same protocol as [`WaitQueue::wait_until_deadline`], extended to multiple
/// wait queues: the task registers in every queue (one lock at a time, never
/// nested), re-checks the condition, arms the deadline, blocks, then removes
/// itself from all queues. Returns `Some(value)` as soon as the condition
/// yields a value, or `None` when the deadline expires with the condition
/// still false (with a final condition evaluation after expiry).
///
/// # Panics
///
/// Panics if called outside of a task context (no current task).
pub fn wait_until_deadline_any<F, T>(
    queues: &[&WaitQueue],
    deadline_ns: Option<u64>,
    mut condition: F,
) -> Option<T>
where
    F: FnMut() -> Option<T>,
{
    let id = current_task_id().expect("WaitQueue::wait_until called with no current task");
    // Only needed to arm the deadline; looked up once.
    let task = match deadline_ns {
        Some(_) => crate::process::current_task_clone(),
        None => None,
    };
    let remove_all = |id: TaskId| {
        for queue in queues {
            queue.remove(id);
        }
    };
    let outcome = loop {
        // Fast path: condition already satisfied. Evaluated without the
        // waiters lock so a condition is free to wake waiters (e.g. flush
        // deferred completions) without re-entering this lock.
        if let Some(value) = condition() {
            remove_all(id);
            break Some(value);
        }

        if let Some(deadline) = deadline_ns {
            if scheduler_clock_ns() >= deadline {
                // Final condition evaluation after expiry: an event that
                // raced with the deadline still wins.
                if let Some(value) = condition() {
                    remove_all(id);
                    break Some(value);
                }
                remove_all(id);
                break None;
            }
        }

        // Register before re-checking the condition: a waker that runs
        // between the first check and the registration either observes
        // the registration, or its state change is visible to the
        // post-registration check below. One queue lock at a time.
        for queue in queues {
            let mut waiters = queue.waiters.lock();
            if !waiters.contains(&id) {
                waiters.push_back(id);
            }
        }

        // Re-check after registration; if already satisfied, unregister
        // and return without sleeping.
        if let Some(value) = condition() {
            remove_all(id);
            break Some(value);
        }

        // Arm the timer wake before sleeping. A wake_task racing with
        // this store sets wake_pending / wakes via BLOCKED_TASKS and is
        // never lost; the timer tick wakes expired deadlines.
        if let (Some(deadline), Some(task)) = (deadline_ns, task.as_ref()) {
            task.wake_deadline_ns
                .store(deadline, core::sync::atomic::Ordering::Relaxed);
        }

        block_current_task();

        // Remove ourselves in case we were woken externally rather than
        // popped by wake_one/wake_all, then re-evaluate.
        remove_all(id);
    };
    // Never leave a stale deadline armed for an unrelated later block.
    if let Some(task) = task.as_ref() {
        task.wake_deadline_ns
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    outcome
}

//  WaitCondition ====================

/// A named condition variable backed by a [`WaitQueue`].
///
/// Stores a reusable condition closure alongside the queue. Multiple tasks
/// can wait on the same `WaitCondition`; they are all woken when
/// [`notify_all`](Self::notify_all) is called, and each re-checks the stored
/// condition before returning.
///
/// Inspired by Theseus OS `wait_condition` crate. Wrap in an `Arc` to share
/// across tasks.
///
/// # Example
///
/// ```rust,ignore
/// static FLAG: AtomicBool = AtomicBool::new(false);
/// static COND: WaitCondition<_> = WaitCondition::new(|| FLAG.load(Ordering::Acquire));
///
/// // Waiter task:
/// COND.wait();
///
/// // Notifier task:
/// FLAG.store(true, Ordering::Release);
/// COND.notify_all();
/// ```
pub struct WaitCondition<F>
where
    F: Fn() -> bool,
{
    condition: F,
    queue: WaitQueue,
}

impl<F: Fn() -> bool> WaitCondition<F> {
    /// Create a new `WaitCondition` with the given condition function.
    pub fn new(condition: F) -> Self {
        WaitCondition {
            condition,
            queue: WaitQueue::new(),
        }
    }

    /// Block the current task until the stored condition returns `true`.
    ///
    /// Returns immediately (without blocking) if the condition is already true.
    /// Spurious wakeups are impossible.
    ///
    /// # Panics
    ///
    /// Panics if called outside of a task context.
    pub fn wait(&self) {
        self.queue
            .wait_until(|| if (self.condition)() { Some(()) } else { None })
    }

    /// Wake one task waiting on this condition.
    ///
    /// The woken task will re-check the condition before returning from
    /// [`wait`](Self::wait). Returns `true` if a task was woken.
    pub fn notify_one(&self) -> bool {
        self.queue.wake_one()
    }

    /// Wake all tasks waiting on this condition.
    ///
    /// Each woken task will re-check the condition independently. Returns the
    /// number of tasks that were moved back to the ready queue.
    pub fn notify_all(&self) -> usize {
        self.queue.wake_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn condition_can_wake_its_own_queue_without_deadlock() {
        let queue = WaitQueue::new();
        let value = queue.wait_until(|| {
            let _ = queue.wake_all();
            Some(7u32)
        });
        assert_eq!(value, 7);
        assert_eq!(queue.waiter_count(), 0);
    }

    #[test]
    fn expired_deadline_returns_none_without_blocking() {
        let queue = WaitQueue::new();
        let result = queue.wait_until_deadline(Some(0), || None::<u32>);
        assert_eq!(result, None);
        assert_eq!(queue.waiter_count(), 0);
    }

    #[test]
    fn deadline_after_ns_treats_zero_as_no_timeout() {
        assert_eq!(deadline_after_ns(0), None);
        assert!(deadline_after_ns(10).is_some());
    }
}
