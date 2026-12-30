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

//! Minimal kernel workqueue primitive.
//!
//! One [`WorkQueue`] owns one kthread and runs queued closures in FIFO order.
//! See `docs-site/src/workqueue.md` for invariants and non-goals.

use crate::{
    process::kthread,
    sync::{SpinLock, WaitQueue},
};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc};

type Job = Box<dyn FnOnce() + Send>;

struct State {
    queue: VecDeque<Job>,
    pending: usize,
    stop: bool,
}

struct Inner {
    state: SpinLock<State>,
    work_ready: WaitQueue,
    done: WaitQueue,
}

/// A single-worker, sleepable kernel workqueue.
///
/// Closures queued with [`queue`](Self::queue) run one at a time on the
/// queue's worker kthread, in FIFO order. Dropping the `WorkQueue` requests
/// shutdown and returns without waiting for the worker.
pub struct WorkQueue {
    inner: Arc<Inner>,
}

impl WorkQueue {
    /// Create a workqueue and spawn its worker kthread.
    pub fn new(name: &str) -> Result<Arc<Self>, &'static str> {
        let inner = Arc::new(Inner {
            state: SpinLock::new(State {
                queue: VecDeque::new(),
                pending: 0,
                stop: false,
            }),
            work_ready: WaitQueue::new(),
            done: WaitQueue::new(),
        });
        let worker = inner.clone();
        kthread::spawn(name, move || worker_main(worker))?;
        Ok(Arc::new(Self { inner }))
    }

    /// Queue `work` for execution on the worker.
    ///
    /// Returns `false` if the workqueue has already been stopped.
    pub fn queue<F: FnOnce() + Send + 'static>(&self, work: F) -> bool {
        let job = Box::new(work);
        let mut state = self.inner.state.lock();
        if state.stop {
            return false;
        }
        state.queue.push_back(job);
        state.pending += 1;
        drop(state);
        self.inner.work_ready.wake_one();
        true
    }

    /// Block until all queued work has completed.
    ///
    /// Calling this from a job running on this same workqueue deadlocks: the
    /// worker waits for its own pending count to reach zero.
    pub fn flush(&self) {
        self.inner.done.wait_until(|| {
            if self.inner.state.lock().pending == 0 {
                Some(())
            } else {
                None
            }
        });
    }
}

impl Drop for WorkQueue {
    /// Request worker shutdown without blocking.
    ///
    /// Once stopped, the worker exits after any currently running job and
    /// drops all still-queued jobs before releasing its `Arc<Inner>`. A job
    /// already running is allowed to finish; `drop` does not wait for it.
    fn drop(&mut self) {
        let mut state = self.inner.state.lock();
        state.stop = true;
        drop(state);
        self.inner.work_ready.wake_all();
    }
}

fn worker_main(inner: Arc<Inner>) {
    loop {
        let next = inner.work_ready.wait_until(|| {
            let mut state = inner.state.lock();
            if state.stop {
                return Some(None);
            }
            state.queue.pop_front().map(Some)
        });

        match next {
            Some(job) => {
                job();
                let mut state = inner.state.lock();
                state.pending = state.pending.saturating_sub(1);
                if state.pending == 0 {
                    drop(state);
                    inner.done.wake_all();
                }
            }
            None => {
                // Stop requested: drop queued jobs outside the lock so their
                // destructors cannot run under the state spinlock.
                let stale = {
                    let mut state = inner.state.lock();
                    state.pending = 0;
                    core::mem::take(&mut state.queue)
                };
                drop(stale);
                return;
            }
        }
    }
}
