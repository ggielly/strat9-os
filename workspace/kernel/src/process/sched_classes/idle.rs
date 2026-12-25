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
use crate::process::task::Task;
use alloc::sync::Arc;
use intrusive_collections::{intrusive_adapter, KeyAdapter, RBTree, RBTreeLink};

intrusive_adapter!(IdleTaskAdapter = Arc<Task>: Task { idle_link: RBTreeLink });

impl<'a> KeyAdapter<'a> for IdleTaskAdapter {
    type Key = u64;

    fn get_key(&self, task: &'a Task) -> Self::Key {
        task.id.as_u64()
    }
}

pub struct IdleClassRq {
    /// Idle tasks keyed by `TaskId` (ascending) via an intrusive RB-tree.
    /// A CPU can hold more than one idle task (e.g. re-created during
    /// scheduler reinit); an `Option` would silently drop the previous one
    /// from the accounting. Intrusive storage avoids heap allocation while
    /// the scheduler lock is held.
    idle_tasks: RBTree<IdleTaskAdapter>,
    runnable_count: usize,
}

impl IdleClassRq {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            idle_tasks: RBTree::new(IdleTaskAdapter::new()),
            runnable_count: 0,
        }
    }
}

impl SchedClassRq for IdleClassRq {
    /// Performs the enqueue operation.
    fn enqueue(&mut self, task: Arc<Task>) {
        if let super::SchedPolicy::Idle = task.sched_policy() {
            let id = task.id.as_u64();
            if self.idle_tasks.find(&id).get().is_some() {
                return;
            }
            let _ = self.idle_tasks.insert(task);
            self.runnable_count += 1;
        }
    }

    /// Performs the len operation.
    fn len(&self) -> usize {
        self.runnable_count
    }

    /// Performs the pick next operation.
    /// Returns the lowest `TaskId` for deterministic selection.
    fn pick_next(&mut self) -> Option<Arc<Task>> {
        // Remove the entry: a task returned by pick_next is owned by the
        // caller (`current_task`) until it is re-enqueued. Leaving it here
        // would break the "exactly one container owns a task" invariant.
        let task = self.idle_tasks.front_mut().remove();
        if task.is_some() {
            self.runnable_count = self.runnable_count.saturating_sub(1);
        }
        task
    }

    /// Updates current.
    fn update_current(&mut self, _rt: &CurrentRuntime, _task: &Task, is_yield: bool) -> bool {
        is_yield
    }

    /// Performs the remove operation.
    fn remove(&mut self, task_id: crate::process::TaskId) -> bool {
        let removed = self
            .idle_tasks
            .find_mut(&task_id.as_u64())
            .remove()
            .is_some();
        if removed {
            self.runnable_count = self.runnable_count.saturating_sub(1);
        }
        removed
    }
}
