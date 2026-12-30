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

//! Scheduling Policies and Classes
//!
//! Adapted from Asterinas.

pub mod fair;
pub mod fifo_mode;
pub mod idle;
pub mod nice;
pub mod real_time;

use crate::process::task::Task;
use alloc::sync::Arc;

/// The scheduling policy of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedPolicy {
    /// Completely Fair Scheduler
    Fair(nice::Nice),
    /// Real-Time Round-Robin
    RealTimeRR { prio: real_time::RealTimePriority },
    /// Real-Time FIFO
    RealTimeFifo { prio: real_time::RealTimePriority },
    /// Idle task (lowest priority)
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedPolicyKind {
    Fair,
    RealTime,
    Idle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedClassId {
    RealTime,
    Fair,
    Idle,
}

impl SchedClassId {
    pub const ALL: [Self; 3] = [Self::RealTime, Self::Fair, Self::Idle];

    /// Returns this as str.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RealTime => "rt",
            Self::Fair => "fair",
            Self::Idle => "idle",
        }
    }

    /// Performs the parse operation.
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("rt")
            || s.eq_ignore_ascii_case("real-time")
            || s.eq_ignore_ascii_case("realtime")
        {
            Some(Self::RealTime)
        } else if s.eq_ignore_ascii_case("fair") {
            Some(Self::Fair)
        } else if s.eq_ignore_ascii_case("idle") {
            Some(Self::Idle)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SchedClassEntry {
    pub id: SchedClassId,
    pub name: &'static str,
    pub rank: u8,
}

#[derive(Debug, Clone, Copy)]
pub struct SchedClassTable {
    entries: [SchedClassEntry; 3],
    pick_order: [SchedClassId; 3],
    steal_order: [SchedClassId; 2],
    policy_map: [SchedClassId; 3], // index by SchedPolicyKind
}

impl Default for SchedClassTable {
    /// Builds a default instance.
    fn default() -> Self {
        Self {
            entries: [
                SchedClassEntry {
                    id: SchedClassId::RealTime,
                    name: "real-time",
                    rank: 0,
                },
                SchedClassEntry {
                    id: SchedClassId::Fair,
                    name: "fair",
                    rank: 1,
                },
                SchedClassEntry {
                    id: SchedClassId::Idle,
                    name: "idle",
                    rank: 2,
                },
            ],
            pick_order: [
                SchedClassId::RealTime,
                SchedClassId::Fair,
                SchedClassId::Idle,
            ],
            steal_order: [SchedClassId::Fair, SchedClassId::RealTime],
            policy_map: [
                SchedClassId::Fair,
                SchedClassId::RealTime,
                SchedClassId::Idle,
            ],
        }
    }
}

impl SchedClassTable {
    /// Creates a new instance.
    pub fn new(pick_order: [SchedClassId; 3], steal_order: [SchedClassId; 2]) -> Self {
        let mut out = Self::default();
        let _ = out.set_pick_order(pick_order);
        let _ = out.set_steal_order(steal_order);
        out
    }

    /// Performs the kind index operation.
    fn kind_index(kind: SchedPolicyKind) -> usize {
        match kind {
            SchedPolicyKind::Fair => 0,
            SchedPolicyKind::RealTime => 1,
            SchedPolicyKind::Idle => 2,
        }
    }

    /// Performs the class index operation.
    fn class_index(class: SchedClassId) -> usize {
        match class {
            SchedClassId::RealTime => 0,
            SchedClassId::Fair => 1,
            SchedClassId::Idle => 2,
        }
    }

    /// Performs the refresh ranks operation.
    fn refresh_ranks(&mut self) {
        for entry in self.entries.iter_mut() {
            entry.rank = match entry.id {
                SchedClassId::RealTime => 255,
                SchedClassId::Fair => 255,
                SchedClassId::Idle => 255,
            };
        }
        for (idx, class) in self.pick_order.iter().copied().enumerate() {
            for entry in self.entries.iter_mut() {
                if entry.id == class {
                    entry.rank = idx as u8;
                    break;
                }
            }
        }
    }

    /// Performs the validate operation.
    pub fn validate(&self) -> bool {
        let mut seen = [false; 3];
        for class in self.pick_order.iter().copied() {
            seen[Self::class_index(class)] = true;
        }
        for class in SchedClassId::ALL.iter().copied() {
            if !seen[Self::class_index(class)] {
                return false;
            }
        }

        if self.steal_order[0] == self.steal_order[1] {
            return false;
        }
        if self.steal_order.iter().any(|c| *c == SchedClassId::Idle) {
            return false;
        }

        if self.policy_map[Self::kind_index(SchedPolicyKind::Idle)] != SchedClassId::Idle {
            return false;
        }
        if self.policy_map[Self::kind_index(SchedPolicyKind::Fair)] == SchedClassId::Idle {
            return false;
        }
        if self.policy_map[Self::kind_index(SchedPolicyKind::RealTime)] == SchedClassId::Idle {
            return false;
        }
        true
    }

    /// Performs the entries operation.
    pub fn entries(&self) -> &[SchedClassEntry; 3] {
        &self.entries
    }

    /// Performs the pick order operation.
    pub fn pick_order(&self) -> &[SchedClassId; 3] {
        &self.pick_order
    }

    /// Performs the steal order operation.
    pub fn steal_order(&self) -> &[SchedClassId; 2] {
        &self.steal_order
    }

    /// Performs the policy class operation.
    pub fn policy_class(&self, kind: SchedPolicyKind) -> SchedClassId {
        self.policy_map[Self::kind_index(kind)]
    }

    /// Performs the policy map operation.
    pub fn policy_map(&self) -> &[SchedClassId; 3] {
        &self.policy_map
    }

    /// Sets pick order.
    pub fn set_pick_order(&mut self, pick_order: [SchedClassId; 3]) -> bool {
        let prev = self.pick_order;
        self.pick_order = pick_order;
        if !self.validate() {
            self.pick_order = prev;
            return false;
        }
        self.refresh_ranks();
        true
    }

    /// Sets steal order.
    pub fn set_steal_order(&mut self, steal_order: [SchedClassId; 2]) -> bool {
        let prev = self.steal_order;
        self.steal_order = steal_order;
        if !self.validate() {
            self.steal_order = prev;
            return false;
        }
        true
    }

    /// Sets policy class.
    pub fn set_policy_class(&mut self, kind: SchedPolicyKind, class: SchedClassId) -> bool {
        let idx = Self::kind_index(kind);
        let prev = self.policy_map[idx];
        self.policy_map[idx] = class;
        if !self.validate() {
            self.policy_map[idx] = prev;
            return false;
        }
        true
    }

    /// Performs the class for policy operation.
    pub fn class_for_policy(&self, policy: SchedPolicy) -> SchedClassId {
        self.policy_class(policy.kind())
    }

    /// Performs the class for task operation.
    pub fn class_for_task(&self, task: &Task) -> SchedClassId {
        self.class_for_policy(task.sched_policy())
    }
}

impl SchedPolicy {
    /// Performs the kind operation.
    pub fn kind(&self) -> SchedPolicyKind {
        match self {
            Self::Fair(_) => SchedPolicyKind::Fair,
            Self::RealTimeRR { .. } | Self::RealTimeFifo { .. } => SchedPolicyKind::RealTime,
            Self::Idle => SchedPolicyKind::Idle,
        }
    }

    /// Pack the policy into a single `u32` so it can live in an atomic.
    ///
    /// Layout: bits 16-17 = kind, bits 0-7 = class-specific value (Nice as
    /// `i8`, RT priority, or 0 for Idle). A single word makes concurrent
    /// readers (scheduler, `SYS_SCHED_INFO`, shell) see a consistent pair
    /// instead of a torn read of a `SyncUnsafeCell`.
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Fair(nice) => ((nice.value().get() as u8) as u32) | (0 << 16),
            Self::RealTimeRR { prio } => (prio.get() as u32) | (1 << 16),
            Self::RealTimeFifo { prio } => (prio.get() as u32) | (2 << 16),
            Self::Idle => 3 << 16,
        }
    }

    /// Unpack a value produced by [`to_raw`](Self::to_raw).
    pub fn from_raw(raw: u32) -> Self {
        let value = raw as u8;
        match (raw >> 16) & 0x3 {
            0 => Self::Fair(nice::Nice::new(value as i8)),
            1 => Self::RealTimeRR {
                prio: real_time::RealTimePriority::new(value),
            },
            2 => Self::RealTimeFifo {
                prio: real_time::RealTimePriority::new(value),
            },
            _ => Self::Idle,
        }
    }
}

impl SchedPolicyKind {
    /// Returns this as str.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fair => "fair",
            Self::RealTime => "rt",
            Self::Idle => "idle",
        }
    }

    /// Performs the parse operation.
    pub fn parse(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("fair") {
            Some(Self::Fair)
        } else if s.eq_ignore_ascii_case("rt")
            || s.eq_ignore_ascii_case("realtime")
            || s.eq_ignore_ascii_case("real-time")
        {
            Some(Self::RealTime)
        } else if s.eq_ignore_ascii_case("idle") {
            Some(Self::Idle)
        } else {
            None
        }
    }
}

pub struct CurrentRuntime {
    pub start_ns: u64,
    pub delta_ns: u64,
    pub period_delta_ns: u64,
}

impl CurrentRuntime {
    /// Creates a new instance.
    pub fn new() -> Self {
        Self {
            start_ns: crate::process::scheduler::now_ns(),
            delta_ns: 0,
            period_delta_ns: 0,
        }
    }

    /// Performs the update operation.
    pub fn update(&mut self) {
        let now = crate::process::scheduler::now_ns();
        self.delta_ns = now.saturating_sub(core::mem::replace(&mut self.start_ns, now));
        self.period_delta_ns = self.period_delta_ns.saturating_add(self.delta_ns);
    }
}

pub trait SchedClassRq {
    /// Performs the enqueue operation.
    fn enqueue(&mut self, task: Arc<Task>);
    /// Performs the len operation.
    fn len(&self) -> usize;
    /// Returns whether empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Performs the pick next operation.
    fn pick_next(&mut self) -> Option<Arc<Task>>;
    /// Updates current.
    fn update_current(&mut self, rt: &CurrentRuntime, task: &Task, is_yield: bool) -> bool;
    /// Performs the remove operation.
    fn remove(&mut self, task_id: crate::process::TaskId) -> bool;
    /// Called once per timer tick.  Increments wait-time counters for all
    /// queued (non-running) tasks.  Default no-op for classes that don't
    /// track starvation.
    fn tick_update_wait(&mut self) {}
}
