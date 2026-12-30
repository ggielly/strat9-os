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
//! Real-time FIFO enqueue variants.
//!
//! FIFO tasks differ in where a waking task is inserted and how strongly it
//! preempts the running task. Making the mode an explicit value keeps the
//! placement decision testable without an SMP scheduler.

/// Placement policy for a waking FIFO task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FifoMode {
    /// Insert at the head only after a short sleep (latency-sensitive wakeup).
    HeadAfterSleep,
    /// Always insert at the head of the FIFO queue.
    AlwaysHead,
    /// Insert at the head but only preempt on a strictly higher priority.
    WeakPreempt,
}

/// Priority comparison between a queued task and the running one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriorityRelation {
    /// Queued task has a lower priority.
    Lower,
    /// Both tasks share the same priority.
    Equal,
    /// Queued task has a higher priority.
    Higher,
}

impl FifoMode {
    /// All modes, in declaration order.
    pub const ALL: [Self; 3] = [Self::HeadAfterSleep, Self::AlwaysHead, Self::WeakPreempt];

    /// Returns `true` when a waking task goes to the head of the queue.
    ///
    /// `short_sleep` is true when the task slept for less than one tick.
    pub const fn enqueue_at_head(self, short_sleep: bool) -> bool {
        match self {
            Self::HeadAfterSleep => short_sleep,
            Self::AlwaysHead | Self::WeakPreempt => true,
        }
    }

    /// Returns `true` when a queued task preempts the running one.
    pub const fn preempts(self, relation: PriorityRelation) -> bool {
        match (self, relation) {
            (_, PriorityRelation::Lower) => false,
            (Self::WeakPreempt, PriorityRelation::Equal) => false,
            (_, PriorityRelation::Equal | PriorityRelation::Higher) => true,
        }
    }

    /// Human-readable name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::HeadAfterSleep => "fifo-head-after-sleep",
            Self::AlwaysHead => "fifo-always-head",
            Self::WeakPreempt => "fifo-weak-preempt",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_depends_on_sleep_duration() {
        assert!(!FifoMode::HeadAfterSleep.enqueue_at_head(false));
        assert!(FifoMode::HeadAfterSleep.enqueue_at_head(true));
        assert!(FifoMode::AlwaysHead.enqueue_at_head(false));
        assert!(FifoMode::AlwaysHead.enqueue_at_head(true));
        assert!(FifoMode::WeakPreempt.enqueue_at_head(false));
    }

    #[test]
    fn weak_preempt_does_not_take_over_at_equal_priority() {
        for mode in FifoMode::ALL {
            assert!(!mode.preempts(PriorityRelation::Lower));
            assert!(mode.preempts(PriorityRelation::Higher));
            assert!(!mode.name().is_empty());
        }
        assert!(FifoMode::AlwaysHead.preempts(PriorityRelation::Equal));
        assert!(FifoMode::HeadAfterSleep.preempts(PriorityRelation::Equal));
        assert!(!FifoMode::WeakPreempt.preempts(PriorityRelation::Equal));
    }
}
