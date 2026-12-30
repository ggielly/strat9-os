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
//! Semaphore sets with atomic multi-semaphore operations and undo.
//!
//! A [`SemaphoreSet`] holds `n` non-negative semaphore values.
//! [`SemaphoreSet::try_semop`] applies a list of operations atomically:
//! either every operation succeeds or no value changes. Operations flagged
//! [`SEM_UNDO`] are recorded in the caller's [`UndoLog`];
//! [`SemaphoreSet::apply_undo`] reverses them when the task exits.
//!
//! The type is pure bookkeeping over `&mut self`: the caller serialises
//! access with its own lock and decides how blocked waiters are parked.

use alloc::vec::Vec;

/// Maximum value of a semaphore (POSIX `SEMVMX`).
pub const SEMVMX: i32 = 32767;
/// Maximum number of semaphores in one set.
pub const SEMMSL: usize = 256;

/// Operation flag: record the inverse adjustment in the undo log.
pub const SEM_UNDO: u16 = 0x1000;
/// Operation flag: never block (this model never blocks anyway).
pub const IPC_NOWAIT: u16 = 0x800;

/// One operation on a semaphore of the set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SemOp {
    /// Semaphore index inside the set.
    pub num: u16,
    /// Adjustment, or zero to wait for the value to become zero.
    pub op: i16,
    /// Operation flags (`SEM_UNDO`, `IPC_NOWAIT`).
    pub flags: u16,
}

impl SemOp {
    /// Builds a semaphore operation.
    pub const fn new(num: u16, op: i16, flags: u16) -> Self {
        Self { num, op, flags }
    }
}

/// Errors returned by semaphore set operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SemError {
    /// The set would be empty or larger than [`SEMMSL`].
    #[error("invalid semaphore count")]
    InvalidCount,
    /// A semaphore cannot be created with an out-of-range value.
    #[error("invalid initial value")]
    InvalidValue,
    /// The semaphore index is outside the set.
    #[error("invalid semaphore index")]
    InvalidIndex,
    /// The operation would make the value negative or exceed [`SEMVMX`].
    #[error("semaphore value out of range")]
    OutOfRange,
    /// A zero-wait saw a non-zero semaphore.
    #[error("would block")]
    WouldBlock,
}

/// Per-task undo journal.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoLog {
    entries: Vec<UndoEntry>,
}

/// One accumulated undo adjustment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoEntry {
    /// Identifier of the semaphore set.
    pub set: u64,
    /// Semaphore index inside the set.
    pub num: u16,
    /// Adjustment to apply when the task exits.
    pub adjust: i32,
}

impl UndoLog {
    /// Creates an empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the undo adjustment `adjust` for `(set, num)`, coalescing
    /// with any previous entry and dropping zero entries.
    pub fn record(&mut self, set: u64, num: u16, adjust: i32) {
        if adjust == 0 {
            return;
        }
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.set == set && entry.num == num)
        {
            entry.adjust = entry.adjust.saturating_add(adjust);
            if entry.adjust == 0 {
                self.entries
                    .retain(|entry| entry.set != set || entry.num != num);
            }
            return;
        }
        self.entries.push(UndoEntry { set, num, adjust });
    }

    /// Current undo adjustment for `(set, num)`, zero when absent.
    pub fn adjustment(&self, set: u64, num: u16) -> i32 {
        self.entries
            .iter()
            .find(|entry| entry.set == set && entry.num == num)
            .map(|entry| entry.adjust)
            .unwrap_or(0)
    }

    /// Number of pending entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when nothing is pending.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes and returns the entries belonging to `set`.
    pub fn take_set(&mut self, set: u64) -> Vec<UndoEntry> {
        let mut taken = Vec::new();
        self.entries.retain(|entry| {
            if entry.set == set {
                taken.push(*entry);
                false
            } else {
                true
            }
        });
        taken
    }

    /// Iterates over the pending entries.
    pub fn entries(&self) -> &[UndoEntry] {
        &self.entries
    }
}

/// A set of non-negative semaphores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemaphoreSet {
    id: u64,
    values: Vec<i32>,
}

impl SemaphoreSet {
    /// Creates a set with `id` and one value per semaphore.
    pub fn new(id: u64, values: &[i32]) -> Result<Self, SemError> {
        if values.is_empty() || values.len() > SEMMSL {
            return Err(SemError::InvalidCount);
        }
        if values.iter().any(|value| *value < 0 || *value > SEMVMX) {
            return Err(SemError::InvalidValue);
        }
        Ok(Self {
            id,
            values: values.to_vec(),
        })
    }

    /// Identifier of this set.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Number of semaphores.
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` when the set has no semaphore (never for a valid set).
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Current value of semaphore `num`.
    pub fn value(&self, num: u16) -> Option<i32> {
        self.values.get(num as usize).copied()
    }

    /// All current values.
    pub fn values(&self) -> &[i32] {
        &self.values
    }

    /// Returns `true` when every operation of `ops` could be applied now.
    pub fn can_apply(&self, ops: &[SemOp]) -> bool {
        let mut work = self.values.clone();
        Self::simulate(&mut work, ops)
    }

    fn simulate(values: &mut [i32], ops: &[SemOp]) -> bool {
        for op in ops {
            let Some(slot) = values.get_mut(op.num as usize) else {
                return false;
            };
            if op.op == 0 {
                if *slot != 0 {
                    return false;
                }
                continue;
            }
            let next = *slot + op.op as i32;
            if !(0..=SEMVMX).contains(&next) {
                return false;
            }
            *slot = next;
        }
        true
    }

    /// Applies `ops` atomically.
    ///
    /// Either all operations take effect, or the set is unchanged. Operations
    /// flagged [`SEM_UNDO`] record their inverse adjustment in `undo`.
    pub fn try_semop(&mut self, ops: &[SemOp], undo: Option<&mut UndoLog>) -> Result<(), SemError> {
        if ops.is_empty() {
            return Ok(());
        }
        for op in ops {
            if op.num as usize >= self.values.len() {
                return Err(SemError::InvalidIndex);
            }
        }
        let mut work = self.values.clone();
        if !Self::simulate(&mut work, ops) {
            return Err(SemError::WouldBlock);
        }
        self.values = work;
        if let Some(log) = undo {
            for op in ops {
                if op.flags & SEM_UNDO != 0 && op.op != 0 {
                    log.record(self.id, op.num, -(op.op as i32));
                }
            }
        }
        Ok(())
    }

    /// Applies and clears the undo entries recorded for this set in `log`.
    ///
    /// Returns the number of entries applied. Values are clamped to
    /// `0..=SEMVMX`, as on process exit.
    pub fn apply_undo(&mut self, log: &mut UndoLog) -> usize {
        let entries = log.take_set(self.id);
        let applied = entries.len();
        for entry in entries {
            if let Some(slot) = self.values.get_mut(entry.num as usize) {
                *slot = (*slot + entry.adjust).clamp(0, SEMVMX);
            }
        }
        applied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(values: &[i32]) -> SemaphoreSet {
        SemaphoreSet::new(7, values).unwrap()
    }

    #[test]
    fn creation_validates_counts_and_values() {
        assert_eq!(
            SemaphoreSet::new(1, &[]).unwrap_err(),
            SemError::InvalidCount
        );
        assert_eq!(
            SemaphoreSet::new(1, &[0; SEMMSL + 1]).unwrap_err(),
            SemError::InvalidCount
        );
        assert_eq!(
            SemaphoreSet::new(1, &[-1]).unwrap_err(),
            SemError::InvalidValue
        );
        assert_eq!(
            SemaphoreSet::new(1, &[SEMVMX + 1]).unwrap_err(),
            SemError::InvalidValue
        );
        let s = set(&[1, 2]);
        assert_eq!(s.id(), 7);
        assert_eq!(s.len(), 2);
        assert!(!s.is_empty());
        assert_eq!(s.value(1), Some(2));
        assert_eq!(s.value(2), None);
        assert_eq!(s.values(), &[1, 2]);
    }

    #[test]
    fn multi_semaphore_operations_are_atomic() {
        let mut s = set(&[2, 0, 1]);
        let ops = [
            SemOp::new(0, -1, 0),
            SemOp::new(2, 1, 0),
            SemOp::new(1, 0, 0),
        ];
        assert!(s.can_apply(&ops));
        s.try_semop(&ops, None).unwrap();
        assert_eq!(s.values(), &[1, 0, 2]);

        // Last operation fails: the earlier ones must not apply.
        let failing = [
            SemOp::new(0, -1, 0),
            SemOp::new(1, 1, 0),
            SemOp::new(0, -5, 0),
        ];
        assert_eq!(s.try_semop(&failing, None), Err(SemError::WouldBlock));
        assert_eq!(s.values(), &[1, 0, 2]);

        assert_eq!(
            s.try_semop(&[SemOp::new(9, 1, 0)], None),
            Err(SemError::InvalidIndex)
        );
        assert_eq!(
            s.try_semop(&[SemOp::new(1, -1, 0)], None),
            Err(SemError::WouldBlock)
        );
        assert_eq!(
            s.try_semop(&[SemOp::new(0, SEMVMX as i16, 0)], None),
            Err(SemError::WouldBlock)
        );
        // A zero-wait on a non-zero semaphore blocks; on zero it succeeds.
        assert_eq!(
            s.try_semop(&[SemOp::new(0, 0, 0)], None),
            Err(SemError::WouldBlock)
        );
        s.try_semop(&[SemOp::new(1, 0, 0)], None).unwrap();
        let post = [SemOp::new(1, 1, 0)];
        s.try_semop(&post, None).unwrap();
        assert_eq!(s.value(1), Some(1));
        assert!(!s.can_apply(&[SemOp::new(2, SEMVMX as i16, 0)]));
        assert!(s.try_semop(&[SemOp::new(2, -1, 0)], None).is_ok());
    }

    #[test]
    fn undo_log_coalesces_and_applies_on_exit() {
        let mut s = set(&[5, 5]);
        let mut log = UndoLog::new();
        s.try_semop(
            &[SemOp::new(0, -2, SEM_UNDO), SemOp::new(1, 3, SEM_UNDO)],
            Some(&mut log),
        )
        .unwrap();
        assert_eq!(s.values(), &[3, 8]);
        assert_eq!(log.len(), 2);
        assert_eq!(log.adjustment(7, 0), 2);
        assert_eq!(log.adjustment(7, 1), -3);
        assert_eq!(log.adjustment(8, 0), 0);

        // Coalescing: two posts on semaphore 0 cancel the pending undo entry.
        s.try_semop(
            &[SemOp::new(0, 1, SEM_UNDO), SemOp::new(0, 1, SEM_UNDO)],
            Some(&mut log),
        )
        .unwrap();
        assert_eq!(s.value(0), Some(5));
        assert_eq!(log.adjustment(7, 0), 0);
        assert_eq!(log.len(), 1);

        // Another set in the same log is untouched.
        log.record(9, 0, 1);
        assert_eq!(s.apply_undo(&mut log), 1);
        assert_eq!(s.values(), &[5, 5]);
        assert_eq!(log.len(), 1);
        assert_eq!(log.entries()[0].set, 9);

        // Applying again is a no-op.
        assert_eq!(s.apply_undo(&mut log), 0);
        assert_eq!(s.values(), &[5, 5]);
    }

    #[test]
    fn undo_clamps_at_zero_and_max() {
        let mut s = set(&[0, SEMVMX]);
        let mut log = UndoLog::new();
        log.record(7, 0, -5);
        log.record(7, 1, 5);
        assert_eq!(s.apply_undo(&mut log), 2);
        assert_eq!(s.values(), &[0, SEMVMX]);
        assert!(log.is_empty());
    }

    #[test]
    fn zero_wait_requires_zero_and_nowait_is_not_a_blocking_mode() {
        let mut s = set(&[1]);
        assert!(!s.can_apply(&[SemOp::new(0, 0, IPC_NOWAIT)]));
        assert_eq!(
            s.try_semop(&[SemOp::new(0, 0, 0)], None),
            Err(SemError::WouldBlock)
        );
        s.try_semop(&[SemOp::new(0, -1, 0)], None).unwrap();
        assert_eq!(s.value(0), Some(0));
        s.try_semop(&[SemOp::new(0, 0, 0)], None).unwrap();
    }

    #[test]
    fn empty_operation_list_is_a_noop() {
        let mut s = set(&[1]);
        let mut log = UndoLog::new();
        s.try_semop(&[], Some(&mut log)).unwrap();
        assert_eq!(s.value(0), Some(1));
        assert!(log.is_empty());
    }
}
