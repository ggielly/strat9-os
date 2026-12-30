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

//! s9vm : cold local migration state machines (pure, no_std).
//!
//! v1 transfers a single bounded complete-world snapshot stream: CPU/APIC
//! state, all mapped guest memory, the `S9DEVS4` device blob (which carries
//! the whole virtio-blk disk) and the IOMMU snapshot. There is no separate
//! disk section; the target replays the same stream and validates it before
//! COMMIT. IOMMU/passthrough worlds are refused when a session opens and all
//! IOMMU mutations are refused while any migration session is active.

use alloc::vec::Vec;

/// Direction of a migration session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Source,
    Target,
}

/// Source-side migration phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourcePhase {
    Idle,
    Tracking,
    Round,
    Frozen,
    Sent,
    InDoubt,
    Released,
}

/// Target-side migration phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetPhase {
    Reserved,
    Receiving,
    Validated,
    Committed,
    Runnable,
    Aborted,
}

/// Per-world migration phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationPhase {
    None,
    Source(SourcePhase),
    Target(TargetPhase),
}

/// Migration state/pin error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationError {
    InvalidTransition,
    InvalidRange,
    Overflow,
    PinLimit,
    AlreadyPinned,
}

impl SourcePhase {
    /// Strict source transition table.
    pub fn can_transition_to(self, next: Self) -> bool {
        use SourcePhase::*;
        matches!(
            (self, next),
            (Idle, Tracking)
                | (Tracking, Round | Frozen | Idle)
                | (Round, Round | Tracking | Frozen | Idle)
                | (Frozen, Sent | Idle)
                | (Sent, InDoubt)
        )
    }

    pub fn transition(self, next: Self) -> Result<Self, MigrationError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(MigrationError::InvalidTransition)
        }
    }

    /// Aborts before commit. A `Sent` source can no longer prove that the
    /// target did not commit, so it becomes terminal `InDoubt`.
    pub fn abort(self) -> Result<Self, MigrationError> {
        use SourcePhase::*;
        match self {
            Tracking | Round | Frozen => Ok(Idle),
            Sent => Ok(InDoubt),
            _ => Err(MigrationError::InvalidTransition),
        }
    }

    /// Operator-only release of an in-doubt source.
    pub fn release(self) -> Result<Self, MigrationError> {
        match self {
            Self::InDoubt => Ok(Self::Released),
            _ => Err(MigrationError::InvalidTransition),
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::InDoubt | Self::Released)
    }

    pub fn is_in_doubt(self) -> bool {
        matches!(self, Self::InDoubt)
    }

    /// Critical phases refuse destroy/resume/start.
    pub fn blocks_lifecycle(self) -> bool {
        matches!(
            self,
            Self::Tracking | Self::Round | Self::Frozen | Self::Sent | Self::InDoubt
        )
    }

    pub fn blocks_operations(self) -> bool {
        self.blocks_lifecycle()
    }

    pub fn blocks_mutations(self) -> bool {
        self.blocks_operations()
    }

    /// `InDoubt` never resumes automatically.
    pub fn allows_resume(self) -> bool {
        matches!(self, Self::Idle)
    }
}

impl TargetPhase {
    /// Strict target transition table.
    pub fn can_transition_to(self, next: Self) -> bool {
        use TargetPhase::*;
        matches!(
            (self, next),
            (Reserved, Receiving | Aborted)
                | (Receiving, Receiving | Validated | Aborted)
                | (Validated, Committed | Aborted)
                | (Committed, Runnable)
        )
    }

    pub fn transition(self, next: Self) -> Result<Self, MigrationError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(MigrationError::InvalidTransition)
        }
    }

    pub fn abort(self) -> Result<Self, MigrationError> {
        use TargetPhase::*;
        match self {
            Reserved | Receiving | Validated => Ok(Aborted),
            _ => Err(MigrationError::InvalidTransition),
        }
    }

    /// A failed restore before commit enters the blocking `Aborted` terminal.
    pub fn restore_failed(self) -> Result<Self, MigrationError> {
        match self {
            Self::Validated => Ok(Self::Aborted),
            _ => Err(MigrationError::InvalidTransition),
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Runnable | Self::Aborted)
    }

    /// Only a committed (then activated) target may execute.
    pub fn is_executable(self) -> bool {
        matches!(self, Self::Runnable)
    }

    /// Target cannot run before COMMIT.
    pub fn allows_run(self) -> bool {
        self.is_executable()
    }

    pub fn blocks_lifecycle(self) -> bool {
        matches!(
            self,
            Self::Reserved | Self::Receiving | Self::Validated | Self::Committed
        )
    }

    pub fn blocks_operations(self) -> bool {
        self.blocks_lifecycle()
    }

    pub fn blocks_mutations(self) -> bool {
        self.blocks_operations() || !self.is_executable()
    }
}

impl MigrationPhase {
    pub const fn new() -> Self {
        Self::None
    }

    pub fn is_none(self) -> bool {
        matches!(self, Self::None)
    }

    pub fn is_in_doubt(self) -> bool {
        matches!(self, Self::Source(SourcePhase::InDoubt))
    }

    pub fn blocks_operations(self) -> bool {
        match self {
            Self::None => false,
            Self::Source(phase) => phase.blocks_operations(),
            Self::Target(phase) => phase.blocks_operations(),
        }
    }

    pub fn blocks_lifecycle(self) -> bool {
        match self {
            Self::None => false,
            Self::Source(phase) => phase.blocks_lifecycle(),
            Self::Target(phase) => phase.blocks_lifecycle(),
        }
    }

    pub fn blocks_run(self) -> bool {
        match self {
            Self::None => false,
            Self::Source(phase) => phase.blocks_operations(),
            Self::Target(phase) => !phase.is_executable(),
        }
    }

    pub fn blocks_mutations(self) -> bool {
        match self {
            Self::None => false,
            Self::Source(phase) => phase.blocks_mutations(),
            Self::Target(phase) => phase.blocks_mutations(),
        }
    }
}

impl Default for MigrationPhase {
    fn default() -> Self {
        Self::new()
    }
}

/// Maximum payload of one READ/WRITE chunk.
pub const MAX_CHUNK: usize = 1024 * 1024;

/// Returns the first non-zero unused session identifier at or after
/// `candidate`, wrapping around `u64::MAX` to 1.
pub fn next_session_id(mut candidate: u64, used: impl Fn(u64) -> bool) -> u64 {
    loop {
        if candidate == 0 {
            candidate = 1;
        }
        if !used(candidate) {
            return candidate;
        }
        candidate = candidate.checked_add(1).unwrap_or(1);
    }
}

/// Validates one READ/WRITE chunk length (`1..=MAX_CHUNK`).
pub fn validate_chunk(len: usize) -> Result<(), MigrationError> {
    if len == 0 || len > MAX_CHUNK {
        return Err(MigrationError::InvalidRange);
    }
    Ok(())
}

/// Maximum number of pinned guest memory ranges.
pub const MAX_PINS: usize = 64;

/// Guest-physical ranges pinned for out-of-lock migration copies.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryPins {
    entries: Vec<(u64, u64)>,
}

impl MemoryPins {
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn pin(&mut self, gpa: u64, len: u64) -> Result<(), MigrationError> {
        if len == 0 {
            return Err(MigrationError::InvalidRange);
        }
        let end = gpa.checked_add(len).ok_or(MigrationError::Overflow)?;
        if self.entries.len() >= MAX_PINS {
            return Err(MigrationError::PinLimit);
        }
        for &(start, existing_len) in &self.entries {
            let existing_end = start + existing_len;
            if gpa < existing_end && start < end {
                return Err(MigrationError::AlreadyPinned);
            }
        }
        self.entries.push((gpa, len));
        Ok(())
    }

    pub fn unpin(&mut self, gpa: u64) -> bool {
        if let Some(index) = self.entries.iter().position(|&(start, _)| start == gpa) {
            self.entries.remove(index);
            true
        } else {
            false
        }
    }

    pub fn contains(&self, gpa: u64) -> bool {
        self.entries
            .iter()
            .any(|&(start, len)| gpa >= start && gpa < start + len)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.entries.iter().copied()
    }
}
