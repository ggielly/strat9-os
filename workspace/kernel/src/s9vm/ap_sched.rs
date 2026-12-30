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

//! Pure autonomous AP scheduling state machine.
//!
//! An AP started by a SECONDARY STARTUP IPI runs without the policy calling
//! `RUN` for it: the vCPU task loops on its own while the state is
//! [`AutoApState::Runnable`]. Two boundaries keep the model safe:
//!
//! - a guest `HLT` is absorbed by the kernel into [`AutoApState::Halted`] (no
//!   policy exit event), and the next interrupt/NMI promotes it back to
//!   `Runnable` and wakes the task;
//! - any other policy exit moves the AP to [`AutoApState::WaitingPolicy`]
//!   until policy completes the exit, so a guest that repeatedly traps does not
//!   flood the exit queue.
//!
//! `INIT` returns the AP to [`AutoApState::Disabled`]; a further STARTUP IPI
//! is required to make it Runnable again.

/// Autonomous scheduling state of one AP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoApState {
    /// Not an autonomous AP (BSP or before STARTUP / after INIT).
    Disabled,
    /// The vCPU task may claim and run the AP autonomously.
    Runnable,
    /// Guest executed `HLT`: wait for an interrupt/NMI or INIT.
    Halted,
    /// A policy exit is pending: wait for `complete_exit`.
    WaitingPolicy,
}

/// Serializable state of an [`AutoSched`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoSchedSnapshot {
    pub state: AutoApState,
    pub auto_runs: u32,
    pub suppressed_halts: u32,
    pub wakeups: u32,
    pub policy_waits: u32,
}

/// Counters and state of the autonomous AP scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AutoSched {
    state: AutoApState,
    auto_runs: u32,
    suppressed_halts: u32,
    wakeups: u32,
    policy_waits: u32,
}

impl AutoSched {
    /// Disabled state (default for every vCPU).
    pub const fn disabled() -> Self {
        Self {
            state: AutoApState::Disabled,
            auto_runs: 0,
            suppressed_halts: 0,
            wakeups: 0,
            policy_waits: 0,
        }
    }

    /// Current state.
    pub const fn state(&self) -> AutoApState {
        self.state
    }

    /// True when this vCPU is autonomous (any state except `Disabled`).
    pub const fn is_autonomous(&self) -> bool {
        !matches!(self.state, AutoApState::Disabled)
    }

    /// True when the task may start an autonomous run now.
    pub const fn should_auto_run(&self) -> bool {
        matches!(self.state, AutoApState::Runnable)
    }

    /// True while the AP is halted waiting for an interrupt.
    pub const fn pending_halt(&self) -> bool {
        matches!(self.state, AutoApState::Halted)
    }

    /// STARTUP accepted: enter (or restart in) `Runnable`.
    pub fn start(&mut self) {
        self.state = AutoApState::Runnable;
    }

    /// INIT accepted: leave autonomous mode.
    pub fn init(&mut self) {
        self.state = AutoApState::Disabled;
    }

    /// The task claimed one autonomous run (`Runnable -> Runnable`),
    /// counting it.
    pub fn begin_run(&mut self) {
        if self.state == AutoApState::Runnable {
            self.auto_runs = self.auto_runs.saturating_add(1);
        }
    }

    /// Guest executed `HLT` while `Runnable`: absorb the halt. Returns
    /// `true` when the halt was suppressed (no policy event is emitted).
    pub fn on_halt(&mut self) -> bool {
        if self.state == AutoApState::Runnable {
            self.state = AutoApState::Halted;
            self.suppressed_halts = self.suppressed_halts.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// An interrupt or NMI arrived for this AP. Returns `true` when it wakes
    /// a halted AP.
    pub fn on_interrupt(&mut self) -> bool {
        if self.state == AutoApState::Halted {
            self.state = AutoApState::Runnable;
            self.wakeups = self.wakeups.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// A non-HLT policy exit was published: wait for `complete_exit`.
    pub fn on_policy_exit(&mut self) {
        if self.state == AutoApState::Runnable {
            self.state = AutoApState::WaitingPolicy;
            self.policy_waits = self.policy_waits.saturating_add(1);
        }
    }

    /// Policy completed the pending exit. Returns `true` when the AP can run
    /// again (the caller wakes the vCPU task).
    pub fn complete_policy(&mut self) -> bool {
        if self.state == AutoApState::WaitingPolicy {
            self.state = AutoApState::Runnable;
            self.wakeups = self.wakeups.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Hardware/run error: stop autonomous scheduling to avoid a spin on a
    /// poisoned vCPU.
    pub fn on_error(&mut self) {
        self.state = AutoApState::Disabled;
    }

    /// Run error while autonomous: only fatal errors disable the AP;
    /// `Paused`/`Busy` merely defer the next run.
    pub fn on_run_error(&mut self, fatal: bool) {
        if fatal {
            self.on_error();
        }
    }

    /// Captures the full autonomous scheduling state.
    pub const fn snapshot(&self) -> AutoSchedSnapshot {
        AutoSchedSnapshot {
            state: self.state,
            auto_runs: self.auto_runs,
            suppressed_halts: self.suppressed_halts,
            wakeups: self.wakeups,
            policy_waits: self.policy_waits,
        }
    }

    /// Rebuilds the state from a snapshot.
    pub const fn from_snapshot(snapshot: &AutoSchedSnapshot) -> Self {
        Self {
            state: snapshot.state,
            auto_runs: snapshot.auto_runs,
            suppressed_halts: snapshot.suppressed_halts,
            wakeups: snapshot.wakeups,
            policy_waits: snapshot.policy_waits,
        }
    }

    /// Autonomous runs claimed so far.
    pub const fn auto_runs(&self) -> u32 {
        self.auto_runs
    }

    /// HLT exits absorbed without a policy event.
    pub const fn suppressed_halts(&self) -> u32 {
        self.suppressed_halts
    }

    /// Wakes caused by interrupts or completed policy exits.
    pub const fn wakeups(&self) -> u32 {
        self.wakeups
    }

    /// Policy exits that parked the AP in `WaitingPolicy`.
    pub const fn policy_waits(&self) -> u32 {
        self.policy_waits
    }
}

impl Default for AutoSched {
    fn default() -> Self {
        Self::disabled()
    }
}
