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

//! Delivery of guest APIC ICR writes across vCPUs.
//!
//! The ICR write is decoded by [`SmpController`] (state machine, destination
//! expansion, INIT/STARTUP sequencing) and translated into a fixed list of
//! [`IpiAction`] values. The VM layer then injects fixed vectors into the
//! target local APICs ([`apply_apic_action`]) and updates the target vCPU
//! slots (NMI pending, INIT reset, STARTUP real-mode entry at
//! `vector << 12`).

use super::apic::LocalApic;
use super::smp::{IpiKind, SmpController, MAX_EFFECTS, STARTUP_DELAY_TICKS};

/// One concrete action resulting from an ICR write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpiAction {
    /// Inject `vector` into the local APIC of `target`.
    Inject { target: u8, vector: u8 },
    /// Raise NMI on `target`.
    Nmi { target: u8 },
    /// Deliver INIT to `target`; `level_assert` selects assert vs de-assert.
    Init { target: u8, level_assert: bool },
    /// Start `target` at `vector << 12` in real mode.
    Startup { target: u8, vector: u8 },
    /// Delivery is accepted but has no modeled effect (SMI/ExtINT).
    Ignored { target: u8 },
}

/// Fixed-capacity action list.
#[derive(Debug, Clone, Copy)]
pub struct IpiActions {
    items: [Option<IpiAction>; MAX_EFFECTS],
    len: usize,
}

impl IpiActions {
    /// Empty list.
    pub const fn new() -> Self {
        Self {
            items: [None; MAX_EFFECTS],
            len: 0,
        }
    }

    /// Number of actions.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when no action was produced.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Action at `index`, if any.
    pub fn get(&self, index: usize) -> Option<IpiAction> {
        self.items.get(index).copied().flatten()
    }

    /// Iterates over the actions in delivery order.
    pub fn iter(&self) -> impl Iterator<Item = IpiAction> + '_ {
        self.items[..self.len].iter().filter_map(|action| *action)
    }

    fn push(&mut self, action: IpiAction) {
        if self.len < MAX_EFFECTS {
            self.items[self.len] = Some(action);
            self.len += 1;
        }
    }
}

impl Default for IpiActions {
    fn default() -> Self {
        Self::new()
    }
}

/// Decodes an ICR write from `source`, updates the SMP controller state and
/// returns the actions to apply.
///
/// The controller advances past the short STARTUP fetch delay so an accepted
/// STARTUP leaves the target in `Running`.
pub fn decode_icr(
    smp: &mut SmpController,
    source: u8,
    icr_low: u32,
    icr_high: u32,
    now: u64,
) -> IpiActions {
    let effects = smp.send_ipi(source, icr_low, icr_high, now);
    let mut actions = IpiActions::new();
    for effect in effects.iter() {
        let action = match effect.kind {
            IpiKind::Fixed { vector } | IpiKind::LowestPriority { vector } => {
                IpiAction::Inject {
                    target: effect.target,
                    vector,
                }
            }
            IpiKind::Nmi => IpiAction::Nmi {
                target: effect.target,
            },
            IpiKind::Init { level_assert } => IpiAction::Init {
                target: effect.target,
                level_assert,
            },
            IpiKind::Startup { vector } => IpiAction::Startup {
                target: effect.target,
                vector,
            },
            IpiKind::Smi | IpiKind::ExtInt => IpiAction::Ignored {
                target: effect.target,
            },
        };
        actions.push(action);
    }
    if !actions.is_empty() {
        let _ = smp.advance(now.saturating_add(STARTUP_DELAY_TICKS));
    }
    actions
}

/// Applies the local-APIC part of one action (`Inject` and asserted `Init`).
///
/// Returns `true` when a target local APIC was actually modified.
pub fn apply_apic_action(action: IpiAction, apics: &mut [LocalApic]) -> bool {
    match action {
        IpiAction::Inject { target, vector } => {
            if let Some(apic) = apics
                .iter_mut()
                .find(|apic| apic.apic_id() as u8 == target)
            {
                apic.inject(vector);
                true
            } else {
                false
            }
        }
        IpiAction::Init {
            target,
            level_assert: true,
        } => {
            if let Some(apic) = apics
                .iter_mut()
                .find(|apic| apic.apic_id() as u8 == target)
            {
                apic.reset();
                true
            } else {
                false
            }
        }
        _ => false,
    }
}
