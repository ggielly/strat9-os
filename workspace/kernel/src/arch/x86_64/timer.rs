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

//! Timer facade: clock constants, monotonic clock and hardware backend re-exports.

pub use super::timebase::{clock_is_fine, coarse_tick, monotonic_ns};

/// Scheduler tick frequency in Hz.
///
/// 1000 Hz keeps per-tick scheduling latency at 1 ms (interactive input and
/// periodic workers stay responsive); tickless idle still stops the timer when
/// the CPU has no work. Matches the RISC-V timer and console-mode constants.
pub const TIMER_HZ: u64 = 1000;

/// Nanoseconds per timer tick (derived from TIMER_HZ).
pub const NS_PER_TICK: u64 = 1_000_000_000 / TIMER_HZ;

pub use super::timer_hw::*;
