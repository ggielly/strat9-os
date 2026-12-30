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

//! Exact cycles-to-device-ticks conversion with remainder carry.

/// Converts TSC cycles to device ticks, carrying the sub-tick remainder
/// between calls so repeated small advances sum exactly.
#[derive(Debug, Clone, Copy, Default)]
pub struct TickScaler {
    remainder: u128,
}

impl TickScaler {
    /// Returns the device ticks elapsed over `cycles` TSC cycles at `tsc_hz`,
    /// keeping the fractional remainder for the next call.
    pub fn ticks(&mut self, cycles: u64, device_hz: u64, tsc_hz: u64) -> u64 {
        if tsc_hz == 0 {
            return 0;
        }
        let numerator =
            u128::from(cycles) * u128::from(device_hz) + self.remainder;
        self.remainder = numerator % u128::from(tsc_hz);
        u64::try_from(numerator / u128::from(tsc_hz)).unwrap_or(u64::MAX)
    }
}
