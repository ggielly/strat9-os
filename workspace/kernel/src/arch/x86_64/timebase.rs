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

use core::sync::atomic::{AtomicU64, Ordering};

static COARSE_TICKS: AtomicU64 = AtomicU64::new(0);

pub fn coarse_tick() {
    COARSE_TICKS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub fn clock_is_fine() -> bool {
    super::boot_timestamp::tsc_is_usable()
}

#[inline]
pub fn monotonic_ns() -> u64 {
    if super::boot_timestamp::tsc_is_usable() {
        super::boot_timestamp::elapsed_ns()
    } else {
        COARSE_TICKS
            .load(Ordering::Relaxed)
            .saturating_mul(super::timer::NS_PER_TICK)
    }
}
