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

pub const SHIFT: u32 = 32;

pub const fn calc_mult(khz: u64) -> u64 {
    let khz = if khz == 0 { 1 } else { khz as u128 };
    ((((1_000_000u128) << SHIFT) + khz / 2) / khz) as u64
}

#[inline]
pub fn scale_tsc(delta: u64, mult: u64) -> u64 {
    ((delta as u128 * mult as u128) >> SHIFT) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_rates_and_rounding() {
        for khz in [100_000u64, 2_000_000, 2_500_000, 3_000_000, 4_500_000] {
            let mult = calc_mult(khz);
            let tsc_per_second = khz.saturating_mul(1000);
            let got = scale_tsc(tsc_per_second, mult);
            let diff = got.abs_diff(1_000_000_000);
            assert!(diff <= 2, "khz={} got={} diff={}", khz, got, diff);
        }
    }

    #[test]
    fn monotonic_and_zero_safe() {
        let mult = calc_mult(2_500_000);
        assert_eq!(scale_tsc(0, mult), 0);
        let mut prev = 0;
        for delta in [1u64, 100, 10_000, 1_000_000, 100_000_000_000] {
            let value = scale_tsc(delta, mult);
            assert!(value >= prev);
            prev = value;
        }
    }
}
