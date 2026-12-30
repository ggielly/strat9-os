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

//! L0: exact cycles-to-ticks scaling with remainder carry.

#[path = "../../kernel/src/s9vm/clock.rs"]
mod clock;

use clock::TickScaler;

const TSC_HZ: u64 = 3_000_000_000;
const PIT_HZ: u64 = 1_193_182;
const HPET_HZ: u64 = 14_318_180;
const RTC_REF_HZ: u64 = 32_768;
const PM_HZ: u64 = 3_579_545;

fn split_equals_whole(device_hz: u64) {
    let mut split = TickScaler::default();
    let mut total = 0u64;
    for _ in 0..10_000 {
        total += split.ticks(500, device_hz, TSC_HZ);
    }
    let mut whole = TickScaler::default();
    let one = whole.ticks(5_000_000, device_hz, TSC_HZ);
    assert_eq!(total, one);
    let expected = (5_000_000u128 * u128::from(device_hz) / u128::from(TSC_HZ)) as u64;
    assert_eq!(total, expected);
}

#[test]
fn split_calls_equal_one_call_for_all_clocks() {
    split_equals_whole(PIT_HZ);
    split_equals_whole(HPET_HZ);
    split_equals_whole(RTC_REF_HZ);
    split_equals_whole(PM_HZ);
}

#[test]
fn remainder_carries_across_many_calls() {
    let mut scaler = TickScaler::default();
    let mut total = 0u64;
    for _ in 0..1_000_000 {
        total += scaler.ticks(1, RTC_REF_HZ, TSC_HZ);
    }
    assert_eq!(total, (1_000_000u128 * u128::from(RTC_REF_HZ) / u128::from(TSC_HZ)) as u64);
}

#[test]
fn zero_tsc_frequency_returns_zero() {
    let mut scaler = TickScaler::default();
    assert_eq!(scaler.ticks(123_456, PIT_HZ, 0), 0);
    assert_eq!(scaler.ticks(u64::MAX, HPET_HZ, 0), 0);
}

#[test]
fn huge_cycles_saturate_instead_of_overflowing() {
    let mut scaler = TickScaler::default();
    assert_eq!(scaler.ticks(u64::MAX, u64::MAX, 1), u64::MAX);
}
