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

//! Boot timestamp : TSC-based elapsed time from kernel entry.
//!
//! Captures `rdtsc()` at the very start of `kernel_main` and exposes
//! `elapsed_ms()` / `elapsed_us()` for boot milestone logging.
//!
//! Before APIC timer calibration the TSC frequency is unknown, so we
//! use a conservative default (2 GHz).  Call `calibrate()` once the
//! real frequency is known to get accurate readings.
//!
//! Recalibration is *continuous*: the time already elapsed (computed with
//! the previous frequency) is frozen into `BASE_US` and the TSC reference is
//! moved to "now".  Without this, switching from the 2 GHz default to the
//! measured frequency rescales the whole boot history and timestamps jump
//! backwards (e.g. 9.5 s -> 4.8 s on a 4 GHz CPU).

use core::sync::atomic::{AtomicU64, Ordering};

/// TSC value captured at kernel entry.
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

/// Microseconds already elapsed at `BOOT_TSC` (accumulated across recalibrations).
static BASE_US: AtomicU64 = AtomicU64::new(0);

/// TSC frequency in KHz.  Default 2_000_000 KHz (= 2 GHz) until calibrated.
static TSC_KHZ: AtomicU64 = AtomicU64::new(2_000_000);

/// Seqlock protecting the `(BASE_US, BOOT_TSC, TSC_KHZ)` triple.
///
/// Calibration happens *after* APs are started (the APIC timer is calibrated
/// late in boot), so an AP can read the triple while the BSP rebases it. A
/// plain relaxed read could then mix an old `BOOT_TSC` with a new `TSC_KHZ`
/// and jump (possibly backwards) by seconds. Odd value = write in progress.
static CALIB_SEQ: AtomicU64 = AtomicU64::new(0);

/// Consistent snapshot of the calibration triple.
#[inline]
fn snapshot() -> (u64, u64, u64) {
    loop {
        let seq1 = CALIB_SEQ.load(Ordering::Acquire);
        if seq1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let base_us = BASE_US.load(Ordering::Relaxed);
        let boot_tsc = BOOT_TSC.load(Ordering::Relaxed);
        let khz = TSC_KHZ.load(Ordering::Relaxed);
        if CALIB_SEQ.load(Ordering::Acquire) == seq1 {
            return (base_us, boot_tsc, khz);
        }
    }
}

/// Capture the boot TSC.  Must be called once, as early as possible.
pub fn init() {
    BOOT_TSC.store(super::rdtsc(), Ordering::Relaxed);
}

/// Refine TSC frequency after timer calibration.
///
/// `known_interval_ns` : duration of the reference interval in nanoseconds.
/// `tsc_delta`          : TSC ticks measured over that interval.
///
/// Example: if the APIC timer calibration measured 10 ms (10_000_000 ns)
/// and `tsc_delta` = 20_000_000 cycles  =>  TSC runs at 2 GHz.
pub fn calibrate(known_interval_ns: u64, tsc_delta: u64) {
    if known_interval_ns == 0 || tsc_delta == 0 {
        return;
    }
    let khz = tsc_delta.saturating_mul(1_000_000) / known_interval_ns;
    calibrate_khz(khz);
}

/// Set TSC frequency directly (used for CPUID leaf 0x15 calibration).
pub fn calibrate_khz(khz: u64) {
    // Sanity check: reject absurdly low frequencies (< 100 MHz).
    const MIN_SANE_KHZ: u64 = 100_000;
    if khz < MIN_SANE_KHZ {
        return;
    }
    // Publish the triple under the seqlock: readers on other CPUs may be
    // running concurrently (APs are already started when the APIC timer is
    // calibrated) and must never observe a half-rebased epoch.
    CALIB_SEQ.fetch_add(1, Ordering::AcqRel); // odd: write in progress
    let boot = BOOT_TSC.load(Ordering::Relaxed);
    if boot != 0 {
        // Freeze the time elapsed so far with the old frequency, then rebase
        // the TSC reference so that the new frequency only applies from now.
        let now = super::rdtsc();
        let old_khz = TSC_KHZ.load(Ordering::Relaxed).max(1);
        let elapsed_us = BASE_US.load(Ordering::Relaxed)
            + now.wrapping_sub(boot).saturating_mul(1_000) / old_khz;
        BASE_US.store(elapsed_us, Ordering::Relaxed);
        BOOT_TSC.store(now, Ordering::Relaxed);
    }
    TSC_KHZ.store(khz, Ordering::Relaxed);
    CALIB_SEQ.fetch_add(1, Ordering::Release); // even: snapshot visible
}

/// Milliseconds elapsed since kernel entry.
#[inline]
pub fn elapsed_ms() -> u64 {
    elapsed_us() / 1_000
}

/// Microseconds elapsed since kernel entry.
#[inline]
pub fn elapsed_us() -> u64 {
    let (base_us, boot, khz) = snapshot();
    if khz == 0 || boot == 0 {
        return 0;
    }
    // tsc / (khz / 1000) = tsc * 1000 / khz
    base_us + super::rdtsc().wrapping_sub(boot).saturating_mul(1_000) / khz
}

/// Nanoseconds elapsed since kernel entry.
///
/// Computed in 128-bit to avoid the overflow of `tsc * 1e9` that would freeze
/// `elapsed_us`-style scaling after a few weeks of uptime.
#[inline]
pub fn elapsed_ns() -> u64 {
    let (base_us, boot, khz) = snapshot();
    if khz == 0 || boot == 0 {
        return 0;
    }
    // Read the TSC *after* the snapshot: if a recalibration raced us, the
    // snapshot is the older epoch and `tsc >= boot` still holds, so the
    // estimate is only ever slightly too large, never negative.
    let delta_ns =
        (super::rdtsc().wrapping_sub(boot) as u128 * 1_000_000_000u128 / khz as u128) as u64;
    base_us
        .saturating_mul(1_000)
        .saturating_add(delta_ns)
}

/// True when the CPU advertises an invariant TSC (CPUID.80000007H:EDX[8]).
///
/// An invariant TSC runs at a constant rate and is synchronized across all
/// logical processors of the machine, which is what makes it usable as a
/// system-wide monotonic clock for scheduling deadlines. Without it, TSC
/// values from different CPUs are not comparable and the scheduler falls back
/// to the (BSP-only) tick counter.
#[inline]
pub fn tsc_is_invariant() -> bool {
    use core::sync::atomic::AtomicU8;
    static INVARIANT: AtomicU8 = AtomicU8::new(0); // 0 = unknown, 1 = no, 2 = yes
    match INVARIANT.load(Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => {
            // CPUID is available at any privilege level.
            let max_leaf = core::arch::x86_64::__cpuid(0x8000_0000).eax;
            let yes = max_leaf >= 0x8000_0007
                && core::arch::x86_64::__cpuid(0x8000_0007).edx & (1 << 8) != 0;
            INVARIANT.store(if yes { 2 } else { 1 }, Ordering::Relaxed);
            yes
        }
    }
}

/// Current TSC frequency in KHz (for external conversions).
#[inline]
pub fn tsc_khz() -> u64 {
    TSC_KHZ.load(Ordering::Relaxed)
}
