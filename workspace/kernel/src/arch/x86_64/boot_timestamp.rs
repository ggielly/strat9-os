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

use super::time_math::{calc_mult, scale_tsc};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// TSC value captured at kernel entry.
static BOOT_TSC: AtomicU64 = AtomicU64::new(0);

/// Nanoseconds already elapsed at `BOOT_TSC` (frozen across recalibrations).
static BASE_NS: AtomicU64 = AtomicU64::new(0);

/// Conversion factor: nanoseconds per TSC tick = MULT >> SHIFT.
static MULT: AtomicU64 = AtomicU64::new(0);

/// TSC frequency in KHz.  Default 2_000_000 KHz (= 2 GHz) until calibrated.
static TSC_KHZ: AtomicU64 = AtomicU64::new(2_000_000);

/// Set once the TSC is known to be unusable for global scheduling time.
static TSC_UNUSABLE: AtomicBool = AtomicBool::new(false);

/// Seqlock protecting the `(BASE_NS, BOOT_TSC, MULT, TSC_KHZ)` tuple.
static CALIB_SEQ: AtomicU64 = AtomicU64::new(0);

/// Consistent snapshot of `(base_ns, boot_tsc, mult)`.
#[inline]
fn snapshot() -> (u64, u64, u64) {
    loop {
        let seq1 = CALIB_SEQ.load(Ordering::Acquire);
        if seq1 & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        let base_ns = BASE_NS.load(Ordering::Relaxed);
        let boot_tsc = BOOT_TSC.load(Ordering::Relaxed);
        let mult = MULT.load(Ordering::Relaxed);
        if CALIB_SEQ.load(Ordering::Acquire) == seq1 {
            return (base_ns, boot_tsc, mult);
        }
    }
}

/// Capture the boot TSC.  Must be called once, as early as possible.
pub fn init() {
    let tsc = super::rdtsc();
    let khz = TSC_KHZ.load(Ordering::Relaxed);
    MULT.store(calc_mult(khz), Ordering::Relaxed);
    BOOT_TSC.store(tsc, Ordering::Release);
}

/// Refine TSC frequency after timer calibration.
pub fn calibrate(known_interval_ns: u64, tsc_delta: u64) {
    if known_interval_ns == 0 || tsc_delta == 0 {
        return;
    }
    let khz = tsc_delta.saturating_mul(1_000_000) / known_interval_ns;
    calibrate_khz(khz);
}

/// Set TSC frequency directly (used for CPUID leaf 0x15 calibration).
pub fn calibrate_khz(khz: u64) {
    const MIN_SANE_KHZ: u64 = 100_000;
    if khz < MIN_SANE_KHZ {
        return;
    }
    let now_tsc = super::rdtsc();
    let (old_base, old_boot, old_mult) = snapshot();
    let old_ns = if old_boot != 0 && old_mult != 0 {
        old_base.saturating_add(scale_tsc(now_tsc.wrapping_sub(old_boot), old_mult))
    } else {
        0
    };
    CALIB_SEQ.fetch_add(1, Ordering::AcqRel);
    BASE_NS.store(old_ns, Ordering::Relaxed);
    BOOT_TSC.store(now_tsc, Ordering::Relaxed);
    MULT.store(calc_mult(khz), Ordering::Relaxed);
    TSC_KHZ.store(khz, Ordering::Relaxed);
    CALIB_SEQ.fetch_add(1, Ordering::Release);
}

/// Milliseconds elapsed since kernel entry.
#[inline]
pub fn elapsed_ms() -> u64 {
    elapsed_ns() / 1_000_000
}

/// Microseconds elapsed since kernel entry.
#[inline]
pub fn elapsed_us() -> u64 {
    elapsed_ns() / 1_000
}

/// Nanoseconds elapsed since kernel entry.
#[inline]
pub fn elapsed_ns() -> u64 {
    let (base_ns, boot, mult) = snapshot();
    if boot == 0 || mult == 0 {
        return base_ns;
    }
    let delta = super::rdtsc().wrapping_sub(boot);
    base_ns.saturating_add(scale_tsc(delta, mult))
}

/// Marks the TSC unusable as the system-wide monotonic clock.
pub fn mark_tsc_unusable() {
    TSC_UNUSABLE.store(true, Ordering::Release);
}

/// True when the CPU advertises an invariant TSC and it was not rejected.
#[inline]
pub fn tsc_is_usable() -> bool {
    !TSC_UNUSABLE.load(Ordering::Acquire)
        && (tsc_is_invariant() || TSC_SYNCED.load(Ordering::Acquire))
}

static SYNC_ARRIVED: AtomicU64 = AtomicU64::new(0);
static SYNC_GO: AtomicU64 = AtomicU64::new(0);
static SYNC_DONE: AtomicU64 = AtomicU64::new(0);
static SYNC_TARGET: AtomicU64 = AtomicU64::new(0);
static SYNC_MIN: AtomicU64 = AtomicU64::new(u64::MAX);
static SYNC_MAX: AtomicU64 = AtomicU64::new(0);
static TSC_SYNCED: AtomicBool = AtomicBool::new(false);
static TSC_ADJUST: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

fn have_tsc_adjust() -> bool {
    let state = TSC_ADJUST.load(Ordering::Relaxed);
    if state != 0 {
        return state == 2;
    }
    let yes = core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 1) != 0;
    TSC_ADJUST.store(if yes { 2 } else { 1 }, Ordering::Relaxed);
    yes
}

fn atomic_min(slot: &AtomicU64, value: u64) {
    let mut cur = slot.load(Ordering::Relaxed);
    while value < cur {
        match slot.compare_exchange_weak(cur, value, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

fn atomic_max(slot: &AtomicU64, value: u64) {
    let mut cur = slot.load(Ordering::Relaxed);
    while value > cur {
        match slot.compare_exchange_weak(cur, value, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }
}

/// One-shot boot rendezvous comparing TSC readings across all online CPUs.
pub fn tsc_sync_participate(total: u64) {
    if total <= 1 {
        TSC_SYNCED.store(true, Ordering::Release);
        return;
    }
    if SYNC_ARRIVED.fetch_add(1, Ordering::AcqRel) + 1 == total {
        SYNC_GO.store(super::rdtsc(), Ordering::Release);
    } else {
        while SYNC_GO.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
    }
    let sample = super::rdtsc();
    let is_bsp = crate::arch::percpu::current_cpu_index() == 0;
    if is_bsp {
        SYNC_TARGET.store(sample, Ordering::Release);
    } else if have_tsc_adjust() {
        while SYNC_TARGET.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        let target = SYNC_TARGET.load(Ordering::Acquire);
        let now = super::rdtsc();
        let delta = target.wrapping_sub(now);
        let cur = super::rdmsr(0x3B);
        super::wrmsr(0x3B, cur.wrapping_add(delta));
    }
    atomic_min(&SYNC_MIN, sample);
    atomic_max(&SYNC_MAX, sample);
    if SYNC_DONE.fetch_add(1, Ordering::AcqRel) + 1 == total {
        let spread = SYNC_MAX.load(Ordering::Acquire).saturating_sub(SYNC_MIN.load(Ordering::Acquire));
        let tolerance = tsc_khz().saturating_mul(100);
        if spread > tolerance && !have_tsc_adjust() {
            mark_tsc_unusable();
        } else {
            TSC_SYNCED.store(true, Ordering::Release);
        }
    }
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
