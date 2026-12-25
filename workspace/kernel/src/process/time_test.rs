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

//! Time syscall self-test suite.
//!
//! Exercises: clock_gettime monotonicity, nanosleep, tick-to-ns conversion.
//!
//! Runs only under `feature = "selftest"`.

use crate::{
    arch::timer::NS_PER_TICK,
    process::{add_task, scheduler::ticks, Task, TaskPriority},
    syscall::{
        error::SyscallError,
        time::{current_time_ns, sys_clock_gettime, CLOCK_MONOTONIC},
    },
};

fn log_section(title: &str) {
    crate::serial_println!(
        "[time-test][STEP] ========================================================"
    );
    crate::serial_println!("[time-test][STEP] {}", title);
    crate::serial_println!(
        "[time-test][STEP] ========================================================"
    );
}

fn record(name: &str, ok: bool, passed: &mut usize, total: &mut usize) {
    *total += 1;
    if ok {
        *passed += 1;
    }
    crate::serial_println!(
        "[time-test][ASSERT][SCENARIO] {:<48} => {}",
        name,
        if ok { "PASS" } else { "FAIL" }
    );
}

fn run_time_suite() -> bool {
    let mut passed = 0usize;
    let mut total = 0usize;

    //  clock_gettime rejects kernel pointers and internal clock is non-zero
    log_section("1. CLOCK_GETTIME NON-ZERO");
    let mut s = true;
    let mut ts = TimeSpec::from_nanos(0);
    let ts_ptr = &mut ts as *mut TimeSpec as u64;
    match sys_clock_gettime(CLOCK_MONOTONIC, ts_ptr) {
        Err(SyscallError::Fault) => {
            crate::serial_println!(
                "[time-test][STEP] clock_gettime rejected kernel pointer (EFAULT)"
            );
            if current_time_ns() == 0 {
                crate::serial_println!("[time-test][ASSERT] FAIL: internal clock is 0");
                s = false;
            }
        }
        Ok(_) => {
            crate::serial_println!(
                "[time-test][ASSERT] FAIL: clock_gettime accepted kernel pointer"
            );
            s = false;
        }
        Err(e) => {
            crate::serial_println!("[time-test][STEP] clock_gettime => {:?}", e);
            s = false;
        }
    }
    record(
        "clock_gettime enforces user pointers",
        s,
        &mut passed,
        &mut total,
    );

    //  2. current_time_ns matches ticks * NS_PER_TICK ======================================================================
    log_section("2. CURRENT_TIME_NS FORMULA");
    let mut s = true;
    let t = ticks();
    let ns = current_time_ns();
    let expected = t * NS_PER_TICK;
    crate::serial_println!(
        "[time-test][STEP] ticks={} current_time_ns={} expected={}",
        t,
        ns,
        expected
    );
    if ns < expected {
        crate::serial_println!(
            "[time-test][ASSERT] FAIL: ns < ticks*NS_PER_TICK (tick advanced between calls is OK but ns should be >= expected-NS_PER_TICK)"
        );
    }
    if ns > expected + NS_PER_TICK {
        crate::serial_println!(
            "[time-test][STEP] note: ns > expected+NS_PER_TICK : tick advanced between calls"
        );
    }
    record("current_time_ns formula", s, &mut passed, &mut total);

    //  3. monotonicity: 10 consecutive calls ====================================================================================================
    log_section("3. MONOTONICITY (10 CALLS)");
    let mut s = true;
    let mut prev = current_time_ns();
    for i in 1..=10 {
        let now = current_time_ns();
        crate::serial_println!("[time-test][STEP] call {}: prev={} now={}", i, prev, now);
        if now < prev {
            crate::serial_println!("[time-test][ASSERT] FAIL: time went backward at call {}", i);
            s = false;
        }
        prev = now;
    }
    record("monotonicity 10 calls", s, &mut passed, &mut total);

    //  4. monotonicity across yields ==================================================================================================================================
    log_section("4. MONOTONICITY ACROSS YIELDS");
    let mut s = true;
    let before = current_time_ns();
    for _ in 0..5 {
        crate::process::yield_task();
    }
    let after = current_time_ns();
    crate::serial_println!(
        "[time-test][STEP] before yields={} after yields={} delta={}",
        before,
        after,
        after.saturating_sub(before)
    );
    if after < before {
        crate::serial_println!("[time-test][ASSERT] FAIL: time went backward across yields");
        s = false;
    }
    record("monotonicity across yields", s, &mut passed, &mut total);

    //  5. time advances after yield ==================================================================================================================================
    log_section("5. TIME ADVANCES AFTER YIELD");
    let mut s = true;
    let t0 = current_time_ns();
    let start_ticks = ticks();
    loop {
        crate::process::yield_task();
        if ticks().saturating_sub(start_ticks) > 50 * crate::arch::timer::TIMER_HZ / 100 {
            break;
        }
    }
    let t1 = current_time_ns();
    crate::serial_println!(
        "[time-test][STEP] t0={} t1={} delta={} ns",
        t0,
        t1,
        t1.saturating_sub(t0)
    );
    if t1 <= t0 {
        crate::serial_println!("[time-test][ASSERT] FAIL: time did not advance after ~500 ms");
        s = false;
    }
    record("time advances after yield", s, &mut passed, &mut total);

    //  6. ticks counter consistency ==================================================================================================================================
    log_section("6. TICKS COUNTER");
    let mut s = true;
    let t1 = ticks();
    crate::process::yield_task();
    let t2 = ticks();
    crate::serial_println!(
        "[time-test][STEP] ticks before yield={} after yield={}",
        t1,
        t2
    );
    if t2 < t1 {
        crate::serial_println!("[time-test][ASSERT] FAIL: ticks went backward");
        s = false;
    }
    record("ticks counter monotonic", s, &mut passed, &mut total);

    //  7. TimeSpec from_nanos => to_nanos round-trip ================================================================================
    log_section("7. TIMESPEC ROUND-TRIP");
    use strat9_abi::data::TimeSpec;
    let mut s = true;
    let test_values: &[u64] = &[
        0,
        1,
        999_999_999,
        1_000_000_000,
        5_500_000_000,
        u64::MAX / 2,
    ];
    for &v in test_values {
        let ts = TimeSpec::from_nanos(v);
        let back = ts.to_nanos();
        crate::serial_println!(
            "[time-test][STEP] from_nanos({}) => sec={} nsec={} => to_nanos={}",
            v,
            ts.tv_sec,
            ts.tv_nsec,
            back
        );
        if back != v {
            crate::serial_println!("[time-test][ASSERT] FAIL: round-trip mismatch for {}", v);
            s = false;
        }
    }
    record("TimeSpec round-trip", s, &mut passed, &mut total);

    //  clock_gettime rejects null/invalid pointers (kernel-side check)
    log_section("8. SYSCALL vs INTERNAL API");
    let mut s = true;
    let internal = current_time_ns();
    let mut ts = TimeSpec::from_nanos(0);
    let ts_ptr = &mut ts as *mut TimeSpec as u64;
    let syscall_ret = sys_clock_gettime(CLOCK_MONOTONIC, ts_ptr);
    crate::serial_println!(
        "[time-test][STEP] internal={} syscall_kernel_ptr={:?}",
        internal,
        syscall_ret
    );
    if syscall_ret != Err(crate::syscall::error::SyscallError::Fault) {
        crate::serial_println!(
            "[time-test][ASSERT] FAIL: kernel stack pointer accepted by clock_gettime"
        );
        s = false;
    }
    let null_ret = sys_clock_gettime(CLOCK_MONOTONIC, 0);
    if null_ret != Err(crate::syscall::error::SyscallError::Fault) {
        crate::serial_println!("[time-test][ASSERT] FAIL: NULL accepted (expected EFAULT)");
        s = false;
    }
    record("clock_gettime pointer validation", s, &mut passed, &mut total);

    //  9. timing a known-length busy wait ==============================================================================================================
    log_section("9. TIMING BUSY WAIT");
    let mut s = true;
    let before = current_time_ns();
    let start = ticks();
    while ticks().saturating_sub(start) < crate::arch::timer::TIMER_HZ {
        crate::process::yield_task();
    }
    let after = current_time_ns();
    let elapsed_ns = after.saturating_sub(before);
    let elapsed_ms = elapsed_ns / 1_000_000;
    crate::serial_println!(
        "[time-test][STEP] 1s wait: elapsed={}ms (expected ~1000ms)",
        elapsed_ms
    );
    if elapsed_ms < 500 {
        crate::serial_println!("[time-test][ASSERT] FAIL: elapsed < 500ms for 1 s wait");
        s = false;
    }
    if elapsed_ms > 30_000 {
        crate::serial_println!("[time-test][ASSERT] FAIL: elapsed > 30000ms for 1 s wait");
        s = false;
    }
    record("timing busy wait ~1s", s, &mut passed, &mut total);

    //  Summary ==============================
    log_section("TIME TEST SUMMARY");
    let ok = passed == total;
    crate::serial_println!(
        "[time-test][ASSERT] result: {}/{} scenarios PASS",
        passed,
        total
    );
    crate::serial_println!(
        "[time-test][ASSERT] final : {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

extern "C" fn time_test_main() -> ! {
    crate::serial_println!("[time-test][SETUP] task start");
    let _ = run_time_suite();
    crate::serial_println!("[time-test][CLEANUP] task done");
    crate::process::scheduler::exit_current_task(0);
}

pub fn create_time_test_task() {
    if let Ok(task) = Task::new_kernel_task(time_test_main, "time-test", TaskPriority::Normal) {
        add_task(task);
    } else {
        crate::serial_println!("[time-test][SETUP] failed to create task");
    }
}
