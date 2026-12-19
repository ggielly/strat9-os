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

//! Fork-join worker pool (userspace twin of the kernel's `sync::GenEvent` /
//! `sync::CompletionTable`).
//!
//! - The coordinator publishes a job by bumping a generation counter.
//! - Workers spin for an adaptive budget, then sleep on a futex.
//! - Each worker reports completion in its own cache line; the coordinator
//!   scans them and sleeps on its own futex only if the spin fails.
//! - The spin ceiling is lower under a hypervisor (vCPUs may outnumber
//!   physical cores), and halves each time a spin ends in a sleep.

use alloc::vec;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use strat9_syscall::call;

pub const MAX_THREADS: usize = 16;
const STACK_SIZE: usize = 256 * 1024;

const SPIN_MAX: u32 = 1 << 14;
const SPIN_VIRT: u32 = 1 << 9;
const SPIN_MIN: u32 = 32;

const FUTEX_WAIT: usize = 0;
const FUTEX_WAKE: usize = 1;

#[repr(C, align(64))]
struct Line(AtomicU32);

impl Line {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }
}

/// Job entry: `func(arg, worker_index, worker_count)`.
pub type JobFn = unsafe fn(usize, usize, usize);

struct Pool {
    generation: Line,
    sleepers: Line,
    coord_seq: Line,
    coord_sleeping: Line,
    slots: [Line; MAX_THREADS],
    job_func: AtomicUsize,
    job_arg: AtomicUsize,
    threads: AtomicUsize,
    budget: AtomicU32,
    ceiling: AtomicU32,
}

static POOL: Pool = Pool {
    generation: Line::new(),
    sleepers: Line::new(),
    coord_seq: Line::new(),
    coord_sleeping: Line::new(),
    slots: [const { Line::new() }; MAX_THREADS],
    job_func: AtomicUsize::new(0),
    job_arg: AtomicUsize::new(0),
    threads: AtomicUsize::new(1),
    budget: AtomicU32::new(SPIN_MAX),
    ceiling: AtomicU32::new(SPIN_MAX),
};

fn futex_wait(word: &AtomicU32, seen: u32) {
    unsafe {
        let _ = call::futex(
            word.as_ptr() as *mut i32,
            FUTEX_WAIT,
            seen as i32,
            0,
            core::ptr::null_mut(),
        );
    }
}

fn futex_wake(word: &AtomicU32, count: i32) {
    unsafe {
        let _ = call::futex(
            word.as_ptr() as *mut i32,
            FUTEX_WAKE,
            count,
            0,
            core::ptr::null_mut(),
        );
    }
}

/// Bounded spin with the adaptive budget. True if `ready()` became true.
fn spin(mut ready: impl FnMut() -> bool) -> bool {
    let budget = POOL.budget.load(Ordering::Relaxed);
    for _ in 0..budget {
        if ready() {
            let c = POOL.ceiling.load(Ordering::Relaxed);
            POOL.budget
                .store((budget + budget / 4 + 1).min(c), Ordering::Relaxed);
            return true;
        }
        core::hint::spin_loop();
    }
    POOL.budget
        .store((budget / 2).max(SPIN_MIN), Ordering::Relaxed);
    ready()
}

fn hypervisor_present() -> bool {
    unsafe { core::arch::x86_64::__cpuid(1) }.ecx & (1 << 31) != 0
}

/// Logical processors reported by CPUID leaf 1 (upper bound, >= 1).
pub fn logical_cpus() -> usize {
    let r = unsafe { core::arch::x86_64::__cpuid(1) };
    (((r.ebx >> 16) & 0xff) as usize).max(1)
}

extern "C" fn worker_entry(index: usize) -> ! {
    let mut seen = 0u32;
    loop {
        // Wait for a new generation.
        let g = POOL.generation.0.load(Ordering::Acquire);
        if g == seen {
            if !spin(|| POOL.generation.0.load(Ordering::Acquire) != seen) {
                POOL.sleepers.0.fetch_add(1, Ordering::SeqCst);
                while POOL.generation.0.load(Ordering::SeqCst) == seen {
                    futex_wait(&POOL.generation.0, seen);
                }
                POOL.sleepers.0.fetch_sub(1, Ordering::SeqCst);
            }
            continue;
        }
        seen = g;
        let func = POOL.job_func.load(Ordering::Acquire);
        let arg = POOL.job_arg.load(Ordering::Acquire);
        let n = POOL.threads.load(Ordering::Relaxed);
        if func != 0 {
            let f: JobFn = unsafe { core::mem::transmute(func) };
            unsafe { f(arg, index, n) };
        }
        POOL.slots[index].0.store(seen, Ordering::SeqCst);
        if POOL.coord_sleeping.0.load(Ordering::SeqCst) != 0 {
            POOL.coord_seq.0.fetch_add(1, Ordering::SeqCst);
            futex_wake(&POOL.coord_seq.0, 1);
        }
    }
}

/// Start `threads - 1` workers (the caller is worker 0). Returns the count.
pub fn init(threads: usize) -> usize {
    let threads = threads.clamp(1, MAX_THREADS);
    let ceiling = if hypervisor_present() {
        SPIN_VIRT
    } else {
        SPIN_MAX
    };
    POOL.ceiling.store(ceiling, Ordering::Relaxed);
    POOL.budget.store(ceiling, Ordering::Relaxed);
    let mut started = 1;
    for index in 1..threads {
        let stack = vec![0u8; STACK_SIZE].leak();
        // Function-entry convention: RSP % 16 == 8 (as if a call pushed RIP).
        let top = ((stack.as_ptr() as usize + STACK_SIZE) & !15) - 8;
        match call::thread_create(worker_entry as usize, top, index, 0) {
            Ok(_) => started += 1,
            Err(_) => break,
        }
    }
    POOL.threads.store(started, Ordering::Release);
    started
}

pub fn threads() -> usize {
    POOL.threads.load(Ordering::Relaxed)
}

/// Run `func(arg, i, n)` on every worker (including the caller as 0) and
/// wait until all are done.
///
/// # Safety
/// `func` must be safe to call concurrently with the given `arg`.
pub unsafe fn run(func: JobFn, arg: usize) {
    let n = threads();
    if n == 1 {
        unsafe { func(arg, 0, 1) };
        return;
    }
    POOL.job_func.store(func as usize, Ordering::Release);
    POOL.job_arg.store(arg, Ordering::Release);
    let g = POOL
        .generation
        .0
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    if POOL.sleepers.0.load(Ordering::SeqCst) != 0 {
        futex_wake(&POOL.generation.0, i32::MAX);
    }

    unsafe { func(arg, 0, n) };

    // Workers process every generation in order (we never publish before the
    // previous one completed), so equality is exact even across wrap-around.
    let done = || (1..n).all(|i| POOL.slots[i].0.load(Ordering::Acquire) == g);
    if spin(done) {
        return;
    }
    loop {
        let seq = POOL.coord_seq.0.load(Ordering::SeqCst);
        POOL.coord_sleeping.0.store(1, Ordering::SeqCst);
        if done() {
            break;
        }
        futex_wait(&POOL.coord_seq.0, seq);
    }
    POOL.coord_sleeping.0.store(0, Ordering::SeqCst);
}

/// Rows `[start, end)` of `d` for worker `i` of `n`, in blocks of 4 rows
/// (the width of the AVX2 `dot4` kernel).
pub fn split(d: usize, i: usize, n: usize) -> (usize, usize) {
    let blocks = d.div_ceil(4);
    let per = blocks.div_ceil(n);
    let start = (i * per * 4).min(d);
    let end = ((i + 1) * per * 4).min(d);
    (start, end)
}
