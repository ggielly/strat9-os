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

//! Fan-out / fan-in primitives for parallel kernel work.
//!
//! - [`GenEvent`]: a generation counter. Waiters spin for a bounded,
//!   adaptive budget, then sleep on a [`WaitQueue`].
//! - [`CompletionTable`]: one cache line per worker, so finishing workers
//!   never contend on a shared counter. The coordinator scans the slots.
//!
//! Spinning is cheap only while the waker is actually running. Under a
//! hypervisor, or when the spin keeps failing, the vCPU we spin on may be
//! descheduled: the budget then shrinks so we fall asleep quickly.

use core::{
    hint::spin_loop,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};

use super::WaitQueue;

/// Spin iterations on bare metal.
const SPIN_MAX: u32 = 4096;
/// Spin iterations under a hypervisor: vCPUs may outnumber physical cores.
const SPIN_VIRT: u32 = 256;
/// Floor: always try a little before paying for a sleep.
const SPIN_MIN: u32 = 16;

#[cfg(target_arch = "x86_64")]
fn virtualized() -> bool {
    core::arch::x86_64::__cpuid(1).ecx & (1 << 31) != 0
}

#[cfg(not(target_arch = "x86_64"))]
fn virtualized() -> bool {
    false
}

/// Adaptive spin budget shared by one primitive.
///
/// A spin that ends in a sleep halves the budget; a spin that succeeds grows
/// it by a quarter, up to the platform ceiling. `0` means "not sized yet".
struct SpinBudget(AtomicU32);

impl SpinBudget {
    const fn new() -> Self {
        Self(AtomicU32::new(0))
    }

    fn ceiling() -> u32 {
        if virtualized() {
            SPIN_VIRT
        } else {
            SPIN_MAX
        }
    }

    fn get(&self) -> u32 {
        match self.0.load(Ordering::Relaxed) {
            0 => {
                let c = Self::ceiling();
                self.0.store(c, Ordering::Relaxed);
                c
            }
            n => n,
        }
    }

    fn hit(&self) {
        let n = self.get();
        let grown = (n + n / 4 + 1).min(Self::ceiling());
        self.0.store(grown, Ordering::Relaxed);
    }

    fn miss(&self) {
        let n = self.get();
        self.0.store((n / 2).max(SPIN_MIN), Ordering::Relaxed);
    }

    /// Spin until `ready()` or the budget runs out. Updates the budget.
    fn spin(&self, mut ready: impl FnMut() -> bool) -> bool {
        for _ in 0..self.get() {
            if ready() {
                self.hit();
                return true;
            }
            spin_loop();
        }
        if ready() {
            self.hit();
            return true;
        }
        self.miss();
        false
    }
}

/// A generation counter with spin-then-sleep waiting.
///
/// The producer calls [`publish`](Self::publish) once the work for a new
/// generation is visible. Consumers remember the last generation they saw and
/// call [`wait_past`](Self::wait_past).
pub struct GenEvent {
    generation: AtomicU64,
    sleepers: AtomicUsize,
    queue: WaitQueue,
    budget: SpinBudget,
}

impl GenEvent {
    pub const fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            sleepers: AtomicUsize::new(0),
            queue: WaitQueue::new(),
            budget: SpinBudget::new(),
        }
    }

    /// Current generation (Acquire: data published before it is visible).
    pub fn current(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Start a new generation and wake sleepers. Returns the new generation.
    pub fn publish(&self) -> u64 {
        // SeqCst pairs with the sleeper's SeqCst increment: either it sees
        // the new generation before sleeping, or we see it as a sleeper.
        let next = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if self.sleepers.load(Ordering::SeqCst) != 0 {
            self.queue.wake_all();
        }
        next
    }

    /// Block until the generation differs from `seen`; returns the new one.
    ///
    /// Must be called from task context when the spin phase fails.
    pub fn wait_past(&self, seen: u64) -> u64 {
        if self.budget.spin(|| self.current() != seen) {
            return self.current();
        }
        self.sleepers.fetch_add(1, Ordering::SeqCst);
        let g = self.queue.wait_until(|| {
            // SeqCst pairs with publish()'s SeqCst generation increment and
            // sleepers check (Dekker store-load pairing).
            let g = self.generation.load(Ordering::SeqCst);
            (g != seen).then_some(g)
        });
        self.sleepers.fetch_sub(1, Ordering::SeqCst);
        g
    }
}

/// One worker's completion slot, alone on its cache line.
#[repr(align(64))]
struct Slot(AtomicU64);

/// Per-worker completion table for up to `N` workers.
///
/// Each worker writes only its own slot with the generation it finished, so
/// completions never bounce a shared line between cores.
pub struct CompletionTable<const N: usize> {
    slots: [Slot; N],
    coordinator_sleeping: AtomicBool,
    queue: WaitQueue,
    budget: SpinBudget,
}

impl<const N: usize> CompletionTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [const { Slot(AtomicU64::new(0)) }; N],
            coordinator_sleeping: AtomicBool::new(false),
            queue: WaitQueue::new(),
            budget: SpinBudget::new(),
        }
    }

    /// Worker `index` has finished `generation` (Release: its results are
    /// visible to the coordinator once it observes the slot).
    pub fn complete(&self, index: usize, generation: u64) {
        let Some(slot) = self.slots.get(index) else {
            return;
        };
        slot.0.store(generation, Ordering::SeqCst);
        if self.coordinator_sleeping.load(Ordering::SeqCst) {
            self.queue.wake_all();
        }
    }

    /// True when workers `0..workers` have all finished `generation`.
    pub fn all_done(&self, generation: u64, workers: usize) -> bool {
        self.slots[..workers.min(N)]
            .iter()
            .all(|s| s.0.load(Ordering::SeqCst) >= generation)
    }

    /// Coordinator: wait until workers `0..workers` finished `generation`.
    pub fn wait_all(&self, generation: u64, workers: usize) {
        if self.budget.spin(|| self.all_done(generation, workers)) {
            return;
        }
        self.coordinator_sleeping.store(true, Ordering::SeqCst);
        self.queue
            .wait_until(|| self.all_done(generation, workers).then_some(()));
        self.coordinator_sleeping.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_table_ignores_out_of_range_worker() {
        let table: CompletionTable<4> = CompletionTable::new();
        table.complete(4, 1);
        table.complete(usize::MAX, 1);
        assert!(!table.all_done(1, 4));
        for index in 0..4 {
            table.complete(index, 1);
        }
        assert!(table.all_done(1, 4));
        assert!(table.all_done(1, 99), "workers are capped to table size");
        table.wait_all(1, 4);
    }

    #[test]
    fn gen_event_generation_advances() {
        let event = GenEvent::new();
        assert_eq!(event.current(), 0);
        assert_eq!(event.publish(), 1);
        assert_eq!(event.current(), 1);
        assert_eq!(event.wait_past(0), 1);
    }
}
