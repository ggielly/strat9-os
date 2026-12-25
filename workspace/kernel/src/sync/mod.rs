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

// Synchronization primitives module

mod blocking_mutex;
mod fixed_queue;
mod gen_event;
pub mod guardian;
mod irq;
pub mod preempt;
mod rwlock;
mod spinlock;
pub mod waitqueue;

pub use blocking_mutex::{BlockingMutex, BlockingMutexGuard};
pub use fixed_queue::FixedQueue;
pub use gen_event::{CompletionTable, GenEvent};
pub use guardian::{Guardian, IrqDisabled, PreemptDisabled};
pub use irq::{with_irqs_disabled, IrqDisabledToken};
pub use preempt::PreemptGuard;
pub use rwlock::{RwLock, RwLockReadGuard, RwLockWriteGuard};
pub use spinlock::{
    debug_clear_watch_lock_addr, debug_set_trace_buddy_addr, debug_set_trace_lock_addr,
    debug_set_trace_slab_addr, debug_set_watch_lock_addr, SpinLock, SpinLockGuard,
};
pub use waitqueue::{deadline_after_ns, scheduler_clock_ns, WaitCondition, WaitQueue};

/// Acquires a process-context `spin::Mutex` without spinning while contended.
///
/// Never call this with IRQs or preemption disabled. Callers must document and
/// respect lock ordering when another lock is held; no reverse-order path may
/// exist. An uncontended early-boot acquisition remains safe because `try_lock`
/// succeeds without entering the scheduler.
pub fn lock_mutex<T: ?Sized>(mutex: &spin::Mutex<T>) -> spin::MutexGuard<'_, T> {
    loop {
        if let Some(guard) = mutex.try_lock() {
            return guard;
        }
        crate::process::sleep_current_task_ticks(crate::arch::timer::TIMER_HZ / 100);
    }
}
