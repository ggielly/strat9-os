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

//! One-time initialization: atomic state + futex-backed wait.

use super::{futex_wait, futex_wake_all};
use core::sync::atomic::{AtomicU32, Ordering};

const NEW: u32 = 0;
const RUNNING: u32 = 1;
const DONE: u32 = 2;

/// Executes a closure at most once, even under concurrency.
pub struct Once {
    state: AtomicU32,
}

impl Once {
    /// Creates an uninitialized cell.
    pub const fn new() -> Self {
        Once {
            state: AtomicU32::new(NEW),
        }
    }

    /// Run `f` exactly once; all other callers observe completion before
    /// returning (blocking on the futex while the winner executes).
    pub fn call<F: FnOnce()>(&self, f: F) {
        loop {
            match self
                .state
                .compare_exchange(NEW, RUNNING, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    f();
                    self.state.store(DONE, Ordering::Release);
                    futex_wake_all(&self.state);
                    return;
                }
                Err(DONE) => return,
                Err(state) => {
                    if state == RUNNING {
                        futex_wait(&self.state, RUNNING);
                    } else {
                        core::hint::spin_loop();
                    }
                }
            }
        }
    }

    /// Whether the initialization already completed.
    pub fn is_completed(&self) -> bool {
        self.state.load(Ordering::Acquire) == DONE
    }
}

impl Default for Once {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn once_runs_initializer_exactly_once() {
        let once = Once::new();
        assert!(!once.is_completed());
        let runs = Cell::new(0);
        once.call(|| runs.set(runs.get() + 1));
        once.call(|| runs.set(runs.get() + 1));
        assert_eq!(runs.get(), 1);
        assert!(once.is_completed());
    }
}
