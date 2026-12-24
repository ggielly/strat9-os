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

use crate::sync::{SpinLock, WaitQueue};
use alloc::{collections::BTreeMap, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemId(pub u64);

impl SemId {
    /// Returns this as u64.
    pub fn as_u64(self) -> u64 {
        self.0
    }
    /// Builds this from u64.
    pub fn from_u64(raw: u64) -> Self {
        Self(raw)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SemaphoreError {
    #[error("would block")]
    WouldBlock,
    #[error("operation timed out")]
    TimedOut,
    #[error("semaphore destroyed")]
    Destroyed,
    #[error("invalid initial value")]
    InvalidValue,
    #[error("semaphore not found")]
    NotFound,
    #[error("interrupted by signal")]
    Interrupted,
}

pub struct PosixSemaphore {
    count: AtomicI32,
    destroyed: AtomicBool,
    waitq: WaitQueue,
}

impl PosixSemaphore {
    /// Creates a new instance.
    fn new(initial: u32) -> Self {
        Self {
            count: AtomicI32::new(initial as i32),
            destroyed: AtomicBool::new(false),
            waitq: WaitQueue::new(),
        }
    }

    /// Performs the wait operation.
    pub fn wait(&self) -> Result<(), SemaphoreError> {
        self.wait_deadline(None)
    }

    /// Wait with a deadline on the scheduler clock (`None` waits forever).
    ///
    /// Returns [`SemaphoreError::TimedOut`] if the deadline passes while the
    /// count is still zero.
    pub fn wait_deadline(&self, deadline_ns: Option<u64>) -> Result<(), SemaphoreError> {
        let result = self.waitq.wait_until_deadline(deadline_ns, || {
            // P2 fix: check for pending signals to avoid livelock.
            if crate::process::signal::has_pending_signals() {
                return Some(Err(SemaphoreError::Interrupted));
            }
            if self.destroyed.load(Ordering::Acquire) {
                return Some(Err(SemaphoreError::Destroyed));
            }
            // Retry on a spurious weak-CAS failure or a racing post/try_wait:
            // returning None here would sleep despite a released permit.
            loop {
                let cur = self.count.load(Ordering::Acquire);
                if cur <= 0 {
                    return None;
                }
                if self
                    .count
                    .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return Some(Ok(()));
                }
            }
        });
        result.unwrap_or(Err(SemaphoreError::TimedOut))
    }

    /// Attempts to wait.
    pub fn try_wait(&self) -> Result<(), SemaphoreError> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(SemaphoreError::Destroyed);
        }
        loop {
            let cur = self.count.load(Ordering::Acquire);
            if cur <= 0 {
                return Err(SemaphoreError::WouldBlock);
            }
            if self
                .count
                .compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    /// Performs the post operation.
    pub fn post(&self) -> Result<(), SemaphoreError> {
        if self.destroyed.load(Ordering::Acquire) {
            return Err(SemaphoreError::Destroyed);
        }
        loop {
            let cur = self.count.load(Ordering::Acquire);
            // `>=` on i32 reduces to `==`; the explicit form avoids overflow.
            if cur == i32::MAX {
                return Err(SemaphoreError::InvalidValue);
            }
            if self
                .count
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }
        self.waitq.wake_one();
        Ok(())
    }

    /// Performs the destroy operation.
    pub fn destroy(&self) {
        self.destroyed.store(true, Ordering::Release);
        self.waitq.wake_all();
    }

    /// Performs the count operation.
    pub fn count(&self) -> i32 {
        self.count.load(Ordering::Acquire)
    }

    /// Returns whether destroyed.
    pub fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::Acquire)
    }
}

static NEXT_SEM_ID: AtomicU64 = AtomicU64::new(1);
static SEMAPHORES: SpinLock<Option<BTreeMap<SemId, Arc<PosixSemaphore>>>> = SpinLock::new(None);

/// Performs the ensure registry operation.
fn ensure_registry(guard: &mut Option<BTreeMap<SemId, Arc<PosixSemaphore>>>) {
    if guard.is_none() {
        *guard = Some(BTreeMap::new());
    }
}

/// Creates semaphore.
pub fn create_semaphore(initial: u32) -> Result<SemId, SemaphoreError> {
    if initial > i32::MAX as u32 {
        return Err(SemaphoreError::InvalidValue);
    }
    let id = SemId(NEXT_SEM_ID.fetch_add(1, Ordering::Relaxed));
    let sem = Arc::new(PosixSemaphore::new(initial));
    let mut reg = SEMAPHORES.lock();
    ensure_registry(&mut *reg);
    reg.as_mut().unwrap().insert(id, sem);
    Ok(id)
}

/// Returns semaphore.
pub fn get_semaphore(id: SemId) -> Option<Arc<PosixSemaphore>> {
    let reg = SEMAPHORES.lock();
    reg.as_ref().and_then(|m| m.get(&id).cloned())
}

/// Destroys semaphore.
///
/// This is a force-destroy: it does not check for other capability holders
/// and every waiter is woken with [`SemaphoreError::Destroyed`]. Only call it
/// once the last reference is gone (see `release_capability`).
pub fn destroy_semaphore(id: SemId) -> Result<(), SemaphoreError> {
    let sem = {
        let mut reg = SEMAPHORES.lock();
        let map = reg.as_mut().ok_or(SemaphoreError::NotFound)?;
        map.remove(&id).ok_or(SemaphoreError::NotFound)?
    };
    sem.destroy();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_wait_and_post_roundtrip() {
        let id = create_semaphore(1).expect("create");
        let sem = get_semaphore(id).expect("lookup");
        assert_eq!(sem.count(), 1);
        assert!(sem.try_wait().is_ok());
        assert!(matches!(sem.try_wait(), Err(SemaphoreError::WouldBlock)));
        sem.post().expect("post");
        assert_eq!(sem.count(), 1);
        assert!(destroy_semaphore(id).is_ok());
        assert!(matches!(sem.post(), Err(SemaphoreError::Destroyed)));
    }

    #[test]
    fn rejects_out_of_range_initial_value() {
        assert!(matches!(
            create_semaphore(i32::MAX as u32 + 1),
            Err(SemaphoreError::InvalidValue)
        ));
        let id = create_semaphore(i32::MAX as u32).expect("max create");
        let sem = get_semaphore(id).expect("lookup");
        assert!(matches!(sem.post(), Err(SemaphoreError::InvalidValue)));
        let _ = destroy_semaphore(id);
    }
}
