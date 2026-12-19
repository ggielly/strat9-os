//! Blocking mutex built on top of a [`WaitQueue`].
//!
//! Unlike [`crate::sync::SpinLock`], a contended `BlockingMutex` does not
//! busy-spin: the loser is put to sleep by the scheduler and woken when the
//! owner releases the lock.  This makes it safe to hold across operations
//! that wait for an interrupt (e.g. a block device request waiting for its
//! completion IRQ) : a spinning waiter on the same CPU would otherwise
//! prevent the owner from ever running again.
//!
//! Requirements:
//! - `lock()` / `try_lock()` may only be called from task context when
//!   contended (`WaitQueue::wait_until` needs a current task).
//! - `release()` is IRQ-safe and may be called from an interrupt handler
//!   (used by the AHCI async path where the IRQ owns the release).

use core::sync::atomic::{AtomicBool, Ordering};

use super::WaitQueue;

/// A mutex that blocks (sleeps) instead of spinning when contended.
pub struct BlockingMutex {
    locked: AtomicBool,
    waiters: WaitQueue,
}

impl BlockingMutex {
    /// Create a new unlocked mutex.
    pub const fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
            waiters: WaitQueue::new(),
        }
    }

    /// Acquire the lock, sleeping while it is held by another task.
    pub fn lock(&self) -> BlockingMutexGuard<'_> {
        loop {
            if !self.locked.swap(true, Ordering::Acquire) {
                return BlockingMutexGuard { mutex: self };
            }
            // Lost the race (or the lock is held): sleep until released.
            // The condition is evaluated under the waiters lock, so a
            // concurrent release() cannot be lost between the check and
            // the sleep.
            self.waiters.wait_until(|| {
                if !self.locked.load(Ordering::Acquire) {
                    Some(())
                } else {
                    None
                }
            });
        }
    }

    /// Try to acquire the lock without blocking.
    pub fn try_lock(&self) -> Option<BlockingMutexGuard<'_>> {
        if self.locked.swap(true, Ordering::Acquire) {
            None
        } else {
            Some(BlockingMutexGuard { mutex: self })
        }
    }

    /// Raw acquire: returns `true` if the lock was taken.
    ///
    /// For use in paths that cannot hold a guard (e.g. hand-off to an IRQ
    /// handler, which later calls [`release`](Self::release)).
    pub fn try_acquire(&self) -> bool {
        !self.locked.swap(true, Ordering::Acquire)
    }

    /// Release the lock and wake one waiter.
    ///
    /// IRQ-safe: only atomic operations plus `wake_task` are used.
    pub fn release(&self) {
        self.locked.store(false, Ordering::Release);
        self.waiters.wake_one();
    }

    /// Returns whether the lock is currently held.
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }
}

impl Default for BlockingMutex {
    fn default() -> Self {
        Self::new()
    }
}

/// RAII guard returned by [`BlockingMutex::lock`] / [`BlockingMutex::try_lock`].
pub struct BlockingMutexGuard<'a> {
    mutex: &'a BlockingMutex,
}

impl Drop for BlockingMutexGuard<'_> {
    fn drop(&mut self) {
        self.mutex.release();
    }
}
