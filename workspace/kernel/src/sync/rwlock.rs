//! Reader-writer spinlock with configurable guard behaviour.
//!
//! # Choosing a guardian
//!
//! ```text
//! RwLock<T>                  =>  RwLock<T, IrqDisabled>   (default)
//! RwLock<T, IrqDisabled>     =>  saves RFLAGS + clears IF
//! RwLock<T, PreemptDisabled> =>  disables preemption only, IRQs untouched
//! ```
//!
//! The guardian is entered **before** any waiting happens and exited exactly
//! once when the guard is dropped, mirroring [`SpinLock`](super::SpinLock).
//!
//! # Fairness: writer-preferring
//!
//! A writer publishes its intent by setting the `WRITER_BIT` *before* it
//! waits for the current readers to drain. New readers observe that bit and
//! park, so a continuous stream of readers can never starve a waiting writer.
//!
//! The trade-off is the mirror image: back-to-back writers can delay new
//! readers, and competing writers can lose the post-release race to fresh
//! readers. A phase-fair lock (two counters, a phase value and a reader
//! in/out count) would bound both sides, but needs several atomics and a more
//! intricate fast path. Silo-manager traffic is dominated by short reader
//! lookups and rarer structural writes, so bounding writer latency is the
//! property that matters; writer preference delivers it with one atomic
//! word and no allocation.
//!
//! # Non-reentrancy
//!
//! Like any writer-preferring reader-writer lock, this lock is **not**
//! reentrant: a reader that calls `read()` again while a writer is already
//! waiting blocks on itself and deadlocks. Do not recursively acquire the
//! same lock.
//!
//! # Memory ordering
//!
//! The state word packs the reader count in the low bits and a writer
//! pending/active flag in the top bit:
//!
//! * Successful `read`/`write` acquisitions use `Acquire`: they pair with the
//!   previous holder's `Release` operation, making its critical-section
//!   writes visible.
//! * Unlock uses `Release`: it publishes every write performed under the
//!   lock before the next acquirer can observe the freed state.
//! * The writer's drain loop loads with `Acquire` so each reader's
//!   `fetch_sub(Release)` is synchronised-with before the writer touches the
//!   protected data.
//! * Plain loads feeding a CAS use `Relaxed`: they only compute the expected
//!   value; the ordering is carried by the CAS itself, and on failure nothing
//!   has been acquired yet.

use super::guardian::{Guardian, GuardianState, IrqDisabled};
use core::{
    cell::UnsafeCell,
    marker::PhantomData,
    mem::ManuallyDrop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Top bit: a writer is active or waiting for exclusive access.
const WRITER_BIT: usize = 1 << (usize::BITS - 1);
/// Low bits: number of active readers.
const READER_MASK: usize = WRITER_BIT - 1;

// =========================== RwLock ==========================================

/// A reader-writer spinlock parameterised by a [`Guardian`].
///
/// The default guardian is [`IrqDisabled`]. Any number of readers may hold
/// the lock simultaneously; a writer is exclusive. See the module docs for the
/// fairness policy.
///
/// Supports `T: ?Sized`; the data field is last so the struct may hold a
/// dynamically sized type.
pub struct RwLock<T: ?Sized, G: Guardian = IrqDisabled> {
    /// Reader count in the low bits, [`WRITER_BIT`] when a writer is active
    /// or waiting.
    state: AtomicUsize,
    _guardian: PhantomData<G>,
    /// Must be the last field (DST support, as in [`SpinLock`](super::SpinLock)).
    data: UnsafeCell<T>,
}

// SAFETY: the lock guarantees either one writer (exclusive) or N readers
// (shared) before granting access to `T`; `T: Send` is required because a
// writer may mutate it from another CPU, and `T: Sync` because readers on
// several CPUs can share `&T` at the same time.
unsafe impl<T: ?Sized + Send + Sync, G: Guardian> Sync for RwLock<T, G> {}
unsafe impl<T: ?Sized + Send, G: Guardian> Send for RwLock<T, G> {}

impl<T, G: Guardian> RwLock<T, G> {
    /// Create a new, unlocked reader-writer lock.
    pub const fn new(data: T) -> Self {
        RwLock {
            state: AtomicUsize::new(0),
            _guardian: PhantomData,
            data: UnsafeCell::new(data),
        }
    }
}

impl<T: ?Sized, G: Guardian> RwLock<T, G> {
    /// Try once to take a reader slot.
    ///
    /// Fails while a writer holds the lock **or is waiting**: respecting a
    /// pending writer is what makes the lock writer-preferring.
    #[inline]
    fn try_acquire_read(&self) -> bool {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            if state & WRITER_BIT != 0 {
                return false;
            }
            // Reader count lives in the bits below WRITER_BIT. Refuse to
            // carry into the writer bit even in release builds.
            if state & READER_MASK == READER_MASK {
                return false;
            }
            match self.state.compare_exchange_weak(
                state,
                state + 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                // Another reader changed the count; retry with the new value.
                Err(actual) => state = actual,
            }
        }
    }

    #[inline]
    fn acquire_read(&self) {
        while !self.try_acquire_read() {
            core::hint::spin_loop();
        }
    }

    /// Take the writer slot, then wait for the readers to drain.
    ///
    /// The writer bit is set *before* draining, so newcomers (readers and
    /// other writers) queue behind us.
    #[inline]
    fn acquire_write(&self) {
        loop {
            let state = self.state.load(Ordering::Relaxed);
            if state & WRITER_BIT == 0
                && self
                    .state
                    .compare_exchange_weak(
                        state,
                        state | WRITER_BIT,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // We own the writer bit: nobody can add readers any more.
                // Acquire pairs with each reader's Release decrement.
                while self.state.load(Ordering::Acquire) != WRITER_BIT {
                    core::hint::spin_loop();
                }
                return;
            }
            core::hint::spin_loop();
        }
    }

    #[inline]
    fn try_acquire_write(&self) -> bool {
        // Only succeeds when fully idle: no reader and no pending writer.
        self.state
            .compare_exchange(0, WRITER_BIT, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Acquire the lock for reading.
    ///
    /// The guardian is entered before waiting; IRQs (with the default
    /// guardian) stay disabled until the returned guard is dropped.
    pub fn read(&self) -> RwLockReadGuard<'_, T, G> {
        let state = G::enter();
        self.acquire_read();
        RwLockReadGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        }
    }

    /// Acquire the lock for writing.
    pub fn write(&self) -> RwLockWriteGuard<'_, T, G> {
        let state = G::enter();
        self.acquire_write();
        RwLockWriteGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        }
    }

    /// Try to acquire the lock for reading without spinning.
    ///
    /// Returns `None` if a writer holds the lock or is waiting.
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T, G>> {
        let state = G::enter();
        if self.try_acquire_read() {
            Some(RwLockReadGuard {
                lock: self,
                state: ManuallyDrop::new(state),
            })
        } else {
            G::exit(state);
            None
        }
    }

    /// Try to acquire the lock for writing without spinning.
    ///
    /// Returns `None` if any reader or writer holds the lock, or a writer is
    /// waiting.
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T, G>> {
        let state = G::enter();
        if self.try_acquire_write() {
            Some(RwLockWriteGuard {
                lock: self,
                state: ManuallyDrop::new(state),
            })
        } else {
            G::exit(state);
            None
        }
    }

    /// Returns a mutable reference to the underlying data.
    ///
    /// `&mut self` guarantees exclusive access, so no lock is needed.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

// =========================== Guards ==========================================

/// RAII guard holding a reader slot.
pub struct RwLockReadGuard<'a, T: ?Sized, G: Guardian = IrqDisabled> {
    lock: &'a RwLock<T, G>,
    /// ManuallyDrop so `Drop` can move the state into `G::exit()` without a
    /// compiler-generated second drop.
    state: ManuallyDrop<GuardianState<G::Token>>,
}

impl<'a, T: ?Sized, G: Guardian> Deref for RwLockReadGuard<'a, T, G> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: we hold a reader slot; no writer can be active.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> Drop for RwLockReadGuard<'a, T, G> {
    fn drop(&mut self) {
        // Release the lock first, then restore the guardian state, exactly
        // like SpinLockGuard (no IRQ window while still holding the lock).
        self.lock.state.fetch_sub(1, Ordering::Release);
        // SAFETY: `state` is initialised and taken exactly once: Drop runs
        // once and ManuallyDrop suppresses the automatic field drop.
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        G::exit(state);
    }
}

/// RAII guard holding the writer slot.
pub struct RwLockWriteGuard<'a, T: ?Sized, G: Guardian = IrqDisabled> {
    lock: &'a RwLock<T, G>,
    state: ManuallyDrop<GuardianState<G::Token>>,
}

impl<'a, T: ?Sized, G: Guardian> Deref for RwLockWriteGuard<'a, T, G> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: we are the only writer and no reader holds a slot.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> DerefMut for RwLockWriteGuard<'a, T, G> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: we are the only writer and no reader holds a slot.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> Drop for RwLockWriteGuard<'a, T, G> {
    fn drop(&mut self) {
        // Clear the writer bit and publish the critical-section writes.
        self.lock.state.store(0, Ordering::Release);
        // SAFETY: see RwLockReadGuard::drop.
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        G::exit(state);
    }
}

// The guardian's invariant (IF flag, preemption depth) is per-CPU: moving a
// guard to another CPU would restore the state on the wrong CPU.
impl<T: ?Sized, G: Guardian> !Send for RwLockReadGuard<'_, T, G> {}
impl<T: ?Sized, G: Guardian> !Send for RwLockWriteGuard<'_, T, G> {}

// =========================== Host unit tests ================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_write_exclusion() {
        let lock: RwLock<u32> = RwLock::new(0u32);
        {
            let mut w = lock.write();
            *w = 1;
            assert!(lock.try_read().is_none(), "reader under writer");
            assert!(lock.try_write().is_none(), "second writer");
        }
        {
            // Several readers may coexist; no writer can join them.
            let r1 = lock.read();
            let r2 = lock.read();
            assert_eq!(*r1, 1);
            assert_eq!(*r2, 1);
            assert!(lock.try_write().is_none(), "writer among readers");
        }
        assert!(lock.try_write().is_some(), "lock not released");
    }

    #[test]
    fn waiting_writer_blocks_new_readers() {
        let lock: RwLock<()> = RwLock::new(());
        let reader = lock.read();
        // Simulate a writer that published its intent and is draining
        // readers: the writer bit is set while one reader is still active.
        assert_eq!(
            lock.state.fetch_or(WRITER_BIT, Ordering::AcqRel) & WRITER_BIT,
            0
        );
        assert!(
            lock.try_read().is_none(),
            "reader bypassed a waiting writer"
        );
        assert!(lock.try_write().is_none(), "writer stole the writer slot");
        drop(reader);
        // Readers drained; the simulated writer now owns the lock.
        assert_eq!(lock.state.load(Ordering::Acquire), WRITER_BIT);
        lock.state.store(0, Ordering::Release);
        assert!(lock.try_write().is_some(), "lock not released");
    }
}
