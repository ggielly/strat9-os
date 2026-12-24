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

//! Reader/writer lock with configurable guard behaviour.
//!
//! Modelled on [`SpinLock`](super::SpinLock): the same [`Guardian`] hook
//! (`enter()` before any waiting, `exit()` on release) wraps the atomic
//! protocol so IRQs / preemption are handled exactly like the existing
//! spin-style primitives.
//!
//! # Protocol
//!
//! ```text
//! writer         : AtomicBool   -> true while a writer holds the lock
//! writer_pending : AtomicBool   -> true while a writer is waiting to acquire
//! readers        : AtomicUsize  -> number of active readers
//! ```
//!
//! A writer first raises `writer_pending` (Release) so that new readers back
//! off, then waits until `readers == 0`, then CASes `writer` from false to true
//! (re-draining readers if one slipped in during the handshake). Once it owns
//! the write guard it clears `writer_pending`. On release it clears `owner_cpu`
//! and stores `writer = false` with `Release`.
//!
//! A reader waits while `writer` is set, or while `writer_pending` is set and
//! it has spins left in its `WRITER_PENDING_READ_SPINS` budget. It then
//! `fetch_add(1, Acquire)` on `readers` and re-checks `writer`; if a writer won
//! in between, the reader backs out (`fetch_sub(1, Release)`) and retries;
//! otherwise it holds a shared guard. Once the budget is spent only `writer`
//! blocks a reader, never `writer_pending` alone, so a reader that already
//! holds a read guard can always re-enter `read()` and make the pending writer
//! progress instead of self-deadlocking.
//!
//! # Fairness
//!
//! Writers take strict preference: as soon as a writer is waiting it sets
//! `writer_pending`, and readers refuse to start (and back out of an in-flight
//! acquisition) while that flag or `writer` is set. To avoid the reentrant-read
//! deadlock, the preference is *bounded*: a reader spins for at most
//! `WRITER_PENDING_READ_SPINS` iterations on `writer_pending`, after which it is
//! allowed through as long as no writer actually holds the lock (the `writer`
//! re-check still guarantees mutual exclusion). This admits an already-holding
//! reader that re-enters `read()` without deadlocking. The trade-off is that a
//! pathological stream of budget-exhausted reentrant readers can delay a pending
//! writer; normal (non-reentrant) readers keep waiting on `writer_pending` until
//! their budget is spent. There is still no queue or ticket machinery, so
//! ordering between multiple writers is not FIFO; this keeps the implementation
//! dependency-free. `try_*` variants never block and never leak the guardian
//! state; `try_write` does not raise `writer_pending` (it does not wait),
//! preserving non-blocking semantics.

use super::{
    guardian::{Guardian, GuardianState, IrqDisabled},
    IrqDisabledToken,
};
use core::{
    cell::UnsafeCell,
    marker::PhantomData,
    mem::ManuallyDrop,
    ops::{Deref, DerefMut},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

// =========================== RwLock ==========================================

/// Number of `writer_pending` observations a reader tolerates before it stops
/// yielding to a waiting writer. Bounds the writer preference so a reader that
/// already holds a read guard can re-enter `read()` without deadlocking.
const WRITER_PENDING_READ_SPINS: usize = 1 << 10;

/// A reader/writer lock parameterised by a [`Guardian`].
///
/// The default guardian is [`IrqDisabled`], matching
/// [`SpinLock`](super::SpinLock). Supports `T: ?Sized`; the `data` field is
/// last so the struct can hold dynamically sized types.
pub struct RwLock<T: ?Sized, G: Guardian = IrqDisabled> {
    /// True while a writer holds the lock.
    writer: AtomicBool,
    /// Number of writers waiting to acquire (writer preference).
    pending_writers: AtomicUsize,
    /// Number of active readers.
    readers: AtomicUsize,
    /// CPU index of the current writer (`usize::MAX` when unlocked).
    /// Used for deadlock diagnostics only.
    owner_cpu: AtomicUsize,
    _guardian: PhantomData<G>,
    /// Must be the last field: when `T: ?Sized`, this is a DST and Rust
    /// requires the dynamically sized field to be last in the struct.
    data: UnsafeCell<T>,
}

// SAFETY: Readers hand out `&T`, so `T: Sync` is required; the writer path
// additionally requires `T: Send` because the guard can move `T` across
// threads (`DerefMut`). The atomic protocol above guarantees that no reader and
// no other writer can observe the data while a write guard is alive.
unsafe impl<T: ?Sized + Send + Sync, G: Guardian> Sync for RwLock<T, G> {}
// SAFETY: Sending the lock itself only transfers the right to acquire it; the
// same protocol prevents aliasing, and the lock owns its `T` (needs `T: Send`).
unsafe impl<T: ?Sized + Send, G: Guardian> Send for RwLock<T, G> {}

impl<T, G: Guardian> RwLock<T, G> {
    /// Create a new, unlocked reader/writer lock.
    pub const fn new(data: T) -> Self {
        RwLock {
            writer: AtomicBool::new(false),
            pending_writers: AtomicUsize::new(0),
            readers: AtomicUsize::new(0),
            owner_cpu: AtomicUsize::new(usize::MAX),
            _guardian: PhantomData,
            data: UnsafeCell::new(data),
        }
    }
}

impl<T: ?Sized, G: Guardian> RwLock<T, G> {
    /// Acquire a shared read guard, spinning until a writer is not present.
    ///
    /// The guardian's `enter()` hook runs **before** the spin loop so the CPU
    /// is already in the protected mode while waiting.
    ///
    /// A pending writer is honoured only for a bounded number of spins so that
    /// a reader which already holds a read guard can re-enter `read()` and let
    /// the writer make progress instead of deadlocking.
    pub fn read(&self) -> RwLockReadGuard<'_, T, G> {
        let state = G::enter();
        let mut spins = 0usize;
        loop {
            while self.writer.load(Ordering::SeqCst)
                || (self.pending_writers.load(Ordering::SeqCst) != 0
                    && spins < WRITER_PENDING_READ_SPINS)
            {
                spins = spins.saturating_add(1);
                core::hint::spin_loop();
            }
            self.readers.fetch_add(1, Ordering::SeqCst);
            // Only the writer flag is decisive here: once the pending budget is
            // spent we must be able to join an existing reader set, otherwise a
            // reentrant reader would wait forever on a writer that is itself
            // waiting for that reader.
            if !self.writer.load(Ordering::SeqCst) {
                break;
            }
            self.readers.fetch_sub(1, Ordering::Release);
        }
        RwLockReadGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        }
    }

    /// Try to acquire a shared read guard without spinning.
    ///
    /// Returns `None` (and releases the guardian) if a writer holds the lock.
    pub fn try_read(&self) -> Option<RwLockReadGuard<'_, T, G>> {
        let state = G::enter();
        if self.writer.load(Ordering::SeqCst) || self.pending_writers.load(Ordering::SeqCst) != 0 {
            G::exit(state);
            return None;
        }
        self.readers.fetch_add(1, Ordering::SeqCst);
        if self.writer.load(Ordering::SeqCst) || self.pending_writers.load(Ordering::SeqCst) != 0 {
            self.readers.fetch_sub(1, Ordering::SeqCst);
            G::exit(state);
            return None;
        }
        Some(RwLockReadGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        })
    }

    /// Acquire an exclusive write guard, spinning until no reader or writer
    /// remains.
    pub fn write(&self) -> RwLockWriteGuard<'_, T, G> {
        let state = G::enter();
        // Announce the pending writer so new readers back off (bounded by their
        // `WRITER_PENDING_READ_SPINS` budget). Must be set before draining so a
        // reader cannot keep slipping in unnoticed.
        self.pending_writers.fetch_add(1, Ordering::SeqCst);
        loop {
            // Drain readers *before* claiming `writer`: the `writer` flag must
            // never be set while a reader still holds a guard, otherwise a
            // reader re-entering `read()` on the same lock would wait on a
            // writer that is itself waiting for it to leave (self-deadlock).
            while self.readers.load(Ordering::SeqCst) != 0 {
                core::hint::spin_loop();
            }
            if self
                .writer
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::Relaxed)
                .is_ok()
            {
                // A reader may have incremented between the drain and the CAS;
                // if so, give the flag back and drain again.
                if self.readers.load(Ordering::SeqCst) == 0 {
                    break;
                }
                self.writer.store(false, Ordering::Release);
            }
            core::hint::spin_loop();
        }
        // We now own the write guard; stop advertising our own pending state.
        // Other waiting writers keep their count so readers cannot bypass
        // them once this writer releases.
        self.pending_writers.fetch_sub(1, Ordering::SeqCst);
        let this_cpu = crate::arch::percpu::current_cpu_index();
        self.owner_cpu.store(this_cpu, Ordering::Relaxed);
        RwLockWriteGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        }
    }

    /// Try to acquire an exclusive write guard without spinning.
    ///
    /// Returns `None` (and releases the guardian) if the lock is contended.
    pub fn try_write(&self) -> Option<RwLockWriteGuard<'_, T, G>> {
        let state = G::enter();
        if self
            .writer
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            G::exit(state);
            return None;
        }
        if self.readers.load(Ordering::SeqCst) != 0 {
            self.writer.store(false, Ordering::SeqCst);
            G::exit(state);
            return None;
        }
        let this_cpu = crate::arch::percpu::current_cpu_index();
        self.owner_cpu.store(this_cpu, Ordering::Relaxed);
        Some(RwLockWriteGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        })
    }

    /// Returns the writer CPU index (`usize::MAX` if unlocked).
    pub fn owner_cpu(&self) -> usize {
        self.owner_cpu.load(Ordering::Relaxed)
    }

    /// Returns `true` if a writer is currently waiting to acquire the lock.
    ///
    /// Racy: the value can change immediately after it is read. Intended for
    /// diagnostics and tests only, never for control flow.
    pub fn is_write_pending(&self) -> bool {
        self.pending_writers.load(Ordering::Relaxed) != 0
    }

    /// Returns the number of active readers.
    ///
    /// Racy: the value can change immediately after it is read. Intended for
    /// diagnostics and tests only, never for control flow.
    pub fn reader_count(&self) -> usize {
        self.readers.load(Ordering::Relaxed)
    }

    /// Returns a mutable reference to the underlying data.
    ///
    /// By holding `&mut self`, the compiler guarantees exclusive access; no
    /// other guard can exist, so the inner data is accessed without locking.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

impl<T: ?Sized, G: Guardian> core::fmt::Debug for RwLock<T, G> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Deliberately does not require `T: Debug`: this only exists so that
        // owners deriving `Debug` (e.g. display `Handle`) keep compiling.
        f.debug_struct("RwLock").finish_non_exhaustive()
    }
}

// =========================== Read guard ======================================

/// RAII shared guard; carries the guardian state and releases the read count
/// on drop.
pub struct RwLockReadGuard<'a, T: ?Sized, G: Guardian = IrqDisabled> {
    lock: &'a RwLock<T, G>,
    /// Wrapped in ManuallyDrop so `Drop::drop` can move it into `G::exit()`
    /// without a compiler-generated second drop.
    state: ManuallyDrop<GuardianState<G::Token>>,
}

impl<'a, T: ?Sized> RwLockReadGuard<'a, T, IrqDisabled> {
    /// Return the typed proof that IRQs are disabled.
    #[inline]
    pub fn token(&self) -> &IrqDisabledToken {
        &self.state.token
    }
}

impl<'a, T: ?Sized, G: Guardian> Deref for RwLockReadGuard<'a, T, G> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: a live read guard means `readers > 0` and `writer == false`,
        // so no writer can hold a `&mut` and we only hand out a shared `&`.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> Drop for RwLockReadGuard<'a, T, G> {
    fn drop(&mut self) {
        self.lock.readers.fetch_sub(1, Ordering::Release);
        // SAFETY: `state` is initialised exactly once and never dropped
        // elsewhere (ManuallyDrop suppresses the automatic drop).
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        G::exit(state);
    }
}

// =========================== Write guard =====================================

/// RAII exclusive guard; carries the guardian state and releases the lock on
/// drop.
pub struct RwLockWriteGuard<'a, T: ?Sized, G: Guardian = IrqDisabled> {
    lock: &'a RwLock<T, G>,
    /// See [`RwLockReadGuard::state`].
    state: ManuallyDrop<GuardianState<G::Token>>,
}

impl<'a, T: ?Sized> RwLockWriteGuard<'a, T, IrqDisabled> {
    /// Return the typed proof that IRQs are disabled.
    #[inline]
    pub fn token(&self) -> &IrqDisabledToken {
        &self.state.token
    }
}

impl<'a, T: ?Sized, G: Guardian> Deref for RwLockWriteGuard<'a, T, G> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: the write guard owns exclusive access (`writer == true`,
        // `readers == 0`), so no other reference to the data exists.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> DerefMut for RwLockWriteGuard<'a, T, G> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above; the exclusive guard is the sole owner, so a
        // mutable reference is sound.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> Drop for RwLockWriteGuard<'a, T, G> {
    fn drop(&mut self) {
        self.lock.owner_cpu.store(usize::MAX, Ordering::Relaxed);
        // Each writer decrements its own pending count when it acquires; a
        // drop must not clear another writer's pending state.
        self.lock.writer.store(false, Ordering::Release);
        // SAFETY: `state` is initialised exactly once and never dropped
        // elsewhere (ManuallyDrop suppresses the automatic drop).
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        G::exit(state);
    }
}

// The guardian's invariant (e.g. preemption depth, IF flag) is per-CPU.
// Sending a guard to another CPU would violate it.
impl<T: ?Sized, G: Guardian> !Send for RwLockReadGuard<'_, T, G> {}
impl<T: ?Sized, G: Guardian> !Send for RwLockWriteGuard<'_, T, G> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_drop_preserves_another_pending_writer() {
        let lock: RwLock<u32> = RwLock::new(0u32);
        let guard = lock.write();
        assert_eq!(lock.pending_writers.load(Ordering::SeqCst), 0);
        // A second writer advertises its intent while this guard is held.
        lock.pending_writers.fetch_add(1, Ordering::SeqCst);
        assert!(lock.is_write_pending());
        assert!(lock.try_read().is_none());
        drop(guard);
        assert!(lock.is_write_pending());
        assert!(lock.try_read().is_none());
        // The other writer is still pending; only it clears its own entry.
        lock.pending_writers.fetch_sub(1, Ordering::SeqCst);
        assert!(!lock.is_write_pending());
        assert!(lock.try_read().is_some());
    }

    #[test]
    fn try_read_fails_while_writer_pending() {
        let lock: RwLock<u32> = RwLock::new(5u32);
        lock.pending_writers.fetch_add(1, Ordering::SeqCst);
        assert!(lock.try_read().is_none());
        assert!(lock.try_write().is_some(), "try_write bypasses pending writers");
        lock.pending_writers.fetch_sub(1, Ordering::SeqCst);
        assert!(lock.try_read().is_some());
    }
}
