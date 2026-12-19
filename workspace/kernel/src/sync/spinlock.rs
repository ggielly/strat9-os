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

//! Generic spinlock with configurable guard behaviour.
//!
//! # Choosing a guardian
//!
//! ```text
//! SpinLock<T>                  =>  SpinLock<T, IrqDisabled>   (default)
//! SpinLock<T, IrqDisabled>     =>  saves RFLAGS + clears IF (equiv. spin_lock_irqsave)
//! SpinLock<T, PreemptDisabled> =>  disables preemption only, IRQs untouched
//! ```
//!
//! **Use `IrqDisabled` (the default) for**:
//! - Data shared across CPUs (heap, VFS, IPC queues, network rings, …)
//! - Any data touched from interrupt handlers
//!
//! **Use `PreemptDisabled` for**:
//! - Per-CPU data never accessed from interrupt handlers
//!   (scheduler run-queues, per-CPU frame caches, statistics counters …)
//!
//! All call sites that use `SpinLock<T>` without a type argument continue to
//! compile unchanged : `IrqDisabled` is the default guardian.
//!
//! # Debug helpers
//!
//! `debug_set_watch_lock_addr` / `debug_clear_watch_lock_addr` emit a serial
//! trace on every `drop` of a specific lock instance : useful when hunting
//! deadlocks.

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

static DEBUG_WATCH_LOCK_ADDR: AtomicUsize = AtomicUsize::new(usize::MAX);

/// Cache-line padded wrapper.
///
/// Keeps the contended lock word on its own cache line so that spin-waiters
/// polling it do not keep invalidating the line holding the guarded data
/// (and vice versa), which otherwise turns every acquisition into a
/// cross-CPU cache-line ping-pong.
#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

// =========================== SpinLock ========================================

/// A spinlock parameterised by a [`Guardian`].
///
/// The default guardian is [`IrqDisabled`], preserving existing call-site
/// semantics with no source changes required.
///
/// Supports `T: ?Sized` for `SpinLock<dyn Trait>` and other DST types.
/// The `data` field is last so that the struct can hold dynamically sized types.
#[repr(C)]
pub struct SpinLock<T: ?Sized, G: Guardian = IrqDisabled> {
    locked: CachePadded<AtomicBool>,
    /// CPU index of the current lock holder (`usize::MAX` when unlocked).
    /// Used for deadlock diagnostics only.
    owner_cpu: AtomicUsize,
    _guardian: PhantomData<G>,
    /// Must be the last field: when `T: ?Sized`, this is a DST and Rust
    /// requires the dynamically sized field to be last in the struct.
    data: UnsafeCell<T>,
}

// SAFETY: The guardian ensures mutual exclusion; T must itself be Send.
unsafe impl<T: ?Sized + Send, G: Guardian> Sync for SpinLock<T, G> {}
unsafe impl<T: ?Sized + Send, G: Guardian> Send for SpinLock<T, G> {}

impl<T, G: Guardian> SpinLock<T, G> {
    /// Create a new, unlocked spinlock.
    ///
    /// `T` must be `Sized` here because we construct a new value.
    pub const fn new(data: T) -> Self {
        SpinLock {
            locked: CachePadded(AtomicBool::new(false)),
            owner_cpu: AtomicUsize::new(usize::MAX),
            _guardian: PhantomData,
            data: UnsafeCell::new(data),
        }
    }
}

impl<T: ?Sized, G: Guardian> SpinLock<T, G> {
    /// Acquire the lock, spinning until available.
    ///
    /// The guardian's `enter()` hook runs **before** the spin loop so that the
    /// CPU is already in the protected mode while we wait. This closes the
    /// window where an IRQ or preempt-switch could occur between protect and
    /// acquire.
    pub fn lock(&self) -> SpinLockGuard<'_, T, G> {
        let state = G::enter();
        let mut spins: usize = 0;
        let this_cpu = crate::arch::percpu::current_cpu_index();

        while self
            .locked
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spins = spins.saturating_add(1);
            if spins == 5_000_000 {
                let owner = self.owner_cpu.load(Ordering::Relaxed);
                crate::serial_println!(
                    "[trace][spin] long-wait lock={:#x} cpu={} owner_cpu={}",
                    self as *const _ as *const () as usize,
                    this_cpu,
                    owner,
                );
                spins = 0;
            }
            // A CPU spinning here with IRQs disabled cannot run its TLB
            // shootdown IPI handler; service the local mailbox so an initiator
            // waiting on us does not time out (see tlb::service_pending_local).
            // Sampled: the mailbox check costs two atomic loads and the lock
            // is usually released within a few hundred spins.
            if spins & 63 == 0 {
                crate::arch::service_pending_tlb_local();
            }
            core::hint::spin_loop();
        }
        self.owner_cpu.store(this_cpu, Ordering::Relaxed);
        // Race/corruption diagnostic: E9 trace when watched locks are acquired.
        emit_trace_e9(self as *const _ as *const () as usize, 0);

        SpinLockGuard {
            lock: self,
            state: ManuallyDrop::new(state),
        }
    }

    /// Try to acquire the lock without spinning.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T, G>> {
        let state = G::enter();
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let this_cpu = crate::arch::percpu::current_cpu_index();
            self.owner_cpu.store(this_cpu, Ordering::Relaxed);
            emit_trace_e9(self as *const _ as *const () as usize, 0);
            Some(SpinLockGuard {
                lock: self,
                state: ManuallyDrop::new(state),
            })
        } else {
            G::exit(state);
            None
        }
    }

    /// Returns the owner CPU index (`usize::MAX` if unlocked).
    pub fn owner_cpu(&self) -> usize {
        self.owner_cpu.load(Ordering::Relaxed)
    }

    /// Returns a mutable reference to the underlying data.
    ///
    /// By holding `&mut self`, the compiler guarantees exclusive access to the
    /// lock; no other reference exists, so the inner data can be accessed
    /// without acquiring the lock.
    pub fn get_mut(&mut self) -> &mut T {
        self.data.get_mut()
    }
}

// =========================== IrqDisabled-specific extensions

impl<T: ?Sized> SpinLock<T, IrqDisabled> {
    /// Try to acquire without touching RFLAGS.
    ///
    /// Returns `None` if IRQs are currently enabled (no `IrqDisabledToken` can
    /// be produced) or the lock is already held. The caller must ensure that
    /// IRQs remain disabled for the entire lifetime of the returned guard.
    pub fn try_lock_no_irqsave(&self) -> Option<SpinLockGuard<'_, T, IrqDisabled>> {
        let token = match IrqDisabledToken::verify() {
            Some(token) => token,
            None => {
                // Diagnostic only: distinguish "IRQs enabled" from ordinary
                // lock contention at call sites that intentionally treat both
                // as a best-effort `None` return in hot paths.
                // F10: ring-0 port I/O compiled out under kernel_l2_host.
                #[cfg(all(not(kernel_l2_host), target_arch = "x86_64"))]
                unsafe {
                    core::arch::asm!("mov al, 'V'; out 0xe9, al", out("al") _)
                };
                #[cfg(any(kernel_l2_host, target_arch = "riscv64"))]
                let _ = 0u8;
                return None;
            }
        };
        if self
            .locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            let this_cpu = crate::arch::percpu::current_cpu_index();
            self.owner_cpu.store(this_cpu, Ordering::Relaxed);
            emit_trace_e9(self as *const _ as *const () as usize, 0);
            Some(SpinLockGuard {
                lock: self,
                state: ManuallyDrop::new(GuardianState {
                    token,
                    saved_flags: 0,
                    restore_flags: false,
                }),
            })
        } else {
            None
        }
    }
}

// =========================== Debug helpers ====================================

/// Register a lock address to trace on every drop (serial console output).
pub fn debug_set_watch_lock_addr(addr: usize) {
    DEBUG_WATCH_LOCK_ADDR.store(addr, Ordering::Relaxed);
}

/// Clear the watched lock address.
pub fn debug_clear_watch_lock_addr() {
    DEBUG_WATCH_LOCK_ADDR.store(usize::MAX, Ordering::Relaxed);
}

/// Maximum number of locks that can be traced simultaneously via E9 port.
const DEBUG_TRACE_WATCH_SLOTS: usize = 8;

/// Fixed-size array of watched lock addresses for E9 trace.
/// Each slot emits a unique ASCII tag ('A'..'H') on acquire/release.
static DEBUG_TRACE_WATCH_ADDRS: [AtomicUsize; DEBUG_TRACE_WATCH_SLOTS] =
    [const { AtomicUsize::new(usize::MAX) }; DEBUG_TRACE_WATCH_SLOTS];

/// Register a lock address for E9 trace. Returns the slot index (0..7),
/// or `None` if all slots are in use.
pub fn debug_set_trace_lock_addr(addr: usize) -> Option<usize> {
    // Disabled by default: with no registered slot, acquire/release emit nothing.
    if !crate::debug_cfg::E9_TRACE_LOCKS {
        return None;
    }
    for (i, slot) in DEBUG_TRACE_WATCH_ADDRS.iter().enumerate() {
        if slot.load(Ordering::Relaxed) == usize::MAX {
            slot.store(addr, Ordering::Relaxed);
            return Some(i);
        }
    }
    None
}

/// Clear a specific trace slot by index.
#[allow(dead_code)] // Retained lock-trace maintenance helper.
pub fn debug_clear_trace_slot(index: usize) {
    if index < DEBUG_TRACE_WATCH_SLOTS {
        DEBUG_TRACE_WATCH_ADDRS[index].store(usize::MAX, Ordering::Relaxed);
    }
}

/// Legacy alias: register the first available trace slot.
pub fn debug_set_trace_buddy_addr(addr: usize) {
    let _ = debug_set_trace_lock_addr(addr);
}

/// Legacy alias: register the first available trace slot.
pub fn debug_set_trace_slab_addr(addr: usize) {
    let _ = debug_set_trace_lock_addr(addr);
}

/// Emit an E9 byte for each matching trace slot (acquire = uppercase, release = lowercase).
#[inline]
fn emit_trace_e9(lock_addr: usize, tag_offset: u8) {
    if !crate::debug_cfg::E9_TRACE_LOCKS {
        return;
    }
    for (i, slot) in DEBUG_TRACE_WATCH_ADDRS.iter().enumerate() {
        if slot.load(Ordering::Relaxed) == lock_addr {
            let ch = b'A' + tag_offset + (i as u8);
            // L2 host harness (testing-findings.md F10): `out 0xe9` is ring-0
            // port I/O; executing it from userspace faults with SIGSEGV.
            // Compiled out only under the kernel-l2-tests harness cfg;
            // production behavior is unchanged.
            #[cfg(all(not(kernel_l2_host), target_arch = "x86_64"))]
            unsafe {
                core::arch::asm!("out 0xe9, al", in("al") ch)
            };
            #[cfg(any(kernel_l2_host, target_arch = "riscv64"))]
            let _ = ch;
        }
    }
}

// =========================== SpinLockGuard ====================================

/// RAII guard that holds the lock and carries the guardian state.
pub struct SpinLockGuard<'a, T: ?Sized, G: Guardian = IrqDisabled> {
    lock: &'a SpinLock<T, G>,
    /// Wrapped in ManuallyDrop so that `Drop::drop` can move it into
    /// `G::exit()` without triggering a compiler-generated second drop of
    /// the field.
    state: ManuallyDrop<GuardianState<G::Token>>,
}

impl<'a, T: ?Sized> SpinLockGuard<'a, T, IrqDisabled> {
    /// Return the typed proof that IRQs are disabled.
    #[inline]
    pub fn token(&self) -> &IrqDisabledToken {
        &self.state.token
    }

    #[inline]
    pub(crate) fn with_mut_and_token<R>(
        &mut self,
        f: impl FnOnce(&mut T, &IrqDisabledToken) -> R,
    ) -> R {
        let token = &self.state.token;
        // SAFETY: this guard owns the lock, guaranteeing exclusive access.
        let data = unsafe { &mut *self.lock.data.get() };
        f(data, token)
    }
}

impl<'a, T: ?Sized, G: Guardian> Deref for SpinLockGuard<'a, T, G> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: we hold the lock.
        unsafe { &*self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> DerefMut for SpinLockGuard<'a, T, G> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: we hold the lock.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<'a, T: ?Sized, G: Guardian> Drop for SpinLockGuard<'a, T, G> {
    fn drop(&mut self) {
        let lock_addr = self.lock as *const _ as *const () as usize;
        let watched = DEBUG_WATCH_LOCK_ADDR.load(Ordering::Relaxed);
        let trace = watched == lock_addr;

        if trace {
            crate::serial_force_println!(
                "[trace][spin] drop begin lock={:#x} owner_cpu={} saved_flags={:#x}",
                lock_addr,
                self.lock.owner_cpu.load(Ordering::Relaxed),
                self.state.saved_flags,
            );
        }

        self.lock.owner_cpu.store(usize::MAX, Ordering::Relaxed);
        self.lock.locked.store(false, Ordering::Release);

        if trace {
            crate::serial_force_println!("[trace][spin] drop unlocked lock={:#x}", lock_addr);
        }
        // Race/corruption diagnostic: E9 trace when watched locks are released.
        // Use lowercase tags to distinguish release from acquire.
        for (i, slot) in DEBUG_TRACE_WATCH_ADDRS.iter().enumerate() {
            if !crate::debug_cfg::E9_TRACE_LOCKS {
                break;
            }
            if slot.load(Ordering::Relaxed) == lock_addr {
                let ch = b'a' + (i as u8);
                // F10: see acquire-side note above.
                #[cfg(all(not(kernel_l2_host), target_arch = "x86_64"))]
                unsafe {
                    core::arch::asm!("out 0xe9, al", in("al") ch)
                };
                #[cfg(any(kernel_l2_host, target_arch = "riscv64"))]
                let _ = ch;
            }
        }

        // SAFETY: `state` is valid and initialised. We move it out of its
        // ManuallyDrop wrapper so that G::exit() can consume it. The compiler
        // will NOT run a second destructor on the field because ManuallyDrop
        // suppresses automatic drops.
        let state = unsafe { ManuallyDrop::take(&mut self.state) };
        G::exit(state);

        if trace {
            crate::serial_force_println!(
                "[trace][spin] drop guardian-exit done lock={:#x}",
                lock_addr
            );
        }
    }
}

// The guardian's invariant (e.g. preemption depth, IF flag) is per-CPU.
// Sending the guard to another CPU would violate it.
impl<T: ?Sized, G: Guardian> !Send for SpinLockGuard<'_, T, G> {}
