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

//! Per-process IPC resource quotas.
//!
//! Prevents a single process from exhausting system-wide IPC resources
//! (channels, queue slots, buffered bytes) via unbounded creation.

use crate::sync::SpinLock;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Maximum number of channels a single process may hold simultaneously.
pub const MAX_CHANNELS_PER_PROCESS: u32 = 256;

/// Maximum total queue slots (capacity sum) across all channels owned by a
/// single process.
pub const MAX_QUEUE_SLOTS_PER_PROCESS: u64 = 65_536;

/// Maximum total buffered bytes across all channels owned by a single process.
///
/// Each `IpcMessage` is `IPC_MESSAGE_SIZE` (1024) bytes, so this effectively
/// caps the total number of queued messages.
pub const MAX_BUFFERED_BYTES_PER_PROCESS: u64 = MAX_QUEUE_SLOTS_PER_PROCESS * 256;

/// Per-process IPC resource counters.
///
/// The counters are atomics so that lock-free readers can inspect them, but
/// every update goes through the internal quota lock: a reservation checks
/// and commits all three counters as one transaction, so two threads of the
/// same process can no longer lose each other's updates (which used to bypass
/// the limits and then make the matching releases wrap the counters).
pub struct IpcQuota {
    /// Number of live channel capabilities (handles) held by this process.
    pub channels: AtomicU32,
    /// Sum of `capacity` across all channels created by this process.
    pub queue_slots: AtomicU64,
    /// `queue_slots * size_of::<IpcMessage>()` : total bytes that could be
    /// buffered across all channels.
    pub buffered_bytes: AtomicU64,
    /// Serialises `try_reserve`, `release` and `snapshot`.
    lock: SpinLock<()>,
}

impl core::fmt::Debug for IpcQuota {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Read the counters without the lock: `Debug` may run from a panic
        // path that already holds it, and a best-effort view is enough here.
        f.debug_struct("IpcQuota")
            .field("channels", &self.channels.load(Ordering::Relaxed))
            .field("queue_slots", &self.queue_slots.load(Ordering::Relaxed))
            .field("buffered_bytes", &self.buffered_bytes.load(Ordering::Relaxed))
            .finish()
    }
}

impl IpcQuota {
    /// Creates a new, empty quota (all counters zero).
    pub const fn new() -> Self {
        IpcQuota {
            channels: AtomicU32::new(0),
            queue_slots: AtomicU64::new(0),
            buffered_bytes: AtomicU64::new(0),
            lock: SpinLock::new(()),
        }
    }

    /// Try to reserve resources for a new channel.
    ///
    /// Returns `Ok(())` if the reservation fits within the process quota,
    /// `Err(QuotaExceeded)` otherwise.  On failure **nothing** is modified.
    pub fn try_reserve(&self, capacity: usize) -> Result<(), QuotaExceeded> {
        let _guard = self.lock.lock();
        let new_channels = self
            .channels
            .load(Ordering::Relaxed)
            .checked_add(1)
            .ok_or(QuotaExceeded)?;
        if new_channels > MAX_CHANNELS_PER_PROCESS {
            return Err(QuotaExceeded);
        }

        let slots = capacity as u64;
        let new_slots = self
            .queue_slots
            .load(Ordering::Relaxed)
            .checked_add(slots)
            .ok_or(QuotaExceeded)?;
        if new_slots > MAX_QUEUE_SLOTS_PER_PROCESS {
            return Err(QuotaExceeded);
        }

        let bytes = slots * core::mem::size_of::<crate::ipc::message::IpcMessage>() as u64;
        let new_bytes = self
            .buffered_bytes
            .load(Ordering::Relaxed)
            .checked_add(bytes)
            .ok_or(QuotaExceeded)?;
        if new_bytes > MAX_BUFFERED_BYTES_PER_PROCESS {
            return Err(QuotaExceeded);
        }

        // All checks passed : commit the reservation while still holding the
        // lock, so no concurrent reservation can interleave with it.
        self.channels.store(new_channels, Ordering::Release);
        self.queue_slots.store(new_slots, Ordering::Release);
        self.buffered_bytes.store(new_bytes, Ordering::Release);
        Ok(())
    }

    /// Release resources previously reserved by [`try_reserve`].
    ///
    /// Must be called exactly once for every successful `try_reserve`.
    /// A release that would take a counter below zero is a caller bug: it is
    /// caught by `debug_assert!` and saturates instead of wrapping the
    /// counter, which would permanently disable the process quota.
    pub fn release(&self, capacity: usize) {
        let _guard = self.lock.lock();

        let channels = self.channels.load(Ordering::Relaxed);
        debug_assert!(channels > 0, "IPC quota released more channels than reserved");
        self.channels
            .store(channels.saturating_sub(1), Ordering::Release);

        let slots = capacity as u64;
        let queued = self.queue_slots.load(Ordering::Relaxed);
        debug_assert!(
            queued >= slots,
            "IPC quota released more queue slots than reserved"
        );
        self.queue_slots
            .store(queued.saturating_sub(slots), Ordering::Release);

        let bytes = slots * core::mem::size_of::<crate::ipc::message::IpcMessage>() as u64;
        let buffered = self.buffered_bytes.load(Ordering::Relaxed);
        debug_assert!(
            buffered >= bytes,
            "IPC quota released more buffered bytes than reserved"
        );
        self.buffered_bytes
            .store(buffered.saturating_sub(bytes), Ordering::Release);
    }

    /// Returns a snapshot of the current counters.
    pub fn snapshot(&self) -> QuotaSnapshot {
        let _guard = self.lock.lock();
        QuotaSnapshot {
            channels: self.channels.load(Ordering::Relaxed),
            queue_slots: self.queue_slots.load(Ordering::Relaxed),
            buffered_bytes: self.buffered_bytes.load(Ordering::Relaxed),
        }
    }
}

impl Default for IpcQuota {
    fn default() -> Self {
        Self::new()
    }
}

/// Error returned when a quota reservation would exceed the limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaExceeded;

/// Read-only snapshot of [`IpcQuota`] counters.
#[derive(Debug, Clone, Copy)]
pub struct QuotaSnapshot {
    pub channels: u32,
    pub queue_slots: u64,
    pub buffered_bytes: u64,
}
