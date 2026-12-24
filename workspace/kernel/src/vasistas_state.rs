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

//! Display ownership state.
//!
//! The framebuffer has exactly one writer at a time:
//!
//! ```text
//!   Boot        : kernel owns the framebuffer (boot console, logs)
//!   VasistasOwned : a userspace display server owns it (via /dev/vasistas)
//! ```
//!
//! The console scheme consults [`kernel_fb_allowed`] before writing to the
//! framebuffer, so kernel logs do not race the display server once it has
//! taken over. Serial output is never gated.
//!
//! Ownership is exclusive: at most one writable `/dev/vasistas/<id>.<screen>`
//! handle may exist at a time. The display server keeps its handle open for
//! its whole lifetime; a crash closes it and gives the framebuffer back to the
//! kernel, so the next process can take over.
//!
//! Panic output deliberately stays serial-only (see `boot::panic`), so a
//! panicking kernel never steals the framebuffer back from the display
//! server. That invariant is unchanged by this module.

use core::sync::atomic::{AtomicU64, Ordering};

/// Packed ownership state: `0` means the kernel owns the framebuffer; otherwise
/// bit 0 is the ownership flag and bits 32..63 hold the owner PID.
///
/// Keeping the flag and PID in one atomic makes acquire/release a single
/// compare-exchange, so a release can never clear the PID of a new owner that
/// acquired the screen concurrently.
static STATE: AtomicU64 = AtomicU64::new(0);

const OWNED_BIT: u64 = 1;

#[inline]
const fn owned_state(pid: u32) -> u64 {
    ((pid as u64) << 32) | OWNED_BIT
}

/// Try to take exclusive framebuffer ownership for `pid`.
///
/// Called by the display scheme when a writable screen handle is opened.
/// Returns false when a userspace display server already owns the screen; the
/// caller must refuse the open and close no reference. On success the owner's
/// PID is recorded so damage/clear writes can be attributed.
pub fn try_acquire_vasistas(pid: u32) -> bool {
    STATE
        .compare_exchange(0, owned_state(pid), Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

/// Release one userspace display ownership reference.
///
/// Called by the display scheme when a writable screen handle is closed.
/// The last release hands the framebuffer back to the kernel (boot console).
pub fn release_vasistas() {
    let current = STATE.load(Ordering::SeqCst);
    if current != 0 {
        // A failed exchange means a release/acquire changed the state in
        // between; never clear the new owner's state.
        let _ = STATE.compare_exchange(current, 0, Ordering::SeqCst, Ordering::SeqCst);
    }
}

/// PID of the current framebuffer owner, or 0 when the kernel owns it.
pub fn vasistas_owner_pid() -> u32 {
    (STATE.load(Ordering::SeqCst) >> 32) as u32
}

/// Returns true while at least one userspace display owner exists.
pub fn vasistas_owned() -> bool {
    STATE.load(Ordering::SeqCst) & OWNED_BIT != 0
}

/// Returns true if the kernel may draw on the framebuffer.
///
/// False as soon as a display server owns the screen; the kernel keeps
/// logging to serial only.
pub fn kernel_fb_allowed() -> bool {
    !vasistas_owned()
}

/// Human-readable owner name, for `/dev/vasistas/info`.
pub fn owner_name() -> &'static str {
    if vasistas_owned() {
        "vasistas"
    } else {
        "kernel"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ownership_transitions_keep_pid_and_flag_consistent() {
        assert!(!vasistas_owned());
        assert_eq!(vasistas_owner_pid(), 0);
        assert_eq!(owner_name(), "kernel");
        assert!(kernel_fb_allowed());

        assert!(try_acquire_vasistas(42));
        assert!(vasistas_owned());
        assert_eq!(vasistas_owner_pid(), 42);
        assert_eq!(owner_name(), "vasistas");
        assert!(!kernel_fb_allowed());
        // Exclusive: a second owner is refused without changing the PID.
        assert!(!try_acquire_vasistas(99));
        assert_eq!(vasistas_owner_pid(), 42);

        release_vasistas();
        assert!(!vasistas_owned());
        assert_eq!(vasistas_owner_pid(), 0);
        assert!(kernel_fb_allowed());
        // A duplicate release is a no-op.
        release_vasistas();
        assert!(!vasistas_owned());

        // Re-acquire immediately after release: the PID is the new owner's.
        assert!(try_acquire_vasistas(7));
        assert_eq!(vasistas_owner_pid(), 7);
        release_vasistas();
        assert!(!vasistas_owned());
    }
}
