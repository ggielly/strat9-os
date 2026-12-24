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

//! Network device hotplug events.
//!
//! The kernel does not perform PCIe hotplug by itself yet; this module is the
//! event bus between the bus/device manager and the networking strate.  Any
//! source (PCIe slot interrupt, ACPI GPE, `SYS_PCI_RESCAN`, manual quiesce)
//! publishes an event here, and `SYS_NET_DEVICE_EVENT` drains it.
//!
//! Events are deliberately small and allocation-free: a fixed ring of 64
//! entries, written from IRQ/control context and read by the strate.

use crate::sync::{FixedQueue, SpinLock};
use core::sync::atomic::{AtomicBool, Ordering};
use strat9_abi::net::event;

/// One device lifecycle event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceEvent {
    pub kind: u32,
    pub resource: u64,
    pub epoch: u32,
    pub data: u64,
}

impl DeviceEvent {
    pub const fn new(kind: u32, resource: u64, epoch: u32, data: u64) -> Self {
        Self {
            kind,
            resource,
            epoch,
            data,
        }
    }
}

const EVENT_CAPACITY: usize = 64;
static EVENTS: SpinLock<FixedQueue<DeviceEvent, EVENT_CAPACITY>> = SpinLock::new(FixedQueue::new());

/// Last link state observed by the IRQ handler, used to emit transitions.
static LINK_UP: AtomicBool = AtomicBool::new(false);

/// Publish a device event.  Safe from IRQ context (fixed queue + spinlock).
pub fn push(event: DeviceEvent) {
    let _ = EVENTS.lock().push_back(event);
}

/// Non-blocking event pop.
pub fn pop() -> Option<DeviceEvent> {
    EVENTS.lock().pop_front()
}

/// Emit a link transition if the state changed.  Returns `true` on change.
pub fn update_link(resource: u64, up: bool, epoch: u32) -> bool {
    let previous = LINK_UP.swap(up, Ordering::AcqRel);
    if previous == up {
        return false;
    }
    let kind = if up { event::LINK_UP } else { event::LINK_DOWN };
    push(DeviceEvent::new(kind, resource, epoch, 0));
    true
}

/// Initialise the cached link state (called when the first device is added).
pub fn set_initial_link(up: bool) {
    LINK_UP.store(up, Ordering::Release);
}

/// Event count, for diagnostics.
pub fn pending() -> usize {
    EVENTS.lock().len()
}

/// Last PCI inventory seen by the hotplug thread.
static LAST_PCI: SpinLock<Option<alloc::vec::Vec<u64>>> = SpinLock::new(None);

fn pci_ids() -> alloc::vec::Vec<u64> {
    crate::arch::pci::all_devices()
        .into_iter()
        .map(|dev| {
            ((dev.address.bus as u64) << 16)
                | ((dev.address.device as u64) << 8)
                | dev.address.function as u64
        })
        .collect()
}

/// Poll the PCI bus and publish add/remove events.
///
/// This is the portable fallback when no PCIe slot interrupt / ACPI SCI is
/// wired: a 500 ms scan is enough for VM hot-add and avoids the complexity of
/// a GPE handler in the first iteration.  The scan is performed in a kernel
/// thread, never in the timer IRQ.
pub fn poll_pci() {
    let current = pci_ids();
    let (added, removed) = {
        let mut previous = LAST_PCI.lock();
        let Some(old) = previous.as_mut() else {
            *previous = Some(current);
            return;
        };
        let added: alloc::vec::Vec<u64> = current
            .iter()
            .copied()
            .filter(|id| !old.contains(id))
            .collect();
        let removed: alloc::vec::Vec<u64> = old
            .iter()
            .copied()
            .filter(|id| !current.contains(id))
            .collect();
        *old = current;
        (added, removed)
    };

    // Publish events / revoke domains after dropping the inventory lock.
    for id in added {
        push(DeviceEvent::new(event::DEVICE_ADD, id, 1, 0));
    }
    for id in removed {
        push(DeviceEvent::new(event::DEVICE_REMOVE, id, 1, 0));
        let sbdf = crate::hardware::iommu::Sbdf::new(
            0,
            (id >> 16) as u8,
            (id >> 8) as u8,
            (id & 0xff) as u8,
        );
        crate::hardware::iommu::detach_device(sbdf);
    }

    // Refresh the cached inventory used by the probe paths.  This runs every
    // 500 ms, so use the quiet variant: the full PCI inventory must not be
    // printed on every poll.
    let _ = crate::arch::pci::rescan_quiet();
}

/// Start the polling watchdog.  Idempotent.
pub fn start_watchdog() -> Result<(), &'static str> {
    use core::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    if let Err(e) = crate::process::kthread::spawn("nic-hotplug", || loop {
        // Block/sleep in the scheduler instead of busy-spinning on HPET:
        // Ring-0 tasks are not preempted by the timer IRQ, so a busy delay
        // would monopolize the boot CPU and starve the shell/selftest.
        crate::process::sleep_current_task_ticks(
            (crate::arch::timer::TIMER_HZ / 2) as u64,
        );
        poll_pci();
        crate::process::yield_task();
    }) {
        STARTED.store(false, Ordering::Release);
        return Err(e);
    }
    Ok(())
}
