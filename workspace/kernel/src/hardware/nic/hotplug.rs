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
//! The ACPI SCI IRQ wakes the hotplug thread, which rescans the PCI bus and
//! publishes add/remove events; `SYS_PCI_RESCAN` and manual quiesce feed the
//! same event bus, and `SYS_NET_DEVICE_EVENT` drains it.  A 500 ms timeout on
//! the wake queue keeps polling as a fallback when no SCI is available.
//!
//! Events are deliberately small and allocation-free: a fixed ring of 64
//! entries, written from IRQ/control context and read by the strate.

use crate::sync::{FixedQueue, SpinLock};
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering};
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

/// Set by an interrupt source (ACPI SCI) to wake the hotplug thread early.
static WAKE: AtomicBool = AtomicBool::new(false);
static WAKE_QUEUE: crate::sync::WaitQueue = crate::sync::WaitQueue::new();

/// Wake the hotplug thread from any context (IRQ-safe: only a flag + wake).
pub fn notify() {
    WAKE.store(true, Ordering::Release);
    let _ = WAKE_QUEUE.wake_all_try();
}

#[cfg(target_arch = "x86_64")]
static PM1A_STS_PORT: AtomicU16 = AtomicU16::new(0);
#[cfg(target_arch = "x86_64")]
static PM1B_STS_PORT: AtomicU16 = AtomicU16::new(0);
#[cfg(target_arch = "x86_64")]
static GPE0_BASE: AtomicU16 = AtomicU16::new(0);
#[cfg(target_arch = "x86_64")]
static GPE0_LEN: AtomicU8 = AtomicU8::new(0);

/// ACPI SCI IRQ handler body: acknowledge PM1/GPE status and wake hotplug.
#[cfg(target_arch = "x86_64")]
pub fn on_sci_interrupt() {
    use crate::arch::io;
    let pm1a = PM1A_STS_PORT.load(Ordering::Relaxed);
    if pm1a != 0 {
        unsafe {
            let sts = io::inw(pm1a);
            if sts != 0 {
                io::outw(pm1a, sts);
            }
        }
    }
    let pm1b = PM1B_STS_PORT.load(Ordering::Relaxed);
    if pm1b != 0 {
        unsafe {
            let sts = io::inw(pm1b);
            if sts != 0 {
                io::outw(pm1b, sts);
            }
        }
    }
    let gpe0 = GPE0_BASE.load(Ordering::Relaxed);
    let len = GPE0_LEN.load(Ordering::Relaxed);
    if gpe0 != 0 {
        for i in 0..len {
            unsafe {
                let port = gpe0.wrapping_add(i as u16);
                let sts = io::inb(port);
                if sts != 0 {
                    io::outb(port, sts);
                }
            }
        }
    }
    notify();
}

/// Route and unmask the ACPI SCI interrupt; falls back to periodic polling
/// when the FADT is missing or the SCI line is unusable.
#[cfg(target_arch = "x86_64")]
fn install_sci() {
    let Some(fadt) = crate::acpi::fadt::Fadt::get() else {
        return;
    };
    let sci = fadt.sci_interrupt;
    if sci == 0 || sci > 15 {
        return;
    }
    PM1A_STS_PORT.store(fadt.pm1a_event_block as u16, Ordering::Relaxed);
    PM1B_STS_PORT.store(fadt.pm1b_event_block as u16, Ordering::Relaxed);
    GPE0_BASE.store(fadt.gpe0_block as u16, Ordering::Relaxed);
    GPE0_LEN.store(fadt.gpe0_length, Ordering::Relaxed);
    let vector = crate::arch::pic::PIC1_OFFSET + sci as u8;
    crate::arch::x86_64::idt::register_acpi_sci_irq(sci as u8);
    crate::arch::x86_64::ioapic::route_nic_irq(sci as u8, vector);
    log::info!("ACPI SCI hotplug trigger on IRQ {} (vector {:#x})", sci, vector);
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
    static FIRST_POLL: AtomicBool = AtomicBool::new(true);
    // Refresh the cached inventory first: an SCI-triggered poll must observe
    // the bus state that caused the interrupt, not the previous snapshot.
    let _ = crate::arch::pci::rescan_quiet();
    let current = pci_ids();
    if FIRST_POLL.swap(false, Ordering::AcqRel) {
        log::info!("hotplug: initial PCI inventory ({} devices)", current.len());
    }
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
        log::info!("hotplug: PCI device {:06x} added", id);
        push(DeviceEvent::new(event::DEVICE_ADD, id, 1, 0));
    }
    for id in removed {
        log::info!("hotplug: PCI device {:06x} removed", id);
        push(DeviceEvent::new(event::DEVICE_REMOVE, id, 1, 0));
        let sbdf = crate::hardware::iommu::Sbdf::new(
            0,
            (id >> 16) as u8,
            (id >> 8) as u8,
            (id & 0xff) as u8,
        );
        crate::hardware::iommu::detach_device(sbdf);
    }
}

/// Start the polling watchdog.  Idempotent.
pub fn start_watchdog() -> Result<(), &'static str> {
    use core::sync::atomic::{AtomicBool, Ordering};
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    if let Err(e) = crate::process::kthread::spawn("nic-hotplug", || {
        // Event-driven when an ACPI SCI is available; the 500 ms timeout is
        // only the fallback when the platform has no usable SCI interrupt.
        #[cfg(target_arch = "x86_64")]
        install_sci();
        log::info!("hotplug: PCI watchdog started");
        let half_sec_ns = (crate::arch::timer::TIMER_HZ / 2) as u64
            * crate::arch::timer::NS_PER_TICK;
        loop {
            let deadline = crate::sync::deadline_after_ns(half_sec_ns);
            let _ = WAKE_QUEUE.wait_until_deadline(deadline, || {
                if WAKE.swap(false, Ordering::AcqRel) {
                    Some(())
                } else {
                    None
                }
            });
            poll_pci();
            crate::process::yield_task();
        }
    }) {
        STARTED.store(false, Ordering::Release);
        return Err(e);
    }
    Ok(())
}
