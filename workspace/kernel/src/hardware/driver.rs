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

//! Declarative driver registry.
//!
//! Drivers place a `DriverDescriptor` in `.driver_entries` via
//! `driver_descriptor!`. The registry discovers all descriptors from the
//! linker section, sorts by class/priority and invokes each probe exactly once.
//! This replaces the hard-coded driver call list in `hardware::init()` while
//! keeping each driver's probe body small.
//!
//! Matching/claim of PCI devices is centralised through `hardware::device`:
//! `pci_client::probe_all()` excludes already claimed devices and
//! `bind_all()` claims a device before invoking the driver callback.

use crate::hardware::pci_client::{self, PciDevice, ProbeCriteria};
use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DriverClass {
    Net = 0,
    Storage = 1,
    Usb = 2,
    Gpu = 3,
    Other = 4,
}

/// Extended PCI match filter (superset of `ProbeCriteria`): subsystem IDs,
/// revision and class mask. Used by driver descriptors and the PCI quirks
/// table. `Priority` is carried by `DriverDescriptor`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceFilter {
    pub vendor_id: Option<u16>,
    pub device_id: Option<u16>,
    pub subsystem_vendor_id: Option<u16>,
    pub subsystem_device_id: Option<u16>,
    pub revision: Option<u8>,
    pub class_code: Option<u8>,
    pub class_mask: Option<u8>,
    pub subclass: Option<u8>,
    pub prog_if: Option<u8>,
    pub override_only: bool,
}

impl DeviceFilter {
    pub const fn any() -> Self {
        Self {
            vendor_id: None,
            device_id: None,
            subsystem_vendor_id: None,
            subsystem_device_id: None,
            revision: None,
            class_code: None,
            class_mask: None,
            subclass: None,
            prog_if: None,
            override_only: false,
        }
    }

    pub fn matches(&self, dev: &PciDevice) -> bool {
        if self.vendor_id.is_some_and(|v| dev.vendor_id != v) {
            return false;
        }
        if self.device_id.is_some_and(|d| dev.device_id != d) {
            return false;
        }
        if self.revision.is_some_and(|r| dev.revision != r) {
            return false;
        }
        if let Some(mask) = self.class_mask {
            if let Some(code) = self.class_code {
                if (dev.class_code & mask) != (code & mask) {
                    return false;
                }
            }
        } else if self.class_code.is_some_and(|c| dev.class_code != c) {
            return false;
        }
        if self.subclass.is_some_and(|s| dev.subclass != s) {
            return false;
        }
        if self.prog_if.is_some_and(|p| dev.prog_if != p) {
            return false;
        }
        let need_subsys =
            self.subsystem_vendor_id.is_some() || self.subsystem_device_id.is_some();
        if need_subsys {
            let (sv, sd) = dev.subsystem_ids();
            if self.subsystem_vendor_id.is_some_and(|v| sv != v) {
                return false;
            }
            if self.subsystem_device_id.is_some_and(|d| sd != d) {
                return false;
            }
        }
        true
    }
}

/// Result of matching a filter against the PCI inventory.
pub fn probe_filtered(filter: &DeviceFilter) -> Vec<PciDevice> {
    crate::hardware::pci_client::all_devices()
        .into_iter()
        .filter(|d| filter.matches(d))
        .filter(|d| {
            !crate::hardware::device::is_pci_claimed(
                d.address.bus,
                d.address.device,
                d.address.function,
            )
        })
        .collect()
}

/// Small PCI quirks table, modelled on ESXi `PCIQuirks*`: each entry matches
/// a device and applies a named fixup at probe time.
pub struct PciQuirk {
    pub name: &'static str,
    pub filter: DeviceFilter,
    pub fixup: fn(&PciDevice),
}

static QUIRKS: &[PciQuirk] = &[];

pub fn apply_quirks(dev: &PciDevice) -> usize {
    let mut applied = 0;
    for quirk in QUIRKS {
        if quirk.filter.matches(dev) {
            (quirk.fixup)(dev);
            applied += 1;
            log::info!("[pci-quirk] {} applied to {:?}", quirk.name, dev.address);
        }
    }
    applied
}

impl DriverClass {
    pub fn name(self) -> &'static str {
        match self {
            Self::Net => "net",
            Self::Storage => "storage",
            Self::Usb => "usb",
            Self::Gpu => "gpu",
            Self::Other => "other",
        }
    }
}

/// Static driver entry placed in `.driver_entries`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DriverDescriptor {
    pub name: &'static str,
    pub class: DriverClass,
    pub priority: u8,
    pub criteria: &'static [ProbeCriteria],
    /// Runs the driver probe. Returns `Ok(())` when the probe completed (even
    /// with no device found); `Err` is a probe error, logged by the registry.
    pub probe: fn() -> Result<(), &'static str>,
    pub path: &'static str,
}

#[allow(improper_ctypes)]
extern "C" {
    static __start_driver_entries: DriverDescriptor;
    static __stop_driver_entries: DriverDescriptor;
}

static PROBE_RUNS: AtomicU32 = AtomicU32::new(0);
static PROBE_ERRORS: AtomicU32 = AtomicU32::new(0);

pub fn probe_runs() -> u32 {
    PROBE_RUNS.load(Ordering::Relaxed)
}

pub fn probe_errors() -> u32 {
    PROBE_ERRORS.load(Ordering::Relaxed)
}

fn validate_section(start: usize, stop: usize) -> Option<usize> {
    let align = core::mem::align_of::<DriverDescriptor>();
    let size = core::mem::size_of::<DriverDescriptor>();
    if size == 0
        || start > stop
        || start % align != 0
        || stop % align != 0
        || (stop - start) % size != 0
    {
        return None;
    }
    Some((stop - start) / size)
}

/// Borrow the `.driver_entries` linker section.
pub fn descriptors() -> &'static [DriverDescriptor] {
    let start = &raw const __start_driver_entries as *const DriverDescriptor;
    let stop = &raw const __stop_driver_entries as *const DriverDescriptor;
    let Some(count) = validate_section(start as usize, stop as usize) else {
        log::error!("[driver] invalid .driver_entries linker bounds");
        return &[];
    };
    if count == 0 {
        return &[];
    }
    // SAFETY: linker bounds validated above; entries are immutable statics.
    unsafe { core::slice::from_raw_parts(start, count) }
}

/// Descriptors are not emitted in deterministic order by the linker; sort by
/// `(class, priority, name)` before running.
fn ordered(class: Option<DriverClass>) -> Vec<&'static DriverDescriptor> {
    let mut out: Vec<&'static DriverDescriptor> = descriptors()
        .iter()
        .filter(|d| class.map(|c| d.class == c).unwrap_or(true))
        .collect();
    out.sort_by_key(|d| (d.class as u8, d.priority, d.name));
    out
}

fn run_one(desc: &'static DriverDescriptor) {
    PROBE_RUNS.fetch_add(1, Ordering::Relaxed);
    if let Err(err) = (desc.probe)() {
        PROBE_ERRORS.fetch_add(1, Ordering::Relaxed);
        log::warn!("[driver] probe {} ({}) failed: {}", desc.name, desc.path, err);
    }
}

fn run_entries_parallel(entries: Vec<&'static DriverDescriptor>) -> usize {
    let count = entries.len();
    let pending = Arc::new(AtomicUsize::new(count));
    for desc in entries {
        crate::hardware::module::register_builtin(desc.name);
        let pending_clone = pending.clone();
        let spawned = crate::process::kthread::spawn(desc.name, move || {
            run_one(desc);
            pending_clone.fetch_sub(1, Ordering::AcqRel);
        });
        if spawned.is_err() {
            // kthread pool unavailable: run this descriptor inline.
            run_one(desc);
            pending.fetch_sub(1, Ordering::AcqRel);
        }
    }
    while pending.load(Ordering::Acquire) > 0 {
        crate::process::kthread::yield_now();
    }
    count
}

fn run_entries(entries: Vec<&'static DriverDescriptor>) -> usize {
    let count = entries.len();
    for desc in entries {
        crate::hardware::module::register_builtin(desc.name);
        run_one(desc);
    }
    count
}

/// Run all registered drivers of `class` in deterministic order. When the
/// scheduler is live on an SMP system, independent descriptors are probed in
/// parallel on kernel threads; otherwise the same descriptors run inline.
pub fn run_class(class: DriverClass) -> usize {
    let entries = ordered(Some(class));
    if entries.len() > 1
        && crate::arch::percpu::get_cpu_count() > 1
        && crate::process::kthread::current_task().is_some()
    {
        return run_entries_parallel(entries);
    }
    run_entries(entries)
}

/// Run every registered driver, ordered by class then priority.
pub fn run_all() -> usize {
    let entries = ordered(None);
    if entries.len() > 1
        && crate::arch::percpu::get_cpu_count() > 1
        && crate::process::kthread::current_task().is_some()
    {
        return run_entries_parallel(entries);
    }
    run_entries(entries)
}

/// Central PCI bind helper: match `criteria`, claim each unclaimed device,
/// invoke `attach`, then transition the `Device` through `Bound -> Active`.
/// Returns the number of bound devices.
pub fn bind_all(
    driver: &'static str,
    criteria: ProbeCriteria,
    attach: fn(&PciDevice) -> Result<(), &'static str>,
) -> usize {
    let mut bound = 0usize;
    for dev in pci_client::probe_all(criteria) {
        let addr = dev.address;
        match crate::hardware::device::claim_pci(
            addr.bus,
            addr.device,
            addr.function,
            driver,
        ) {
            Ok(handle) => match attach(&dev) {
                Ok(()) => {
                    if handle.start().is_err() {
                        handle.fail();
                    } else {
                        bound += 1;
                    }
                }
                Err(_err) => {
                    handle.fail();
                }
            },
            Err(_) => continue,
        }
    }
    bound
}

/// Text snapshot for `/proc/drivers`.
pub fn format_list() -> String {
    let mut out = String::new();
    out.push_str("class\tprio\tname\tpath\n");
    for desc in ordered(None) {
        out.push_str(&alloc::format!(
            "{}\t{}\t{}\t{}\n",
            desc.class.name(),
            desc.priority,
            desc.name,
            desc.path
        ));
    }
    out.push_str(&alloc::format!(
        "probes={} errors={}\n",
        probe_runs(),
        probe_errors()
    ));
    out
}

/// Declare a driver descriptor in `.driver_entries`.
#[macro_export]
macro_rules! driver_descriptor {
    ($ident:ident, $name:expr, $class:expr, $priority:expr, $criteria:expr, $probe:expr) => {
        #[used]
        #[link_section = ".driver_entries"]
        #[allow(non_upper_case_globals)]
        pub static $ident: $crate::hardware::driver::DriverDescriptor =
            $crate::hardware::driver::DriverDescriptor {
                name: $name,
                class: $class,
                priority: $priority,
                criteria: $criteria,
                probe: $probe,
                path: ::core::concat!(file!(), ":", ::core::stringify!($probe)),
            };
    };
}
