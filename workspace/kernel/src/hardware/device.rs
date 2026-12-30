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

//! Kernel device objects and registry.
//!
//! Mirrors the ESXi device layer in a Rust-idiomatic, allocation based form:
//! every discovered device is an `Arc<Device>` with a generation-tagged public
//! id, a verified lifecycle state, parent/child links and claimed resources
//! (BAR, IRQ, MSI-X vectors, IOMMU domain).
//!
//! The registry is process-context only (probe/bind/teardown). The IRQ fast
//! path uses its own lock-free/binding table in `hardware::nic`.

use alloc::{
    string::{String, ToString},
    sync::{Arc, Weak},
    vec::Vec,
};
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use spin::Mutex;

/// Maximum number of devices tracked by the kernel (matches ESXi's 4096).
pub const MAX_DEVICES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceError {
    NoSpace,
    AlreadyClaimed,
    InvalidTransition,
    BarConflict,
    NotFound,
}

impl core::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NoSpace => write!(f, "device table full"),
            Self::AlreadyClaimed => write!(f, "device already claimed"),
            Self::InvalidTransition => write!(f, "invalid device state transition"),
            Self::BarConflict => write!(f, "BAR/resource conflict"),
            Self::NotFound => write!(f, "device not found"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DeviceState {
    Created = 0,
    Bound = 1,
    Starting = 2,
    Active = 3,
    Quiescing = 4,
    Detached = 5,
    Removed = 6,
    Failed = 7,
}

impl DeviceState {
    pub fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::Created,
            1 => Self::Bound,
            2 => Self::Starting,
            3 => Self::Active,
            4 => Self::Quiescing,
            5 => Self::Detached,
            6 => Self::Removed,
            _ => Self::Failed,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Bound => "bound",
            Self::Starting => "starting",
            Self::Active => "active",
            Self::Quiescing => "quiescing",
            Self::Detached => "detached",
            Self::Removed => "removed",
            Self::Failed => "failed",
        }
    }
}

/// Generation-tagged device handle. The low 32 bits are the registry slot,
/// the high 32 bits are a per-slot generation incremented on every reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(u64);

impl DeviceId {
    pub const INVALID: Self = Self(0);

    fn new(index: usize, generation: u32) -> Self {
        Self(((generation as u64) << 32) | (index as u64 & 0xFFFF_FFFF))
    }

    pub fn raw(self) -> u64 {
        self.0
    }

    pub fn index(self) -> usize {
        (self.0 & 0xFFFF_FFFF) as usize
    }

    pub fn generation(self) -> u32 {
        (self.0 >> 32) as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAddress {
    Pci { bus: u8, device: u8, function: u8 },
    Other(u64),
}

impl DeviceAddress {
    pub fn pci(bus: u8, device: u8, function: u8) -> Self {
        Self::Pci {
            bus,
            device,
            function,
        }
    }

    pub fn is_pci(&self) -> bool {
        matches!(self, Self::Pci { .. })
    }
}

/// Compatibility identifier used for matching and duplicate detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompatId {
    pub vendor: u16,
    pub device: u16,
    pub subsystem_vendor: u16,
    pub subsystem_device: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BarKind {
    Io,
    Memory32,
    Memory64,
}

impl BarKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Io => "io",
            Self::Memory32 => "mmio32",
            Self::Memory64 => "mmio64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarClaim {
    pub index: u8,
    pub base: u64,
    pub len: u64,
    pub kind: BarKind,
}

#[derive(Debug, Default, Clone)]
pub struct DeviceResources {
    pub bars: Vec<BarClaim>,
    pub irq: Option<u8>,
    pub msi_vectors: u16,
    pub iommu_domain: Option<u32>,
}

pub struct Device {
    id: DeviceId,
    name: String,
    address: DeviceAddress,
    compat: Vec<CompatId>,
    state: AtomicU8,
    driver: Mutex<Option<&'static str>>,
    parent: Mutex<Option<Weak<Device>>>,
    children: Mutex<Vec<Arc<Device>>>,
    resources: Mutex<DeviceResources>,
    probe_tsc: AtomicU64,
    bind_tsc: AtomicU64,
    module_counted: AtomicBool,
}

fn now_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::rdtsc()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

impl Device {
    pub fn id(&self) -> DeviceId {
        self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn address(&self) -> DeviceAddress {
        self.address
    }

    pub fn compat(&self) -> &[CompatId] {
        &self.compat
    }

    pub fn state(&self) -> DeviceState {
        DeviceState::from_u8(self.state.load(Ordering::Acquire))
    }

    pub fn driver(&self) -> Option<&'static str> {
        *self.driver.lock()
    }

    pub fn is_claimed(&self) -> bool {
        self.state() != DeviceState::Created
    }

    pub fn probe_tsc(&self) -> u64 {
        self.probe_tsc.load(Ordering::Relaxed)
    }

    pub fn bind_tsc(&self) -> u64 {
        self.bind_tsc.load(Ordering::Relaxed)
    }

    pub fn mark_probed(&self) {
        self.probe_tsc.store(now_tsc(), Ordering::Relaxed);
    }

    fn transition_to(&self, to: DeviceState) -> Result<(), DeviceError> {
        let target = to as u8;
        loop {
            let current = self.state.load(Ordering::Acquire);
            if current == target {
                return Ok(());
            }
            let allowed = match DeviceState::from_u8(current) {
                DeviceState::Created => matches!(to, DeviceState::Bound | DeviceState::Failed),
                DeviceState::Bound => matches!(
                    to,
                    DeviceState::Starting | DeviceState::Detached | DeviceState::Failed
                ),
                DeviceState::Starting => {
                    matches!(to, DeviceState::Active | DeviceState::Failed)
                }
                DeviceState::Active => {
                    matches!(to, DeviceState::Quiescing | DeviceState::Failed)
                }
                DeviceState::Quiescing => {
                    matches!(to, DeviceState::Detached | DeviceState::Failed)
                }
                DeviceState::Detached => matches!(to, DeviceState::Removed | DeviceState::Failed),
                DeviceState::Removed => matches!(to, DeviceState::Failed),
                DeviceState::Failed => false,
            };
            if !allowed {
                return Err(DeviceError::InvalidTransition);
            }
            if self
                .state
                .compare_exchange(current, target, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    /// Claim an unbound device for `driver`. Returns `AlreadyClaimed` if any
    /// driver already owns or failed on this device.
    pub fn claim(&self, driver: &'static str) -> Result<(), DeviceError> {
        if self.state() != DeviceState::Created {
            return Err(DeviceError::AlreadyClaimed);
        }
        self.mark_probed();
        self.transition_to(DeviceState::Bound)?;
        *self.driver.lock() = Some(driver);
        if crate::hardware::module::inc_resource(driver) {
            self.module_counted.store(true, Ordering::Release);
        }
        self.bind_tsc.store(now_tsc(), Ordering::Relaxed);
        Ok(())
    }

    fn release_module_credit(&self) {
        if self.module_counted.swap(false, Ordering::AcqRel) {
            if let Some(name) = *self.driver.lock() {
                crate::hardware::module::dec_resource(name);
            }
        }
    }

    pub fn start(&self) -> Result<(), DeviceError> {
        self.transition_to(DeviceState::Starting)?;
        self.transition_to(DeviceState::Active)
    }

    pub fn quiesce(&self) -> Result<(), DeviceError> {
        self.transition_to(DeviceState::Quiescing)
    }

    pub fn finish_quiesce(&self) -> Result<(), DeviceError> {
        self.transition_to(DeviceState::Detached)
    }

    pub fn detach(&self) -> Result<(), DeviceError> {
        self.transition_to(DeviceState::Detached)?;
        self.release_module_credit();
        *self.driver.lock() = None;
        Ok(())
    }

    pub fn remove(&self) -> Result<(), DeviceError> {
        self.transition_to(DeviceState::Removed)?;
        self.release_module_credit();
        Ok(())
    }

    pub fn fail(&self) {
        self.transition_to(DeviceState::Failed).ok();
        self.release_module_credit();
    }

    /// Tear down the subtree rooted at this device: children first, then
    /// quiesce -> detach -> remove for the parent. When several children exist
    /// and the scheduler is live, child subtrees are torn down in parallel on
    /// kernel threads (ESXi `Device_IsParallelTeardown` equivalent).
    pub fn teardown(&self) -> Result<(), DeviceError> {
        let children = self.children();
        if children.len() > 1 && crate::process::kthread::current_task().is_some() {
            let pending = Arc::new(AtomicUsize::new(children.len()));
            let first_error = Arc::new(Mutex::new(None));
            for child in children {
                let pending_child = pending.clone();
                let first_child = first_error.clone();
                let child_task = child.clone();
                let spawned = crate::process::kthread::spawn("dev-teardown", move || {
                    if let Err(err) = child_task.teardown() {
                        let mut slot = first_child.lock();
                        if slot.is_none() {
                            *slot = Some(err);
                        }
                    }
                    pending_child.fetch_sub(1, Ordering::AcqRel);
                });
                if spawned.is_err() {
                    if let Err(err) = child.teardown() {
                        let mut slot = first_error.lock();
                        if slot.is_none() {
                            *slot = Some(err);
                        }
                    }
                    pending.fetch_sub(1, Ordering::AcqRel);
                }
            }
            while pending.load(Ordering::Acquire) > 0 {
                crate::process::kthread::yield_now();
            }
            let err = *first_error.lock();
            if let Some(err) = err {
                return Err(err);
            }
        } else {
            for child in children {
                child.teardown()?;
            }
        }
        match self.state() {
            DeviceState::Removed | DeviceState::Failed | DeviceState::Created => return Ok(()),
            DeviceState::Active => {
                self.quiesce()?;
                self.finish_quiesce()?;
            }
            DeviceState::Quiescing => self.finish_quiesce()?,
            DeviceState::Starting => {
                self.fail();
                return Ok(());
            }
            DeviceState::Detached => {
                let _ = self.remove();
                return Ok(());
            }
            DeviceState::Bound => {
                self.detach()?;
                let _ = self.remove();
                return Ok(());
            }
        }
        if self.state() == DeviceState::Detached {
            let _ = self.remove();
        }
        Ok(())
    }

    pub fn resources(&self) -> DeviceResources {
        self.resources.lock().clone()
    }

    fn overlaps(a_base: u64, a_len: u64, b_base: u64, b_len: u64) -> bool {
        if a_len == 0 || b_len == 0 {
            return false;
        }
        let a_end = a_base.saturating_add(a_len - 1);
        let b_end = b_base.saturating_add(b_len - 1);
        a_base <= b_end && b_base <= a_end
    }

    /// Claim a BAR with global overlap detection across all devices.
    pub fn claim_bar(
        &self,
        index: u8,
        base: u64,
        len: u64,
        kind: BarKind,
    ) -> Result<(), DeviceError> {
        if len == 0 {
            return Ok(());
        }
        let devices = registry_snapshot();
        for dev in &devices {
            if dev.id == self.id {
                continue;
            }
            for bar in &dev.resources.lock().bars {
                if Self::overlaps(base, len, bar.base, bar.len) {
                    return Err(DeviceError::BarConflict);
                }
            }
        }
        let mut res = self.resources.lock();
        res.bars.retain(|b| b.index != index);
        res.bars.push(BarClaim {
            index,
            base,
            len,
            kind,
        });
        Ok(())
    }

    pub fn claim_irq(&self, irq: u8) {
        self.resources.lock().irq = Some(irq);
    }

    pub fn claim_msix(&self, vectors: u16) {
        self.resources.lock().msi_vectors = vectors;
    }

    pub fn claim_iommu_domain(&self, domain: u32) {
        self.resources.lock().iommu_domain = Some(domain);
    }

    pub fn set_parent(self: &Arc<Self>, parent: &Arc<Device>) {
        *self.parent.lock() = Some(Arc::downgrade(parent));
        let mut children = parent.children.lock();
        if !children.iter().any(|c| c.id == self.id) {
            children.push(self.clone());
        }
    }

    pub fn parent(&self) -> Option<Arc<Device>> {
        self.parent.lock().as_ref().and_then(Weak::upgrade)
    }

    pub fn children(&self) -> Vec<Arc<Device>> {
        self.children.lock().clone()
    }
}

fn registry_snapshot() -> Vec<Arc<Device>> {
    REGISTRY.lock().devices()
}

struct Slot {
    generation: u32,
    device: Option<Arc<Device>>,
}

struct Registry {
    slots: Vec<Slot>,
}

impl Registry {
    const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn devices(&self) -> Vec<Arc<Device>> {
        self.slots
            .iter()
            .filter_map(|slot| slot.device.clone())
            .collect()
    }

    fn find_free(&self) -> Option<usize> {
        self.slots.iter().position(|slot| slot.device.is_none())
    }

    fn alloc(&mut self, name: &str, address: DeviceAddress, compat: Vec<CompatId>) -> Result<Arc<Device>, DeviceError> {
        if let Some(existing) = self
            .slots
            .iter()
            .filter_map(|slot| slot.device.as_ref())
            .find(|dev| dev.address == address && dev.state() != DeviceState::Removed)
        {
            return Ok(existing.clone());
        }

        let index = match self.find_free() {
            Some(index) => index,
            None => {
                if self.slots.len() >= MAX_DEVICES {
                    return Err(DeviceError::NoSpace);
                }
                let index = self.slots.len();
                self.slots.push(Slot {
                    generation: 0,
                    device: None,
                });
                index
            }
        };

        let slot = &mut self.slots[index];
        let generation = slot.generation.wrapping_add(1).max(1);
        slot.generation = generation;
        let id = DeviceId::new(index, generation);

        let dev = Arc::new(Device {
            id,
            name: name.to_string(),
            address,
            compat,
            state: AtomicU8::new(DeviceState::Created as u8),
            driver: Mutex::new(None),
            parent: Mutex::new(None),
            children: Mutex::new(Vec::new()),
            resources: Mutex::new(DeviceResources::default()),
            probe_tsc: AtomicU64::new(0),
            bind_tsc: AtomicU64::new(0),
            module_counted: AtomicBool::new(false),
        });
        slot.device = Some(dev.clone());
        Ok(dev)
    }
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry::new());

pub fn lookup(id: DeviceId) -> Option<Arc<Device>> {
    if id == DeviceId::INVALID {
        return None;
    }
    let registry = REGISTRY.lock();
    let slot = registry.slots.get(id.index())?;
    if slot.generation != id.generation() {
        return None;
    }
    let dev = slot.device.as_ref()?;
    if dev.id != id {
        return None;
    }
    Some(dev.clone())
}

pub fn list() -> Vec<Arc<Device>> {
    registry_snapshot()
}

pub fn register(
    name: &str,
    address: DeviceAddress,
    compat: Vec<CompatId>,
) -> Result<Arc<Device>, DeviceError> {
    REGISTRY.lock().alloc(name, address, compat)
}

pub fn unregister(id: DeviceId) -> bool {
    let mut registry = REGISTRY.lock();
    let Some(slot) = registry.slots.get_mut(id.index()) else {
        return false;
    };
    if slot.generation != id.generation() {
        return false;
    }
    let Some(dev) = slot.device.take() else {
        return false;
    };
    let _ = dev.remove();
    true
}

pub fn find_pci(bus: u8, device: u8, function: u8) -> Option<Arc<Device>> {
    let addr = DeviceAddress::pci(bus, device, function);
    registry_snapshot().into_iter().find(|d| d.address == addr)
}

/// Get (or lazily create) the `Device` for a PCI function.
pub fn get_or_register_pci(
    bus: u8,
    device: u8,
    function: u8,
    vendor: u16,
    device_id: u16,
    subsystem_vendor: u16,
    subsystem_device: u16,
    class_code: u8,
    subclass: u8,
    prog_if: u8,
    revision: u8,
    name: &str,
) -> Result<Arc<Device>, DeviceError> {
    let address = DeviceAddress::pci(bus, device, function);
    let compat = CompatId {
        vendor,
        device: device_id,
        subsystem_vendor,
        subsystem_device,
        class_code,
        subclass,
        prog_if,
        revision,
    };
    REGISTRY.lock().alloc(name, address, alloc::vec![compat])
}

pub fn is_pci_claimed(bus: u8, device: u8, function: u8) -> bool {
    find_pci(bus, device, function)
        .map(|d| d.is_claimed())
        .unwrap_or(false)
}

/// Claim a PCI function for `driver`. Marks the device `Failed` on probe
/// failure (caller calls `Device::fail`), so a failed probe is not retried in
/// a loop while still preventing another driver from grabbing it.
pub fn claim_pci(
    bus: u8,
    device: u8,
    function: u8,
    driver: &'static str,
) -> Result<Arc<Device>, DeviceError> {
    let dev = find_pci(bus, device, function).ok_or(DeviceError::NotFound)?;
    dev.claim(driver)?;
    Ok(dev)
}

pub fn fail_pci(bus: u8, device: u8, function: u8) {
    if let Some(dev) = find_pci(bus, device, function) {
        dev.fail();
    }
}

/// Text snapshot for `/proc/devices`.
pub fn format_list() -> String {
    let mut out = String::new();
    out.push_str("id\tstate\tdriver\taddress\tvendor:device\tbars\tirq\tmsix\tiommu\n");
    for dev in list() {
        let state = dev.state();
        let driver = dev.driver().unwrap_or("-");
        let addr = match dev.address() {
            DeviceAddress::Pci {
                bus,
                device,
                function,
            } => alloc::format!("{:02x}:{:02x}.{}", bus, device, function),
            DeviceAddress::Other(raw) => alloc::format!("{:#x}", raw),
        };
        let compat = dev.compat().first().copied().unwrap_or_default();
        let res = dev.resources();
        let _ = writeln!(
            out,
            "{:#x}\t{}\t{}\t{}\t{:04x}:{:04x}\t{}\t{}\t{}\t{}",
            dev.id().raw(),
            state.name(),
            driver,
            addr,
            compat.vendor,
            compat.device,
            res.bars.len(),
            res.irq.map(|v| v.to_string()).unwrap_or_else(|| String::from("-")),
            res.msi_vectors,
            res.iommu_domain
                .map(|v| v.to_string())
                .unwrap_or_else(|| String::from("-")),
        );
        for bar in &res.bars {
            let _ = writeln!(
                out,
                "\tbar{} {} {:#x}-{:#x}",
                bar.index,
                bar.kind.name(),
                bar.base,
                bar.base.saturating_add(bar.len)
            );
        }
    }
    out
}
