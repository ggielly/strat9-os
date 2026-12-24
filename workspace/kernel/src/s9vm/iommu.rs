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

//! s9vm : device address translation (IOMMU model).
//!
//! **Pure** module: a software model of the translation unit that a
//! device-assignment backend will program. It is deliberately independent of
//! the hardware VT-d driver (`hardware::iommu`) and of the world registry: it
//! only answers the question *"may this device, in this domain, reach this
//! host page, and at which address?"*.
//!
//! # Model
//!
//! - A [`DomainId`] identifies an address space (one per world, or per set of
//!   devices assigned to that world).
//! - A [`DeviceId`] (a bus/device/function identifier) is bound to at most one
//!   domain through the context table ([`IommuModel::bind_device`]).
//! - Inside a domain, [`IommuModel::map`] installs 4 KiB leaves and
//!   [`IommuModel::map_2m`] installs 2 MiB leaves. A leaf records the host
//!   physical address (HPA), the leaf size and the device-visible permissions
//!   ([`Perms`], re-used from the second-level table module so a mapping has
//!   the same meaning on both paths).
//! - [`IommuModel::translate`] walks the domain and returns the HPA, or
//!   `None` when the address is not mapped.
//!
//! # Security invariant
//!
//! 1. **No implicit reachability.** The model has no identity fallback: a
//!    device address that was not explicitly mapped translates to `None`.
//!    The caller must treat `None` as a device fault (never as "use the
//!    address as a host physical address").
//! 2. **Domain isolation.** Each domain owns its leaves. Two domains may map
//!    the *same* device-visible address to *different* host pages (the
//!    normal case for two worlds); a translation is always resolved inside
//!    exactly one domain and never consults another.
//! 3. **No aliasing by overlap.** Two leaves of one domain never overlap: a
//!    second mapping of an already mapped range is refused with
//!    [`IommuError::Overlap`] instead of silently replacing the first one.
//! 4. **Bounded memory.** The number of domains, the number of leaves per
//!    domain and the number of bound devices are capped; the counters are
//!    saturating so adversarial traffic cannot wrap them.
//!
//! The guest-visible address is called `gpa` here because for the common
//! case "emulated device, guest RAM" the device address *is* the guest
//! physical address; for a passthrough device it is the IOVA that the real
//! IOMMU translates. Both are 48-bit addresses in the current model.
//!
//! Testable on the host (L2 tests): no allocation beyond `alloc`, no
//! `unsafe`, no kernel service.

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

use super::mmu::Perms;

/// Size of a base page (4 KiB), the granularity of [`IommuModel::map`].
pub const PAGE_SIZE: u64 = 4096;
/// Size of a large leaf installed by [`IommuModel::map_2m`].
pub const LARGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;
/// Number of 4 KiB pages covered by one 2 MiB leaf.
pub const LARGE_PAGE_FRAMES: u64 = LARGE_PAGE_SIZE / PAGE_SIZE;
/// Maximum device-visible address width covered (48 bits).
pub const MAX_ADDRESS: u64 = 1 << 48;
/// Maximum host physical address width covered (48 bits).
pub const MAX_HPA: u64 = 1 << 48;
/// Maximum number of domains (one per world/device set).
pub const MAX_DOMAINS: usize = 64;
/// Maximum number of leaves per domain (4 KiB leaves and 2 MiB leaves count
/// as one entry each).
pub const MAX_ENTRIES_PER_DOMAIN: usize = 1024;
/// Maximum number of devices in the context table.
pub const MAX_DEVICES: usize = 128;
/// Maximum number of interrupt-remapping entries (MSI routes).
pub const MAX_MSI_ROUTES: usize = 1024;
/// Maximum number of queued fault records.
pub const MAX_FAULTS: usize = 64;

/// Remapped MSI message (destination address and data).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MsiRoute {
    pub address: u64,
    pub data: u32,
}

/// Cause of a queued IOMMU fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultKind {
    /// Address not mapped in the device domain.
    Translation,
    /// Leaf exists but denies the requested access.
    Permission,
    /// Device is not bound to a domain/passthrough.
    UnknownDevice,
    /// MSI vector has no valid interrupt-remapping entry.
    Interrupt,
}

/// One fault record queued for the guest/administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuFault {
    pub device: DeviceId,
    pub iova: u64,
    pub access: Option<Access>,
    pub kind: FaultKind,
}

/// Errors of the translation model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IommuError {
    /// Zero length, unaligned address/length, out-of-range address, or a
    /// misaligned 2 MiB mapping.
    InvalidRange,
    /// The requested range overlaps an existing leaf of the domain.
    Overlap,
    /// The requested range is not entirely mapped (or is covered by a larger
    /// leaf that cannot be partially unmapped).
    NotMapped,
    /// The per-domain leaf quota would be exceeded.
    QuotaExceeded,
    /// [`MAX_DOMAINS`] domains already exist.
    TooManyDomains,
    /// The domain identifier does not exist.
    UnknownDomain,
    /// The device is already bound to a domain.
    AlreadyBound,
}

/// Identifier of an address space, allocated by [`IommuModel::create_domain`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub u32);

impl DomainId {
    /// Raw identifier (for the syscall/ABI layer).
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Builds an identifier from its raw value.
    pub const fn from_u32(raw: u32) -> Self {
        Self(raw)
    }
}

/// Identifier of a device in the context table.
///
/// The kernel uses the PCI segment/bus/device/function encoding; the model
/// only requires that the value is stable and unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId(pub u32);

impl DeviceId {
    /// Raw identifier.
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// Builds an identifier from its raw value.
    pub const fn from_u32(raw: u32) -> Self {
        Self(raw)
    }
}

/// Size of one leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeafSize {
    /// 4 KiB leaf.
    Page4K,
    /// 2 MiB leaf.
    Page2M,
}

impl LeafSize {
    /// Size in bytes.
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Page4K => PAGE_SIZE,
            Self::Page2M => LARGE_PAGE_SIZE,
        }
    }

    /// Number of 4 KiB pages covered.
    pub const fn pages(self) -> u64 {
        match self {
            Self::Page4K => 1,
            Self::Page2M => LARGE_PAGE_FRAMES,
        }
    }
}

/// One leaf as reported by [`IommuModel::entries`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuEntry {
    /// Device-visible base address (4 KiB or 2 MiB aligned).
    pub gpa: u64,
    /// Host physical base address, aligned like the leaf.
    pub hpa: u64,
    /// Leaf size.
    pub size: LeafSize,
    /// Device-visible permissions.
    pub perms: Perms,
}

impl IommuEntry {
    /// End address (exclusive) of the leaf.
    ///
    /// Snapshot entries are validated on insertion. Saturating here also keeps
    /// hand-built diagnostic values from wrapping or panicking.
    pub const fn end(&self) -> u64 {
        self.gpa.saturating_add(self.size.bytes())
    }
}

/// Access a device performs through a translation.
///
/// The model stores device-visible permissions per leaf ([`Perms`]); a
/// translation that honours them needs to know which access is requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// The device reads memory.
    Read,
    /// The device writes memory.
    Write,
    /// The device fetches an instruction.
    Execute,
}

impl Access {
    /// True when `perms` allows this access.
    const fn allowed_by(self, perms: Perms) -> bool {
        match self {
            Self::Read => perms.read,
            Self::Write => perms.write,
            Self::Execute => perms.execute,
        }
    }
}

/// Result of a successful translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuTranslation {
    /// Translated host physical address (including the offset inside the
    /// leaf).
    pub hpa: u64,
    /// Size of the leaf that resolved the translation.
    pub size: LeafSize,
    /// Permissions of that leaf.
    pub perms: Perms,
}

/// Cumulative diagnostics of the model.
///
/// All counters are **saturating**: they are informational only and can never
/// wrap or panic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IommuStats {
    /// 4 KiB pages mapped (2 MiB leaves count as 512 pages).
    pub mapped_pages: u64,
    /// 4 KiB pages unmapped.
    pub unmapped_pages: u64,
    /// Successful translations.
    pub translations: u64,
    /// Failed translations (unmapped, unknown domain/device).
    pub faults: u64,
}

impl IommuStats {
    fn note_mapped(&mut self, pages: u64) {
        self.mapped_pages = self.mapped_pages.saturating_add(pages);
    }

    fn note_unmapped(&mut self, pages: u64) {
        self.unmapped_pages = self.unmapped_pages.saturating_add(pages);
    }

    fn note_translation(&mut self) {
        self.translations = self.translations.saturating_add(1);
    }

    fn note_fault(&mut self) {
        self.faults = self.faults.saturating_add(1);
    }
}

/// One installed leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Leaf {
    hpa: u64,
    size: LeafSize,
    perms: Perms,
}

impl Leaf {
    fn new(hpa: u64, size: LeafSize, perms: Perms) -> Result<Self, IommuError> {
        let len = size.bytes();
        if hpa % len != 0 || hpa.checked_add(len).map_or(true, |end| end > MAX_HPA) {
            return Err(IommuError::InvalidRange);
        }
        Ok(Self { hpa, size, perms })
    }

    const fn end(&self, gpa: u64) -> u64 {
        gpa.saturating_add(self.size.bytes())
    }
}

/// One address space of the model.
#[derive(Debug, Default)]
struct Domain {
    /// Leaves sorted by device-visible base address; the invariant is that
    /// they never overlap.
    leaves: BTreeMap<u64, Leaf>,
}

impl Domain {
    fn entries(&self) -> usize {
        self.leaves.len()
    }

    fn pages(&self) -> u64 {
        self.leaves.values().map(|leaf| leaf.size.pages()).sum()
    }

    /// True when `[start, end)` intersects a leaf already installed.
    fn conflicts(&self, start: u64, end: u64) -> bool {
        if let Some((gpa, leaf)) = self.leaves.range(..start).next_back() {
            if leaf.end(*gpa) > start {
                return true;
            }
        }
        self.leaves
            .range(start..)
            .next()
            .is_some_and(|(gpa, _)| *gpa < end)
    }

    /// Leaf containing `gpa`, if any.
    fn find(&self, gpa: u64) -> Option<(u64, &Leaf)> {
        if gpa >= MAX_ADDRESS {
            return None;
        }
        let (base, leaf) = self.leaves.range(..=gpa).next_back()?;
        if gpa < leaf.end(*base) {
            Some((*base, leaf))
        } else {
            None
        }
    }
}

/// Snapshot of one translation domain (identifier and ordered leaves).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IommuDomainSnapshot {
    pub id: DomainId,
    pub entries: Vec<IommuEntry>,
}

/// Complete serialisable state of an [`IommuModel`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IommuSnapshot {
    pub domains: Vec<IommuDomainSnapshot>,
    /// Context-table bindings `(device, domain)`.
    pub devices: Vec<(DeviceId, DomainId)>,
    /// Identity-passthrough devices with their permissions.
    pub passthrough: Vec<(DeviceId, Perms)>,
    pub next_domain_id: u32,
    pub stats: IommuStats,
    pub interrupt_remapping: bool,
    pub msi_routes: Vec<(DeviceId, u8, MsiRoute)>,
    pub faults: Vec<IommuFault>,
    pub faults_dropped: u64,
}

/// Software model of the device translation unit.
#[derive(Debug, Default)]
pub struct IommuModel {
    domains: BTreeMap<DomainId, Domain>,
    /// Context table: device -> domain. A device is bound to at most one
    /// domain at a time.
    devices: BTreeMap<DeviceId, DomainId>,
    /// Devices in IOMMU passthrough (identity translation) mode with the
    /// device-visible permissions.
    passthrough: BTreeMap<DeviceId, Perms>,
    /// Interrupt remapping (MSI) enabled.
    interrupt_remapping: bool,
    /// Remapped MSI routes keyed by `(device, source vector)`.
    msi_routes: BTreeMap<(DeviceId, u8), MsiRoute>,
    /// Bounded fault queue (oldest dropped when full).
    faults: VecDeque<IommuFault>,
    faults_dropped: u64,
    next_domain_id: u32,
    stats: IommuStats,
}

impl IommuModel {
    /// Creates an empty model (no domain, no device binding).
    pub fn new() -> Self {
        Self::default()
    }

    // ------------------------------------------------------------------
    // Domains and context table
    // ------------------------------------------------------------------

    /// Creates a new address space.
    pub fn create_domain(&mut self) -> Result<DomainId, IommuError> {
        if self.domains.len() >= MAX_DOMAINS {
            return Err(IommuError::TooManyDomains);
        }
        // Identifiers are never reused during the lifetime of the model, so a
        // stale identifier can never alias a live domain.
        let id = loop {
            let candidate = self.next_domain_id;
            self.next_domain_id = self.next_domain_id.wrapping_add(1);
            if !self.domains.contains_key(&DomainId(candidate)) {
                break DomainId(candidate);
            }
        };
        self.domains.insert(id, Domain::default());
        Ok(id)
    }

    /// Number of live domains.
    pub fn domain_count(&self) -> usize {
        self.domains.len()
    }

    /// True when the domain exists.
    pub fn domain_exists(&self, domain: DomainId) -> bool {
        self.domains.contains_key(&domain)
    }

    /// Binds a device to a domain (context-table entry).
    ///
    /// A device can be bound to one domain only; unbind it first to move it.
    /// The domain must exist.
    pub fn bind_device(&mut self, domain: DomainId, device: DeviceId) -> Result<(), IommuError> {
        if !self.domains.contains_key(&domain) {
            return Err(IommuError::UnknownDomain);
        }
        if self.devices.contains_key(&device) || self.passthrough.contains_key(&device) {
            return Err(IommuError::AlreadyBound);
        }
        if self.devices.len() + self.passthrough.len() >= MAX_DEVICES {
            return Err(IommuError::QuotaExceeded);
        }
        self.devices.insert(device, domain);
        Ok(())
    }

    /// Enables IOMMU passthrough for `device`: the device bypasses domain
    /// translation and every device-visible address below [`MAX_ADDRESS`] is
    /// identity-translated, subject to `perms`.
    ///
    /// A device already bound to a domain (or already in passthrough mode) is
    /// refused with [`IommuError::AlreadyBound`].
    pub fn enable_passthrough(
        &mut self,
        device: DeviceId,
        perms: Perms,
    ) -> Result<(), IommuError> {
        if self.devices.contains_key(&device) || self.passthrough.contains_key(&device) {
            return Err(IommuError::AlreadyBound);
        }
        if self.devices.len() + self.passthrough.len() >= MAX_DEVICES {
            return Err(IommuError::QuotaExceeded);
        }
        self.passthrough.insert(device, perms);
        Ok(())
    }

    /// Disables passthrough for `device`. Returns `true` when it was enabled.
    pub fn disable_passthrough(&mut self, device: DeviceId) -> bool {
        self.passthrough.remove(&device).is_some()
    }

    /// True when `device` is in passthrough mode.
    pub fn is_passthrough(&self, device: DeviceId) -> bool {
        self.passthrough.contains_key(&device)
    }

    /// Permissions granted to a passthrough device, if enabled.
    pub fn passthrough_perms(&self, device: DeviceId) -> Option<Perms> {
        self.passthrough.get(&device).copied()
    }

    /// Number of devices in passthrough mode.
    pub fn passthrough_count(&self) -> usize {
        self.passthrough.len()
    }

    /// Removes a context-table entry. Returns `true` when the device was
    /// bound.
    pub fn unbind_device(&mut self, device: DeviceId) -> bool {
        self.devices.remove(&device).is_some()
    }

    /// Domain a device is bound to, if any.
    pub fn domain_for_device(&self, device: DeviceId) -> Option<DomainId> {
        self.devices.get(&device).copied()
    }

    /// Number of bound devices (context-table and passthrough).
    pub fn device_count(&self) -> usize {
        self.devices.len() + self.passthrough.len()
    }

    /// Destroys a domain and every device binding that points to it.
    ///
    /// Returns `true` when the domain existed.
    pub fn destroy_domain(&mut self, domain: DomainId) -> bool {
        if self.domains.remove(&domain).is_none() {
            return false;
        }
        self.devices.retain(|_, bound| *bound != domain);
        true
    }

    /// Removes every mapping of every domain, keeping domains and device
    /// bindings. Diagnostics counters are cumulative and are not reset.
    pub fn clear(&mut self) {
        for domain in self.domains.values_mut() {
            domain.leaves.clear();
        }
    }

    /// Destroys the whole model: domains, device bindings, counters and
    /// identifier allocation state. The model can be reused afterwards.
    pub fn destroy(&mut self) {
        self.domains.clear();
        self.devices.clear();
        self.passthrough.clear();
        self.interrupt_remapping = false;
        self.msi_routes.clear();
        self.faults.clear();
        self.faults_dropped = 0;
        self.next_domain_id = 0;
        self.stats = IommuStats::default();
    }

    /// Enables or disables interrupt remapping (MSI translation).
    pub fn set_interrupt_remapping(&mut self, enabled: bool) {
        self.interrupt_remapping = enabled;
    }

    /// True when interrupt remapping is enabled.
    pub const fn interrupt_remapping_enabled(&self) -> bool {
        self.interrupt_remapping
    }

    /// Installs/updates the MSI route of `(device, vector)`.
    pub fn map_msi(
        &mut self,
        device: DeviceId,
        vector: u8,
        route: MsiRoute,
    ) -> Result<(), IommuError> {
        if vector == 0 || vector == 0xFF {
            return Err(IommuError::InvalidRange);
        }
        if !self.msi_routes.contains_key(&(device, vector))
            && self.msi_routes.len() >= MAX_MSI_ROUTES
        {
            return Err(IommuError::QuotaExceeded);
        }
        self.msi_routes.insert((device, vector), route);
        Ok(())
    }

    /// Removes one MSI route. Returns `true` when it existed.
    pub fn unmap_msi(&mut self, device: DeviceId, vector: u8) -> bool {
        self.msi_routes.remove(&(device, vector)).is_some()
    }

    /// Translates a source MSI `(device, vector)` into its remapped route.
    ///
    /// Returns `None` and queues an [`FaultKind::Interrupt`] fault when
    /// remapping is enabled but no route exists.
    pub fn translate_msi(&mut self, device: DeviceId, vector: u8) -> Option<MsiRoute> {
        if let Some(route) = self.msi_routes.get(&(device, vector)) {
            return Some(*route);
        }
        self.push_fault(IommuFault {
            device,
            iova: u64::from(vector),
            access: None,
            kind: FaultKind::Interrupt,
        });
        None
    }

    fn push_fault(&mut self, fault: IommuFault) {
        if self.faults.len() >= MAX_FAULTS {
            self.faults.pop_front();
            self.faults_dropped = self.faults_dropped.saturating_add(1);
        }
        self.faults.push_back(fault);
    }

    /// Pops the oldest queued fault record.
    pub fn next_fault(&mut self) -> Option<IommuFault> {
        self.faults.pop_front()
    }

    /// Number of queued fault records.
    pub fn queued_faults(&self) -> usize {
        self.faults.len()
    }

    /// Number of fault records dropped because the queue was full.
    pub const fn faults_dropped(&self) -> u64 {
        self.faults_dropped
    }

    // ------------------------------------------------------------------
    // Mapping
    // ------------------------------------------------------------------

    /// Maps `len` device-visible bytes (4 KiB granularity) to host memory.
    ///
    /// Identity maps are allowed (`gpa == hpa`). The whole range must be
    /// aligned, unallocated and within the reserved page quota; the operation
    /// is all-or-nothing. Returns the number of 4 KiB pages mapped.
    pub fn map(
        &mut self,
        domain: DomainId,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
    ) -> Result<u64, IommuError> {
        let (end, _) = validate_range(gpa, hpa, len)?;
        let pages = len / PAGE_SIZE;
        let domain_state = self
            .domains
            .get_mut(&domain)
            .ok_or(IommuError::UnknownDomain)?;

        let entries = usize::try_from(pages).map_err(|_| IommuError::QuotaExceeded)?;
        let new_entries = domain_state
            .entries()
            .checked_add(entries)
            .ok_or(IommuError::QuotaExceeded)?;
        if new_entries > MAX_ENTRIES_PER_DOMAIN {
            return Err(IommuError::QuotaExceeded);
        }
        if domain_state.conflicts(gpa, end) {
            return Err(IommuError::Overlap);
        }
        for page in 0..pages {
            let gpa_page = gpa + page * PAGE_SIZE;
            let hpa_page = hpa + page * PAGE_SIZE;
            let leaf = Leaf::new(hpa_page, LeafSize::Page4K, perms)?;
            domain_state.leaves.insert(gpa_page, leaf);
        }
        self.stats.note_mapped(pages);
        Ok(pages)
    }

    /// Maps `len` device-visible bytes with 2 MiB leaves.
    ///
    /// Both addresses and the length must be 2 MiB aligned/multiples, and the
    /// range must not overlap an existing leaf (including 4 KiB leaves).
    /// Returns the number of 4 KiB pages covered.
    pub fn map_2m(
        &mut self,
        domain: DomainId,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
    ) -> Result<u64, IommuError> {
        let (end, _) = validate_range(gpa, hpa, len)?;
        if gpa % LARGE_PAGE_SIZE != 0 || hpa % LARGE_PAGE_SIZE != 0 || len % LARGE_PAGE_SIZE != 0 {
            return Err(IommuError::InvalidRange);
        }
        let frames = len / LARGE_PAGE_SIZE;
        let domain_state = self
            .domains
            .get_mut(&domain)
            .ok_or(IommuError::UnknownDomain)?;
        let entries = usize::try_from(frames).map_err(|_| IommuError::QuotaExceeded)?;
        let new_entries = domain_state
            .entries()
            .checked_add(entries)
            .ok_or(IommuError::QuotaExceeded)?;
        if new_entries > MAX_ENTRIES_PER_DOMAIN {
            return Err(IommuError::QuotaExceeded);
        }
        if domain_state.conflicts(gpa, end) {
            return Err(IommuError::Overlap);
        }
        for frame in 0..frames {
            let gpa_leaf = gpa + frame * LARGE_PAGE_SIZE;
            let hpa_leaf = hpa + frame * LARGE_PAGE_SIZE;
            let leaf = Leaf::new(hpa_leaf, LeafSize::Page2M, perms)?;
            domain_state.leaves.insert(gpa_leaf, leaf);
        }
        let pages = len / PAGE_SIZE;
        self.stats.note_mapped(pages);
        Ok(pages)
    }

    /// Removes `len` bytes previously mapped by 4 KiB leaves.
    ///
    /// The range must be entirely covered by 4 KiB leaves of this domain; a
    /// range covered by a 2 MiB leaf is refused with
    /// [`IommuError::NotMapped`] (use [`Self::unmap_2m`]). All-or-nothing:
    /// on error nothing is removed. Returns the number of pages unmapped.
    pub fn unmap(&mut self, domain: DomainId, gpa: u64, len: u64) -> Result<u64, IommuError> {
        let _ = validate_range(gpa, gpa, len)?;
        let pages = len / PAGE_SIZE;
        let domain_state = self
            .domains
            .get_mut(&domain)
            .ok_or(IommuError::UnknownDomain)?;
        for page in 0..pages {
            let gpa_page = gpa + page * PAGE_SIZE;
            match domain_state.leaves.get(&gpa_page) {
                Some(leaf) if leaf.size == LeafSize::Page4K => {}
                _ => return Err(IommuError::NotMapped),
            }
        }
        for page in 0..pages {
            let gpa_page = gpa + page * PAGE_SIZE;
            domain_state.leaves.remove(&gpa_page);
        }
        self.stats.note_unmapped(pages);
        Ok(pages)
    }

    /// Removes `len` bytes previously mapped by 2 MiB leaves.
    ///
    /// Alignment and all-or-nothing semantics are the same as [`Self::unmap`].
    pub fn unmap_2m(&mut self, domain: DomainId, gpa: u64, len: u64) -> Result<u64, IommuError> {
        let _ = validate_range(gpa, gpa, len)?;
        if gpa % LARGE_PAGE_SIZE != 0 || len % LARGE_PAGE_SIZE != 0 {
            return Err(IommuError::InvalidRange);
        }
        let frames = len / LARGE_PAGE_SIZE;
        let domain_state = self
            .domains
            .get_mut(&domain)
            .ok_or(IommuError::UnknownDomain)?;
        for frame in 0..frames {
            let gpa_leaf = gpa + frame * LARGE_PAGE_SIZE;
            match domain_state.leaves.get(&gpa_leaf) {
                Some(leaf) if leaf.size == LeafSize::Page2M => {}
                _ => return Err(IommuError::NotMapped),
            }
        }
        for frame in 0..frames {
            let gpa_leaf = gpa + frame * LARGE_PAGE_SIZE;
            domain_state.leaves.remove(&gpa_leaf);
        }
        let pages = len / PAGE_SIZE;
        self.stats.note_unmapped(pages);
        Ok(pages)
    }

    // ------------------------------------------------------------------
    // Translation
    // ------------------------------------------------------------------

    /// Translates one device-visible address inside a domain.
    ///
    /// Returns `None` when the address is not mapped in that domain. A device
    /// bound to another domain can never observe this mapping: the domain is
    /// an explicit parameter and no fallback exists.
    ///
    /// Permissions are **not** checked: a read-only leaf still translates.
    /// This is intended for diagnostics; a caller that acts on the result of
    /// a device access must use [`Self::translate_access`] instead.
    pub fn translate(&mut self, domain: DomainId, gpa: u64) -> Option<u64> {
        translate_in(&self.domains, domain, gpa, None, &mut self.stats)
    }

    /// Translates one device-visible address for one device access.
    ///
    /// Returns `None` when the address is not mapped or when the resolving
    /// leaf does not allow `access`; both are counted as a fault.
    pub fn translate_access(
        &mut self,
        domain: DomainId,
        gpa: u64,
        access: Access,
    ) -> Option<u64> {
        translate_in(&self.domains, domain, gpa, Some(access), &mut self.stats)
    }

    /// Translates one device-visible address through the context table.
    ///
    /// The device must be bound to a live domain and the address mapped in
    /// it. An unbound device, a destroyed domain or an unmapped address all
    /// return `None` (counted as a fault).
    ///
    /// Like [`Self::translate`], permissions are not checked; use
    /// [`Self::translate_device_access`] for a permission-checked variant.
    pub fn translate_device(&mut self, device: DeviceId, gpa: u64) -> Option<u64> {
        if self.passthrough.contains_key(&device) {
            if gpa >= MAX_ADDRESS {
                self.stats.note_fault();
                return None;
            }
            self.stats.note_translation();
            return Some(gpa);
        }
        let domain = match self.devices.get(&device).copied() {
            Some(domain) if self.domains.contains_key(&domain) => domain,
            _ => {
                self.stats.note_fault();
                self.push_fault(IommuFault {
                    device,
                    iova: gpa,
                    access: None,
                    kind: FaultKind::UnknownDevice,
                });
                return None;
            }
        };
        if self.domains.get(&domain).and_then(|state| state.find(gpa)).is_none() {
            self.stats.note_fault();
            self.push_fault(IommuFault {
                device,
                iova: gpa,
                access: None,
                kind: FaultKind::Translation,
            });
            return None;
        }
        translate_in(&self.domains, domain, gpa, None, &mut self.stats)
    }

    /// Permission-checked counterpart of [`Self::translate_device`].
    ///
    /// Returns `None` (counted as a fault) when the device is unbound, its
    /// domain is gone, the address is unmapped, or the leaf does not allow
    /// `access`.
    pub fn translate_device_access(
        &mut self,
        device: DeviceId,
        gpa: u64,
        access: Access,
    ) -> Option<u64> {
        if let Some(perms) = self.passthrough.get(&device).copied() {
            if gpa >= MAX_ADDRESS || !access.allowed_by(perms) {
                self.stats.note_fault();
                return None;
            }
            self.stats.note_translation();
            return Some(gpa);
        }
        let domain = match self.devices.get(&device).copied() {
            Some(domain) if self.domains.contains_key(&domain) => domain,
            _ => {
                self.stats.note_fault();
                self.push_fault(IommuFault {
                    device,
                    iova: gpa,
                    access: Some(access),
                    kind: FaultKind::UnknownDevice,
                });
                return None;
            }
        };
        let Some((_, leaf)) = self.domains.get(&domain).and_then(|state| state.find(gpa)) else {
            self.stats.note_fault();
            self.push_fault(IommuFault {
                device,
                iova: gpa,
                access: Some(access),
                kind: FaultKind::Translation,
            });
            return None;
        };
        if !access.allowed_by(leaf.perms) {
            self.stats.note_fault();
            self.push_fault(IommuFault {
                device,
                iova: gpa,
                access: Some(access),
                kind: FaultKind::Permission,
            });
            return None;
        }
        translate_in(&self.domains, domain, gpa, Some(access), &mut self.stats)
    }

    /// Detailed translation through the device's bound domain.
    ///
    /// This is the per-device counterpart of [`Self::translate_entry`], useful
    /// for auditing the exact leaf and permissions selected by a device.
    pub fn translate_device_entry(
        &mut self,
        device: DeviceId,
        gpa: u64,
    ) -> Option<IommuTranslation> {
        if let Some(perms) = self.passthrough.get(&device).copied() {
            if gpa >= MAX_ADDRESS {
                self.stats.note_fault();
                return None;
            }
            self.stats.note_translation();
            return Some(IommuTranslation {
                hpa: gpa,
                size: LeafSize::Page4K,
                perms,
            });
        }
        let domain = match self.devices.get(&device).copied() {
            Some(domain) if self.domains.contains_key(&domain) => domain,
            _ => {
                self.stats.note_fault();
                return None;
            }
        };
        self.translate_entry(domain, gpa)
    }

    /// Detailed translation: host address, leaf size and permissions.
    pub fn translate_entry(&mut self, domain: DomainId, gpa: u64) -> Option<IommuTranslation> {
        let (base, leaf) = match self.domains.get(&domain) {
            Some(state) => match state.find(gpa) {
                Some(found) => found,
                None => {
                    self.stats.note_fault();
                    return None;
                }
            },
            None => {
                self.stats.note_fault();
                return None;
            }
        };
        self.stats.note_translation();
        Some(IommuTranslation {
            hpa: leaf.hpa + (gpa - base),
            size: leaf.size,
            perms: leaf.perms,
        })
    }

    // ------------------------------------------------------------------
    // Inspection
    // ------------------------------------------------------------------

    /// Number of leaves installed in a domain.
    pub fn mapped_entries(&self, domain: DomainId) -> Option<usize> {
        self.domains.get(&domain).map(Domain::entries)
    }

    /// Number of 4 KiB pages covered by the leaves of a domain.
    pub fn mapped_pages(&self, domain: DomainId) -> Option<u64> {
        self.domains.get(&domain).map(Domain::pages)
    }

    /// Deterministic snapshot of the leaves of a domain, sorted by address.
    ///
    /// The order is the `BTreeMap` order (ascending device-visible address),
    /// so two models fed the same operations produce byte-identical
    /// snapshots. Returns `None` for an unknown domain.
    pub fn entries(&self, domain: DomainId) -> Option<Vec<IommuEntry>> {
        let state = self.domains.get(&domain)?;
        Some(
            state
                .leaves
                .iter()
                .map(|(gpa, leaf)| IommuEntry {
                    gpa: *gpa,
                    hpa: leaf.hpa,
                    size: leaf.size,
                    perms: leaf.perms,
                })
                .collect(),
        )
    }

    /// Deterministic leaf snapshot for the domain bound to `device`.
    ///
    /// Returns `None` for an unbound device or a stale binding to a destroyed
    /// domain. The snapshot is identical to querying that domain directly.
    pub fn entries_for_device(&self, device: DeviceId) -> Option<Vec<IommuEntry>> {
        if self.passthrough.contains_key(&device) {
            return Some(Vec::new());
        }
        let domain = self.devices.get(&device).copied()?;
        self.entries(domain)
    }

    /// Cumulative diagnostics.
    pub const fn stats(&self) -> IommuStats {
        self.stats
    }

    /// Captures the complete state: domains and leaves, context-table
    /// bindings, passthrough devices, identifier allocator and counters.
    pub fn snapshot(&self) -> IommuSnapshot {
        let domains = self
            .domains
            .iter()
            .map(|(id, domain)| IommuDomainSnapshot {
                id: *id,
                entries: domain
                    .leaves
                    .iter()
                    .map(|(gpa, leaf)| IommuEntry {
                        gpa: *gpa,
                        hpa: leaf.hpa,
                        size: leaf.size,
                        perms: leaf.perms,
                    })
                    .collect(),
            })
            .collect();
        IommuSnapshot {
            domains,
            devices: self
                .devices
                .iter()
                .map(|(device, domain)| (*device, *domain))
                .collect(),
            passthrough: self
                .passthrough
                .iter()
                .map(|(device, perms)| (*device, *perms))
                .collect(),
            next_domain_id: self.next_domain_id,
            stats: self.stats,
            interrupt_remapping: self.interrupt_remapping,
            msi_routes: self
                .msi_routes
                .iter()
                .map(|((device, vector), route)| (*device, *vector, *route))
                .collect(),
            faults: self.faults.iter().copied().collect(),
            faults_dropped: self.faults_dropped,
        }
    }

    /// Rebuilds a model from a snapshot after validating every invariant
    /// (bounds, alignment, non-overlap, domain/device consistency).
    pub fn from_snapshot(snapshot: &IommuSnapshot) -> Result<Self, IommuError> {
        if snapshot.domains.len() > MAX_DOMAINS {
            return Err(IommuError::TooManyDomains);
        }
        if snapshot.devices.len() > MAX_DEVICES
            || snapshot.devices.len() + snapshot.passthrough.len() > MAX_DEVICES
        {
            return Err(IommuError::QuotaExceeded);
        }
        let mut domains: BTreeMap<DomainId, Domain> = BTreeMap::new();
        for domain_snapshot in &snapshot.domains {
            if domains.contains_key(&domain_snapshot.id) {
                return Err(IommuError::InvalidRange);
            }
            if domain_snapshot.entries.len() > MAX_ENTRIES_PER_DOMAIN {
                return Err(IommuError::QuotaExceeded);
            }
            let mut domain = Domain::default();
            for entry in &domain_snapshot.entries {
                let size = entry.size.bytes();
                if entry.gpa % size != 0 || entry.gpa.checked_add(size).map_or(true, |end| end > MAX_ADDRESS) {
                    return Err(IommuError::InvalidRange);
                }
                if domain.conflicts(entry.gpa, entry.gpa + size) {
                    return Err(IommuError::Overlap);
                }
                let leaf = Leaf::new(entry.hpa, entry.size, entry.perms)?;
                domain.leaves.insert(entry.gpa, leaf);
            }
            domains.insert(domain_snapshot.id, domain);
        }
        let mut devices: BTreeMap<DeviceId, DomainId> = BTreeMap::new();
        for &(device, domain) in &snapshot.devices {
            if !domains.contains_key(&domain) {
                return Err(IommuError::UnknownDomain);
            }
            if devices.contains_key(&device)
                || snapshot.passthrough.iter().any(|(passthrough, _)| *passthrough == device)
            {
                return Err(IommuError::AlreadyBound);
            }
            devices.insert(device, domain);
        }
        let mut passthrough: BTreeMap<DeviceId, Perms> = BTreeMap::new();
        for &(device, perms) in &snapshot.passthrough {
            if devices.contains_key(&device) || passthrough.contains_key(&device) {
                return Err(IommuError::AlreadyBound);
            }
            passthrough.insert(device, perms);
        }
        if snapshot.msi_routes.len() > MAX_MSI_ROUTES || snapshot.faults.len() > MAX_FAULTS {
            return Err(IommuError::QuotaExceeded);
        }
        let mut msi_routes = BTreeMap::new();
        for &(device, vector, route) in &snapshot.msi_routes {
            if vector == 0 || vector == 0xFF {
                return Err(IommuError::InvalidRange);
            }
            msi_routes.insert((device, vector), route);
        }
        Ok(Self {
            domains,
            devices,
            passthrough,
            interrupt_remapping: snapshot.interrupt_remapping,
            msi_routes,
            faults: snapshot.faults.iter().copied().collect(),
            faults_dropped: snapshot.faults_dropped,
            next_domain_id: snapshot.next_domain_id,
            stats: snapshot.stats,
        })
    }
}

fn translate_in(
    domains: &BTreeMap<DomainId, Domain>,
    domain: DomainId,
    gpa: u64,
    access: Option<Access>,
    stats: &mut IommuStats,
) -> Option<u64> {
    let state = match domains.get(&domain) {
        Some(state) => state,
        None => {
            stats.note_fault();
            return None;
        }
    };
    match state.find(gpa) {
        Some((base, leaf)) if access.map_or(true, |access| access.allowed_by(leaf.perms)) => {
            stats.note_translation();
            Some(leaf.hpa + (gpa - base))
        }
        _ => {
            stats.note_fault();
            None
        }
    }
}

/// Validates an aligned 4 KiB-granularity range.
fn validate_range(gpa: u64, hpa: u64, len: u64) -> Result<(u64, u64), IommuError> {
    if len == 0 || len % PAGE_SIZE != 0 {
        return Err(IommuError::InvalidRange);
    }
    if gpa % PAGE_SIZE != 0 || hpa % PAGE_SIZE != 0 {
        return Err(IommuError::InvalidRange);
    }
    let gpa_end = gpa.checked_add(len).ok_or(IommuError::InvalidRange)?;
    let hpa_end = hpa.checked_add(len).ok_or(IommuError::InvalidRange)?;
    if gpa_end > MAX_ADDRESS || hpa_end > MAX_HPA {
        return Err(IommuError::InvalidRange);
    }
    Ok((gpa_end, hpa_end))
}
