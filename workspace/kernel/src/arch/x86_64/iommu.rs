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

//! Intel VT-d backend (x86_64).
//!
//! Implements the legacy (non-scalable) translation path:
//! * DMAR/DRHD discovery and CAP/ECAP probing;
//! * shadow root/context/second-level tables (4 KiB, 2 MiB, 1 GiB leaves);
//! * queued invalidation (QI) with WAIT completion;
//! * interrupt-remapping table (IRTA/IRTE) and MSI doorbell allocation.
//!
//! Context entries follow the legacy format observed in ESXi
//! (`IOMMU-ANALYSE.md` §3.4): `TT = 00` (second-level translation), AGAW in
//! bits 6:4, domain id in the high qword bits 23:8.  QI descriptor types and
//! the IR doorbell formula follow §3.6/§3.7 of the same document.
//!
//! Activation remains gated by [`HARDWARE_ACTIVATION_ENABLED`]: the code is
//! complete but must be validated under QEMU `intel-iommu` before a boot path
//! may enable it.  Until then `is_ready()` is false, `SYS_IOMMU_ACTIVATE`
//! returns 0 and MSI stays on the physical path.

use alloc::{collections::BTreeMap, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use super::super::iommu::{Backend, Discovery, IommuError, MsiAllocation};
use crate::{
    hardware::iommu::{DmaProt, DomainId, MappingKind, Sbdf},
    memory,
    sync::SpinLock,
};

/// Flip only after QEMU/hardware validation of the activation path.
///
/// Enabled by the kernel feature `iommu-activate`, so a normal build keeps
/// translation disabled and the boot path unchanged.
pub const HARDWARE_ACTIVATION_ENABLED: bool = cfg!(feature = "iommu-activate");

/// Interrupt remapping is not enabled yet: MSI messages are still physical.
/// Enabling IRE without programming every device's IRTE would drop MSI.
pub const INTERRUPT_REMAPPING_ENABLED: bool = false;

// Register offsets from the DRHD register base.
const VTD_CAP: usize = 0x08;
const VTD_ECAP: usize = 0x10;
const VTD_GCMD: usize = 0x18;
const VTD_GSTS: usize = 0x1c;
const VTD_RTADDR: usize = 0x20;
const VTD_IQH: usize = 0x80;
const VTD_IQT: usize = 0x88;
const VTD_IQA: usize = 0x90;
const VTD_IRTA: usize = 0xb8;

const GCMD_SIRTP: u32 = 1 << 24;
const GCMD_IRE: u32 = 1 << 25;
const GCMD_QI: u32 = 1 << 26;
const GCMD_SRTP: u32 = 1 << 30;
const GCMD_TE: u32 = 1 << 31;

const GSTS_SIRTPS: u32 = 1 << 24;
const GSTS_IRES: u32 = 1 << 25;
const GSTS_QIES: u32 = 1 << 26;
const GSTS_RTPS: u32 = 1 << 30;
const GSTS_TES: u32 = 1 << 31;

const ECAP_QI: u64 = 1 << 1;
const ECAP_IR: u64 = 1 << 3;
const ECAP_PT: u64 = 1 << 5;
/// Scalable Mode Translation Support: changes QI descriptor size/layout to
/// 256-bit entries; this driver only implements the legacy format.
const ECAP_SMTS: u64 = 1 << 43;

const CAP_CM: u64 = 1 << 7;
const CAP_READ_DRAIN: u64 = 1 << 55;
const CAP_WRITE_DRAIN: u64 = 1 << 54;

/// Second-level page-table flags.
const SL_PRESENT: u64 = 1 << 0;
const SL_WRITE: u64 = 1 << 1;
const SL_SUPERPAGE: u64 = 1 << 7;
const SL_ADDR_MASK: u64 = 0x000f_ffff_ffff_f000;
/// 48-bit guest address width (AGAW = 0b010) used by context entries.
const IOVA_LIMIT: u64 = 1 << 48;
/// 52-bit physical address width represented by the second-level PTE mask.
const PHYS_LIMIT: u64 = 1 << 52;

/// QI descriptor types (ESXi `IOMMU-ANALYSE.md` §3.6).
const QI_CONTEXT: u64 = 1;
const QI_IOTLB: u64 = 2;
const QI_IRTE: u64 = 4;
const QI_WAIT: u64 = 5;
/// Granularity field for global context/IOTLB invalidation (bits 5:4).
const QI_GRAN_GLOBAL: u64 = 1 << 4;
/// WAIT descriptor status-write bit (bit 5).
const QI_WAIT_STATUS_WRITE: u64 = 1 << 5;
/// Register-based IOTLB invalidation (CM=0 fallback).
const DMA_TLB_IVT: u64 = 1 << 63;
const DMA_TLB_GLOBAL_FLUSH: u64 = 1 << 60;
const DMA_TLB_READ_DRAIN: u64 = 1 << 49;
const DMA_TLB_WRITE_DRAIN: u64 = 1 << 48;
const DMA_CCMD_ICC: u64 = 1 << 63;
const DMA_CCMD_GLOBAL_INVL: u64 = 1 << 61;

const QI_ENTRIES: usize = 256;
const QI_SIZE_BYTES: usize = QI_ENTRIES * 16;

/// Number of 128-bit IRTEs (one 4 KiB page).
const IRTE_COUNT: usize = 256;

struct Qi {
    /// Physical address of the 4 KiB descriptor ring.
    queue: u64,
    /// Physical address of the WAIT status word.
    status: u64,
    /// MMIO base of the owning unit.
    register_base: u64,
    index: AtomicU16,
}

impl Qi {
    fn submit(&self, qw0: u64, qw1: u64) {
        let index = self.index.load(Ordering::Acquire) as usize;
        // SAFETY: the ring is a 4 KiB page owned by this unit and `index`
        // is always < QI_ENTRIES.
        unsafe {
            let base = memory::phys_to_virt(self.queue) as *mut u64;
            core::ptr::write_volatile(base.add(index * 2), qw0);
            core::ptr::write_volatile(base.add(index * 2 + 1), qw1);
        }
        core::sync::atomic::fence(Ordering::Release);
        let next = (index + 1) % QI_ENTRIES;
        self.index.store(next as u16, Ordering::Release);
        // Tail is a byte offset; it wraps to 0 after the last descriptor.
        let tail = ((next * 16) & (QI_SIZE_BYTES - 1)) as u64;
        // SAFETY: MMIO write to this unit's IQT register.
        unsafe {
            core::ptr::write_volatile((self.register_base as usize + VTD_IQT) as *mut u64, tail);
        }
    }

    fn wait(&self) -> bool {
        // Status word: set to ~0, ask the unit to write 0 on completion.
        // SAFETY: `status` is a 4 KiB page owned by this unit.
        unsafe {
            core::ptr::write_volatile(memory::phys_to_virt(self.status) as *mut u32, u32::MAX);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        // WAIT descriptor: type 5, SW=1 (bit 5), status data 0, status address.
        self.submit(QI_WAIT | QI_WAIT_STATUS_WRITE, self.status);
        for _ in 0..20_000_000 {
            // SAFETY: as above.
            let value = unsafe {
                core::ptr::read_volatile(memory::phys_to_virt(self.status) as *const u32)
            };
            if value == 0 {
                return true;
            }
            core::hint::spin_loop();
        }
        log::warn!("[IOMMU] QI WAIT timeout");
        false
    }
}

struct Unit {
    segment: u16,
    #[allow(dead_code)]
    register_base: u64,
    virt: u64,
    cap: u64,
    ecap: u64,
    qi: Option<Qi>,
}

struct DomainShadow {
    slpt: u64,
    /// Device this domain id was last assigned to. Domain ids are recycled by
    /// the software layer; a new owner must never inherit the old shadow
    /// table (contexts for the retired device still point at it).
    owner: Sbdf,
}

struct IrTable {
    phys: u64,
    used: [u64; 4],
}

impl IrTable {
    fn alloc(&mut self) -> Option<usize> {
        for word in 0..self.used.len() {
            let free = !self.used[word];
            if free != 0 {
                let bit = free.trailing_zeros() as usize;
                self.used[word] |= 1u64 << bit;
                return Some(word * 64 + bit);
            }
        }
        None
    }

    fn is_used(&self, index: usize) -> bool {
        index < IRTE_COUNT && (self.used[index / 64] & (1u64 << (index % 64))) != 0
    }

    fn free(&mut self, index: usize) {
        if index < IRTE_COUNT {
            self.used[index / 64] &= !(1u64 << (index % 64));
        }
    }
}

struct VtdState {
    root: u64,
    context_tables: BTreeMap<u8, u64>,
    domains: BTreeMap<DomainId, DomainShadow>,
    units: Vec<Unit>,
    ir: Option<IrTable>,
}

static STATE: SpinLock<Option<VtdState>> = SpinLock::new(None);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static IR_ACTIVE: AtomicBool = AtomicBool::new(false);
static DISCOVERY: SpinLock<Option<Discovery>> = SpinLock::new(None);

struct VtdBackend;

static VTD: VtdBackend = VtdBackend;

impl Backend for VtdBackend {
    fn name(&self) -> &'static str {
        "vt-d"
    }

    fn is_ready(&self) -> bool {
        HARDWARE_ACTIVATION_ENABLED && STATE.lock().is_some()
    }

    fn activate(&self) -> Result<(), IommuError> {
        if ACTIVE.load(Ordering::Acquire) {
            return Ok(());
        }
        if !HARDWARE_ACTIVATION_ENABLED {
            return Err(IommuError::NotReady);
        }

        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(IommuError::NotPresent)?;
        if state.units.is_empty() {
            return Err(IommuError::NotPresent);
        }

        if let Err(err) = activate_locked(state) {
            // Fail closed: leave no unit partially translating after an
            // activation error.
            for unit in &state.units {
                mmio_write32(unit.virt, VTD_GCMD, 0);
            }
            ACTIVE.store(false, Ordering::Release);
            IR_ACTIVE.store(false, Ordering::Release);
            return Err(err);
        }

        ACTIVE.store(true, Ordering::Release);
        log::info!(
            "[IOMMU] VT-d translation enabled on {} unit(s), IR={}",
            state.units.len(),
            IR_ACTIVE.load(Ordering::Acquire)
        );
        Ok(())
    }

    fn invalidate_domain(&self, domain: DomainId) {
        if !ACTIVE.load(Ordering::Acquire) {
            return;
        }
        if let Some(state) = STATE.lock().as_ref() {
            if state.domains.contains_key(&domain) {
                for unit in &state.units {
                    if let Err(err) = flush_unit(unit, false, true) {
                        log::warn!("[IOMMU] invalidate_domain flush failed: {:?}", err);
                    }
                }
            }
        }
    }

    fn map(
        &self,
        domain: DomainId,
        sbdf: Sbdf,
        iova: u64,
        phys: u64,
        len: u64,
        prot: DmaProt,
        kind: MappingKind,
    ) -> Result<(), IommuError> {
        validate_sbdf(sbdf)?;
        validate_mapping_range(iova, phys, len, kind)?;
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(IommuError::NotPresent)?;

        let context = match state.context_tables.get(&sbdf.bus) {
            Some(context) => *context,
            None => {
                let context = alloc_zeroed_table()?;
                state.context_tables.insert(sbdf.bus, context);
                install_root_entry(state.root, sbdf.bus, context)?;
                context
            }
        };
        let slpt = match state.domains.get(&domain) {
            Some(shadow) if shadow.owner == sbdf => shadow.slpt,
            Some(shadow) => {
                // Domain id recycled for a different device. The retired
                // device's context entry still points at the old shadow
                // table: wipe it so the stale context sees no translations,
                // then install a fresh private shadow for the new owner.
                let old_slpt = shadow.slpt;
                zero_table(old_slpt);
                let slpt = alloc_zeroed_table()?;
                state
                    .domains
                    .insert(domain, DomainShadow { slpt, owner: sbdf });
                slpt
            }
            None => {
                let slpt = alloc_zeroed_table()?;
                state
                    .domains
                    .insert(domain, DomainShadow { slpt, owner: sbdf });
                slpt
            }
        };

        // Install the leaves first, then publish the context entry so the
        // device can never observe a half-built table once the context
        // cache is invalidated below.
        let mut offset = 0u64;
        while offset < len {
            if let Err(err) = install_leaf(slpt, iova + offset, phys + offset, kind, prot) {
                let mut done = 0u64;
                while done < offset {
                    let _ = clear_leaf(slpt, iova + done, kind);
                    done += kind.size();
                }
                return Err(err);
            }
            offset += kind.size();
        }

        install_context_entry(context, sbdf, domain, slpt)?;

        if ACTIVE.load(Ordering::Acquire) {
            for unit in &state.units {
                flush_unit(unit, true, true)?;
            }
        }
        Ok(())
    }

    fn unmap(
        &self,
        domain: DomainId,
        _sbdf: Sbdf,
        iova: u64,
        len: u64,
        kind: MappingKind,
    ) -> Result<(), IommuError> {
        validate_iova_range(iova, len, kind)?;
        let guard = STATE.lock();
        let state = guard.as_ref().ok_or(IommuError::NotPresent)?;
        let shadow = state
            .domains
            .get(&domain)
            .ok_or(IommuError::InvalidDomain)?;

        let mut offset = 0u64;
        while offset < len {
            clear_leaf(shadow.slpt, iova + offset, kind)?;
            offset += kind.size();
        }

        if ACTIVE.load(Ordering::Acquire) {
            for unit in &state.units {
                flush_unit(unit, false, true)?;
            }
        }
        Ok(())
    }

    fn interrupt_remapping(&self) -> bool {
        STATE
            .lock()
            .as_ref()
            .map(|state| state.units.iter().any(|unit| unit.ecap & ECAP_IR != 0))
            .unwrap_or(false)
    }

    fn interrupt_remapping_active(&self) -> bool {
        IR_ACTIVE.load(Ordering::Acquire)
    }

    fn allocate_msi(&self, sbdf: Sbdf, vector: u8) -> Result<MsiAllocation, IommuError> {
        if !IR_ACTIVE.load(Ordering::Acquire) {
            return Err(IommuError::NotReady);
        }
        validate_sbdf(sbdf)?;
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(IommuError::NotPresent)?;
        let ir = state.ir.as_mut().ok_or(IommuError::NotReady)?;
        let index = ir.alloc().ok_or(IommuError::Hardware)?;
        let lapic = crate::arch::x86_64::apic::lapic_id();
        write_irte(ir, index, sbdf, vector, lapic);
        let flush = (|| -> Result<(), IommuError> {
            for unit in &state.units {
                if unit.ecap & ECAP_IR != 0 {
                    qi_flush_ir(unit)?;
                }
            }
            Ok(())
        })();
        if let Err(err) = flush {
            if let Some(ir) = state.ir.as_mut() {
                ir.free(index);
            }
            return Err(err);
        }
        // ESXi doorbell: 0xFEE00018 | ((index * 32) & 0xFFFE0), data = 0.
        let address = 0xFEE0_0018u64 | (((index as u64) * 32) & 0xFFFE0);
        Ok(MsiAllocation {
            cookie: index as u32 + 1,
            address,
            data: 0,
        })
    }

    fn free_msi(&self, cookie: u32) -> Result<(), IommuError> {
        if cookie == 0 {
            return Err(IommuError::InvalidDomain);
        }
        let index = (cookie - 1) as usize;
        let mut guard = STATE.lock();
        let state = guard.as_mut().ok_or(IommuError::NotPresent)?;
        let phys = state.ir.as_ref().ok_or(IommuError::NotReady)?.phys;
        if index >= IRTE_COUNT {
            return Err(IommuError::InvalidDomain);
        }
        if !state
            .ir
            .as_ref()
            .map(|ir| ir.is_used(index))
            .unwrap_or(false)
        {
            return Err(IommuError::InvalidDomain);
        }
        // Clear the IRTE first, then flush the IR caches.
        // SAFETY: the IR table is a 4 KiB page and index < IRTE_COUNT.
        unsafe {
            let base = memory::phys_to_virt(phys) as *mut u64;
            core::ptr::write_volatile(base.add(index * 2), 0);
            core::ptr::write_volatile(base.add(index * 2 + 1), 0);
        }
        for unit in &state.units {
            if unit.ecap & ECAP_IR != 0 {
                qi_flush_ir(unit)?;
            }
        }
        if let Some(ir) = state.ir.as_mut() {
            ir.free(index);
        }
        Ok(())
    }
}

/// Activate translation on every unit; caller holds [`STATE`].
fn activate_locked(state: &mut VtdState) -> Result<(), IommuError> {
    // Clear residual state (ESXi `VTDIommuPrecheckAndCleanup`).
    for unit in &mut state.units {
        if unit.ecap & ECAP_SMTS != 0 {
            log::warn!(
                "[IOMMU] unit seg={} reports ECAP.SMTS: scalable-mode QI layout unsupported",
                unit.segment
            );
            return Err(IommuError::Unsupported);
        }
        mmio_write32(unit.virt, VTD_GCMD, 0);
        if !wait_gsts_clear(unit.virt) {
            return Err(IommuError::Hardware);
        }
        // Queued invalidation is mandatory when CM=1.
        if unit.ecap & ECAP_QI != 0 {
            qi_setup(unit)?;
        } else if unit.cap & CAP_CM != 0 {
            log::warn!(
                "[IOMMU] unit seg={} requires QI (CM=1) but ECAP.QI is absent",
                unit.segment
            );
            return Err(IommuError::Unsupported);
        }
    }

    // Root table, then context-entry translation.
    // Devices that are not migrated yet get a pass-through context entry
    // so GPU/USB/virtio keep using physical DMA instead of faulting.
    install_passthrough_contexts(state)?;
    for unit in &mut state.units {
        mmio_write64(unit.virt, VTD_RTADDR, state.root);
        mmio_write32(
            unit.virt,
            VTD_GCMD,
            mmio_read32(unit.virt, VTD_GCMD) | GCMD_SRTP,
        );
        if !wait_bits(unit.virt, VTD_GSTS, GSTS_RTPS) {
            return Err(IommuError::Hardware);
        }
    }

    // Optional interrupt remapping (kept off until every MSI is an IRTE).
    if INTERRUPT_REMAPPING_ENABLED && state.units.iter().any(|unit| unit.ecap & ECAP_IR != 0) {
        match ir_enable(state) {
            Ok(()) => IR_ACTIVE.store(true, Ordering::Release),
            Err(err) => log::warn!("[IOMMU] interrupt remapping unavailable: {:?}", err),
        }
    }

    // Finally enable DMA translation.
    for unit in &mut state.units {
        mmio_write32(
            unit.virt,
            VTD_GCMD,
            mmio_read32(unit.virt, VTD_GCMD) | GCMD_TE,
        );
        if !wait_bits(unit.virt, VTD_GSTS, GSTS_TES) {
            log::error!("[IOMMU] unit seg={} refused TE", unit.segment);
            return Err(IommuError::Hardware);
        }
        flush_unit(unit, true, true)?;
    }
    Ok(())
}

// =============================================================================
// Discovery
// =============================================================================

/// Parse the DMAR, probe the units and build the shadow root table.
pub fn init() -> Discovery {
    let Some(dmar) = crate::acpi::get_dmar() else {
        *DISCOVERY.lock() = Some(Discovery::absent());
        return Discovery::absent();
    };

    let units = match dmar.drhds() {
        Ok(units) => units,
        Err(err) => {
            log::warn!("[IOMMU] DMAR DRHD parse error: {:?}", err);
            Vec::new()
        }
    };

    let mut probed = Vec::new();
    for unit in &units {
        let virt = match map_mmio(unit.register_base) {
            Some(virt) => virt,
            None => continue,
        };
        let cap = mmio_read64(virt, VTD_CAP);
        let ecap = mmio_read64(virt, VTD_ECAP);
        log::info!(
            "[IOMMU] DRHD seg={} base={:#x} include_all={} scopes={} cap={:#x} ecap={:#x}",
            unit.segment,
            unit.register_base,
            unit.include_pci_all(),
            unit.scopes.len(),
            cap,
            ecap
        );
        probed.push(Unit {
            segment: unit.segment,
            register_base: unit.register_base,
            virt,
            cap,
            ecap,
            qi: None,
        });
    }

    let mut ready = false;
    match alloc_zeroed_table() {
        Ok(root) => {
            let state = VtdState {
                root,
                context_tables: BTreeMap::new(),
                domains: BTreeMap::new(),
                units: probed,
                ir: None,
            };
            ready = !state.units.is_empty();
            *STATE.lock() = Some(state);
            log::info!(
                "[IOMMU] VT-d shadow root at {:#x} ({} unit(s), activation {})",
                root,
                ready as u8,
                if HARDWARE_ACTIVATION_ENABLED {
                    "enabled"
                } else {
                    "locked"
                }
            );
        }
        Err(err) => {
            log::warn!("[IOMMU] cannot allocate VT-d root table: {:?}", err);
            *STATE.lock() = None;
        }
    }

    let discovery = Discovery {
        present: true,
        ready: ready && HARDWARE_ACTIVATION_ENABLED,
        backend: "vt-d",
        units: units.len() as u32,
        rmrrs: dmar.rmrrs().map(|v| v.len()).unwrap_or(0) as u32,
        atsrs: dmar.atsrs().map(|v| v.len()).unwrap_or(0) as u32,
        host_address_width: dmar.host_address_width(),
        intr_remap: dmar.intr_remap_supported(),
        x2apic_opt_out: dmar.x2apic_opt_out(),
    };
    *DISCOVERY.lock() = Some(discovery);
    discovery
}

/// Summary recorded by [`init`].
pub fn discovery() -> Discovery {
    DISCOVERY
        .lock()
        .as_ref()
        .copied()
        .unwrap_or_else(Discovery::absent)
}

/// Backend handle, available only when a DMAR was found.
pub fn backend() -> Option<&'static dyn Backend> {
    let present = DISCOVERY
        .lock()
        .as_ref()
        .map(|discovery| discovery.present)
        .unwrap_or(false);
    if present {
        Some(&VTD)
    } else {
        None
    }
}

// =============================================================================
// QI
// =============================================================================

fn qi_setup(unit: &mut Unit) -> Result<(), IommuError> {
    let queue = alloc_zeroed_table()?;
    let status = alloc_zeroed_table()?;
    let qi = Qi {
        queue,
        status,
        register_base: unit.virt,
        index: AtomicU16::new(0),
    };
    mmio_write64(unit.virt, VTD_IQT, 0);
    mmio_write64(unit.virt, VTD_IQA, queue);
    if mmio_read64(unit.virt, VTD_IQH) != 0 {
        return Err(IommuError::Hardware);
    }
    unit.qi = Some(qi);
    mmio_write32(
        unit.virt,
        VTD_GCMD,
        mmio_read32(unit.virt, VTD_GCMD) | GCMD_QI,
    );
    if !wait_bits(unit.virt, VTD_GSTS, GSTS_QIES) {
        return Err(IommuError::Hardware);
    }
    Ok(())
}

fn wait_gsts_clear(virt: u64) -> bool {
    for _ in 0..1_000_000 {
        let gsts = mmio_read32(virt, VTD_GSTS);
        if gsts & (GSTS_TES | GSTS_RTPS | GSTS_IRES | GSTS_QIES | GSTS_SIRTPS) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn qi_flush_ir(unit: &Unit) -> Result<(), IommuError> {
    if let Some(qi) = &unit.qi {
        // Type 4 (IEC): S=0 selects global interrupt-entry cache invalidation.
        qi.submit(QI_IRTE, 0);
        if !qi.wait() {
            return Err(IommuError::Hardware);
        }
    }
    Ok(())
}

fn wait_reg_clear(virt: u64, offset: usize, mask: u64) -> bool {
    for _ in 0..1_000_000 {
        if mmio_read64(virt, offset) & mask == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn flush_unit(unit: &Unit, context: bool, iotlb: bool) -> Result<(), IommuError> {
    if let Some(qi) = &unit.qi {
        if context {
            // Granularity bits 5:4 = 1 (global).
            qi.submit(QI_CONTEXT | QI_GRAN_GLOBAL, 0);
        }
        if iotlb {
            // Granularity bits 5:4 = 1 (global).
            qi.submit(QI_IOTLB | QI_GRAN_GLOBAL, 0);
        }
        if context || iotlb {
            if !qi.wait() {
                return Err(IommuError::Hardware);
            }
        }
        return Ok(());
    }

    // Register-based invalidation fallback (only valid when CAP.CM=0).
    if context {
        const CCMD: usize = 0x28;
        mmio_write64(
            unit.virt,
            CCMD,
            DMA_CCMD_ICC | DMA_CCMD_GLOBAL_INVL,
        );
        if !wait_reg_clear(unit.virt, CCMD, DMA_CCMD_ICC) {
            return Err(IommuError::Hardware);
        }
    }
    if iotlb {
        // ECAP.IRO (bits 17:8) gives the IOTLB register block offset in
        // 16-byte units; the invalidate register is its second qword.
        let iotlb_offset = (((unit.ecap >> 8) & 0x3ff) as usize) * 16;
        if iotlb_offset == 0 {
            return Err(IommuError::Unsupported);
        }
        let mut value = DMA_TLB_IVT | DMA_TLB_GLOBAL_FLUSH;
        if unit.cap & CAP_READ_DRAIN != 0 {
            value |= DMA_TLB_READ_DRAIN;
        }
        if unit.cap & CAP_WRITE_DRAIN != 0 {
            value |= DMA_TLB_WRITE_DRAIN;
        }
        let reg = iotlb_offset + 8;
        mmio_write64(unit.virt, reg, value);
        if !wait_reg_clear(unit.virt, reg, DMA_TLB_IVT) {
            return Err(IommuError::Hardware);
        }
        // Granularity echoed in bits 58:57 must be global (1) or coarser.
        let result = mmio_read64(unit.virt, reg);
        if (result >> 57) & 3 == 0 {
            return Err(IommuError::Hardware);
        }
    }
    Ok(())
}

// =============================================================================
// IR
// =============================================================================

fn ir_enable(state: &mut VtdState) -> Result<(), IommuError> {
    let phys = alloc_zeroed_table()?;
    let x2apic = crate::arch::x86_64::apic::is_x2apic_enabled();

    for unit in &mut state.units {
        if unit.ecap & ECAP_IR == 0 {
            continue;
        }
        // One page = 256 IRTEs, so the size field is 0. EIME (bit 11) must
        // match the APIC mode, not the numeric width of the APIC ID.
        let irta = phys | if x2apic { 0x800 } else { 0 };
        mmio_write64(unit.virt, VTD_IRTA, irta);
        mmio_write32(
            unit.virt,
            VTD_GCMD,
            mmio_read32(unit.virt, VTD_GCMD) | GCMD_SIRTP,
        );
        if !wait_bits(unit.virt, VTD_GSTS, GSTS_SIRTPS) {
            return Err(IommuError::Hardware);
        }
        qi_flush_ir(unit)?;
        mmio_write32(
            unit.virt,
            VTD_GCMD,
            mmio_read32(unit.virt, VTD_GCMD) | GCMD_IRE,
        );
        if !wait_bits(unit.virt, VTD_GSTS, GSTS_IRES) {
            return Err(IommuError::Hardware);
        }
    }
    state.ir = Some(IrTable { phys, used: [0; 4] });
    Ok(())
}

fn write_irte(ir: &IrTable, index: usize, sbdf: Sbdf, vector: u8, lapic: u32) {
    let sid = ((sbdf.bus as u64) << 8) | ((sbdf.device as u64) << 3) | (sbdf.function as u64 & 0x7);
    let destination = lapic as u64;
    // Extended IRTE: P | SID | SQ | SVT=01 | vector | destination low.
    let qw0 = SL_PRESENT
        | (sid << 16)
        | (1u64 << 32)
        | (1u64 << 33)
        | ((vector as u64) << 40)
        | ((destination & 0xffff) << 48);
    let qw1 = (destination >> 16) & 0xffff_ffff;
    // SAFETY: the IR table is a zeroed 4 KiB page, index < 256.
    unsafe {
        let base = memory::phys_to_virt(ir.phys) as *mut u64;
        core::ptr::write_volatile(base.add(index * 2), qw0);
        core::ptr::write_volatile(base.add(index * 2 + 1), qw1);
    }
}

// =============================================================================
// Table helpers
// =============================================================================

fn alloc_zeroed_table() -> Result<u64, IommuError> {
    let frame = crate::sync::with_irqs_disabled(|token| memory::allocate_phys_contiguous(token, 0))
        .map_err(|_| IommuError::Hardware)?;
    let phys = frame.start_address.as_u64();
    let virt = memory::phys_to_virt(phys) as *mut u8;
    // SAFETY: the buddy allocator returned a full 4 KiB frame owned by us.
    unsafe {
        core::ptr::write_bytes(virt, 0, 4096);
    }
    Ok(phys)
}

fn map_mmio(base: u64) -> Option<u64> {
    const REG_SIZE: u64 = 0x10000;
    if base == 0 || base % 4096 != 0 || base.checked_add(REG_SIZE).is_none() {
        return None;
    }
    memory::paging::ensure_identity_map_range(base, REG_SIZE);
    Some(memory::phys_to_virt(base))
}

fn mmio_read32(virt: u64, offset: usize) -> u32 {
    debug_assert!(offset + 4 <= 0x10000 && offset % 4 == 0);
    // SAFETY: `virt` maps the unit register window (64 KiB).
    unsafe { core::ptr::read_volatile((virt as usize + offset) as *const u32) }
}

fn mmio_read64(virt: u64, offset: usize) -> u64 {
    debug_assert!(offset + 8 <= 0x10000 && offset % 8 == 0);
    // SAFETY: as above.
    unsafe { core::ptr::read_volatile((virt as usize + offset) as *const u64) }
}

fn mmio_write32(virt: u64, offset: usize, value: u32) {
    debug_assert!(offset + 4 <= 0x10000 && offset % 4 == 0);
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile((virt as usize + offset) as *mut u32, value) }
}

fn mmio_write64(virt: u64, offset: usize, value: u64) {
    debug_assert!(offset + 8 <= 0x10000 && offset % 8 == 0);
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile((virt as usize + offset) as *mut u64, value) }
}

fn wait_bits(virt: u64, offset: usize, mask: u32) -> bool {
    for _ in 0..1_000_000 {
        if mmio_read32(virt, offset) & mask == mask {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

unsafe fn table_read(phys: u64, index: usize) -> u64 {
    let ptr = memory::phys_to_virt(phys) as *const u64;
    // SAFETY: `phys` is a 4 KiB table owned by the backend.
    unsafe { core::ptr::read_volatile(ptr.add(index)) }
}

unsafe fn table_write(phys: u64, index: usize, value: u64) {
    let ptr = memory::phys_to_virt(phys) as *mut u64;
    // SAFETY: as above.
    unsafe { core::ptr::write_volatile(ptr.add(index), value) }
}

fn install_root_entry(root: u64, bus: u8, context: u64) -> Result<(), IommuError> {
    let entry = SL_PRESENT | (context & SL_ADDR_MASK);
    // SAFETY: `root` is a 4 KiB root table; the bus selects a 16-byte entry.
    unsafe {
        table_write(root, (bus as usize) * 2, entry);
        table_write(root, (bus as usize) * 2 + 1, 0);
    }
    Ok(())
}

/// Give every PCI function a pass-through context entry unless it already has
/// a translated one.
///
/// This lets devices that still program physical addresses (GPU, USB,
/// virtio-console/rng, boot loader) keep working when translation is enabled.
/// It is not an isolation guarantee for those devices, but it keeps the boot
/// alive while drivers are migrated one by one.
fn install_passthrough_contexts(state: &mut VtdState) -> Result<(), IommuError> {
    if state.units.is_empty() {
        return Ok(());
    }
    if state.units.iter().any(|unit| unit.ecap & ECAP_PT == 0) {
        log::warn!(
            "[IOMMU] pass-through unsupported by a DRHD; activation needs all DMA masters migrated"
        );
        return Err(IommuError::Unsupported);
    }

    // Pass-through legacy context entry: P=1, TT=10.
    const PASSTHROUGH_ENTRY: u64 = SL_PRESENT | (0b10 << 2);

    for bus in 0..=u8::MAX {
        let context = match state.context_tables.get(&bus) {
            Some(context) => *context,
            None => {
                let context = alloc_zeroed_table()?;
                state.context_tables.insert(bus, context);
                install_root_entry(state.root, bus, context)?;
                context
            }
        };
        for devfn in 0..256usize {
            // SAFETY: `context` is a 4 KiB table, devfn < 256.
            let low = unsafe { table_read(context, devfn * 2) };
            if low & SL_PRESENT == 0 {
                // SAFETY: same as above.
                unsafe {
                    table_write(context, devfn * 2, PASSTHROUGH_ENTRY);
                    table_write(context, devfn * 2 + 1, 0);
                }
            }
        }
    }
    Ok(())
}

/// Legacy context entry (ESXi `IOMMU-ANALYSE.md` §3.4).
///
/// `TT = 00` selects second-level translation; AGAW occupies the low bits of
/// the second qword; the domain id occupies bits 23:8 of the second qword.
fn install_context_entry(
    context: u64,
    sbdf: Sbdf,
    domain: DomainId,
    slpt: u64,
) -> Result<(), IommuError> {
    let index = context_index(sbdf)?;
    // AGAW 010 = 48-bit guest address width (bits 2:0 of high qword).
    const AGAW: u64 = 0b010;
    let low = SL_PRESENT | (slpt & SL_ADDR_MASK);
    let high = (((domain.raw() as u64) << 8) & 0x00ff_ff00) | AGAW;
    // SAFETY: `context` is a 4 KiB table, index < 256.
    unsafe {
        table_write(context, index * 2, low);
        table_write(context, index * 2 + 1, high);
    }
    Ok(())
}

fn validate_sbdf(sbdf: Sbdf) -> Result<(), IommuError> {
    if sbdf.device >= 32 || sbdf.function >= 8 {
        return Err(IommuError::InvalidDomain);
    }
    Ok(())
}

fn context_index(sbdf: Sbdf) -> Result<usize, IommuError> {
    validate_sbdf(sbdf)?;
    Ok(((sbdf.device as usize) << 3) | sbdf.function as usize)
}

fn validate_iova_range(iova: u64, len: u64, kind: MappingKind) -> Result<(), IommuError> {
    let size = kind.size();
    if len == 0 || len % size != 0 || iova % size != 0 {
        return Err(IommuError::Unsupported);
    }
    let end = iova.checked_add(len).ok_or(IommuError::Unsupported)?;
    if end > IOVA_LIMIT {
        return Err(IommuError::Unsupported);
    }
    Ok(())
}

fn validate_mapping_range(
    iova: u64,
    phys: u64,
    len: u64,
    kind: MappingKind,
) -> Result<(), IommuError> {
    validate_iova_range(iova, len, kind)?;
    let size = kind.size();
    if phys % size != 0 {
        return Err(IommuError::Unsupported);
    }
    let phys_end = phys.checked_add(len).ok_or(IommuError::Unsupported)?;
    if phys_end > PHYS_LIMIT {
        return Err(IommuError::Unsupported);
    }
    Ok(())
}

fn zero_table(phys: u64) {
    // SAFETY: `phys` is a 4 KiB shadow table owned by the backend.
    unsafe {
        core::ptr::write_bytes(memory::phys_to_virt(phys) as *mut u8, 0, 4096);
    }
    core::sync::atomic::fence(Ordering::SeqCst);
}

fn next_table(table: u64, index: usize) -> Result<u64, IommuError> {
    // SAFETY: `table` is a 4 KiB table and `index` < 512.
    let entry = unsafe { table_read(table, index) };
    if entry & SL_PRESENT != 0 {
        // A large-page leaf is not a table: descending into it would treat
        // a physical data address as a page table and corrupt memory.
        if entry & SL_SUPERPAGE != 0 {
            return Err(IommuError::Hardware);
        }
        let address = entry & SL_ADDR_MASK;
        if address == 0 {
            return Err(IommuError::Hardware);
        }
        return Ok(address);
    }
    let fresh = alloc_zeroed_table()?;
    // SAFETY: same as above.
    unsafe {
        table_write(table, index, SL_PRESENT | SL_WRITE | (fresh & SL_ADDR_MASK));
    }
    Ok(fresh)
}

fn install_leaf(
    slpt: u64,
    iova: u64,
    phys: u64,
    kind: MappingKind,
    prot: DmaProt,
) -> Result<(), IommuError> {
    let mut flags = SL_PRESENT;
    if prot.writable() {
        flags |= SL_WRITE;
    }
    let pml4 = ((iova >> 39) & 0x1ff) as usize;
    let pdpt = ((iova >> 30) & 0x1ff) as usize;
    let pd = ((iova >> 21) & 0x1ff) as usize;
    let pt = ((iova >> 12) & 0x1ff) as usize;

    let pdpt_table = next_table(slpt, pml4)?;
    if kind == MappingKind::Page1G {
        // SAFETY: `pdpt_table` is a 4 KiB table.
        let existing = unsafe { table_read(pdpt_table, pdpt) };
        if existing & SL_PRESENT != 0 {
            return Err(IommuError::Hardware);
        }
        // SAFETY: same as above.
        unsafe {
            table_write(
                pdpt_table,
                pdpt,
                flags | SL_SUPERPAGE | (phys & SL_ADDR_MASK),
            );
        }
        return Ok(());
    }

    let pd_table = next_table(pdpt_table, pdpt)?;
    if kind == MappingKind::Page2M {
        // SAFETY: `pd_table` is a 4 KiB table.
        let existing = unsafe { table_read(pd_table, pd) };
        if existing & SL_PRESENT != 0 {
            return Err(IommuError::Hardware);
        }
        // SAFETY: same as above.
        unsafe {
            table_write(
                pd_table,
                pd,
                flags | SL_SUPERPAGE | (phys & SL_ADDR_MASK),
            );
        }
        return Ok(());
    }

    let pt_table = next_table(pd_table, pd)?;
    // SAFETY: `pt_table` is a 4 KiB table.
    let existing = unsafe { table_read(pt_table, pt) };
    if existing & SL_PRESENT != 0 {
        return Err(IommuError::Hardware);
    }
    unsafe {
        table_write(pt_table, pt, flags | (phys & SL_ADDR_MASK));
    }
    Ok(())
}

fn clear_leaf(slpt: u64, iova: u64, kind: MappingKind) -> Result<(), IommuError> {
    let pml4 = ((iova >> 39) & 0x1ff) as usize;
    let pdpt = ((iova >> 30) & 0x1ff) as usize;
    let pd = ((iova >> 21) & 0x1ff) as usize;
    let pt = ((iova >> 12) & 0x1ff) as usize;

    // SAFETY: all tables are 4 KiB and indices are masked to 9 bits.
    unsafe {
        let pml4_entry = table_read(slpt, pml4);
        if pml4_entry & SL_PRESENT == 0 {
            return Ok(());
        }
        if pml4_entry & SL_SUPERPAGE != 0 {
            return Err(IommuError::Hardware);
        }
        let pdpt_table = pml4_entry & SL_ADDR_MASK;
        if pdpt_table == 0 {
            return Err(IommuError::Hardware);
        }
        if kind == MappingKind::Page1G {
            let leaf = table_read(pdpt_table, pdpt);
            if leaf & SL_PRESENT == 0 {
                return Ok(());
            }
            if leaf & SL_SUPERPAGE == 0 {
                return Err(IommuError::Hardware);
            }
            table_write(pdpt_table, pdpt, 0);
            return Ok(());
        }
        let pdpt_entry = table_read(pdpt_table, pdpt);
        if pdpt_entry & SL_PRESENT == 0 {
            return Ok(());
        }
        if pdpt_entry & SL_SUPERPAGE != 0 {
            return Err(IommuError::Hardware);
        }
        let pd_table = pdpt_entry & SL_ADDR_MASK;
        if pd_table == 0 {
            return Err(IommuError::Hardware);
        }
        if kind == MappingKind::Page2M {
            let leaf = table_read(pd_table, pd);
            if leaf & SL_PRESENT == 0 {
                return Ok(());
            }
            if leaf & SL_SUPERPAGE == 0 {
                return Err(IommuError::Hardware);
            }
            table_write(pd_table, pd, 0);
            return Ok(());
        }
        let pd_entry = table_read(pd_table, pd);
        if pd_entry & SL_PRESENT == 0 {
            return Ok(());
        }
        if pd_entry & SL_SUPERPAGE != 0 {
            return Err(IommuError::Hardware);
        }
        let pt_table = pd_entry & SL_ADDR_MASK;
        if pt_table == 0 {
            return Err(IommuError::Hardware);
        }
        let leaf = table_read(pt_table, pt);
        if leaf & SL_PRESENT == 0 {
            return Ok(());
        }
        if leaf & SL_SUPERPAGE != 0 {
            return Err(IommuError::Hardware);
        }
        table_write(pt_table, pt, 0);
    }
    Ok(())
}
