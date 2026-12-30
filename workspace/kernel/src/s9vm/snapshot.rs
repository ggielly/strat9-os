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

//! Pure snapshot / migration model for an s9vm world.
//!
//! A [`WorldSnapshot`] carries the complete logical state needed to move or
//! checkpoint a world: vCPU register blocks and local APIC states, guest
//! memory regions, and opaque per-device state blobs. [`WorldSnapshot::encode`]
//! produces a deterministic little-endian byte stream protected by a trailing
//! FNV-1a checksum; [`WorldSnapshot::decode`] validates magic, version,
//! bounds, checksum and exact length before rebuilding the snapshot.
//!
//! The format is versioned and self-describing enough to reject corrupted or
//! truncated migration streams without panicking.

use alloc::vec::Vec;

use strat9_abi::vmm::VmmRegs;

use super::ap_sched::{AutoApState, AutoSchedSnapshot};
use super::apic::{ApicSnapshot, LocalApic};
use super::guest::{
    GuestState, Segment, CR0_PE, CR0_PG, CR4_PAE, EFER_LMA, EFER_LME, EFER_NXE, EFER_SCE,
};
use super::msr::{MsrModel, MsrStateSnapshot};
use super::apicv::{
    ApicvSnapshot, PostedInterruptDescriptor, VirtualApic, EOI_EXIT_WORDS,
    POSTED_DESCRIPTOR_SIZE, VIRTUAL_APIC_SIZE,
};
use super::iommu::{
    Access, DeviceId, DomainId, FaultKind, IommuDomainSnapshot, IommuEntry, IommuFault,
    IommuModel, IommuSnapshot, LeafSize, MsiRoute, MAX_DOMAINS, MAX_DEVICES as IOMMU_MAX_DEVICES,
    MAX_ENTRIES_PER_DOMAIN, MAX_FAULTS, MAX_MSI_ROUTES,
};
use super::mmu::Perms;

/// Stream magic (8 bytes).
pub const MAGIC: [u8; 8] = *b"S9VMSNAP";
/// Stream format version (7 adds MSR shadows and guest FPU/XSAVE state).
pub const VERSION: u32 = 7;
/// Version of the CPU-state DTO record.
pub const CPU_STATE_VERSION: u32 = 2;
/// Maximum size of a serialized guest XSAVE/FPU image.
pub const MAX_FPU_IMAGE_BYTES: usize = 16 * 1024;
/// XCR0 components the kernel's XCR0 validator models.
const SUPPORTED_GUEST_XCR0: u64 = 0xFF;
/// Valid architectural EFER bits (SCE, LME, LMA, NXE).
const EFER_VALID: u64 = EFER_SCE | EFER_LME | EFER_LMA | EFER_NXE;
/// Architectural bits allowed in a segment access-rights word (bits 0..16).
const SEGMENT_AR_MASK: u32 = 0x0001_FFFF;
/// Architectural bits allowed in the interruptibility state.
const INTERRUPTIBILITY_MASK: u32 = 0xF;
/// Reserved RFLAGS bits (bit 1 is mandatory, bits 3, 5, 15 and 63:22 reserved).
const RFLAGS_RESERVED: u64 = (1 << 3) | (1 << 5) | (1 << 15) | !0x003F_FFFF;
/// Maximum vCPUs in one snapshot (mirrors `MAX_VCPUS_PER_WORLD`).
pub const MAX_VCPUS: usize = 32;
/// Maximum guest memory regions.
pub const MAX_MEMORY_REGIONS: usize = 64;
/// Maximum device state blobs.
pub const MAX_DEVICES: usize = 32;
/// Maximum world name length.
pub const MAX_NAME: usize = 64;
/// Maximum command-line length.
pub const MAX_CMDLINE: usize = 256;
/// Maximum bytes in one memory region.
pub const MAX_REGION_BYTES: usize = 16 * 1024 * 1024;
/// Maximum encoded snapshot size, including the trailing checksum.
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

/// Snapshot encoding/decoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotError {
    /// Stream shorter than header/trailer or a field is truncated.
    Truncated,
    /// Magic does not match [`MAGIC`].
    BadMagic,
    /// Version is not [`VERSION`].
    UnsupportedVersion,
    /// Trailing checksum does not match the payload.
    BadChecksum,
    /// Count or length field exceeds its fixed bound.
    LimitExceeded,
    /// An enum field (leaf size, permission mask, ...) is invalid.
    InvalidValue,
    /// Bytes remain after the last record.
    TrailingBytes,
}

/// Serialized segment descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentSnapshot {
    pub selector: u16,
    pub base: u64,
    pub limit: u32,
    pub access_rights: u32,
}

impl SegmentSnapshot {
    pub const fn from_segment(segment: &Segment) -> Self {
        Self {
            selector: segment.selector,
            base: segment.base,
            limit: segment.limit,
            access_rights: segment.access_rights,
        }
    }

    pub const fn to_segment(self) -> Segment {
        Segment {
            selector: self.selector,
            base: self.base,
            limit: self.limit,
            access_rights: self.access_rights,
        }
    }
}

/// Serialized guest FPU/XSAVE state and guest XCR0.
///
/// An empty `image` means the architectural reset image; otherwise it is the
/// 64-byte-aligned save area captured by `FpuSwitch::snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FpuStateSnapshot {
    pub guest_xcr0: u64,
    pub image: Vec<u8>,
}

impl FpuStateSnapshot {
    /// Rejects invalid XCR0 values, non-aligned/oversized images and
    /// unsupported `XSTATE_BV` components.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        let xcr0 = self.guest_xcr0;
        if xcr0 != 0 {
            if xcr0 & 1 == 0 || xcr0 & !SUPPORTED_GUEST_XCR0 != 0 {
                return Err(SnapshotError::InvalidValue);
            }
            if xcr0 & 0b100 != 0 && xcr0 & 0b10 == 0 {
                return Err(SnapshotError::InvalidValue);
            }
            let avx512 = xcr0 & 0b1110_0000;
            if avx512 != 0 && (avx512 != 0b1110_0000 || xcr0 & 0b100 == 0) {
                return Err(SnapshotError::InvalidValue);
            }
        }
        if self.image.is_empty() {
            return Ok(());
        }
        if self.image.len() < 512
            || self.image.len() > MAX_FPU_IMAGE_BYTES
            || self.image.len() % 64 != 0
        {
            return Err(SnapshotError::InvalidValue);
        }
        if self.image.len() >= 576 {
            let xstate_bv = u64::from_le_bytes(
                self.image[512..520].try_into().map_err(|_| SnapshotError::Truncated)?,
            );
            if xstate_bv & !SUPPORTED_GUEST_XCR0 != 0 {
                return Err(SnapshotError::InvalidValue);
            }
        }
        Ok(())
    }
}

/// Versioned complete CPU state of one vCPU (all fields of [`GuestState`]
/// plus the MSR shadows and the guest FPU/XSAVE state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuStateSnapshot {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub dr7: u64,
    pub pat: u64,
    pub es: SegmentSnapshot,
    pub cs: SegmentSnapshot,
    pub ss: SegmentSnapshot,
    pub ds: SegmentSnapshot,
    pub fs: SegmentSnapshot,
    pub gs: SegmentSnapshot,
    pub ldtr: SegmentSnapshot,
    pub tr: SegmentSnapshot,
    pub gdtr_base: u64,
    pub gdtr_limit: u32,
    pub idtr_base: u64,
    pub idtr_limit: u32,
    pub sysenter_cs: u32,
    pub sysenter_esp: u64,
    pub sysenter_eip: u64,
    pub pending_debug_exceptions: u64,
    pub interruptibility: u32,
    pub activity_state: u32,
    pub msr: MsrStateSnapshot,
    pub fpu: FpuStateSnapshot,
}

impl CpuStateSnapshot {
    /// Captures every field of a guest CPU state with reset MSR/FPU extras
    /// derived from the guest-visible MSRs.
    pub fn from_guest(state: &GuestState) -> Self {
        let mut msr = MsrModel::new();
        msr.set_efer(state.efer);
        msr.set_pat(state.pat);
        msr.set_segment_bases(state.fs.base, state.gs.base, 0);
        msr.set_sysenter(
            u64::from(state.sysenter_cs),
            state.sysenter_esp,
            state.sysenter_eip,
        );
        Self {
            rax: state.rax,
            rbx: state.rbx,
            rcx: state.rcx,
            rdx: state.rdx,
            rsi: state.rsi,
            rdi: state.rdi,
            rbp: state.rbp,
            r8: state.r8,
            r9: state.r9,
            r10: state.r10,
            r11: state.r11,
            r12: state.r12,
            r13: state.r13,
            r14: state.r14,
            r15: state.r15,
            rip: state.rip,
            rsp: state.rsp,
            rflags: state.rflags,
            cr0: state.cr0,
            cr3: state.cr3,
            cr4: state.cr4,
            efer: state.efer,
            dr7: state.dr7,
            pat: state.pat,
            es: SegmentSnapshot::from_segment(&state.es),
            cs: SegmentSnapshot::from_segment(&state.cs),
            ss: SegmentSnapshot::from_segment(&state.ss),
            ds: SegmentSnapshot::from_segment(&state.ds),
            fs: SegmentSnapshot::from_segment(&state.fs),
            gs: SegmentSnapshot::from_segment(&state.gs),
            ldtr: SegmentSnapshot::from_segment(&state.ldtr),
            tr: SegmentSnapshot::from_segment(&state.tr),
            gdtr_base: state.gdtr_base,
            gdtr_limit: state.gdtr_limit,
            idtr_base: state.idtr_base,
            idtr_limit: state.idtr_limit,
            sysenter_cs: state.sysenter_cs,
            sysenter_esp: state.sysenter_esp,
            sysenter_eip: state.sysenter_eip,
            pending_debug_exceptions: state.pending_debug_exceptions,
            interruptibility: state.interruptibility,
            activity_state: state.activity_state,
            msr: msr.snapshot(),
            fpu: FpuStateSnapshot::default(),
        }
    }

    /// Attaches captured MSR shadows and FPU state, keeping the overlapping
    /// MSR fields consistent with the guest state.
    pub fn set_extended(&mut self, msr: MsrStateSnapshot, fpu: FpuStateSnapshot) {
        self.msr = msr;
        self.msr.efer = self.efer;
        self.msr.pat = self.pat;
        self.msr.fs_base = self.fs.base;
        self.msr.gs_base = self.gs.base;
        self.msr.sysenter_cs = u64::from(self.sysenter_cs);
        self.msr.sysenter_esp = self.sysenter_esp;
        self.msr.sysenter_eip = self.sysenter_eip;
        self.fpu = fpu;
    }

    /// Rebuilds the complete guest CPU state.
    pub fn to_guest(&self) -> GuestState {
        GuestState {
            rax: self.rax,
            rbx: self.rbx,
            rcx: self.rcx,
            rdx: self.rdx,
            rsi: self.rsi,
            rdi: self.rdi,
            rbp: self.rbp,
            r8: self.r8,
            r9: self.r9,
            r10: self.r10,
            r11: self.r11,
            r12: self.r12,
            r13: self.r13,
            r14: self.r14,
            r15: self.r15,
            rip: self.rip,
            rsp: self.rsp,
            rflags: self.rflags,
            cr0: self.cr0,
            cr3: self.cr3,
            cr4: self.cr4,
            efer: self.efer,
            dr7: self.dr7,
            pat: self.pat,
            es: self.es.to_segment(),
            cs: self.cs.to_segment(),
            ss: self.ss.to_segment(),
            ds: self.ds.to_segment(),
            fs: self.fs.to_segment(),
            gs: self.gs.to_segment(),
            ldtr: self.ldtr.to_segment(),
            tr: self.tr.to_segment(),
            gdtr_base: self.gdtr_base,
            gdtr_limit: self.gdtr_limit,
            idtr_base: self.idtr_base,
            idtr_limit: self.idtr_limit,
            sysenter_cs: self.sysenter_cs,
            sysenter_esp: self.sysenter_esp,
            sysenter_eip: self.sysenter_eip,
            pending_debug_exceptions: self.pending_debug_exceptions,
            interruptibility: self.interruptibility,
            activity_state: self.activity_state,
        }
    }

    /// Rejects values the architecture cannot represent.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        for segment in [
            self.es, self.cs, self.ss, self.ds, self.fs, self.gs, self.ldtr, self.tr,
        ] {
            if segment.access_rights & !SEGMENT_AR_MASK != 0 {
                return Err(SnapshotError::InvalidValue);
            }
        }
        if self.rflags & 0x2 == 0 || self.rflags & RFLAGS_RESERVED != 0 {
            return Err(SnapshotError::InvalidValue);
        }
        if self.interruptibility & !INTERRUPTIBILITY_MASK != 0 {
            return Err(SnapshotError::InvalidValue);
        }
        const STI_BLOCKING: u32 = 1 << 0;
        const MOV_SS_BLOCKING: u32 = 1 << 1;
        if self.interruptibility & STI_BLOCKING != 0
            && (self.interruptibility & MOV_SS_BLOCKING != 0 || self.rflags & (1 << 9) == 0)
        {
            return Err(SnapshotError::InvalidValue);
        }
        // Architectural activity states: active, HLT, shutdown, wait-for-SIPI.
        if self.activity_state > 3 {
            return Err(SnapshotError::InvalidValue);
        }
        if self.efer & !EFER_VALID != 0
            || (self.efer & EFER_LMA != 0 && self.efer & EFER_LME == 0)
            || (self.cr0 & CR0_PG != 0 && self.cr0 & CR0_PE == 0)
        {
            return Err(SnapshotError::InvalidValue);
        }
        if self.efer & EFER_LME != 0
            && (self.cr0 & CR0_PG == 0
                || self.efer & EFER_LMA == 0
                || self.cr4 & CR4_PAE == 0)
        {
            return Err(SnapshotError::InvalidValue);
        }
        self.msr.validate().map_err(|_| SnapshotError::InvalidValue)?;
        if self.msr.efer != self.efer
            || self.msr.pat != self.pat
            || self.msr.fs_base != self.fs.base
            || self.msr.gs_base != self.gs.base
            || self.msr.sysenter_cs != u64::from(self.sysenter_cs)
            || self.msr.sysenter_esp != self.sysenter_esp
            || self.msr.sysenter_eip != self.sysenter_eip
        {
            return Err(SnapshotError::InvalidValue);
        }
        self.fpu.validate()?;
        Ok(())
    }

    /// Encodes the DTO into its versioned byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, SnapshotError> {
        self.validate()?;
        let mut out = Vec::new();
        encode_cpu(&mut out, self);
        Ok(out)
    }

    /// Decodes and validates a DTO byte representation.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotError> {
        let mut cursor = Cursor::new(bytes);
        let state = decode_cpu(&mut cursor)?;
        if cursor.remaining() != 0 {
            return Err(SnapshotError::TrailingBytes);
        }
        Ok(state)
    }
}

/// One captured vCPU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuSnapshot {
    pub id: u64,
    pub apic_id: u32,
    pub regs: VmmRegs,
    pub cpu: CpuStateSnapshot,
    pub pending_nmi: bool,
    pub smp_init_pending: bool,
    pub smp_startup_pending: Option<u8>,
    pub apic: ApicSnapshot,
    pub auto_sched: AutoSchedSnapshot,
    pub apicv: ApicvSnapshot,
    pub apicv_hw: bool,
    pub tsc_offset: u64,
}

impl VcpuSnapshot {
    /// Rebuilds the local APIC state captured in this snapshot.
    pub fn restore_apic(&self) -> LocalApic {
        LocalApic::from_snapshot(&self.apic)
    }
}

/// One guest memory region.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryRegion {
    pub gpa: u64,
    pub data: Vec<u8>,
}

/// One opaque device state blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceState {
    pub id: u32,
    pub data: Vec<u8>,
}

/// Complete world snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorldSnapshot {
    pub name: Vec<u8>,
    pub silo_id: u32,
    pub cmdline: Vec<u8>,
    pub vcpus: Vec<VcpuSnapshot>,
    pub memory: Vec<MemoryRegion>,
    pub devices: Vec<DeviceState>,
    pub iommu: IommuSnapshot,
}

impl Default for WorldSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl WorldSnapshot {
    /// Empty snapshot (no vCPU, memory or device).
    pub fn new() -> Self {
        Self {
            name: Vec::new(),
            silo_id: 0,
            cmdline: Vec::new(),
            vcpus: Vec::new(),
            memory: Vec::new(),
            devices: Vec::new(),
            iommu: IommuSnapshot::default(),
        }
    }

    /// Encodes the snapshot into its canonical byte representation.
    pub fn encode(&self) -> Result<Vec<u8>, SnapshotError> {
        if self.name.len() > MAX_NAME
            || self.cmdline.len() > MAX_CMDLINE
            || self.vcpus.len() > MAX_VCPUS
            || self.memory.len() > MAX_MEMORY_REGIONS
            || self.devices.len() > MAX_DEVICES
        {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        push_u32(&mut out, VERSION);
        push_u32(&mut out, 0);
        push_u16(&mut out, self.name.len() as u16);
        push_u32(&mut out, self.silo_id);
        push_u16(&mut out, self.cmdline.len() as u16);
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&self.cmdline);
        push_u32(&mut out, self.vcpus.len() as u32);
        for vcpu in &self.vcpus {
            encode_vcpu(&mut out, vcpu)?;
        }
        push_u32(&mut out, self.memory.len() as u32);
        for region in &self.memory {
            if region.data.len() > MAX_REGION_BYTES {
                return Err(SnapshotError::LimitExceeded);
            }
            push_u64(&mut out, region.gpa);
            push_u32(&mut out, region.data.len() as u32);
            out.extend_from_slice(&region.data);
            if out.len() > MAX_SNAPSHOT_BYTES - 4 {
                return Err(SnapshotError::LimitExceeded);
            }
        }
        push_u32(&mut out, self.devices.len() as u32);
        for device in &self.devices {
            push_u32(&mut out, device.id);
            push_u32(&mut out, device.data.len() as u32);
            out.extend_from_slice(&device.data);
            if out.len() > MAX_SNAPSHOT_BYTES - 4 {
                return Err(SnapshotError::LimitExceeded);
            }
        }
        encode_iommu(&mut out, &self.iommu)?;
        if out.len() > MAX_SNAPSHOT_BYTES - 4 {
            return Err(SnapshotError::LimitExceeded);
        }
        let checksum = fnv1a(&out);
        push_u32(&mut out, checksum);
        Ok(out)
    }

    /// Decodes and validates a snapshot stream.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotError::LimitExceeded);
        }
        if bytes.len() < MAGIC.len() + 4 + 4 + 2 + 4 + 2 + 4 {
            return Err(SnapshotError::Truncated);
        }
        if bytes[..MAGIC.len()] != MAGIC {
            return Err(SnapshotError::BadMagic);
        }
        let payload = &bytes[..bytes.len() - 4];
        let stored = u32::from_le_bytes(
            bytes[bytes.len() - 4..]
                .try_into()
                .map_err(|_| SnapshotError::Truncated)?,
        );
        if fnv1a(payload) != stored {
            return Err(SnapshotError::BadChecksum);
        }
        let mut cursor = Cursor::new(&payload[MAGIC.len()..]);
        let version = cursor.u32()?;
        if version != VERSION {
            return Err(SnapshotError::UnsupportedVersion);
        }
        let _flags = cursor.u32()?;
        let name_len = usize::from(cursor.u16()?);
        if name_len > MAX_NAME {
            return Err(SnapshotError::LimitExceeded);
        }
        let silo_id = cursor.u32()?;
        let cmdline_len = usize::from(cursor.u16()?);
        if cmdline_len > MAX_CMDLINE {
            return Err(SnapshotError::LimitExceeded);
        }
        let name = cursor.bytes(name_len)?.to_vec();
        let cmdline = cursor.bytes(cmdline_len)?.to_vec();
        let vcpu_count = cursor.u32()? as usize;
        if vcpu_count > MAX_VCPUS {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut vcpus = Vec::with_capacity(vcpu_count);
        for _ in 0..vcpu_count {
            vcpus.push(decode_vcpu(&mut cursor)?);
        }
        let memory_count = cursor.u32()? as usize;
        if memory_count > MAX_MEMORY_REGIONS {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut memory = Vec::with_capacity(memory_count);
        for _ in 0..memory_count {
            let gpa = cursor.u64()?;
            let len = cursor.u32()? as usize;
            if len > MAX_REGION_BYTES {
                return Err(SnapshotError::LimitExceeded);
            }
            let data = cursor.bytes(len)?.to_vec();
            memory.push(MemoryRegion { gpa, data });
        }
        let device_count = cursor.u32()? as usize;
        if device_count > MAX_DEVICES {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut devices = Vec::with_capacity(device_count);
        for _ in 0..device_count {
            let id = cursor.u32()?;
            let len = cursor.u32()? as usize;
            if len > MAX_SNAPSHOT_BYTES {
                return Err(SnapshotError::LimitExceeded);
            }
            let data = cursor.bytes(len)?.to_vec();
            devices.push(DeviceState { id, data });
        }
        let iommu = decode_iommu(&mut cursor)?;
        if cursor.remaining() != 0 {
            return Err(SnapshotError::TrailingBytes);
        }
        Ok(Self {
            name,
            silo_id,
            cmdline,
            vcpus,
            memory,
            devices,
            iommu,
        })
    }
}

fn perms_to_bits(perms: Perms) -> u8 {
    (u8::from(perms.read))
        | (u8::from(perms.write) << 1)
        | (u8::from(perms.execute) << 2)
}

fn perms_from_bits(bits: u8) -> Result<Perms, SnapshotError> {
    if bits & !0x7 != 0 {
        return Err(SnapshotError::InvalidValue);
    }
    Ok(Perms {
        read: bits & 0x1 != 0,
        write: bits & 0x2 != 0,
        execute: bits & 0x4 != 0,
    })
}

fn encode_iommu(out: &mut Vec<u8>, iommu: &IommuSnapshot) -> Result<(), SnapshotError> {
    if iommu.domains.len() > MAX_DOMAINS
        || iommu.devices.len() > IOMMU_MAX_DEVICES
        || iommu.passthrough.len() > IOMMU_MAX_DEVICES
    {
        return Err(SnapshotError::LimitExceeded);
    }
    push_u32(out, iommu.domains.len() as u32);
    for domain in &iommu.domains {
        if domain.entries.len() > MAX_ENTRIES_PER_DOMAIN {
            return Err(SnapshotError::LimitExceeded);
        }
        push_u32(out, domain.id.0);
        push_u32(out, domain.entries.len() as u32);
        for entry in &domain.entries {
            push_u64(out, entry.gpa);
            push_u64(out, entry.hpa);
            out.push(match entry.size {
                LeafSize::Page4K => 0,
                LeafSize::Page2M => 1,
            });
            out.push(perms_to_bits(entry.perms));
            if out.len() > MAX_SNAPSHOT_BYTES - 4 {
                return Err(SnapshotError::LimitExceeded);
            }
        }
    }
    push_u32(out, iommu.devices.len() as u32);
    for (device, domain) in &iommu.devices {
        push_u32(out, device.0);
        push_u32(out, domain.0);
    }
    push_u32(out, iommu.passthrough.len() as u32);
    for (device, perms) in &iommu.passthrough {
        push_u32(out, device.0);
        out.push(perms_to_bits(*perms));
    }
    push_u32(out, iommu.next_domain_id);
    push_u64(out, iommu.stats.mapped_pages);
    push_u64(out, iommu.stats.unmapped_pages);
    push_u64(out, iommu.stats.translations);
    push_u64(out, iommu.stats.faults);
    if iommu.msi_routes.len() > MAX_MSI_ROUTES || iommu.faults.len() > MAX_FAULTS {
        return Err(SnapshotError::LimitExceeded);
    }
    out.push(u8::from(iommu.interrupt_remapping));
    push_u32(out, iommu.msi_routes.len() as u32);
    for (device, vector, route) in &iommu.msi_routes {
        push_u32(out, device.0);
        out.push(*vector);
        push_u64(out, route.address);
        push_u32(out, route.data);
    }
    push_u32(out, iommu.faults.len() as u32);
    for fault in &iommu.faults {
        push_u32(out, fault.device.0);
        push_u64(out, fault.iova);
        out.push(match fault.access {
            None => 0xFF,
            Some(Access::Read) => 0,
            Some(Access::Write) => 1,
            Some(Access::Execute) => 2,
        });
        out.push(match fault.kind {
            FaultKind::Translation => 0,
            FaultKind::Permission => 1,
            FaultKind::UnknownDevice => 2,
            FaultKind::Interrupt => 3,
        });
    }
    push_u64(out, iommu.faults_dropped);
    Ok(())
}

fn decode_iommu(cursor: &mut Cursor<'_>) -> Result<IommuSnapshot, SnapshotError> {
    let domain_count = cursor.u32()? as usize;
    if domain_count > MAX_DOMAINS {
        return Err(SnapshotError::LimitExceeded);
    }
    let mut domains = Vec::with_capacity(domain_count);
    for _ in 0..domain_count {
        let id = DomainId(cursor.u32()?);
        let entry_count = cursor.u32()? as usize;
        if entry_count > MAX_ENTRIES_PER_DOMAIN {
            return Err(SnapshotError::LimitExceeded);
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            let gpa = cursor.u64()?;
            let hpa = cursor.u64()?;
            let size = match cursor.u8()? {
                0 => LeafSize::Page4K,
                1 => LeafSize::Page2M,
                _ => return Err(SnapshotError::InvalidValue),
            };
            let perms = perms_from_bits(cursor.u8()?)?;
            entries.push(IommuEntry {
                gpa,
                hpa,
                size,
                perms,
            });
        }
        domains.push(IommuDomainSnapshot { id, entries });
    }
    let device_count = cursor.u32()? as usize;
    if device_count > IOMMU_MAX_DEVICES {
        return Err(SnapshotError::LimitExceeded);
    }
    let mut devices = Vec::with_capacity(device_count);
    for _ in 0..device_count {
        let device = DeviceId(cursor.u32()?);
        let domain = DomainId(cursor.u32()?);
        devices.push((device, domain));
    }
    let passthrough_count = cursor.u32()? as usize;
    if passthrough_count > IOMMU_MAX_DEVICES {
        return Err(SnapshotError::LimitExceeded);
    }
    let mut passthrough = Vec::with_capacity(passthrough_count);
    for _ in 0..passthrough_count {
        let device = DeviceId(cursor.u32()?);
        let perms = perms_from_bits(cursor.u8()?)?;
        passthrough.push((device, perms));
    }
    let next_domain_id = cursor.u32()?;
    let stats = super::iommu::IommuStats {
        mapped_pages: cursor.u64()?,
        unmapped_pages: cursor.u64()?,
        translations: cursor.u64()?,
        faults: cursor.u64()?,
    };
    let interrupt_remapping = cursor.u8()? != 0;
    let msi_count = cursor.u32()? as usize;
    if msi_count > MAX_MSI_ROUTES {
        return Err(SnapshotError::LimitExceeded);
    }
    let mut msi_routes = Vec::with_capacity(msi_count);
    for _ in 0..msi_count {
        let device = DeviceId(cursor.u32()?);
        let vector = cursor.u8()?;
        let address = cursor.u64()?;
        let data = cursor.u32()?;
        msi_routes.push((device, vector, MsiRoute { address, data }));
    }
    let fault_count = cursor.u32()? as usize;
    if fault_count > MAX_FAULTS {
        return Err(SnapshotError::LimitExceeded);
    }
    let mut faults = Vec::with_capacity(fault_count);
    for _ in 0..fault_count {
        let device = DeviceId(cursor.u32()?);
        let iova = cursor.u64()?;
        let access = match cursor.u8()? {
            0xFF => None,
            0 => Some(Access::Read),
            1 => Some(Access::Write),
            2 => Some(Access::Execute),
            _ => return Err(SnapshotError::InvalidValue),
        };
        let kind = match cursor.u8()? {
            0 => FaultKind::Translation,
            1 => FaultKind::Permission,
            2 => FaultKind::UnknownDevice,
            3 => FaultKind::Interrupt,
            _ => return Err(SnapshotError::InvalidValue),
        };
        faults.push(IommuFault {
            device,
            iova,
            access,
            kind,
        });
    }
    let faults_dropped = cursor.u64()?;
    let snapshot = IommuSnapshot {
        domains,
        devices,
        passthrough,
        next_domain_id,
        stats,
        interrupt_remapping,
        msi_routes,
        faults,
        faults_dropped,
    };
    // Validate every invariant once so a malformed stream is rejected here.
    IommuModel::from_snapshot(&snapshot).map_err(|_| SnapshotError::InvalidValue)?;
    Ok(snapshot)
}

fn encode_segment(out: &mut Vec<u8>, segment: &SegmentSnapshot) {
    push_u16(out, segment.selector);
    push_u64(out, segment.base);
    push_u32(out, segment.limit);
    push_u32(out, segment.access_rights);
}

fn decode_segment(cursor: &mut Cursor<'_>) -> Result<SegmentSnapshot, SnapshotError> {
    Ok(SegmentSnapshot {
        selector: cursor.u16()?,
        base: cursor.u64()?,
        limit: cursor.u32()?,
        access_rights: cursor.u32()?,
    })
}

fn encode_cpu(out: &mut Vec<u8>, cpu: &CpuStateSnapshot) {
    push_u32(out, CPU_STATE_VERSION);
    for value in [
        cpu.rax, cpu.rbx, cpu.rcx, cpu.rdx, cpu.rsi, cpu.rdi, cpu.rbp, cpu.r8, cpu.r9, cpu.r10,
        cpu.r11, cpu.r12, cpu.r13, cpu.r14, cpu.r15, cpu.rip, cpu.rsp, cpu.rflags, cpu.cr0,
        cpu.cr3, cpu.cr4, cpu.efer, cpu.dr7, cpu.pat,
    ] {
        push_u64(out, value);
    }
    for segment in [
        cpu.es, cpu.cs, cpu.ss, cpu.ds, cpu.fs, cpu.gs, cpu.ldtr, cpu.tr,
    ] {
        encode_segment(out, &segment);
    }
    push_u64(out, cpu.gdtr_base);
    push_u32(out, cpu.gdtr_limit);
    push_u64(out, cpu.idtr_base);
    push_u32(out, cpu.idtr_limit);
    push_u32(out, cpu.sysenter_cs);
    push_u64(out, cpu.sysenter_esp);
    push_u64(out, cpu.sysenter_eip);
    let msr = &cpu.msr;
    for value in [
        msr.efer,
        msr.pat,
        msr.star,
        msr.lstar,
        msr.cstar,
        msr.sfmask,
        msr.fs_base,
        msr.gs_base,
        msr.kernel_gs_base,
        msr.tsc_aux,
        msr.misc_enable,
        msr.sysenter_cs,
        msr.sysenter_esp,
        msr.sysenter_eip,
        msr.apic_base,
    ] {
        push_u64(out, value);
    }
    push_u64(out, cpu.fpu.guest_xcr0);
    push_u32(out, cpu.fpu.image.len() as u32);
    out.extend_from_slice(&cpu.fpu.image);
    push_u64(out, cpu.pending_debug_exceptions);
    push_u32(out, cpu.interruptibility);
    push_u32(out, cpu.activity_state);
}

fn decode_cpu(cursor: &mut Cursor<'_>) -> Result<CpuStateSnapshot, SnapshotError> {
    let version = cursor.u32()?;
    if version != CPU_STATE_VERSION {
        return Err(SnapshotError::UnsupportedVersion);
    }
    let mut values = [0u64; 24];
    for value in &mut values {
        *value = cursor.u64()?;
    }
    let es = decode_segment(cursor)?;
    let cs = decode_segment(cursor)?;
    let ss = decode_segment(cursor)?;
    let ds = decode_segment(cursor)?;
    let fs = decode_segment(cursor)?;
    let gs = decode_segment(cursor)?;
    let ldtr = decode_segment(cursor)?;
    let tr = decode_segment(cursor)?;
    let gdtr_base = cursor.u64()?;
    let gdtr_limit = cursor.u32()?;
    let idtr_base = cursor.u64()?;
    let idtr_limit = cursor.u32()?;
    let sysenter_cs = cursor.u32()?;
    let sysenter_esp = cursor.u64()?;
    let sysenter_eip = cursor.u64()?;
    let mut msr_values = [0u64; 15];
    for value in &mut msr_values {
        *value = cursor.u64()?;
    }
    let msr = MsrStateSnapshot {
        efer: msr_values[0],
        pat: msr_values[1],
        star: msr_values[2],
        lstar: msr_values[3],
        cstar: msr_values[4],
        sfmask: msr_values[5],
        fs_base: msr_values[6],
        gs_base: msr_values[7],
        kernel_gs_base: msr_values[8],
        tsc_aux: msr_values[9],
        misc_enable: msr_values[10],
        sysenter_cs: msr_values[11],
        sysenter_esp: msr_values[12],
        sysenter_eip: msr_values[13],
        apic_base: msr_values[14],
    };
    let guest_xcr0 = cursor.u64()?;
    let image_len = cursor.u32()? as usize;
    if image_len > MAX_FPU_IMAGE_BYTES {
        return Err(SnapshotError::LimitExceeded);
    }
    let image = cursor.bytes(image_len)?.to_vec();
    let fpu = FpuStateSnapshot { guest_xcr0, image };
    let pending_debug_exceptions = cursor.u64()?;
    let interruptibility = cursor.u32()?;
    let activity_state = cursor.u32()?;
    let state = CpuStateSnapshot {
        rax: values[0],
        rbx: values[1],
        rcx: values[2],
        rdx: values[3],
        rsi: values[4],
        rdi: values[5],
        rbp: values[6],
        r8: values[7],
        r9: values[8],
        r10: values[9],
        r11: values[10],
        r12: values[11],
        r13: values[12],
        r14: values[13],
        r15: values[14],
        rip: values[15],
        rsp: values[16],
        rflags: values[17],
        cr0: values[18],
        cr3: values[19],
        cr4: values[20],
        efer: values[21],
        dr7: values[22],
        pat: values[23],
        es,
        cs,
        ss,
        ds,
        fs,
        gs,
        ldtr,
        tr,
        gdtr_base,
        gdtr_limit,
        idtr_base,
        idtr_limit,
        sysenter_cs,
        sysenter_esp,
        sysenter_eip,
        pending_debug_exceptions,
        interruptibility,
        activity_state,
        msr,
        fpu,
    };
    state.validate()?;
    Ok(state)
}

fn encode_vcpu(out: &mut Vec<u8>, vcpu: &VcpuSnapshot) -> Result<(), SnapshotError> {
    vcpu.cpu.validate()?;
    push_u64(out, vcpu.id);
    push_u32(out, vcpu.apic_id);
    let mut flags = 0u8;
    if vcpu.pending_nmi {
        flags |= 1;
    }
    if vcpu.smp_init_pending {
        flags |= 2;
    }
    if vcpu.smp_startup_pending.is_some() {
        flags |= 4;
    }
    out.push(flags);
    out.push(vcpu.smp_startup_pending.unwrap_or(0));
    let regs = &vcpu.regs;
    push_u32(out, regs.abi_version);
    push_u32(out, regs.flags);
    for value in [
        regs.rax,
        regs.rbx,
        regs.rcx,
        regs.rdx,
        regs.rsi,
        regs.rdi,
        regs.rbp,
        regs.rsp,
        regs.r8,
        regs.r9,
        regs.r10,
        regs.r11,
        regs.r12,
        regs.r13,
        regs.r14,
        regs.r15,
        regs.rip,
        regs.rflags,
        regs.cr0,
        regs.cr3,
        regs.cr4,
        regs.efer,
    ] {
        push_u64(out, value);
    }
    let apic = &vcpu.apic;
    push_u32(out, apic.id);
    out.push(apic.tpr);
    push_u32(out, apic.svr);
    push_u32(out, apic.ldr);
    push_u32(out, apic.dfr);
    push_u32(out, apic.esr);
    for word in apic.isr {
        push_u32(out, word);
    }
    for word in apic.irr {
        push_u32(out, word);
    }
    for word in apic.lvt {
        push_u32(out, word);
    }
    push_u32(out, apic.icr_low);
    push_u32(out, apic.icr_high);
    push_u32(out, apic.initial_count);
    push_u32(out, apic.current_count);
    push_u32(out, apic.divide_config);
    out.push(u8::from(apic.timer_armed));
    push_u64(out, apic.timer_fraction);
    push_u64(out, apic.apic_bus_hz);
    push_u64(out, apic.tsc_fraction);
    push_u64(out, apic.tsc);
    push_u64(out, apic.tsc_deadline);
    out.push(u8::from(apic.tsc_deadline_armed));
    match apic.pending_ipi {
        Some((low, high)) => {
            out.push(1);
            push_u32(out, low);
            push_u32(out, high);
        }
        None => {
            out.push(0);
            push_u32(out, 0);
            push_u32(out, 0);
        }
    }
    out.push(u8::from(vcpu.apicv_hw));
    out.push(match vcpu.auto_sched.state {
        AutoApState::Disabled => 0,
        AutoApState::Runnable => 1,
        AutoApState::Halted => 2,
        AutoApState::WaitingPolicy => 3,
    });
    push_u32(out, vcpu.auto_sched.auto_runs);
    push_u32(out, vcpu.auto_sched.suppressed_halts);
    push_u32(out, vcpu.auto_sched.wakeups);
    push_u32(out, vcpu.auto_sched.policy_waits);
    out.extend_from_slice(vcpu.apicv.virtual_apic.page());
    out.extend_from_slice(&vcpu.apicv.posted.encode());
    for word in vcpu.apicv.eoi_exit_bitmap {
        push_u32(out, word);
    }
    push_u32(out, vcpu.apicv.delivered_vectors);
    push_u64(out, vcpu.tsc_offset);
    encode_cpu(out, &vcpu.cpu);
    Ok(())
}

fn decode_vcpu(cursor: &mut Cursor<'_>) -> Result<VcpuSnapshot, SnapshotError> {
    let id = cursor.u64()?;
    let apic_id = cursor.u32()?;
    let flags = cursor.u8()?;
    let startup_vector = cursor.u8()?;
    let abi_version = cursor.u32()?;
    let regs_flags = cursor.u32()?;
    let mut values = [0u64; 22];
    for value in &mut values {
        *value = cursor.u64()?;
    }
    let regs = VmmRegs {
        abi_version,
        flags: regs_flags,
        rax: values[0],
        rbx: values[1],
        rcx: values[2],
        rdx: values[3],
        rsi: values[4],
        rdi: values[5],
        rbp: values[6],
        rsp: values[7],
        r8: values[8],
        r9: values[9],
        r10: values[10],
        r11: values[11],
        r12: values[12],
        r13: values[13],
        r14: values[14],
        r15: values[15],
        rip: values[16],
        rflags: values[17],
        cr0: values[18],
        cr3: values[19],
        cr4: values[20],
        efer: values[21],
    };
    let apic_id_field = cursor.u32()?;
    let tpr = cursor.u8()?;
    let svr = cursor.u32()?;
    let ldr = cursor.u32()?;
    let dfr = cursor.u32()?;
    let esr = cursor.u32()?;
    let mut isr = [0u32; 8];
    for word in &mut isr {
        *word = cursor.u32()?;
    }
    let mut irr = [0u32; 8];
    for word in &mut irr {
        *word = cursor.u32()?;
    }
    let mut lvt = [0u32; 6];
    for word in &mut lvt {
        *word = cursor.u32()?;
    }
    let icr_low = cursor.u32()?;
    let icr_high = cursor.u32()?;
    let initial_count = cursor.u32()?;
    let current_count = cursor.u32()?;
    let divide_config = cursor.u32()?;
    let timer_armed = cursor.u8()? != 0;
    let timer_fraction = cursor.u64()?;
    let apic_bus_hz = cursor.u64()?;
    let tsc_fraction = cursor.u64()?;
    let tsc = cursor.u64()?;
    let tsc_deadline = cursor.u64()?;
    let tsc_deadline_armed = cursor.u8()? != 0;
    let present = cursor.u8()?;
    let low = cursor.u32()?;
    let high = cursor.u32()?;
    let pending_ipi = if present != 0 { Some((low, high)) } else { None };
    let apicv_hw = cursor.u8()? != 0;
    let auto_state = match cursor.u8()? {
        0 => AutoApState::Disabled,
        1 => AutoApState::Runnable,
        2 => AutoApState::Halted,
        3 => AutoApState::WaitingPolicy,
        _ => return Err(SnapshotError::InvalidValue),
    };
    let auto_sched = AutoSchedSnapshot {
        state: auto_state,
        auto_runs: cursor.u32()?,
        suppressed_halts: cursor.u32()?,
        wakeups: cursor.u32()?,
        policy_waits: cursor.u32()?,
    };
    let mut page = [0u8; VIRTUAL_APIC_SIZE];
    page.copy_from_slice(cursor.bytes(VIRTUAL_APIC_SIZE)?);
    let posted_bytes = cursor.bytes(POSTED_DESCRIPTOR_SIZE)?;
    let posted =
        PostedInterruptDescriptor::decode(posted_bytes).ok_or(SnapshotError::InvalidValue)?;
    let mut eoi_exit_bitmap = [0u32; EOI_EXIT_WORDS];
    for word in &mut eoi_exit_bitmap {
        *word = cursor.u32()?;
    }
    let delivered_vectors = cursor.u32()?;
    let tsc_offset = cursor.u64()?;
    let cpu = decode_cpu(cursor)?;
    Ok(VcpuSnapshot {
        id,
        apic_id,
        regs,
        cpu,
        pending_nmi: flags & 1 != 0,
        smp_init_pending: flags & 2 != 0,
        smp_startup_pending: if flags & 4 != 0 {
            Some(startup_vector)
        } else {
            None
        },
        auto_sched,
        apicv: ApicvSnapshot {
            virtual_apic: VirtualApic::from_page(page),
            posted,
            eoi_exit_bitmap,
            delivered_vectors,
        },
        apicv_hw,
        tsc_offset,
        apic: ApicSnapshot {
            id: apic_id_field,
            tpr,
            svr,
            ldr,
            dfr,
            esr,
            isr,
            irr,
            lvt,
            icr_low,
            icr_high,
            initial_count,
            current_count,
            divide_config,
            timer_armed,
            timer_fraction,
            apic_bus_hz,
            tsc_fraction,
            tsc,
            tsc_deadline,
            tsc_deadline_armed,
            pending_ipi,
        },
    })
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], SnapshotError> {
        let end = self.pos.checked_add(len).ok_or(SnapshotError::Truncated)?;
        if end > self.data.len() {
            return Err(SnapshotError::Truncated);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, SnapshotError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, SnapshotError> {
        let bytes: [u8; 2] = self.bytes(2)?.try_into().unwrap_or([0; 2]);
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, SnapshotError> {
        let bytes: [u8; 4] = self.bytes(4)?.try_into().unwrap_or([0; 4]);
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, SnapshotError> {
        let bytes: [u8; 8] = self.bytes(8)?.try_into().unwrap_or([0; 8]);
        Ok(u64::from_le_bytes(bytes))
    }
}

fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// FNV-1a 32-bit checksum.
pub fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = 0x811c_9dc5u32;
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
