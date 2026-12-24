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

//! s9vm : AMD VMCB layout, intercepts and `#VMEXIT` decoding.
//!
//! Counterpart of [`super::control`] (VMCS fields) and [`super::exit`] for
//! AMD-V. Pure module: it manipulates a 4 KiB page of bytes through typed
//! accessors, with no hardware access, so it is testable on the host.
//!
//! Offsets come from AMD64 APM vol. 2, appendix B ("Layout of VMCB"): the
//! control area occupies bytes `0x000..0x400`, the state-save area starts at
//! `0x400`. Every offset, intercept bit and exit code was cross-checked against
//! the Linux `arch/x86/include/asm/svm.h` and `uapi/asm/svm.h` headers.

use super::exit::ExitClass;

/// Size of the VMCB (one page).
pub const VMCB_SIZE: usize = 4096;

/// Control-area offsets.
pub mod ctl {
    /// Intercept CR reads/writes (u32).
    pub const INTERCEPT_CR: usize = 0x000;
    /// Intercept DR reads (u16) / writes (u16).
    pub const INTERCEPT_DR: usize = 0x004;
    /// Exception intercept bitmap (u32, one bit per vector 0..31).
    pub const INTERCEPT_EXCEPTIONS: usize = 0x008;
    /// Intercept vector 3 (u32), see [`super::intercept3`].
    pub const INTERCEPT3: usize = 0x00C;
    /// Intercept vector 4 (u32), see [`super::intercept4`].
    pub const INTERCEPT4: usize = 0x010;
    /// Pause filter threshold (u16).
    pub const PAUSE_FILTER_THRESHOLD: usize = 0x03C;
    /// Pause filter count (u16).
    pub const PAUSE_FILTER_COUNT: usize = 0x03E;
    /// I/O permission map physical address (u64).
    pub const IOPM_BASE_PA: usize = 0x040;
    /// MSR permission map physical address (u64).
    pub const MSRPM_BASE_PA: usize = 0x048;
    /// TSC offset added to the guest's `rdtsc` (u64).
    pub const TSC_OFFSET: usize = 0x050;
    /// Guest ASID (u32).
    pub const ASID: usize = 0x058;
    /// TLB control (u8), see [`super::tlb`].
    pub const TLB_CONTROL: usize = 0x05C;
    /// Virtual interrupt control (u64).
    pub const V_INTR: usize = 0x060;
    /// Interrupt shadow (u64, bit 0).
    pub const INTERRUPT_SHADOW: usize = 0x068;
    /// Exit code (u64).
    pub const EXIT_CODE: usize = 0x070;
    /// Exit information 1 (u64).
    pub const EXIT_INFO1: usize = 0x078;
    /// Exit information 2 (u64).
    pub const EXIT_INFO2: usize = 0x080;
    /// Interrupted event information (u64).
    pub const EXIT_INT_INFO: usize = 0x088;
    /// Error code of the interrupted event (u32).
    pub const EXIT_INT_INFO_ERR: usize = 0x08C;
    /// Nested paging control (u64, bit 0 = enable).
    pub const NESTED_CTL: usize = 0x090;
    /// Event injection (u32).
    pub const EVENT_INJ: usize = 0x0A8;
    /// Event injection error code (u32).
    pub const EVENT_INJ_ERR: usize = 0x0AC;
    /// Nested page table root (`nCR3`, u64).
    pub const NESTED_CR3: usize = 0x0B0;
    /// LBR virtualization control (u64).
    pub const LBR_CTL: usize = 0x0B8;
    /// VMCB clean bits (u32).
    pub const CLEAN: usize = 0x0C0;
    /// Next sequential RIP, valid with `NRIP_SAVE` (u64).
    pub const NEXT_RIP: usize = 0x0C8;
    /// Number of valid instruction bytes (u8), decode assists.
    pub const INSN_LEN: usize = 0x0D0;
    /// Fetched instruction bytes (15 bytes), decode assists.
    pub const INSN_BYTES: usize = 0x0D1;
}

/// State-save-area offsets (absolute within the VMCB).
pub mod save {
    /// Start of the state-save area.
    pub const BASE: usize = 0x400;
    /// Segment registers: 16 bytes each (selector u16, attrib u16, limit u32, base u64).
    pub const ES: usize = BASE;
    pub const CS: usize = BASE + 0x10;
    pub const SS: usize = BASE + 0x20;
    pub const DS: usize = BASE + 0x30;
    pub const FS: usize = BASE + 0x40;
    pub const GS: usize = BASE + 0x50;
    pub const GDTR: usize = BASE + 0x60;
    pub const LDTR: usize = BASE + 0x70;
    pub const IDTR: usize = BASE + 0x80;
    pub const TR: usize = BASE + 0x90;
    /// Current privilege level (u8).
    pub const CPL: usize = BASE + 0xCB;
    pub const EFER: usize = BASE + 0xD0;
    pub const CR4: usize = BASE + 0x148;
    pub const CR3: usize = BASE + 0x150;
    pub const CR0: usize = BASE + 0x158;
    pub const DR7: usize = BASE + 0x160;
    pub const DR6: usize = BASE + 0x168;
    pub const RFLAGS: usize = BASE + 0x170;
    pub const RIP: usize = BASE + 0x178;
    pub const RSP: usize = BASE + 0x1D8;
    pub const RAX: usize = BASE + 0x1F8;
    pub const STAR: usize = BASE + 0x200;
    pub const LSTAR: usize = BASE + 0x208;
    pub const CSTAR: usize = BASE + 0x210;
    pub const SFMASK: usize = BASE + 0x218;
    pub const KERNEL_GS_BASE: usize = BASE + 0x220;
    pub const SYSENTER_CS: usize = BASE + 0x228;
    pub const SYSENTER_ESP: usize = BASE + 0x230;
    pub const SYSENTER_EIP: usize = BASE + 0x238;
    pub const CR2: usize = BASE + 0x240;
    pub const G_PAT: usize = BASE + 0x268;
}

/// CR-access intercept bits (offset `0x000`): low half reads, high half writes.
pub mod intercept_cr {
    pub const CR8_READ: u32 = 1 << 8;
    pub const CR8_WRITE: u32 = 1 << (16 + 8);
}

/// Intercept vector 3 bits (offset `0x00C`).
pub mod intercept3 {
    pub const INTR: u32 = 1 << 0;
    pub const NMI: u32 = 1 << 1;
    pub const SMI: u32 = 1 << 2;
    pub const INIT: u32 = 1 << 3;
    pub const VINTR: u32 = 1 << 4;
    pub const RDTSC: u32 = 1 << 14;
    pub const RDPMC: u32 = 1 << 15;
    pub const CPUID: u32 = 1 << 18;
    pub const INVD: u32 = 1 << 22;
    pub const PAUSE: u32 = 1 << 23;
    pub const HLT: u32 = 1 << 24;
    pub const INVLPG: u32 = 1 << 25;
    pub const INVLPGA: u32 = 1 << 26;
    /// I/O instructions, filtered by the I/O permission map.
    pub const IOIO_PROT: u32 = 1 << 27;
    /// `rdmsr`/`wrmsr`, filtered by the MSR permission map.
    pub const MSR_PROT: u32 = 1 << 28;
    pub const TASK_SWITCH: u32 = 1 << 29;
    pub const SHUTDOWN: u32 = 1 << 31;
}

/// Intercept vector 4 bits (offset `0x010`).
pub mod intercept4 {
    /// `vmrun` **must** be intercepted (hardware requirement).
    pub const VMRUN: u32 = 1 << 0;
    pub const VMMCALL: u32 = 1 << 1;
    pub const VMLOAD: u32 = 1 << 2;
    pub const VMSAVE: u32 = 1 << 3;
    pub const STGI: u32 = 1 << 4;
    pub const CLGI: u32 = 1 << 5;
    pub const SKINIT: u32 = 1 << 6;
    pub const RDTSCP: u32 = 1 << 7;
    pub const WBINVD: u32 = 1 << 9;
    pub const MONITOR: u32 = 1 << 10;
    pub const MWAIT: u32 = 1 << 11;
    pub const XSETBV: u32 = 1 << 13;
}

/// Intercepts that the base layer always installs: the hardware requires
/// `vmrun`, and the guest must not be able to use the other SVM instructions.
pub const MANDATORY_INTERCEPT4: u32 = intercept4::VMRUN
    | intercept4::VMMCALL
    | intercept4::VMLOAD
    | intercept4::VMSAVE
    | intercept4::STGI
    | intercept4::CLGI
    | intercept4::SKINIT;

/// VMCB clean-bit groups (APM vol. 2, 15.15.3).
///
/// A set bit tells the processor that the corresponding state in the VMCB
/// has not changed since the last successful `VMRUN`, so it may keep its
/// cached copy instead of reloading it from memory.
pub mod clean {
    /// Intercept vectors, TSC offset and pause-filter count.
    pub const INTERCEPTS: u32 = 1 << 0;
    /// I/O and MSR permission-map base addresses.
    pub const PERM_MAP: u32 = 1 << 1;
    /// Address-space identifier.
    pub const ASID: u32 = 1 << 2;
    /// Virtual interrupt control (`V_INTR`, `V_TPR`).
    pub const INTR: u32 = 1 << 3;
    /// Nested page tables (`nNPT`, `nCR3`, `gPAT`).
    pub const NPT: u32 = 1 << 4;
    /// `CR0`, `CR3`, `CR4`, `EFER`.
    pub const CR: u32 = 1 << 5;
    /// `DR6`, `DR7`.
    pub const DR: u32 = 1 << 6;
    /// `GDTR`, `IDTR`.
    pub const DT: u32 = 1 << 7;
    /// `CS`, `DS`, `SS`, `ES` and `CPL`.
    pub const SEG: u32 = 1 << 8;
    /// `CR2`.
    pub const CR2: u32 = 1 << 9;
    /// Last-branch-record state.
    pub const LBR: u32 = 1 << 10;
    /// AVIC state.
    pub const AVIC: u32 = 1 << 11;
}

/// Clean groups whose VMCB state is written only at vCPU creation and never
/// modified afterwards: the permission-map bases and the ASID.
///
/// The intercept group is deliberately excluded: the interrupt-window path
/// updates the `VINTR` intercept between entries.
pub const CLEAN_STABLE: u32 = clean::PERM_MAP | clean::ASID;

/// `TLB_CONTROL` values.
pub mod tlb {
    pub const DO_NOTHING: u8 = 0;
    pub const FLUSH_ALL: u8 = 1;
    pub const FLUSH_ASID: u8 = 3;
    pub const FLUSH_ASID_LOCAL: u8 = 7;
}

/// `NESTED_CTL` bit 0: nested paging enable.
pub const NESTED_CTL_NP_ENABLE: u64 = 1;

/// `EVENT_INJ` encoding (APM vol. 2, 15.20).
pub mod event_inj {
    /// Valid bit.
    pub const VALID: u32 = 1 << 31;
    /// Error code valid bit.
    pub const ERROR_CODE_VALID: u32 = 1 << 11;
    /// Type: external interrupt.
    pub const TYPE_INTR: u32 = 0 << 8;
    /// Type: NMI.
    pub const TYPE_NMI: u32 = 2 << 8;
    /// Type: hardware exception.
    pub const TYPE_EXCEPTION: u32 = 3 << 8;
    /// Type: software interrupt.
    pub const TYPE_SOFT: u32 = 4 << 8;

    /// Encodes an event with no error code.
    pub const fn encode(vector: u8, kind: u32) -> u32 {
        VALID | kind | vector as u32
    }

    /// Encodes a hardware exception with an error code.
    pub const fn encode_with_error(vector: u8) -> u32 {
        VALID | ERROR_CODE_VALID | TYPE_EXCEPTION | vector as u32
    }
}

/// `#VMEXIT` codes (APM vol. 2, appendix C).
pub mod exit_code {
    pub const CR_READ_BASE: u64 = 0x00;
    pub const CR_WRITE_BASE: u64 = 0x10;
    pub const DR_READ_BASE: u64 = 0x20;
    pub const DR_WRITE_BASE: u64 = 0x30;
    pub const EXCEPTION_BASE: u64 = 0x40;
    pub const INTR: u64 = 0x60;
    pub const NMI: u64 = 0x61;
    pub const SMI: u64 = 0x62;
    pub const INIT: u64 = 0x63;
    pub const VINTR: u64 = 0x64;
    pub const RDTSC: u64 = 0x6E;
    pub const RDPMC: u64 = 0x6F;
    pub const CPUID: u64 = 0x72;
    pub const INVD: u64 = 0x76;
    pub const PAUSE: u64 = 0x77;
    pub const HLT: u64 = 0x78;
    pub const INVLPG: u64 = 0x79;
    pub const INVLPGA: u64 = 0x7A;
    pub const IOIO: u64 = 0x7B;
    pub const MSR: u64 = 0x7C;
    pub const TASK_SWITCH: u64 = 0x7D;
    pub const SHUTDOWN: u64 = 0x7F;
    pub const VMRUN: u64 = 0x80;
    pub const VMMCALL: u64 = 0x81;
    pub const VMLOAD: u64 = 0x82;
    pub const VMSAVE: u64 = 0x83;
    pub const STGI: u64 = 0x84;
    pub const CLGI: u64 = 0x85;
    pub const SKINIT: u64 = 0x86;
    pub const RDTSCP: u64 = 0x87;
    pub const WBINVD: u64 = 0x89;
    pub const MONITOR: u64 = 0x8A;
    pub const MWAIT: u64 = 0x8B;
    pub const MWAIT_COND: u64 = 0x8C;
    pub const XSETBV: u64 = 0x8D;
    pub const CR_WRITE_TRAP_BASE: u64 = 0x90;
    /// Nested page fault (the EPT violation of AMD).
    pub const NPF: u64 = 0x400;
    /// Invalid guest state: `vmrun` failed its consistency checks.
    pub const INVALID: u64 = u64::MAX;
}

/// Classifies an exit code into the shared [`ExitClass`], so that the
/// dispatcher written for VT-x can be reused unchanged.
pub const fn classify(code: u64) -> ExitClass {
    use exit_code as c;
    match code {
        0x00..=0x1F | 0x90..=0x9F => ExitClass::ControlRegister,
        0x20..=0x3F => ExitClass::DebugRegister,
        0x40..=0x5F => ExitClass::ExceptionOrNmi,
        c::INTR | c::SMI | c::INIT => ExitClass::ExternalInterrupt,
        c::NMI => ExitClass::ExceptionOrNmi,
        c::VINTR => ExitClass::InterruptWindow,
        c::RDTSC | c::RDTSCP | c::RDPMC => ExitClass::Timestamp,
        c::CPUID => ExitClass::Cpuid,
        c::INVD | c::WBINVD => ExitClass::Cache,
        c::PAUSE => ExitClass::Pause,
        c::HLT => ExitClass::Halt,
        c::INVLPG | c::INVLPGA => ExitClass::Tlb,
        c::IOIO => ExitClass::IoPort,
        c::MSR => ExitClass::Msr,
        c::SHUTDOWN => ExitClass::TripleFault,
        c::VMMCALL => ExitClass::Call,
        c::MONITOR | c::MWAIT | c::MWAIT_COND => ExitClass::MonitorWait,
        c::XSETBV => ExitClass::ExtendedState,
        c::NPF => ExitClass::EptViolation,
        c::INVALID => ExitClass::EntryFailure,
        _ => ExitClass::Unknown,
    }
}

/// Decoded nested page fault (`EXIT_INFO1` of an `NPF` exit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NestedFault {
    /// The translation was present (protection fault) rather than missing.
    pub present: bool,
    /// The access was a write.
    pub write: bool,
    /// The access was an instruction fetch.
    pub fetch: bool,
    /// The fault occurred while walking the guest page tables.
    pub during_guest_walk: bool,
    /// Faulting guest physical address (`EXIT_INFO2`).
    pub gpa: u64,
}

impl NestedFault {
    /// Decodes `EXIT_INFO1` / `EXIT_INFO2`.
    pub const fn decode(info1: u64, info2: u64) -> Self {
        Self {
            present: info1 & 1 != 0,
            write: info1 & (1 << 1) != 0,
            fetch: info1 & (1 << 4) != 0,
            // Bit 32: final guest physical address access; bit 33: guest page table access.
            during_guest_walk: info1 & (1 << 33) != 0,
            gpa: info2,
        }
    }
}

/// Decoded I/O intercept (`EXIT_INFO1` of an `IOIO` exit, APM vol. 2, 15.10.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IoExit {
    /// Port number.
    pub port: u16,
    /// `in` (read from the port) rather than `out`.
    pub is_in: bool,
    /// String instruction (`ins`/`outs`).
    pub string: bool,
    /// `rep` prefix.
    pub rep: bool,
    /// Access size in bytes (1, 2 or 4).
    pub size: u8,
    /// RIP of the instruction that follows (`EXIT_INFO2`).
    pub next_rip: u64,
}

impl IoExit {
    /// Decodes `EXIT_INFO1` / `EXIT_INFO2`. Returns `None` if no size bit is
    /// set (malformed information).
    pub const fn decode(info1: u64, info2: u64) -> Option<Self> {
        let size = if info1 & (1 << 4) != 0 {
            1
        } else if info1 & (1 << 5) != 0 {
            2
        } else if info1 & (1 << 6) != 0 {
            4
        } else {
            return None;
        };
        Some(Self {
            port: (info1 >> 16) as u16,
            is_in: info1 & 1 != 0,
            string: info1 & (1 << 2) != 0,
            rep: info1 & (1 << 3) != 0,
            size,
            next_rip: info2,
        })
    }
}

/// True if an `MSR` exit is a `wrmsr` (`EXIT_INFO1` = 1) rather than `rdmsr`.
/// The MSR index is in the guest `ecx`.
pub const fn msr_exit_is_write(info1: u64) -> bool {
    info1 & 1 != 0
}

/// One VMCB: 4 KiB, page-aligned, zero-initialized.
#[repr(C, align(4096))]
pub struct Vmcb {
    bytes: [u8; VMCB_SIZE],
}

impl Vmcb {
    /// A zeroed VMCB.
    pub const fn new() -> Self {
        Self {
            bytes: [0; VMCB_SIZE],
        }
    }

    /// Raw view, for hardware access.
    pub fn as_bytes(&self) -> &[u8; VMCB_SIZE] {
        &self.bytes
    }

    /// Reads a `u8` field.
    pub fn read8(&self, offset: usize) -> u8 {
        self.bytes[offset]
    }

    /// Reads a `u16` field.
    pub fn read16(&self, offset: usize) -> u16 {
        u16::from_le_bytes([self.bytes[offset], self.bytes[offset + 1]])
    }

    /// Reads a `u32` field.
    pub fn read32(&self, offset: usize) -> u32 {
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&self.bytes[offset..offset + 4]);
        u32::from_le_bytes(raw)
    }

    /// Reads a `u64` field.
    pub fn read64(&self, offset: usize) -> u64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&self.bytes[offset..offset + 8]);
        u64::from_le_bytes(raw)
    }

    /// Writes a `u8` field.
    pub fn write8(&mut self, offset: usize, value: u8) {
        self.bytes[offset] = value;
    }

    /// Writes a `u16` field.
    pub fn write16(&mut self, offset: usize, value: u16) {
        self.bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    /// Writes a `u32` field.
    pub fn write32(&mut self, offset: usize, value: u32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// Writes a `u64` field.
    pub fn write64(&mut self, offset: usize, value: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Writes a segment register (selector, attributes, limit, base).
    ///
    /// `attrib` uses the VMCB packed format: bits 0-7 = type/S/DPL/P,
    /// bits 8-11 = AVL/L/D/B/G (the access-rights byte followed by the
    /// flags nibble of a descriptor).
    pub fn write_segment(
        &mut self,
        offset: usize,
        selector: u16,
        attrib: u16,
        limit: u32,
        base: u64,
    ) {
        self.write16(offset, selector);
        self.write16(offset + 2, attrib);
        self.write32(offset + 4, limit);
        self.write64(offset + 8, base);
    }

    /// Reads a segment register as `(selector, attrib, limit, base)`.
    pub fn read_segment(&self, offset: usize) -> (u16, u16, u32, u64) {
        (
            self.read16(offset),
            self.read16(offset + 2),
            self.read32(offset + 4),
            self.read64(offset + 8),
        )
    }

    /// Installs the always-on intercepts (see [`MANDATORY_INTERCEPT4`]).
    pub fn install_mandatory_intercepts(&mut self) {
        let current = self.read32(ctl::INTERCEPT4);
        self.write32(ctl::INTERCEPT4, current | MANDATORY_INTERCEPT4);
    }

    /// Enables nested paging with the given `nCR3` and guest ASID.
    ///
    /// ASID 0 is reserved for the host: the guest ASID must be non-zero.
    pub fn enable_nested_paging(&mut self, ncr3: u64, asid: u32) {
        debug_assert!(asid != 0);
        self.write64(ctl::NESTED_CTL, NESTED_CTL_NP_ENABLE);
        self.write64(ctl::NESTED_CR3, ncr3);
        self.write32(ctl::ASID, asid);
        // The cached state of the VMCB is stale: force a reload.
        self.write32(ctl::CLEAN, 0);
    }

    /// Exit code of the last `#VMEXIT`.
    pub fn exit_code(&self) -> u64 {
        self.read64(ctl::EXIT_CODE)
    }

    /// Class of the last `#VMEXIT`.
    pub fn exit_class(&self) -> ExitClass {
        classify(self.exit_code())
    }

    /// Decoded nested page fault, if the last exit was one.
    pub fn nested_fault(&self) -> Option<NestedFault> {
        if self.exit_code() != exit_code::NPF {
            return None;
        }
        Some(NestedFault::decode(
            self.read64(ctl::EXIT_INFO1),
            self.read64(ctl::EXIT_INFO2),
        ))
    }

    /// Queues an event for injection at the next `vmrun`.
    pub fn inject(&mut self, event: u32, error_code: u32) {
        self.write32(ctl::EVENT_INJ, event);
        self.write32(ctl::EVENT_INJ_ERR, error_code);
    }

    /// Advances the guest RIP past the intercepted instruction using the
    /// hardware-provided `NEXT_RIP` (requires `NRIP_SAVE`). Returns `false`
    /// if `NEXT_RIP` is zero (feature absent): the caller must decode.
    pub fn advance_rip_from_next(&mut self) -> bool {
        let next = self.read64(ctl::NEXT_RIP);
        if next == 0 {
            return false;
        }
        self.write64(save::RIP, next);
        true
    }
}

impl Default for Vmcb {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(core::mem::size_of::<Vmcb>() == VMCB_SIZE);
const _: () = assert!(core::mem::align_of::<Vmcb>() == 4096);
