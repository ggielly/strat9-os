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

//! s9vm : decoding of AMD SVM capabilities.
//!
//! Counterpart of [`super::caps`] for AMD-V. Like it, this module is **pure**:
//! it reads neither CPUID nor MSRs itself, it receives raw register values
//! read by the kernel layer ([`super::svm`]). It is compilable and testable on
//! the host (L2 tests).
//!
//! Sources: AMD64 APM vol. 2, chapter 15 ("Secure Virtual Machine"), CPUID
//! functions `0x8000_0001` and `0x8000_000A`, `VM_CR` (`0xC001_0114`).

/// MSR `EFER`.
pub const MSR_EFER: u32 = 0xC000_0080;
/// `EFER` bit 12: SVM enable.
pub const EFER_SVME: u64 = 1 << 12;
/// MSR `VM_CR`: SVM control (lock and disable bits).
pub const MSR_VM_CR: u32 = 0xC001_0114;
/// `VM_CR` bit 3: `LOCK`, `SVMDIS` can no longer be changed.
pub const VM_CR_LOCK: u64 = 1 << 3;
/// `VM_CR` bit 4: `SVMDIS`, SVM disabled.
pub const VM_CR_SVMDIS: u64 = 1 << 4;
/// MSR `VM_HSAVE_PA`: physical address of the host state-save area.
pub const MSR_VM_HSAVE_PA: u32 = 0xC001_0117;

/// CPUID `0x8000_0001` ECX bit 2: SVM supported.
pub const CPUID_EXT1_ECX_SVM: u32 = 1 << 2;

/// Feature bits of CPUID `0x8000_000A` EDX.
pub mod feature {
    /// Nested paging.
    pub const NPT: u32 = 1 << 0;
    /// LBR virtualization.
    pub const LBR_VIRT: u32 = 1 << 1;
    /// SVM lock (`SVM_KEY`).
    pub const SVM_LOCK: u32 = 1 << 2;
    /// Next-RIP saved on `#VMEXIT` (avoids decoding the instruction).
    pub const NRIP_SAVE: u32 = 1 << 3;
    /// TSC rate MSR.
    pub const TSC_RATE_MSR: u32 = 1 << 4;
    /// VMCB clean bits.
    pub const VMCB_CLEAN: u32 = 1 << 5;
    /// Flush by ASID (otherwise only flush-all).
    pub const FLUSH_BY_ASID: u32 = 1 << 6;
    /// Decode assists (instruction bytes / operands on exit).
    pub const DECODE_ASSISTS: u32 = 1 << 7;
    /// Pause intercept filter.
    pub const PAUSE_FILTER: u32 = 1 << 10;
    /// Pause filter threshold.
    pub const PAUSE_FILTER_THRESHOLD: u32 = 1 << 12;
    /// AVIC (virtual interrupt controller).
    pub const AVIC: u32 = 1 << 13;
    /// Virtualized `VMSAVE`/`VMLOAD`.
    pub const V_VMSAVE_VMLOAD: u32 = 1 << 15;
    /// Virtual GIF.
    pub const VGIF: u32 = 1 << 16;
}

/// Why SVM cannot be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvmCapsError {
    /// CPUID does not advertise SVM.
    NotSupported,
    /// `VM_CR.SVMDIS` is set: disabled by the firmware.
    DisabledByFirmware,
    /// Nested paging is absent: s9vm needs second-level translation.
    NestedPagingUnavailable,
    /// The CPU exposes no usable guest ASID (ASID 0 is the host's).
    NoGuestAsid,
}

/// Decoded SVM capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvmCaps {
    /// CPUID advertises SVM.
    pub supported: bool,
    /// `VM_CR.SVMDIS` is clear.
    pub allowed: bool,
    /// `VM_CR.LOCK` is set.
    pub vm_cr_locked: bool,
    /// SVM revision (CPUID `0x8000_000A` EAX[7:0]).
    pub revision: u8,
    /// Number of address space identifiers (ASID 0 is reserved for the host).
    pub asid_count: u32,
    /// Raw feature bits (CPUID `0x8000_000A` EDX), see [`feature`].
    pub features: u32,
}

impl SvmCaps {
    /// Decodes the raw register values.
    ///
    /// * `ext1_ecx`: CPUID `0x8000_0001` ECX.
    /// * `leaf_a`: CPUID `0x8000_000A` as `[eax, ebx, ecx, edx]`.
    /// * `vm_cr`: value of `VM_CR` (ignored when `ext1_ecx` has no SVM).
    pub const fn from_raw(ext1_ecx: u32, leaf_a: [u32; 4], vm_cr: u64) -> Self {
        let supported = ext1_ecx & CPUID_EXT1_ECX_SVM != 0;
        if !supported {
            return Self {
                supported: false,
                allowed: false,
                vm_cr_locked: false,
                revision: 0,
                asid_count: 0,
                features: 0,
            };
        }
        Self {
            supported,
            allowed: vm_cr & VM_CR_SVMDIS == 0,
            vm_cr_locked: vm_cr & VM_CR_LOCK != 0,
            revision: (leaf_a[0] & 0xFF) as u8,
            asid_count: leaf_a[1],
            features: leaf_a[3],
        }
    }

    /// True if the feature bit(s) are all present.
    pub const fn has(&self, bits: u32) -> bool {
        self.features & bits == bits
    }

    /// Checks that the platform can host s9vm guests.
    pub const fn validate(&self) -> Result<(), SvmCapsError> {
        if !self.supported {
            return Err(SvmCapsError::NotSupported);
        }
        if !self.allowed {
            return Err(SvmCapsError::DisabledByFirmware);
        }
        if !self.has(feature::NPT) {
            return Err(SvmCapsError::NestedPagingUnavailable);
        }
        // ASID 0 belongs to the host; guests use 1..asid_count.
        if self.asid_count < 2 {
            return Err(SvmCapsError::NoGuestAsid);
        }
        Ok(())
    }

    /// Largest ASID usable by a guest.
    pub const fn max_guest_asid(&self) -> u32 {
        if self.asid_count < 2 {
            0
        } else {
            self.asid_count - 1
        }
    }

    /// Short summary for logs.
    pub fn summary(&self) -> alloc::string::String {
        use alloc::format;
        let flag = |bits: u32, name: &'static str| if self.has(bits) { name } else { "-" };
        format!(
            "AMD-V rev {} asid={} [{} {} {} {} {} {}]",
            self.revision,
            self.asid_count,
            flag(feature::NPT, "npt"),
            flag(feature::NRIP_SAVE, "nrips"),
            flag(feature::VMCB_CLEAN, "vmcbclean"),
            flag(feature::FLUSH_BY_ASID, "flushasid"),
            flag(feature::DECODE_ASSISTS, "decode"),
            flag(feature::AVIC, "avic"),
        )
    }
}
