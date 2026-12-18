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

//! s9vm : translation of AMD `#VMEXIT` information to the VT-x exit format.
//!
//! The exit dispatcher, the device model and the policy events of s9vm all
//! consume the VT-x shape of an exit: a basic reason number, an exit
//! qualification, a guest-physical address and an instruction length
//! ([`super::vcpu::ExitInfo`]). Rather than duplicate them, the AMD backend
//! converts each `#VMEXIT` into that shape: this module is the pure part of
//! the conversion (no hardware access, testable on the host).
//!
//! Qualification formats follow the Intel SDM vol. 3C, tables 28-5 (I/O
//! instructions) and 28-7 (EPT violations), the ones the replay code
//! ([`super::emulate`]) decodes.

use super::{
    exit::{self, ExitReason},
    svm_vmcb::{exit_code, IoExit, NestedFault},
};

/// Reason number reported for a `#VMEXIT` code, in the VT-x numbering.
///
/// The mapping is chosen so that `ExitReason::class()` of the result equals
/// [`super::svm_vmcb::classify`] of the AMD code.
pub const fn vmx_reason(code: u64, info1: u64) -> u16 {
    use exit_code as c;
    match code {
        0x00..=0x1F | 0x90..=0x9F => exit::CONTROL_REGISTER,
        0x20..=0x3F => exit::DR_ACCESS,
        0x40..=0x5F | c::NMI => exit::EXCEPTION_OR_NMI,
        c::INTR | c::SMI | c::INIT => exit::EXTERNAL_INTERRUPT,
        c::VINTR => exit::PENDING_INTERRUPT,
        c::RDTSC => exit::RDTSC,
        c::RDTSCP => exit::RDTSCP,
        c::RDPMC => exit::RDPMC,
        c::CPUID => exit::CPUID,
        c::INVD => exit::INVD,
        c::WBINVD => exit::WBINVD,
        c::PAUSE => exit::PAUSE,
        c::HLT => exit::HLT,
        c::INVLPG | c::INVLPGA => exit::INVLPG,
        c::IOIO => exit::IO_INSTRUCTION,
        c::MSR => {
            if info1 & 1 != 0 {
                exit::MSR_WRITE
            } else {
                exit::MSR_READ
            }
        }
        c::SHUTDOWN => exit::TRIPLE_FAULT,
        c::VMMCALL => exit::VMCALL,
        c::MONITOR => exit::MONITOR_INSTRUCTION,
        c::MWAIT | c::MWAIT_COND => exit::MWAIT,
        c::XSETBV => exit::XSETBV,
        c::NPF => exit::EPT_VIOLATION,
        // `u64::MAX`: invalid guest state, reported as an entry failure.
        c::INVALID => exit::INVALID_GUEST_STATE,
        // VMRUN/VMLOAD/VMSAVE/STGI/CLGI/SKINIT and anything unknown: no VT-x
        // counterpart that the dispatcher treats specially.
        _ => exit::GETSEC,
    }
}

/// Decoded reason of a `#VMEXIT`, in the VT-x form.
pub const fn exit_reason(code: u64, info1: u64) -> ExitReason {
    ExitReason {
        reason: vmx_reason(code, info1),
        entry_failed: code == exit_code::INVALID,
    }
}

/// VT-x I/O-instruction exit qualification (SDM table 28-5).
///
/// bits 2:0 size-1, bit 3 direction (1 = `in`), bit 4 string, bit 5 `rep`,
/// bits 31:16 port.
pub const fn io_qualification(io: &IoExit) -> u64 {
    let mut q = (io.size as u64 - 1) & 0x7;
    if io.is_in {
        q |= 1 << 3;
    }
    if io.string {
        q |= 1 << 4;
    }
    if io.rep {
        q |= 1 << 5;
    }
    q | ((io.port as u64) << 16)
}

/// VT-x EPT-violation exit qualification (SDM table 28-7), access bits and
/// the "guest page-table walk" flag: bit 0 data read, bit 1 data write, bit 2
/// instruction fetch, bit 8 the access was made by a guest page-table walk.
pub const fn npf_qualification(fault: &NestedFault) -> u64 {
    let mut qualification = if fault.fetch {
        1 << 2
    } else if fault.write {
        1 << 1
    } else {
        1
    };
    if fault.during_guest_walk {
        qualification |= 1 << 8;
    }
    qualification
}

/// True when the VMCB NEXT_RIP field is architecturally defined for this exit
/// code (APM vol. 2, "EXITINFO2"). IOIO always reports it in EXITINFO2 and is
/// handled separately.
pub const fn next_rip_valid(code: u64) -> bool {
    matches!(
        code,
        exit_code::MSR
            | exit_code::CPUID
            | exit_code::HLT
            | exit_code::PAUSE
            | exit_code::RDTSC
            | exit_code::RDTSCP
            | exit_code::XSETBV
            | exit_code::VMMCALL
            | exit_code::INVD
            | exit_code::WBINVD
            | exit_code::INVLPG
            | exit_code::INVLPGA
    )
}

/// Default length of the intercepted instruction when the CPU did not report
/// the next RIP (`NRIP_SAVE` absent). Only instructions with a fixed encoding
/// qualify; `0` means "unknown, the caller must decode".
pub const fn fixed_instruction_length(code: u64) -> u32 {
    match code {
        exit_code::CPUID => 2,   // 0F A2
        exit_code::MSR => 2,     // 0F 30 / 0F 32
        exit_code::HLT => 1,     // F4
        exit_code::RDTSC => 2,   // 0F 31
        exit_code::RDTSCP => 3,  // 0F 01 F9
        exit_code::VMMCALL => 3, // 0F 01 D9
        exit_code::XSETBV => 3,  // 0F 01 D1
        exit_code::WBINVD | exit_code::INVD => 2,
        exit_code::PAUSE => 2, // F3 90
        _ => 0,
    }
}

/// Everything the VT-x dispatcher reads from an exit, derived from AMD
/// information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VmxExit {
    /// Decoded reason (VT-x numbering).
    pub reason: ExitReason,
    /// Exit qualification.
    pub qualification: u64,
    /// Guest-physical address (NPF only).
    pub guest_physical_address: u64,
    /// Length of the intercepted instruction, `0` if unknown.
    pub instruction_length: u32,
}

/// Converts the raw `#VMEXIT` fields.
///
/// `rip` is the guest RIP at the exit (used with the I/O next-RIP to derive
/// the instruction length); `next_rip` is the VMCB `NEXT_RIP` (`0` if absent).
pub fn translate(code: u64, info1: u64, info2: u64, rip: u64, next_rip: u64) -> VmxExit {
    let mut out = VmxExit {
        reason: exit_reason(code, info1),
        ..VmxExit::default()
    };
    match code {
        exit_code::IOIO => {
            if let Some(io) = IoExit::decode(info1, info2) {
                out.qualification = io_qualification(&io);
                // For I/O, `EXIT_INFO2` always holds the next RIP.
                out.instruction_length = io.next_rip.wrapping_sub(rip) as u32;
            }
        }
        exit_code::NPF => {
            let fault = NestedFault::decode(info1, info2);
            out.qualification = npf_qualification(&fault);
            out.guest_physical_address = fault.gpa;
        }
        _ => {
            // NEXT_RIP is only architecturally defined for some intercepts;
            // on the others it may hold a stale value from a previous exit.
            // With NRIP_SAVE the CPU also writes it for the intercepts where
            // it is meaningful, so accept it only there and only when it
            // describes a plausible instruction length.
            let candidate = next_rip.wrapping_sub(rip);
            out.instruction_length = if next_rip_valid(code)
                && next_rip > rip
                && candidate <= 15
            {
                candidate as u32
            } else {
                fixed_instruction_length(code)
            };
        }
    }
    out
}
