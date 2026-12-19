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

//! L2: conversion of AMD `#VMEXIT` information to the VT-x exit shape.

extern crate alloc;

#[path = "../../kernel/src/s9vm/exit.rs"]
mod exit;
#[path = "../../kernel/src/s9vm/svm_exit.rs"]
mod svm_exit;
#[path = "../../kernel/src/s9vm/svm_vmcb.rs"]
mod svm_vmcb;

use exit::ExitClass;
use svm_exit::{exit_reason, fixed_instruction_length, translate, vmx_reason};
use svm_vmcb::{classify, exit_code};

/// Every code the dispatcher can meet, with an `info1` that makes sense.
const CODES: &[u64] = &[
    0x00, 0x10, 0x1F, 0x20, 0x3F, 0x40, 0x4E, 0x5F, // CR / DR / exceptions
    exit_code::INTR,
    exit_code::NMI,
    exit_code::SMI,
    exit_code::INIT,
    exit_code::VINTR,
    exit_code::RDTSC,
    exit_code::RDTSCP,
    exit_code::RDPMC,
    exit_code::CPUID,
    exit_code::INVD,
    exit_code::WBINVD,
    exit_code::PAUSE,
    exit_code::HLT,
    exit_code::INVLPG,
    exit_code::INVLPGA,
    exit_code::IOIO,
    exit_code::MSR,
    exit_code::SHUTDOWN,
    exit_code::VMMCALL,
    exit_code::MONITOR,
    exit_code::MWAIT,
    exit_code::XSETBV,
    exit_code::NPF,
    exit_code::INVALID,
];

/// The VT-x class of the synthesized reason must equal the AMD classification:
/// that is what lets the VT-x dispatcher run unchanged.
#[test]
fn synthesized_reason_keeps_the_exit_class() {
    for &code in CODES {
        for info1 in [0u64, 1] {
            let reason = exit_reason(code, info1);
            assert_eq!(
                reason.class(),
                classify(code),
                "code {code:#x} info1 {info1}: reason {}",
                reason.reason
            );
        }
    }
}

#[test]
fn msr_direction_selects_read_or_write_reason() {
    assert_eq!(vmx_reason(exit_code::MSR, 0), exit::MSR_READ);
    assert_eq!(vmx_reason(exit_code::MSR, 1), exit::MSR_WRITE);
    assert_eq!(exit_reason(exit_code::MSR, 1).class(), ExitClass::Msr);
}

#[test]
fn invalid_guest_state_is_an_entry_failure() {
    let reason = exit_reason(exit_code::INVALID, 0);
    assert!(reason.entry_failed);
    assert_eq!(reason.class(), ExitClass::EntryFailure);
}

#[test]
fn guest_svm_instructions_never_look_like_a_known_exit() {
    for code in [exit_code::VMRUN, exit_code::VMLOAD, exit_code::VMSAVE, exit_code::STGI, exit_code::CLGI] {
        assert_eq!(exit_reason(code, 0).class(), ExitClass::Unknown, "code {code:#x}");
    }
}

#[test]
fn io_out_is_translated_to_a_vmx_qualification() {
    // `out 0x3f8, al` at rip 0x1000, next rip 0x1002.
    let info1 = (0x3F8u64 << 16) | (1 << 4);
    let exit = translate(exit_code::IOIO, info1, 0x1002, 0x1000, 0);
    assert_eq!(exit.reason.reason, exit::IO_INSTRUCTION);
    // size-1 = 0, direction out, no string, port in 31:16.
    assert_eq!(exit.qualification, 0x3F8 << 16);
    assert_eq!(exit.instruction_length, 2);
}

#[test]
fn io_string_rep_in_keeps_every_flag() {
    // `rep insw` on 0x1f0: IN | STR | REP | 16-bit.
    let info1 = (0x1F0u64 << 16) | 1 | (1 << 2) | (1 << 3) | (1 << 5);
    let exit = translate(exit_code::IOIO, info1, 0x2003, 0x2000, 0);
    // size-1 = 1, IN (bit 3), string (bit 4), rep (bit 5).
    assert_eq!(exit.qualification, (0x1F0 << 16) | 1 | (1 << 3) | (1 << 4) | (1 << 5));
    assert_eq!(exit.instruction_length, 3);
}

#[test]
fn io_with_malformed_size_keeps_default_qualification() {
    let exit = translate(exit_code::IOIO, 0x3F8 << 16, 0x1002, 0x1000, 0);
    assert_eq!(exit.qualification, 0);
    assert_eq!(exit.instruction_length, 0);
}

#[test]
fn nested_page_fault_carries_gpa_and_access_kind() {
    let read = translate(exit_code::NPF, 0, 0xFEE0_0000, 0x1000, 0);
    assert_eq!(read.reason.reason, exit::EPT_VIOLATION);
    assert_eq!(read.guest_physical_address, 0xFEE0_0000);
    assert_eq!(read.qualification, 1);

    let write = translate(exit_code::NPF, 1 << 1, 0xD000_0000, 0x1000, 0);
    assert_eq!(write.qualification, 1 << 1);

    let fetch = translate(exit_code::NPF, 1 << 4, 0x9000, 0x1000, 0);
    assert_eq!(fetch.qualification, 1 << 2);
}

#[test]
fn instruction_length_prefers_next_rip_then_the_fixed_encoding() {
    let with_nrip = translate(exit_code::CPUID, 0, 0, 0x4000, 0x4002);
    assert_eq!(with_nrip.instruction_length, 2);
    let without = translate(exit_code::CPUID, 0, 0, 0x4000, 0);
    assert_eq!(without.instruction_length, 2, "CPUID is always 0F A2");
    let unknown = translate(exit_code::INVLPG, 0, 0, 0x4000, 0);
    assert_eq!(unknown.instruction_length, 0, "variable length: the caller decodes");
    assert_eq!(fixed_instruction_length(exit_code::HLT), 1);
    assert_eq!(fixed_instruction_length(exit_code::XSETBV), 3);
}

#[test]
fn msr_exit_translates_without_qualification() {
    let rd = translate(exit_code::MSR, 0, 0, 0x100, 0);
    assert_eq!(rd.reason.reason, exit::MSR_READ);
    assert_eq!(rd.qualification, 0);
    assert_eq!(rd.instruction_length, 2);
    let wr = translate(exit_code::MSR, 1, 0, 0x100, 0x102);
    assert_eq!(wr.reason.reason, exit::MSR_WRITE);
    assert_eq!(wr.instruction_length, 2);
}
