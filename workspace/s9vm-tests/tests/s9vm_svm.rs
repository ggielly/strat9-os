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

//! L2: AMD-V capability decoding and VMCB layout (real kernel code).

extern crate alloc;

#[path = "../../kernel/src/s9vm/exit.rs"]
mod exit;
#[path = "../../kernel/src/s9vm/svm_caps.rs"]
mod svm_caps;
#[path = "../../kernel/src/s9vm/svm_vmcb.rs"]
mod svm_vmcb;

use exit::{default_action, ExitAction, ExitClass};
use svm_caps::{feature, SvmCaps, SvmCapsError, CPUID_EXT1_ECX_SVM, VM_CR_LOCK, VM_CR_SVMDIS};
use svm_vmcb::{classify, ctl, event_inj, exit_code, intercept4, save, NestedFault, Vmcb};

fn leaf_a(features: u32, asids: u32) -> [u32; 4] {
    [1, asids, 0, features]
}

#[test]
fn absent_svm_is_not_supported() {
    let caps = SvmCaps::from_raw(0, leaf_a(feature::NPT, 64), 0);
    assert!(!caps.supported);
    assert_eq!(caps.validate(), Err(SvmCapsError::NotSupported));
}

#[test]
fn firmware_disable_is_reported() {
    let caps = SvmCaps::from_raw(CPUID_EXT1_ECX_SVM, leaf_a(feature::NPT, 64), VM_CR_SVMDIS | VM_CR_LOCK);
    assert!(caps.supported && !caps.allowed && caps.vm_cr_locked);
    assert_eq!(caps.validate(), Err(SvmCapsError::DisabledByFirmware));
}

#[test]
fn nested_paging_is_required() {
    let caps = SvmCaps::from_raw(CPUID_EXT1_ECX_SVM, leaf_a(feature::NRIP_SAVE, 64), 0);
    assert_eq!(caps.validate(), Err(SvmCapsError::NestedPagingUnavailable));
}

#[test]
fn a_guest_asid_is_required() {
    let caps = SvmCaps::from_raw(CPUID_EXT1_ECX_SVM, leaf_a(feature::NPT, 1), 0);
    assert_eq!(caps.validate(), Err(SvmCapsError::NoGuestAsid));
    assert_eq!(caps.max_guest_asid(), 0);
}

#[test]
fn usable_platform_decodes_fields() {
    let caps = SvmCaps::from_raw(
        CPUID_EXT1_ECX_SVM,
        [0x1, 0x8000, 0, feature::NPT | feature::NRIP_SAVE | feature::FLUSH_BY_ASID],
        0,
    );
    assert_eq!(caps.validate(), Ok(()));
    assert_eq!(caps.revision, 1);
    assert_eq!(caps.asid_count, 0x8000);
    assert_eq!(caps.max_guest_asid(), 0x7FFF);
    assert!(caps.has(feature::NRIP_SAVE));
    assert!(!caps.has(feature::AVIC));
    assert!(caps.summary().contains("npt"));
}

#[test]
fn vm_cr_is_ignored_when_svm_absent() {
    let caps = SvmCaps::from_raw(0, [0; 4], u64::MAX);
    assert!(!caps.allowed && !caps.vm_cr_locked);
}

/// Spot-checks of offsets against the AMD64 APM vol. 2 appendix B.
#[test]
fn vmcb_offsets_match_the_manual() {
    assert_eq!(ctl::INTERCEPT3, 0x00C);
    assert_eq!(ctl::ASID, 0x058);
    assert_eq!(ctl::EXIT_CODE, 0x070);
    assert_eq!(ctl::NESTED_CTL, 0x090);
    assert_eq!(ctl::EVENT_INJ, 0x0A8);
    assert_eq!(ctl::NESTED_CR3, 0x0B0);
    assert_eq!(ctl::NEXT_RIP, 0x0C8);
    assert_eq!(save::CS, 0x410);
    assert_eq!(save::EFER, 0x4D0);
    assert_eq!(save::CR0, 0x558);
    assert_eq!(save::RIP, 0x578);
    assert_eq!(save::RSP, 0x5D8);
    assert_eq!(save::RAX, 0x5F8);
    assert_eq!(save::G_PAT, 0x668);
}

#[test]
fn vmcb_is_one_aligned_page() {
    let vmcb = Vmcb::new();
    assert_eq!(core::mem::size_of::<Vmcb>(), 4096);
    assert_eq!((&vmcb as *const Vmcb as usize) % 4096, 0);
}

#[test]
fn field_accessors_round_trip_without_overlap() {
    let mut vmcb = Vmcb::new();
    vmcb.write64(save::RIP, 0x1122_3344_5566_7788);
    vmcb.write32(ctl::ASID, 7);
    vmcb.write8(ctl::TLB_CONTROL, 3);
    assert_eq!(vmcb.read64(save::RIP), 0x1122_3344_5566_7788);
    assert_eq!(vmcb.read32(ctl::ASID), 7);
    assert_eq!(vmcb.read8(ctl::TLB_CONTROL), 3);
    // Neighbours untouched.
    assert_eq!(vmcb.read64(save::RIP + 8), 0);
    assert_eq!(vmcb.read32(ctl::V_INTR), 0);
}

#[test]
fn segments_round_trip() {
    let mut vmcb = Vmcb::new();
    vmcb.write_segment(save::CS, 0x08, 0x029B, 0xFFFF_FFFF, 0);
    assert_eq!(vmcb.read_segment(save::CS), (0x08, 0x029B, 0xFFFF_FFFF, 0));
    // The next segment (SS) is not clobbered.
    assert_eq!(vmcb.read_segment(save::SS), (0, 0, 0, 0));
}

#[test]
fn mandatory_intercepts_always_include_vmrun() {
    let mut vmcb = Vmcb::new();
    vmcb.write32(ctl::INTERCEPT4, intercept4::XSETBV);
    vmcb.install_mandatory_intercepts();
    let v = vmcb.read32(ctl::INTERCEPT4);
    assert_ne!(v & intercept4::VMRUN, 0);
    assert_ne!(v & intercept4::VMLOAD, 0);
    assert_ne!(v & intercept4::XSETBV, 0, "pre-existing bits are preserved");
}

#[test]
fn nested_paging_setup() {
    let mut vmcb = Vmcb::new();
    vmcb.write32(ctl::CLEAN, 0xFFFF_FFFF);
    vmcb.enable_nested_paging(0x1000_0000, 5);
    assert_eq!(vmcb.read64(ctl::NESTED_CTL), 1);
    assert_eq!(vmcb.read64(ctl::NESTED_CR3), 0x1000_0000);
    assert_eq!(vmcb.read32(ctl::ASID), 5);
    assert_eq!(vmcb.read32(ctl::CLEAN), 0, "clean bits must be invalidated");
}

#[test]
fn exit_codes_map_to_shared_classes() {
    assert_eq!(classify(exit_code::CPUID), ExitClass::Cpuid);
    assert_eq!(classify(exit_code::HLT), ExitClass::Halt);
    assert_eq!(classify(exit_code::IOIO), ExitClass::IoPort);
    assert_eq!(classify(exit_code::MSR), ExitClass::Msr);
    assert_eq!(classify(exit_code::NPF), ExitClass::EptViolation);
    assert_eq!(classify(exit_code::SHUTDOWN), ExitClass::TripleFault);
    assert_eq!(classify(exit_code::INTR), ExitClass::ExternalInterrupt);
    assert_eq!(classify(exit_code::VMMCALL), ExitClass::Call);
    assert_eq!(classify(exit_code::INVALID), ExitClass::EntryFailure);
    assert_eq!(classify(0x40 + 14), ExitClass::ExceptionOrNmi, "#PF intercept");
    assert_eq!(classify(0x10), ExitClass::ControlRegister);
    assert_eq!(classify(0x3F), ExitClass::DebugRegister);
    assert_eq!(classify(0x1234), ExitClass::Unknown);
}

#[test]
fn guest_svm_instructions_are_not_silently_resumed() {
    for code in [exit_code::VMRUN, exit_code::VMLOAD, exit_code::VMSAVE, exit_code::STGI, exit_code::CLGI] {
        assert_eq!(default_action(classify(code)), ExitAction::Forward, "code {code:#x}");
    }
    assert_eq!(default_action(classify(exit_code::SHUTDOWN)), ExitAction::Stop);
    assert_eq!(default_action(classify(exit_code::INVALID)), ExitAction::Stop);
}

#[test]
fn nested_fault_decoding() {
    let mut vmcb = Vmcb::new();
    assert!(vmcb.nested_fault().is_none());
    vmcb.write64(ctl::EXIT_CODE, exit_code::NPF);
    vmcb.write64(ctl::EXIT_INFO1, (1 << 1) | (1 << 33));
    vmcb.write64(ctl::EXIT_INFO2, 0xFEE0_0000);
    let fault = vmcb.nested_fault().expect("npf");
    assert_eq!(
        fault,
        NestedFault {
            present: false,
            write: true,
            fetch: false,
            during_guest_walk: true,
            gpa: 0xFEE0_0000
        }
    );
    assert_eq!(vmcb.exit_class(), ExitClass::EptViolation);
}

#[test]
fn event_injection_encoding() {
    assert_eq!(event_inj::encode(0x20, event_inj::TYPE_INTR), 0x8000_0020);
    assert_eq!(event_inj::encode(2, event_inj::TYPE_NMI), 0x8000_0202);
    // #GP with error code: valid | ev | type=3 | vector 13.
    assert_eq!(event_inj::encode_with_error(13), 0x8000_0B0D);
    let mut vmcb = Vmcb::new();
    vmcb.inject(event_inj::encode_with_error(14), 0x2);
    assert_eq!(vmcb.read32(ctl::EVENT_INJ), 0x8000_0B0E);
    assert_eq!(vmcb.read32(ctl::EVENT_INJ_ERR), 2);
}

#[test]
fn next_rip_advance() {
    let mut vmcb = Vmcb::new();
    vmcb.write64(save::RIP, 0x1000);
    assert!(!vmcb.advance_rip_from_next(), "no NRIP: caller must decode");
    assert_eq!(vmcb.read64(save::RIP), 0x1000);
    vmcb.write64(ctl::NEXT_RIP, 0x1002);
    assert!(vmcb.advance_rip_from_next());
    assert_eq!(vmcb.read64(save::RIP), 0x1002);
}

#[test]
fn io_exit_decoding() {
    use svm_vmcb::{msr_exit_is_write, IoExit};
    // `out 0x3f8, al`: port 0x3f8, 8-bit, OUT.
    let out = IoExit::decode((0x3F8 << 16) | (1 << 4), 0x1002).unwrap();
    assert_eq!(
        out,
        IoExit { port: 0x3F8, is_in: false, string: false, rep: false, size: 1, next_rip: 0x1002 }
    );
    // `rep insw` on port 0x1f0: IN | STR | REP | 16-bit.
    let ins = IoExit::decode((0x1F0 << 16) | 1 | (1 << 2) | (1 << 3) | (1 << 5), 0).unwrap();
    assert!(ins.is_in && ins.string && ins.rep);
    assert_eq!((ins.port, ins.size), (0x1F0, 2));
    // `in eax, dx`: 32-bit.
    assert_eq!(IoExit::decode((0xCF8 << 16) | 1 | (1 << 6), 0).unwrap().size, 4);
    // No size bit: malformed.
    assert_eq!(IoExit::decode(0x3F8 << 16, 0), None);
    assert!(msr_exit_is_write(1));
    assert!(!msr_exit_is_write(0));
}
