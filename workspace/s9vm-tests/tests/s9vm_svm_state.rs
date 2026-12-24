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

//! L2: `GuestState` <-> AMD VMCB translation and default controls.

extern crate alloc;

#[path = "../../kernel/src/s9vm/exit.rs"]
mod exit;
#[path = "../../kernel/src/s9vm/guest.rs"]
mod guest;
#[path = "../../kernel/src/s9vm/svm_caps.rs"]
mod svm_caps;
#[path = "../../kernel/src/s9vm/svm_state.rs"]
mod svm_state;
#[path = "../../kernel/src/s9vm/svm_vmcb.rs"]
mod svm_vmcb;

use guest::{
    data_access_rights, long_code_access_rights, protected_code_access_rights, GuestState, Segment,
    AR_GRANULARITY, AR_UNUSABLE, CR0_NE, CR0_PE, CR4_PAE, CR4_VMXE, EFER_LMA, EFER_LME,
};
use svm_caps::EFER_SVME;
use svm_state::{
    ar_to_attrib, attrib_to_ar, clear_interrupt_shadow, configure_base_controls,
    configure_pause_filter, load_guest_state, msrpm_allow, msrpm_bits, run_bound_satisfied,
    set_interrupt_window, store_guest_state, v_intr, validate_xcr0, validate_xsetbv,
    BASE_INTERCEPT3, DEFAULT_PAT, MSRPM_BYTES, PAUSE_FILTER_COUNT_DEFAULT,
    PAUSE_FILTER_THRESHOLD_DEFAULT,
};
use svm_vmcb::{clean, ctl, intercept3, intercept4, intercept_cr, save, Vmcb, CLEAN_STABLE};

#[test]
fn access_rights_round_trip_through_attrib() {
    for ar in [
        data_access_rights(0),
        data_access_rights(3),
        long_code_access_rights(0),
        protected_code_access_rights(0) | AR_GRANULARITY,
    ] {
        let attrib = ar_to_attrib(ar);
        assert_eq!(attrib_to_ar(attrib), ar, "ar {ar:#x} attrib {attrib:#x}");
    }
}

#[test]
fn long_mode_code_has_l_bit_at_the_vmcb_position() {
    // VMCS L bit is 13, VMCB L bit is 9.
    let attrib = ar_to_attrib(long_code_access_rights(0));
    assert_ne!(attrib & (1 << 9), 0);
    assert_eq!(
        attrib & (1 << 10),
        0,
        "D/B must be clear for a 64-bit code segment"
    );
    assert_eq!(attrib & 0xFF, 0x9B);
}

#[test]
fn unusable_segments_become_not_present_and_back() {
    assert_eq!(ar_to_attrib(AR_UNUSABLE), 0);
    assert_eq!(attrib_to_ar(0), AR_UNUSABLE);
}

fn sample_guest() -> GuestState {
    let mut g = GuestState::real_mode(0x7C00, 0x7000);
    g.rax = 0xAAAA;
    g.rflags = 0x202;
    g.cr0 = CR0_PE | CR0_NE;
    g.cr3 = 0x1234_5000;
    g.efer = EFER_LME | EFER_LMA;
    g.cs = Segment {
        selector: 0x10,
        base: 0,
        limit: 0xFFFF_FFFF,
        access_rights: long_code_access_rights(0),
    };
    g.ss = Segment {
        selector: 0x18,
        base: 0,
        limit: 0xFFFF_FFFF,
        access_rights: data_access_rights(0),
    };
    g.gdtr_base = 0x8000;
    g.gdtr_limit = 23;
    g.idtr_base = 0x9000;
    g.idtr_limit = 0xFFF;
    g.sysenter_cs = 8;
    g.sysenter_esp = 0x1000;
    g.sysenter_eip = 0x2000;
    g.interruptibility = 0;
    g.tr = Segment::unusable();
    g.ldtr = Segment::unusable();
    g
}

#[test]
fn load_forces_svme_and_drops_vmxe() {
    let mut vmcb = Vmcb::new();
    let mut g = sample_guest();
    g.cr4 |= CR4_VMXE | CR4_PAE;
    load_guest_state(&mut vmcb, &g);
    assert_ne!(
        vmcb.read64(save::EFER) & EFER_SVME,
        0,
        "vmrun requires EFER.SVME"
    );
    assert_eq!(
        vmcb.read64(save::CR4) & CR4_VMXE,
        0,
        "CR4 bit 13 is reserved on AMD"
    );
    assert_ne!(
        vmcb.read64(save::CR4) & CR4_PAE,
        0,
        "other CR4 bits are kept"
    );
}

#[test]
fn load_sets_rflags_reserved_bit_and_default_pat() {
    let mut vmcb = Vmcb::new();
    let mut g = sample_guest();
    g.rflags = 0;
    g.pat = 0;
    load_guest_state(&mut vmcb, &g);
    assert_eq!(vmcb.read64(save::RFLAGS), 0x2);
    assert_eq!(vmcb.read64(save::G_PAT), DEFAULT_PAT);
}

#[test]
fn cpl_comes_from_ss_dpl() {
    let mut vmcb = Vmcb::new();
    let mut g = sample_guest();
    g.ss.access_rights = data_access_rights(3);
    load_guest_state(&mut vmcb, &g);
    assert_eq!(vmcb.read8(save::CPL), 3);
}

#[test]
fn guest_state_round_trips_and_hides_svme() {
    let mut vmcb = Vmcb::new();
    let g = sample_guest();
    load_guest_state(&mut vmcb, &g);
    let mut back = GuestState::real_mode(0, 0);
    store_guest_state(&vmcb, &mut back);
    assert_eq!(
        back.efer, g.efer,
        "SVME must not leak into the guest-visible EFER"
    );
    assert_eq!(back.rip, g.rip);
    assert_eq!(back.rsp, g.rsp);
    assert_eq!(back.rax, g.rax);
    assert_eq!(back.rflags, g.rflags);
    assert_eq!(back.cr0, g.cr0);
    assert_eq!(back.cr3, g.cr3);
    assert_eq!(back.cs, g.cs);
    assert_eq!(back.ss, g.ss);
    assert_eq!(
        (back.gdtr_base, back.gdtr_limit),
        (g.gdtr_base, g.gdtr_limit)
    );
    assert_eq!(
        (back.idtr_base, back.idtr_limit),
        (g.idtr_base, g.idtr_limit)
    );
    assert_eq!(back.sysenter_cs, g.sysenter_cs);
    assert!(back.tr.is_unusable() && back.ldtr.is_unusable());
}

#[test]
fn interrupt_shadow_follows_interruptibility() {
    let mut vmcb = Vmcb::new();
    let mut g = sample_guest();
    g.interruptibility = 0b10; // blocking by MOV SS
    load_guest_state(&mut vmcb, &g);
    assert_eq!(vmcb.read64(ctl::INTERRUPT_SHADOW), 1);
    let mut back = sample_guest();
    store_guest_state(&vmcb, &mut back);
    assert_eq!(back.interruptibility, 1);
}

#[test]
fn base_controls_are_safe_by_default() {
    let mut vmcb = Vmcb::new();
    configure_base_controls(&mut vmcb, 0x10_0000, 0x20_0000);
    let i3 = vmcb.read32(ctl::INTERCEPT3);
    // Host interrupts must leave the guest, and port/MSR access must exit.
    for bit in [
        intercept3::INTR,
        intercept3::NMI,
        intercept3::IOIO_PROT,
        intercept3::MSR_PROT,
        intercept3::INVD,
        intercept3::SHUTDOWN,
    ] {
        assert_ne!(i3 & bit, 0, "missing intercept {bit:#x}");
    }
    assert_eq!(i3 & BASE_INTERCEPT3, BASE_INTERCEPT3);
    assert_ne!(vmcb.read32(ctl::INTERCEPT4) & intercept4::VMRUN, 0);
    assert_ne!(vmcb.read32(ctl::INTERCEPT4) & intercept4::XSETBV, 0);
    assert_eq!(vmcb.read64(ctl::MSRPM_BASE_PA), 0x10_0000);
    assert_eq!(vmcb.read64(ctl::IOPM_BASE_PA), 0x20_0000);
    // Without this the guest's `cli` would mask the host timer interrupt.
    assert_ne!(vmcb.read32(ctl::V_INTR) & v_intr::MASKING, 0);
    let cr = vmcb.read32(ctl::INTERCEPT_CR);
    assert_eq!(cr & intercept_cr::CR8_READ, intercept_cr::CR8_READ);
    assert_eq!(cr & intercept_cr::CR8_WRITE, intercept_cr::CR8_WRITE);
}

#[test]
fn amd_run_bound_fails_closed_without_the_intr_path() {
    assert!(run_bound_satisfied(intercept3::INTR, v_intr::MASKING));
    assert!(!run_bound_satisfied(0, v_intr::MASKING));
    assert!(!run_bound_satisfied(intercept3::INTR, 0));
}

#[test]
fn interrupt_window_arms_and_disarms() {
    let mut vmcb = Vmcb::new();
    configure_base_controls(&mut vmcb, 0, 0);
    set_interrupt_window(&mut vmcb, true);
    assert_ne!(vmcb.read32(ctl::V_INTR) & v_intr::IRQ, 0);
    assert_ne!(vmcb.read32(ctl::INTERCEPT3) & intercept3::VINTR, 0);
    set_interrupt_window(&mut vmcb, false);
    assert_eq!(vmcb.read32(ctl::V_INTR) & v_intr::IRQ, 0);
    assert_eq!(vmcb.read32(ctl::INTERCEPT3) & intercept3::VINTR, 0);
    assert_ne!(
        vmcb.read32(ctl::V_INTR) & v_intr::MASKING,
        0,
        "masking survives"
    );
    assert_ne!(
        vmcb.read32(ctl::INTERCEPT3) & intercept3::INTR,
        0,
        "other intercepts survive"
    );
}

#[test]
fn msrpm_bit_positions_follow_the_manual() {
    assert_eq!(msrpm_bits(0), Some((0, 0)));
    assert_eq!(msrpm_bits(3), Some((0, 6)));
    assert_eq!(msrpm_bits(4), Some((1, 0)));
    // EFER = 0xC000_0080: second range at 0x800, 0x80 * 2 bits = byte 0x20.
    assert_eq!(msrpm_bits(0xC000_0080), Some((0x800 + 0x20, 0)));
    assert_eq!(msrpm_bits(0xC001_0000), Some((0x1000, 0)));
    assert_eq!(msrpm_bits(0xC001_1FFF), Some((0x1000 + 0x7FF, 6)));
    // Outside every range: always intercepted by the hardware.
    assert_eq!(msrpm_bits(0x2000), None);
    assert_eq!(msrpm_bits(0xC000_2000), None);
    assert_eq!(msrpm_bits(0x4000_0000), None);
}

#[test]
fn msrpm_allow_clears_only_the_requested_bits() {
    let mut map = vec![0xFFu8; MSRPM_BYTES];
    assert!(msrpm_allow(&mut map, 0xC000_0100, true, false));
    let (byte, bit) = msrpm_bits(0xC000_0100).unwrap();
    assert_eq!(map[byte] & (1 << bit), 0, "read allowed");
    assert_ne!(map[byte] & (1 << (bit + 1)), 0, "write still intercepted");
    assert!(!msrpm_allow(&mut map, 0x4000_0000, true, true));
    assert_eq!(
        map.iter().filter(|b| **b != 0xFF).count(),
        1,
        "only one byte touched"
    );
}

#[test]
fn xcr0_validation() {
    let supported = 0b1110_0111;
    assert!(validate_xcr0(0b1, supported));
    assert!(validate_xcr0(0b11, supported));
    assert!(validate_xcr0(0b111, supported));
    assert!(validate_xcr0(0b1110_0111, supported));
    assert!(!validate_xcr0(0, supported), "x87 must be set");
    assert!(!validate_xcr0(0b10, supported), "x87 must be set");
    assert!(!validate_xcr0(0b101, supported), "AVX requires SSE");
    assert!(
        !validate_xcr0(0b1000_0111, supported),
        "AVX-512 state is all-or-nothing"
    );
    assert!(
        !validate_xcr0(0b1110_0011, supported),
        "AVX-512 requires AVX"
    );
    assert!(!validate_xcr0(0b1_0000_0111, supported), "unsupported bit");
    assert!(!validate_xcr0(u64::MAX, supported), "reserved high bits");
    assert!(validate_xcr0(0b111, 0b111), "all supported components");
    assert!(!validate_xcr0(0b111, 0b11), "host mask is authoritative");
}

#[test]
fn xsetbv_operand_and_privilege_validation() {
    let supported = 0b111;
    assert!(validate_xsetbv(0, 0b111, 0, supported));
    assert!(!validate_xsetbv(1, 0b111, 0, supported), "only XCR0");
    assert!(
        !validate_xsetbv(1 << 32, 0b111, 0, supported),
        "upper ECX bits are not ignored"
    );
    assert!(!validate_xsetbv(0, 0b111, 3, supported), "CPL 0 only");
    assert!(!validate_xsetbv(0, 0, 0, supported), "x87 must remain set");
}

// ---------------------------------------------------------------------------
// MSR permission policy
// ---------------------------------------------------------------------------

use svm_state::{build_msr_policy, MSR_EFER, MSR_TSC_DEADLINE};

fn read_intercepted(map: &[u8], msr: u32) -> bool {
    let (byte, bit) = msrpm_bits(msr).expect("MSR inside the map");
    map[byte] & (1 << bit) != 0
}

fn write_intercepted(map: &[u8], msr: u32) -> bool {
    let (byte, bit) = msrpm_bits(msr).expect("MSR inside the map");
    map[byte] & (1 << (bit + 1)) != 0
}

#[test]
fn msr_policy_intercepts_every_write() {
    let mut map = vec![0u8; MSRPM_BYTES];
    build_msr_policy(&mut map, &[0x1B]);
    for msr in (0..=0x1FFFu32)
        .chain(0xC000_0000..=0xC000_1FFF)
        .chain(0xC001_0000..=0xC001_1FFF)
    {
        assert!(write_intercepted(&map, msr), "wrmsr {msr:#x} must exit");
    }
}

#[test]
fn msr_policy_reads_are_native_except_modelled_ones() {
    let mut map = vec![0u8; MSRPM_BYTES];
    build_msr_policy(&mut map, &[0x1B, 0xC000_0081]);
    assert!(!read_intercepted(&map, 0x10), "TSC read stays native");
    assert!(
        !read_intercepted(&map, 0xC000_0100),
        "FS.base read stays native"
    );
    assert!(read_intercepted(&map, 0x1B), "modelled MSR");
    assert!(
        read_intercepted(&map, 0xC000_0081),
        "modelled MSR, high range"
    );
    assert!(
        read_intercepted(&map, MSR_EFER),
        "EFER carries the forced SVME bit"
    );
    assert!(read_intercepted(&map, MSR_TSC_DEADLINE));
    assert!(
        read_intercepted(&map, 0x800) && read_intercepted(&map, 0x8FF),
        "x2APIC window"
    );
    assert!(
        !read_intercepted(&map, 0x900),
        "just outside the x2APIC window"
    );
}

#[test]
fn msr_policy_hides_the_amd_platform_range() {
    let mut map = vec![0u8; MSRPM_BYTES];
    build_msr_policy(&mut map, &[]);
    // VM_CR, VM_HSAVE_PA (a host physical address) and SVM_KEY.
    for msr in [0xC001_0114u32, 0xC001_0117, 0xC001_0118, 0xC001_0010] {
        assert!(read_intercepted(&map, msr), "rdmsr {msr:#x} must exit");
    }
}

#[test]
fn clean_bits_cover_only_the_creation_time_state() {
    // The stable groups must not include any group whose fields are rewritten
    // at run time (guest state, injections, interrupt window, NPT gPAT).
    for runtime_group in [
        clean::INTERCEPTS,
        clean::INTR,
        clean::NPT,
        clean::CR,
        clean::DR,
        clean::DT,
        clean::SEG,
        clean::CR2,
        clean::LBR,
        clean::AVIC,
    ] {
        assert_eq!(CLEAN_STABLE & runtime_group, 0);
    }
    assert_eq!(CLEAN_STABLE, clean::PERM_MAP | clean::ASID);
}

#[test]
fn pause_filter_sets_intercept_and_defaults() {
    let mut vmcb = Vmcb::new();
    vmcb.write32(ctl::CLEAN, 0xFFFF_FFFF);
    configure_pause_filter(&mut vmcb, true, true);
    assert_ne!(vmcb.read32(ctl::INTERCEPT3) & intercept3::PAUSE, 0);
    assert_eq!(
        vmcb.read16(ctl::PAUSE_FILTER_COUNT),
        PAUSE_FILTER_COUNT_DEFAULT
    );
    assert_eq!(
        vmcb.read16(ctl::PAUSE_FILTER_THRESHOLD),
        PAUSE_FILTER_THRESHOLD_DEFAULT
    );
    assert_eq!(vmcb.read32(ctl::CLEAN), 0, "intercepts must be reloaded");

    // Without the advanced feature, the threshold field stays untouched.
    let mut basic = Vmcb::new();
    basic.write16(ctl::PAUSE_FILTER_THRESHOLD, 0x1234);
    configure_pause_filter(&mut basic, true, false);
    assert_ne!(basic.read32(ctl::INTERCEPT3) & intercept3::PAUSE, 0);
    assert_eq!(basic.read16(ctl::PAUSE_FILTER_THRESHOLD), 0x1234);

    // Disabled filter leaves the VMCB alone.
    let mut untouched = Vmcb::new();
    configure_pause_filter(&mut untouched, false, true);
    assert_eq!(untouched.read32(ctl::INTERCEPT3) & intercept3::PAUSE, 0);
    assert_eq!(untouched.read16(ctl::PAUSE_FILTER_COUNT), 0);
}

#[test]
fn msr_policy_is_idempotent_on_a_dirty_map() {
    let mut dirty = vec![0xA5u8; MSRPM_BYTES];
    let mut clean = vec![0u8; MSRPM_BYTES];
    build_msr_policy(&mut dirty, &[0x1B]);
    build_msr_policy(&mut clean, &[0x1B]);
    assert_eq!(dirty, clean);
}

#[test]
fn clearing_the_interrupt_shadow_clears_the_guest_state() {
    let mut vmcb = Vmcb::new();
    let mut guest = sample_guest();
    guest.interruptibility = 1;
    load_guest_state(&mut vmcb, &guest);
    assert_eq!(vmcb.read64(ctl::INTERRUPT_SHADOW), 1);
    clear_interrupt_shadow(&mut vmcb);
    assert_eq!(vmcb.read64(ctl::INTERRUPT_SHADOW), 0);
    let mut out = sample_guest();
    out.interruptibility = 1;
    store_guest_state(&vmcb, &mut out);
    assert_eq!(out.interruptibility, 0);
}
