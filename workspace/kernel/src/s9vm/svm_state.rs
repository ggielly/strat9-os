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

//! s9vm : translation between the VT-x style [`GuestState`] and an AMD VMCB.
//!
//! The rest of s9vm describes guests with [`GuestState`] (segment access
//! rights in the VMCS format). This module converts that description to and
//! from the VMCB state-save area, and builds the default controls of an AMD
//! vCPU. Pure: no hardware access, testable on the host.

use super::{
    guest::{GuestState, Segment, AR_UNUSABLE, CR4_VMXE},
    svm_caps::EFER_SVME,
    svm_vmcb::{ctl, intercept3, intercept4, intercept_cr, save, Vmcb, MANDATORY_INTERCEPT4},
};

/// `IA32_PAT` power-on value, used when the guest state carries none.
pub const DEFAULT_PAT: u64 = 0x0007_0406_0007_0406;
/// `DR6` reset value.
pub const DR6_RESET: u64 = 0xFFFF_0FF0;

/// Converts VMCS-format access rights to the VMCB `attrib` field.
///
/// VMCS: bits 0-7 type/S/DPL/P, 12-15 AVL/L/D-B/G, 16 unusable.
/// VMCB: bits 0-7 type/S/DPL/P, 8-11 AVL/L/D-B/G. An unusable segment is
/// encoded as not present (all-zero attributes).
pub const fn ar_to_attrib(access_rights: u32) -> u16 {
    if access_rights & AR_UNUSABLE != 0 {
        return 0;
    }
    ((access_rights & 0xFF) | ((access_rights >> 4) & 0xF00)) as u16
}

/// Converts a VMCB `attrib` field back to VMCS-format access rights.
///
/// A segment that is not present is reported as unusable.
pub const fn attrib_to_ar(attrib: u16) -> u32 {
    if attrib & 0x80 == 0 {
        return AR_UNUSABLE;
    }
    ((attrib as u32) & 0xFF) | (((attrib as u32) & 0xF00) << 4)
}

fn write_seg(vmcb: &mut Vmcb, offset: usize, seg: &Segment) {
    vmcb.write_segment(
        offset,
        seg.selector,
        ar_to_attrib(seg.access_rights),
        seg.limit,
        seg.base,
    );
}

fn read_seg(vmcb: &Vmcb, offset: usize) -> Segment {
    let (selector, attrib, limit, base) = vmcb.read_segment(offset);
    Segment {
        selector,
        base,
        limit,
        access_rights: attrib_to_ar(attrib),
    }
}

/// Loads `guest` into the state-save area of `vmcb`.
///
/// Differences with VT-x that are handled here:
/// * `EFER.SVME` must be set in the guest state or `vmrun` fails; it is
///   forced on, and hidden again by [`store_guest_state`];
/// * `CR4.VMXE` is a reserved bit on AMD and makes `vmrun` fail: it is
///   dropped (VT-x guest states carry it, see `GuestState::real_mode`);
/// * the general registers other than `rax`/`rsp` are not part of the VMCB
///   (the caller keeps them in the world-switch register block).
pub fn load_guest_state(vmcb: &mut Vmcb, guest: &GuestState) {
    write_seg(vmcb, save::ES, &guest.es);
    write_seg(vmcb, save::CS, &guest.cs);
    write_seg(vmcb, save::SS, &guest.ss);
    write_seg(vmcb, save::DS, &guest.ds);
    write_seg(vmcb, save::FS, &guest.fs);
    write_seg(vmcb, save::GS, &guest.gs);
    write_seg(vmcb, save::LDTR, &guest.ldtr);
    write_seg(vmcb, save::TR, &guest.tr);
    vmcb.write_segment(save::GDTR, 0, 0, guest.gdtr_limit, guest.gdtr_base);
    vmcb.write_segment(save::IDTR, 0, 0, guest.idtr_limit, guest.idtr_base);

    // CPL is the DPL of SS.
    vmcb.write8(save::CPL, ((guest.ss.access_rights >> 5) & 3) as u8);

    vmcb.write64(save::EFER, guest.efer | EFER_SVME);
    vmcb.write64(save::CR0, guest.cr0);
    vmcb.write64(save::CR3, guest.cr3);
    vmcb.write64(save::CR4, guest.cr4 & !CR4_VMXE);
    vmcb.write64(save::DR7, guest.dr7);
    vmcb.write64(save::DR6, DR6_RESET);
    // RFLAGS bit 1 is architecturally always set.
    vmcb.write64(save::RFLAGS, guest.rflags | 0x2);
    vmcb.write64(save::RIP, guest.rip);
    vmcb.write64(save::RSP, guest.rsp);
    vmcb.write64(save::RAX, guest.rax);
    // `0` is the model's "no PAT configured" sentinel (a real-mode guest
    // carries no PAT): use the architectural reset value. Any other value,
    // including a deliberate all-uncacheable `0`, would be indistinguishable
    // from it, which is why the reset value is the documented default.
    vmcb.write64(
        save::G_PAT,
        if guest.pat != 0 {
            guest.pat
        } else {
            DEFAULT_PAT
        },
    );
    vmcb.write64(save::SYSENTER_CS, u64::from(guest.sysenter_cs));
    vmcb.write64(save::SYSENTER_ESP, guest.sysenter_esp);
    vmcb.write64(save::SYSENTER_EIP, guest.sysenter_eip);

    // STI / MOV-SS blocking both map to the single interrupt-shadow bit.
    let shadow = u64::from(guest.interruptibility & 0b11 != 0);
    vmcb.write64(ctl::INTERRUPT_SHADOW, shadow);
}

/// Refreshes `guest` from the state-save area after a `#VMEXIT`.
///
/// General registers other than `rax` are not touched (see
/// [`load_guest_state`]).
pub fn store_guest_state(vmcb: &Vmcb, guest: &mut GuestState) {
    guest.es = read_seg(vmcb, save::ES);
    guest.cs = read_seg(vmcb, save::CS);
    guest.ss = read_seg(vmcb, save::SS);
    guest.ds = read_seg(vmcb, save::DS);
    guest.fs = read_seg(vmcb, save::FS);
    guest.gs = read_seg(vmcb, save::GS);
    guest.ldtr = read_seg(vmcb, save::LDTR);
    guest.tr = read_seg(vmcb, save::TR);
    let (_, _, limit, base) = vmcb.read_segment(save::GDTR);
    guest.gdtr_limit = limit;
    guest.gdtr_base = base;
    let (_, _, limit, base) = vmcb.read_segment(save::IDTR);
    guest.idtr_limit = limit;
    guest.idtr_base = base;

    guest.efer = vmcb.read64(save::EFER) & !EFER_SVME;
    guest.cr0 = vmcb.read64(save::CR0);
    guest.cr3 = vmcb.read64(save::CR3);
    guest.cr4 = vmcb.read64(save::CR4);
    guest.dr7 = vmcb.read64(save::DR7);
    guest.rflags = vmcb.read64(save::RFLAGS);
    guest.rip = vmcb.read64(save::RIP);
    guest.rsp = vmcb.read64(save::RSP);
    guest.rax = vmcb.read64(save::RAX);
    guest.pat = vmcb.read64(save::G_PAT);
    guest.sysenter_cs = vmcb.read64(save::SYSENTER_CS) as u32;
    guest.sysenter_esp = vmcb.read64(save::SYSENTER_ESP);
    guest.sysenter_eip = vmcb.read64(save::SYSENTER_EIP);
    guest.interruptibility = u32::from(vmcb.read64(ctl::INTERRUPT_SHADOW) & 1 != 0);
}

/// Intercepts every guest of the base layer gets (vector 3).
///
/// * `INTR`/`NMI`/`SMI`/`INIT`: host interrupts must leave the guest, or they
///   would be delivered through the guest IDT;
/// * `INVD`: without write-back it would destroy the host's cached data;
/// * `IOIO_PROT`/`MSR_PROT`: with the permission maps (all bits set) every
///   port and MSR access exits. Without them the guest would touch real
///   ports and MSRs;
/// * `CPUID`, `HLT`, `SHUTDOWN` (triple fault).
pub const BASE_INTERCEPT3: u32 = intercept3::INTR
    | intercept3::NMI
    | intercept3::SMI
    | intercept3::INIT
    | intercept3::INVD
    | intercept3::CPUID
    | intercept3::HLT
    | intercept3::IOIO_PROT
    | intercept3::MSR_PROT
    | intercept3::SHUTDOWN;

/// Intercepts of the base layer (vector 4): the mandatory SVM set, plus
/// `wbinvd` (host cache flush storm) and `xsetbv` (guest XCR0 is virtualized).
pub const BASE_INTERCEPT4: u32 = MANDATORY_INTERCEPT4 | intercept4::WBINVD | intercept4::XSETBV;

/// Installs the base controls: intercepts and permission-map addresses.
///
/// `msrpm_pa`/`iopm_pa` must point to maps with every bit set (see
/// [`fill_all_intercepted`]); selective pass-through is a later refinement.
pub fn configure_base_controls(vmcb: &mut Vmcb, msrpm_pa: u64, iopm_pa: u64) {
    // V_INTR_MASKING: the guest's RFLAGS.IF must not mask *physical*
    // interrupts. Without it a guest running `cli; jmp $` would block the host
    // timer interrupt and hang the CPU.
    let v_intr = vmcb.read32(ctl::V_INTR);
    vmcb.write32(ctl::V_INTR, v_intr | v_intr::MASKING);
    let cr = vmcb.read32(ctl::INTERCEPT_CR);
    vmcb.write32(
        ctl::INTERCEPT_CR,
        cr | intercept_cr::CR8_READ | intercept_cr::CR8_WRITE,
    );
    let v3 = vmcb.read32(ctl::INTERCEPT3);
    vmcb.write32(ctl::INTERCEPT3, v3 | BASE_INTERCEPT3);
    let v4 = vmcb.read32(ctl::INTERCEPT4);
    vmcb.write32(ctl::INTERCEPT4, v4 | BASE_INTERCEPT4);
    vmcb.write64(ctl::MSRPM_BASE_PA, msrpm_pa);
    vmcb.write64(ctl::IOPM_BASE_PA, iopm_pa);
    vmcb.write64(ctl::TSC_OFFSET, 0);
    // Cached VMCB state is stale after any rewrite.
    vmcb.write32(ctl::CLEAN, 0);
}

/// Default pause-filter count: number of `PAUSE` executions accepted before
/// the processor raises a pause-loop exit.
pub const PAUSE_FILTER_COUNT_DEFAULT: u16 = 3000;

/// Default pause-filter threshold (window used by processors that implement
/// the advanced pause filter).
pub const PAUSE_FILTER_THRESHOLD_DEFAULT: u16 = 128;

/// Enables pause-loop exiting (`PAUSE` intercept) with the default filter.
///
/// `advanced` selects whether the processor advertises the threshold
/// extension; the threshold field is only written when it does.
pub fn configure_pause_filter(vmcb: &mut Vmcb, filter: bool, advanced: bool) {
    if !filter {
        return;
    }
    let v3 = vmcb.read32(ctl::INTERCEPT3);
    vmcb.write32(ctl::INTERCEPT3, v3 | intercept3::PAUSE);
    vmcb.write16(ctl::PAUSE_FILTER_COUNT, PAUSE_FILTER_COUNT_DEFAULT);
    if advanced {
        vmcb.write16(
            ctl::PAUSE_FILTER_THRESHOLD,
            PAUSE_FILTER_THRESHOLD_DEFAULT,
        );
    }
    // The intercept vectors belong to a clean group: force their reload.
    vmcb.write32(ctl::CLEAN, 0);
}

/// Sets every bit of a permission map: every access exits.
pub fn fill_all_intercepted(map: &mut [u8]) {
    map.fill(0xFF);
}

/// Size of the MSR permission map.
pub const MSRPM_BYTES: usize = 8192;
/// Size of the I/O permission map as allocated: the hardware reads 12 KiB plus
/// the byte after it for a 2-byte access at port `0xFFFF`, so a whole extra
/// page is reserved.
pub const IOPM_BYTES: usize = 3 * 4096 + 4096;

/// Position of the (read, write) bit pair of an MSR in the MSR permission map,
/// or `None` for an MSR outside the three covered ranges (those always exit).
///
/// Ranges (APM vol. 2, 15.11): `0..=0x1FFF` at byte `0x000`,
/// `0xC000_0000..=0xC000_1FFF` at `0x800`, `0xC001_0000..=0xC001_1FFF` at
/// `0x1000`; two bits per MSR, read first.
pub const fn msrpm_bits(msr: u32) -> Option<(usize, u8)> {
    let (base, first) = if msr <= 0x1FFF {
        (0x000usize, 0u32)
    } else if msr >= 0xC000_0000 && msr <= 0xC000_1FFF {
        (0x800, 0xC000_0000)
    } else if msr >= 0xC001_0000 && msr <= 0xC001_1FFF {
        (0x1000, 0xC001_0000)
    } else {
        return None;
    };
    let bit = ((msr - first) as usize) * 2;
    Some((base + bit / 8, (bit % 8) as u8))
}

/// Lets the guest access `msr` natively (clears the requested bits).
///
/// Returns `false` if the MSR is outside the permission map (it keeps exiting).
pub fn msrpm_allow(map: &mut [u8], msr: u32, read: bool, write: bool) -> bool {
    let Some((byte, bit)) = msrpm_bits(msr) else {
        return false;
    };
    if read {
        map[byte] &= !(1 << bit);
    }
    if write {
        map[byte] &= !(1 << (bit + 1));
    }
    true
}

/// Bits of the virtual interrupt control word (`V_INTR`, low 32 bits).
pub mod v_intr {
    /// A virtual interrupt is pending.
    pub const IRQ: u32 = 1 << 8;
    /// Priority field (bits 19:16).
    pub const PRIO_SHIFT: u32 = 16;
    /// Ignore the virtual TPR when delivering the virtual interrupt.
    pub const IGN_TPR: u32 = 1 << 20;
    /// Guest `RFLAGS.IF` does not mask physical interrupts.
    pub const MASKING: u32 = 1 << 24;
}

/// True when physical interrupts have a guaranteed VM-exit path. The world
/// switch clears GIF around `vmrun` and executes `stgi` after restoring the
/// host, so a pending `INTR` is delivered to the host even though RUN starts
/// with RFLAGS.IF clear.
pub const fn run_bound_satisfied(intercept_misc: u32, v_intr_control: u32) -> bool {
    intercept_misc & intercept3::INTR != 0 && v_intr_control & v_intr::MASKING != 0
}

/// Arms or disarms the interrupt-window exit.
///
/// Armed: a dummy virtual interrupt is made pending together with the `VINTR`
/// intercept, so the hardware exits as soon as the guest can take an
/// interrupt (`RFLAGS.IF` set, no interrupt shadow).
pub fn set_interrupt_window(vmcb: &mut Vmcb, enable: bool) {
    let mut v = vmcb.read32(ctl::V_INTR);
    let mut i3 = vmcb.read32(ctl::INTERCEPT3);
    if enable {
        // Highest priority (0xF) so the pending dummy interrupt always wins.
        v = (v & !(0xF << v_intr::PRIO_SHIFT))
            | v_intr::IRQ
            | v_intr::IGN_TPR
            | (0xF << v_intr::PRIO_SHIFT);
        i3 |= intercept3::VINTR;
    } else {
        v &= !v_intr::IRQ;
        i3 &= !intercept3::VINTR;
    }
    vmcb.write32(ctl::V_INTR, v);
    vmcb.write32(ctl::INTERCEPT3, i3);
    vmcb.write32(ctl::CLEAN, 0);
}

/// Clears the guest STI / MOV-SS interrupt shadow after an instruction
/// completed through host emulation (the hardware would have cleared it when
/// the instruction retired).
pub fn clear_interrupt_shadow(vmcb: &mut Vmcb) {
    let shadow = vmcb.read64(ctl::INTERRUPT_SHADOW);
    if shadow & 1 != 0 {
        vmcb.write64(ctl::INTERRUPT_SHADOW, shadow & !1);
    }
}

/// True if a guest `xsetbv` of `value` into XCR0 is architecturally valid
/// given the host-supported mask `supported`.
///
/// Rules (SDM vol. 1, 13.3): x87 (bit 0) must be set, only supported bits may
/// be set, AVX (bit 2) requires SSE (bit 1), and the AVX-512 state components
/// (bits 5-7) are all-or-nothing and require AVX.
pub const fn validate_xcr0(value: u64, supported: u64) -> bool {
    if value & 1 == 0 || value & !supported != 0 {
        return false;
    }
    if value & 0b100 != 0 && value & 0b10 == 0 {
        return false;
    }
    let avx512 = value & 0b1110_0000;
    if avx512 != 0 && (avx512 != 0b1110_0000 || value & 0b100 == 0) {
        return false;
    }
    true
}

/// Validates the operands and privilege level of a guest `XSETBV`.
pub const fn validate_xsetbv(index: u64, value: u64, cpl: u8, supported: u64) -> bool {
    cpl == 0 && index == 0 && validate_xcr0(value, supported)
}

/// First MSR of the x2APIC window (always intercepted: the APIC is emulated).
pub const X2APIC_FIRST: u32 = 0x800;
/// Last MSR of the x2APIC window.
pub const X2APIC_LAST: u32 = 0x8FF;
/// `IA32_TSC_DEADLINE`: it lives outside the x2APIC window but belongs to the
/// emulated local APIC timer.
pub const MSR_TSC_DEADLINE: u32 = 0x6E0;
/// `EFER`: the VMCB copy has `SVME` forced on (see [`load_guest_state`]), so a
/// native read would reveal it.
pub const MSR_EFER: u32 = 0xC000_0080;

/// Builds the MSR permission map of an AMD vCPU, mirroring the VT-x policy.
///
/// * every **write** exits, so an unmodelled `wrmsr` can never modify the host
///   MSR file;
/// * **reads** of architectural MSRs (`0..=0x1FFF`, `0xC000_0000..=0xC000_1FFF`)
///   are native, except the modelled ones in `modelled`, the x2APIC window, the
///   TSC-deadline timer and `EFER`;
/// * the AMD-specific range `0xC001_0000..=0xC001_1FFF` (`VM_CR`, `HSAVE_PA`,
///   `SYSCFG`, ...) is fully intercepted: it describes the host platform.
///
/// MSRs outside the three ranges always exit in hardware.
pub fn build_msr_policy(map: &mut [u8], modelled: &[u32]) {
    fill_all_intercepted(map);
    for msr in (0..=0x1FFFu32).chain(0xC000_0000..=0xC000_1FFF) {
        msrpm_allow(map, msr, true, false);
    }
    let intercept_read = |map: &mut [u8], msr: u32| {
        if let Some((byte, bit)) = msrpm_bits(msr) {
            map[byte] |= 1 << bit;
        }
    };
    for &msr in modelled {
        intercept_read(map, msr);
    }
    for msr in X2APIC_FIRST..=X2APIC_LAST {
        intercept_read(map, msr);
    }
    intercept_read(map, MSR_TSC_DEADLINE);
    intercept_read(map, MSR_EFER);
}
