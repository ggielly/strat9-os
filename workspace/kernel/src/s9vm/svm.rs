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

//! s9vm : AMD-V (SVM) hardware layer.
//!
//! Counterpart of the VT-x activation in [`super`]. Provides, for AMD CPUs:
//!
//! * detection ([`detect`]) through CPUID and `VM_CR`;
//! * per-CPU activation ([`activate_current_cpu`]): `EFER.SVME`, host
//!   state-save area (`VM_HSAVE_PA`) and the host extra-state page used by
//!   `vmsave`/`vmload`;
//! * the world switch [`vmrun`], written in assembly because it must preserve
//!   the host general registers, swap the guest ones and bracket the entry
//!   with `clgi`/`stgi`.
//!
//! The pure parts live in [`super::svm_caps`] (capability decoding) and
//! [`super::svm_vmcb`] (VMCB layout, exit decoding), both host-testable.
//!
//! # Status
//!
//! Hardware layer of the AMD backend. [`init_probe`] only detects and logs:
//! activation is never done implicitly, because setting `EFER.SVME` changes CPU
//! behavior and must be an explicit decision of the caller. The vCPU that
//! drives [`vmrun`] (VMCB setup, FPU/XCR0 switching, injection) is
//! [`super::svm_vcpu`], and the nested page tables are
//! [`super::mmu::SecondLevel::new_npt`].
//!
//! Not yet done: wiring into the VM life cycle of [`super::vm`] (backend
//! selection, device model, exit dispatch) and execution on real hardware.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use super::{
    caps::HwCaps,
    svm_caps::{self, SvmCaps, SvmCapsError},
    InitError,
};
use crate::memory::frame::{FrameAllocOptions, FramePurpose, PhysFrame};

/// Maximum number of tracked CPUs (aligned with `percpu::MAX_CPUS`).
const MAX_CPUS: usize = crate::arch::x86_64::percpu::MAX_CPUS;

/// Per-CPU host state-save area (`VM_HSAVE_PA`), physical address.
static HSAVE: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Per-CPU host extra-state page (`vmsave`/`vmload` target), physical address.
static HOST_VMCB: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Number of CPUs on which SVM is enabled.
static ACTIVE_CPUS: AtomicU32 = AtomicU32::new(0);
/// CPUs on which SVM is enabled.
static ACTIVATED: [AtomicBool; MAX_CPUS] = [const { AtomicBool::new(false) }; MAX_CPUS];

/// Reads the raw SVM registers and decodes them. No CPU state is modified.
pub fn detect() -> SvmCaps {
    // CPUID is always available in long mode.
    let ext_max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    if ext_max < 0x8000_0001 {
        return SvmCaps::from_raw(0, [0; 4], 0);
    }
    let ext1 = core::arch::x86_64::__cpuid(0x8000_0001);
    let leaf_a = if ext_max >= 0x8000_000A {
        let r = core::arch::x86_64::__cpuid(0x8000_000A);
        [r.eax, r.ebx, r.ecx, r.edx]
    } else {
        [0; 4]
    };
    let supported = ext1.ecx & svm_caps::CPUID_EXT1_ECX_SVM != 0;
    // `VM_CR` only exists when SVM is advertised: reading it otherwise faults.
    let vm_cr = if supported {
        crate::arch::x86_64::rdmsr(svm_caps::MSR_VM_CR)
    } else {
        0
    };
    SvmCaps::from_raw(ext1.ecx, leaf_a, vm_cr)
}

/// Probes AMD-V and logs the result. Never modifies CPU state.
///
/// Called by [`super::init`] when VT-x is absent.
pub fn init_probe() {
    let caps = detect();
    if !caps.supported {
        log::info!("[s9vm] AMD-V absent");
        return;
    }
    log::info!("[s9vm] capabilities: {}", caps.summary());
    match caps.validate() {
        Ok(()) => log::info!(
            "[s9vm] AMD-V usable (not activated: call svm::activate_current_cpu() explicitly)"
        ),
        Err(SvmCapsError::DisabledByFirmware) => {
            log::info!("[s9vm] AMD-V disabled by firmware (VM_CR.SVMDIS)")
        }
        Err(error) => log::warn!("[s9vm] AMD-V unusable ({:?})", error),
    }
}

/// Allocates one zeroed 4 KiB frame.
fn alloc_zeroed_frame() -> Result<PhysFrame, InitError> {
    let frame = crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
    })
    .map_err(|_| InitError::OutOfMemory)?;
    let virt = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is exclusively reserved and covered by the HHDM.
    unsafe { core::ptr::write_bytes(virt, 0, 4096) };
    Ok(frame)
}

fn free_frame(frame: PhysFrame) {
    crate::sync::with_irqs_disabled(|token| crate::memory::free_frame(token, frame));
}

/// Enables SVM on the current CPU.
///
/// Idempotent. Allocates two frames (host state-save area and host extra-state
/// page) that stay reserved for the lifetime of the CPU; they are released
/// again if the activation fails. The caller must keep local interrupts
/// disabled so the CPU cannot change under it.
pub fn activate_current_cpu() -> Result<(), InitError> {
    let cpu = crate::arch::x86_64::percpu::current_cpu_index();
    if cpu >= MAX_CPUS {
        return Err(InitError::NotSupported);
    }
    if ACTIVATED[cpu].load(Ordering::Acquire) {
        return Ok(());
    }

    let caps = detect();
    caps.validate().map_err(|error| match error {
        SvmCapsError::NotSupported => InitError::NotSupported,
        SvmCapsError::DisabledByFirmware => InitError::LockedByFirmware,
        SvmCapsError::NestedPagingUnavailable | SvmCapsError::NoGuestAsid => {
            InitError::EptUnavailable
        }
    })?;

    let hsave_frame = alloc_zeroed_frame()?;
    let host_vmcb_frame = match alloc_zeroed_frame() {
        Ok(frame) => frame,
        Err(error) => {
            free_frame(hsave_frame);
            return Err(error);
        }
    };
    let hsave = hsave_frame.start_address.as_u64();
    let host_vmcb = host_vmcb_frame.start_address.as_u64();

    let efer = crate::arch::x86_64::rdmsr(svm_caps::MSR_EFER);
    crate::arch::x86_64::wrmsr(svm_caps::MSR_EFER, efer | svm_caps::EFER_SVME);
    // Read back: the write is silently ignored when SVM is locked out.
    if crate::arch::x86_64::rdmsr(svm_caps::MSR_EFER) & svm_caps::EFER_SVME == 0 {
        free_frame(hsave_frame);
        free_frame(host_vmcb_frame);
        return Err(InitError::ActivationFailed);
    }
    crate::arch::x86_64::wrmsr(svm_caps::MSR_VM_HSAVE_PA, hsave);

    HSAVE[cpu].store(hsave, Ordering::Release);
    HOST_VMCB[cpu].store(host_vmcb, Ordering::Release);
    ACTIVATED[cpu].store(true, Ordering::Release);
    ACTIVE_CPUS.fetch_add(1, Ordering::AcqRel);
    log::info!(
        "[s9vm] AMD-V activated (cpu {}, hsave {:#x}, host vmcb {:#x})",
        cpu,
        hsave,
        host_vmcb
    );
    Ok(())
}

/// Number of CPUs on which SVM is enabled.
pub fn active_cpu_count() -> u32 {
    ACTIVE_CPUS.load(Ordering::Acquire)
}

/// Synthetic [`HwCaps`] for an AMD CPU, or `None` when SVM is unusable.
///
/// The VT-x-shaped fields mean, for AMD-V: nested paging is the "EPT" (4
/// levels, 2 MiB pages, write-back), `unrestricted_guest` is true (SVM runs
/// real mode natively), there are no fixed CR0/CR4 bits and no `invept`
/// (flushing is by ASID, handled in the vCPU).
pub fn hw_caps() -> Option<HwCaps> {
    let caps = detect();
    caps.validate().ok()?;
    Some(HwCaps {
        allowed: true,
        feature_control_locked: true,
        ept: true,
        ept_four_levels: true,
        ept_2mb: true,
        ept_wb: true,
        unrestricted_guest: true,
        cr0_fixed0: 0,
        cr0_fixed1: u64::MAX,
        cr4_fixed0: 0,
        cr4_fixed1: u64::MAX,
        ..HwCaps::default()
    })
}

/// True if SVM is enabled on `cpu`.
pub fn is_activated(cpu: usize) -> bool {
    cpu < MAX_CPUS && ACTIVATED[cpu].load(Ordering::Acquire)
}

/// Physical address of `cpu`'s host state-save area (`VM_HSAVE_PA`), if SVM is
/// activated there. The SVM counterpart of the VT-x activation region.
pub fn hsave_phys(cpu: usize) -> Option<u64> {
    if !is_activated(cpu) {
        return None;
    }
    Some(HSAVE[cpu].load(Ordering::Acquire))
}

/// Physical address of `cpu`'s host extra-state page (`vmsave`/`vmload`), if
/// SVM is activated there. Pass it as `host_vmcb_pa` to [`vmrun`].
pub fn host_vmcb_phys(cpu: usize) -> Option<u64> {
    if !is_activated(cpu) {
        return None;
    }
    Some(HOST_VMCB[cpu].load(Ordering::Acquire))
}

/// Guest general-purpose registers that `vmrun` does not keep in the VMCB.
///
/// `rax` and `rsp` live in the VMCB state-save area. The layout is fixed:
/// the assembly below indexes it by offset.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestGprs {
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
}

const _: () = assert!(core::mem::size_of::<GuestGprs>() == 14 * 8);

// World switch.
//
//   rdi = guest VMCB physical address
//   rsi = host extra-state page physical address (vmsave/vmload target)
//   rdx = *mut GuestGprs
//
// `vmrun` saves only part of the host state (RIP, RSP, CR0/3/4, EFER, RFLAGS,
// ES/CS/SS/DS, GDTR/IDTR) in the HSAVE area. FS/GS bases, TR, LDTR,
// KernelGSBase and the syscall/sysenter MSRs are NOT saved, hence the
// `vmsave`/`vmload` pair on the host page around the entry. The guest copy of
// the same state is switched with `vmload`/`vmsave` on its own VMCB.
//
// Stack frame after the three pushes: [rsp] = guest pa, [rsp+8] = host pa,
// [rsp+16] = GuestGprs*. GIF stays clear from `clgi` until the host state is
// fully restored, so no interrupt can run on half-switched state.
core::arch::global_asm!(
    ".pushsection .text.s9vm_svm_vmrun,\"ax\",@progbits",
    ".global s9vm_svm_vmrun",
    ".type s9vm_svm_vmrun,@function",
    "s9vm_svm_vmrun:",
    "    push rbp",
    "    push rbx",
    "    push r12",
    "    push r13",
    "    push r14",
    "    push r15",
    "    push rdx",
    "    push rsi",
    "    push rdi",
    "    clgi",
    "    mov rax, [rsp + 8]",
    "    vmsave rax",
    "    mov rax, [rsp]",
    "    vmload rax",
    "    mov rdx, [rsp + 16]",
    "    mov rbx, [rdx + 0]",
    "    mov rcx, [rdx + 8]",
    "    mov rsi, [rdx + 24]",
    "    mov rdi, [rdx + 32]",
    "    mov rbp, [rdx + 40]",
    "    mov r8,  [rdx + 48]",
    "    mov r9,  [rdx + 56]",
    "    mov r10, [rdx + 64]",
    "    mov r11, [rdx + 72]",
    "    mov r12, [rdx + 80]",
    "    mov r13, [rdx + 88]",
    "    mov r14, [rdx + 96]",
    "    mov r15, [rdx + 104]",
    "    mov rdx, [rdx + 16]",
    "    mov rax, [rsp]",
    "    vmrun rax",
    // Guest registers are live again; rax is the VMCB pa after #VMEXIT, so
    // free rdx through the stack to reach the GuestGprs pointer.
    "    push rdx",
    "    mov rdx, [rsp + 24]",
    // Save the guest VMCB (including DR7) before clearing breakpoints for
    // host code. Guest RAX is already in that VMCB.
    "    vmsave rax",
    "    xor eax, eax",
    "    mov dr7, rax",
    "    mov [rdx + 0],   rbx",
    "    mov [rdx + 8],   rcx",
    "    mov [rdx + 24],  rsi",
    "    mov [rdx + 32],  rdi",
    "    mov [rdx + 40],  rbp",
    "    mov [rdx + 48],  r8",
    "    mov [rdx + 56],  r9",
    "    mov [rdx + 64],  r10",
    "    mov [rdx + 72],  r11",
    "    mov [rdx + 80],  r12",
    "    mov [rdx + 88],  r13",
    "    mov [rdx + 96],  r14",
    "    mov [rdx + 104], r15",
    "    pop rax",
    "    mov [rdx + 16],  rax",
    "    mov rax, [rsp + 8]",
    "    vmload rax",
    "    stgi",
    "    add rsp, 24",
    "    pop r15",
    "    pop r14",
    "    pop r13",
    "    pop r12",
    "    pop rbx",
    "    pop rbp",
    "    ret",
    ".size s9vm_svm_vmrun, . - s9vm_svm_vmrun",
    ".popsection",
);

extern "C" {
    fn s9vm_svm_vmrun(guest_vmcb_pa: u64, host_vmcb_pa: u64, regs: *mut GuestGprs);
}

/// Enters the guest described by `guest_vmcb_pa` and returns on `#VMEXIT`.
///
/// On return the guest registers are stored in `regs`, and the exit reason is
/// in the VMCB (`EXIT_CODE`, see [`super::svm_vmcb`]).
///
/// # Safety
/// - SVM must be activated on the current CPU ([`activate_current_cpu`]);
/// - `guest_vmcb_pa` must be the physical address of a valid, page-aligned VMCB
///   that intercepts `vmrun` ([`super::svm_vmcb::Vmcb::install_mandatory_intercepts`]);
/// - `host_vmcb_pa` must come from [`host_vmcb_phys`] for this same CPU;
/// - the caller must not be preempted or migrated while this runs;
/// - the host FPU/XMM and XCR0 state is not saved here: the guest may clobber
///   it, so the caller is responsible for switching it.
pub unsafe fn vmrun(guest_vmcb_pa: u64, host_vmcb_pa: u64, regs: &mut GuestGprs) {
    // SAFETY: function contract.
    unsafe { s9vm_svm_vmrun(guest_vmcb_pa, host_vmcb_pa, regs as *mut GuestGprs) };
}
