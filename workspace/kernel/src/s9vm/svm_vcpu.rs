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

//! s9vm : AMD-V vCPU.
//!
//! Counterpart of [`super::vcpu::Vcpu`] for AMD CPUs. A [`SvmVcpu`] owns:
//!
//! * a VMCB page ([`super::svm_vmcb::Vmcb`]);
//! * an MSR permission map following the VT-x policy
//!   ([`svm_state::build_msr_policy`]) and an I/O permission map with every bit
//!   set, so every port access exits to the device model;
//! * the guest registers the VMCB does not hold ([`GuestGprs`]), and the guest
//!   debug registers `DR0`-`DR3`, which `vmrun` does not switch;
//! * a [`FpuSwitch`] protecting the host FPU/SIMD state around each entry.
//!
//! It is driven like the VT-x vCPU: [`SvmVcpu::new`], [`SvmVcpu::configure`],
//! then a loop of [`SvmVcpu::run`] and exit handling. The second-level
//! translation is an AMD NPT built with
//! [`super::vcpu::SecondLevelMemory::new_npt`].
//!
//! No policy is decided here: the module does not know what a device or a
//! virtual machine is.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::{
    memory::frame::{FrameAllocOptions, FramePurpose, PhysFrame},
    s9vm::{
        exit::ExitClass,
        fpu::FpuSwitch,
        guest::GuestState,
        msr::{self, MsrModel, MsrStateSnapshot},
        snapshot::FpuStateSnapshot,
        svm::{self, GuestGprs},
        svm_caps::{self, feature},
        svm_state::{self, IOPM_BYTES, MSRPM_BYTES},
        svm_vmcb::{self, ctl, event_inj, exit_code, intercept3, save, tlb, NestedFault, Vmcb},
        vcpu::host_has_rdtscp,
    },
};

/// vCPU errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SvmVcpuError {
    /// Frame allocation failed.
    OutOfMemory,
    /// SVM is not active on the current CPU.
    NotActivated,
    /// An interrupt cannot be delivered now: `RFLAGS.IF` is clear, the guest
    /// is in an interrupt shadow, or an event is already queued.
    InterruptNotDeliverable,
    /// `xsetbv` with an invalid value: the caller must inject `#GP(0)`.
    InvalidXcr0,
    /// The virtual CR8 value is outside its architectural four-bit width.
    InvalidVirtualCr8,
    /// No guaranteed interrupt path bounds guest execution.
    UnboundedRun,
    /// The ASID is 0 (reserved for the host) or beyond what the CPU supports.
    InvalidAsid,
}

/// Information about a guest exit, copied out of the VMCB.
#[derive(Debug, Clone, Copy, Default)]
pub struct SvmExit {
    /// Raw exit code (`u64::MAX` = invalid guest state).
    pub code: u64,
    /// Exit information 1.
    pub info1: u64,
    /// Exit information 2.
    pub info2: u64,
    /// Next sequential RIP, `0` when the CPU does not report it.
    pub next_rip: u64,
    /// Decoded nested page fault, for an `NPF` exit.
    pub fault: Option<NestedFault>,
    /// True if `vmrun` rejected the guest state.
    pub entry_failed: bool,
}

impl SvmExit {
    /// Functional class, shared with the VT-x dispatcher.
    pub fn class(&self) -> ExitClass {
        svm_vmcb::classify(self.code)
    }
}

/// Maximum number of tracked CPUs (aligned with `percpu::MAX_CPUS`).
const MAX_CPUS: usize = crate::arch::x86_64::percpu::MAX_CPUS;

/// Physical address of the VMCB each CPU entered last (0 = none).
///
/// A guest TLB is tagged by ASID only. Two vCPUs that share an ASID but have
/// different guest address spaces would see each other's stale translations if
/// they ran back to back on one CPU, so a change of VMCB on a CPU flushes.
static LAST_VMCB: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// ASID each CPU is currently running a guest with (0 = none, the host).
static RUNNING_ASID: [AtomicU32; MAX_CPUS] = [const { AtomicU32::new(0) }; MAX_CPUS];

/// Number of flush-generation slots. ASIDs alias modulo this: aliasing only
/// causes spurious flushes, never missed ones.
const ASID_SLOTS: usize = 1024;

/// Flush generation per ASID slot: bumped by [`SvmVcpu::request_tlb_flush`] and
/// compared by every vCPU of that ASID at entry.
static ASID_GEN: [AtomicU64; ASID_SLOTS] = [const { AtomicU64::new(0) }; ASID_SLOTS];

fn asid_slot(asid: u32) -> usize {
    asid as usize % ASID_SLOTS
}

/// Reads the debug registers `DR0`-`DR3`.
fn read_dr0_3() -> [u64; 4] {
    let (d0, d1, d2, d3): (u64, u64, u64, u64);
    // SAFETY: reading debug registers has no side effect at CPL 0.
    unsafe {
        core::arch::asm!(
            "mov {0}, dr0",
            "mov {1}, dr1",
            "mov {2}, dr2",
            "mov {3}, dr3",
            out(reg) d0,
            out(reg) d1,
            out(reg) d2,
            out(reg) d3,
            options(nomem, nostack, preserves_flags),
        );
    }
    [d0, d1, d2, d3]
}

/// Writes the debug registers `DR0`-`DR3`.
///
/// # Safety
/// Loads breakpoint addresses: harmless while the matching `DR7` enable bits
/// are clear, which is the case for the host (the kernel uses no hardware
/// breakpoints) and is restored by `vmrun` for the guest.
unsafe fn write_dr0_3(values: &[u64; 4]) {
    // SAFETY: function contract.
    unsafe {
        core::arch::asm!(
            "mov dr0, {0}",
            "mov dr1, {1}",
            "mov dr2, {2}",
            "mov dr3, {3}",
            in(reg) values[0],
            in(reg) values[1],
            in(reg) values[2],
            in(reg) values[3],
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads the debug-status register `DR6`.
fn read_dr6() -> u64 {
    let value: u64;
    // SAFETY: reading a debug register has no side effect at CPL 0.
    unsafe {
        core::arch::asm!("mov {}, dr6", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

/// Writes the debug-status register `DR6`.
///
/// # Safety
/// CPL 0. The value is the host's own `DR6`, saved before `vmrun`.
unsafe fn write_dr6(value: u64) {
    // SAFETY: function contract.
    unsafe {
        core::arch::asm!("mov dr6, {}", in(reg) value, options(nomem, nostack, preserves_flags));
    }
}

/// Order-2 buddy allocation (16 KiB) for the I/O permission map.
const IOPM_ORDER: u8 = 2;
/// Order-1 buddy allocation (8 KiB) for the MSR permission map.
const MSRPM_ORDER: u8 = 1;

/// Allocates a zeroed 4 KiB frame.
fn alloc_page() -> Result<PhysFrame, SvmVcpuError> {
    let frame = crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
    })
    .map_err(|_| SvmVcpuError::OutOfMemory)?;
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is exclusively ours and covered by the HHDM.
    unsafe { core::ptr::write_bytes(base, 0, 4096) };
    Ok(frame)
}

/// Allocates a permission map of `1 << order` pages with every bit set.
fn alloc_intercept_all_map(order: u8, bytes: usize) -> Result<PhysFrame, SvmVcpuError> {
    let frame = crate::sync::with_irqs_disabled(|token| crate::memory::buddy::alloc(token, order))
        .map_err(|_| SvmVcpuError::OutOfMemory)?;
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the block is exclusively ours, HHDM-mapped, and `bytes` fits in
    // `1 << order` pages (checked by the constants below).
    let map = unsafe { core::slice::from_raw_parts_mut(base, bytes) };
    svm_state::fill_all_intercepted(map);
    Ok(frame)
}

/// Allocates the MSR permission map and fills it with the base policy.
fn alloc_msr_map() -> Result<PhysFrame, SvmVcpuError> {
    let frame =
        crate::sync::with_irqs_disabled(|token| crate::memory::buddy::alloc(token, MSRPM_ORDER))
            .map_err(|_| SvmVcpuError::OutOfMemory)?;
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the block is exclusively ours, HHDM-mapped, and `MSRPM_BYTES`
    // fits in `1 << MSRPM_ORDER` pages (checked below).
    let map = unsafe { core::slice::from_raw_parts_mut(base, MSRPM_BYTES) };
    svm_state::build_msr_policy(map, msr::msr_intercept_list());
    Ok(frame)
}

const _: () = assert!(MSRPM_BYTES <= 4096 << MSRPM_ORDER);
const _: () = assert!(IOPM_BYTES <= 4096 << IOPM_ORDER);

/// An AMD-V virtual CPU.
pub struct SvmVcpu {
    vmcb_frame: PhysFrame,
    msrpm: PhysFrame,
    iopm: PhysFrame,
    regs: GuestGprs,
    guest: GuestState,
    fpu: FpuSwitch,
    /// Virtual CR8 (Local APIC TPR); physical CR8 is never modified.
    virtual_cr8: u64,
    /// Guest `DR0`-`DR3`, switched around every entry.
    guest_dr: [u64; 4],
    /// Flush generation of the ASID this vCPU has already honoured.
    seen_gen: u64,
    /// Per-vCPU shadow of the modelled MSRs (see [`Self::sync_msr_state`]).
    msr: MsrModel,
    /// Root of the nested page table (`nCR3`).
    ncr3: u64,
    /// Guest TSC offset programmed in the VMCB.
    tsc_offset: u64,
    asid: u32,
    flush_by_asid: bool,
    /// True when the processor supports VMCB clean bits.
    vmcb_clean: bool,
    /// CPU of the previous entry; a change (or none) forces a TLB flush.
    last_cpu: Option<usize>,
    exit: Option<SvmExit>,
    entered: bool,
}

impl SvmVcpu {
    /// Creates a vCPU backed by the nested page table rooted at `ncr3`.
    ///
    /// `asid` is the guest's TLB tag: non-zero (0 is the host's) and below the
    /// CPU's ASID count, otherwise [`SvmVcpuError::InvalidAsid`]. It must be
    /// unique among the virtual machines that may run on the same CPU. vCPUs
    /// of one machine may share it together with the NPT: the entry path
    /// flushes whenever a different VMCB was the last one run on the CPU.
    pub fn new(ncr3: u64, asid: u32) -> Result<Self, SvmVcpuError> {
        let caps = svm::detect();
        if asid == 0 || asid >= caps.asid_count {
            return Err(SvmVcpuError::InvalidAsid);
        }

        let mut fpu = FpuSwitch::new().map_err(|_| SvmVcpuError::OutOfMemory)?;
        // A guest starts with x87 only, like real hardware after reset.
        let _ = fpu.set_guest_xcr0(1);

        let vmcb_frame = alloc_page()?;
        let msrpm = match alloc_msr_map() {
            Ok(frame) => frame,
            Err(error) => {
                free_page(vmcb_frame);
                return Err(error);
            }
        };
        let iopm = match alloc_intercept_all_map(IOPM_ORDER, IOPM_BYTES) {
            Ok(frame) => frame,
            Err(error) => {
                free_page(vmcb_frame);
                free_map(msrpm, MSRPM_ORDER);
                return Err(error);
            }
        };

        let mut vcpu = Self {
            vmcb_frame,
            msrpm,
            iopm,
            regs: GuestGprs::default(),
            guest: GuestState::real_mode(0, 0),
            fpu,
            virtual_cr8: 0,
            guest_dr: [0; 4],
            seen_gen: ASID_GEN[asid_slot(asid)].load(Ordering::SeqCst),
            msr: MsrModel::new(),
            ncr3,
            tsc_offset: 0,
            asid,
            flush_by_asid: caps.has(feature::FLUSH_BY_ASID),
            vmcb_clean: caps.has(feature::VMCB_CLEAN),
            last_cpu: None,
            exit: None,
            entered: false,
        };
        let msrpm_pa = vcpu.msrpm.start_address.as_u64();
        let iopm_pa = vcpu.iopm.start_address.as_u64();
        let vmcb = vcpu.vmcb_mut();
        svm_state::configure_base_controls(vmcb, msrpm_pa, iopm_pa);
        vmcb.enable_nested_paging(ncr3, asid);
        svm_state::configure_pause_filter(
            vmcb,
            caps.has(feature::PAUSE_FILTER),
            caps.has(feature::PAUSE_FILTER_THRESHOLD),
        );
        Ok(vcpu)
    }

    fn vmcb_phys(&self) -> u64 {
        self.vmcb_frame.start_address.as_u64()
    }

    fn vmcb(&self) -> &Vmcb {
        // SAFETY: the frame is exclusively owned, 4 KiB-aligned, HHDM-mapped
        // and zero-initialized, so it is a valid `Vmcb` for `&self`'s lifetime.
        unsafe { &*(crate::memory::phys_to_virt(self.vmcb_phys()) as *const Vmcb) }
    }

    fn vmcb_mut(&mut self) -> &mut Vmcb {
        // SAFETY: as above, and `&mut self` guarantees exclusive access.
        unsafe { &mut *(crate::memory::phys_to_virt(self.vmcb_phys()) as *mut Vmcb) }
    }

    /// Loads a complete guest state: segments, control registers, `rip`, and
    /// the general registers.
    /// Sets the guest TSC offset programmed in the VMCB.
    pub fn set_tsc_offset(&mut self, offset: u64) {
        self.tsc_offset = offset;
    }

    pub fn tsc_offset(&self) -> u64 {
        self.tsc_offset
    }

    pub fn configure(&mut self, guest: &GuestState) {
        svm_state::load_guest_state(self.vmcb_mut(), guest);
        self.regs = GuestGprs {
            rbx: guest.rbx,
            rcx: guest.rcx,
            rdx: guest.rdx,
            rsi: guest.rsi,
            rdi: guest.rdi,
            rbp: guest.rbp,
            r8: guest.r8,
            r9: guest.r9,
            r10: guest.r10,
            r11: guest.r11,
            r12: guest.r12,
            r13: guest.r13,
            r14: guest.r14,
            r15: guest.r15,
        };
        self.guest = *guest;
        // Seed the MSR shadows from the guest state supplied by policy, like
        // the VT-x path does. The runtime `wrmsr` replay updates them and
        // [`Self::sync_msr_state`] pushes them into the VMCB.
        self.msr.set_efer(guest.efer);
        self.msr.set_pat(guest.pat);
        let kernel_gs_base = if self.entered {
            self.msr.kernel_gs_base()
        } else {
            0
        };
        self.msr
            .set_segment_bases(guest.fs.base, guest.gs.base, kernel_gs_base);
        self.msr.set_sysenter(
            u64::from(guest.sysenter_cs),
            guest.sysenter_esp,
            guest.sysenter_eip,
        );
        let clean = self.clean_bits();
        let tsc_offset = self.tsc_offset;
        let vmcb = self.vmcb_mut();
        vmcb.write64(ctl::TSC_OFFSET, tsc_offset);
        vmcb.write32(ctl::CLEAN, clean);
    }

    /// Clean bits usable for the next entry.
    ///
    /// The stable groups were configured once at creation and are never
    /// rewritten, so they can stay marked clean across entries on the same
    /// CPU. The first entry and any migration start from a full reload.
    fn clean_bits(&self) -> u32 {
        if !self.vmcb_clean || !self.entered {
            return 0;
        }
        let cpu = crate::arch::x86_64::percpu::current_cpu_index();
        if self.last_cpu == Some(cpu) {
            crate::s9vm::svm_vmcb::CLEAN_STABLE
        } else {
            0
        }
    }

    /// Nested page table root (`nCR3`) of this vCPU.
    pub fn nested_cr3(&self) -> u64 {
        self.ncr3
    }

    /// True if the guest runs with paging enabled.
    pub fn paging_enabled(&self) -> bool {
        self.guest.cr0 & crate::s9vm::guest::CR0_PG != 0
    }

    /// Per-vCPU MSR shadow state.
    pub fn msr_mut(&mut self) -> &mut MsrModel {
        &mut self.msr
    }

    /// Snapshot of every MSR shadow.
    pub const fn msr_state(&self) -> MsrStateSnapshot {
        self.msr.snapshot()
    }

    /// Snapshot of the guest FPU/XSAVE state.
    pub fn fpu_state(&self) -> FpuStateSnapshot {
        self.fpu.snapshot()
    }

    /// Restores the MSR shadows and guest FPU state from a snapshot.
    pub fn restore_cpu_state(
        &mut self,
        msr: &MsrStateSnapshot,
        fpu: &FpuStateSnapshot,
    ) -> Result<(), crate::s9vm::vcpu::VcpuError> {
        msr.validate()
            .map_err(|_| crate::s9vm::vcpu::VcpuError::InvalidCpuState)?;
        if !self.fpu.restore(fpu) {
            return Err(crate::s9vm::vcpu::VcpuError::InvalidCpuState);
        }
        self.msr
            .restore(msr)
            .map_err(|_| crate::s9vm::vcpu::VcpuError::InvalidCpuState)?;
        self.sync_msr_state();
        Ok(())
    }

    /// Interrupt-shadow state in the VT-x interruptibility encoding (bit 0 =
    /// blocking by STI / MOV SS).
    pub fn interruptibility(&self) -> u32 {
        u32::from(self.vmcb().read64(ctl::INTERRUPT_SHADOW) & 1 != 0)
    }

    /// Pushes the MSR shadows into the VMCB.
    ///
    /// Must be called after a replayed `wrmsr` whose effect is `Efer`, `Pat`,
    /// `SyscallTargets`, `SegmentBase` or `State`, before the next entry. Unlike
    /// VT-x, the syscall targets and `KERNEL_GS_BASE` are real VMCB state here:
    /// the guest's `syscall`/`swapgs` use them natively.
    pub fn sync_msr_state(&mut self) {
        let efer = self.msr.read(msr::IA32_EFER).unwrap_or(self.guest.efer);
        let pat = self.msr.pat();
        let (fs_base, gs_base, kernel_gs_base) = (
            self.msr.fs_base(),
            self.msr.gs_base(),
            self.msr.kernel_gs_base(),
        );
        let (sysenter_cs, sysenter_esp, sysenter_eip) = self.msr.sysenter();
        let targets = self.msr.syscall_targets();
        let tsc_offset = self.msr.tsc_offset();
        self.tsc_offset = tsc_offset;
        self.guest.efer = efer;
        self.guest.pat = pat;
        self.guest.fs.base = fs_base;
        self.guest.gs.base = gs_base;
        self.guest.sysenter_cs = sysenter_cs as u32;
        self.guest.sysenter_esp = sysenter_esp;
        self.guest.sysenter_eip = sysenter_eip;
        let vmcb = self.vmcb_mut();
        vmcb.write64(ctl::TSC_OFFSET, tsc_offset);
        vmcb.write64(save::EFER, efer | svm_caps::EFER_SVME);
        vmcb.write64(save::G_PAT, pat);
        vmcb.write64(save::FS + 8, fs_base);
        vmcb.write64(save::GS + 8, gs_base);
        vmcb.write64(save::KERNEL_GS_BASE, kernel_gs_base);
        vmcb.write64(save::SYSENTER_CS, sysenter_cs);
        vmcb.write64(save::SYSENTER_ESP, sysenter_esp);
        vmcb.write64(save::SYSENTER_EIP, sysenter_eip);
        vmcb.write64(save::STAR, targets.star);
        vmcb.write64(save::LSTAR, targets.lstar);
        vmcb.write64(save::CSTAR, targets.cstar);
        vmcb.write64(save::SFMASK, targets.sfmask);
        // `EFER` and `gPAT` belong to the CR and NPT clean groups, which are
        // never marked clean here; the stable groups are untouched.
    }

    /// One-line dump of the guest state, for logs.
    pub fn diagnostics(&self) -> alloc::string::String {
        use alloc::format;
        let vmcb = self.vmcb();
        format!(
            "exit={:#x} info1={:#x} info2={:#x} rip={:#x} rsp={:#x} rflags={:#x} \
             cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} asid={}",
            vmcb.exit_code(),
            vmcb.read64(ctl::EXIT_INFO1),
            vmcb.read64(ctl::EXIT_INFO2),
            vmcb.read64(save::RIP),
            vmcb.read64(save::RSP),
            vmcb.read64(save::RFLAGS),
            vmcb.read64(save::CR0),
            vmcb.read64(save::CR3),
            vmcb.read64(save::CR4),
            vmcb.read64(save::EFER),
            self.asid,
        )
    }

    /// The guest state as of the last exit.
    pub fn guest(&self) -> &GuestState {
        &self.guest
    }

    /// ASID of this vCPU.
    pub fn asid(&self) -> u32 {
        self.asid
    }

    /// True once the guest has been entered at least once.
    pub fn entered(&self) -> bool {
        self.entered
    }

    /// Last observed exit.
    pub fn last_exit(&self) -> Option<SvmExit> {
        self.exit
    }

    /// Enters the guest and returns on the next `#VMEXIT`.
    ///
    /// Interrupts are disabled for the whole entry, so the vCPU cannot migrate
    /// between CPUs mid-sequence. A host interrupt that arrives during the
    /// guest run causes an `INTR` exit and is taken once interrupts are
    /// re-enabled when this function returns.
    ///
    /// # Safety
    /// SVM must be activated on the current CPU ([`svm::activate_current_cpu`]),
    /// and the NPT root given to [`Self::new`] must stay valid.
    pub unsafe fn run(&mut self) -> Result<SvmExit, SvmVcpuError> {
        crate::sync::with_irqs_disabled(|_token| {
            // SAFETY: function contract; interrupts are off.
            unsafe { self.run_irqs_off() }
        })
    }

    /// # Safety
    /// As [`Self::run`], with local interrupts disabled.
    unsafe fn run_irqs_off(&mut self) -> Result<SvmExit, SvmVcpuError> {
        let cpu = crate::arch::x86_64::percpu::current_cpu_index();
        // The vCPU task can run on any CPU: enable SVM here on first use.
        if !svm::is_activated(cpu) {
            svm::activate_current_cpu().map_err(|_| SvmVcpuError::NotActivated)?;
        }
        let host_vmcb = svm::host_vmcb_phys(cpu).ok_or(SvmVcpuError::NotActivated)?;
        {
            let vmcb = self.vmcb();
            if !svm_state::run_bound_satisfied(
                vmcb.read32(ctl::INTERCEPT3),
                vmcb.read32(ctl::V_INTR),
            ) {
                return Err(SvmVcpuError::UnboundedRun);
            }
        }

        let vmcb_pa = self.vmcb_phys();
        let slot = asid_slot(self.asid);

        // Publish "this CPU runs this ASID" *before* reading the flush
        // generation. A concurrent `request_tlb_flush` bumps the generation
        // *then* looks at the running CPUs: with SeqCst either it sees us and
        // kicks us out, or we see its new generation and flush below.
        RUNNING_ASID[cpu].store(self.asid, Ordering::SeqCst);
        let generation = ASID_GEN[slot].load(Ordering::SeqCst);

        // Stale translations may exist when a flush was requested, when this
        // vCPU has not been the last one to run here (first entry, migration),
        // or when another VMCB (possibly of the same ASID) ran in between.
        let stale = generation != self.seen_gen
            || self.last_cpu != Some(cpu)
            || LAST_VMCB[cpu].load(Ordering::Relaxed) != vmcb_pa;
        let flush = if !stale {
            tlb::DO_NOTHING
        } else if self.flush_by_asid {
            tlb::FLUSH_ASID
        } else {
            tlb::FLUSH_ALL
        };
        self.seen_gen = generation;
        self.last_cpu = Some(cpu);
        LAST_VMCB[cpu].store(vmcb_pa, Ordering::Relaxed);
        let clean = self.clean_bits();
        {
            let vmcb = self.vmcb_mut();
            vmcb.write8(ctl::TLB_CONTROL, flush);
            vmcb.write32(ctl::CLEAN, clean);
        }

        // --- host state out, guest state in -------------------------------
        let host_dr = read_dr0_3();
        // SAFETY: interrupts are off until the exit is fully processed (see
        // `run`); the debug registers are switched with their enable bits
        // (DR7) clear on the host side.
        let fpu_token = unsafe {
            let token = self.fpu.enter();
            write_dr0_3(&self.guest_dr);
            token
        };

        // SVM has no TSC_AUX MSR-switch list. Install the guest value for
        // native RDTSCP and restore the current CPU's host value on every exit.
        let has_tsc_aux = host_has_rdtscp();
        let host_tsc_aux = has_tsc_aux.then(|| crate::arch::x86_64::rdmsr(msr::IA32_TSC_AUX));
        if has_tsc_aux {
            crate::arch::x86_64::wrmsr(msr::IA32_TSC_AUX, self.msr.tsc_aux());
        }

        // SAFETY: SVM active (checked above), VMCB valid and intercepting
        // `vmrun`, host page from this CPU, interrupts off (no migration).
        // `vmrun` loads the guest DR6 from the VMCB; the host value is not
        // part of the HSAVE area, so it is saved and restored here.
        let host_dr6 = read_dr6();
        unsafe { svm::vmrun(vmcb_pa, host_vmcb, &mut self.regs) };
        // SAFETY: restoring the host value read just above.
        unsafe { write_dr6(host_dr6) };
        if let Some(host_tsc_aux) = host_tsc_aux {
            crate::arch::x86_64::wrmsr(msr::IA32_TSC_AUX, host_tsc_aux);
        }

        // --- guest state out, host state in -------------------------------
        // SAFETY: same invariants; `fpu_token` comes from the matching `enter`.
        unsafe {
            self.guest_dr = read_dr0_3();
            write_dr0_3(&host_dr);
            self.fpu.leave(fpu_token);
        }
        RUNNING_ASID[cpu].store(0, Ordering::SeqCst);

        self.entered = true;
        Ok(self.read_exit())
    }

    fn read_exit(&mut self) -> SvmExit {
        // The event queued for this entry was either delivered or is reported
        // back below through EXIT_INT_INFO: never leave it armed, or the same
        // interrupt would be injected again on every following entry. An
        // invalid-guest-state exit did not consume it, so preserve that case.
        let pending = self.vmcb().read32(ctl::EVENT_INJ);
        let pending_error = self.vmcb().read32(ctl::EVENT_INJ_ERR);
        self.vmcb_mut().write32(ctl::EVENT_INJ, 0);
        let vmcb = self.vmcb();
        let code = vmcb.exit_code();
        let exit = SvmExit {
            code,
            info1: vmcb.read64(ctl::EXIT_INFO1),
            info2: vmcb.read64(ctl::EXIT_INFO2),
            next_rip: vmcb.read64(ctl::NEXT_RIP),
            fault: vmcb.nested_fault(),
            entry_failed: code == exit_code::INVALID,
        };
        let int_info = vmcb.read32(ctl::EXIT_INT_INFO);
        let int_err = vmcb.read32(ctl::EXIT_INT_INFO_ERR);
        let kernel_gs_base = vmcb.read64(save::KERNEL_GS_BASE);

        // Mirror the registers into the cached guest state.
        let mut guest = self.guest;
        svm_state::store_guest_state(vmcb, &mut guest);
        guest.rbx = self.regs.rbx;
        guest.rcx = self.regs.rcx;
        guest.rdx = self.regs.rdx;
        guest.rsi = self.regs.rsi;
        guest.rdi = self.regs.rdi;
        guest.rbp = self.regs.rbp;
        guest.r8 = self.regs.r8;
        guest.r9 = self.regs.r9;
        guest.r10 = self.regs.r10;
        guest.r11 = self.regs.r11;
        guest.r12 = self.regs.r12;
        guest.r13 = self.regs.r13;
        guest.r14 = self.regs.r14;
        guest.r15 = self.regs.r15;
        self.guest = guest;
        // The guest changes these without an exit (`swapgs`, `wrfsbase`, paging
        // enable setting `EFER.LMA`): mirror them so the shadows stay current.
        self.msr.set_efer(guest.efer);
        self.msr
            .set_segment_bases(guest.fs.base, guest.gs.base, kernel_gs_base);

        // An exit that interrupted the delivery of an event (typically a
        // nested page fault) must re-deliver it on the next entry, otherwise
        // the event is lost. Exceptions are handled by the exit path itself.
        if exit.entry_failed && pending & event_inj::VALID != 0 {
            self.vmcb_mut().inject(pending, pending_error);
        } else if int_info & event_inj::VALID != 0
            && !matches!(
                exit.class(),
                ExitClass::ExceptionOrNmi | ExitClass::TripleFault | ExitClass::EntryFailure
            )
        {
            self.vmcb_mut().inject(int_info, int_err);
        }

        // The window request is one-shot: the hardware leaves `V_IRQ` pending
        // and the VINTR intercept armed, which would exit forever.
        if code == exit_code::VINTR {
            svm_state::set_interrupt_window(self.vmcb_mut(), false);
        }
        self.exit = Some(exit);
        exit
    }

    /// Reads a guest general-purpose register (x86 encoding order: `0` = RAX,
    /// `1` = RCX, `2` = RDX, `3` = RBX, `4` = RSP, `5` = RBP, `6` = RSI,
    /// `7` = RDI, then `8..=15` = R8..R15). Out-of-range indices read `0`.
    pub fn guest_gpr(&self, register: u8) -> u64 {
        match register {
            0 => self.guest.rax,
            1 => self.regs.rcx,
            2 => self.regs.rdx,
            3 => self.regs.rbx,
            4 => self.guest.rsp,
            5 => self.regs.rbp,
            6 => self.regs.rsi,
            7 => self.regs.rdi,
            8 => self.regs.r8,
            9 => self.regs.r9,
            10 => self.regs.r10,
            11 => self.regs.r11,
            12 => self.regs.r12,
            13 => self.regs.r13,
            14 => self.regs.r14,
            15 => self.regs.r15,
            _ => 0,
        }
    }

    /// Writes a guest general-purpose register (encoding order, see
    /// [`Self::guest_gpr`]). Out-of-range indices are ignored.
    pub fn set_guest_gpr(&mut self, register: u8, value: u64) {
        match register {
            0 => {
                self.guest.rax = value;
                self.vmcb_mut().write64(save::RAX, value);
            }
            1 => {
                self.regs.rcx = value;
                self.guest.rcx = value;
            }
            2 => {
                self.regs.rdx = value;
                self.guest.rdx = value;
            }
            3 => {
                self.regs.rbx = value;
                self.guest.rbx = value;
            }
            4 => {
                self.guest.rsp = value;
                self.vmcb_mut().write64(save::RSP, value);
            }
            5 => {
                self.regs.rbp = value;
                self.guest.rbp = value;
            }
            6 => {
                self.regs.rsi = value;
                self.guest.rsi = value;
            }
            7 => {
                self.regs.rdi = value;
                self.guest.rdi = value;
            }
            8 => {
                self.regs.r8 = value;
                self.guest.r8 = value;
            }
            9 => {
                self.regs.r9 = value;
                self.guest.r9 = value;
            }
            10 => {
                self.regs.r10 = value;
                self.guest.r10 = value;
            }
            11 => {
                self.regs.r11 = value;
                self.guest.r11 = value;
            }
            12 => {
                self.regs.r12 = value;
                self.guest.r12 = value;
            }
            13 => {
                self.regs.r13 = value;
                self.guest.r13 = value;
            }
            14 => {
                self.regs.r14 = value;
                self.guest.r14 = value;
            }
            15 => {
                self.regs.r15 = value;
                self.guest.r15 = value;
            }
            _ => {}
        }
    }

    /// Sets the guest instruction pointer.
    ///
    /// The instruction that caused the exit has completed once its `rip` is
    /// advanced; drop any STI / MOV-SS interrupt shadow it left in the VMCB.
    pub fn set_guest_rip(&mut self, rip: u64) {
        self.guest.rip = rip;
        self.guest.interruptibility &= !0b11;
        let vmcb = self.vmcb_mut();
        vmcb.write64(save::RIP, rip);
        svm_state::clear_interrupt_shadow(vmcb);
    }

    /// Advances the guest `rip` past the instruction that caused an exit.
    pub fn advance_rip(&mut self, bytes: u64) {
        let mut rip = self.guest.rip.wrapping_add(bytes);
        if self.guest.is_real_mode() {
            // IP wraps within the 16-bit code segment in real mode.
            rip &= 0xFFFF;
        }
        self.set_guest_rip(rip);
    }

    /// Advances `rip` using the CPU-reported `NEXT_RIP` of the last exit.
    /// Returns `false` when the CPU did not provide it (no `NRIP_SAVE`): the
    /// caller must then decode the instruction length itself.
    pub fn advance_rip_from_exit(&mut self) -> bool {
        match self.exit {
            Some(exit) if exit.next_rip != 0 => {
                self.set_guest_rip(exit.next_rip);
                true
            }
            _ => false,
        }
    }

    /// Invalidates the guest TLB translations of this vCPU's ASID on every CPU.
    ///
    /// Call it after changing or removing a mapping of the NPT. The flush
    /// generation of the ASID is bumped, so every vCPU sharing it flushes at
    /// its next entry; CPUs currently running a guest with this ASID are kicked
    /// with a reschedule IPI so they exit (the host interrupt makes the guest
    /// leave with an `INTR` exit) and re-enter through that path.
    pub fn request_tlb_flush(&self) {
        let current = crate::arch::x86_64::percpu::current_cpu_index();
        ASID_GEN[asid_slot(self.asid)].fetch_add(1, Ordering::SeqCst);
        for cpu in 0..MAX_CPUS {
            if cpu != current && RUNNING_ASID[cpu].load(Ordering::SeqCst) == self.asid {
                if let Some(apic_id) = crate::arch::x86_64::percpu::apic_id_by_cpu_index(cpu) {
                    crate::arch::x86_64::apic::send_resched_ipi(apic_id);
                }
            }
        }
    }

    /// True if an event is already queued for the next entry.
    pub fn event_pending(&self) -> bool {
        self.vmcb().read32(ctl::EVENT_INJ) & event_inj::VALID != 0
    }

    /// Queues an external interrupt for the next entry.
    ///
    /// Rejected when the guest cannot take it now (`IF` clear, interrupt
    /// shadow) or when another event is already queued; the caller should then
    /// arm [`Self::set_interrupt_window_exiting`].
    pub fn inject_interrupt(&mut self, vector: u8) -> Result<(), SvmVcpuError> {
        if self.guest.rflags & (1 << 9) == 0
            || self.vmcb().read64(ctl::INTERRUPT_SHADOW) & 1 != 0
            || self.event_pending()
        {
            return Err(SvmVcpuError::InterruptNotDeliverable);
        }
        self.vmcb_mut()
            .inject(event_inj::encode(vector, event_inj::TYPE_INTR), 0);
        Ok(())
    }

    /// Queues an NMI for the next entry.
    pub fn inject_nmi(&mut self) -> Result<(), SvmVcpuError> {
        if self.event_pending() {
            return Err(SvmVcpuError::InterruptNotDeliverable);
        }
        self.vmcb_mut()
            .inject(event_inj::encode(2, event_inj::TYPE_NMI), 0);
        Ok(())
    }

    /// Queues a hardware exception (with or without error code).
    pub fn inject_exception(
        &mut self,
        vector: u8,
        error_code: Option<u32>,
    ) -> Result<(), SvmVcpuError> {
        if self.event_pending() {
            return Err(SvmVcpuError::InterruptNotDeliverable);
        }
        match error_code {
            Some(code) => self
                .vmcb_mut()
                .inject(event_inj::encode_with_error(vector), code),
            None => self
                .vmcb_mut()
                .inject(event_inj::encode(vector, event_inj::TYPE_EXCEPTION), 0),
        }
        Ok(())
    }

    /// Arms or disarms the interrupt-window exit: the hardware exits (class
    /// [`ExitClass::InterruptWindow`]) as soon as the guest can take an
    /// interrupt. One-shot: it disarms itself when it fires.
    pub fn set_interrupt_window_exiting(&mut self, enabled: bool) {
        svm_state::set_interrupt_window(self.vmcb_mut(), enabled);
    }

    /// True if the interrupt-window exit is armed.
    pub fn interrupt_window_armed(&self) -> bool {
        self.vmcb().read32(ctl::INTERCEPT3) & intercept3::VINTR != 0
    }

    /// Virtual CR8 (Local APIC TPR).
    pub const fn virtual_cr8(&self) -> u64 {
        self.virtual_cr8
    }

    /// Sets virtual CR8 without touching the physical control register.
    pub fn set_virtual_cr8(&mut self, value: u64) -> Result<(), SvmVcpuError> {
        if value & !0xF != 0 {
            return Err(SvmVcpuError::InvalidVirtualCr8);
        }
        self.virtual_cr8 = value;
        Ok(())
    }

    /// XCR0 as seen by the guest.
    pub fn guest_xcr0(&self) -> u64 {
        self.fpu.guest_xcr0().unwrap_or(1)
    }

    /// Emulates the guest `xsetbv` that caused the last exit, then advances
    /// `rip` (`xsetbv` is always 3 bytes).
    ///
    /// Returns [`SvmVcpuError::InvalidXcr0`] without touching any state when
    /// the instruction must fault (wrong XCR index, CPL != 0, invalid value):
    /// the caller injects `#GP(0)`.
    pub fn emulate_xsetbv(&mut self) -> Result<(), SvmVcpuError> {
        let cpl = self.vmcb().read8(save::CPL);
        let index = self.regs.rcx;
        let value = (self.regs.rdx << 32) | (self.guest.rax & 0xFFFF_FFFF);
        if !svm_state::validate_xsetbv(index, value, cpl, self.fpu.supported_xcr0())
            || !self.fpu.set_guest_xcr0(value)
        {
            return Err(SvmVcpuError::InvalidXcr0);
        }
        self.advance_rip(3);
        Ok(())
    }
}

fn free_page(frame: PhysFrame) {
    crate::sync::with_irqs_disabled(|token| crate::memory::free_frame(token, frame));
}

fn free_map(frame: PhysFrame, order: u8) {
    crate::sync::with_irqs_disabled(|token| crate::memory::buddy::free(token, frame, order));
}

impl Drop for SvmVcpu {
    fn drop(&mut self) {
        // The VMCB is only referenced by hardware while `vmrun` executes, and
        // `run` does not return until the exit: nothing can still cache it.
        crate::s9vm::backend::release_asid(self.asid);
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, self.vmcb_frame);
            crate::memory::buddy::free(token, self.msrpm, MSRPM_ORDER);
            crate::memory::buddy::free(token, self.iopm, IOPM_ORDER);
        });
    }
}
