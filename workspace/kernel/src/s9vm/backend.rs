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

//! s9vm : hardware backend abstraction (Intel VT-x or AMD-V).
//!
//! The world registry, the run loop and the device model of s9vm drive a vCPU
//! through the API of [`Vcpu`] (VT-x). [`HwVcpu`] wraps either that vCPU or an
//! [`SvmVcpu`] behind the same method names, so the callers stay written once.
//! The `Vmx` variant forwards every call unchanged: the Intel path behaves as
//! if the wrapper were not there.
//!
//! For AMD, exits are converted to the VT-x shape ([`super::svm_exit`]) and the
//! few VT-x-only concepts are emulated or made no-ops:
//!
//! | VT-x concept | AMD-V counterpart |
//! |---|---|
//! | `load`/`clear`/`configure_host` (VMCS currency) | no-op: a VMCB is plain memory |
//! | external-interrupt exiting | always on (`INTR` intercept) |
//! | preemption timer | emulated from the TSC on `INTR` exits ([`SLICE_DIVISOR`]) |
//! | interrupt-window exiting | `VINTR` intercept + virtual interrupt |

use alloc::{collections::BTreeSet, string::String};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::sync::SpinLock;

use crate::s9vm::{
    caps::HwCaps,
    exit::{self, ExitReason},
    guest::GuestState,
    msr::{MsrModel, MsrStateSnapshot},
    snapshot::FpuStateSnapshot,
    svm, svm_exit,
    svm_vcpu::{SvmVcpu, SvmVcpuError},
    svm_vmcb::exit_code,
    vcpu::{ExitInfo, Vcpu, VcpuError},
    Backend,
};

/// Fraction of a second of guest time between two emulated preemption-timer
/// exits on AMD (`1 / SLICE_DIVISOR` s). VT-x's default slice is of the same
/// order (roughly 0.1-0.5 s).
pub const SLICE_DIVISOR: u64 = 10;

/// TSC frequency assumed when none was published (2 GHz).
const FALLBACK_TSC_HZ: u64 = 2_000_000_000;

/// The operations the device model needs from a vCPU, whatever the backend.
pub trait VcpuOps {
    /// Second-level translation root given to this vCPU (`EPTP` or `nCR3`).
    fn second_level_pointer(&self) -> u64;
    /// Guest state as of the last exit.
    fn guest(&self) -> &GuestState;
    /// True if the guest runs with paging enabled.
    fn paging_enabled(&self) -> bool;
    /// Reads a general-purpose register (x86 encoding order).
    fn guest_gpr(&self, register: u8) -> u64;
    /// Writes a general-purpose register.
    ///
    /// # Safety
    /// The guest must not be running (exit handler).
    unsafe fn set_guest_gpr(&mut self, register: u8, value: u64);
    /// Sets the guest instruction pointer.
    ///
    /// # Safety
    /// The guest must not be running (exit handler).
    unsafe fn set_guest_rip(&mut self, rip: u64);
    /// Per-vCPU MSR shadow model.
    fn msr_mut(&mut self) -> &mut MsrModel;
    /// Local APIC id of this vCPU.
    fn guest_apic_id(&self) -> u8 {
        0
    }
    /// Current guest TSC offset.
    fn tsc_offset(&self) -> u64 {
        0
    }
    /// Queues `#GP(0)` for the next entry.
    ///
    /// # Safety
    /// The guest must not be running and the control block must be loaded.
    unsafe fn inject_general_protection(&mut self) -> bool;
}

impl VcpuOps for Vcpu {
    fn second_level_pointer(&self) -> u64 {
        Vcpu::second_level_pointer(self)
    }
    fn guest(&self) -> &GuestState {
        Vcpu::guest(self)
    }
    fn paging_enabled(&self) -> bool {
        Vcpu::paging_enabled(self)
    }
    fn guest_gpr(&self, register: u8) -> u64 {
        Vcpu::guest_gpr(self, register)
    }
    unsafe fn set_guest_gpr(&mut self, register: u8, value: u64) {
        // SAFETY: caller contract.
        unsafe { Vcpu::set_guest_gpr(self, register, value) }
    }
    unsafe fn set_guest_rip(&mut self, rip: u64) {
        // SAFETY: caller contract.
        unsafe { Vcpu::set_guest_rip(self, rip) }
    }
    fn msr_mut(&mut self) -> &mut MsrModel {
        Vcpu::msr_mut(self)
    }
    fn guest_apic_id(&self) -> u8 {
        Vcpu::guest_apic_id(self)
    }
    fn tsc_offset(&self) -> u64 {
        Vcpu::tsc_offset(self)
    }
    unsafe fn inject_general_protection(&mut self) -> bool {
        // SAFETY: caller contract.
        unsafe { Vcpu::inject_general_protection(self).is_ok() }
    }
}

/// An AMD vCPU plus the state of its emulated preemption timer.
pub struct SvmBackendVcpu {
    vcpu: SvmVcpu,
    /// TSC at the start of the current time slice (`configure`).
    slice_start: u64,
    /// Guest APIC id of this vCPU.
    apic_id: u8,
}

/// A virtual CPU of either backend.
pub enum HwVcpu {
    /// Intel VT-x.
    Vmx(Vcpu),
    /// AMD-V.
    Svm(SvmBackendVcpu),
}

impl From<SvmVcpuError> for VcpuError {
    fn from(value: SvmVcpuError) -> Self {
        match value {
            SvmVcpuError::OutOfMemory => VcpuError::OutOfMemory,
            SvmVcpuError::InterruptNotDeliverable => VcpuError::InterruptNotDeliverable,
            SvmVcpuError::InvalidXcr0 => VcpuError::InvalidXcr0,
            SvmVcpuError::InvalidVirtualCr8 => VcpuError::InvalidVirtualCr8,
            SvmVcpuError::UnboundedRun => VcpuError::UnboundedRun,
            other => VcpuError::Svm(other),
        }
    }
}

/// Next ASID to hand out; wraps within the CPU's range.
static NEXT_ASID: AtomicU32 = AtomicU32::new(0);

/// ASIDs currently owned by a live vCPU (`1..=max_guest_asid`).
///
/// Handing the same ASID to two live vCPUs is what TLB tagging cannot
/// tolerate: two address spaces would share translations, including across
/// SMT siblings that share a TLB. The set is only touched at vCPU creation and
/// destruction.
static ASIDS_IN_USE: SpinLock<Option<BTreeSet<u32>>> = SpinLock::new(None);

/// Allocates a guest ASID in `1..=max_guest_asid`, unique among live vCPUs
/// while the ASID space allows it.
fn allocate_asid() -> u32 {
    let max = svm::detect().max_guest_asid().max(1);
    let mut guard = ASIDS_IN_USE.lock();
    let used = guard.get_or_insert_with(BTreeSet::new);
    for _ in 0..max {
        let candidate = 1 + NEXT_ASID.fetch_add(1, Ordering::Relaxed) % max;
        if used.insert(candidate) {
            return candidate;
        }
    }
    // Every ASID is in use (a very small ASID space): share one. The entry
    // path still flushes whenever the VMCB that ran last on a CPU changes.
    1 + NEXT_ASID.fetch_add(1, Ordering::Relaxed) % max
}

/// Releases the ASID of a destroyed vCPU.
pub fn release_asid(asid: u32) {
    if let Some(used) = ASIDS_IN_USE.lock().as_mut() {
        used.remove(&asid);
    }
}

impl HwVcpu {
    /// Creates the hardware context of a vCPU for the active backend.
    ///
    /// `pointer` is the value given by `WorldMemory::second_level_pointer`:
    /// an `EPTP` on Intel, the `nCR3` on AMD.
    pub fn new(caps: &HwCaps, pointer: u64) -> Result<Self, VcpuError> {
        match crate::s9vm::backend() {
            Backend::Svm => {
                let asid = allocate_asid();
                let vcpu = match SvmVcpu::new(pointer, asid) {
                    Ok(vcpu) => vcpu,
                    Err(error) => {
                        // The ASID was reserved for a vCPU that never existed.
                        release_asid(asid);
                        return Err(error.into());
                    }
                };
                Ok(Self::Svm(SvmBackendVcpu {
                    vcpu,
                    slice_start: 0,
                    apic_id: 0,
                }))
            }
            _ => Ok(Self::Vmx(Vcpu::new(caps, pointer)?)),
        }
    }

    /// True once the guest has been entered at least once.
    pub fn entered(&self) -> bool {
        match self {
            Self::Vmx(v) => v.entered(),
            Self::Svm(s) => s.vcpu.entered(),
        }
    }

    /// Makes the hardware context current on this CPU.
    ///
    /// # Safety
    /// VT-x: active on this CPU, vCPU not running.
    pub unsafe fn load(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.load() },
            // A VMCB is plain memory: there is nothing to make current.
            Self::Svm(_) => Ok(()),
        }
    }

    /// Releases the hardware context (VMCS `VMCLEAR`).
    ///
    /// # Safety
    /// VT-x: active on this CPU, vCPU not running.
    pub unsafe fn clear(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.clear() },
            Self::Svm(_) => Ok(()),
        }
    }

    /// Writes the host-state fields.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded.
    pub unsafe fn configure_host(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.configure_host() },
            // `vmrun`/`vmsave` handle the host state themselves.
            Self::Svm(_) => Ok(()),
        }
    }

    /// Imports the architectural state the guest produced since the last RUN.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn refresh_system_state(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.refresh_system_state() },
            // The state is mirrored out of the VMCB at every exit already.
            Self::Svm(_) => Ok(()),
        }
    }

    /// Writes the guest state and the execution controls.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded.
    pub unsafe fn configure(&mut self, caps: &HwCaps, guest: &GuestState) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.configure(caps, guest) },
            Self::Svm(s) => {
                s.vcpu.configure(guest);
                s.slice_start = core::arch::x86_64::_rdtsc();
                Ok(())
            }
        }
    }

    /// Queues an NMI for the next entry.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn inject_nmi(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.inject_nmi() },
            Self::Svm(s) => s.vcpu.inject_nmi().map_err(VcpuError::from),
        }
    }

    /// Queues an external interrupt for the next entry.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn inject_interrupt(&mut self, vector: u8) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.inject_interrupt(vector) },
            Self::Svm(s) => s.vcpu.inject_interrupt(vector).map_err(VcpuError::from),
        }
    }

    /// Arms or disarms interrupt-window exiting. Returns whether the control
    /// is armed as requested.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn set_interrupt_window_exiting(
        &mut self,
        caps: &HwCaps,
        enabled: bool,
    ) -> Result<bool, VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.set_interrupt_window_exiting(caps, enabled) },
            Self::Svm(s) => {
                s.vcpu.set_interrupt_window_exiting(enabled);
                Ok(enabled)
            }
        }
    }

    /// Re-arms external-interrupt exiting.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn set_external_interrupt_exiting(
        &mut self,
        caps: &HwCaps,
        enabled: bool,
    ) -> Result<bool, VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.set_external_interrupt_exiting(caps, enabled) },
            // The `INTR` intercept is part of the base controls and cannot be
            // turned off: a host IRQ must never reach the guest IDT.
            Self::Svm(_) => Ok(true),
        }
    }

    /// Interruptibility state (bit 0: STI / MOV-SS blocking).
    ///
    /// # Safety
    /// VT-x: the control block must be loaded.
    pub unsafe fn interruptibility(&self) -> Result<u32, VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.interruptibility() },
            Self::Svm(s) => Ok(s.vcpu.interruptibility()),
        }
    }

    /// Enters the guest and returns on the next exit, in the VT-x shape.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded. AMD-V: nothing beyond the
    /// activation, which is done on demand on the current CPU.
    pub unsafe fn run(&mut self) -> Result<ExitInfo, VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.run() },
            Self::Svm(s) => {
                // SAFETY: the VMCB, NPT and permission maps belong to this vCPU.
                let raw = unsafe { s.vcpu.run() }?;
                let rip = s.vcpu.guest().rip;
                let mut translated =
                    svm_exit::translate(raw.code, raw.info1, raw.info2, rip, raw.next_rip);
                // VT-x bounds a guest's slice with the preemption timer; AMD-V
                // has none. A host interrupt exit is the only point where the
                // kernel regains control from a guest that never exits by
                // itself, so it doubles as the slice boundary.
                if raw.code == exit_code::INTR && slice_expired(s.slice_start) {
                    translated.reason = ExitReason {
                        reason: exit::PREEMPTION_TIMER,
                        entry_failed: false,
                    };
                    s.slice_start = core::arch::x86_64::_rdtsc();
                }
                let interrupt_info = if raw.code == exit_code::NMI {
                    exit::nmi_info()
                } else {
                    0
                };
                Ok(ExitInfo {
                    raw_reason: translated.reason.raw(),
                    reason: translated.reason,
                    qualification: translated.qualification,
                    guest_physical_address: translated.guest_physical_address,
                    interrupt_info,
                    vectoring_info: 0,
                    vectoring_error: 0,
                    instruction_length: translated.instruction_length,
                    instruction_info: 0,
                    entry_failed: translated.reason.entry_failed,
                })
            }
        }
    }

    /// Pushes the MSR shadows into the hardware state.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn sync_msr_state(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.sync_msr_state() },
            Self::Svm(s) => {
                s.vcpu.sync_msr_state();
                Ok(())
            }
        }
    }

    /// Emulates the guest `XSETBV` that caused the last exit.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn emulate_xsetbv(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.emulate_xsetbv() },
            Self::Svm(s) => s.vcpu.emulate_xsetbv().map_err(VcpuError::from),
        }
    }

    /// Handles a control-register exit on CR0/CR4 (VT-x only).
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn handle_cr_exit(
        &mut self,
        qualification: u64,
        instruction_length: u32,
    ) -> Result<bool, VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.handle_cr_exit(qualification, instruction_length) },
            Self::Svm(_) => Ok(false),
        }
    }

    pub fn pdpte_reload_pending(&self) -> bool {
        match self {
            Self::Vmx(v) => v.pdpte_reload_pending(),
            Self::Svm(_) => false,
        }
    }

    pub fn set_pdptes(&mut self, pdptes: [u64; 4]) {
        if let Self::Vmx(v) = self {
            v.set_pdptes(pdptes);
        }
    }

    /// Writes cached PDPTEs into the loaded control block.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn write_pdptes(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.write_pdptes() },
            Self::Svm(_) => Ok(()),
        }
    }

    /// Queues `#UD` for the next entry without changing guest RIP.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn inject_invalid_opcode(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.inject_invalid_opcode() },
            Self::Svm(s) => s.vcpu.inject_exception(6, None).map_err(VcpuError::from),
        }
    }

    /// Snapshot of every MSR shadow.
    pub fn msr_state(&self) -> MsrStateSnapshot {
        match self {
            Self::Vmx(v) => v.msr_state(),
            Self::Svm(s) => s.vcpu.msr_state(),
        }
    }

    /// Snapshot of the guest FPU/XSAVE state.
    pub fn fpu_state(&self) -> FpuStateSnapshot {
        match self {
            Self::Vmx(v) => v.fpu_state(),
            Self::Svm(s) => s.vcpu.fpu_state(),
        }
    }

    /// Restores the MSR shadows and guest FPU state before guest entry.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn restore_cpu_state(
        &mut self,
        msr: &MsrStateSnapshot,
        fpu: &FpuStateSnapshot,
    ) -> Result<(), VcpuError> {
        match self {
            Self::Vmx(v) => {
                v.restore_cpu_state(msr, fpu)?;
                // SAFETY: caller contract.
                unsafe { v.sync_msr_state() }
            }
            Self::Svm(s) => s.vcpu.restore_cpu_state(msr, fpu),
        }
    }

    /// Queues `#GP(0)` for the next entry without changing guest RIP.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded and the guest inactive.
    pub unsafe fn inject_general_protection(&mut self) -> Result<(), VcpuError> {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.inject_general_protection() },
            Self::Svm(s) => s
                .vcpu
                .inject_exception(13, Some(0))
                .map_err(VcpuError::from),
        }
    }

    /// Guest XCR0 shadow.
    pub fn guest_xcr0(&self) -> u64 {
        match self {
            Self::Vmx(v) => v.guest_xcr0(),
            Self::Svm(s) => s.vcpu.guest_xcr0(),
        }
    }

    /// Virtual CR8 (Local APIC TPR), never the physical host CR8.
    pub fn virtual_cr8(&self) -> u64 {
        match self {
            Self::Vmx(v) => v.virtual_cr8(),
            Self::Svm(s) => s.vcpu.virtual_cr8(),
        }
    }

    /// Sets virtual CR8 without modifying physical CR8.
    pub fn set_virtual_cr8(&mut self, value: u64) -> Result<(), VcpuError> {
        match self {
            Self::Vmx(v) => v.set_virtual_cr8(value),
            Self::Svm(s) => s.vcpu.set_virtual_cr8(value).map_err(VcpuError::from),
        }
    }

    /// Sets the guest TSC offset applied by hardware on the next configuration.
pub fn set_tsc_offset(&mut self, offset: u64) {
    match self {
        Self::Vmx(v) => v.set_tsc_offset(offset),
        Self::Svm(s) => s.vcpu.set_tsc_offset(offset),
    }
}

pub fn tsc_offset(&self) -> u64 {
    match self {
        Self::Vmx(v) => v.tsc_offset(),
        Self::Svm(s) => s.vcpu.tsc_offset(),
    }
}

/// Enables or disables hardware APICv on the next VT-x configuration.
    pub fn set_apicv_hw(&mut self, enabled: bool, apic_id: u8) {
        match self {
            Self::Vmx(v) => v.set_apicv_hw(enabled, apic_id),
            // AMD-V APIC virtualization (AVIC) is not wired yet.
            Self::Svm(s) => s.apic_id = apic_id,
        }
    }

    /// True while an event is armed for the next guest entry.
    pub fn event_pending(&self) -> bool {
        match self {
            Self::Vmx(v) => v.event_pending(),
            Self::Svm(s) => s.vcpu.event_pending(),
        }
    }

    /// True after a fatal VMCS error; reuse and migration are forbidden.
    pub fn is_poisoned(&self) -> bool {
        match self {
            Self::Vmx(v) => v.is_poisoned(),
            Self::Svm(_) => false,
        }
    }

    /// Dump of the hardware state, for failure logs.
    ///
    /// # Safety
    /// VT-x: the control block must be loaded.
    pub unsafe fn guest_diagnostics(&self) -> String {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.guest_diagnostics() },
            Self::Svm(s) => s.vcpu.diagnostics(),
        }
    }

    /// The VT-x vCPU, if that is the active backend (DOS boot and the VT-x
    /// self-tests need VT-x specifics).
    pub fn as_vmx(&self) -> Option<&Vcpu> {
        match self {
            Self::Vmx(v) => Some(v),
            Self::Svm(_) => None,
        }
    }

    /// Invalidates the guest TLB after a second-level mapping change.
    pub fn flush_second_level(&mut self) {
        match self {
            Self::Vmx(v) => v.flush_second_level(),
            Self::Svm(s) => s.vcpu.request_tlb_flush(),
        }
    }

    /// True when the backend tags guest translations with a per-vCPU tag,
    /// allowing invalidation to be deferred to mapping changes.
    pub fn tags_translations(&self) -> bool {
        match self {
            Self::Vmx(v) => v.vpid_enabled(),
            Self::Svm(_) => true,
        }
    }

    /// True when the next entry on `cpu` at world mapping `epoch` needs a
    /// second-level invalidation (SVM tracks its own ASID generation).
    pub fn needs_second_level_flush(&mut self, cpu: usize, epoch: u64) -> bool {
        match self {
            Self::Vmx(v) => v.needs_second_level_flush(cpu, epoch),
            Self::Svm(_) => false,
        }
    }
}

/// True when the emulated slice (`1 / SLICE_DIVISOR` s of TSC) has elapsed.
fn slice_expired(start: u64) -> bool {
    let hz = crate::s9vm::tsc::get()
        .map(|frequency| frequency.hz())
        .unwrap_or(FALLBACK_TSC_HZ);
    crate::arch::x86_64::rdtsc().wrapping_sub(start) >= hz / SLICE_DIVISOR
}

impl VcpuOps for HwVcpu {
    fn second_level_pointer(&self) -> u64 {
        match self {
            Self::Vmx(v) => v.second_level_pointer(),
            Self::Svm(s) => s.vcpu.nested_cr3(),
        }
    }
    fn guest(&self) -> &GuestState {
        match self {
            Self::Vmx(v) => v.guest(),
            Self::Svm(s) => s.vcpu.guest(),
        }
    }
    fn paging_enabled(&self) -> bool {
        match self {
            Self::Vmx(v) => v.paging_enabled(),
            Self::Svm(s) => s.vcpu.paging_enabled(),
        }
    }
    fn guest_gpr(&self, register: u8) -> u64 {
        match self {
            Self::Vmx(v) => v.guest_gpr(register),
            Self::Svm(s) => s.vcpu.guest_gpr(register),
        }
    }
    unsafe fn set_guest_gpr(&mut self, register: u8, value: u64) {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.set_guest_gpr(register, value) },
            Self::Svm(s) => s.vcpu.set_guest_gpr(register, value),
        }
    }
    unsafe fn set_guest_rip(&mut self, rip: u64) {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { v.set_guest_rip(rip) },
            Self::Svm(s) => s.vcpu.set_guest_rip(rip),
        }
    }
    fn msr_mut(&mut self) -> &mut MsrModel {
        match self {
            Self::Vmx(v) => v.msr_mut(),
            Self::Svm(s) => s.vcpu.msr_mut(),
        }
    }
    fn guest_apic_id(&self) -> u8 {
        match self {
            Self::Vmx(v) => v.guest_apic_id(),
            Self::Svm(s) => s.apic_id,
        }
    }
    fn tsc_offset(&self) -> u64 {
        match self {
            Self::Vmx(v) => v.tsc_offset(),
            Self::Svm(s) => s.vcpu.tsc_offset(),
        }
    }
    unsafe fn inject_general_protection(&mut self) -> bool {
        match self {
            // SAFETY: caller contract.
            Self::Vmx(v) => unsafe { Vcpu::inject_general_protection(v).is_ok() },
            Self::Svm(s) => s.vcpu.inject_exception(13, Some(0)).is_ok(),
        }
    }
}
