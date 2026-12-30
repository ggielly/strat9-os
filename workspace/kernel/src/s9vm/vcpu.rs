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
 * along with strat9-os. If not, see <https://www.gnu.org/licenses/>.workspace/kernel/src/s9vm/dosboot.rs
 *
 * Website: https://www.strat9-os.org
 * Repository: https://github.com/strat9-os/strat9-os
 *
 * Copyright (C) 2023-26 Guillaume Gielly
 */

//! s9vm : vCPU: state, control block configuration, entry/exit.
//!
//! A `Vcpu` is the guest execution unit. It owns:
//! - a hardware control block ([`ControlBlock`]);
//! - a dedicated host stack (used by the trampoline to return from the guest);
//! - the guest state ([`GuestState`]) and the [`EnterFrame`] exchange area.
//!
//! Configuration is deliberately explicit (`configure_host`,
//! `configure_guest`, `configure_controls`) rather than spread across the
//! constructor: each step is checkable and hardware errors (`VMfail`) can be
//! attributed to a step.
//!
//! No policy is decided here: the module does not know what a guest OS, a
//! device or a complete virtual machine is.

use core::sync::atomic::{AtomicU32, Ordering};

use crate::{
    memory::frame::{FrameAllocOptions, FramePurpose, PhysFrame},
    s9vm::{
        apicv, apicv_vmx,
        caps::HwCaps,
        control::{field, ControlBlock, ControlError, RunPolicy, SecondLevelFlush},
        exit::{ExitClass, ExitReason},
        fpu::FpuSwitch,
        guest::GuestState,
        launch::{s9vm_enter_guest, s9vm_guest_exit, EnterFrame},
        mmu::{self, Perms, SecondLevel, TableMemory},
        msr::{
            self, MsrModel, MsrStateSnapshot, MsrSwitchEntry, ENTRY_MSR_LOAD_OFFSET,
            EXIT_MSR_LOAD_OFFSET, EXIT_MSR_STORE_OFFSET, SWITCHED_MSRS, SWITCHED_MSR_COUNT,
        },
        snapshot::FpuStateSnapshot,
    },
};

/// Control bits useful for configuration (SDM).
pub mod bits {
    /// Exit control: the host runs in 64-bit mode (IA-32e).
    pub const EXIT_HOST_ADDR_SPACE_SIZE: u32 = 1 << 9;
    /// Exit control: reload the host IA32_EFER (required in 64-bit mode).
    pub const EXIT_LOAD_IA32_EFER: u32 = 1 << 21;
    /// Entry control: the guest runs in 64-bit mode (IA-32e).
    pub const ENTRY_IA32E_MODE: u32 = 1 << 9;
    /// Entry control: reload the guest IA32_PAT.
    pub const ENTRY_LOAD_IA32_PAT: u32 = 1 << 14;
    /// Entry control: reload the guest IA32_EFER (required in 64-bit mode).
    pub const ENTRY_LOAD_IA32_EFER: u32 = 1 << 15;
    /// Exit control: save the guest IA32_PAT.
    pub const EXIT_SAVE_IA32_PAT: u32 = 1 << 18;
    /// Exit control: reload the host IA32_PAT.
    pub const EXIT_LOAD_IA32_PAT: u32 = 1 << 19;
    /// Primary control: exit on `hlt`.
    pub const PRIMARY_HLT_EXITING: u32 = 1 << 7;
    /// Primary control: unconditional exit on every I/O instruction (`in`/`out`).
    /// Without it (and without I/O bitmaps) the guest performs port I/O
    /// natively, so the host never observes it.
    pub const PRIMARY_UNCONDITIONAL_IO_EXITING: u32 = 1 << 24;
    /// Secondary control: enable EPT.
    pub const SECONDARY_ENABLE_EPT: u32 = 1 << 1;
    /// Secondary control: enable VPID.
    pub const SECONDARY_ENABLE_VPID: u32 = 1 << 5;
    /// Secondary control: unrestricted guest.
    pub const SECONDARY_UNRESTRICTED_GUEST: u32 = 1 << 7;
    /// Secondary control: exit on a `PAUSE` loop (pause-loop exiting).
    pub const SECONDARY_PAUSE_LOOP_EXITING: u32 = 1 << 10;
    /// Pin control: preemption timer (bounds guest time).
    pub const PIN_PREEMPTION_TIMER: u32 = 1 << 6;
    /// Pin control: exit on external interrupt.
    pub const PIN_EXTERNAL_INTERRUPT_EXITING: u32 = 1 << 0;
    /// Pin control: exit on NMI.
    pub const PIN_NMI_EXITING: u32 = 1 << 3;
    /// Primary control: exit on `MOV` to CR8.
    pub const PRIMARY_CR8_LOAD_EXITING: u32 = 1 << 19;
    /// Primary control: exit on `MOV` from CR8.
    pub const PRIMARY_CR8_STORE_EXITING: u32 = 1 << 20;
    /// Secondary control: allow `RDTSCP`/`RDPID` in VMX non-root operation.
    pub const SECONDARY_ENABLE_RDTSCP: u32 = 1 << 3;
    /// Primary control: exit when the guest opens an interrupt window.
    pub const PRIMARY_INTERRUPT_WINDOW_EXITING: u32 = 1 << 2;
}

/// vCPU lifecycle errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VcpuError {
    /// Frame allocation failed.
    OutOfMemory,
    /// Operation on the control block.
    Control(ControlError),
    /// Entry failure (`VMfail`): code read from the instruction field.
    VmFail(u32),
    /// The guest is already launched and resumption is not permitted.
    AlreadyLaunched,
    /// The guest state fails the architectural pre-entry checks.
    InvalidGuestState(crate::s9vm::guest::GuestError),
    /// An interrupt is not deliverable through VM entry: `RFLAGS.IF` is clear,
    /// or the guest is inside an interrupt shadow (STI / MOV SS).
    InterruptNotDeliverable,
    /// The EPT could not be built.
    Translation(mmu::MmuError),
    /// Unreadable exit state.
    BadExit,
    /// AMD-V backend error.
    Svm(crate::s9vm::svm_vcpu::SvmVcpuError),
    /// The guest executed an invalid `XSETBV`.
    InvalidXcr0,
    /// The virtual CR8 value is outside its architectural four-bit width.
    InvalidVirtualCr8,
    /// A required VMX execution control is unavailable.
    MissingRequiredControl(&'static str),
    /// RUN has no hardware path that bounds guest execution.
    UnboundedRun,
    /// A snapshot MSR/FPU state is invalid or does not fit this host.
    InvalidCpuState,
}

impl From<ControlError> for VcpuError {
    fn from(value: ControlError) -> Self {
        match value {
            ControlError::UnboundedRun => Self::UnboundedRun,
            other => Self::Control(other),
        }
    }
}

impl From<mmu::MmuError> for VcpuError {
    fn from(value: mmu::MmuError) -> Self {
        Self::Translation(value)
    }
}

/// Information about a guest exit, copied out of the control block.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExitInfo {
    /// Raw reason (bit 31 = entry failure).
    pub raw_reason: u32,
    /// Decoded reason.
    pub reason: ExitReason,
    /// Exit qualification.
    pub qualification: u64,
    /// Guest physical address at the time of the exit.
    pub guest_physical_address: u64,
    /// Interrupt information.
    pub interrupt_info: u32,
    /// Vectoring information (event to be reinjected).
    pub vectoring_info: u32,
    /// Vectoring error code.
    pub vectoring_error: u32,
    /// Length of the faulting instruction.
    pub instruction_length: u32,
    /// Instruction information.
    pub instruction_info: u32,
    /// True if the exit is an entry failure.
    pub entry_failed: bool,
}

impl ExitInfo {
    /// Functional class of the exit.
    pub fn class(&self) -> ExitClass {
        self.reason.class()
    }

    /// True if there is an event to reinject.
    pub fn has_vectoring_event(&self) -> bool {
        self.vectoring_info & (1 << 31) != 0
    }
}

/// Host stack dedicated to the trampoline.
struct HostStack {
    frame: PhysFrame,
    top: u64,
}

impl HostStack {
    fn allocate() -> Result<Self, VcpuError> {
        // 16 KiB, order 2.
        let frame = crate::sync::with_irqs_disabled(|token| crate::memory::buddy::alloc(token, 2))
            .map_err(|_| VcpuError::OutOfMemory)?;
        let base = crate::memory::phys_to_virt(frame.start_address.as_u64());
        let top = (base + 16 * 1024) & !0xF;
        Ok(Self { frame, top })
    }

    fn top(&self) -> u64 {
        self.top
    }

    fn phys(&self) -> u64 {
        self.frame.start_address.as_u64()
    }
}

/// Table provider that accesses physical memory through the HHDM and keeps
/// track of the allocated tables so they can be freed.
pub struct HhdmTables {
    allocated: alloc::vec::Vec<u64>,
}

impl HhdmTables {
    /// Creates an empty provider.
    pub fn new() -> Self {
        Self {
            allocated: alloc::vec::Vec::new(),
        }
    }

    /// Frees all allocated tables (entries are no longer read after this
    /// call).
    pub fn free_all(&mut self) {
        if self.allocated.is_empty() {
            return;
        }
        crate::sync::with_irqs_disabled(|token| {
            for table in self.allocated.drain(..) {
                let frame = crate::memory::frame::PhysFrame::containing_address(
                    crate::arch::xshim::PhysAddr::new(table),
                );
                crate::memory::free_frame(token, frame);
            }
        });
    }
}

impl Default for HhdmTables {
    fn default() -> Self {
        Self::new()
    }
}

impl TableMemory for HhdmTables {
    fn alloc_table(&mut self) -> Option<u64> {
        let result = crate::sync::with_irqs_disabled(|token| {
            FrameAllocOptions::new()
                .purpose(FramePurpose::PageTable)
                .allocate(token)
                .ok()
                .map(|frame| frame.start_address.as_u64())
        });
        if let Some(table) = result {
            self.allocated.push(table);
        }
        result
    }

    fn free_table(&mut self, table: u64) {
        // Freeing is centralized in `free_all`: the free order of the tables
        // does not matter to the allocator, but avoiding double frees is
        // simpler this way. The entry is removed from the list so it is not
        // freed twice.
        if let Some(index) = self.allocated.iter().position(|entry| *entry == table) {
            self.allocated.swap_remove(index);
        }
    }

    fn read_entry(&self, table: u64, index: usize) -> u64 {
        let base = crate::memory::phys_to_virt(table) as *const u64;
        // SAFETY: `table` comes from `alloc_table` (zeroed frame, 4 KiB) and
        // `index < 512`: read within the frame bounds.
        unsafe { core::ptr::read_volatile(base.add(index)) }
    }

    fn write_entry(&mut self, table: u64, index: usize, value: u64) {
        let base = crate::memory::phys_to_virt(table) as *mut u64;
        // SAFETY: same invariant as `read_entry`; the frame is exclusive.
        unsafe { core::ptr::write_volatile(base.add(index), value) }
    }
}

/// Pre-allocated resources for second-level translation.
pub struct SecondLevelMemory {
    pub tables: HhdmTables,
    pub root: SecondLevel,
}

impl SecondLevelMemory {
    /// Creates an empty translation in the format of the active backend:
    /// Intel EPT, or AMD nested page tables.
    pub fn new() -> Result<Self, VcpuError> {
        if crate::s9vm::backend() == crate::s9vm::Backend::Svm {
            return Self::new_npt();
        }
        let mut tables = HhdmTables::new();
        let root = SecondLevel::new(&mut tables)?;
        Ok(Self { tables, root })
    }

    /// Creates an empty AMD nested page table (NPT) translation.
    pub fn new_npt() -> Result<Self, VcpuError> {
        let mut tables = HhdmTables::new();
        let root = SecondLevel::new_npt(&mut tables)?;
        Ok(Self { tables, root })
    }

    /// Frees all translation tables.
    pub fn destroy(mut self) {
        self.tables.free_all();
    }

    /// Translates a guest physical address, if it is mapped.
    pub fn translate(&self, gpa: u64) -> Option<u64> {
        self.root.translate(&self.tables, gpa)
    }

    /// Removes a 4 KiB mapping.
    pub fn unmap_4k(&mut self, gpa: u64) -> bool {
        self.root.unmap_4k(&mut self.tables, gpa)
    }

    /// Maps a 4 KiB page.
    pub fn map_4k(&mut self, gpa: u64, hpa: u64, perms: Perms) -> Result<(), VcpuError> {
        self.root
            .map_4k(&mut self.tables, gpa, hpa, mmu::PAGE_SIZE, perms)
            .map_err(VcpuError::Translation)
    }

    /// Maps a 2 MiB region.
    pub fn map_2m(&mut self, gpa: u64, hpa: u64, perms: Perms) -> Result<(), VcpuError> {
        self.root
            .map_2m(&mut self.tables, gpa, hpa, mmu::entry::LARGE_2MB, perms)
            .map_err(VcpuError::Translation)
    }

    /// Value of `nCR3` for an AMD VMCB (the root's physical address).
    pub fn nested_cr3(&self) -> u64 {
        self.root.root_phys()
    }

    /// Value of the translation pointer, ready for the control block.
    pub fn pointer(&self, caps: &HwCaps) -> u64 {
        if self.root.format() == mmu::Format::Npt {
            // AMD: the `nCR3` is the plain root address.
            return self.root.root_phys();
        }
        // The EPTP memory type must be supported for EPT walks: write-back
        // when the processor advertises it, uncacheable otherwise.
        let memory_type = if caps.ept_wb { 6 } else { 0 };
        mmu::encode_second_level_pointer(self.root.root_phys(), memory_type, true, caps.ept_ad)
    }
}

/// Layout of the 4 KiB MSR bitmap.
///
/// Four 1 KiB bitmaps: read and write maps for MSRs `0x0000..0x1FFF`, then the
/// same for `0xC000_0000..0xC000_1FFF`. A set bit means "exit".
pub mod msr_bitmap {
    /// Read map, low MSR range.
    pub const READ_LOW: usize = 0x000;
    /// Write map, low MSR range.
    pub const WRITE_LOW: usize = 0x400;
    /// Read map, high MSR range.
    pub const READ_HIGH: usize = 0x800;
    /// Write map, high MSR range.
    pub const WRITE_HIGH: usize = 0xC00;
    /// Size of the bitmap in bytes.
    pub const BYTES: usize = 4096;
    /// First intercepted MSR (x2APIC window).
    pub const X2APIC_FIRST: u32 = 0x800;
    /// Last intercepted MSR (x2APIC window).
    pub const X2APIC_LAST: u32 = 0x8FF;
    /// `IA32_TSC_DEADLINE`: the local APIC TSC-deadline timer register.
    ///
    /// It lives outside the x2APIC MSR window, so it must be intercepted
    /// explicitly: otherwise the hardware consumes the write and the emulated
    /// local APIC never sees the deadline.
    pub const TSC_DEADLINE: u32 = 0x6E0;
}

/// Marks one MSR as intercepted (read and/or write) in the bitmap.
fn set_msr_intercept(base: *mut u8, msr: u32, intercept_read: bool, intercept_write: bool) {
    // The bitmap covers 0x0000..0x1FFF and 0xC000_0000..0xC000_1FFF.
    let (offset, read_base, write_base) = if (msr as usize) < 0x2000 {
        (msr as usize, msr_bitmap::READ_LOW, msr_bitmap::WRITE_LOW)
    } else if (0xC000_0000..0xC000_2000).contains(&msr) {
        (
            (msr - 0xC000_0000) as usize,
            msr_bitmap::READ_HIGH,
            msr_bitmap::WRITE_HIGH,
        )
    } else {
        return;
    };
    let byte = offset / 8;
    let bit = 1u8 << (offset % 8);
    // SAFETY: `base` points to the 4 KiB bitmap owned by this vCPU and both
    // offsets stay inside it (`offset < 0x2000`).
    unsafe {
        if intercept_read {
            *base.add(read_base + byte) |= bit;
        }
        if intercept_write {
            *base.add(write_base + byte) |= bit;
        }
    }
}

/// Allocates the MSR bitmap of a vCPU.
///
/// Every MSR in both bitmap windows is intercepted on reads and writes: an
/// unmodelled access exits to the kernel and is injected as `#GP(0)` instead
/// of reading host state.
///
/// The frame is deliberately leaked with the other vCPU resources (control
/// block, host stack): a vCPU currently lives as long as its world.
fn alloc_msr_bitmap() -> Option<PhysFrame> {
    let frame = crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
            .ok()
    })?;
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is exclusively owned by this vCPU and HHDM-mapped.
    unsafe {
        core::ptr::write_bytes(base, 0, msr_bitmap::BYTES);
        for msr in msr::msr_intercept_list() {
            set_msr_intercept(base, *msr, true, true);
        }
        for msr in msr_bitmap::X2APIC_FIRST..=msr_bitmap::X2APIC_LAST {
            set_msr_intercept(base, msr, true, true);
        }
        // The TSC-deadline timer register is outside the x2APIC window.
        set_msr_intercept(base, msr_bitmap::TSC_DEADLINE, true, true);
        // Default-deny in both windows: unmodelled reads and writes must exit.
        core::ptr::write_bytes(base.add(msr_bitmap::READ_LOW), 0xFF, 1024);
        core::ptr::write_bytes(base.add(msr_bitmap::READ_HIGH), 0xFF, 1024);
        core::ptr::write_bytes(base.add(msr_bitmap::WRITE_LOW), 0xFF, 1024);
        core::ptr::write_bytes(base.add(msr_bitmap::WRITE_HIGH), 0xFF, 1024);
    }
    Some(frame)
}

/// Allocates one zeroed 4 KiB frame for APICv state.
fn alloc_apicv_frame() -> Option<PhysFrame> {
    let frame = crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
            .ok()
    })?;
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is exclusively owned by this vCPU and HHDM-mapped.
    unsafe {
        core::ptr::write_bytes(base, 0, 4096);
    }
    Some(frame)
}

fn write_le32(base: *mut u8, offset: usize, value: u32) {
    // SAFETY: caller guarantees `base + offset .. +4` is mapped writable.
    unsafe {
        core::ptr::write_volatile(base.add(offset).cast::<u32>(), value);
    }
}

/// Number of preemption-timer counts per guest time slice.
///
/// The count rate is encoded in `IA32_VMX_MISC` bits 4:0 (the timer counts at
/// the TSC rate divided by a power of two), so this value translates to a
/// different wall-clock delay per CPU (roughly 0.1–0.5 s). It is deliberately
/// conservative: a guest gets a long enough slice to make progress, and still
/// cannot run unbounded. The policy layer will tune it per world.
pub const DEFAULT_PREEMPTION_TIMER_TICKS: u32 = 0x00FF_FFFF;

/// Debug-register state switched around every guest entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DebugState {
    pub dr: [u64; 8],
    pub cr2: u64,
}

/// Primary processor-based controls of a vCPU.
///
/// `PROC_ACTIVATE_SECONDARY` is **not** optional: without it EPT is disabled
/// and the guest addresses host-physical memory, which triple-faults it at the
/// first instruction. Every rewrite of the primary controls must go through
/// this helper so the invariant cannot be lost.
fn primary_controls(caps: &HwCaps, window_exiting: bool) -> u32 {
    let mut primary = crate::s9vm::caps::control_bits::PROC_ACTIVATE_SECONDARY
        | crate::s9vm::caps::control_bits::PROC_USE_MSR_BITMAPS
        | bits::PRIMARY_HLT_EXITING
        | bits::PRIMARY_UNCONDITIONAL_IO_EXITING
        | bits::PRIMARY_CR8_LOAD_EXITING
        | bits::PRIMARY_CR8_STORE_EXITING;
    if window_exiting {
        primary |= bits::PRIMARY_INTERRUPT_WINDOW_EXITING;
    }
    caps.primary_proc_allowed.apply(primary)
}

/// Next virtual-processor identifier handed out when VPID is available.
///
/// Identifiers are never reused within a boot (the 16-bit space is walked
/// monotonically): a stale TLB entry tagged with a reused VPID could otherwise
/// survive a world teardown.
static NEXT_VPID: AtomicU32 = AtomicU32::new(0);

/// Allocates a non-zero VPID in `1..=0xFFFF`.
fn allocate_vpid() -> u16 {
    let next = NEXT_VPID.fetch_add(1, Ordering::Relaxed);
    ((next % 0xFFFF) + 1) as u16
}

/// A vCPU: resources, guest state and control block.
pub struct Vcpu {
    control: ControlBlock,
    /// Physical frame backing `control` (freed on drop).
    control_frame: PhysFrame,
    host_stack: HostStack,
    frame: EnterFrame,
    guest: GuestState,
    /// `VMLAUNCH` (false) vs `VMRESUME` (true); reset by every `VMCLEAR`.
    launched: bool,
    /// The guest completed at least one entry. Unlike `launched`, survives the
    /// `VMCLEAR` that ends every RUN: it tells the next RUN that the control
    /// block holds guest-produced state (GDTR/IDTR, segments) to import.
    entered: bool,
    second_level_pointer: u64,
    exit: Option<ExitInfo>,
    /// Preemption timer reload (counts) if the CPU supports it.
    preemption_timer: Option<u32>,
    /// MSR bitmap intercepting the modelled MSRs, the x2APIC window and all
    /// unmodelled writes, when supported.
    msr_bitmap: Option<PhysFrame>,
    /// Opt-in hardware APICv activation requested through the vCPU ABI.
    apicv_requested: bool,
    /// Guest local APIC id programmed in the virtual-APIC page/descriptor.
    apicv_apic_id: u8,
    /// Virtual-APIC page frame (4 KiB aligned), allocated on first activation.
    virtual_apic: Option<PhysFrame>,
    /// Posted-interrupt descriptor frame (64-byte aligned at offset 0).
    posted_descriptor: Option<PhysFrame>,
    /// Three 16-byte-aligned MSR lists used by every entry and exit.
    msr_switch: PhysFrame,
    /// Per-vCPU shadow of the modelled MSRs.
    msr: MsrModel,
    /// Host/guest FPU and SIMD state switched around every entry.
    fpu: FpuSwitch,
    /// Guest debug registers and CR2, saved/restored around every entry.
    debug: DebugState,
    /// Virtual CR8 (Local APIC TPR); never written to the physical CR8.
    virtual_cr8: u64,
    /// Cached VM-entry interruption-information field.
    entry_interrupt_info: u32,
    entry_exception_error: u32,
    run_policy: RunPolicy,
    /// Virtual-processor identifier (`0` when VPID is unavailable).
    vpid: u16,
    /// Guest TSC offset added by hardware (`VMCS.TSC_OFFSET`).
    tsc_offset: u64,
    /// PAE PDPTEs cached for the next entry after a CR0/CR4 write.
    pdptes: [u64; 4],
    /// The next entry must reload PDPTEs from the guest CR3.
    pdpte_reload: bool,
    /// Second-level invalidation state (mapping epoch and last entry CPU).
    second_level_flush: SecondLevelFlush,
    /// Guest MSR values currently programmed in the entry/store lists.
    msr_switch_guest: [u64; SWITCHED_MSR_COUNT],
    /// Host MSR values programmed in the exit-load list (for failure restore).
    msr_switch_host: [u64; SWITCHED_MSR_COUNT],
    /// True once the host MSR list has been written at least once.
    msr_switch_host_valid: bool,
}

const _: () = assert!(msr::MSR_SWITCH_BYTES <= 4096);

impl Vcpu {
    /// Creates the resources of a vCPU (control block and host stack).
    pub fn new(caps: &HwCaps, second_level_pointer: u64) -> Result<Self, VcpuError> {
        // The control block lives in one 4 KiB frame and `prepare_region`
        // zeroes exactly one page: a processor that requires a larger VMCS
        // region would make the hardware write past the frame.
        if usize::from(caps.control_block_size) > 4096 {
            return Err(VcpuError::MissingRequiredControl("VMCS region size"));
        }
        let revision = caps.control_block_revision;
        // First: a failure here leaks nothing.
        let fpu = FpuSwitch::new().map_err(|_| VcpuError::OutOfMemory)?;
        // Allocate the host stack first: a failure here must not leak the
        // control-block frame, which is owned by the vCPU from now on.
        let host_stack = HostStack::allocate()?;
        let frame = match crate::sync::with_irqs_disabled(|token| {
            FrameAllocOptions::new()
                .purpose(FramePurpose::KernelData)
                .allocate(token)
        }) {
            Ok(frame) => frame,
            Err(_) => {
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::buddy::free(token, host_stack.frame, 2);
                });
                return Err(VcpuError::OutOfMemory);
            }
        };
        let phys = frame.start_address.as_u64();
        // SAFETY: the frame is exclusive to this vCPU, 4 KiB, covered by the
        // HHDM, and `prepare_region` zeroes it before the control block is used.
        let control = unsafe { ControlBlock::new(phys, revision) };
        // SAFETY: the frame is exclusive, covered by the HHDM and is 4 KiB.
        unsafe {
            control.prepare_region(crate::memory::phys_to_virt(phys) as *mut u8);
        }
        let msr_switch = match crate::sync::with_irqs_disabled(|token| {
            FrameAllocOptions::new()
                .purpose(FramePurpose::KernelData)
                .allocate(token)
        }) {
            Ok(frame) => frame,
            Err(_) => {
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::free_frame(token, frame);
                    crate::memory::buddy::free(token, host_stack.frame, 2);
                });
                return Err(VcpuError::OutOfMemory);
            }
        };
        Ok(Self {
            control,
            control_frame: frame,
            host_stack,
            frame: EnterFrame::zeroed(),
            guest: GuestState::real_mode(0, 0),
            launched: false,
            entered: false,
            second_level_pointer,
            exit: None,
            preemption_timer: None,
            msr_bitmap: None,
            apicv_requested: false,
            apicv_apic_id: 0,
            virtual_apic: None,
            posted_descriptor: None,
            msr_switch,
            msr: MsrModel::new(),
            fpu,
            debug: DebugState::default(),
            virtual_cr8: 0,
            entry_interrupt_info: 0,
            entry_exception_error: 0,
            run_policy: RunPolicy::default(),
            vpid: if caps.vpid { allocate_vpid() } else { 0 },
            tsc_offset: 0,
            pdptes: [0; 4],
            pdpte_reload: false,
            second_level_flush: SecondLevelFlush::new(),
            // Sentinel so the first program_msr_switch() writes the lists even
            // when the initial guest MSR values are all zero.
            msr_switch_guest: [u64::MAX; SWITCHED_MSR_COUNT],
            msr_switch_host: [0; SWITCHED_MSR_COUNT],
            msr_switch_host_valid: false,
        })
    }

    /// Enables/disables the per-write diagnostic trace.
    pub fn set_write_trace(enabled: bool) {
        crate::s9vm::control::set_write_trace(enabled);
    }

    /// First field whose write left a non-zero instruction error.
    pub fn write_trace_failure() -> Option<(u32, u32)> {
        crate::s9vm::control::write_trace_failure()
    }

    /// VM-instruction error currently stored in the control block.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU.
    pub unsafe fn instruction_error(&self) -> u32 {
        unsafe { self.control.instruction_error() }
    }

    /// Physical address of the control block.
    pub fn control_phys(&self) -> u64 {
        self.control.phys()
    }

    /// Physical address of the host stack.
    pub fn host_stack_phys(&self) -> u64 {
        self.host_stack.phys()
    }

    /// True after a VMCS failure; this vCPU must not be reused or migrated.
    pub fn is_poisoned(&self) -> bool {
        self.control.is_poisoned()
    }

    /// Virtual-processor identifier (`0` when VPID is unavailable).
    pub fn vpid(&self) -> u16 {
        self.vpid
    }

    /// True when entries are tagged with a VPID.
    pub fn vpid_enabled(&self) -> bool {
        self.vpid != 0
    }

    /// Sets the guest TSC offset programmed into the VMCS on the next
    /// configuration.
    pub fn set_tsc_offset(&mut self, offset: u64) {
        self.tsc_offset = offset;
        self.msr.set_tsc_offset(offset);
    }

    /// True when the next entry must reload PAE PDPTEs from the guest CR3.
    pub fn pdpte_reload_pending(&self) -> bool {
        self.pdpte_reload
    }

    /// Stores the four PAE PDPTEs and clears the reload request.
    pub fn set_pdptes(&mut self, pdptes: [u64; 4]) {
        self.pdptes = pdptes;
        self.pdpte_reload = false;
    }

    /// Writes the cached PDPTEs into the loaded control block.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn write_pdptes(&mut self) -> Result<(), VcpuError> {
        let fields = [
            field::GUEST_PDPTE0,
            field::GUEST_PDPTE1,
            field::GUEST_PDPTE2,
            field::GUEST_PDPTE3,
        ];
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            for (field_id, value) in fields.into_iter().zip(self.pdptes) {
                self.control.write_u64(field_id, value)?;
            }
        }
        Ok(())
    }

    /// Handles a VT-x control-register exit for CR0/CR4 writes.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn handle_cr_exit(
        &mut self,
        qualification: u64,
        instruction_length: u32,
    ) -> Result<bool, VcpuError> {
        use crate::s9vm::guest::{CR0_NE, CR0_PG, CR4_PAE, CR4_VMXE};
        let reg = ((qualification >> 8) & 0xF) as u8;
        let access = ((qualification >> 4) & 0x3) as u8;
        let cr = (qualification & 0xF) as u8;
        if !matches!(cr, 0 | 4) {
            return Ok(false);
        }
        if access == 1 {
            let value = if cr == 4 { self.guest.cr4 } else { self.guest.cr0 };
            self.set_guest_gpr(reg, value);
            // SAFETY: loaded block, guest inactive.
            unsafe { self.advance_rip(u64::from(instruction_length))? };
            return Ok(true);
        }
        if access == 2 {
            let value = self.guest.cr0 & !(1 << 3);
            self.guest.cr0 = value;
            // SAFETY: loaded block.
            unsafe {
                self.control.write_natural(field::GUEST_CR0, value | CR0_NE)?;
                self.control.write_u32(field::CR0_READ_SHADOW, value as u32)?;
                self.advance_rip(u64::from(instruction_length))?;
            }
            return Ok(true);
        }
        if access == 3 {
            let value = (self.guest.cr0 & !0xF) | (self.guest_gpr(reg) & 0xF);
            // SAFETY: loaded block.
            unsafe { self.write_guest_cr0(value, instruction_length)? };
            return Ok(true);
        }
        if access != 0 {
            return Ok(false);
        }
        let value = self.guest_gpr(reg) & 0xFFFF_FFFF;
        if cr == 4 {
            if value & CR4_VMXE != 0 {
                // SAFETY: loaded block, guest inactive.
                unsafe { self.inject_general_protection()? };
                return Ok(true);
            }
            self.guest.cr4 = value;
            let hardware = value | CR4_VMXE;
            // SAFETY: loaded block.
            unsafe {
                self.control.write_natural(field::GUEST_CR4, hardware)?;
                self.control
                    .write_u32(field::CR4_READ_SHADOW, value as u32)?;
                self.advance_rip(u64::from(instruction_length))?;
            }
            if value & CR4_PAE != 0 && self.guest.cr0 & CR0_PG != 0 {
                self.pdpte_reload = true;
            }
            return Ok(true);
        }
        // SAFETY: loaded block.
        unsafe { self.write_guest_cr0(value, instruction_length)? };
        Ok(true)
    }

    unsafe fn write_guest_cr0(
        &mut self,
        value: u64,
        instruction_length: u32,
    ) -> Result<(), VcpuError> {
        use crate::s9vm::guest::{CR0_NE, CR0_PG, CR4_PAE, EFER_LMA, EFER_LME};
        let lme = self.guest.efer & EFER_LME != 0;
        let pg = value & CR0_PG != 0;
        let efer = if lme && pg {
            self.guest.efer | EFER_LMA
        } else {
            self.guest.efer & !EFER_LMA
        };
        self.guest.cr0 = value;
        self.guest.efer = efer;
        // SAFETY: loaded block.
        unsafe {
            self.control.write_natural(field::GUEST_CR0, value | CR0_NE)?;
            self.control.write_u32(field::CR0_READ_SHADOW, value as u32)?;
            self.control.write_u64(field::GUEST_EFER, efer)?;
            let mut entry = self.control.read_u32(field::ENTRY_CONTROLS)?;
            if lme && pg {
                entry |= bits::ENTRY_IA32E_MODE;
            } else {
                entry &= !bits::ENTRY_IA32E_MODE;
            }
            self.control.write_u32(field::ENTRY_CONTROLS, entry)?;
            self.advance_rip(u64::from(instruction_length))?;
        }
        if pg && self.guest.cr4 & CR4_PAE != 0 {
            self.pdpte_reload = true;
        }
        Ok(())
    }

    /// Requests one second-level invalidation before the next entry.
    pub fn flush_second_level(&mut self) {
        self.second_level_flush.request();
    }

    /// True when the next entry on `cpu` at world mapping `epoch` needs an
    /// INVEPT (pending request, CPU migration or changed epoch).
    pub fn needs_second_level_flush(&mut self, cpu: usize, epoch: u64) -> bool {
        self.second_level_flush.needs_flush(cpu, epoch)
    }

    /// Effective RUN bounding policy.
    pub const fn run_policy(&self) -> RunPolicy {
        self.run_policy
    }

    /// Loads the control block on the current CPU.
    ///
    /// # Safety
    /// The CPU must be in VT-x root mode and the block must not be loaded on
    /// another CPU.
    pub unsafe fn load(&mut self) -> Result<(), VcpuError> {
        // SAFETY: caller contract.
        unsafe { self.control.load()? };
        Ok(())
    }

    /// Snapshot of the guest fields of the control block, to diagnose an entry
    /// failure ("VM entry with invalid guest state").
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU.
    pub unsafe fn guest_diagnostics(&self) -> alloc::string::String {
        use alloc::format;
        let natural = |f: u32| unsafe { self.control.read_natural(f).unwrap_or(u64::MAX) };
        let u16_field = |f: u32| unsafe { self.control.read_u16(f).unwrap_or(u16::MAX) };
        let u32_field = |f: u32| unsafe { self.control.read_u32(f).unwrap_or(u32::MAX) };
        format!(
            "guest cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} pat={:#x} rsp={:#x} rip={:#x} \
                 rflags={:#x} dr7={:#x} act={:#x} intr={:#x} \
                 sel(cs={:#x} ss={:#x} ds={:#x} es={:#x} fs={:#x} gs={:#x} ldtr={:#x} tr={:#x}) \
                 ar(cs={:#x} ss={:#x} ds={:#x} es={:#x} fs={:#x} gs={:#x} ldtr={:#x} tr={:#x}) \
                 lim(cs={:#x} ss={:#x} ds={:#x} es={:#x} fs={:#x} gs={:#x} ldtr={:#x} tr={:#x}) \
                 gdtr={:#x}/{:#x} idtr={:#x}/{:#x} link={:#x} dbgctl={:#x} \
                 exit(reason={:#x} qual={:#x} gpa={:#x} instrerr={:#x} len={:#x} info={:#x}) \
                 sysenter(cs={:#x} esp={:#x} eip={:#x}) \
                 ctl(pin={:#x} primary={:#x} secondary={:#x} exit={:#x} entry={:#x})",
            natural(field::GUEST_CR0),
            natural(field::GUEST_CR3),
            natural(field::GUEST_CR4),
            natural(field::GUEST_EFER),
            natural(field::GUEST_PAT),
            natural(field::GUEST_RSP),
            natural(field::GUEST_RIP),
            natural(field::GUEST_RFLAGS),
            natural(field::GUEST_DR7),
            u32_field(field::GUEST_ACTIVITY_STATE),
            u32_field(field::GUEST_INTERRUPTIBILITY_INFO),
            u16_field(field::GUEST_CS_SELECTOR),
            u16_field(field::GUEST_SS_SELECTOR),
            u16_field(field::GUEST_DS_SELECTOR),
            u16_field(field::GUEST_ES_SELECTOR),
            u16_field(field::GUEST_FS_SELECTOR),
            u16_field(field::GUEST_GS_SELECTOR),
            u16_field(field::GUEST_LDTR_SELECTOR),
            u16_field(field::GUEST_TR_SELECTOR),
            u32_field(field::GUEST_CS_ACCESS_RIGHTS),
            u32_field(field::GUEST_SS_ACCESS_RIGHTS),
            u32_field(field::GUEST_DS_ACCESS_RIGHTS),
            u32_field(field::GUEST_ES_ACCESS_RIGHTS),
            u32_field(field::GUEST_FS_ACCESS_RIGHTS),
            u32_field(field::GUEST_GS_ACCESS_RIGHTS),
            u32_field(field::GUEST_LDTR_ACCESS_RIGHTS),
            u32_field(field::GUEST_TR_ACCESS_RIGHTS),
            u32_field(field::GUEST_CS_LIMIT),
            u32_field(field::GUEST_SS_LIMIT),
            u32_field(field::GUEST_DS_LIMIT),
            u32_field(field::GUEST_ES_LIMIT),
            u32_field(field::GUEST_FS_LIMIT),
            u32_field(field::GUEST_GS_LIMIT),
            u32_field(field::GUEST_LDTR_LIMIT),
            u32_field(field::GUEST_TR_LIMIT),
            natural(field::GUEST_GDTR_BASE),
            u32_field(field::GUEST_GDTR_LIMIT),
            natural(field::GUEST_IDTR_BASE),
            u32_field(field::GUEST_IDTR_LIMIT),
            natural(field::GUEST_VMCS_LINK_POINTER),
            natural(field::GUEST_DEBUGCTL),
            u32_field(field::EXIT_REASON),
            natural(field::EXIT_QUALIFICATION),
            natural(field::GUEST_PHYSICAL_ADDRESS),
            u32_field(field::INSTRUCTION_ERROR),
            u32_field(field::EXIT_INSTRUCTION_LENGTH),
            u32_field(field::EXIT_INSTRUCTION_INFO),
            u32_field(field::GUEST_SYSENTER_CS),
            natural(field::GUEST_SYSENTER_ESP),
            natural(field::GUEST_SYSENTER_EIP),
            u32_field(field::PIN_BASED_CONTROLS),
            u32_field(field::PRIMARY_PROC_BASED_CONTROLS),
            u32_field(field::SECONDARY_PROC_BASED_CONTROLS),
            u32_field(field::EXIT_CONTROLS),
            u32_field(field::ENTRY_CONTROLS),
        )
    }
    /// Schedules an NMI injection at the next entry into the guest.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn inject_nmi(&mut self) -> Result<(), VcpuError> {
        self.ensure_event_slot()?;
        let info = crate::s9vm::exit::nmi_info();
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u32(field::ENTRY_INTERRUPT_INFO, info)?;
        }
        self.entry_interrupt_info = info;
        self.entry_exception_error = 0;
        Ok(())
    }

    /// Schedules an external interrupt injection at the next entry into the
    /// guest ("VM-entry interruption information" field).
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn inject_interrupt(&mut self, vector: u8) -> Result<(), VcpuError> {
        self.ensure_event_slot()?;
        // Reject an injection the processor would drop: the guest must have
        // interrupts enabled and must not be inside an interrupt shadow.
        if self.guest.rflags & (1 << 9) == 0 {
            return Err(VcpuError::InterruptNotDeliverable);
        }
        // SAFETY: caller guarantees the block is loaded.
        let state = unsafe { self.control.read_u32(field::GUEST_INTERRUPTIBILITY_INFO)? };
        if state & 0b11 != 0 {
            return Err(VcpuError::InterruptNotDeliverable);
        }
        let info = crate::s9vm::exit::external_interrupt_info(vector);
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u32(field::ENTRY_INTERRUPT_INFO, info)?;
        }
        self.entry_interrupt_info = info;
        self.entry_exception_error = 0;
        Ok(())
    }

    /// Queues `#GP(0)` for the next VM entry without changing guest RIP.
    ///
    /// The faulting instruction length is taken from the last exit so VT-x can
    /// construct the exception frame correctly.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn inject_general_protection(&mut self) -> Result<(), VcpuError> {
        self.ensure_event_slot()?;
        let info = crate::s9vm::exit::ENTRY_INTERRUPT_VALID
            | crate::s9vm::exit::ENTRY_INTERRUPT_DELIVER_ERROR
            | (3 << 8) // hardware exception
            | 13; // #GP
        let instruction_length = self.exit.map(|exit| exit.instruction_length).unwrap_or(0);
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u32(field::ENTRY_INTERRUPT_INFO, info)?;
            self.control
                .write_u32(field::ENTRY_EXCEPTION_ERROR_CODE, 0)?;
            self.control
                .write_u32(field::ENTRY_INSTRUCTION_LENGTH, instruction_length)?;
        }
        self.entry_interrupt_info = info;
        self.entry_exception_error = 0;
        Ok(())
    }

    /// Queues `#UD` for the next VM entry without changing guest RIP.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn inject_invalid_opcode(&mut self) -> Result<(), VcpuError> {
        self.ensure_event_slot()?;
        let info = crate::s9vm::exit::ENTRY_INTERRUPT_VALID | (3 << 8) | 6;
        let instruction_length = self.exit.map(|exit| exit.instruction_length).unwrap_or(0);
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u32(field::ENTRY_INTERRUPT_INFO, info)?;
            self.control.write_u32(field::ENTRY_EXCEPTION_ERROR_CODE, 0)?;
            self.control
                .write_u32(field::ENTRY_INSTRUCTION_LENGTH, instruction_length)?;
        }
        self.entry_interrupt_info = info;
        self.entry_exception_error = 0;
        Ok(())
    }

    /// Refuses to overwrite an event that is still valid in the VMCS.
    fn ensure_event_slot(&mut self) -> Result<(), VcpuError> {
        // SAFETY: every caller holds the VMCS current on this CPU.
        let active = unsafe { self.control.read_u32(field::ENTRY_INTERRUPT_INFO)? };
        if crate::s9vm::exit::entry_event_pending(active) {
            self.entry_interrupt_info = active;
            self.entry_exception_error =
                unsafe { self.control.read_u32(field::ENTRY_EXCEPTION_ERROR_CODE)? };
            return Err(VcpuError::InterruptNotDeliverable);
        }
        if self.event_pending() {
            return Err(VcpuError::InterruptNotDeliverable);
        }
        Ok(())
    }
    /// Advances the guest instruction pointer after emulating an instruction
    /// that caused an exit (I/O, `rdtsc`, etc.).
    ///
    /// # Safety
    /// The control block must be loaded and the guest must not be active.
    pub unsafe fn advance_rip(&mut self, bytes: u64) -> Result<(), VcpuError> {
        let mut rip = self.guest.rip.wrapping_add(bytes);
        if self.guest.is_real_mode() {
            // IP wraps within the 16-bit code segment in real mode.
            rip &= 0xFFFF;
        }
        self.guest.rip = rip;
        unsafe {
            self.control.write_natural(field::GUEST_RIP, rip)?;
            // The emulated instruction completed: no interrupt shadow remains.
            self.clear_interrupt_shadow()?;
        }
        Ok(())
    }
    /// Unloads the control block.
    ///
    /// # Safety
    /// No guest must be active on this vCPU.
    pub unsafe fn clear(&mut self) -> Result<(), VcpuError> {
        if self.control.is_poisoned() {
            return Err(VcpuError::Control(ControlError::Poisoned));
        }
        // A block that was never loaded (or already cleared) has no VMCS state
        // in the processor. Executing VMCLEAR then would fault on a host where
        // VT-x is not even enabled (a dry run opens a vCPU without entering
        // it), and it has nothing to flush on a VT-x host either.
        if !self.control.is_loaded() {
            self.launched = false;
            return Ok(());
        }
        // SAFETY: caller contract.
        unsafe { self.control.clear()? };
        self.launched = false;
        Ok(())
    }

    /// Writes the host state (current CPU) into the control block.
    ///
    /// # Safety
    /// The control block must be loaded.
    pub unsafe fn configure_host(&mut self) -> Result<(), VcpuError> {
        let cr0 = read_cr0();
        let cr3 = read_cr3();
        let cr4 = read_cr4();
        let efer = crate::arch::x86_64::rdmsr(0xC000_0080);
        let pat = crate::arch::x86_64::rdmsr(0x277);

        // SAFETY: block loaded; writes respect the widths.
        unsafe {
            self.control.write_natural(field::HOST_CR0, cr0)?;
            self.control.write_natural(field::HOST_CR3, cr3)?;
            self.control.write_natural(field::HOST_CR4, cr4)?;
            self.control.write_u64(field::HOST_EFER, efer)?;
            self.control.write_u64(field::HOST_PAT, pat)?;
            self.control
                .write_natural(field::HOST_RSP, self.host_stack.top())?;
            self.control.write_natural(
                field::HOST_RIP,
                s9vm_guest_exit as unsafe extern "C" fn() as usize as u64,
            )?;

            // Host segments: read from the current CPU registers.
            let mut cs: u16;
            let mut ss: u16;
            let mut ds: u16;
            let mut es: u16;
            let mut fs: u16;
            let mut gs: u16;
            let mut tr: u16;
            core::arch::asm!("mov ax, cs", out("ax") cs, options(nomem, nostack));
            core::arch::asm!("mov ax, ss", out("ax") ss, options(nomem, nostack));
            core::arch::asm!("mov ax, ds", out("ax") ds, options(nomem, nostack));
            core::arch::asm!("mov ax, es", out("ax") es, options(nomem, nostack));
            core::arch::asm!("mov ax, fs", out("ax") fs, options(nomem, nostack));
            core::arch::asm!("mov ax, gs", out("ax") gs, options(nomem, nostack));
            core::arch::asm!("str ax", out("ax") tr, options(nomem, nostack));

            self.control.write_u16(field::HOST_CS_SELECTOR, cs)?;
            self.control.write_u16(field::HOST_SS_SELECTOR, ss)?;
            self.control.write_u16(field::HOST_DS_SELECTOR, ds)?;
            self.control.write_u16(field::HOST_ES_SELECTOR, es)?;
            self.control.write_u16(field::HOST_FS_SELECTOR, fs)?;
            self.control.write_u16(field::HOST_GS_SELECTOR, gs)?;
            self.control.write_u16(field::HOST_TR_SELECTOR, tr)?;
            self.control
                .write_natural(field::HOST_TR_BASE, tr_base(tr))?;

            // Host system tables.
            let (gdtr_base, _gdtr_limit) = read_gdtr();
            let (idtr_base, _idtr_limit) = read_idtr();
            self.control
                .write_natural(field::HOST_GDTR_BASE, gdtr_base)?;
            self.control
                .write_natural(field::HOST_IDTR_BASE, idtr_base)?;

            // Host FS/GS bases (GS carries the per-CPU data).
            let fs_base = crate::arch::x86_64::rdmsr(0xC000_0100);
            let gs_base = crate::arch::x86_64::rdmsr(0xC000_0101);
            self.control.write_natural(field::HOST_FS_BASE, fs_base)?;
            self.control.write_natural(field::HOST_GS_BASE, gs_base)?;
            self.control.write_u32(
                field::HOST_SYSENTER_CS,
                crate::arch::x86_64::rdmsr(0x174) as u32,
            )?;
            self.control
                .write_natural(field::HOST_SYSENTER_ESP, crate::arch::x86_64::rdmsr(0x175))?;
            self.control
                .write_natural(field::HOST_SYSENTER_EIP, crate::arch::x86_64::rdmsr(0x176))?;
        }
        Ok(())
    }

    /// Snapshot of the host fields of the control block, to diagnose a
    /// `VmFail(8)` entry failure ("invalid host-state field").
    ///
    /// Also prints the values actually carried by the CPU at the time of the
    /// call, which helps spot a forgotten or badly encoded field.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU.
    pub unsafe fn host_diagnostics(&self) -> alloc::string::String {
        use alloc::format;
        let natural = |f: u32| unsafe { self.control.read_natural(f).unwrap_or(u64::MAX) };
        let u16_field = |f: u32| unsafe { self.control.read_u16(f).unwrap_or(u16::MAX) };
        let u32_field = |f: u32| unsafe { self.control.read_u32(f).unwrap_or(u32::MAX) };

        // Selectors actually loaded in the CPU.
        let mut tr: u16 = 0;
        let cs: u16;
        let ss: u16;
        let ds: u16;
        let es: u16;
        let fs: u16;
        let gs: u16;
        unsafe {
            core::arch::asm!("str ax", out("ax") tr, options(nomem, nostack));
            core::arch::asm!("mov ax, cs", out("ax") cs, options(nomem, nostack));
            core::arch::asm!("mov ax, ss", out("ax") ss, options(nomem, nostack));
            core::arch::asm!("mov ax, ds", out("ax") ds, options(nomem, nostack));
            core::arch::asm!("mov ax, es", out("ax") es, options(nomem, nostack));
            core::arch::asm!("mov ax, fs", out("ax") fs, options(nomem, nostack));
            core::arch::asm!("mov ax, gs", out("ax") gs, options(nomem, nostack));
        }
        // Preserve the selector reads while diagnostics currently report VMCS values.
        let _ = (cs, ss, ds, es, fs, gs);
        let (gdtr_base, gdtr_limit) = read_gdtr();
        let (idtr_base, idtr_limit) = read_idtr();
        let efer = crate::arch::x86_64::rdmsr(0xC000_0080);
        let pat = crate::arch::x86_64::rdmsr(0x277);
        let host_sysenter_cs = u32_field(field::HOST_SYSENTER_CS);
        format!(
            "host cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} pat={:#x} rsp={:#x} rip={:#x} \
                 sel(cs={:#x} ss={:#x} ds={:#x} es={:#x} fs={:#x} gs={:#x} tr={:#x}) \
                 trbase={:#x} gdtr={:#x} idtr={:#x} fsb={:#x} gsb={:#x} \
                 sysenter(cs={:#x} esp={:#x} eip={:#x}) exitctl={:#x} entryctl={:#x} \
                 cpu(cr0={:#x} cr4={:#x} efer={:#x} pat={:#x} tr={:#x} \
                 gdtr={:#x}/lim={:#x} idtr={:#x}/lim={:#x})",
            natural(field::HOST_CR0),
            natural(field::HOST_CR3),
            natural(field::HOST_CR4),
            natural(field::HOST_EFER),
            natural(field::HOST_PAT),
            natural(field::HOST_RSP),
            natural(field::HOST_RIP),
            u16_field(field::HOST_CS_SELECTOR),
            u16_field(field::HOST_SS_SELECTOR),
            u16_field(field::HOST_DS_SELECTOR),
            u16_field(field::HOST_ES_SELECTOR),
            u16_field(field::HOST_FS_SELECTOR),
            u16_field(field::HOST_GS_SELECTOR),
            u16_field(field::HOST_TR_SELECTOR),
            natural(field::HOST_TR_BASE),
            natural(field::HOST_GDTR_BASE),
            natural(field::HOST_IDTR_BASE),
            natural(field::HOST_FS_BASE),
            natural(field::HOST_GS_BASE),
            host_sysenter_cs,
            natural(field::HOST_SYSENTER_ESP),
            natural(field::HOST_SYSENTER_EIP),
            u32_field(field::EXIT_CONTROLS),
            u32_field(field::ENTRY_CONTROLS),
            read_cr0(),
            read_cr4(),
            efer,
            pat,
            tr,
            gdtr_base,
            gdtr_limit,
            idtr_base,
            idtr_limit
        )
    }
    /// Writes the guest state and the execution controls.
    ///
    /// # Safety
    /// The control block must be loaded.
    pub unsafe fn configure(&mut self, caps: &HwCaps, guest: &GuestState) -> Result<(), VcpuError> {
        if !self.event_pending() {
            self.entry_interrupt_info = 0;
            self.entry_exception_error = 0;
        }
        // Architectural pre-entry checks. The hardware rejects an invalid
        // guest state with an opaque "VM entry with invalid guest state" and
        // does not name the field, so check the same invariants first and
        // report the rule that failed (this is what made the first real-mode
        // FreeDOS entry hard to diagnose).
        let fixed = crate::s9vm::guest::FixedBits::new(
            caps.cr0_fixed0,
            caps.cr0_fixed1,
            caps.cr4_fixed0,
            caps.cr4_fixed1,
        );
        if let Err(error) = guest.validate(&fixed, caps.unrestricted_guest) {
            log::warn!(
                "[s9vm] guest state rejected before entry: {:?} \
                 (cr0={:#x} cr4={:#x} efer={:#x} rflags={:#x})",
                error,
                guest.cr0,
                guest.cr4,
                guest.efer,
                guest.rflags
            );
            return Err(VcpuError::InvalidGuestState(error));
        }
        self.guest = *guest;
        if !self.entered {
            self.debug.dr[7] = guest.dr7;
        }
        // Seed the MSR shadows from the guest state supplied by policy. The
        // runtime WRMSR path updates the shadows; the synchronous state/control
        // block refresh is driven by [`Self::sync_msr_state`].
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
        // The VMX preemption timer bounds the time a guest can run without
        // returning to the kernel: a guest that never exits cannot hold a
        // vCPU forever. The count rate comes from the capability MSR, so the
        // value below is a conservative slice (tuned by the policy layer
        // later); the entry path is validated, so the timer can be enabled.
        self.preemption_timer = if caps.preemption_timer {
            Some(DEFAULT_PREEMPTION_TIMER_TICKS)
        } else {
            None
        };
        // The MSR bitmap is created once, on the first configuration: it
        // intercepts the modelled MSRs, the x2APIC window and every
        // unmodelled WRMSR. Without the primary MSR-bitmap control the
        // processor does not intercept MSR accesses at all, so a guest WRMSR
        // would modify the host MSR file: refuse to run rather than fail open.
        if !caps
            .primary_proc_allowed
            .supports(crate::s9vm::caps::control_bits::PROC_USE_MSR_BITMAPS)
        {
            return Err(VcpuError::MissingRequiredControl("MSR bitmaps"));
        }
        if self.msr_bitmap.is_none() {
            self.msr_bitmap = Some(alloc_msr_bitmap().ok_or(VcpuError::OutOfMemory)?);
        }
        self.prepare_apicv(caps)?;
        // SAFETY: block loaded; widths match the fields.
        unsafe {
            self.write_guest_state(guest)?;
            self.write_controls(caps)?;
            // The entry controls are computed for a 64-bit guest; a real-mode
            // or 32-bit protected-mode guest must be entered with the IA-32e
            // entry control clear, otherwise `VMLAUNCH` fails and the guest
            // never runs.
            if !guest.is_long_mode() {
                let entry = self.control.read_u32(field::ENTRY_CONTROLS)? & !bits::ENTRY_IA32E_MODE;
                self.control.write_u32(field::ENTRY_CONTROLS, entry)?;
            }
            self.control
                .write_u64(field::GUEST_VMCS_LINK_POINTER, u64::MAX)?;
            self.control.write_u32(field::EXCEPTION_BITMAP, 0)?;
            self.control
                .write_u32(field::PAGE_FAULT_ERROR_CODE_MASK, 0)?;
            self.control
                .write_u32(field::PAGE_FAULT_ERROR_CODE_MATCH, 0)?;
            self.control.write_u32(field::CR3_TARGET_COUNT, 0)?;
            // No host-controlled CR bits and no read shadows: the guest sees
            // exactly the state loaded at entry. These fields must be
            // explicit even though the region is zeroed, because the host
            // hypervisor uses them when it merges the guest controls.
            self.control.write_u32(
                field::CR0_GUEST_HOST_MASK,
                crate::s9vm::guest::CR0_NE as u32,
            )?;
            self.control.write_u32(
                field::CR4_GUEST_HOST_MASK,
                crate::s9vm::guest::CR4_VMXE as u32,
            )?;
            self.control
                .write_u32(field::CR0_READ_SHADOW, guest.cr0 as u32)?;
            self.control.write_u32(
                field::CR4_READ_SHADOW,
                (guest.cr4 & !crate::s9vm::guest::CR4_VMXE) as u32,
            )?;
            self.control.write_u32(field::TPR_THRESHOLD, 0)?;
            // PLE_GAP/PLE_WINDOW only exist when the PAUSE-loop-exiting
            // capability is available. Writing them unconditionally makes
            // the host hypervisor reject the field (VM-instruction error
            // 0xc, "unsupported VMCS component"), which was observed on a
            // CPU that exposes no PLE support. Leave them zeroed there.
            if caps.pause_loop_exiting {
                self.control.write_u32(field::PLE_GAP, 0x50)?;
                self.control.write_u32(field::PLE_WINDOW, 60_000)?;
            }
            self.control.write_u64(field::TSC_OFFSET, self.tsc_offset)?;
            self.control
                .write_u64(field::MSR_BITMAP, self.msr_bitmap_phys())?;
            if let Some(plan) = self.apicv_plan(caps) {
                if let Some(virtual_apic) = self.virtual_apic.as_ref() {
                    self.control.write_u64(
                        field::VIRTUAL_APIC_ADDRESS,
                        virtual_apic.start_address.as_u64(),
                    )?;
                }
                if plan.posted_descriptor {
                    if let Some(descriptor) = self.posted_descriptor.as_ref() {
                        self.control.write_u64(
                            field::POSTED_INTERRUPT_DESCRIPTOR,
                            descriptor.start_address.as_u64(),
                        )?;
                    }
                }
                self.control.write_u64(field::EOI_EXIT_BITMAP_0, 0)?;
                self.control.write_u64(field::EOI_EXIT_BITMAP_1, 0)?;
                self.control.write_u64(field::EOI_EXIT_BITMAP_2, 0)?;
                self.control.write_u64(field::EOI_EXIT_BITMAP_3, 0)?;
            }
            self.control.write_u64(field::IO_BITMAP_A, 0)?;
            self.control.write_u64(field::IO_BITMAP_B, 0)?;
            self.control
                .write_u64(field::EPT_POINTER, self.second_level_pointer)?;
            self.control
                .write_u16(field::VIRTUAL_PROCESSOR_ID, self.vpid)?;
            self.control
                .write_u32(field::ENTRY_INTERRUPT_INFO, self.entry_interrupt_info)?;
            self.control.write_u32(
                field::ENTRY_EXCEPTION_ERROR_CODE,
                self.entry_exception_error,
            )?;
            self.control.write_u32(field::ENTRY_INSTRUCTION_LENGTH, 0)?;
            self.program_msr_switch()?;
        }
        Ok(())
    }

    unsafe fn write_guest_state(&mut self, guest: &GuestState) -> Result<(), VcpuError> {
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            // General registers.
            self.frame = EnterFrame {
                rax: guest.rax,
                rbx: guest.rbx,
                rcx: guest.rcx,
                rdx: guest.rdx,
                rsi: guest.rsi,
                rdi: guest.rdi,
                rbp: guest.rbp,
                rsp: guest.rsp,
                r8: guest.r8,
                r9: guest.r9,
                r10: guest.r10,
                r11: guest.r11,
                r12: guest.r12,
                r13: guest.r13,
                r14: guest.r14,
                r15: guest.r15,
                rip: guest.rip,
                rflags: guest.rflags,
                ..EnterFrame::zeroed()
            };

            // Control and state registers.
            self.control.write_natural(
                field::GUEST_CR0,
                guest.cr0 | crate::s9vm::guest::CR0_NE,
            )?;
            self.control.write_natural(field::GUEST_CR3, guest.cr3)?;
            self.control.write_natural(
                field::GUEST_CR4,
                guest.cr4 | crate::s9vm::guest::CR4_VMXE,
            )?;
            self.control.write_u64(field::GUEST_EFER, guest.efer)?;
            self.control.write_u64(field::GUEST_PAT, guest.pat)?;
            self.control.write_natural(field::GUEST_RSP, guest.rsp)?;
            self.control.write_natural(field::GUEST_RIP, guest.rip)?;
            self.control
                .write_natural(field::GUEST_RFLAGS, guest.rflags)?;
            self.control
                .write_natural(field::GUEST_DR7, self.debug.dr[7])?;
            // Auxiliary 64-bit guest fields that are loaded by VM entry on
            // most processors (PAT is written above). The hypervisor this
            // kernel may run under rebuilds the effective control block and
            // expects these fields to hold the guest's values, not leftovers:
            // an uninitialised PERF_GLOBAL_CTRL or PDPTE has already caused
            // entry failures on nested setups.
            self.control.write_u64(field::GUEST_DEBUGCTL, 0)?;
            self.control.write_u64(field::GUEST_PERF_GLOBAL_CTRL, 0)?;
            // Zero the PDPTEs only when the guest is not using PAE paging:
            // with PAE the processor loads them from the guest's CR3.
            if (guest.cr4 & crate::s9vm::guest::CR4_PAE) == 0
                || (guest.cr0 & crate::s9vm::guest::CR0_PG) == 0
            {
                self.control.write_u64(field::GUEST_PDPTE0, 0)?;
                self.control.write_u64(field::GUEST_PDPTE1, 0)?;
                self.control.write_u64(field::GUEST_PDPTE2, 0)?;
                self.control.write_u64(field::GUEST_PDPTE3, 0)?;
            } else {
                for (index, value) in self.pdptes.iter().copied().enumerate() {
                    let field_id = [
                        field::GUEST_PDPTE0,
                        field::GUEST_PDPTE1,
                        field::GUEST_PDPTE2,
                        field::GUEST_PDPTE3,
                    ][index];
                    self.control.write_u64(field_id, value)?;
                }
            }
            self.control.write_u64(
                field::GUEST_PENDING_DEBUG_EXCEPTIONS,
                guest.pending_debug_exceptions,
            )?;
            self.control
                .write_u32(field::GUEST_INTERRUPTIBILITY_INFO, guest.interruptibility)?;
            self.control
                .write_u32(field::GUEST_ACTIVITY_STATE, guest.activity_state)?;

            // Segments.
            self.write_segment(
                field::GUEST_ES_SELECTOR,
                field::GUEST_ES_BASE,
                field::GUEST_ES_LIMIT,
                field::GUEST_ES_ACCESS_RIGHTS,
                guest.es,
            )?;
            self.write_segment(
                field::GUEST_CS_SELECTOR,
                field::GUEST_CS_BASE,
                field::GUEST_CS_LIMIT,
                field::GUEST_CS_ACCESS_RIGHTS,
                guest.cs,
            )?;
            self.write_segment(
                field::GUEST_SS_SELECTOR,
                field::GUEST_SS_BASE,
                field::GUEST_SS_LIMIT,
                field::GUEST_SS_ACCESS_RIGHTS,
                guest.ss,
            )?;
            self.write_segment(
                field::GUEST_DS_SELECTOR,
                field::GUEST_DS_BASE,
                field::GUEST_DS_LIMIT,
                field::GUEST_DS_ACCESS_RIGHTS,
                guest.ds,
            )?;
            self.write_segment(
                field::GUEST_FS_SELECTOR,
                field::GUEST_FS_BASE,
                field::GUEST_FS_LIMIT,
                field::GUEST_FS_ACCESS_RIGHTS,
                guest.fs,
            )?;
            self.write_segment(
                field::GUEST_GS_SELECTOR,
                field::GUEST_GS_BASE,
                field::GUEST_GS_LIMIT,
                field::GUEST_GS_ACCESS_RIGHTS,
                guest.gs,
            )?;
            self.write_segment(
                field::GUEST_LDTR_SELECTOR,
                field::GUEST_LDTR_BASE,
                field::GUEST_LDTR_LIMIT,
                field::GUEST_LDTR_ACCESS_RIGHTS,
                guest.ldtr,
            )?;
            self.write_segment(
                field::GUEST_TR_SELECTOR,
                field::GUEST_TR_BASE,
                field::GUEST_TR_LIMIT,
                field::GUEST_TR_ACCESS_RIGHTS,
                guest.tr,
            )?;

            // Guest system tables and MSRs.
            self.control
                .write_natural(field::GUEST_GDTR_BASE, guest.gdtr_base)?;
            self.control
                .write_u32(field::GUEST_GDTR_LIMIT, guest.gdtr_limit)?;
            self.control
                .write_natural(field::GUEST_IDTR_BASE, guest.idtr_base)?;
            self.control
                .write_u32(field::GUEST_IDTR_LIMIT, guest.idtr_limit)?;
            self.control
                .write_u32(field::GUEST_SYSENTER_CS, guest.sysenter_cs)?;
            self.control
                .write_natural(field::GUEST_SYSENTER_ESP, guest.sysenter_esp)?;
            self.control
                .write_natural(field::GUEST_SYSENTER_EIP, guest.sysenter_eip)?;
        }
        Ok(())
    }

    unsafe fn write_segment(
        &self,
        selector_field: u32,
        base_field: u32,
        limit_field: u32,
        access_rights_field: u32,
        segment: crate::s9vm::guest::Segment,
    ) -> Result<(), VcpuError> {
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u16(selector_field, segment.selector)?;
            self.control.write_natural(base_field, segment.base)?;
            self.control.write_u32(limit_field, segment.limit)?;
            self.control
                .write_u32(access_rights_field, segment.access_rights)?;
        }
        Ok(())
    }

    unsafe fn write_controls(&self, caps: &HwCaps) -> Result<(), VcpuError> {
        let mut pin = bits::PIN_EXTERNAL_INTERRUPT_EXITING | bits::PIN_NMI_EXITING;
        if self.preemption_timer.is_some() {
            pin |= bits::PIN_PREEMPTION_TIMER;
        }
        if let Some(plan) = self.apicv_plan(caps) {
            pin |= plan.pin;
        }
        let pin = caps.pin_allowed.apply(pin);
        if pin & bits::PIN_NMI_EXITING == 0 {
            return Err(VcpuError::MissingRequiredControl("NMI exiting"));
        }
        let primary = primary_controls(caps, false);
        // Without unconditional I/O exiting (and without I/O bitmaps, which
        // this vCPU does not install) the guest IN/OUT instructions execute
        // natively against the real hardware ports.
        if primary & bits::PRIMARY_UNCONDITIONAL_IO_EXITING == 0 {
            return Err(VcpuError::MissingRequiredControl(
                "unconditional I/O exiting",
            ));
        }
        let cr8_controls = bits::PRIMARY_CR8_LOAD_EXITING | bits::PRIMARY_CR8_STORE_EXITING;
        if primary & cr8_controls != cr8_controls {
            return Err(VcpuError::MissingRequiredControl("CR8 load/store exiting"));
        }
        let mut secondary = bits::SECONDARY_ENABLE_EPT
            | bits::SECONDARY_UNRESTRICTED_GUEST
            | bits::SECONDARY_ENABLE_RDTSCP;
        if self.vpid != 0 {
            secondary |= bits::SECONDARY_ENABLE_VPID;
        }
        if caps.pause_loop_exiting {
            secondary |= bits::SECONDARY_PAUSE_LOOP_EXITING;
        }
        if let Some(plan) = self.apicv_plan(caps) {
            secondary |= plan.secondary;
        }
        let secondary = caps.secondary_proc_allowed.apply(secondary);
        if secondary & bits::SECONDARY_ENABLE_RDTSCP == 0 {
            return Err(VcpuError::MissingRequiredControl("RDTSCP"));
        }
        // CPUID and XSETBV are unconditional VT-x exits (Intel SDM Vol. 3C,
        // 28.1.2); Table 27-6 defines no primary control bits for either one.
        // XSETBV is executable only with guest CR4.OSXSAVE.
        // MOV-DR exiting is deliberately not enabled: run() switches DR0-DR7
        // and CR2 in software, including on CPUs without that control.
        let exit = caps.exit_allowed.apply(
            bits::EXIT_HOST_ADDR_SPACE_SIZE
                | bits::EXIT_LOAD_IA32_EFER
                | bits::EXIT_SAVE_IA32_PAT
                | bits::EXIT_LOAD_IA32_PAT,
        );
        let entry = caps
            .entry_allowed
            .apply(bits::ENTRY_IA32E_MODE | bits::ENTRY_LOAD_IA32_EFER | bits::ENTRY_LOAD_IA32_PAT);
        // SAFETY: block loaded; 16-bit widths for the controls.
        unsafe {
            self.control.write_u32(field::PIN_BASED_CONTROLS, pin)?;
            self.control
                .write_u32(field::PRIMARY_PROC_BASED_CONTROLS, primary)?;
            self.control
                .write_u32(field::SECONDARY_PROC_BASED_CONTROLS, secondary)?;
            self.control.write_u32(field::EXIT_CONTROLS, exit)?;
            self.control.write_u32(field::ENTRY_CONTROLS, entry)?;
        }
        Ok(())
    }

    /// Programs the MSR switch lists, rewriting only the entries whose values
    /// changed: the host values when the vCPU moved to another CPU, the guest
    /// values when the guest updated one of the switched MSRs.
    unsafe fn program_msr_switch(&mut self) -> Result<(), VcpuError> {
        if !host_has_rdtscp() {
            return Err(VcpuError::MissingRequiredControl("RDTSCP"));
        }
        let include_cstar = host_has_cstar();
        let mut host = [0u64; SWITCHED_MSR_COUNT];
        let mut active_count = 0u32;
        for (index, msr) in SWITCHED_MSRS.iter().copied().enumerate() {
            // IA32_CSTAR is AMD-only; loading it on Intel fails VM entry with
            // MSR_LOAD_FAILURE, so leave it out of the VMCS lists there.
            if msr == msr::IA32_CSTAR && !include_cstar {
                continue;
            }
            host[index] = crate::arch::x86_64::rdmsr(msr);
            active_count += 1;
        }
        if !self.msr_switch_host_valid || host != self.msr_switch_host {
            // SAFETY: the frame is exclusively owned, HHDM-mapped and large
            // enough; the offset is 16-byte aligned.
            unsafe { self.write_msr_list(EXIT_MSR_LOAD_OFFSET, &host, include_cstar) };
            self.msr_switch_host = host;
            self.msr_switch_host_valid = true;
        }
        let guest = self.msr.switched_msr_values();
        if guest != self.msr_switch_guest {
            // SAFETY: same frame invariants as above.
            unsafe {
                self.write_msr_list(ENTRY_MSR_LOAD_OFFSET, &guest, include_cstar);
                self.write_msr_list(EXIT_MSR_STORE_OFFSET, &guest, include_cstar);
            }
            self.msr_switch_guest = guest;
        }
        // SAFETY: the frame is exclusively owned, HHDM-mapped and large enough;
        // every list offset is 16-byte aligned.
        unsafe {
            let base = self.msr_switch.start_address.as_u64();
            self.control.write_u64(
                field::ENTRY_MSR_LOAD_ADDRESS,
                base + ENTRY_MSR_LOAD_OFFSET as u64,
            )?;
            self.control.write_u64(
                field::EXIT_MSR_STORE_ADDRESS,
                base + EXIT_MSR_STORE_OFFSET as u64,
            )?;
            self.control.write_u64(
                field::EXIT_MSR_LOAD_ADDRESS,
                base + EXIT_MSR_LOAD_OFFSET as u64,
            )?;
            self.control
                .write_u32(field::ENTRY_MSR_LOAD_COUNT, active_count)?;
            self.control
                .write_u32(field::EXIT_MSR_STORE_COUNT, active_count)?;
            self.control
                .write_u32(field::EXIT_MSR_LOAD_COUNT, active_count)?;
        }
        Ok(())
    }

    unsafe fn write_msr_list(
        &self,
        offset: usize,
        values: &[u64; SWITCHED_MSR_COUNT],
        include_cstar: bool,
    ) {
        let base = crate::memory::phys_to_virt(self.msr_switch.start_address.as_u64())
            as *mut MsrSwitchEntry;
        let mut slot = 0usize;
        for (index, msr) in SWITCHED_MSRS.iter().copied().enumerate() {
            if msr == msr::IA32_CSTAR && !include_cstar {
                continue;
            }
            // SAFETY: caller guarantees the private frame and bounded offset.
            unsafe {
                core::ptr::write_volatile(
                    base.add(offset / 16 + slot),
                    MsrSwitchEntry::new(msr, values[index]),
                );
            }
            slot += 1;
        }
    }

    unsafe fn read_msr_list(
        &self,
        offset: usize,
        include_cstar: bool,
    ) -> [u64; SWITCHED_MSR_COUNT] {
        let base = crate::memory::phys_to_virt(self.msr_switch.start_address.as_u64())
            as *const MsrSwitchEntry;
        let mut values = [0; SWITCHED_MSR_COUNT];
        let mut slot = 0usize;
        for (index, msr) in SWITCHED_MSRS.iter().copied().enumerate() {
            if msr == msr::IA32_CSTAR && !include_cstar {
                continue;
            }
            // SAFETY: caller guarantees the private frame and bounded offset.
            let entry = unsafe { core::ptr::read_volatile(base.add(offset / 16 + slot)) };
            values[index] = entry.value;
            slot += 1;
        }
        values
    }

    /// True when VM-entry interruption information still has VALID set.
    pub fn event_pending(&self) -> bool {
        crate::s9vm::exit::entry_event_pending(self.entry_interrupt_info)
    }

    /// Virtual CR8 (the Local APIC TPR view).
    pub const fn virtual_cr8(&self) -> u64 {
        self.virtual_cr8
    }

    /// Sets virtual CR8 without touching the physical control register.
    pub fn set_virtual_cr8(&mut self, value: u64) -> Result<(), VcpuError> {
        if value & !0xF != 0 {
            return Err(VcpuError::InvalidVirtualCr8);
        }
        self.virtual_cr8 = value;
        Ok(())
    }

    /// Guest XCR0 shadow.
    pub fn guest_xcr0(&self) -> u64 {
        self.fpu.guest_xcr0().unwrap_or(1)
    }

    /// Emulates the guest `XSETBV` that caused an exit and advances RIP.
    ///
    /// # Safety
    /// The VMCS must be current on this CPU and the guest must be inactive.
    pub unsafe fn emulate_xsetbv(&mut self) -> Result<(), VcpuError> {
        // SAFETY: caller contract; reading the selector also checks VMCS health.
        let selector = unsafe { self.control.read_u16(field::GUEST_CS_SELECTOR)? };
        let index = self.guest.rcx;
        let value = (self.guest.rdx << 32) | (self.guest.rax & 0xFFFF_FFFF);
        let cpl = (selector & 3) as u8;
        if !crate::s9vm::svm_state::validate_xsetbv(index, value, cpl, self.fpu.supported_xcr0())
            || !self.fpu.set_guest_xcr0(value)
        {
            return Err(VcpuError::InvalidXcr0);
        }
        // SAFETY: caller contract; the VMCS is current.
        unsafe { self.advance_rip(3) }
    }

    /// Launches or resumes the guest. Blocks until the next exit.
    ///
    /// # Safety
    /// - VT-x must be active on the current CPU (the block is loaded);
    /// - local interrupts must be disabled;
    /// - `configure_host` and `configure` must have been called.
    pub unsafe fn run(&mut self) -> Result<ExitInfo, VcpuError> {
        if self.is_poisoned() {
            return Err(VcpuError::Control(ControlError::Poisoned));
        }
        // SAFETY: caller contract; the VMCS is current.
        unsafe { self.program_msr_switch()? };
        // SAFETY: caller contract; the VMCS is current.
        let pin = unsafe { self.control.read_u32(field::PIN_BASED_CONTROLS)? };
        self.run_policy.validate(pin, self.preemption_timer)?;
        self.frame.launched = u64::from(self.launched);
        if let Some(ticks) = self.preemption_timer {
            // Re-armed on every entry: each guest time slice is bounded,
            // including after an internal resumption.
            unsafe {
                self.control.write_u32(field::VMX_PREEMPTION_TIMER, ticks)?;
            }
        }
        // Neither VT-x nor the trampoline switches x87/SSE/AVX state: without
        // this the guest would clobber the live SIMD registers of the calling
        // task, and the host would clobber the guest's between two exits.
        // VT-x switches DR7 only; DR0-DR6 and CR2 remain host-visible. Switch
        // the complete debug state in software and restore the host even when
        // entry fails. Interrupts stay off so no context switch can run here.
        let guest_debug = self.debug;
        // SAFETY: CPL 0; reads have no side effect.
        let host_debug = unsafe { read_debug_state() };
        let (failed, observed) = crate::sync::with_irqs_disabled(|_token| {
            // SAFETY: caller contract; the trampoline restores the host state.
            unsafe {
                let token = self.fpu.enter();
                write_debug_state(&guest_debug);
                let failed =
                    s9vm_enter_guest(&mut self.frame as *mut EnterFrame, self.host_stack.top());
                let observed = read_debug_state();
                write_debug_state(&host_debug);
                self.fpu.leave(token);
                (failed, observed)
            }
        });
        // A normal exit has already reloaded the host MSRs through the exit
        // list. Only a failed entry or an MSR-load failure needs the software
        // restore.
        let mut restore_host_msrs = failed != 0;
        if !restore_host_msrs {
            match unsafe { self.control.read_u32(field::EXIT_REASON) } {
                Ok(raw) => {
                    restore_host_msrs =
                        (raw & 0xFFFF) == crate::s9vm::exit::MSR_LOAD_FAILURE as u32;
                }
                Err(_) => restore_host_msrs = true,
            }
        }
        if restore_host_msrs {
            let include_cstar = host_has_cstar();
            for (index, msr) in SWITCHED_MSRS.iter().copied().enumerate() {
                if msr == msr::IA32_CSTAR && !include_cstar {
                    continue;
                }
                crate::arch::x86_64::wrmsr(msr, self.msr_switch_host[index]);
            }
        }
        if failed == 0 {
            // The exit trampoline cleared physical DR7 before running host
            // code; the processor saved the guest value in the VMCS.
            let guest_dr7 = unsafe { self.control.read_natural(field::GUEST_DR7)? };
            self.debug = observed;
            self.debug.dr[7] = guest_dr7;
        }
        if failed != 0 {
            // The error code is in the block's instruction field.
            // SAFETY: block loaded.
            let code = unsafe {
                self.control
                    .read_u32(field::INSTRUCTION_ERROR)
                    .unwrap_or(u32::MAX)
            };
            return Err(VcpuError::VmFail(code));
        }
        self.launched = true;
        self.entered = true;
        // SAFETY: block loaded; reading the exit fields.
        let exit = unsafe { self.read_exit()? };
        // Retrieves the post-exit guest state kept in the block.
        // SAFETY: block loaded.
        unsafe {
            self.guest.rip = self.control.read_natural(field::GUEST_RIP)?;
            self.guest.rsp = self.control.read_natural(field::GUEST_RSP)?;
            self.guest.rflags = self.control.read_natural(field::GUEST_RFLAGS)?;
            let raw_cr0 = self.control.read_natural(field::GUEST_CR0)?;
            let raw_cr4 = self.control.read_natural(field::GUEST_CR4)?;
            let cr0_shadow = u64::from(self.control.read_u32(field::CR0_READ_SHADOW)?);
            let cr4_shadow = u64::from(self.control.read_u32(field::CR4_READ_SHADOW)?);
            self.guest.cr0 = (raw_cr0 & !crate::s9vm::guest::CR0_NE)
                | (cr0_shadow & crate::s9vm::guest::CR0_NE);
            self.guest.cr3 = self.control.read_natural(field::GUEST_CR3)?;
            self.guest.cr4 = (raw_cr4 & !crate::s9vm::guest::CR4_VMXE)
                | (cr4_shadow & crate::s9vm::guest::CR4_VMXE);
            self.guest.efer = self.control.read_u64(field::GUEST_EFER)?;
            // Recompute the IA-32e entry control from the actual guest state:
            // a guest that enabled long mode itself must be entered in 64-bit
            // mode even if it was configured without it.
            let mut entry = self.control.read_u32(field::ENTRY_CONTROLS)?;
            if self.guest.is_long_mode() {
                entry |= bits::ENTRY_IA32E_MODE;
            } else {
                entry &= !bits::ENTRY_IA32E_MODE;
            }
            self.control.write_u32(field::ENTRY_CONTROLS, entry)?;
        }
        self.update_guest_from_exit();
        self.exit = Some(exit);
        Ok(exit)
    }

    unsafe fn read_exit(&mut self) -> Result<ExitInfo, VcpuError> {
        // SAFETY: block loaded; widths match the fields.
        unsafe {
            let raw_reason = self.control.read_u32(field::EXIT_REASON)?;
            let reason = ExitReason::decode(raw_reason);
            let mut info = ExitInfo {
                raw_reason,
                reason,
                ..ExitInfo::default()
            };
            info.qualification = self.control.read_u64(field::EXIT_QUALIFICATION)?;
            info.guest_physical_address = self.control.read_u64(field::GUEST_PHYSICAL_ADDRESS)?;
            info.interrupt_info = self.control.read_u32(field::EXIT_INTERRUPT_INFO)?;
            info.vectoring_info = self.control.read_u32(field::IDT_VECTORING_INFO)?;
            info.vectoring_error = self.control.read_u32(field::IDT_VECTORING_ERROR_CODE)?;
            info.instruction_length = self.control.read_u32(field::EXIT_INSTRUCTION_LENGTH)?;
            info.instruction_info = self.control.read_u32(field::EXIT_INSTRUCTION_INFO)?;
            info.entry_failed = reason.entry_failed;

            self.entry_interrupt_info = self.control.read_u32(field::ENTRY_INTERRUPT_INFO)?;
            self.entry_exception_error =
                self.control.read_u32(field::ENTRY_EXCEPTION_ERROR_CODE)?;
            let switched = self.read_msr_list(EXIT_MSR_STORE_OFFSET, host_has_cstar());
            self.msr.set_switched_msrs(switched);

            // Re-inject an event that was interrupted (e.g. by an EPT
            // violation) and not consumed by the exit itself. Exceptions and
            // triple/entry failures are handled by the exit path.
            if crate::s9vm::exit::reinject_vectoring(info.vectoring_info, info.class()) {
                self.control
                    .write_u32(field::ENTRY_INTERRUPT_INFO, info.vectoring_info)?;
                self.control
                    .write_u32(field::ENTRY_EXCEPTION_ERROR_CODE, info.vectoring_error)?;
                self.entry_interrupt_info = info.vectoring_info;
                self.entry_exception_error = info.vectoring_error;
            }
            Ok(info)
        }
    }

    fn update_guest_from_exit(&mut self) {
        self.guest.rax = self.frame.rax;
        self.guest.rbx = self.frame.rbx;
        self.guest.rcx = self.frame.rcx;
        self.guest.rdx = self.frame.rdx;
        self.guest.rsi = self.frame.rsi;
        self.guest.rdi = self.frame.rdi;
        self.guest.rbp = self.frame.rbp;
        self.guest.r8 = self.frame.r8;
        self.guest.r9 = self.frame.r9;
        self.guest.r10 = self.frame.r10;
        self.guest.r11 = self.frame.r11;
        self.guest.r12 = self.frame.r12;
        self.guest.r13 = self.frame.r13;
        self.guest.r14 = self.frame.r14;
        self.guest.r15 = self.frame.r15;
    }

    /// Last observed exit.
    pub fn last_exit(&self) -> Option<ExitInfo> {
        self.exit
    }

    /// Current guest state (registers updated after the last exit).
    pub fn guest(&self) -> &GuestState {
        &self.guest
    }

    /// True once the guest has actually been entered.
    ///
    /// Only then does the control block hold the architectural state the guest
    /// produced itself (descriptor tables, segments, MSRs): a vCPU that failed
    /// before its first entry must still be initialised from the ABI register
    /// block, not from the control block.
    pub fn entered(&self) -> bool {
        self.entered
    }

    /// Reads the guest interruptibility state from the control block.
    ///
    /// Bits 0 and 1 report "blocking by STI" and "blocking by MOV SS": an
    /// external interrupt must not be injected while either is set, the
    /// processor would drop it.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU.
    pub unsafe fn interruptibility(&self) -> Result<u32, VcpuError> {
        // SAFETY: caller guarantees the block is loaded; 32-bit field.
        unsafe { Ok(self.control.read_u32(field::GUEST_INTERRUPTIBILITY_INFO)?) }
    }

    /// Reads the guest architectural state that the ABI register block cannot
    /// carry back from the control block.
    ///
    /// The processor saves the complete guest state in the control block on
    /// every VM exit; the kernel only updates the ABI-visible fields. This
    /// reads the descriptor tables, the segment registers and the MSRs back so
    /// that a policy round trip (`RUN` → exit → policy → `RUN`) does not
    /// rewrite them with the boot defaults. Skipping it made the first
    /// interrupt delivered after such a round trip triple-fault the guest:
    /// the control block reloaded `IDTR` with a zero limit, so the vector
    /// could not be delivered.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU and the guest must
    /// not be running.
    pub unsafe fn refresh_system_state(&mut self) -> Result<(), VcpuError> {
        // SAFETY: caller guarantees the block is loaded and the guest inactive.
        unsafe {
            self.guest.gdtr_base = self.control.read_natural(field::GUEST_GDTR_BASE)?;
            self.guest.gdtr_limit = self.control.read_u32(field::GUEST_GDTR_LIMIT)?;
            self.guest.idtr_base = self.control.read_natural(field::GUEST_IDTR_BASE)?;
            self.guest.idtr_limit = self.control.read_u32(field::GUEST_IDTR_LIMIT)?;
            self.guest.es = self.read_segment(
                field::GUEST_ES_SELECTOR,
                field::GUEST_ES_BASE,
                field::GUEST_ES_LIMIT,
                field::GUEST_ES_ACCESS_RIGHTS,
            )?;
            self.guest.cs = self.read_segment(
                field::GUEST_CS_SELECTOR,
                field::GUEST_CS_BASE,
                field::GUEST_CS_LIMIT,
                field::GUEST_CS_ACCESS_RIGHTS,
            )?;
            self.guest.ss = self.read_segment(
                field::GUEST_SS_SELECTOR,
                field::GUEST_SS_BASE,
                field::GUEST_SS_LIMIT,
                field::GUEST_SS_ACCESS_RIGHTS,
            )?;
            self.guest.ds = self.read_segment(
                field::GUEST_DS_SELECTOR,
                field::GUEST_DS_BASE,
                field::GUEST_DS_LIMIT,
                field::GUEST_DS_ACCESS_RIGHTS,
            )?;
            self.guest.fs = self.read_segment(
                field::GUEST_FS_SELECTOR,
                field::GUEST_FS_BASE,
                field::GUEST_FS_LIMIT,
                field::GUEST_FS_ACCESS_RIGHTS,
            )?;
            self.guest.gs = self.read_segment(
                field::GUEST_GS_SELECTOR,
                field::GUEST_GS_BASE,
                field::GUEST_GS_LIMIT,
                field::GUEST_GS_ACCESS_RIGHTS,
            )?;
            self.guest.ldtr = self.read_segment(
                field::GUEST_LDTR_SELECTOR,
                field::GUEST_LDTR_BASE,
                field::GUEST_LDTR_LIMIT,
                field::GUEST_LDTR_ACCESS_RIGHTS,
            )?;
            self.guest.tr = self.read_segment(
                field::GUEST_TR_SELECTOR,
                field::GUEST_TR_BASE,
                field::GUEST_TR_LIMIT,
                field::GUEST_TR_ACCESS_RIGHTS,
            )?;
            self.guest.pat = self.control.read_u64(field::GUEST_PAT)?;
            self.guest.dr7 = self.control.read_natural(field::GUEST_DR7)?;
            self.guest.sysenter_cs = self.control.read_u32(field::GUEST_SYSENTER_CS)?;
            self.guest.sysenter_esp = self.control.read_natural(field::GUEST_SYSENTER_ESP)?;
            self.guest.sysenter_eip = self.control.read_natural(field::GUEST_SYSENTER_EIP)?;
        }
        Ok(())
    }

    /// Reads one segment register from the control block.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU.
    unsafe fn read_segment(
        &self,
        selector_field: u32,
        base_field: u32,
        limit_field: u32,
        access_rights_field: u32,
    ) -> Result<crate::s9vm::guest::Segment, VcpuError> {
        // SAFETY: caller guarantees the block is loaded; widths match.
        unsafe {
            Ok(crate::s9vm::guest::Segment {
                selector: self.control.read_u16(selector_field)?,
                base: self.control.read_natural(base_field)?,
                limit: self.control.read_u32(limit_field)?,
                access_rights: self.control.read_u32(access_rights_field)?,
            })
        }
    }

    /// Per-vCPU MSR shadow state.
    pub const fn msr(&self) -> &MsrModel {
        &self.msr
    }

    /// Mutable per-vCPU MSR shadow state, for the replay path.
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
    ) -> Result<(), VcpuError> {
        msr.validate().map_err(|_| VcpuError::InvalidCpuState)?;
        if !self.fpu.restore(fpu) {
            return Err(VcpuError::InvalidCpuState);
        }
        self.msr
            .restore(msr)
            .map_err(|_| VcpuError::InvalidCpuState)?;
        Ok(())
    }

    /// Refreshes only the segments the exit replay and the BIOS adapter read.
    ///
    /// [`Self::refresh_system_state`] costs about fifty `VMREAD`s (ten segment
    /// registers with four fields each, the descriptor tables, the task
    /// register and three MSR selectors). Legacy port exits are about 98 % of a
    /// DOS boot, and the code that runs between two exits reads the four
    /// general segments only: the selector and base of `CS`/`DS`/`ES`/`SS`.
    /// An instruction fetch needs `CS.base`, string transfers need
    /// `DS.base`/`ES.base`, the interrupt frame sits at `SS.base + SP`, and the
    /// BIOS adapter keeps the real-mode selectors of all four.
    ///
    /// Limits, access rights, the descriptor tables, the task register and the
    /// MSR selectors are still refreshed in full at slice boundaries, which is
    /// where they are pushed back into the control block.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU and the guest
    /// inactive (exit handler).
    pub unsafe fn refresh_segment_state(&mut self) -> Result<(), VcpuError> {
        // SAFETY: caller guarantees the block is loaded; widths match.
        unsafe {
            self.guest.cs.selector = self.control.read_u16(field::GUEST_CS_SELECTOR)?;
            self.guest.cs.base = self.control.read_natural(field::GUEST_CS_BASE)?;
            self.guest.ds.selector = self.control.read_u16(field::GUEST_DS_SELECTOR)?;
            self.guest.ds.base = self.control.read_natural(field::GUEST_DS_BASE)?;
            self.guest.es.selector = self.control.read_u16(field::GUEST_ES_SELECTOR)?;
            self.guest.es.base = self.control.read_natural(field::GUEST_ES_BASE)?;
            self.guest.ss.selector = self.control.read_u16(field::GUEST_SS_SELECTOR)?;
            self.guest.ss.base = self.control.read_natural(field::GUEST_SS_BASE)?;
        }
        Ok(())
    }

    /// Refreshes the guest state and control block from the MSR shadows.
    ///
    /// Must be called after a replayed `WRMSR` whose effect is
    /// [`crate::s9vm::msr::MsrWrite::Efer`], `Pat`, `SegmentBase` or `State`,
    /// before the next guest entry. `SyscallTargets`, `KERNEL_GS_BASE` and
    /// `TSC_AUX` are consumed by [`Self::program_msr_switch`] on that entry.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU and the guest must
    /// not be running.
    pub unsafe fn sync_msr_state(&mut self) -> Result<(), VcpuError> {
        let efer = self.msr.read(msr::IA32_EFER).unwrap_or(self.guest.efer);
        let pat = self.msr.pat();
        let fs_base = self.msr.fs_base();
        let gs_base = self.msr.gs_base();
        let (sysenter_cs, sysenter_esp, sysenter_eip) = self.msr.sysenter();
        let tsc_offset = self.msr.tsc_offset();
        self.tsc_offset = tsc_offset;
        self.guest.efer = efer;
        self.guest.pat = pat;
        self.guest.fs.base = fs_base;
        self.guest.gs.base = gs_base;
        self.guest.sysenter_cs = sysenter_cs as u32;
        self.guest.sysenter_esp = sysenter_esp;
        self.guest.sysenter_eip = sysenter_eip;
        // SAFETY: caller guarantees the block is loaded.
        unsafe {
            self.control.write_u64(field::TSC_OFFSET, tsc_offset)?;
            self.control.write_u64(field::GUEST_EFER, efer)?;
            self.control.write_u64(field::GUEST_PAT, pat)?;
            self.control.write_natural(field::GUEST_FS_BASE, fs_base)?;
            self.control.write_natural(field::GUEST_GS_BASE, gs_base)?;
            self.control
                .write_u32(field::GUEST_SYSENTER_CS, sysenter_cs as u32)?;
            self.control
                .write_natural(field::GUEST_SYSENTER_ESP, sysenter_esp)?;
            self.control
                .write_natural(field::GUEST_SYSENTER_EIP, sysenter_eip)?;
        }
        Ok(())
    }

    /// Second-level pointer (`EPT_POINTER` value) given to this vCPU.
    pub const fn second_level_pointer(&self) -> u64 {
        self.second_level_pointer
    }

    /// True if the guest runs with paging enabled.
    pub fn paging_enabled(&self) -> bool {
        (self.guest.cr0 & crate::s9vm::guest::CR0_PG) != 0
    }

    /// Reads a guest general-purpose register.
    ///
    /// The index follows the x86 encoding order: `0` = RAX, `1` = RCX,
    /// `2` = RDX, `3` = RBX, `4` = RSP, `5` = RBP, `6` = RSI, `7` = RDI,
    /// then `8..=15` = R8..R15.
    pub fn guest_gpr(&self, register: u8) -> u64 {
        gpr_from_frame(&self.frame, register).unwrap_or(0)
    }

    /// Writes a guest general-purpose register (encoding order).
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU and the guest must
    /// not be running: this is only called from an exit handler, before the
    /// guest is resumed.
    pub unsafe fn set_guest_gpr(&mut self, register: u8, value: u64) {
        if !gpr_into_frame(&mut self.frame, register, value) {
            return;
        }
        // SAFETY: caller contract.
        unsafe {
            if register == GPR_RSP {
                // RSP is loaded from the control block, not from the frame.
                let _ = self.control.write_natural(field::GUEST_RSP, value);
            }
        }
        if let Some(shadow) = shadow_gpr(&mut self.guest, register) {
            *shadow = value;
        }
    }

    /// Arms or disarms interrupt-window exiting.
    ///
    /// Interrupt-window exiting makes the processor exit as soon as the guest
    /// becomes able to take an interrupt (`RFLAGS.IF` set, no shadow). The
    /// kernel uses it to deliver a pending APIC vector to a guest that is
    /// currently running with interrupts disabled.
    ///
    /// Returns `true` when the control is armed as requested, `false` when the
    /// processor does not allow it: the caller then has to keep the vector
    /// pending until the guest enables interrupts on its own.
    ///
    /// # Safety
    /// The control block must be loaded on the current CPU and the guest must
    /// not be running.
    pub unsafe fn set_interrupt_window_exiting(
        &mut self,
        caps: &HwCaps,
        enabled: bool,
    ) -> Result<bool, VcpuError> {
        let primary = primary_controls(caps, enabled);
        if enabled && primary & bits::PRIMARY_INTERRUPT_WINDOW_EXITING == 0 {
            return Ok(false);
        }
        // SAFETY: caller contract.
        unsafe {
            self.control
                .write_u32(field::PRIMARY_PROC_BASED_CONTROLS, primary)?;
        }
        Ok(enabled)
    }

    /// Enables or disables pin-based external-interrupt exiting.
    ///
    /// The engine runs the guest with host interrupts disabled, so an
    /// interrupt that arrives while the guest executes cannot be delivered to
    /// the host interrupt handler. With external-interrupt exiting enabled,
    /// that pending interrupt makes *every* VM entry exit immediately. The
    /// execution loop services the pending host interrupt in a short
    /// `sti; nop; cli` window before re-entering (see
    /// [`service_pending_host_interrupts`]), so the guest makes progress; the
    /// preemption-timer bit of the same control word is preserved.
    ///
    /// # Safety
    /// The control block must be loaded and the guest must not be active.
    pub unsafe fn set_external_interrupt_exiting(
        &mut self,
        caps: &HwCaps,
        enabled: bool,
    ) -> Result<bool, VcpuError> {
        // SAFETY: caller contract.
        let current = unsafe { self.control.read_u32(field::PIN_BASED_CONTROLS)? };
        let mut pin = current & !bits::PIN_EXTERNAL_INTERRUPT_EXITING;
        if enabled {
            pin |= bits::PIN_EXTERNAL_INTERRUPT_EXITING;
            // Only the enabling path consults the capability masks: clearing a
            // control must not be undone by a "must be one" mask (the bits were
            // already validated when the control word was first written).
            pin = caps.pin_allowed.apply(pin);
            if pin & bits::PIN_EXTERNAL_INTERRUPT_EXITING == 0 {
                return Ok(false);
            }
        }
        // SAFETY: caller contract.
        unsafe {
            self.control.write_u32(field::PIN_BASED_CONTROLS, pin)?;
        }
        Ok(enabled)
    }

    /// Re-arms the VMX preemption timer with a different slice length.
    ///
    /// The value is written on every VM entry by [`Self::run`], so a shorter
    /// slice bounds how long a guest can execute without returning to the
    /// kernel. A guest that polls guest memory (for instance the BIOS tick
    /// counter in the BDA) never causes an exit on its own: without a short
    /// preemption slice such a guest is stopped only by the default slice,
    /// which is the long default slice.
    pub fn set_preemption_timer_ticks(&mut self, ticks: u32) {
        if self.preemption_timer.is_some() {
            self.preemption_timer = Some(ticks);
        }
    }

    /// Requests hardware APICv activation for this vCPU on the next
    /// configuration, with the guest local APIC id `apic_id`.
    pub fn set_apicv_hw(&mut self, enabled: bool, apic_id: u8) {
        self.apicv_requested = enabled;
        self.apicv_apic_id = apic_id;
    }

    /// Local APIC id of this vCPU (used by CPUID leaves).
    pub fn guest_apic_id(&self) -> u8 {
        self.apicv_apic_id
    }

    /// Current guest TSC offset programmed in the control block.
    pub fn tsc_offset(&self) -> u64 {
        self.tsc_offset
    }

    /// True when hardware APICv controls are effectively planned for `caps`
    /// and the backing pages have been allocated.
    pub fn apicv_hw_active(&self, caps: &HwCaps) -> bool {
        self.apicv_plan(caps).is_some()
    }

    fn apicv_plan(&self, caps: &HwCaps) -> Option<apicv_vmx::ApicvVmxPlan> {
        if !self.apicv_requested || self.virtual_apic.is_none() {
            return None;
        }
        let plan = apicv_vmx::plan(
            caps.apic_register_virt,
            caps.virtual_interrupt_delivery,
            caps.posted_interrupts,
            caps.secondary_proc_allowed.may_be_one,
            caps.pin_allowed.may_be_one,
        )?;
        if plan.posted_descriptor && self.posted_descriptor.is_none() {
            return None;
        }
        Some(plan)
    }

    /// Allocates and initializes the virtual-APIC page and posted-interrupt
    /// descriptor the first time APICv is requested and supported.
    fn prepare_apicv(&mut self, caps: &HwCaps) -> Result<(), VcpuError> {
        if !self.apicv_requested {
            return Ok(());
        }
        let Some(plan) = apicv_vmx::plan(
            caps.apic_register_virt,
            caps.virtual_interrupt_delivery,
            caps.posted_interrupts,
            caps.secondary_proc_allowed.may_be_one,
            caps.pin_allowed.may_be_one,
        ) else {
            return Ok(());
        };
        if self.virtual_apic.is_none() {
            let frame = alloc_apicv_frame().ok_or(VcpuError::OutOfMemory)?;
            let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
            let id = (u32::from(self.apicv_apic_id) << 24) as u32;
            write_le32(base, 0x20, id); // APIC ID
            write_le32(base, 0x30, 0x0005_0014); // VERSION
            write_le32(base, 0xD0, id | 0x0001_0000); // LDR
            write_le32(base, 0xE0, 0xFFFF_FFFF); // DFR flat
            write_le32(base, 0xF0, 0x0000_01FF); // SVR enabled
            self.virtual_apic = Some(frame);
        }
        if plan.posted_descriptor && self.posted_descriptor.is_none() {
            let frame = alloc_apicv_frame().ok_or(VcpuError::OutOfMemory)?;
            let descriptor = apicv::PostedInterruptDescriptor::new(
                plan.notification_vector,
                self.apicv_apic_id,
            )
            .encode();
            let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
            // SAFETY: the frame is exclusive and HHDM-mapped; descriptor is
            // 64 bytes at offset 0 (4 KiB aligned).
            unsafe {
                core::ptr::copy_nonoverlapping(descriptor.as_ptr(), base, descriptor.len());
            }
            self.posted_descriptor = Some(frame);
        }
        Ok(())
    }

    /// Physical address of the MSR bitmap (0 when not used).
    pub fn msr_bitmap_phys(&self) -> u64 {
        self.msr_bitmap
            .as_ref()
            .map(|frame| frame.start_address.as_u64())
            .unwrap_or(0)
    }

    /// Sets the guest instruction pointer.
    ///
    /// # Safety
    /// Same contract as [`Self::set_guest_gpr`].
    pub unsafe fn set_guest_rip(&mut self, rip: u64) {
        self.guest.rip = rip;
        // SAFETY: caller contract.
        unsafe {
            let _ = self.control.write_natural(field::GUEST_RIP, rip);
            // The instruction that caused the exit has completed: drop any
            // STI / MOV-SS shadow it may have left behind.
            let _ = self.clear_interrupt_shadow();
        }
    }

    /// Clears the STI / MOV-SS interrupt shadow bits of the guest.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    unsafe fn clear_interrupt_shadow(&self) -> Result<(), VcpuError> {
        let field = field::GUEST_INTERRUPTIBILITY_INFO;
        let state = unsafe { self.control.read_u32(field)? };
        if state & 0b11 != 0 {
            unsafe {
                self.control.write_u32(field, state & !0b11)?;
            }
        }
        Ok(())
    }

    /// Writes the four data/code segment selectors back into the control block.
    /// Real-mode guests only: each base is recomputed as `selector << 4`.
    ///
    /// # Safety
    /// The control block must be loaded and the guest inactive.
    pub unsafe fn set_guest_segments(
        &mut self,
        cs: u16,
        ds: u16,
        es: u16,
        ss: u16,
    ) -> Result<(), VcpuError> {
        let pairs = [
            (field::GUEST_CS_SELECTOR, field::GUEST_CS_BASE, cs),
            (field::GUEST_DS_SELECTOR, field::GUEST_DS_BASE, ds),
            (field::GUEST_ES_SELECTOR, field::GUEST_ES_BASE, es),
            (field::GUEST_SS_SELECTOR, field::GUEST_SS_BASE, ss),
        ];
        for (selector_field, base_field, selector) in pairs {
            unsafe {
                self.control.write_u16(selector_field, selector)?;
                self.control
                    .write_natural(base_field, u64::from(selector) << 4)?;
            }
        }
        self.guest.cs.selector = cs;
        self.guest.cs.base = u64::from(cs) << 4;
        self.guest.ds.selector = ds;
        self.guest.ds.base = u64::from(ds) << 4;
        self.guest.es.selector = es;
        self.guest.es.base = u64::from(es) << 4;
        self.guest.ss.selector = ss;
        self.guest.ss.base = u64::from(ss) << 4;
        Ok(())
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        // VMCLEAR is only safe when the control block is loaded and VT-x is
        // active on this CPU. A RUN always clears the VMCS before returning, so
        // the usual case here is "not loaded": the frames can then be freed.
        // If the clear fails, leak rather than reuse a VMCS the processor may
        // still have cached.
        if !self.control.is_loaded() {
            crate::sync::with_irqs_disabled(|token| {
                crate::memory::free_frame(token, self.control_frame);
                crate::memory::buddy::free(token, self.host_stack.frame, 2);
                if let Some(frame) = self.msr_bitmap.take() {
                    crate::memory::free_frame(token, frame);
                }
                if let Some(frame) = self.virtual_apic.take() {
                    crate::memory::free_frame(token, frame);
                }
                if let Some(frame) = self.posted_descriptor.take() {
                    crate::memory::free_frame(token, frame);
                }
                crate::memory::free_frame(token, self.msr_switch);
            });
        }
    }
}

/// Opens a one-instruction window so a pending host interrupt can be
/// delivered to the host while the vCPU loop keeps interrupts disabled.
pub fn service_pending_host_interrupts() {
    // SAFETY: interrupts are re-disabled on the next instruction; the exit
    // handler owns no lock that the interrupt path can take.
    unsafe {
        core::arch::asm!("sti; nop; cli", options(nostack));
    }
}

/// Index of RSP in the x86 register encoding order.
const GPR_RSP: u8 = 4;

/// Reads a general-purpose register out of the entry frame (encoding order).
fn gpr_from_frame(frame: &EnterFrame, register: u8) -> Option<u64> {
    Some(match register {
        0 => frame.rax,
        1 => frame.rcx,
        2 => frame.rdx,
        3 => frame.rbx,
        4 => frame.rsp,
        5 => frame.rbp,
        6 => frame.rsi,
        7 => frame.rdi,
        8 => frame.r8,
        9 => frame.r9,
        10 => frame.r10,
        11 => frame.r11,
        12 => frame.r12,
        13 => frame.r13,
        14 => frame.r14,
        15 => frame.r15,
        _ => return None,
    })
}

/// Writes a general-purpose register into the entry frame (encoding order).
fn gpr_into_frame(frame: &mut EnterFrame, register: u8, value: u64) -> bool {
    match register {
        0 => frame.rax = value,
        1 => frame.rcx = value,
        2 => frame.rdx = value,
        3 => frame.rbx = value,
        4 => frame.rsp = value,
        5 => frame.rbp = value,
        6 => frame.rsi = value,
        7 => frame.rdi = value,
        8 => frame.r8 = value,
        9 => frame.r9 = value,
        10 => frame.r10 = value,
        11 => frame.r11 = value,
        12 => frame.r12 = value,
        13 => frame.r13 = value,
        14 => frame.r14 = value,
        15 => frame.r15 = value,
        _ => return false,
    }
    true
}

/// Mutable view of the shadow copy of a general-purpose register.
fn shadow_gpr(guest: &mut GuestState, register: u8) -> Option<&mut u64> {
    Some(match register {
        0 => &mut guest.rax,
        1 => &mut guest.rcx,
        2 => &mut guest.rdx,
        3 => &mut guest.rbx,
        4 => &mut guest.rsp,
        5 => &mut guest.rbp,
        6 => &mut guest.rsi,
        7 => &mut guest.rdi,
        8 => &mut guest.r8,
        9 => &mut guest.r9,
        10 => &mut guest.r10,
        11 => &mut guest.r11,
        12 => &mut guest.r12,
        13 => &mut guest.r13,
        14 => &mut guest.r14,
        15 => &mut guest.r15,
        _ => return None,
    })
}

// ---------------------------------------------------------------------------
// CPU access used to build host state and switch debug registers.
// ---------------------------------------------------------------------------

/// True when the host CPU implements IA32_CSTAR (AMD only).
fn host_has_cstar() -> bool {
    matches!(
        crate::arch::x86_64::cpuid::host().vendor,
        crate::arch::x86_64::cpuid::CpuVendor::Amd
    )
}

/// True when the current CPU implements RDTSCP and IA32_TSC_AUX.
pub(crate) fn host_has_rdtscp() -> bool {
    let max = core::arch::x86_64::__cpuid(0x8000_0000).eax;
    max >= 0x8000_0001 && core::arch::x86_64::__cpuid(0x8000_0001).edx & (1 << 27) != 0
}

/// Reads DR0-DR3, DR6-DR7 and CR2 from the current CPU.
///
/// # Safety
/// CPL 0; the caller owns the current execution context.
unsafe fn read_debug_state() -> DebugState {
    // DR4/DR5 are reserved unless CR4.DE is set; never access them.
    let (d0, d1, d2, d3, d6, d7): (u64, u64, u64, u64, u64, u64);
    let cr2: u64;
    // SAFETY: debug-register reads have no side effect at CPL 0.
    unsafe {
        core::arch::asm!(
            "mov {0}, dr0",
            "mov {1}, dr1",
            "mov {2}, dr2",
            "mov {3}, dr3",
            "mov {4}, dr6",
            "mov {5}, dr7",
            "mov {6}, cr2",
            out(reg) d0,
            out(reg) d1,
            out(reg) d2,
            out(reg) d3,
            out(reg) d6,
            out(reg) d7,
            out(reg) cr2,
            options(nomem, nostack, preserves_flags),
        );
    }
    DebugState {
        dr: [d0, d1, d2, d3, 0, 0, d6, d7],
        cr2,
    }
}

/// Loads DR0-DR3, DR6-DR7 and CR2 on the current CPU.
///
/// # Safety
/// CPL 0; the caller restores the previous host state before interrupts run.
unsafe fn write_debug_state(state: &DebugState) {
    // SAFETY: function contract. DR7 is written last so addresses become live
    // only after the complete guest state is installed.
    unsafe {
        core::arch::asm!(
            "mov dr0, {0}",
            "mov dr1, {1}",
            "mov dr2, {2}",
            "mov dr3, {3}",
            "mov dr6, {4}",
            "mov cr2, {6}",
            "mov dr7, {5}",
            in(reg) state.dr[0],
            in(reg) state.dr[1],
            in(reg) state.dr[2],
            in(reg) state.dr[3],
            in(reg) state.dr[6],
            in(reg) state.dr[7],
            in(reg) state.cr2,
            options(nomem, nostack, preserves_flags),
        );
    }
}

fn read_cr0() -> u64 {
    let value: u64;
    // SAFETY: read of a control register.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}

fn read_cr3() -> u64 {
    let value: u64;
    // SAFETY: read of a control register.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}

fn read_cr4() -> u64 {
    let value: u64;
    // SAFETY: read of a control register.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) value, options(nomem, nostack, preserves_flags))
    };
    value
}

/// Reads the global descriptor table base (`sgdt`).
fn read_gdtr() -> (u64, u16) {
    let mut descriptor = [0u8; 10];
    // SAFETY: `sgdt` writes 10 bytes into a local buffer.
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) descriptor.as_mut_ptr(), options(nostack));
    }
    let limit = u16::from_le_bytes([descriptor[0], descriptor[1]]);
    let base = u64::from_le_bytes([
        descriptor[2],
        descriptor[3],
        descriptor[4],
        descriptor[5],
        descriptor[6],
        descriptor[7],
        descriptor[8],
        descriptor[9],
    ]);
    (base, limit)
}

/// Reads the interrupt descriptor table base (`sidt`).
fn read_idtr() -> (u64, u16) {
    let mut descriptor = [0u8; 10];
    // SAFETY: `sidt` writes 10 bytes into a local buffer.
    unsafe {
        core::arch::asm!("sidt [{}]", in(reg) descriptor.as_mut_ptr(), options(nostack));
    }
    let limit = u16::from_le_bytes([descriptor[0], descriptor[1]]);
    let base = u64::from_le_bytes([
        descriptor[2],
        descriptor[3],
        descriptor[4],
        descriptor[5],
        descriptor[6],
        descriptor[7],
        descriptor[8],
        descriptor[9],
    ]);
    (base, limit)
}

/// Base of a TSS descriptor from its selector (GDT).
fn tr_base(selector: u16) -> u64 {
    if selector == 0 {
        return 0;
    }
    let index = (selector >> 3) as usize;
    let (gdt_base, _) = read_gdtr();
    let entry = (gdt_base as *const u8).wrapping_add(index * 8);
    // SAFETY: the TR selector designates a valid entry of the current GDT.
    unsafe {
        let low = core::ptr::read_volatile(entry as *const u64);
        let upper = core::ptr::read_volatile(entry.add(8) as *const u32);
        // 64-bit TSS: base split into four pieces (see SDM).
        ControlBlock::decode_tss_base(low, upper)
    }
}
