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

//! Task State Segment (TSS) for Strat9-OS
//!
//! The TSS is required for:
//! - Interrupt Stack Table (IST) entries for safe exception handling
//! - Ring 3 -> Ring 0 stack switching (privilege_stack_table[0] = rsp0)

use core::{
    panic::Location,
    sync::atomic::{AtomicBool, Ordering},
};
use x86_64::{structures::tss::TaskStateSegment, VirtAddr};

#[repr(C, packed)]
struct DescriptorTableRegister {
    limit: u16,
    base: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct LoadedTssInfo {
    pub tr_selector: u16,
    pub tss_base: u64,
    pub rsp0: u64,
}

/// IST index used for the double fault handler
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;

/// IST index used for the NMI handler.
///
/// NMIs are not maskable and can fire at any instruction boundary, including
/// the window where a syscall exit has already loaded the user RSP while still
/// in Ring 0 (`pop rsp` before `sysretq`). Without a dedicated stack the NMI
/// handler would run on that user-controlled stack, which is both a
/// denial-of-service (SMAP fault -> double fault) and a stack-tampering risk.
pub const NMI_IST_INDEX: u16 = 1;

/// Number of IST entries provisioned per CPU.
const IST_COUNT: usize = 2;

/// IST stack size (20 KB)
const IST_STACK_SIZE: usize = 4096 * 5;

/// Static IST stacks (per-CPU, per-IST entry), 16-byte aligned so exception
/// entry can safely execute SSE-free ABI code that still expects aligned rsp.
#[repr(align(16))]
struct IstStacks(
    [[[u8; IST_STACK_SIZE]; IST_COUNT]; crate::arch::x86_64::percpu::MAX_CPUS],
);
static mut IST_STACKS: IstStacks = IstStacks(
    [[[0; IST_STACK_SIZE]; IST_COUNT]; crate::arch::x86_64::percpu::MAX_CPUS],
);

/// Per-CPU TSS slot.
///
/// `UnsafeCell` provides the interior mutability: each CPU initializes and
/// updates only its own slot, while other CPUs may read `rsp0` for diagnostics.
struct TssSlot(core::cell::UnsafeCell<TaskStateSegment>);

// SAFETY: the only cross-CPU accesses are:
// - `kernel_stack_for(cpu)` / `loaded_tss_info()` reads of a single aligned u64;
// - `set_kernel_stack_for(cpu)` writes by the owning CPU with IRQs disabled.
// A concurrent read/write of one aligned u64 is atomic at the hardware level,
// and the scheduler serializes switches on the owning CPU.
unsafe impl Sync for TssSlot {}

impl TssSlot {
    const fn new() -> Self {
        Self(core::cell::UnsafeCell::new(TaskStateSegment::new()))
    }

    /// Shared access.
    ///
    /// # Safety
    /// The caller must not hold a mutable reference to this slot, and must
    /// keep the returned reference short-lived (the owning CPU may update the
    /// TSS at any context switch).
    unsafe fn get(&self) -> &TaskStateSegment {
        // SAFETY: upheld by the caller.
        unsafe { &*self.0.get() }
    }

    /// Exclusive access for the owning CPU.
    ///
    /// # Safety
    /// No other reference to this slot may be used concurrently.
    unsafe fn get_mut(&self) -> &mut TaskStateSegment {
        // SAFETY: upheld by the caller.
        unsafe { &mut *self.0.get() }
    }
}

/// Per-CPU TSS storage
static TSS: [TssSlot; crate::arch::x86_64::percpu::MAX_CPUS] =
    [const { TssSlot::new() }; crate::arch::x86_64::percpu::MAX_CPUS];

static TSS_INIT: [AtomicBool; crate::arch::x86_64::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; crate::arch::x86_64::percpu::MAX_CPUS];

/// Initialize the TSS with IST entries
///
/// Must be called before `gdt::init()` since the GDT references the TSS.
pub fn init() {
    init_cpu(0);
}

/// Initialize the TSS for a given CPU index.
pub fn init_cpu(cpu_index: usize) {
    // Bounds check: prevent OOB access into static arrays before any unsafe.
    assert!(
        cpu_index < crate::arch::x86_64::percpu::MAX_CPUS,
        "TSS init_cpu: cpu_index {} >= MAX_CPUS {}",
        cpu_index,
        crate::arch::x86_64::percpu::MAX_CPUS,
    );
    // SAFETY: Called during init (BSP) or AP bring-up before interrupts are enabled on that CPU.
    unsafe {
        let tss = TSS[cpu_index].get_mut();
        for ist_index in 0..IST_COUNT {
            let stack_ptr = &raw const IST_STACKS.0[cpu_index][ist_index] as *const u8;
            let stack_end = VirtAddr::from_ptr(stack_ptr) + IST_STACK_SIZE as u64;
            tss.interrupt_stack_table[ist_index] = stack_end;
        }

        TSS_INIT[cpu_index].store(true, Ordering::Release);

        // Raw e9 output : format_args! + Port write hangs before IDT is loaded.
        for &b in b"TSS init OK\n" {
            core::arch::asm!("out 0xe9, al", in("al") b, options(nomem, nostack));
        }
    }
}

/// Get a reference to the TSS for a given CPU index (for GDT descriptor creation).
pub fn tss_for(cpu_index: usize) -> &'static TaskStateSegment {
    assert!(
        cpu_index < crate::arch::x86_64::percpu::MAX_CPUS,
        "tss_for: cpu_index {} >= MAX_CPUS",
        cpu_index,
    );
    if !TSS_INIT[cpu_index].load(Ordering::Acquire) {
        panic!("TSS for CPU{} not initialized", cpu_index);
    }
    // SAFETY: TSS was initialized in init_cpu and lives for 'static. The
    // reference is only consumed immediately to build the GDT descriptor;
    // the owning CPU's later rsp0 updates go through TssSlot::get_mut with
    // IRQs disabled, after this reference is gone.
    unsafe { TSS[cpu_index].get() }
}

/// Load TSS.RSP0 without assuming 8-byte alignment.
///
/// `TaskStateSegment` is `repr(C, packed(4))` (the architectural TSS puts
/// RSP0 at offset 4), so a plain `read_volatile` on a `u64` pointer violates
/// its alignment precondition. Use a single unaligned `mov`.
#[inline]
unsafe fn load_rsp0_slot(slot: *const u64) -> u64 {
    let value: u64;
    core::arch::asm!(
        "mov {value}, qword ptr [{slot}]",
        value = out(reg) value,
        slot = in(reg) slot,
        options(nostack, preserves_flags, readonly),
    );
    value
}
/// Store TSS.RSP0 without assuming 8-byte alignment.
#[inline]
unsafe fn store_rsp0_slot(slot: *mut u64, value: u64) {
    core::arch::asm!(
        "mov qword ptr [{slot}], {value}",
        slot = in(reg) slot,
        value = in(reg) value,
        options(nostack, preserves_flags),
    );
}
/// Return TSS.rsp0 for a specific CPU, if its TSS is initialized.
pub fn kernel_stack_for(cpu_index: usize) -> Option<VirtAddr> {
    if cpu_index >= crate::arch::x86_64::percpu::MAX_CPUS {
        return None;
    }
    if !TSS_INIT[cpu_index].load(Ordering::Acquire) {
        return None;
    }
    // Read the single 64-bit slot through raw pointers instead of creating
    // a shared reference while the owning CPU may write it.
    let slot = unsafe {
        &raw const (*TSS[cpu_index].0.get()).privilege_stack_table[0]
    };
    let rsp0 = unsafe { load_rsp0_slot(slot as *const u64) };
    Some(VirtAddr::new(rsp0))
}

/// Read the TSS currently loaded in TR by decoding the live GDT entry.
pub fn loaded_tss_info() -> Option<LoadedTssInfo> {
    let mut gdtr = DescriptorTableRegister { limit: 0, base: 0 };
    let tr_selector: u16;
    // SAFETY: `sgdt`/`str` are privileged register reads with no side effect.
    unsafe {
        core::arch::asm!(
            "sgdt [{}]",
            in(reg) &mut gdtr,
            options(nostack, preserves_flags),
        );
        core::arch::asm!(
            "str {0:x}",
            out(reg) tr_selector,
            options(nostack, nomem, preserves_flags),
        );
    }

    if tr_selector == 0 {
        return None;
    }

    let entry_offset = (tr_selector & !0x7) as usize;
    if entry_offset + 16 > gdtr.limit as usize + 1 {
        return None;
    }

    // SAFETY: The GDTR base/limit were read from the CPU and bounds-checked above.
    let (low, high) = unsafe {
        let entry_ptr = (gdtr.base + entry_offset as u64) as *const u64;
        (
            core::ptr::read_unaligned(entry_ptr),
            core::ptr::read_unaligned(entry_ptr.add(1)),
        )
    };

    let base_low =
        ((low >> 16) & 0xFFFF) | (((low >> 32) & 0xFF) << 16) | (((low >> 56) & 0xFF) << 24);
    let tss_base = base_low | (high << 32);
    if tss_base == 0 {
        return None;
    }

    // SAFETY: The live TSS base comes from the CPU's TSS descriptor.
    let rsp0 = unsafe {
        let tss = &*(tss_base as *const TaskStateSegment);
        tss.privilege_stack_table[0].as_u64()
    };

    Some(LoadedTssInfo {
        tr_selector,
        tss_base,
        rsp0,
    })
}

/// Update TSS.rsp0 : the kernel stack pointer used when transitioning
/// from Ring 3 to Ring 0 on interrupt/syscall.
///
/// Called on every context switch to point to the new task's kernel stack top.
#[track_caller]
pub fn set_kernel_stack(stack_top: VirtAddr) {
    let cpu_index = crate::arch::x86_64::percpu::current_cpu_index();
    set_kernel_stack_for(cpu_index, stack_top);
}

/// Update TSS.rsp0 for a specific CPU index.
#[track_caller]
pub fn set_kernel_stack_for(cpu_index: usize, stack_top: VirtAddr) {
    if cpu_index >= crate::arch::x86_64::percpu::MAX_CPUS {
        log::warn!("set_kernel_stack_for: cpu_index {} out of range", cpu_index);
        return;
    }
    // SAFETY: privilege_stack_table[0] is a VirtAddr (u64), writes are atomic on x86_64.
    // Called with interrupts disabled or from the scheduler with lock held.
    if !TSS_INIT[cpu_index].load(Ordering::Acquire) {
        return;
    }
    let caller = Location::caller();
    // SAFETY: only the owning CPU updates its own slot, with IRQs disabled or
    // from the scheduler with the LOCAL lock held. Use raw field access to
    // avoid creating a `&mut TaskStateSegment` while other CPUs read rsp0
    // through raw pointers.
    let slot = unsafe {
        &raw mut (*TSS[cpu_index].0.get()).privilege_stack_table[0]
    };
    unsafe {
        let old_stack_top = load_rsp0_slot(slot as *const u64);
        store_rsp0_slot(slot as *mut u64, stack_top.as_u64());
        if crate::debug_cfg::E9_TRACE_TSS {
            crate::e9_println!(
                "[tss-set] cpu={} old={:#x} new={:#x} caller={}:{}",
                cpu_index,
                old_stack_top,
                stack_top.as_u64(),
                caller.file(),
                caller.line()
            );
        }
    }
}
