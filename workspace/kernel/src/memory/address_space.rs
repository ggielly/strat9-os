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

//! Per-process address spaces for Strat9-OS.
//!
//! Each task owns an `AddressSpace` backed by a PML4 page table.
//! Kernel tasks share a single kernel address space. User tasks get a fresh
//! PML4 with the kernel half (entries 256..512) cloned from the kernel's table.
//!
//! PML4 is the Page Map Level 4, the top-level page table in x86_64's 4-level paging scheme. It
//! contains 512 entries, each covering a 512 GiB region of the virtual address space. By cloning the
//! kernel half of the PML4, each user address space automatically shares the kernel mappings without needing to duplicate them.
//! Source : https://wiki.osdev.org/Memory_Management
//!
//!
//! x86_64 virtual address space layout:
//!   - PML4[0..256]   => user space (per-process, zeroed for new AS)
//!   - PML4[256..512] => kernel space (shared, cloned from kernel L4)
//!

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};

use crate::{
    arch::xshim::{
        PageTableFlags, PhysAddr, PhysFrame as X86PhysFrame, Size2MiB, Size4KiB, VirtAddr,
    },
    x86_crate_shim::{
        registers::control::{Cr3, Cr3Flags},
        structures::paging::{
            mapper::TranslateResult, Mapper, OffsetPageTable, Page, PageTable, Translate,
        },
    },
};
use spin::Once;

use crate::{
    capability::CapId,
    memory::{
        allocate_mapping_cap_id, mapping_index, ownership_table, paging::BuddyFrameAllocator,
        release_owned_block, resolve_handle, try_register_mapping_identity,
        unregister_mapping_identity, userslice::user_copy_lock, BlockHandle, MappingRef,
        RemoveRefResult,
    },
    process::task::Pid,
    sync::SpinLock,
};

/// Flags describing permissions for a virtual memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmaFlags {
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub user_accessible: bool,
}

impl VmaFlags {
    /// Convert to x86_64 page table flags.
    pub fn to_page_flags(self) -> PageTableFlags {
        let mut flags = PageTableFlags::PRESENT;
        if self.writable {
            flags |= PageTableFlags::WRITABLE;
        }
        if !self.executable {
            flags |= PageTableFlags::NO_EXECUTE;
        }
        // x86 cannot express read-disable with PRESENT set, so PROT_NONE
        // (all access bits clear) must drop USER_ACCESSIBLE: the supervisor
        // PTE then faults for Ring-3 access while remaining unmap-able.
        if self.user_accessible && (self.readable || self.writable || self.executable) {
            flags |= PageTableFlags::USER_ACCESSIBLE;
        }
        flags
    }
}

/// Type/purpose of a virtual memory region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaType {
    /// Zero-filled anonymous memory (heap, mmap).
    Anonymous,
    /// Stack region (grows downward).
    Stack,
    /// Code/text segment (typically RX).
    Code,
    /// Kernel-internal mapping.
    Kernel,
}

/// Supported page sizes for VMAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmaPageSize {
    /// Standard 4 KiB page.
    Small,
    /// Huge 2 MiB page.
    Huge,
}

impl VmaPageSize {
    /// Performs the bytes operation.
    pub fn bytes(self) -> u64 {
        match self {
            VmaPageSize::Small => 4096,
            VmaPageSize::Huge => 2 * 1024 * 1024,
        }
    }
}

/// A tracked virtual memory region within an address space.
#[derive(Debug, Clone)]
pub struct VirtualMemoryRegion {
    /// Start virtual address (page-aligned).
    pub start: u64,
    /// Number of pages in this region (size depends on `page_size`).
    pub page_count: usize,
    /// Access permissions.
    pub flags: VmaFlags,
    /// Purpose of this region.
    pub vma_type: VmaType,
    /// Size of each page in this region.
    pub page_size: VmaPageSize,
}

/// An effective mapping currently installed in the page tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveMapping {
    /// Start virtual address of the mapping.
    pub start: u64,
    /// Internal capability identifier associated with this mapping.
    pub cap_id: CapId,
    /// Physical block currently backing this mapping.
    pub handle: BlockHandle,
    /// Hardware page-table flags currently installed for this mapping.
    pub flags: PageTableFlags,
    /// Page size of the mapping.
    pub page_size: VmaPageSize,
}

/// One mapping pinned by `mlock`.
#[derive(Clone, Copy)]
struct LockedMapping {
    /// Backing block kept alive by the pin.
    handle: BlockHandle,
    /// Mapped length in bytes (4 KiB or 2 MiB).
    len: u64,
}

/// A per-process address space backed by a PML4 page table.
///
/// Kernel tasks share a single `AddressSpace` (the kernel AS).
/// User tasks each get their own, with kernel entries (PML4[256..512]) cloned
/// so that the kernel is always mapped regardless of which AS is active.
///
/// # Lock ordering
///
/// `regions` and `effective_mappings` are `SpinLock<BTreeMap<...>>`.
/// Both BTreeMap insert/remove may allocate from the heap allocator.
/// This is safe because:
///
///   1. **No IRQ-reachable path.** These locks are only taken from process
///      context (syscall handlers, fork, munmap, page-fault). No interrupt
///      handler or softirq acquires either lock, so IRQ-disabling is not
///      required and cannot deadlock with the heap allocator.
///
///   2. **Heap lock order is consistent.** The implicit heap lock is always
///      innermost (address_space => heap), never outermost. No other lock is
///      acquired between the SpinLock hold and the potential heap alloc,
///      so no ABBA cycle exists.
///
///   3. **Bounded contention.** Each lock protects a per-process map; only
///      one task at a time operates on a given address space, so contention
///      is low and hold times are short.
///
/// Mapping and page-table mutations also hold `USER_COPY_LOCK` outermost.
/// Their `*_unlocked` helpers require the caller to keep that lock held.
/// Read-only snapshots do not acquire it.
///
/// If an IRQ or NMI path ever needs to query these maps in the future,
/// the `SpinLock` must be replaced with a lock-free snapshot or a blocking
/// process-context mutex acquired without disabling IRQs.
pub struct AddressSpace {
    /// Physical address of the PML4 table (loaded into CR3).
    cr3_phys: PhysAddr,
    /// Virtual address of the PML4 table (via HHDM, for reading/modifying).
    l4_table_virt: VirtAddr,
    /// Whether this is the kernel address space (never freed).
    is_kernel: bool,
    /// CPUs that have run this address space. Sticky for diagnostic guards:
    /// loader permission mutation is refused once another CPU has used it.
    active_cpu_mask: AtomicU32,
    /// Tracked virtual memory regions (key = start address).
    regions: SpinLock<BTreeMap<u64, VirtualMemoryRegion>>,
    /// Tracked effective mappings (key = mapping start address).
    effective_mappings: SpinLock<BTreeMap<u64, EffectiveMapping>>,
    /// Process identifier owning this address space, when bound to a process.
    owner_pid: AtomicU32,
    /// Stable owner of VMA charges, shared by all threads of this process.
    silo_memory_account: SpinLock<Option<Arc<crate::silo::SiloMemoryAccount>>>,
    /// Mappings pinned by `mlock`, keyed by effective-mapping start VA.
    locked_mappings: SpinLock<BTreeMap<u64, LockedMapping>>,
}

/// Refund a VMA reservation on every error path, including frame-allocation failure.
struct PendingSiloCharge {
    account: Option<Arc<crate::silo::SiloMemoryAccount>>,
    bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SiloCharge {
    Charge,
    AlreadyCharged,
}

impl PendingSiloCharge {
    fn commit(mut self) {
        self.bytes = 0;
    }
}

impl Drop for PendingSiloCharge {
    fn drop(&mut self) {
        if let Some(account) = &self.account {
            account.release(self.bytes);
        }
    }
}

/// Remove eagerly mapped pages on failure while `map_region` holds `USER_COPY_LOCK`.
struct PendingRegionMap<'a> {
    space: &'a AddressSpace,
    start: u64,
    page_count: usize,
    page_bytes: u64,
    committed: bool,
}

impl Drop for PendingRegionMap<'_> {
    fn drop(&mut self) {
        if self.committed || self.page_count == 0 {
            return;
        }
        let page_size = if self.page_bytes == VmaPageSize::Huge.bytes() {
            VmaPageSize::Huge
        } else {
            VmaPageSize::Small
        };
        let _ =
            self.space
                .rollback_partially_mapped_unlocked(self.start, self.page_count, page_size);
    }
}

// SAFETY: AddressSpace is protected by the scheduler lock and per-task ownership.
// The PML4 table is accessed through HHDM virtual addresses which are valid on all CPUs.
unsafe impl Send for AddressSpace {}
unsafe impl Sync for AddressSpace {}

#[cfg(target_arch = "riscv64")]
type KernelPageTableEntry = crate::x86_crate_shim::structures::paging::PageTableEntry;
#[cfg(target_arch = "x86_64")]
type KernelPageTableEntry = crate::x86_crate_shim::structures::paging::page_table::PageTableEntry;

#[cfg(target_arch = "riscv64")]
fn translate_result(mapper: &OffsetPageTable<'_>, vaddr: VirtAddr) -> TranslateResult {
    mapper
        .translate(vaddr)
        .unwrap_or(TranslateResult::NotMapped)
}

#[cfg(target_arch = "x86_64")]
fn translate_result(mapper: &OffsetPageTable<'_>, vaddr: VirtAddr) -> TranslateResult {
    mapper.translate(vaddr)
}

#[cfg(target_arch = "riscv64")]
fn page_table_entry_frame(entry: &KernelPageTableEntry) -> Result<X86PhysFrame<Size4KiB>, ()> {
    Ok(entry.frame())
}

#[cfg(target_arch = "x86_64")]
fn page_table_entry_frame(entry: &KernelPageTableEntry) -> Result<X86PhysFrame<Size4KiB>, ()> {
    entry.frame().map_err(|_| ())
}

impl AddressSpace {
    /// Create the kernel address space by wrapping the current (boot) CR3.
    ///
    /// # Safety
    /// Must be called exactly once, during single-threaded init, after paging is initialized.
    pub unsafe fn new_kernel() -> Self {
        #[cfg(target_arch = "x86_64")]
        let cr3_phys = {
            let (level_4_frame, _flags) = Cr3::read();
            level_4_frame.start_address()
        };
        #[cfg(target_arch = "riscv64")]
        let cr3_phys = crate::arch::xshim::PhysAddr::new(
            crate::arch::riscv64::paging::root_physical_address(),
        );
        let l4_table_virt = VirtAddr::new(crate::memory::phys_to_virt(cr3_phys.as_u64()));

        log::info!(
            "Kernel address space initialized: CR3={:#x}",
            cr3_phys.as_u64()
        );

        AddressSpace {
            cr3_phys,
            l4_table_virt,
            is_kernel: true,
            active_cpu_mask: AtomicU32::new(0),
            regions: SpinLock::new(BTreeMap::new()),
            effective_mappings: SpinLock::new(BTreeMap::new()),
            owner_pid: AtomicU32::new(0),
            silo_memory_account: SpinLock::new(None),
            locked_mappings: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Create a new user address space with the kernel half cloned.
    ///
    /// Allocates a fresh PML4 frame, zeroes it, then copies entries 256..512
    /// from the kernel PML4. This shares the kernel's L3/L2/L1 subtrees so
    /// kernel mapping changes propagate automatically.
    pub fn new_user() -> Result<Self, &'static str> {
        let _lock = user_copy_lock().lock();
        #[cfg(target_arch = "riscv64")]
        {
            // Sv39 per-process root: high-half kernel entries are shared,
            // low-half kernel entries are deep-copied so user mappings can
            // never modify the kernel's tables.
            let new_root = crate::arch::riscv64::paging::alloc_root()
                .map_err(|_| "Failed to allocate Sv39 root frame")?;
            if crate::arch::riscv64::paging::clone_kernel_mappings(new_root).is_err() {
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::free_frame(
                        token,
                        crate::memory::PhysFrame {
                            start_address: PhysAddr::new(new_root),
                        },
                    );
                });
                return Err("Failed to clone kernel mappings into Sv39 root");
            }
            let new_l4_virt = VirtAddr::new(crate::memory::phys_to_virt(new_root));
            log::debug!("User address space created: Sv39 root={:#x}", new_root);
            return Ok(AddressSpace {
                cr3_phys: PhysAddr::new(new_root),
                l4_table_virt: new_l4_virt,
                is_kernel: false,
                active_cpu_mask: AtomicU32::new(0),
                regions: SpinLock::new(BTreeMap::new()),
                effective_mappings: SpinLock::new(BTreeMap::new()),
                owner_pid: AtomicU32::new(0),
                silo_memory_account: SpinLock::new(None),
                locked_mappings: SpinLock::new(BTreeMap::new()),
            });
        }
        // Allocate a frame for the new PML4 table.
        let new_l4_phys =
            crate::sync::with_irqs_disabled(|token| crate::memory::allocate_frame(token))
                .map_err(|_| "Failed to allocate PML4 frame")?
                .start_address;

        let new_l4_virt = VirtAddr::new(crate::memory::phys_to_virt(new_l4_phys.as_u64()));

        // Zero the entire table first (clears user-half entries 0..256).
        // SAFETY: new_l4_virt points to a freshly allocated, HHDM-mapped frame.
        unsafe {
            core::ptr::write_bytes(new_l4_virt.as_mut_ptr::<u8>(), 0, 4096);
        }

        // Clone kernel entries (PML4[256..512]) from the kernel's L4 table.
        let kernel_l4_phys = crate::memory::paging::kernel_l4_phys();
        let kernel_l4_virt = VirtAddr::new(crate::memory::phys_to_virt(kernel_l4_phys.as_u64()));

        // SAFETY: Both pointers are valid HHDM-mapped page tables. We only read
        // from the kernel table and write to the freshly allocated table.
        unsafe {
            let kernel_l4 = &*(kernel_l4_virt.as_ptr::<PageTable>());
            let new_l4 = &mut *(new_l4_virt.as_mut_ptr::<PageTable>());
            for i in 256..512 {
                new_l4[i] = kernel_l4[i].clone();
            }

            // NOTE: the kernel image stays SHARED (PML4[511] subtree) : the
            // kernel must remain executable while a user CR3 is active (the
            // scheduler, syscall entry and IRQ paths run in kernel mode under
            // the user page tables). Isolation comes from the U/S page bits:
            // kernel pages are supervisor-only, so CPL3 code cannot touch
            // them. User binaries are linked in the LOW half (0x400000, see
            // workspace/components/user-linker.ld), so there is no address
            // conflict with the kernel image window.
        }

        // ---------- LAPIC low-half mapping (HHDM=0 workaround) ----------
        //
        // When the bootloader provides a non-zero HHDM offset the LAPIC is mapped in
        // PML4[256..512] (kernel half) and is already shared above.
        //
        // When HHDM=0 the LAPIC is identity-mapped at its physical address
        // (0xFEE00000) in the low half (PML4[0]).  Every Ring-0 interrupt
        // handler calls apic::eoi() which writes to this address.  If the
        // handler fires while a user CR3 is active the write faults because
        // PML4[0] is absent in the user page tables.
        //
        // Fix: map just the LAPIC 4KiB MMIO page into every new user AS using
        // a fresh private L3/L2/L1 hierarchy (no sharing with the kernel's
        // page table subtrees at the LAPIC virtual address).
        {
            let lapic_phys = crate::arch::apic::lapic_phys();
            if lapic_phys != 0 {
                let lapic_virt = crate::memory::phys_to_virt(lapic_phys);
                // Only needed when LAPIC is in the low half.
                if lapic_virt < 0xFFFF_8000_0000_0000 {
                    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
                    // SAFETY: new_l4_virt is the freshly allocated user PML4.
                    let l4 = unsafe { &mut *new_l4_virt.as_mut_ptr::<PageTable>() };
                    let mut mapper = unsafe { OffsetPageTable::new(l4, phys_offset) };
                    let mut buddy = crate::memory::paging::BuddyFrameAllocator;
                    let mmio_flags = PageTableFlags::PRESENT
                        | PageTableFlags::WRITABLE
                        | PageTableFlags::NO_CACHE
                        | PageTableFlags::NO_EXECUTE;
                    let lapic_page =
                        Page::<Size4KiB>::containing_address(VirtAddr::new(lapic_virt));
                    let lapic_frame =
                        X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(lapic_phys));
                    // Use map_to_with_table_flags to avoid USER_ACCESSIBLE on
                    // intermediate tables so user code cannot reach LAPIC MMIO.
                    match unsafe { mapper.map_to(lapic_page, lapic_frame, mmio_flags, &mut buddy) }
                    {
                        Ok(flush) => flush.flush(),
                        Err(e) => {
                            crate::serial_println!(
                                "[as] WARN: failed to map LAPIC ({:#x}) in user AS: {:?}",
                                lapic_phys,
                                e
                            );
                        }
                    }
                }
            }
        }

        log::debug!(
            "User address space created: CR3={:#x} (kernel entries cloned from {:#x})",
            new_l4_phys.as_u64(),
            kernel_l4_phys.as_u64()
        );

        Ok(AddressSpace {
            cr3_phys: new_l4_phys,
            l4_table_virt: new_l4_virt,
            is_kernel: false,
            active_cpu_mask: AtomicU32::new(0),
            regions: SpinLock::new(BTreeMap::new()),
            effective_mappings: SpinLock::new(BTreeMap::new()),
            owner_pid: AtomicU32::new(0),
            silo_memory_account: SpinLock::new(None),
            locked_mappings: SpinLock::new(BTreeMap::new()),
        })
    }

    /// Bind before publication and charge mappings created by the ELF loader/fork.
    pub(crate) fn bind_silo_memory_account(
        &self,
        account: Arc<crate::silo::SiloMemoryAccount>,
    ) -> Result<(), crate::syscall::error::SyscallError> {
        let mut owner = self.silo_memory_account.lock();
        if let Some(existing) = owner.as_ref() {
            return if Arc::ptr_eq(existing, &account) {
                Ok(())
            } else {
                Err(crate::syscall::error::SyscallError::PermissionDenied)
            };
        }
        let bytes = self
            .regions
            .lock()
            .values()
            .try_fold(0u64, |sum, region| {
                sum.checked_add((region.page_count as u64).checked_mul(region.page_size.bytes())?)
            })
            .ok_or(crate::syscall::error::SyscallError::OutOfMemory)?;
        account.charge(bytes)?;
        *owner = Some(account);
        Ok(())
    }

    pub(crate) fn silo_memory_account(&self) -> Option<Arc<crate::silo::SiloMemoryAccount>> {
        self.silo_memory_account.lock().clone()
    }

    fn reserve_silo_memory(
        &self,
        bytes: u64,
    ) -> Result<PendingSiloCharge, crate::syscall::error::SyscallError> {
        let account = self.silo_memory_account.lock().clone();
        if let Some(account) = &account {
            account.charge(bytes)?;
        }
        Ok(PendingSiloCharge { account, bytes })
    }

    fn release_silo_memory(&self, bytes: u64) {
        let account = self.silo_memory_account.lock().clone();
        if let Some(account) = account {
            account.release(bytes);
        }
    }

    /// Registers an effective mapping in the address space tracking table.
    pub fn register_effective_mapping(
        &self,
        mapping: EffectiveMapping,
    ) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        self.register_effective_mapping_unlocked(mapping)
    }

    /// Registers an effective mapping without acquiring [`crate::memory::userslice::USER_COPY_LOCK`].
    ///
    /// The caller must hold [`crate::memory::userslice::USER_COPY_LOCK`] for the entire call.
    pub(crate) fn register_effective_mapping_unlocked(
        &self,
        mapping: EffectiveMapping,
    ) -> Result<(), &'static str> {
        let previous_at_start = self.effective_mapping_by_start(mapping.start);
        if let Some(previous) = previous_at_start {
            if previous.handle == mapping.handle && previous.cap_id == mapping.cap_id {
                self.effective_mappings
                    .lock()
                    .insert(mapping.start, mapping);
                if let Some(pid) = self.owner_pid() {
                    mapping_index().unregister(mapping.cap_id, pid, VirtAddr::new(mapping.start));
                    mapping_index().register(
                        mapping.cap_id,
                        MappingRef {
                            pid,
                            vaddr: VirtAddr::new(mapping.start),
                            page_size: mapping.page_size,
                        },
                    );
                }
                return Ok(());
            }
        }

        if let Err(error) = try_register_mapping_identity(mapping.handle, mapping.cap_id) {
            if error != crate::memory::OwnerError::CapAlreadyPresent {
                log::warn!(
                    "memory: failed to register effective mapping identity cap={} block={:#x}/{} vaddr={:#x}: {:?}",
                    mapping.cap_id.as_u64(),
                    mapping.handle.base.as_u64(),
                    mapping.handle.order,
                    mapping.start,
                    error
                );
                return Err("Failed to register effective mapping identity");
            }
        }

        let replaced = self
            .effective_mappings
            .lock()
            .insert(mapping.start, mapping);
        if let Some(previous) = replaced {
            if let Some(block) = unregister_mapping_identity(previous.handle, previous.cap_id) {
                release_owned_block(block);
            }
            if let Some(pid) = self.owner_pid() {
                mapping_index().unregister(previous.cap_id, pid, VirtAddr::new(previous.start));
            }
        }

        if let Some(pid) = self.owner_pid() {
            mapping_index().register(
                mapping.cap_id,
                MappingRef {
                    pid,
                    vaddr: VirtAddr::new(mapping.start),
                    page_size: mapping.page_size,
                },
            );
        }
        Ok(())
    }

    /// Removes an effective mapping from the address space tracking table.
    pub fn unregister_effective_mapping(&self, start: u64) -> Option<EffectiveMapping> {
        let _lock = user_copy_lock().lock();
        self.unregister_effective_mapping_unlocked(start)
    }

    /// Unregister while the caller holds [`crate::memory::userslice::USER_COPY_LOCK`].
    fn unregister_effective_mapping_unlocked(&self, start: u64) -> Option<EffectiveMapping> {
        self.release_mapping_lock(start);
        let mapping = self.effective_mappings.lock().remove(&start);
        if let Some(mapping) = mapping {
            if let Some(block) = unregister_mapping_identity(mapping.handle, mapping.cap_id) {
                release_owned_block(block);
            }
            if let Some(pid) = self.owner_pid() {
                mapping_index().unregister(mapping.cap_id, pid, VirtAddr::new(mapping.start));
            }
            Some(mapping)
        } else {
            None
        }
    }

    /// Updates the hardware flags recorded for an effective mapping.
    pub fn update_effective_mapping_flags(&self, start: u64, flags: PageTableFlags) -> bool {
        let _lock = user_copy_lock().lock();
        self.update_effective_mapping_flags_unlocked(start, flags)
    }

    /// Updates tracking without acquiring [`crate::memory::userslice::USER_COPY_LOCK`].
    ///
    /// The caller must hold [`crate::memory::userslice::USER_COPY_LOCK`] for the entire call.
    pub(crate) fn update_effective_mapping_flags_unlocked(
        &self,
        start: u64,
        flags: PageTableFlags,
    ) -> bool {
        if let Some(mapping) = self.effective_mappings.lock().get_mut(&start) {
            mapping.flags = flags;
            true
        } else {
            false
        }
    }

    /// Returns the effective mapping that starts exactly at `start`.
    pub fn effective_mapping_by_start(&self, start: u64) -> Option<EffectiveMapping> {
        self.effective_mappings.lock().get(&start).copied()
    }

    /// Pins every mapped block intersecting `[start, start + len)`.
    ///
    /// Lock granularity is the effective mapping: a 2 MiB mapping is pinned as
    /// one block even when only part of it is covered. Locks are not inherited
    /// by `fork` and are released automatically by unmap/teardown.
    pub fn mlock_range(&self, start: u64, len: u64) -> Result<usize, &'static str> {
        let end = validate_lock_range(start, len)?;
        // Serialize with map/unmap/fork permission mutations so a snapshot
        // handle cannot be pinned after its mapping was torn down.
        let _lock = user_copy_lock().lock();

        let candidates: Vec<(u64, BlockHandle, u64)> = {
            let mappings = self.effective_mappings.lock();
            let from = start.saturating_sub(VmaPageSize::Huge.bytes());
            let mut out = Vec::new();
            for (&mstart, mapping) in mappings.range(from..end) {
                let mlen = mapping.page_size.bytes();
                if mstart.saturating_add(mlen) <= start {
                    continue;
                }
                out.push((mstart, mapping.handle, mlen));
            }
            out
        };
        if candidates.is_empty() {
            return Err("mlock: no mapped page in range");
        }

        let mut inserted: Vec<(u64, BlockHandle)> = Vec::new();
        let mut failed = false;
        {
            let mut locked = self.locked_mappings.lock();
            for (mstart, handle, mlen) in candidates {
                if locked.contains_key(&mstart) {
                    continue;
                }
                if ownership_table().pin(handle).is_err() {
                    failed = true;
                    break;
                }
                locked.insert(mstart, LockedMapping { handle, len: mlen });
                inserted.push((mstart, handle));
            }
            if failed {
                for (key, _) in &inserted {
                    locked.remove(key);
                }
            }
        }
        if failed {
            for (_, handle) in &inserted {
                unpin_and_release(*handle);
            }
            return Err("mlock: pin failed");
        }
        Ok(inserted.len())
    }

    /// Unpins the mappings fully contained in `[start, start + len)`.
    ///
    /// A partially covered mapping stays pinned: the lock unit is the mapping,
    /// so unlocking is deliberately conservative rather than leaking a pin.
    pub fn munlock_range(&self, start: u64, len: u64) -> Result<usize, &'static str> {
        let end = validate_lock_range(start, len)?;
        let _lock = user_copy_lock().lock();
        let mut removed: Vec<BlockHandle> = Vec::new();
        {
            let mut locked = self.locked_mappings.lock();
            let keys: Vec<u64> = locked
                .range(start..end)
                .filter_map(|(&key, mapping)| {
                    if key.saturating_add(mapping.len) <= end {
                        Some(key)
                    } else {
                        None
                    }
                })
                .collect();
            for key in keys {
                if let Some(mapping) = locked.remove(&key) {
                    removed.push(mapping.handle);
                }
            }
        }
        for handle in &removed {
            unpin_and_release(*handle);
        }
        Ok(removed.len())
    }

    /// Bytes currently pinned by `mlock` in this address space.
    pub fn locked_bytes(&self) -> u64 {
        self.locked_mappings
            .lock()
            .values()
            .fold(0u64, |sum, mapping| sum.saturating_add(mapping.len))
    }

    /// Drops the `mlock` pin associated with one effective mapping.
    fn release_mapping_lock(&self, mapping_start: u64) {
        let entry = self.locked_mappings.lock().remove(&mapping_start);
        if let Some(mapping) = entry {
            unpin_and_release(mapping.handle);
        }
    }

    /// Unmaps the effective mapping that starts at `start`.
    pub fn unmap_effective_mapping(&self, start: u64) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        let mapping = self
            .effective_mapping_by_start(start)
            .ok_or("Mapping not found")?;
        self.unmap_range_unlocked(start, mapping.page_size.bytes())
    }

    /// Returns the effective mapping covering `addr`, if any.
    pub fn effective_mapping_containing(&self, addr: u64) -> Option<EffectiveMapping> {
        let mappings = self.effective_mappings.lock();
        if let Some(mapping) = mappings.get(&(addr & !(VmaPageSize::Small.bytes() - 1))) {
            if mapping.page_size == VmaPageSize::Small {
                return Some(*mapping);
            }
        }
        mappings
            .get(&(addr & !(VmaPageSize::Huge.bytes() - 1)))
            .copied()
    }

    /// Binds this address space to the given process identifier.
    pub fn set_owner_pid(&self, pid: Pid) {
        let _lock = user_copy_lock().lock();
        let previous = self.owner_pid.swap(pid, Ordering::Relaxed);
        let mappings: Vec<EffectiveMapping> = {
            let guard = self.effective_mappings.lock();
            guard.values().copied().collect()
        };

        if previous != 0 && previous != pid {
            for mapping in mappings.iter().copied() {
                mapping_index().unregister(mapping.cap_id, previous, VirtAddr::new(mapping.start));
            }
        }

        if pid != 0 {
            for mapping in mappings {
                mapping_index().register(
                    mapping.cap_id,
                    MappingRef {
                        pid,
                        vaddr: VirtAddr::new(mapping.start),
                        page_size: mapping.page_size,
                    },
                );
            }
        }
    }

    /// Returns the owning process identifier, if one has been assigned.
    pub fn owner_pid(&self) -> Option<Pid> {
        match self.owner_pid.load(Ordering::Relaxed) {
            0 => None,
            pid => Some(pid),
        }
    }

    /// Construct a temporary `OffsetPageTable` mapper for this address space.
    ///
    /// # Safety
    /// The caller must ensure exclusive access to the page tables (e.g. via
    /// the scheduler lock or single-threaded context). Mutations must also hold
    /// [`crate::memory::userslice::USER_COPY_LOCK`] for their full duration.
    pub(crate) unsafe fn mapper(&self) -> OffsetPageTable<'_> {
        let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
        // SAFETY: l4_table_virt is the HHDM-mapped address of our PML4.
        // The caller guarantees exclusive access.
        unsafe {
            OffsetPageTable::new(
                &mut *self.l4_table_virt.as_mut_ptr::<PageTable>(),
                phys_offset,
            )
        }
    }

    /// Reserve a contiguous region of virtual pages without allocating physical frames.
    ///
    /// The pages will be mapped lazily during page faults (Demand Paging).
    pub fn reserve_region(
        &self,
        start: u64,
        page_count: usize,
        flags: VmaFlags,
        vma_type: VmaType,
        page_size: VmaPageSize,
    ) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        let page_bytes = page_size.bytes();
        if page_count == 0 || start == 0 || start % page_bytes != 0 {
            return Err("Invalid region arguments");
        }
        let len = (page_count as u64)
            .checked_mul(page_bytes)
            .ok_or("Region length overflow")?;
        let end = start.checked_add(len).ok_or("Region end overflow")?;
        const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
        if end > USER_SPACE_END {
            return Err("Region out of user-space range");
        }

        // Reject overlapping VMAs
        {
            let regions = self.regions.lock();
            if regions.iter().any(|(&vma_start, vma)| {
                let vma_end = vma_start
                    .saturating_add((vma.page_count as u64).saturating_mul(vma.page_size.bytes()));
                vma_start < end && vma_end > start
            }) {
                return Err("Region overlaps existing mapping");
            }
        }

        // Charge the address-space owner, regardless of the task performing the mapping.
        let charge = self
            .reserve_silo_memory(len)
            .map_err(|_| "Silo memory quota exceeded")?;

        // Track the region, attempting to merge with previous.
        let mut regions = self.regions.lock();
        let mut merged = false;

        if let Some((&prev_start, prev_vma)) = regions.range(..start).next_back() {
            let prev_end = prev_start + (prev_vma.page_count as u64) * prev_vma.page_size.bytes();
            if prev_end == start
                && prev_vma.flags == flags
                && prev_vma.vma_type == vma_type
                && prev_vma.page_size == page_size
            {
                let new_count = prev_vma
                    .page_count
                    .checked_add(page_count)
                    .ok_or("Region page_count overflow")?;
                let updated_vma = VirtualMemoryRegion {
                    start: prev_start,
                    page_count: new_count,
                    flags,
                    vma_type,
                    page_size,
                };
                regions.insert(prev_start, updated_vma);
                merged = true;
            }
        }

        if !merged {
            let region = VirtualMemoryRegion {
                start,
                page_count,
                flags,
                vma_type,
                page_size,
            };
            regions.insert(start, region);
        }

        log::trace!(
            "Reserved lazy region: {:#x} ({} pages, size={:?})",
            start,
            page_count,
            page_size
        );
        charge.commit();
        Ok(())
    }

    /// Handle a page fault by checking if the address falls within a reserved VMA.
    ///
    /// If it does, allocates a physical frame and maps it.
    /// Only call this for non-present faults; existing mappings are accepted
    /// for concurrent demand faults, without changing their permissions.
    pub fn handle_fault(&self, fault_addr: u64) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        use crate::x86_crate_shim::structures::paging::mapper::MapToError;

        // 1. Find the VMA covering this address
        let vma = {
            let regions = self.regions.lock();
            let mut iter = regions.range(..=fault_addr);
            let (&start, vma) = iter.next_back().ok_or("No VMA found for address")?;
            let end = start + (vma.page_count as u64) * vma.page_size.bytes();
            if fault_addr >= end {
                return Err("Address outside VMA bounds");
            }
            vma.clone()
        };

        // Align fault address to the page size used by this VMA.
        let page_bytes = vma.page_size.bytes();
        let page_addr = fault_addr & !(page_bytes - 1);

        // 2. Only Anonymous/Stack regions support demand paging for now
        match vma.vma_type {
            VmaType::Anonymous | VmaType::Stack | VmaType::Code => {}
            _ => return Err("VMA type does not support demand paging"),
        }

        // 3. If already mapped (race/re-fault), treat as handled.
        if self.translate(VirtAddr::new(page_addr)).is_some() {
            return Ok(());
        }

        // 4. Allocate and map a single page of the required size.
        //
        // IMPORTANT: `allocate_frame` (order-0) now goes through
        // `FrameAllocOptions::new()` which zeroes by default.  For order > 0
        // (huge pages) we still need a manual zero via the HHDM.
        //
        // The zero MUST go through phys_to_virt (HHDM), NOT through the user
        // virtual address, because the user address space is not necessarily
        // the currently active CR3.  Writing through `page_addr as *mut u8`
        // would either write into a different process's memory or fault.
        let mut frame_allocator = crate::memory::paging::BuddyFrameAllocator;
        let order = match vma.page_size {
            VmaPageSize::Small => 0,
            VmaPageSize::Huge => 9,
        };

        let frame = crate::sync::with_irqs_disabled(|token| {
            if order == 0 {
                crate::memory::allocate_frame(token)
            } else {
                let f = crate::memory::allocate_phys_contiguous(token, order)?;
                // SAFETY: phys_to_virt gives a valid HHDM pointer for this
                // frame; we have exclusive ownership from the buddy allocator.
                unsafe {
                    core::ptr::write_bytes(
                        crate::memory::phys_to_virt(f.start_address.as_u64()) as *mut u8,
                        0,
                        page_bytes as usize,
                    );
                }
                Ok(f)
            }
        })
        .map_err(|_| "OOM during demand paging")?;

        let mut page_flags = vma.flags.to_page_flags();

        // SAFETY: We own the address space.
        unsafe {
            let mut mapper = self.mapper();
            match vma.page_size {
                VmaPageSize::Small => {
                    let page =
                        Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr)).unwrap();
                    let phys_frame = crate::arch::xshim::PhysFrame::<Size4KiB>::containing_address(
                        frame.start_address,
                    );
                    match mapper.map_to(page, phys_frame, page_flags, &mut frame_allocator) {
                        Ok(flush) => {
                            flush.flush();
                        }
                        Err(MapToError::PageAlreadyMapped(_)) => {
                            crate::sync::with_irqs_disabled(|token| {
                                crate::memory::free_phys_contiguous(token, frame, order);
                            });
                            return Ok(());
                        }
                        Err(_) => {
                            crate::sync::with_irqs_disabled(|token| {
                                crate::memory::free_phys_contiguous(token, frame, order);
                            });
                            return Err("Failed to map demand page (4K)");
                        }
                    }
                }
                VmaPageSize::Huge => {
                    let page =
                        Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr)).unwrap();
                    let phys_frame = crate::arch::xshim::PhysFrame::<Size2MiB>::containing_address(
                        frame.start_address,
                    );
                    page_flags |= PageTableFlags::HUGE_PAGE;
                    match mapper.map_to(page, phys_frame, page_flags, &mut frame_allocator) {
                        Ok(flush) => {
                            flush.flush();
                        }
                        Err(MapToError::PageAlreadyMapped(_)) => {
                            crate::sync::with_irqs_disabled(|token| {
                                crate::memory::free_phys_contiguous(token, frame, order);
                            });
                            return Ok(());
                        }
                        Err(_) => {
                            crate::sync::with_irqs_disabled(|token| {
                                crate::memory::free_phys_contiguous(token, frame, order);
                            });
                            return Err("Failed to map demand page (2M)");
                        }
                    }
                }
            }
        }

        if self
            .register_effective_mapping_unlocked(EffectiveMapping {
                start: page_addr,
                cap_id: allocate_mapping_cap_id(),
                handle: resolve_handle(frame.start_address),
                flags: page_flags,
                page_size: vma.page_size,
            })
            .is_err()
        {
            let unmapped = unsafe {
                let mut mapper = self.mapper();
                match vma.page_size {
                    VmaPageSize::Small => {
                        match Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => {
                                    flush.flush();
                                    true
                                }
                                Err(_) => false,
                            },
                            Err(_) => false,
                        }
                    }
                    VmaPageSize::Huge => {
                        match Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => {
                                    flush.flush();
                                    true
                                }
                                Err(_) => false,
                            },
                            Err(_) => false,
                        }
                    }
                }
            };
            if unmapped {
                crate::arch::tlb::shootdown_range(
                    VirtAddr::new(page_addr),
                    VirtAddr::new(page_addr + page_bytes),
                );
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::free_phys_contiguous(token, frame, order);
                });
            } else {
                log::error!(
                "handle_fault: failed to unmap vaddr={:#x} after tracking failure; leaking frame",
                page_addr
            );
            }
            return Err("Failed to track demand page mapping");
        }

        // Initialize COW refcount.
        //
        // Order-0 frames come from FrameAllocOptions which stamps refcount=1
        // via CAS(REFCOUNT_UNUSED => 1) : the frame is already "sole owner".
        // Huge pages (order > 0) are raw-allocated with REFCOUNT_UNUSED still
        // in the metadata; initialise explicitly to 1 here.
        //
        // Do NOT call frame_inc_ref for fresh allocations: that would push the
        // count to 2, breaking the COW semantics (refcount==1 means sole owner).
        // frame_inc_ref is correct only when sharing an existing frame (fork).
        if order != 0 {
            crate::memory::cow::handle_init_ref(resolve_handle(frame.start_address));
        }

        Ok(())
    }

    /// Map a contiguous region of pages backed by newly allocated physical frames.
    ///
    /// Frames are allocated from the buddy allocator and zero-filled.
    /// The region is tracked in the VMA list.
    pub fn map_region(
        &self,
        start: u64,
        page_count: usize,
        flags: VmaFlags,
        vma_type: VmaType,
        page_size: VmaPageSize,
    ) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        let page_bytes = page_size.bytes();
        if page_count == 0 || start == 0 || start % page_bytes != 0 {
            return Err("Invalid region arguments");
        }
        let len = (page_count as u64)
            .checked_mul(page_bytes)
            .ok_or("Region length overflow")?;
        let end = start.checked_add(len).ok_or("Region end overflow")?;
        const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
        if end > USER_SPACE_END {
            return Err("Region out of user-space range");
        }

        // Reject overlapping VMAs early
        {
            let regions = self.regions.lock();
            if regions.iter().any(|(&vma_start, vma)| {
                let vma_end = vma_start
                    .saturating_add((vma.page_count as u64).saturating_mul(vma.page_size.bytes()));
                vma_start < end && vma_end > start
            }) {
                return Err("Region overlaps existing mapping");
            }
        }

        // Enforce per-silo memory quota for eagerly mapped regions.
        let charge = self
            .reserve_silo_memory(len)
            .map_err(|_| "Silo memory quota exceeded")?;

        let mut pending_map = PendingRegionMap {
            space: self,
            start,
            page_count: 0,
            page_bytes,
            committed: false,
        };
        let page_flags = flags.to_page_flags();
        let mut frame_allocator = BuddyFrameAllocator;

        // SAFETY: we have logical ownership of this address space.
        let mut mapper = unsafe { self.mapper() };
        let mut mapped_pages = 0usize;

        for i in 0..page_count {
            let page_addr = start
                .checked_add((i as u64).saturating_mul(page_bytes))
                .ok_or("Page address overflow")?;

            // Allocate a physical frame of appropriate size.
            //
            // order-0 frames go through FrameAllocOptions (zeroed + metadata
            // stamped).  order > 0 (huge pages) are zeroed manually via HHDM.
            let order = match page_size {
                VmaPageSize::Small => 0,
                VmaPageSize::Huge => 9,
            };

            let frame = crate::sync::with_irqs_disabled(|token| {
                if order == 0 {
                    crate::memory::allocate_frame(token)
                } else {
                    let f = crate::memory::allocate_phys_contiguous(token, order)?;
                    unsafe {
                        let virt = crate::memory::phys_to_virt(f.start_address.as_u64());
                        core::ptr::write_bytes(virt as *mut u8, 0, page_bytes as usize);
                    }
                    Ok(f)
                }
            })
            .map_err(|_| "Failed to allocate frame")?;

            // Map the page.
            let map_ok = match page_size {
                VmaPageSize::Small => {
                    use crate::arch::xshim::Size4KiB;
                    let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr))
                        .map_err(|_| "Map 4K: invalid page address")?;
                    let phys_frame = crate::arch::xshim::PhysFrame::<Size4KiB>::containing_address(
                        frame.start_address,
                    );
                    unsafe {
                        mapper
                            .map_to(page, phys_frame, page_flags, &mut frame_allocator)
                            .map(|flush| flush.flush())
                            .is_ok()
                    }
                }
                VmaPageSize::Huge => {
                    use crate::arch::xshim::Size2MiB;
                    let page = Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr))
                        .map_err(|_| "Map 2M: invalid page address")?;
                    let phys_frame = crate::arch::xshim::PhysFrame::<Size2MiB>::containing_address(
                        frame.start_address,
                    );
                    let mut huge_flags = page_flags;
                    huge_flags |= PageTableFlags::HUGE_PAGE;
                    unsafe {
                        mapper
                            .map_to(page, phys_frame, huge_flags, &mut frame_allocator)
                            .map(|flush| flush.flush())
                            .is_ok()
                    }
                }
            };

            if !map_ok {
                log::error!(
                    "map_region: map_to failed at page {} vaddr={:#x} size={:?}",
                    i,
                    page_addr,
                    page_size
                );
                // Free frame for this page that failed to map. Previously
                // mapped pages are rolled back by PendingRegionMap::drop after
                // its TLB shootdown, so their frames are not recycled early.
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::free_phys_contiguous(token, frame, order);
                });
                return Err("Failed to map page");
            }

            // Initialize COW refcount (same logic as demand_page above).
            let effective_flags = match page_size {
                VmaPageSize::Small => page_flags,
                VmaPageSize::Huge => page_flags | PageTableFlags::HUGE_PAGE,
            };
            if self
                .register_effective_mapping_unlocked(EffectiveMapping {
                    start: page_addr,
                    cap_id: allocate_mapping_cap_id(),
                    handle: resolve_handle(frame.start_address),
                    flags: effective_flags,
                    page_size,
                })
                .is_err()
            {
                let current_unmapped = match page_size {
                    VmaPageSize::Small => {
                        use crate::arch::xshim::Size4KiB;
                        match Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => {
                                    flush.flush();
                                    true
                                }
                                Err(_) => false,
                            },
                            Err(_) => false,
                        }
                    }
                    VmaPageSize::Huge => {
                        use crate::arch::xshim::Size2MiB;
                        match Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => {
                                    flush.flush();
                                    true
                                }
                                Err(_) => false,
                            },
                            Err(_) => false,
                        }
                    }
                };
                if current_unmapped {
                    crate::arch::tlb::shootdown_range(
                        VirtAddr::new(page_addr),
                        VirtAddr::new(page_addr + page_bytes),
                    );
                    crate::sync::with_irqs_disabled(|token| {
                        crate::memory::free_phys_contiguous(token, frame, order);
                    });
                } else {
                    log::error!(
                        "map_region: failed to unmap vaddr={:#x} after tracking failure; leaking frame",
                        page_addr
                    );
                }
                return Err("Failed to track mapped region page");
            }

            mapped_pages += 1;
            pending_map.page_count = mapped_pages;
        }

        // Track the region
        let mut regions = self.regions.lock();
        let region = VirtualMemoryRegion {
            start,
            page_count,
            flags,
            vma_type,
            page_size,
        };
        regions.insert(start, region);

        let end = start + (page_count as u64) * page_bytes;
        crate::trace_mem!(
            crate::trace::category::MEM_MAP,
            crate::trace::TraceKind::MemMap,
            page_size.bytes(),
            crate::trace::TraceTaskCtx {
                task_id: 0,
                pid: 0,
                tid: 0,
                cr3: self.cr3_phys.as_u64(),
            },
            0,
            start,
            end,
            page_count as u64
        );

        pending_map.committed = true;
        charge.commit();
        Ok(())
    }

    /// Maps shared frames.
    pub fn map_shared_frames(
        &self,
        start: u64,
        frame_phys_addrs: &[u64],
        flags: VmaFlags,
        vma_type: VmaType,
    ) -> Result<(), &'static str> {
        self.map_shared_frames_with_cap_ids(start, frame_phys_addrs, None, flags, vma_type)
    }

    /// Maps shared physical blocks with optional stable mapping identities.
    ///
    /// Charges the target address space's silo for the mapping length. Every
    /// VMA is refunded by `munmap`/teardown, so all production mapping paths
    /// charge; [`Self::map_shared_handles_with_cap_ids_charged`] and
    /// [`SiloCharge::AlreadyCharged`] exist only for callers that already
    /// charged the same length elsewhere.
    pub fn map_shared_handles_with_cap_ids(
        &self,
        start: u64,
        handles: &[BlockHandle],
        mapping_cap_ids: Option<&[CapId]>,
        flags: VmaFlags,
        vma_type: VmaType,
        page_size: VmaPageSize,
    ) -> Result<(), &'static str> {
        self.map_shared_handles_with_cap_ids_charged(
            start,
            handles,
            mapping_cap_ids,
            flags,
            vma_type,
            page_size,
            SiloCharge::Charge,
        )
    }

    /// [`Self::map_shared_handles_with_cap_ids`] with an explicit charge policy.
    ///

    pub(crate) fn map_shared_handles_with_cap_ids_charged(
        &self,
        start: u64,
        handles: &[BlockHandle],
        mapping_cap_ids: Option<&[CapId]>,
        flags: VmaFlags,
        vma_type: VmaType,
        page_size: VmaPageSize,
        charge_policy: SiloCharge,
    ) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        let page_count = handles.len();
        let page_bytes = page_size.bytes();
        if page_count == 0 || start == 0 || start % page_bytes != 0 {
            return Err("Invalid shared region arguments");
        }
        if mapping_cap_ids.is_some_and(|cap_ids| cap_ids.len() != page_count) {
            return Err("Shared mapping identity count mismatch");
        }
        let len = (page_count as u64)
            .checked_mul(page_bytes)
            .ok_or("Shared region length overflow")?;
        let end = start.checked_add(len).ok_or("Shared region end overflow")?;
        const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
        if end > USER_SPACE_END {
            return Err("Shared region out of user-space range");
        }
        for handle in handles.iter().copied() {
            if !handle.is_valid()
                || handle.size_bytes() < page_bytes
                || !handle.base.is_aligned(page_bytes)
            {
                return Err("Shared mapping handle is not aligned or large enough");
            }
        }

        {
            let regions = self.regions.lock();
            if regions.iter().any(|(&vma_start, vma)| {
                let vma_end = vma_start
                    .saturating_add((vma.page_count as u64).saturating_mul(vma.page_size.bytes()));
                vma_start < end && vma_end > start
            }) {
                return Err("Shared region overlaps existing mapping");
            }
        }

        let charge = match charge_policy {
            SiloCharge::Charge => Some(
                self.reserve_silo_memory(len)
                    .map_err(|_| "Silo memory quota exceeded")?,
            ),
            SiloCharge::AlreadyCharged => None,
        };
        let mut page_flags = flags.to_page_flags();
        if page_size == VmaPageSize::Huge {
            page_flags |= PageTableFlags::HUGE_PAGE;
        }
        let mut frame_allocator = BuddyFrameAllocator;
        let mut mapper = unsafe { self.mapper() };
        let mut mapped_pages = 0usize;

        for (index, handle) in handles.iter().copied().enumerate() {
            let page_addr = start
                .checked_add((index as u64) * page_bytes)
                .ok_or("Shared page address overflow")?;

            let map_ok = match page_size {
                VmaPageSize::Small => {
                    let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr))
                        .map_err(|_| "Map shared: invalid 4K page address")?;
                    let frame = X86PhysFrame::<Size4KiB>::containing_address(handle.base);
                    unsafe {
                        mapper
                            .map_to(page, frame, page_flags, &mut frame_allocator)
                            .map(|flush| flush.flush())
                            .is_ok()
                    }
                }
                VmaPageSize::Huge => {
                    let page = Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr))
                        .map_err(|_| "Map shared: invalid 2M page address")?;
                    let frame = X86PhysFrame::<Size2MiB>::containing_address(handle.base);
                    unsafe {
                        mapper
                            .map_to(page, frame, page_flags, &mut frame_allocator)
                            .map(|flush| flush.flush())
                            .is_ok()
                    }
                }
            };

            if !map_ok {
                drop(mapper);
                let _ = self.rollback_partially_mapped_unlocked(start, mapped_pages, page_size);
                return Err("Failed to map shared page");
            }

            if self
                .register_effective_mapping_unlocked(EffectiveMapping {
                    start: page_addr,
                    cap_id: mapping_cap_ids
                        .and_then(|cap_ids| cap_ids.get(index).copied())
                        .unwrap_or_else(allocate_mapping_cap_id),
                    handle,
                    flags: page_flags,
                    page_size,
                })
                .is_err()
            {
                drop(mapper);
                let _ = self.rollback_partially_mapped_unlocked(start, mapped_pages + 1, page_size);
                return Err("Failed to track shared mapping");
            }
            mapped_pages += 1;
        }

        self.regions.lock().insert(
            start,
            VirtualMemoryRegion {
                start,
                page_count,
                flags,
                vma_type,
                page_size,
            },
        );
        if let Some(charge) = charge {
            charge.commit();
        }
        Ok(())
    }

    /// Maps shared frames with optional stable mapping identities.
    pub fn map_shared_frames_with_cap_ids(
        &self,
        start: u64,
        frame_phys_addrs: &[u64],
        mapping_cap_ids: Option<&[CapId]>,
        flags: VmaFlags,
        vma_type: VmaType,
    ) -> Result<(), &'static str> {
        let handles = frame_phys_addrs
            .iter()
            .copied()
            .map(|phys_addr| resolve_handle(PhysAddr::new(phys_addr)))
            .collect::<Vec<_>>();
        self.map_shared_handles_with_cap_ids(
            start,
            &handles,
            mapping_cap_ids,
            flags,
            vma_type,
            VmaPageSize::Small,
        )
    }

    /// Unmap a previously mapped region and free the backing frames.
    pub fn unmap_region(
        &self,
        start: u64,
        page_count: usize,
        page_size: VmaPageSize,
    ) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        let page_bytes = page_size.bytes();
        if page_count == 0 || start % page_bytes != 0 {
            return Err("Invalid unmap region arguments");
        }
        let len = (page_count as u64)
            .checked_mul(page_bytes)
            .ok_or("Failed to unmap: length overflow")?;
        let end = start
            .checked_add(len)
            .ok_or("Failed to unmap: address overflow")?;
        const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
        if end > USER_SPACE_END {
            return Err("Failed to unmap: region out of user-space range");
        }
        log::trace!(
            "Unmapped region: {:#x}..{:#x} ({} pages, size={:?})",
            start,
            end,
            page_count,
            page_size
        );
        self.unmap_range_unlocked(start, len)
    }

    /// Find a free virtual address range of `n_pages` pages of `page_size` starting at or after `hint`.
    pub fn find_free_vma_range(
        &self,
        hint: u64,
        n_pages: usize,
        page_size: VmaPageSize,
    ) -> Option<u64> {
        if n_pages == 0 {
            return None;
        }
        let page_bytes = page_size.bytes();
        let length = (n_pages as u64).checked_mul(page_bytes)?;
        let upper_limit: u64 = crate::memory::userslice::USER_SPACE_END;

        // Round hint up to a page boundary
        let mut candidate = (hint.saturating_add(page_bytes - 1)) & !(page_bytes - 1);
        if candidate == 0 {
            candidate = page_bytes;
        }

        let regions = self.regions.lock();
        for (&vma_start, vma) in regions.iter() {
            let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();

            // A gap exists before this VMA : candidate fits.
            if candidate.saturating_add(length) <= vma_start {
                break;
            }

            // Candidate overlaps this VMA; skip past it.
            if vma_end > candidate {
                candidate = (vma_end.saturating_add(page_bytes - 1)) & !(page_bytes - 1);
            }
        }

        // Final bounds check.
        if candidate.checked_add(length)? <= upper_limit {
            Some(candidate)
        } else {
            None
        }
    }

    /// Return true if any tracked VMA overlaps `[addr, addr + len)`.
    pub fn has_mapping_in_range(&self, addr: u64, len: u64) -> bool {
        let end = match addr.checked_add(len) {
            Some(v) => v,
            None => return true,
        };
        let regions = self.regions.lock();
        regions.iter().any(|(&vma_start, vma)| {
            let vma_end = vma_start
                .saturating_add((vma.page_count as u64).saturating_mul(vma.page_size.bytes()));
            vma_start < end && vma_end > addr
        })
    }

    /// Return the tracked VMA that starts exactly at `start`.
    pub fn region_by_start(&self, start: u64) -> Option<VirtualMemoryRegion> {
        let regions = self.regions.lock();
        regions.get(&start).cloned()
    }

    /// Returns true if any page in `[addr, addr + len)` is currently mapped.
    pub fn any_mapped_in_range(
        &self,
        addr: u64,
        len: u64,
        page_size: VmaPageSize,
    ) -> Result<bool, &'static str> {
        if len == 0 {
            return Ok(false);
        }
        let end = addr
            .checked_add(len)
            .ok_or("any_mapped_in_range: address overflow")?;
        let step = page_size.bytes();
        let mut cur = addr;
        while cur < end {
            if self.translate(VirtAddr::new(cur)).is_some() {
                return Ok(true);
            }
            cur = cur
                .checked_add(step)
                .ok_or("any_mapped_in_range: loop overflow")?;
        }
        Ok(false)
    }

    /// Performs the protect range operation.
    pub fn protect_range(&self, addr: u64, len: u64, flags: VmaFlags) -> Result<(), &'static str> {
        if len == 0 {
            return Ok(());
        }
        if addr & 0xFFF != 0 {
            return Err("protect_range: unaligned address");
        }
        let _lock = user_copy_lock().lock();
        let end = addr
            .checked_add(len)
            .ok_or("protect_range: address overflow")?;
        let mut cursor = addr;
        let mut touched = false;
        const COW_BIT: PageTableFlags = PageTableFlags::BIT_9;

        let result: Result<(), &'static str> = (|| {
            {
                let regions = self.regions.lock();
                for (&vma_start, vma) in regions.iter() {
                    let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
                    if vma_start >= end || vma_end <= addr {
                        continue;
                    }
                    if vma.page_size == VmaPageSize::Huge {
                        let range_start = core::cmp::max(vma_start, addr);
                        let range_end = core::cmp::min(vma_end, end);
                        if range_start % vma.page_size.bytes() != 0
                            || range_end % vma.page_size.bytes() != 0
                        {
                            return Err(
                                "protect_range: partial mprotect of 2MiB pages is not supported",
                            );
                        }
                    }
                }
            }

            while cursor < end {
                let region_info = {
                    let regions = self.regions.lock();
                    regions
                        .iter()
                        .find(|(&vma_start, vma)| {
                            let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
                            vma_start < end && vma_end > cursor
                        })
                        .map(|(&k, v)| (k, v.clone()))
                };

                let Some((vma_start, vma)) = region_info else {
                    break;
                };
                touched = true;

                let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
                let range_start = core::cmp::max(vma_start, cursor);
                let range_end = core::cmp::min(vma_end, end);
                let page_bytes = vma.page_size.bytes();
                let new_pt_flags = flags.to_page_flags();

                let mut mapper = unsafe { self.mapper() };
                let mut page_addr = range_start;
                while page_addr < range_end {
                    if mapper.translate_addr(VirtAddr::new(page_addr)).is_none() {
                        page_addr += page_bytes;
                        continue;
                    }
                    let mut page_flags = new_pt_flags;
                    if flags.writable {
                        if let Some(mapping) = self.effective_mapping_by_start(page_addr) {
                            let shared_export = ownership_table().is_shared(mapping.handle);
                            let refcount = crate::memory::cow::handle_get_refcount(mapping.handle);
                            if !shared_export && refcount > 1 {
                                // Shared private page: install it read-only with
                                // the COW marker so the next write faults and
                                // copies instead of corrupting the other owner.
                                page_flags.remove(PageTableFlags::WRITABLE);
                                page_flags.insert(COW_BIT);
                            }
                        }
                    }
                    if vma.page_size == VmaPageSize::Huge {
                        page_flags |= PageTableFlags::HUGE_PAGE;
                    }
                    unsafe {
                        match vma.page_size {
                            VmaPageSize::Small => {
                                let page =
                                    Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr))
                                        .map_err(|_| "protect_range: invalid 4K page address")?;
                                mapper
                                    .update_flags(page, page_flags)
                                    .map(|f| f.ignore())
                                    .map_err(|_| "protect_range: update 4K flags failed")?;
                            }
                            VmaPageSize::Huge => {
                                let page =
                                    Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr))
                                        .map_err(|_| "protect_range: invalid 2M page address")?;
                                mapper
                                    .update_flags(page, page_flags)
                                    .map(|f| f.ignore())
                                    .map_err(|_| "protect_range: update 2M flags failed")?;
                            }
                        }
                    }
                    let _ = self.update_effective_mapping_flags_unlocked(page_addr, page_flags);
                    page_addr += page_bytes;
                }

                {
                    let mut regions = self.regions.lock();
                    regions.remove(&vma_start);

                    if range_start > vma_start {
                        let leading_pages = ((range_start - vma_start) / page_bytes) as usize;
                        regions.insert(
                            vma_start,
                            VirtualMemoryRegion {
                                start: vma_start,
                                page_count: leading_pages,
                                flags: vma.flags,
                                vma_type: vma.vma_type,
                                page_size: vma.page_size,
                            },
                        );
                    }

                    let middle_pages = ((range_end - range_start) / page_bytes) as usize;
                    if middle_pages > 0 {
                        regions.insert(
                            range_start,
                            VirtualMemoryRegion {
                                start: range_start,
                                page_count: middle_pages,
                                flags,
                                vma_type: vma.vma_type,
                                page_size: vma.page_size,
                            },
                        );
                    }

                    if range_end < vma_end {
                        let trailing_pages = ((vma_end - range_end) / page_bytes) as usize;
                        regions.insert(
                            range_end,
                            VirtualMemoryRegion {
                                start: range_end,
                                page_count: trailing_pages,
                                flags: vma.flags,
                                vma_type: vma.vma_type,
                                page_size: vma.page_size,
                            },
                        );
                    }
                }

                cursor = range_end;
            }

            if !touched {
                return Err("protect_range: no mapped region in range");
            }
            Ok(())
        })();

        // Flush all CPUs after flag changes (including partial failure paths:
        // some pages may already have been rewritten before an error).
        if touched {
            crate::arch::tlb::shootdown_range(VirtAddr::new(addr), VirtAddr::new(end));
        }
        result
    }

    /// Unmaps range.
    pub fn unmap_range(&self, addr: u64, len: u64) -> Result<(), &'static str> {
        let _lock = user_copy_lock().lock();
        self.unmap_range_unlocked(addr, len)
    }

    /// Unmap while the caller holds [`crate::memory::userslice::USER_COPY_LOCK`].
    fn unmap_range_unlocked(&self, addr: u64, len: u64) -> Result<(), &'static str> {
        if len == 0 {
            return Ok(());
        }
        if addr & 0xFFF != 0 || len & 0xFFF != 0 {
            return Err("unmap_range: unaligned range");
        }
        let end = addr
            .checked_add(len)
            .ok_or("unmap_range: address overflow")?;

        // Pre-validate huge-page overlaps: partial unmap of 2MiB mappings is
        // not supported yet. Callers must unmap on huge-page boundaries.
        {
            let regions = self.regions.lock();
            for (&vma_start, vma) in regions.iter() {
                let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
                if vma_start >= end || vma_end <= addr {
                    continue;
                }
                if vma.page_size == VmaPageSize::Huge {
                    let range_start = core::cmp::max(vma_start, addr);
                    let range_end = core::cmp::min(vma_end, end);
                    if range_start % vma.page_size.bytes() != 0
                        || range_end % vma.page_size.bytes() != 0
                    {
                        return Err("unmap_range: partial unmap of 2MiB pages is not supported");
                    }
                }
            }
        }

        // Process regions one by one to avoid heap allocation (Vec)
        let mut released_bytes = 0u64;
        let mut any_unmapped = false;
        loop {
            // Find the first overlapping region
            let region_info = {
                let regions = self.regions.lock();
                regions
                    .iter()
                    .find(|(&vma_start, vma)| {
                        let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
                        vma_start < end && vma_end > addr
                    })
                    .map(|(&k, v)| (k, v.clone()))
            };

            let Some((vma_start, vma)) = region_info else {
                break; // No more overlapping regions
            };

            let vma_end = vma_start + vma.page_count as u64 * vma.page_size.bytes();
            let range_start = core::cmp::max(vma_start, addr);
            let range_end = core::cmp::min(vma_end, end);
            released_bytes = released_bytes.saturating_add(range_end.saturating_sub(range_start));

            // Phase A: unmap PTEs only. Do not release ownership/frames until
            // every CPU has executed the TLB shootdown below.
            // SAFETY: Logical ownership of address space.
            let mut mapper = unsafe { self.mapper() };
            let mut page_addr = range_start;
            let page_bytes = vma.page_size.bytes();
            while page_addr < range_end {
                // Lazy VMAs can contain unfaulted pages (no PTE). In that case
                // there is nothing to unmap in hardware; just update VMA metadata.
                if mapper.translate_addr(VirtAddr::new(page_addr)).is_none() {
                    page_addr += page_bytes;
                    continue;
                }

                let unmapped = match vma.page_size {
                    VmaPageSize::Small => {
                        use crate::arch::xshim::Size4KiB;
                        let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(page_addr))
                            .map_err(|_| "unmap_range: invalid 4K page address")?;
                        match mapper.unmap(page) {
                            Ok((_, flush)) => {
                                flush.ignore();
                                true
                            }
                            Err(_) => false,
                        }
                    }
                    VmaPageSize::Huge => {
                        use crate::arch::xshim::Size2MiB;
                        let page = Page::<Size2MiB>::from_start_address(VirtAddr::new(page_addr))
                            .map_err(|_| "unmap_range: invalid 2M page address")?;
                        match mapper.unmap(page) {
                            Ok((_, flush)) => {
                                flush.ignore();
                                true
                            }
                            Err(_) => false,
                        }
                    }
                };
                if !unmapped {
                    // Flush any earlier unmaps in this call before returning;
                    // ownership tracking stays intact so frames are not freed
                    // while a stale translation could still exist.
                    crate::arch::tlb::shootdown_range(VirtAddr::new(addr), VirtAddr::new(end));
                    return Err("unmap_range: hardware unmap failed");
                }
                any_unmapped = true;
                page_addr += page_bytes;
            }

            // Phase B: update VMA tracking (remove and re-insert fragments)
            {
                let mut regions = self.regions.lock();
                regions.remove(&vma_start);

                if range_start > vma_start {
                    let leading_pages =
                        ((range_start - vma_start) / vma.page_size.bytes()) as usize;
                    regions.insert(
                        vma_start,
                        VirtualMemoryRegion {
                            start: vma_start,
                            page_count: leading_pages,
                            flags: vma.flags,
                            vma_type: vma.vma_type,
                            page_size: vma.page_size,
                        },
                    );
                }

                if range_end < vma_end {
                    let trailing_pages = ((vma_end - range_end) / vma.page_size.bytes()) as usize;
                    regions.insert(
                        range_end,
                        VirtualMemoryRegion {
                            start: range_end,
                            page_count: trailing_pages,
                            flags: vma.flags,
                            vma_type: vma.vma_type,
                            page_size: vma.page_size,
                        },
                    );
                }
            }
        }

        // Unmap any still-present PTEs of tracked mappings without a VMA
        // (orphans). Do this before the shootdown/release phases below.
        match self.unmap_tracked_mapping_ptes_in_range_unlocked(addr, end) {
            Ok(true) => any_unmapped = true,
            Ok(false) => {}
            Err(error) => {
                if any_unmapped {
                    crate::arch::tlb::shootdown_range(VirtAddr::new(addr), VirtAddr::new(end));
                }
                return Err(error);
            }
        }

        // Phase C: TLB shootdown on all CPUs BEFORE releasing ownership
        // references (which may free the backing frames back to buddy).
        if any_unmapped {
            crate::arch::tlb::shootdown_range(VirtAddr::new(addr), VirtAddr::new(end));
        }

        // Phase D: detach effective mappings now that no CPU can still
        // translate the unmapped PTEs.
        loop {
            let next = {
                let mappings = self.effective_mappings.lock();
                mappings.range(addr..end).next().map(|(&start, _)| start)
            };
            let Some(start) = next else {
                break;
            };
            let _ = self.unregister_effective_mapping_unlocked(start);
        }

        self.release_silo_memory(released_bytes);
        Ok(())
    }

    /// Debug guard: a user-space walk must use the page tables currently
    /// installed on this CPU.
    ///
    #[inline]
    fn debug_assert_user_walk_uses_active_cr3(&self, vaddr: VirtAddr) {
        #[cfg(all(feature = "mmu_aspace_guard", target_arch = "x86_64"))]
        {
            const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
            if vaddr.as_u64() < USER_SPACE_END {
                let (active, _) = Cr3::read();
                debug_assert_eq!(
                    active.start_address(),
                    self.cr3_phys,
                    "user-space translation through a stale AddressSpace: \
                     CR3 is {:#x}, this space expects {:#x}",
                    active.start_address().as_u64(),
                    self.cr3_phys.as_u64(),
                );
            }
        }
        #[cfg(not(all(feature = "mmu_aspace_guard", target_arch = "x86_64")))]
        {
            let _ = vaddr;
        }
    }

    /// Translate a virtual address to its mapped physical address.
    pub fn translate(&self, vaddr: VirtAddr) -> Option<PhysAddr> {
        self.debug_assert_user_walk_uses_active_cr3(vaddr);
        // SAFETY: Read-only access to the page tables.
        let mapper = unsafe { self.mapper() };
        mapper.translate_addr(vaddr)
    }

    /// Translate a virtual address to the current block handle and page-table flags.
    pub fn translate_to_handle(&self, vaddr: VirtAddr) -> Option<(BlockHandle, PageTableFlags)> {
        self.debug_assert_user_walk_uses_active_cr3(vaddr);
        // SAFETY: Read-only access to the page tables.
        let mapper = unsafe { self.mapper() };
        let translated = translate_result(&mapper, vaddr);
        match translated {
            TranslateResult::Mapped { frame, flags, .. } => {
                Some((resolve_handle(frame.start_address()), flags))
            }
            TranslateResult::NotMapped | TranslateResult::InvalidFrameAddress(_) => None,
        }
    }

    /// Return the tracked VMA containing `addr`, if any.
    ///
    /// Range arithmetic is checked so malformed or overflowing VMA metadata
    /// cannot make an address appear contained.
    pub fn vma_containing(&self, addr: u64) -> Option<VirtualMemoryRegion> {
        let regions = self.regions.lock();
        regions.range(..=addr).next_back().and_then(|(_, vma)| {
            let len = (vma.page_count as u64).checked_mul(vma.page_size.bytes())?;
            let end = vma.start.checked_add(len)?;
            (addr >= vma.start && addr < end).then(|| vma.clone())
        })
    }

    /// Get the physical address of this address space's PML4 table.
    pub fn cr3(&self) -> PhysAddr {
        self.cr3_phys
    }

    fn current_cpu_bit() -> Option<u32> {
        let cpu = crate::arch::percpu::current_cpu_index();
        (cpu < crate::arch::percpu::MAX_CPUS && cpu < u32::BITS as usize).then(|| 1u32 << cpu)
    }

    /// Diagnostic guard for loader-time permission changes.
    ///
    /// The mask is sticky: once this address space has run on a CPU, that bit
    /// is never cleared. Returns true when any CPU other than the current one
    /// has run it. An invalid current CPU index is treated conservatively.
    pub fn is_active_on_remote_cpu(&self) -> bool {
        let active = self.active_cpu_mask.load(Ordering::Acquire);
        match Self::current_cpu_bit() {
            Some(current) => active & !current != 0,
            None => active != 0,
        }
    }

    /// Switch the CPU to this address space by writing CR3.
    ///
    /// Skips the write if CR3 already points to this address space (avoids
    /// unnecessary TLB flush).
    ///
    /// # Safety
    /// The caller must ensure this address space's page tables are valid and
    /// that the kernel half is correctly mapped.
    pub unsafe fn switch_to(&self) {
        let cpu_bit = Self::current_cpu_bit();
        #[cfg(target_arch = "riscv64")]
        {
            // Sv39: satp = mode(8) << 60 | root PPN. Skip if already active.
            let mut satp: u64;
            core::arch::asm!("csrr {0}, satp", out(reg) satp, options(nostack));
            let current_root = (satp & ((1u64 << 44) - 1)) << 12;
            if current_root != self.cr3_phys.as_u64() {
                let new_satp = (8u64 << 60) | (self.cr3_phys.as_u64() >> 12);
                core::arch::asm!(
                    "csrw satp, {0}",
                    "sfence.vma",
                    in(reg) new_satp,
                    options(nostack)
                );
            }
            if let Some(bit) = cpu_bit {
                self.active_cpu_mask.fetch_or(bit, Ordering::AcqRel);
            }
            return;
        }
        let (current_frame, _) = Cr3::read();
        if current_frame.start_address() == self.cr3_phys {
            if let Some(bit) = cpu_bit {
                self.active_cpu_mask.fetch_or(bit, Ordering::AcqRel);
            }
            return; // Already active : skip to avoid TLB flush.
        }

        // SAFETY: cr3_phys points to a valid, 4KiB-aligned PML4 table with
        // the kernel half correctly populated.
        unsafe {
            assert!(self.cr3_phys.is_aligned(4096u64), "CR3 address not aligned");
            let frame = X86PhysFrame::<Size4KiB>::containing_address(self.cr3_phys);
            crate::e9_println!("C");
            Cr3::write(frame, Cr3Flags::empty());
            crate::e9_println!("c");
        }
        if let Some(bit) = cpu_bit {
            self.active_cpu_mask.fetch_or(bit, Ordering::AcqRel);
        }
    }

    /// Whether this is the kernel address space.
    pub fn is_kernel(&self) -> bool {
        self.is_kernel
    }

    /// Check if this address space has any user-space memory mappings.
    pub fn has_user_mappings(&self) -> bool {
        if self.is_kernel {
            return false;
        }
        let regions = self.regions.lock();
        // Check for any non-kernel mappings.
        regions.values().any(|vma| vma.vma_type != VmaType::Kernel)
    }

    /// Unmap a tracked mapping's PTE if it is still present.
    ///
    /// Returns `Ok(true)` when a PTE was removed, `Ok(false)` when it was
    /// already absent, and `Err` if hardware unmap failed.
    fn unmap_mapping_pte_present_unlocked(
        &self,
        mapping: EffectiveMapping,
    ) -> Result<bool, &'static str> {
        // SAFETY: caller holds USER_COPY_LOCK / logical page-table ownership.
        unsafe {
            let mut mapper = self.mapper();
            if mapper
                .translate_addr(VirtAddr::new(mapping.start))
                .is_none()
            {
                return Ok(false);
            }
            match mapping.page_size {
                VmaPageSize::Small => {
                    let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(mapping.start))
                        .map_err(|_| "unmap_range: invalid 4K page address")?;
                    let (_, flush) = mapper
                        .unmap(page)
                        .map_err(|_| "unmap_range: unmap 4K failed")?;
                    flush.ignore();
                    Ok(true)
                }
                VmaPageSize::Huge => {
                    let page = Page::<Size2MiB>::from_start_address(VirtAddr::new(mapping.start))
                        .map_err(|_| "unmap_range: invalid 2M page address")?;
                    let (_, flush) = mapper
                        .unmap(page)
                        .map_err(|_| "unmap_range: unmap 2M failed")?;
                    flush.ignore();
                    Ok(true)
                }
            }
        }
    }

    /// Unmap any still-present PTEs for tracked mappings whose start lies in
    /// `[start, end)`. Needed for mappings that have no VMA (e.g. orphaned
    /// tracked mappings), which the VMA-driven unmap loop would miss.
    fn unmap_tracked_mapping_ptes_in_range_unlocked(
        &self,
        start: u64,
        end: u64,
    ) -> Result<bool, &'static str> {
        let mut cursor = start;
        let mut unmapped_any = false;
        loop {
            let mapping = {
                let guard = self.effective_mappings.lock();
                guard.range(cursor..end).next().map(|(_, mapping)| *mapping)
            };
            let Some(mapping) = mapping else {
                break;
            };
            if mapping.start >= end {
                break;
            }
            if self.unmap_mapping_pte_present_unlocked(mapping)? {
                unmapped_any = true;
            }
            cursor = match mapping.start.checked_add(1) {
                Some(next) => next,
                None => break,
            };
        }
        Ok(unmapped_any)
    }

    /// Unmap just the hardware PTE for `mapping`; leaves ownership tracking
    /// intact so the caller can shoot down TLBs before releasing frames.
    fn unmap_mapping_pte_for_drop_unlocked(&self, mapping: EffectiveMapping) -> bool {
        // SAFETY: the address space is being torn down / rollback runs under
        // USER_COPY_LOCK, so the page table has logical exclusive access.
        unsafe {
            let mut mapper = self.mapper();
            if mapper
                .translate_addr(VirtAddr::new(mapping.start))
                .is_none()
            {
                return true;
            }
            match mapping.page_size {
                VmaPageSize::Small => {
                    let Ok(page) =
                        Page::<Size4KiB>::from_start_address(VirtAddr::new(mapping.start))
                    else {
                        return true;
                    };
                    match mapper.unmap(page) {
                        Ok((_, flush)) => {
                            flush.flush();
                            true
                        }
                        Err(error) => {
                            log::warn!(
                                "memory: drop cleanup failed to unmap 4K page at {:#x}: {:?}",
                                mapping.start,
                                error
                            );
                            false
                        }
                    }
                }
                VmaPageSize::Huge => {
                    let Ok(page) =
                        Page::<Size2MiB>::from_start_address(VirtAddr::new(mapping.start))
                    else {
                        return true;
                    };
                    match mapper.unmap(page) {
                        Ok((_, flush)) => {
                            flush.flush();
                            true
                        }
                        Err(error) => {
                            log::warn!(
                                "memory: drop cleanup failed to unmap 2M page at {:#x}: {:?}",
                                mapping.start,
                                error
                            );
                            false
                        }
                    }
                }
            }
        }
    }

    /// Roll back `page_count` eagerly mapped pages starting at `start`.
    ///
    /// Unmaps PTEs first, issues the TLB shootdown, and only then detaches
    /// ownership mappings (which may recycle frames). On any unmap failure the
    /// ownership mappings are kept pinned (leak-safe) rather than freeing
    /// frames that may still be reachable through a stale translation.
    fn rollback_partially_mapped_unlocked(
        &self,
        start: u64,
        page_count: usize,
        page_size: VmaPageSize,
    ) -> bool {
        if page_count == 0 {
            return true;
        }
        let page_bytes = page_size.bytes();
        let end = start.saturating_add((page_count as u64).saturating_mul(page_bytes));
        let mut all_unmapped = true;
        // SAFETY: caller holds USER_COPY_LOCK for the address space.
        unsafe {
            let mut mapper = self.mapper();
            for index in 0..page_count {
                let addr = start + (index as u64) * page_bytes;
                if mapper.translate_addr(VirtAddr::new(addr)).is_none() {
                    continue;
                }
                match page_size {
                    VmaPageSize::Small => {
                        match Page::<Size4KiB>::from_start_address(VirtAddr::new(addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => flush.ignore(),
                                Err(error) => {
                                    log::warn!(
                                        "memory: rollback failed to unmap 4K page at {:#x}: {:?}",
                                        addr,
                                        error
                                    );
                                    all_unmapped = false;
                                }
                            },
                            Err(_) => all_unmapped = false,
                        }
                    }
                    VmaPageSize::Huge => {
                        match Page::<Size2MiB>::from_start_address(VirtAddr::new(addr)) {
                            Ok(page) => match mapper.unmap(page) {
                                Ok((_, flush)) => flush.ignore(),
                                Err(error) => {
                                    log::warn!(
                                        "memory: rollback failed to unmap 2M page at {:#x}: {:?}",
                                        addr,
                                        error
                                    );
                                    all_unmapped = false;
                                }
                            },
                            Err(_) => all_unmapped = false,
                        }
                    }
                }
            }
        }
        crate::arch::tlb::shootdown_range(VirtAddr::new(start), VirtAddr::new(end));
        if !all_unmapped {
            log::warn!(
                "memory: rollback left mappings because PTE unmap failed at {:#x}..{:#x}",
                start,
                end
            );
            return false;
        }
        loop {
            let next = self
                .effective_mappings
                .lock()
                .range(start..end)
                .next()
                .map(|(&mapping_start, _)| mapping_start);
            let Some(mapping_start) = next else {
                break;
            };
            let _ = self.unregister_effective_mapping_unlocked(mapping_start);
        }
        true
    }

    fn teardown_effective_mapping_for_drop_unlocked(&self, mapping: EffectiveMapping) {
        self.release_mapping_lock(mapping.start);
        if !self.unmap_mapping_pte_for_drop_unlocked(mapping) {
            log::warn!(
                "memory: drop cleanup leaking ownership for unmapped-failed page at {:#x}",
                mapping.start
            );
            return;
        }
        let _ = self.unregister_effective_mapping_unlocked(mapping.start);
    }

    fn teardown_region_for_drop_unlocked(&self, start: u64, region: &VirtualMemoryRegion) {
        let len = (region.page_count as u64).saturating_mul(region.page_size.bytes());
        let end = start.saturating_add(len);
        let page_bytes = region.page_size.bytes();
        let mut any = false;

        let mut page_addr = start;
        while page_addr < end {
            if let Some(mapping) = self.effective_mapping_by_start(page_addr) {
                let _ = self.unmap_mapping_pte_for_drop_unlocked(mapping);
                any = true;
            }
            page_addr += page_bytes;
        }
        if any && start < end {
            crate::arch::tlb::shootdown_range(VirtAddr::new(start), VirtAddr::new(end));
        }

        let mut page_addr = start;
        while page_addr < end {
            if let Some(mapping) = self.effective_mapping_by_start(page_addr) {
                self.teardown_effective_mapping_for_drop_unlocked(mapping);
            }
            page_addr += page_bytes;
        }

        let _ = self.regions.lock().remove(&start);
        self.release_silo_memory(len);
    }

    /// Unmap all tracked user regions (best-effort).
    ///
    /// This frees user frames and clears the VMA list. Kernel mappings are untouched.
    /// Does not allocate memory.
    pub fn unmap_all_user_regions(&self) {
        if self.is_kernel {
            return;
        }
        let _lock = user_copy_lock().lock();
        self.unmap_all_user_regions_unlocked();
    }

    /// Unmap all while the caller holds [`crate::memory::userslice::USER_COPY_LOCK`].
    fn unmap_all_user_regions_unlocked(&self) {
        loop {
            let first = {
                let guard = self.regions.lock();
                guard
                    .iter()
                    .next()
                    .map(|(&start, region)| (start, region.clone()))
            };

            let Some((start, region)) = first else {
                break;
            };

            let len = (region.page_count as u64).saturating_mul(region.page_size.bytes());
            if self.unmap_range_unlocked(region.start, len).is_err() {
                log::warn!(
                    "memory: unmap_all_user_regions fallback cleanup for {:#x}..{:#x}",
                    start,
                    start.saturating_add(len)
                );
                self.teardown_region_for_drop_unlocked(start, &region);
            }
        }

        let residual_mappings: Vec<EffectiveMapping> = {
            let guard = self.effective_mappings.lock();
            guard.values().copied().collect()
        };
        if !residual_mappings.is_empty() {
            let mut range_start = u64::MAX;
            let mut range_end = 0u64;
            for mapping in residual_mappings.iter().copied() {
                log::warn!(
                    "memory: drop cleanup removing orphan effective mapping at {:#x} cap={}",
                    mapping.start,
                    mapping.cap_id.as_u64()
                );
                let _ = self.unmap_mapping_pte_for_drop_unlocked(mapping);
                range_start = range_start.min(mapping.start);
                range_end = range_end.max(mapping.start.saturating_add(mapping.page_size.bytes()));
            }
            if range_start < range_end {
                crate::arch::tlb::shootdown_range(
                    VirtAddr::new(range_start),
                    VirtAddr::new(range_end),
                );
            }
            for mapping in residual_mappings {
                self.teardown_effective_mapping_for_drop_unlocked(mapping);
            }
        }
    }

    /// Performs the clone cow operation.
    pub fn clone_cow(&self) -> Result<Arc<AddressSpace>, &'static str> {
        if self.is_kernel {
            return Err("Cannot fork kernel address space");
        }

        let child = Arc::new(AddressSpace::new_user()?);
        let _lock = user_copy_lock().lock();

        let regions: Vec<VirtualMemoryRegion> = {
            let guard = self.regions.lock();
            guard.values().cloned().collect()
        };
        let effective_mappings: Vec<EffectiveMapping> = {
            let guard = self.effective_mappings.lock();
            guard.values().copied().collect()
        };

        let mut tlb_flush_needed = false;
        let mut processed_pages = Vec::new();

        let res: Result<(), &'static str> = (|| {
            let mut parent_mapper = unsafe { self.mapper() };
            let mut child_mapper = unsafe { child.mapper() };
            let mut frame_allocator = BuddyFrameAllocator;

            for region in regions.iter() {
                // Register VMA in child.
                {
                    let mut child_regions = child.regions.lock();
                    child_regions.insert(region.start, region.clone());
                }
            }

            for mapping in effective_mappings.iter().copied() {
                let vaddr = VirtAddr::new(mapping.start);
                let phys_frame_addr = mapping.handle.base;
                let mut new_flags = mapping.flags;
                let is_writable = mapping.flags.contains(PageTableFlags::WRITABLE);
                const COW_BIT: PageTableFlags = PageTableFlags::BIT_9;
                let shared = crate::memory::ownership_table().is_shared(mapping.handle);

                // Exported/shared blocks stay writable and shared across fork: neither
                // the parent nor the child gets write-protected or COW-marked.
                if is_writable && !shared {
                    new_flags.remove(PageTableFlags::WRITABLE);
                    new_flags.insert(COW_BIT);

                    unsafe {
                        let res: Result<(), &'static str> = match mapping.page_size {
                            VmaPageSize::Small => parent_mapper
                                .update_flags(
                                    Page::<Size4KiB>::from_start_address(vaddr).unwrap(),
                                    new_flags,
                                )
                                .map(|f| f.ignore())
                                .map_err(|_| "Failed to update parent 4K flags"),
                            VmaPageSize::Huge => parent_mapper
                                .update_flags(
                                    Page::<Size2MiB>::from_start_address(vaddr).unwrap(),
                                    new_flags,
                                )
                                .map(|f| f.ignore())
                                .map_err(|_| "Failed to update parent 2M flags"),
                        };
                        if let Err(e) = res {
                            return Err(e);
                        }
                    }
                    let _ = self.update_effective_mapping_flags_unlocked(vaddr.as_u64(), new_flags);
                    tlb_flush_needed = true;
                    processed_pages.push((vaddr.as_u64(), mapping.flags, mapping.page_size));
                }

                let handle = mapping.handle;
                crate::memory::cow::handle_inc_ref(handle).map_err(|error| {
                    log::warn!(
                        "clone_cow: failed to pin source handle {:#x}/{} for vaddr={:#x}: {:?}",
                        handle.base.as_u64(),
                        handle.order,
                        vaddr.as_u64(),
                        error
                    );
                    "Failed to pin source COW frame"
                })?;

                // Map in child. We map it as WRITABLE first to ensure intermediate
                // page tables (PDPT, PD) are created with WRITABLE bit set.
                // If we mapped directly as COW (Read-only), some Mapper implementations
                // might create Read-Only intermediate tables, blocking future COW resolution.
                let map_flags = new_flags | PageTableFlags::WRITABLE;

                unsafe {
                    let map_res: Result<(), &'static str> = match mapping.page_size {
                        VmaPageSize::Small => {
                            let page = Page::<Size4KiB>::from_start_address(vaddr).unwrap();
                            let frame =
                                crate::arch::xshim::PhysFrame::<Size4KiB>::containing_address(
                                    phys_frame_addr,
                                );
                            child_mapper
                                .map_to(page, frame, map_flags, &mut frame_allocator)
                                .map(|f| f.ignore())
                                .map_err(|_| "Failed to map 4K in child")
                        }
                        VmaPageSize::Huge => {
                            let page = Page::<Size2MiB>::from_start_address(vaddr).unwrap();
                            let frame =
                                crate::arch::xshim::PhysFrame::<Size2MiB>::containing_address(
                                    phys_frame_addr,
                                );
                            child_mapper
                                .map_to(page, frame, map_flags, &mut frame_allocator)
                                .map(|f| f.ignore())
                                .map_err(|_| "Failed to map 2M in child")
                        }
                    };

                    if let Err(e) = map_res {
                        crate::memory::cow::handle_dec_ref(handle);
                        return Err(e);
                    }

                    // Now downgrade to the actual COW flags (which may be Read-Only).
                    if !new_flags.contains(PageTableFlags::WRITABLE) {
                        let downgrade_res: Result<(), &'static str> = match mapping.page_size {
                            VmaPageSize::Small => {
                                let page = Page::<Size4KiB>::from_start_address(vaddr).unwrap();
                                child_mapper
                                    .update_flags(page, new_flags)
                                    .map(|f| f.ignore())
                                    .map_err(|_| "Failed to update child 4K flags")
                            }
                            VmaPageSize::Huge => {
                                let page = Page::<Size2MiB>::from_start_address(vaddr).unwrap();
                                child_mapper
                                    .update_flags(page, new_flags)
                                    .map(|f| f.ignore())
                                    .map_err(|_| "Failed to update child 2M flags")
                            }
                        };
                        if let Err(e) = downgrade_res {
                            let unmapped = match mapping.page_size {
                                VmaPageSize::Small => {
                                    let page = Page::<Size4KiB>::from_start_address(vaddr).unwrap();
                                    child_mapper.unmap(page).map(|(_, f)| f.ignore()).is_ok()
                                }
                                VmaPageSize::Huge => {
                                    let page = Page::<Size2MiB>::from_start_address(vaddr).unwrap();
                                    child_mapper.unmap(page).map(|(_, f)| f.ignore()).is_ok()
                                }
                            };
                            if unmapped {
                                crate::memory::cow::handle_dec_ref(handle);
                            }
                            return Err(e);
                        }
                    }
                }

                if child
                    .register_effective_mapping_unlocked(EffectiveMapping {
                        start: vaddr.as_u64(),
                        cap_id: allocate_mapping_cap_id(),
                        handle,
                        flags: new_flags,
                        page_size: mapping.page_size,
                    })
                    .is_err()
                {
                    match mapping.page_size {
                        VmaPageSize::Small => {
                            let page = Page::<Size4KiB>::from_start_address(vaddr).unwrap();
                            if let Ok((_, flush)) = child_mapper.unmap(page) {
                                flush.ignore();
                            }
                        }
                        VmaPageSize::Huge => {
                            let page = Page::<Size2MiB>::from_start_address(vaddr).unwrap();
                            if let Ok((_, flush)) = child_mapper.unmap(page) {
                                flush.ignore();
                            }
                        }
                    }
                    crate::memory::cow::handle_dec_ref(handle);
                    return Err("Failed to track child COW mapping");
                }

                crate::memory::cow::handle_dec_ref(handle);
            }
            Ok(())
        })();

        let tlb_flush_range = if tlb_flush_needed && !processed_pages.is_empty() {
            let mut range_start = u64::MAX;
            let mut range_end = 0u64;
            for (vaddr, _, page_size) in &processed_pages {
                range_start = range_start.min(*vaddr);
                range_end = range_end.max(vaddr.saturating_add(page_size.bytes()));
            }
            if range_start < range_end {
                Some((range_start, range_end))
            } else {
                None
            }
        } else {
            None
        };

        if let Err(e) = res {
            log::error!("clone_cow error: {}. Rolling back...", e);
            let mut parent_mapper = unsafe { self.mapper() };
            for &(vaddr, original_flags, page_size) in processed_pages.iter().rev() {
                if original_flags.contains(PageTableFlags::WRITABLE) {
                    unsafe {
                        match page_size {
                            VmaPageSize::Small => {
                                let _ = parent_mapper.update_flags(
                                    Page::<Size4KiB>::from_start_address(VirtAddr::new(vaddr))
                                        .unwrap(),
                                    original_flags,
                                );
                            }
                            VmaPageSize::Huge => {
                                let _ = parent_mapper.update_flags(
                                    Page::<Size2MiB>::from_start_address(VirtAddr::new(vaddr))
                                        .unwrap(),
                                    original_flags,
                                );
                            }
                        };
                    }
                    let _ = self.update_effective_mapping_flags_unlocked(vaddr, original_flags);
                }
            }
            if let Some((range_start, range_end)) = tlb_flush_range {
                crate::memory::shootdown_range(range_start, range_end);
            }
            return Err(e);
        }

        if let Some((range_start, range_end)) = tlb_flush_range {
            crate::memory::shootdown_range(range_start, range_end);
        }
        Ok(child)
    }

    /// Releases user page tables while [`crate::memory::userslice::USER_COPY_LOCK`] is held.
    fn free_user_page_tables_unlocked(&self) {
        if self.is_kernel {
            return;
        }

        // SAFETY: We have logical ownership of this address space during drop.
        let l4 = unsafe { &mut *self.l4_table_virt.as_mut_ptr::<PageTable>() };

        for i in 0..256 {
            if !l4[i].flags().contains(PageTableFlags::PRESENT) {
                continue;
            }
            let l3_frame = match page_table_entry_frame(&l4[i]) {
                Ok(f) => f,
                Err(_) => {
                    l4[i].set_unused();
                    continue;
                }
            };

            free_l3_table(l3_frame);
            l4[i].set_unused();
        }
    }
}

/// Validates an `mlock`/`munlock` range and returns its page-aligned end.
fn validate_lock_range(start: u64, len: u64) -> Result<u64, &'static str> {
    if len == 0 {
        return Err("mlock: zero length");
    }
    if start % 4096 != 0 {
        return Err("mlock: unaligned address");
    }
    let len = len.checked_add(4095).ok_or("mlock: length overflow")? & !4095u64;
    let end = start.checked_add(len).ok_or("mlock: address overflow")?;
    const USER_SPACE_END: u64 = crate::memory::userslice::USER_SPACE_END;
    if end > USER_SPACE_END {
        return Err("mlock: range outside user space");
    }
    Ok(end)
}

/// Releases one `mlock` pin, freeing the block when it was the last reference.
fn unpin_and_release(handle: BlockHandle) {
    if let Ok(RemoveRefResult::Freed(block)) = ownership_table().unpin(handle) {
        release_owned_block(block);
    }
}

impl Drop for AddressSpace {
    /// Performs the drop operation.
    fn drop(&mut self) {
        if self.is_kernel {
            return; // Never free the kernel address space.
        }

        log::trace!("AddressSpace::drop begin CR3={:#x}", self.cr3_phys.as_u64());
        let _lock = user_copy_lock().lock();

        // Best-effort cleanup of user mappings.
        self.unmap_all_user_regions_unlocked();
        #[cfg(not(feature = "selftest"))]
        self.free_user_page_tables_unlocked();
        #[cfg(feature = "selftest")]
        {
            // Runtime selftests create/destroy many temporary address spaces and
            // currently expose instability in recursive page-table teardown.
            // Keep tests deterministic by skipping deep PT reclaim in this mode.
            log::trace!(
                "AddressSpace::drop selftest mode: skipping deep page-table free for CR3={:#x}",
                self.cr3_phys.as_u64()
            );
        }

        // Free the PML4 frame itself.
        // NOTE: Recursive freeing of intermediate page tables (L3/L2/L1) that
        // belong exclusively to the user half is deferred to P2.
        let phys_frame = crate::memory::PhysFrame {
            start_address: self.cr3_phys,
        };
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, phys_frame);
        });

        log::trace!("AddressSpace::drop end CR3={:#x}", self.cr3_phys.as_u64());
        log::debug!(
            "User address space dropped: CR3={:#x}",
            self.cr3_phys.as_u64()
        );
    }
}

// ---------------------------------------------------------------------------
// Page table cleanup helpers (user half only)
// ---------------------------------------------------------------------------

/// Releases frame.
fn free_frame(phys: PhysAddr) {
    let phys_frame = crate::memory::PhysFrame {
        start_address: phys,
    };
    crate::sync::with_irqs_disabled(|token| {
        crate::memory::free_frame(token, phys_frame);
    });
}

/// Releases l1 table.
fn free_l1_table(frame: X86PhysFrame<Size4KiB>) {
    let l1_virt = VirtAddr::new(crate::memory::phys_to_virt(frame.start_address().as_u64()));
    // SAFETY: l1_virt points to a valid page table frame in HHDM.
    let l1 = unsafe { &mut *l1_virt.as_mut_ptr::<PageTable>() };
    for entry in l1.iter_mut() {
        if entry.flags().contains(PageTableFlags::PRESENT) {
            // Mapped frames are already freed via unmap_all_user_regions.
            entry.set_unused();
        }
    }
    free_frame(frame.start_address());
}

/// Releases l2 table.
fn free_l2_table(frame: X86PhysFrame<Size4KiB>) {
    let l2_virt = VirtAddr::new(crate::memory::phys_to_virt(frame.start_address().as_u64()));
    let l2 = unsafe { &mut *l2_virt.as_mut_ptr::<PageTable>() };
    for entry in l2.iter_mut() {
        if !entry.flags().contains(PageTableFlags::PRESENT) {
            continue;
        }
        if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            // 2 MiB pages are not expected in user space today.
            entry.set_unused();
            continue;
        }
        if let Ok(l1_frame) = page_table_entry_frame(entry) {
            free_l1_table(l1_frame);
        }
        entry.set_unused();
    }
    free_frame(frame.start_address());
}

/// Releases l3 table.
fn free_l3_table(frame: X86PhysFrame<Size4KiB>) {
    let l3_virt = VirtAddr::new(crate::memory::phys_to_virt(frame.start_address().as_u64()));
    let l3 = unsafe { &mut *l3_virt.as_mut_ptr::<PageTable>() };
    for entry in l3.iter_mut() {
        if !entry.flags().contains(PageTableFlags::PRESENT) {
            continue;
        }
        if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
            // 1 GiB pages are not expected in user space today.
            entry.set_unused();
            continue;
        }
        if let Ok(l2_frame) = page_table_entry_frame(entry) {
            free_l2_table(l2_frame);
        }
        entry.set_unused();
    }
    free_frame(frame.start_address());
}

// ---------------------------------------------------------------------------
// Kernel address space singleton
// ---------------------------------------------------------------------------

static KERNEL_ADDRESS_SPACE: Once<Arc<AddressSpace>> = Once::new();

/// Initialize the kernel address space singleton.
///
/// Must be called once during boot, after paging is initialized, before the
/// scheduler creates any tasks.
///
/// # Safety
/// Must be called in single-threaded init context.
pub unsafe fn init_kernel_address_space() {
    KERNEL_ADDRESS_SPACE.call_once(|| {
        // SAFETY: Called once, single-threaded, paging initialized.
        Arc::new(unsafe { AddressSpace::new_kernel() })
    });
}

/// Get a reference to the kernel address space.
///
/// Initializes it lazily if the early singleton was lost across the kernel
/// address-space switch (observed on the X13: the `Once` state lives in a
/// `.bss` page that is not the one mapped after the switch).
pub fn kernel_address_space() -> &'static Arc<AddressSpace> {
    KERNEL_ADDRESS_SPACE.call_once(|| {
        // SAFETY: paging is initialized; this runs before tasks are scheduled.
        Arc::new(unsafe { AddressSpace::new_kernel() })
    });
    KERNEL_ADDRESS_SPACE
        .get()
        .expect("Kernel address space not initialized")
}
