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

//! Virtual Memory Management (Paging) for Strat9-OS
//!
//! Uses the `x86_64` crate's `OffsetPageTable` which is designed for the HHDM
//! (Higher Half Direct Map) pattern : exactly what the UEFI bootloader provides.
//!
//! Provides map/unmap/translate operations on the active page table.

use crate::{
    arch::xshim::{PageTableFlags, PhysAddr, PhysFrame as X86PhysFrame, Size4KiB, VirtAddr},
    x86_crate_shim::{
        registers::control::Cr3,
        structures::paging::{
            FrameAllocator as X86FrameAllocator, Mapper, OffsetPageTable, Page, PageTable,
            Translate,
        },
    },
};

use crate::{
    memory::frame::{FrameAllocOptions, FramePurpose},
    sync::SpinLock,
};

/// Wrapper around the buddy allocator implementing the x86_64 crate's `FrameAllocator` trait.
///
/// Used by `OffsetPageTable` when it needs a new intermediate page-table node
/// (PML4 / PDPT / PD / PT).
///
/// # Safety invariant: page-table frames MUST be zeroed
///
/// The x86_64 CPU page-table walker reads all 512 entries of every
/// intermediate node it traverses, regardless of which entries are "in use".
/// If a newly allocated page-table frame contains stale bytes (left behind by
/// the slab allocator or a previous allocation), any non-zero entry is decoded
/// as a valid PTE pointing to an arbitrary physical address.  The first fetch
/// from such an address becomes the new RIP after the Ring 3 transition :
/// explaining why RIP is non-deterministic across boots.
///
/// `BuddyFrameAllocator` enforces zeroing via `FrameAllocOptions::new()
///  .purpose(FramePurpose::PageTable)` which:
///
///  1. Calls the buddy allocator for a raw order-0 frame.
///  2. CAS-claims the frame via the [`MetaSlot`](crate::memory::MetaSlot) refcount field
///     (`REFCOUNT_UNUSED` => `1`).
///  3. Zeros the 4 KiB with a single `ptr::write_bytes` through the HHDM.
///  4. Sets purpose flags on the [`MetaSlot`](crate::memory::MetaSlot) with `Release` ordering.
///  5. Stores `refcount = 1` with `Release` ordering so any future reader
///     that loads the refcount with `Acquire` observes a fully-initialised frame.
///
/// This matches the Asterinas OSTD pattern (`FrameAllocOptions` + per-frame
/// [`MetaSlot`](crate::memory::MetaSlot) with refcount CAS). Metadata lives in
/// dedicated slots (not in mapped page bytes); see [`get_meta_slot`](crate::memory::get_meta_slot).
pub struct BuddyFrameAllocator;

// SAFETY: `BuddyFrameAllocator::allocate_frame` returns 4KiB-aligned,
// exclusively-owned physical frames.  Exclusive ownership is guaranteed by
// the buddy's own bitmap + free-list discipline.  Frames allocated with
// `FramePurpose::PageTable` are always fully zeroed before being returned.
#[cfg(target_arch = "x86_64")]
unsafe impl X86FrameAllocator<Size4KiB> for BuddyFrameAllocator {
    fn allocate_frame(&mut self) -> Option<X86PhysFrame<Size4KiB>> {
        // `with_irqs_disabled` produces a real `IrqDisabledToken`, saving and
        // restoring RFLAGS, so it is correct even when the caller already holds
        // IRQs disabled (e.g. during early boot or under a scheduler/AddressSpace
        // lock).
        let frame = crate::sync::with_irqs_disabled(|token| {
            FrameAllocOptions::new()
                .purpose(FramePurpose::PageTable)
                .allocate(token)
        })
        .ok()?;

        // `PageTable` purpose enforces:
        //  - `zeroed = true` unconditionally (cannot be overridden by callers).
        //  - `FrameMeta::flags` stamped with `KERNEL | ALLOCATED`.
        //  - `FrameMeta::refcount` set to 1 with `Release` ordering after
        //    zeroing, so any `Acquire` load of the refcount observes a clean
        //    frame.
        X86PhysFrame::from_start_address(frame.start_address).ok()
    }
}
#[cfg(not(target_arch = "x86_64"))]
impl crate::arch::x86_64::structures::paging::FrameAllocator<crate::arch::xshim::Size4KiB>
    for BuddyFrameAllocator
{
    fn allocate_frame(
        &mut self,
    ) -> Option<crate::arch::xshim::PhysFrame<crate::arch::xshim::Size4KiB>> {
        None // R2: real Sv48 frame allocation
    }
}

/// Paging initialization flag.
static mut PAGING_READY: bool = false;

/// Physical address of the kernel's level-4 page table (set at init, never changes).
static mut KERNEL_CR3: PhysAddr = PhysAddr::new_truncate(0);

/// Serializes mutations of the canonical kernel page tables.
///
/// The active-CR3 mapping helpers are still caller-synchronized by their own
/// higher-level address-space locks, but kernel-global mappings such as vmalloc
/// must not race while allocating or wiring intermediate page-table levels.
static KERNEL_PT_LOCK: SpinLock<()> = SpinLock::new(());

/// Returns whether initialized.
pub fn is_initialized() -> bool {
    #[cfg(target_arch = "riscv64")]
    {
        return crate::arch::riscv64::paging::root_physical_address() != 0;
    }
    unsafe { *(&raw const PAGING_READY) }
}

/// Initialize the paging subsystem.
///
/// Reads the active CR3 (level-4 page table) and creates an `OffsetPageTable`
/// mapper using the HHDM offset for physical-to-virtual translation.
///
/// Must be called after the buddy allocator and HHDM offset are initialized.
pub fn init(hhdm_offset: u64) {
    #[cfg(target_arch = "riscv64")]
    {
        // Sv39 is set up and activated by the riscv64 boot path; keep the
        // generic entry point harmless so shared callers do not touch CR3.
        let _ = hhdm_offset;
        log::info!(
            "Paging initialized (riscv64 Sv39): root={:#x}",
            crate::arch::riscv64::paging::root_physical_address(),
        );
        return;
    }
    let phys_offset = VirtAddr::new(hhdm_offset);
    let (level_4_frame, _flags) = Cr3::read();
    let level_4_phys = level_4_frame.start_address().as_u64();
    let level_4_virt = phys_offset + level_4_phys;

    // SAFETY: called once during single-threaded init. The HHDM offset correctly
    // maps all physical RAM to virtual addresses. CR3 points to a valid page table
    // set up by the bootloader.
    unsafe {
        let kcr3 = &raw mut KERNEL_CR3;
        *kcr3 = level_4_frame.start_address();
        let ready = &raw mut PAGING_READY;
        *ready = true;
    }

    log::info!(
        "Paging initialized: CR3={:#x}, HHDM={:#x}, L4 table @ {:#x}",
        level_4_phys,
        hhdm_offset,
        level_4_virt.as_u64(),
    );
}

/// Map all RAM regions from the memory map into the HHDM.
///
/// This ensures that every byte of physical RAM is accessible through the
/// higher-half direct map. Should be called after paging::init.
/// Fix for VMWare Workstation which doesn't identity-map all RAM by default, causing
/// the kernel to crash when it tries to access unmapped RAM (e.g. for the buddy allocator's
/// metadata array). The bootloader's initial map only covers the first 1GB of RAM, which is not enough
/// for our 2GB test VM. This function lazily maps any missing RAM regions on
/// demand using `ensure_identity_map_range()`, which checks if the region is already mapped
/// before mapping it. This allows the kernel to boot successfully on VMWare Workstation without
/// requiring changes to the bootloader configuration.
///
pub fn map_all_ram(memory_regions: &[crate::boot::entry::MemoryRegion]) {
    use crate::boot::entry::MemoryKind;

    for region in memory_regions {
        if matches!(region.kind, MemoryKind::Free | MemoryKind::Reclaim) {
            log::debug!(
                "Mapping RAM region to HHDM: phys=0x{:x}..0x{:x}",
                region.base,
                region.base + region.size
            );
            ensure_hhdm_range(
                region.base,
                region.size,
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
            );
        }
    }
}

/// Map a virtual page to a physical frame with the given flags.
///
/// Intermediate page tables are allocated from the buddy allocator as needed.
pub fn map_page(
    page: Page<Size4KiB>,
    frame: X86PhysFrame<Size4KiB>,
    flags: PageTableFlags,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "riscv64")]
    {
        // Single global Sv39 root: the active table is the kernel table.
        return crate::arch::riscv64::paging::map_4k(
            page.start_address().as_u64(),
            frame.start_address().as_u64(),
            crate::arch::riscv64::paging::leaf_flags_from_shim(flags),
        )
        .map_err(|_| "Failed to map page");
    }
    if !is_initialized() {
        return Err("Paging not initialized");
    }
    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    let (level_4_frame, _) = Cr3::read();
    let level_4_virt = phys_offset + level_4_frame.start_address().as_u64();
    // SAFETY: level_4_virt points to the active CR3 PML4 via HHDM.
    let mapper = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mut mapper = unsafe { OffsetPageTable::new(mapper, phys_offset) };
    let mut allocator = BuddyFrameAllocator;

    unsafe {
        mapper
            .map_to(page, frame, flags, &mut allocator)
            .map_err(|_| "Failed to map page")?
            .flush();
    }
    Ok(())
}

/// Map a page into the kernel's canonical page tables (not the active CR3).
///
/// This ensures that the mapping is visible from all address spaces, because
/// every user address space clones the kernel half (PML4[256..512]) from the
/// kernel's L4 table at creation time.
///
/// Used by vmalloc so that heap allocations are kernel-global.
/// Intermediate page tables are allocated from the buddy allocator as needed.
pub fn map_page_kernel(
    page: Page<Size4KiB>,
    frame: X86PhysFrame<Size4KiB>,
    flags: PageTableFlags,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "riscv64")]
    {
        if !is_initialized() {
            return Err("Paging not initialized");
        }
        let _guard = KERNEL_PT_LOCK.lock();
        return crate::arch::riscv64::paging::map_4k(
            page.start_address().as_u64(),
            frame.start_address().as_u64(),
            crate::arch::riscv64::paging::leaf_flags_from_shim(flags),
        )
        .map_err(|_| "Failed to map page (kernel)");
    }
    if !is_initialized() {
        return Err("Paging not initialized");
    }
    let _guard = KERNEL_PT_LOCK.lock();
    // SAFETY: KERNEL_CR3 is set once during init and never changes.
    let kernel_cr3 = unsafe { *(&raw const KERNEL_CR3) };
    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    let level_4_virt = phys_offset + kernel_cr3.as_u64();
    // SAFETY: level_4_virt points to the kernel's L4 table via HHDM.
    let mapper = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mut mapper = unsafe { OffsetPageTable::new(mapper, phys_offset) };
    let mut allocator = BuddyFrameAllocator;

    unsafe {
        use crate::x86_crate_shim::structures::paging::mapper::MapToError;
        mapper
            .map_to(page, frame, flags, &mut allocator)
            .map_err(|e| match e {
                MapToError::ParentEntryHugePage => "Failed to map page (kernel): parent huge page",
                MapToError::PageAlreadyMapped(_) => {
                    "Failed to map page (kernel): page already mapped"
                }
                MapToError::FrameAllocationFailed => {
                    "Failed to map page (kernel): frame allocation failed"
                }
                _ => "Failed to map page (kernel): unknown mapper error",
            })?
            .flush();
    }
    Ok(())
}

/// Base virtual address for kernel-global high-half MMIO mappings whose
/// physical BAR cannot live in the HHDM (`phys_to_virt` would wrap into the
/// low half).
///
/// Starts at the end of the 1 GiB vmalloc arena (0xffff_c000_4000_0000), inside
/// the same PML4[384] subtree that `vmalloc::init()` anchors before any user
/// address space exists. User address spaces clone that PML4 entry (sharing
/// the PDPT table), so mappings added here later are visible from user CR3s
/// too.
///
/// Slot stride is 1 MiB. Slots must not collide:
/// - 0: xHCI
/// - 1: virtio-gpu common
/// - 2: virtio-gpu notify
/// - 3: virtio-gpu device config
pub const MMIO_HIGH_VA_BASE: u64 = 0xffff_c000_4000_0000;
const MMIO_HIGH_SLOT_STRIDE: u64 = 0x10_0000;

/// Map `[phys_base, phys_base + len)` into the shared high-half MMIO slot and
/// return the virtual address corresponding to `phys_base` (exact window
/// start, accounting for an unaligned `phys_base`).
///
/// # Safety
/// The physical range must be valid MMIO; the caller must not hand the same
/// slot to two devices and must not access the returned address beyond `len`.
pub unsafe fn map_mmio_high(
    phys_base: u64,
    len: usize,
    slot: usize,
) -> Result<usize, &'static str> {
    if len == 0 {
        return Err("MMIO high-half map: zero length");
    }
    let phys_end = phys_base
        .checked_add(len as u64)
        .ok_or("MMIO high-half map: physical range overflow")?;
    let slot_off = (slot as u64)
        .checked_mul(MMIO_HIGH_SLOT_STRIDE)
        .ok_or("MMIO high-half map: slot overflow")?;
    let base_va = MMIO_HIGH_VA_BASE
        .checked_add(slot_off)
        .ok_or("MMIO high-half map: VA overflow")?;
    let phys_aligned = phys_base & !0xFFF;
    let mapped_end = phys_end
        .checked_add(0xFFF)
        .ok_or("MMIO high-half map: length overflow")?
        & !0xFFF;
    if mapped_end - phys_aligned > MMIO_HIGH_SLOT_STRIDE {
        return Err("MMIO high-half map: window exceeds slot");
    }
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    let mut off = 0u64;
    while phys_aligned + off < mapped_end {
        let page = Page::containing_address(VirtAddr::new(base_va + off));
        let frame = X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(phys_aligned + off));
        map_page_kernel(page, frame, flags)?;
        off += 4096;
    }
    Ok((base_va + (phys_base & 0xFFF)) as usize)
}

/// Unmap a page from the active CR3, returning the physical frame.
pub fn unmap_page(page: Page<Size4KiB>) -> Result<X86PhysFrame<Size4KiB>, &'static str> {
    #[cfg(target_arch = "riscv64")]
    {
        let phys = crate::arch::riscv64::paging::unmap_4k(page.start_address().as_u64())
            .map_err(|_| "Failed to unmap page")?;
        return Ok(X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            phys,
        )));
    }
    if !is_initialized() {
        return Err("Paging not initialized");
    }
    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    let (level_4_frame, _) = Cr3::read();
    let level_4_virt = phys_offset + level_4_frame.start_address().as_u64();
    // SAFETY: level_4_virt points to the active CR3 PML4 via HHDM.
    let mapper = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mut mapper = unsafe { OffsetPageTable::new(mapper, phys_offset) };
    let (frame, flush) = mapper.unmap(page).map_err(|_| "Failed to unmap page")?;
    flush.flush();
    Ok(frame)
}

/// Unmap a page from the kernel's canonical page tables.
///
/// This is the counterpart to `map_page_kernel`. It removes the mapping from
/// the kernel's L4 table so that the page is no longer visible in any address
/// space.
pub fn unmap_page_kernel(page: Page<Size4KiB>) -> Result<X86PhysFrame<Size4KiB>, &'static str> {
    #[cfg(target_arch = "riscv64")]
    {
        let _guard = KERNEL_PT_LOCK.lock();
        let phys = crate::arch::riscv64::paging::unmap_4k(page.start_address().as_u64())
            .map_err(|_| "Failed to unmap page (kernel)")?;
        return Ok(X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(
            phys,
        )));
    }
    if !is_initialized() {
        return Err("Paging not initialized");
    }
    let _guard = KERNEL_PT_LOCK.lock();
    // SAFETY: KERNEL_CR3 is set once during init and never changes.
    let kernel_cr3 = unsafe { *(&raw const KERNEL_CR3) };
    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    let level_4_virt = phys_offset + kernel_cr3.as_u64();
    // SAFETY: level_4_virt points to the kernel's L4 table via HHDM.
    let mapper = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mut mapper = unsafe { OffsetPageTable::new(mapper, phys_offset) };
    let (frame, flush) = mapper
        .unmap(page)
        .map_err(|_| "Failed to unmap page (kernel)")?;
    flush.flush();
    Ok(frame)
}

/// Translate a virtual address to its mapped physical address.
///
/// Returns `None` if the address is not mapped.
pub fn translate(addr: VirtAddr) -> Option<PhysAddr> {
    #[cfg(target_arch = "riscv64")]
    {
        return crate::arch::riscv64::paging::translate(addr.as_u64()).map(PhysAddr::new);
    }
    if !is_initialized() {
        return None;
    }
    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    let (level_4_frame, _) = Cr3::read();
    let level_4_virt = phys_offset + level_4_frame.start_address().as_u64();
    // SAFETY: level_4_virt points to the active CR3 PML4 via HHDM.
    let mapper = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mapper = unsafe { OffsetPageTable::new(mapper, phys_offset) };
    mapper.translate_addr(addr)
}

#[allow(dead_code)] // Retained active-page-table translation wrapper.
fn translate_via_active_page_tables(addr: VirtAddr) -> Option<PhysAddr> {
    translate_via_active_page_tables_sized(addr).map(|(phys, _)| phys)
}

/// Same walk as [`translate_via_active_page_tables`], also returning the size in
/// bytes of the leaf page that maps `addr` (4 KiB, 2 MiB or 1 GiB).
fn translate_via_active_page_tables_sized(addr: VirtAddr) -> Option<(PhysAddr, u64)> {
    let hhdm = crate::memory::hhdm_offset();
    let (level_4_frame, _) = Cr3::read();

    unsafe {
        let l4_ptr = (level_4_frame.start_address().as_u64() + hhdm) as *const u64;
        let l4e = *l4_ptr.add(((addr.as_u64() >> 39) & 0x1FF) as usize);
        if l4e & 1 == 0 {
            return None;
        }

        let l3_ptr = ((l4e & 0x000F_FFFF_FFFF_F000) + hhdm) as *const u64;
        let l3e = *l3_ptr.add(((addr.as_u64() >> 30) & 0x1FF) as usize);
        if l3e & 1 == 0 {
            return None;
        }
        if l3e & 0x80 != 0 {
            return Some((
                PhysAddr::new((l3e & 0x000F_FFFF_C000_0000) + (addr.as_u64() & 0x3FFF_FFFF)),
                1 << 30,
            ));
        }

        let l2_ptr = ((l3e & 0x000F_FFFF_FFFF_F000) + hhdm) as *const u64;
        let l2e = *l2_ptr.add(((addr.as_u64() >> 21) & 0x1FF) as usize);
        if l2e & 1 == 0 {
            return None;
        }
        if l2e & 0x80 != 0 {
            return Some((
                PhysAddr::new((l2e & 0x000F_FFFF_FFE0_0000) + (addr.as_u64() & 0x1F_FFFF)),
                1 << 21,
            ));
        }

        let l1_ptr = ((l2e & 0x000F_FFFF_FFFF_F000) + hhdm) as *const u64;
        let l1e = *l1_ptr.add(((addr.as_u64() >> 12) & 0x1FF) as usize);
        if l1e & 1 == 0 {
            return None;
        }

        Some((
            PhysAddr::new((l1e & 0x000F_FFFF_FFFF_F000) + (addr.as_u64() & 0xFFF)),
            4096,
        ))
    }
}

/// Returns whether the current page tables map the HHDM view of the whole range.
///
/// This helper is safe before `paging::init()` and is intended for early boot
/// allocators that must only touch memory already reachable through the current
/// firmware-provided direct map.
pub fn is_hhdm_range_mapped_now(phys_base: u64, size: u64) -> bool {
    if size == 0 {
        return true;
    }

    // riscv64 boots in bare mode (identity mapping) and the Sv39 mapper
    // keeps an identity mapping for every RAM/MMIO region from the DTB, so
    // accessibility is tracked by the physical-access range rather than by
    // walking x86 page tables.
    #[cfg(target_arch = "riscv64")]
    {
        return crate::memory::physical_access::identity_range_accessible(phys_base, size);
    }

    let start = phys_base & !0xFFF;
    let end = phys_base.saturating_add(size).saturating_add(0xFFF) & !0xFFF;

    crate::e9_mark!(b'*');
    let mut phys = start;
    while phys < end {
        let virt = VirtAddr::new(crate::memory::phys_to_virt(phys));
        let (mapped, page_size) = match translate_via_active_page_tables_sized(virt) {
            Some(m) => m,
            None => return false,
        };
        if mapped.as_u64() != phys {
            return false;
        }
        // A 2 MiB / 1 GiB leaf maps the rest of its extent linearly, so every
        // 4 KiB page up to the end of this leaf is mapped identically: skip it
        // instead of re-walking the tables once per page (a 2 GiB region was
        // ~500k walks, repeated by boot_alloc's binary search).
        let remaining_in_page = page_size - (virt.as_u64() & (page_size - 1));
        phys = phys.saturating_add(remaining_in_page);
    }
    crate::e9_mark!(b'+');
    true
}

/// Read the current CR3 value (physical address of the active level-4 page table).
pub fn active_page_table() -> PhysAddr {
    #[cfg(target_arch = "riscv64")]
    {
        return PhysAddr::new(crate::arch::riscv64::paging::root_physical_address());
    }
    let (frame, _) = Cr3::read();
    frame.start_address()
}

/// Return the physical address of the kernel's level-4 page table.
///
/// This is the CR3 value captured at init time : used by `AddressSpace::new_user()`
/// to clone kernel mappings (PML4 entries 256..512) into new address spaces.
pub fn kernel_l4_phys() -> PhysAddr {
    #[cfg(target_arch = "riscv64")]
    {
        return PhysAddr::new(crate::arch::riscv64::paging::root_physical_address());
    }
    // SAFETY: Written once during single-threaded init, read-only after that.
    unsafe { *(&raw const KERNEL_CR3) }
}

/// Ensure a physical address is identity-mapped in the HHDM region.
///
/// If the page is not present, it is mapped with Read/Write permissions.
/// This is used to lazily map MMIO or legacy BIOS regions (like ACPI tables)
/// that might have been skipped by the bootloader's initial map.
pub fn ensure_identity_map(phys_addr: u64) {
    let virt_addr = crate::memory::phys_to_virt(phys_addr);
    let page = Page::<Size4KiB>::containing_address(VirtAddr::new(virt_addr));
    let frame = X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(phys_addr));

    if translate(VirtAddr::new(virt_addr)).is_none() {
        log::debug!(
            "Identity mapping missing page: {:#x} -> {:#x}",
            phys_addr,
            virt_addr
        );
        let _ = (page, frame);
        ensure_hhdm_range(phys_addr, 1, uncached_hhdm_flags());
    }
}

/// Ensure a physical range is mapped in the HHDM region.
///
/// Builds a single `OffsetPageTable` for the entire range instead of
/// one per page, and emits a single summary log instead of per-page noise.
pub fn ensure_identity_map_range(phys_base: u64, size: u64) {
    ensure_hhdm_range(phys_base, size, uncached_hhdm_flags());
}

fn uncached_hhdm_flags() -> PageTableFlags {
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE;
    #[cfg(target_arch = "x86_64")]
    let flags = flags | PageTableFlags::WRITE_THROUGH; // PAT[3] = UC, not UC-.
    flags
}

/// Flags selecting write-combining (WC) for a 4 KiB HHDM mapping.
///
/// The PAT index is `(PAT << 2) | (PCD << 1) | PWT` with PAT = PTE bit 12.
/// `arch::x86_64::pat::init()` programs slot 1 (index `0b001`) as WC, which a
/// leaf selects with `PWT = 1`, `PCD = 0` and the PAT bit clear. Setting bit
/// 12 instead would select slot 4, which stays Uncacheable.
#[cfg(target_arch = "x86_64")]
fn wc_hhdm_flags() -> PageTableFlags {
    // PAT index for 4 KiB pages is `(PAT << 2) | (PCD << 1) | PWT`.
    // PA1 is programmed to Write-Combining by `arch::x86_64::pat`, so a WC
    // leaf selects it with PWT=1, PCD=0 and the PAT bit (bit 12) clear.
    // Using bit 12 here would select PA4, which stays Uncacheable.
    PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::WRITE_THROUGH
}

/// Whether this CPU can map memory as write-combining through PAT.
///
/// Returns `false` on architectures without PAT.
pub fn framebuffer_wc_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::pat::wc_supported()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Map a physical framebuffer range into the HHDM as write-combining (WC).
///
/// Unlike [`ensure_identity_map_range`], this helper **updates** the cache
/// policy of pages that are already mapped (firmware framebuffer mappings or
/// RAM the bootloader already described): a WC framebuffer is only useful if
/// the existing WB/UC leaf is rewritten. Pages that are not mapped at all are
/// created with WC flags.
///
/// Only the requested range is touched. On CPUs whose PAT has no WC slot the
/// call falls back to the UC identity mapping so the framebuffer remains
/// usable (with slower MMIO writes) instead of unmapped.
pub fn ensure_framebuffer_range_wc(phys_base: u64, size: u64) {
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (phys_base, size);
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        use crate::x86_crate_shim::structures::paging::{
            mapper::{MappedFrame, TranslateResult},
            PageSize, Size1GiB, Size2MiB,
        };

        if size == 0 || !is_initialized() {
            return;
        }

        if !framebuffer_wc_supported() {
            log::warn!(
                "IA32_PAT has no WC slot; mapping framebuffer {:#x}..{:#x} as UC",
                phys_base,
                phys_base.saturating_add(size),
            );
            ensure_identity_map_range(phys_base, size);
            return;
        }

        let page_size = 4096u64;
        let start = phys_base & !(page_size - 1);
        let end = (phys_base.saturating_add(size).saturating_add(page_size - 1)) & !(page_size - 1);
        if start >= end {
            return;
        }

        let _guard = KERNEL_PT_LOCK.lock();
        let flags = wc_hhdm_flags();
        let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
        let level_4_virt = phys_offset + kernel_l4_phys().as_u64();

        // SAFETY: level_4_virt points to the active CR3 PML4 via HHDM.
        let l4_table = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
        let mut mapper = unsafe { OffsetPageTable::new(l4_table, phys_offset) };
        let mut allocator = BuddyFrameAllocator;

        let mut mapped_count: u64 = 0;
        let mut updated_count: u64 = 0;
        let mut p = start;
        while p < end {
            let virt = VirtAddr::new(crate::memory::phys_to_virt(p));
            let page = Page::<Size4KiB>::containing_address(virt);

            if mapper.translate_addr(virt).is_none() {
                let frame = X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(p));
                // SAFETY: frame is a valid physical page; mapper uses HHDM offset.
                match unsafe { mapper.map_to(page, frame, flags, &mut allocator) } {
                    Ok(flush) => {
                        flush.flush();
                        mapped_count += 1;
                    }
                    Err(_) => {
                        log::error!("ensure_framebuffer_range_wc: failed to map {:#x}", p);
                    }
                }
            } else {
                // The bootloader often maps the HHDM with 2 MiB / 1 GiB leaves.
                // Retype a huge leaf as a whole when it lies entirely inside
                // the framebuffer; otherwise leave it alone (it also covers
                // unrelated memory) and skip to its end with a single warning.
                let huge_size = match mapper.translate(virt) {
                    TranslateResult::Mapped {
                        frame: MappedFrame::Size2MiB(_),
                        ..
                    } => Some(Size2MiB::SIZE),
                    TranslateResult::Mapped {
                        frame: MappedFrame::Size1GiB(_),
                        ..
                    } => Some(Size1GiB::SIZE),
                    _ => None,
                };

                if let Some(huge) = huge_size {
                    let huge_start = p & !(huge - 1);
                    let huge_end = huge_start.saturating_add(huge);
                    if huge_start >= start && huge_end <= end {
                        let res = if huge == Size2MiB::SIZE {
                            let hp = Page::<Size2MiB>::containing_address(virt);
                            // SAFETY: the leaf exists and lies entirely inside
                            // the framebuffer; only its cache policy changes.
                            unsafe { mapper.update_flags(hp, flags) }.map(|f| f.flush())
                        } else {
                            let hp = Page::<Size1GiB>::containing_address(virt);
                            // SAFETY: as above, for a 1 GiB leaf.
                            unsafe { mapper.update_flags(hp, flags) }.map(|f| f.flush())
                        };
                        match res {
                            Ok(()) => updated_count += huge / page_size,
                            Err(_) => log::error!(
                                "ensure_framebuffer_range_wc: failed to update huge page {:#x}",
                                huge_start
                            ),
                        }
                    } else {
                        log::warn!(
                            "ensure_framebuffer_range_wc: huge page {:#x}..{:#x} extends \
                             outside the framebuffer; WC not applied",
                            huge_start,
                            huge_end
                        );
                    }
                    p = huge_end;
                    continue;
                }

                // SAFETY: the mapping exists and the flags only change cache
                // policy; the caller is wiring a framebuffer under its lock.
                match unsafe { mapper.update_flags(page, flags) } {
                    Ok(flush) => {
                        flush.flush();
                        updated_count += 1;
                    }
                    Err(_) => {
                        log::error!("ensure_framebuffer_range_wc: failed to update {:#x}", p);
                    }
                }
            }
            p = p.saturating_add(page_size);
        }

        // Other CPUs may hold stale TLB entries for the HHDM range. The IPI
        // path is a no-op until the APIC is initialized (early boot).
        if mapped_count + updated_count > 0 {
            let virt_start = VirtAddr::new(crate::memory::phys_to_virt(start));
            let virt_end = VirtAddr::new(crate::memory::phys_to_virt(end));
            crate::arch::tlb::shootdown_range(virt_start, virt_end);
            log::debug!(
                "Framebuffer WC: {} mapped, {} retyped, phys {:#x}..{:#x}",
                mapped_count,
                updated_count,
                start,
                end,
            );
        }

        // A memory-type change needs more than a TLB flush: CPUs may still
        // hold cache lines for the same physical memory filled under the old
        // (WB) type. WBINVD on every CPU drops them; a TLB flush alone would
        // leave the stale lines in place.
        if updated_count > 0 {
            crate::arch::x86_64::tlb::shootdown_caches();
        }
    }
}

// Existing mappings retain their cache policy and ELF protections. Only the
// RAM-map caller requests WB; missing MMIO/firmware pages use UC and NX.
fn ensure_hhdm_range(phys_base: u64, size: u64, flags: PageTableFlags) {
    if size == 0 || !is_initialized() {
        return;
    }

    let page_size = 4096u64;
    let start = phys_base & !(page_size - 1);
    let end = (phys_base.saturating_add(size).saturating_add(page_size - 1)) & !(page_size - 1);
    if start >= end {
        return;
    }

    let _guard = KERNEL_PT_LOCK.lock();

    // On riscv64 the HHDM is the identity mapping maintained in the Sv39
    // root. Map any missing page identity-wise through the same mapper.
    #[cfg(target_arch = "riscv64")]
    {
        let mut p = start;
        while p < end {
            if crate::arch::riscv64::paging::translate(p).is_none() {
                if crate::arch::riscv64::paging::map_4k(
                    p,
                    p,
                    crate::arch::riscv64::paging::leaf_flags_from_shim(flags),
                )
                .is_err()
                {
                    log::error!("ensure_identity_map_range: failed to map {:#x}", p);
                }
            }
            p = p.saturating_add(page_size);
        }
        return;
    }

    let phys_offset = VirtAddr::new(crate::memory::hhdm_offset());
    // Map into the canonical kernel L4, not whichever CR3 happens to be
    // active when a late driver calls ensure_identity_map_range().
    let level_4_virt = phys_offset + kernel_l4_phys().as_u64();

    // SAFETY: level_4_virt points to the kernel PML4 via HHDM.
    let l4_table = unsafe { &mut *level_4_virt.as_mut_ptr::<PageTable>() };
    let mut mapper = unsafe { OffsetPageTable::new(l4_table, phys_offset) };
    let mut allocator = BuddyFrameAllocator;

    let mut mapped_count: u64 = 0;
    let mut p = start;
    while p < end {
        let virt = VirtAddr::new(crate::memory::phys_to_virt(p));
        // Only map if not already present.
        if mapper.translate_addr(virt).is_none() {
            let page = Page::<Size4KiB>::containing_address(virt);
            let frame = X86PhysFrame::<Size4KiB>::containing_address(PhysAddr::new(p));
            // SAFETY: frame is a valid physical page; mapper uses HHDM offset.
            match unsafe { mapper.map_to(page, frame, flags, &mut allocator) } {
                Ok(flush) => {
                    flush.flush();
                    mapped_count += 1;
                }
                Err(_) => {
                    log::error!("ensure_identity_map_range: failed to map {:#x}", p);
                }
            }
        }
        p = p.saturating_add(page_size);
    }

    if mapped_count > 0 {
        log::debug!(
            "Identity mapped {} pages: phys {:#x}..{:#x}",
            mapped_count,
            start,
            end,
        );
        let virt_start = VirtAddr::new(crate::memory::phys_to_virt(start));
        let virt_end = VirtAddr::new(crate::memory::phys_to_virt(end));
        crate::arch::tlb::shootdown_range(virt_start, virt_end);
    }
}

/// Revoke the loader's temporary identity RX pages before starting allocators.
///
/// # Safety
/// BSP-only, interrupts disabled, before AP startup. CR3 must be the Strat9
/// UEFI loader's tables and the HHDM must already be set. The kernel runs in its
/// separate higher-half mapping. There are no global leaves in these tables.
#[cfg(target_arch = "x86_64")]
pub unsafe fn retire_uefi_identity_code() {
    const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
    const NX: u64 = 1 << 63;
    unsafe fn retire(table_phys: u64, level: u8) {
        let table = crate::memory::phys_to_virt(table_phys) as *mut u64;
        for index in 0..512 {
            let slot = unsafe { table.add(index) };
            let entry = unsafe { slot.read_volatile() };
            if entry & 1 == 0 {
                continue;
            }
            if level == 1 || entry & (1 << 7) != 0 {
                if entry & NX == 0 {
                    unsafe { slot.write_volatile(entry | NX | 2) };
                }
            } else {
                unsafe { retire(entry & ADDRESS, level - 1) };
            }
        }
    }
    let cr3: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags))
    };
    let root = crate::memory::phys_to_virt(cr3 & ADDRESS) as *const u64;
    let identity = unsafe { root.read_volatile() };
    if identity & 1 != 0 {
        unsafe { retire(identity & ADDRESS, 3) };
    }
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack, preserves_flags)) };
}

/// Change execution of just the existing 4 KiB identity trampoline page,
/// preserving its cache selector. BSP enables it before SIPI and retires it
/// after every AP has left it. APs invalidate their TLB at the boot barrier.
#[cfg(target_arch = "x86_64")]
pub fn set_trampoline_execution(physical: u64, executable: bool) -> Result<(), &'static str> {
    if physical != 0x8000 {
        return Err("unexpected AP trampoline page");
    }
    let _guard = KERNEL_PT_LOCK.lock();
    let (frame, _) = Cr3::read();
    let mut table = frame.start_address().as_u64();
    const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
    for shift in [39, 30, 21, 12] {
        let slot = (crate::memory::phys_to_virt(table) as *mut u64)
            .wrapping_add(((physical >> shift) & 511) as usize);
        let entry = unsafe { slot.read_volatile() };
        if entry & 1 == 0 {
            return Err("missing AP identity page");
        }
        if shift != 12 && entry & (1 << 7) != 0 {
            // Legacy loaders may supply an already executable huge identity
            // mapping. Do not silently make a whole NX huge page executable.
            return if executable && entry & (1 << 63) == 0 {
                Ok(())
            } else {
                Err("AP identity mapping requires a 4 KiB leaf")
            };
        }
        if shift == 12 {
            if entry & ADDRESS != physical {
                return Err("AP identity mapping collision");
            }
            unsafe {
                let updated = if executable {
                    entry & !((1 << 63) | 2)
                } else {
                    (entry & !2) | (1 << 63)
                }; // Retired trampoline stays read-only.
                slot.write_volatile(updated);
                core::arch::asm!("invlpg [{}]", in(reg) physical, options(nostack, preserves_flags));
            }
            return Ok(());
        }
        table = entry & ADDRESS;
    }
    Err("invalid AP identity mapping")
}
