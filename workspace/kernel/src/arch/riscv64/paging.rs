//! Sv39 paging for riscv64.
//!
//! Boot-time identity mapping uses pre-allocated static tables so that the
//! mapper can run before any allocator exists.  Once the buddy allocator is
//! available, 4 KiB mappings are installed dynamically: missing intermediate
//! tables are allocated from the buddy allocator and wired into the kernel
//! root.
//!
//! The root API ([`alloc_root`], [`clone_kernel_mappings`], [`map_4k_in`],
//! [`unmap_in`], [`translate_in_root`]) operates on arbitrary Sv39 roots so
//! every process can own a private address space; the historical functions
//! ([`map_4k`], [`unmap_4k`], [`translate`]) are thin wrappers over the boot
//! root and keep the kernel path unchanged.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::{
    memory,
    sync::{IrqDisabledToken, SpinLock},
};

const PAGE_SIZE: u64 = 4096;
const MEGAPAGE_SIZE: u64 = 2 * 1024 * 1024;
const GIGAPAGE_SIZE: u64 = 1024 * 1024 * 1024;
const ROOT_TABLE_COUNT: usize = 8;
const LEVEL0_PER_ROOT: usize = 512;
const LEVEL0_COUNT: usize = ROOT_TABLE_COUNT * LEVEL0_PER_ROOT;
const PTE_VALID: u64 = 1 << 0;
const PTE_READ: u64 = 1 << 1;
const PTE_WRITE: u64 = 1 << 2;
const PTE_EXECUTE: u64 = 1 << 3;
const PTE_USER: u64 = 1 << 4;
const PTE_ACCESSED: u64 = 1 << 6;
const PTE_DIRTY: u64 = 1 << 7;
/// Sv39 RSW bit 1, used by shared code as the software COW marker.
const PTE_COW: u64 = 1 << 9;
const PTE_PPN_SHIFT: u64 = 10;
const SV39_MODE: u64 = 8 << 60;
const RAM_LEAF_FLAGS: u64 =
    PTE_VALID | PTE_READ | PTE_WRITE | PTE_EXECUTE | PTE_ACCESSED | PTE_DIRTY;
const MMIO_LEAF_FLAGS: u64 = PTE_VALID | PTE_READ | PTE_WRITE | PTE_ACCESSED | PTE_DIRTY;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct PageTable {
    entries: [u64; 512],
}

impl PageTable {
    const fn new() -> Self {
        Self { entries: [0; 512] }
    }
}

static mut ROOT: PageTable = PageTable::new();
static mut LEVEL1: [PageTable; ROOT_TABLE_COUNT] = [const { PageTable::new() }; ROOT_TABLE_COUNT];
static mut LEVEL0: [PageTable; LEVEL0_COUNT] = [const { PageTable::new() }; LEVEL0_COUNT];
static PAGING_ROOT: AtomicU64 = AtomicU64::new(0);
static PAGING_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Serializes mutations of the global Sv39 tree (dynamic table wiring).
static SV39_LOCK: SpinLock<()> = SpinLock::new(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapError {
    Unaligned,
    SizeOverflow,
    InvalidAddress,
    UnsupportedRoot(usize),
    InvalidLevel1(usize),
    TooManyRegions,
    TableAllocationFailed,
    AlreadyMapped,
    NotMapped,
    HugePage,
}

#[inline]
fn is_canonical_sv39(va: u64) -> bool {
    let upper = va >> 39;
    if (va >> 38) & 1 != 0 {
        upper == (1u64 << 25) - 1
    } else {
        upper == 0
    }
}

#[inline]
fn validate_root(root: u64) -> Result<(), MapError> {
    if root == 0 {
        return Err(MapError::UnsupportedRoot(0));
    }
    if root % PAGE_SIZE != 0 {
        return Err(MapError::InvalidAddress);
    }
    Ok(())
}

pub struct Sv39Mapper {
    root: *mut PageTable,
    level1: *mut PageTable,
    level0: *mut PageTable,
}

#[inline]
fn pte_is_leaf(entry: u64) -> bool {
    entry & (PTE_READ | PTE_WRITE | PTE_EXECUTE) != 0
}

#[inline]
fn pte_pa(entry: u64) -> u64 {
    (entry >> PTE_PPN_SHIFT) << 12
}

#[inline]
fn pte_for(pa: u64, flags: u64) -> u64 {
    ((pa >> 12) << PTE_PPN_SHIFT) | flags
}

#[inline]
fn root_ptr() -> *mut PageTable {
    core::ptr::addr_of_mut!(ROOT)
}

/// Kernel virtual pointer to a page-table frame.
///
/// On riscv64 the HHDM is the identity map, but going through
/// [`memory::phys_to_virt`] keeps this correct if a non-zero offset is ever
/// introduced.
#[inline]
fn table_ptr(pa: u64) -> *mut PageTable {
    memory::phys_to_virt(pa) as *mut PageTable
}

/// Flush the Sv39 TLB entry for `virt` on this hart.
#[inline]
fn sfence_vma_page(virt: u64) {
    // SAFETY: privileged TLB maintenance instruction; `virt` is a VA operand.
    unsafe {
        core::arch::asm!("sfence.vma {0}, zero", in(reg) virt, options(nostack));
    }
}

/// Return the next-level table stored at `table[index]`, if it is a pointer.
///
/// # Safety
/// `table` must point to a valid Sv39 page table.
unsafe fn next_table(table: *mut PageTable, index: usize) -> Option<*mut PageTable> {
    let entry = unsafe { (*table).entries[index] };
    if entry & PTE_VALID == 0 || pte_is_leaf(entry) {
        return None;
    }
    Some(pte_pa(entry) as *mut PageTable)
}

/// Return the next-level table at `table[index]`, allocating and wiring a
/// zeroed buddy frame when the slot is empty.
///
/// `inter_flags` are the attribute bits stored in a freshly created
/// non-leaf entry (`PTE_VALID`, plus `PTE_USER` when the mapping is
/// user-accessible: Sv39 requires U=1 on every level of a U-mode
/// translation).
///
/// # Safety
/// `table` must point to a valid Sv39 page table, IRQs must be disabled, and
/// the buddy allocator must be initialized.
unsafe fn ensure_table(
    table: *mut PageTable,
    index: usize,
    inter_flags: u64,
) -> Option<*mut PageTable> {
    if let Some(next) = unsafe { next_table(table, index) } {
        return Some(next);
    }
    let entry = unsafe { (*table).entries[index] };
    if entry & PTE_VALID != 0 {
        // Huge leaf where a table is required: cannot split.
        return None;
    }
    // SAFETY: caller guarantees IRQs are disabled and the buddy is ready.
    let token = unsafe { IrqDisabledToken::token_from_trusted_context() };
    let frame = memory::buddy::alloc(&token, 0).ok()?;
    let pa = frame.start_address.as_u64();
    // Frames are reachable through the identity mapping on riscv64.
    let virt = memory::phys_to_virt(pa);
    // SAFETY: freshly allocated order-0 frame, exclusively owned here.
    unsafe {
        core::ptr::write_bytes(virt as *mut u8, 0, PAGE_SIZE as usize);
        (*table).entries[index] = pte_for(pa, inter_flags);
    }
    Some(pa as *mut PageTable)
}

/// Convert architecture-neutral shim flags into Sv39 leaf PTE bits.
pub fn leaf_flags_from_shim(flags: crate::arch::xshim::PageTableFlags) -> u64 {
    use crate::arch::xshim::PageTableFlags as F;
    let mut pte = PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
    // Supervisor leaves must be readable on RISC-V.
    pte |= PTE_READ;
    if flags.contains(F::WRITABLE) {
        pte |= PTE_WRITE;
    }
    if !flags.contains(F::NO_EXECUTE) {
        pte |= PTE_EXECUTE;
    }
    if flags.contains(F::USER_ACCESSIBLE) {
        pte |= PTE_USER;
    }
    if flags.contains(F::BIT_9) {
        pte |= PTE_COW;
    }
    pte
}

/// Convert Sv39 leaf PTE bits back into the architecture-neutral shim flags.
pub fn shim_flags_from_pte(pte: u64) -> crate::arch::xshim::PageTableFlags {
    use crate::arch::xshim::PageTableFlags as F;
    let mut flags = F::empty();
    if pte & PTE_VALID != 0 {
        flags |= F::PRESENT;
    }
    if pte & PTE_WRITE != 0 {
        flags |= F::WRITABLE;
    }
    if pte & PTE_USER != 0 {
        flags |= F::USER_ACCESSIBLE;
    }
    if pte & PTE_EXECUTE == 0 {
        flags |= F::NO_EXECUTE;
    }
    if pte & PTE_COW != 0 {
        flags |= F::BIT_9;
    }
    if pte_is_leaf(pte) {
        flags |= F::HUGE_PAGE;
    }
    flags
}

/// Map a 4 KiB page at `virt` to `phys` in the boot (kernel) root.
///
/// Intermediate tables are allocated from the buddy allocator when missing.
pub fn map_4k(virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    map_4k_in(root_physical_address(), virt, phys, flags)
}

/// Map a 4 KiB page at `virt` to `phys` with Sv39 leaf `flags` in `root`.
///
/// `root` is a Sv39 root table physical address (see [`alloc_root`]).
/// Intermediate tables are allocated from the buddy allocator when missing.
/// Shared kernel subtrees in the high half are never modified: a mapping
/// that would need to write into one is rejected with
/// [`MapError::UnsupportedRoot`].
pub fn map_4k_in(root: u64, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    if virt % PAGE_SIZE != 0 || phys % PAGE_SIZE != 0 {
        return Err(MapError::Unaligned);
    }
    if !is_canonical_sv39(virt) {
        return Err(MapError::InvalidAddress);
    }
    validate_root(root)?;
    let leaf_flags = flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
    let user = leaf_flags & PTE_USER != 0;
    let inter_flags = if user {
        PTE_VALID | PTE_USER
    } else {
        PTE_VALID
    };
    let root_index = ((virt >> 30) & 0x1ff) as usize;
    let level1_index = ((virt >> 21) & 0x1ff) as usize;
    let level0_index = ((virt >> 12) & 0x1ff) as usize;
    let _guard = SV39_LOCK.lock();
    // SAFETY: IRQs are disabled by the lock guard; buddy is initialized once
    // page tables are in use (boot order: buddy -> Sv39 mapper).
    unsafe {
        let root_table = table_ptr(root);
        reject_shared_kernel_subtree(root, root_table, root_index)?;
        let level1 = ensure_table(root_table, root_index, inter_flags)
            .ok_or(MapError::TableAllocationFailed)?;
        let level0 = ensure_table(level1, level1_index, inter_flags)
            .ok_or(MapError::TableAllocationFailed)?;
        if user {
            // Sv39: U must be set at every level of a U-mode translation.
            (*root_table).entries[root_index] |= PTE_USER;
            (*level1).entries[level1_index] |= PTE_USER;
        }
        let slot = &mut (*level0).entries[level0_index];
        if *slot & PTE_VALID != 0 {
            return Err(MapError::AlreadyMapped);
        }
        *slot = pte_for(phys, leaf_flags);
    }
    sfence_vma_page(virt);
    Ok(())
}

/// Refuse to modify a root entry that is shared with the boot root.
///
/// High-half entries of a user root point at the kernel's own tables (kernel
/// mappings must propagate); writing into them would corrupt every address
/// space. Low-half entries are private copies made by
/// [`clone_kernel_mappings`].
fn reject_shared_kernel_subtree(
    root: u64,
    root_table: *mut PageTable,
    root_index: usize,
) -> Result<(), MapError> {
    let kernel_root = root_physical_address();
    if root == kernel_root || kernel_root == 0 || root_index < 256 {
        return Ok(());
    }
    // SAFETY: both roots are valid Sv39 root tables.
    let entry = unsafe { (*root_table).entries[root_index] };
    let kernel_entry = unsafe { (*table_ptr(kernel_root)).entries[root_index] };
    if entry != 0 && entry == kernel_entry && !pte_is_leaf(entry) {
        return Err(MapError::UnsupportedRoot(root_index));
    }
    Ok(())
}

/// Unmap the 4 KiB page at `virt` from the boot (kernel) root.
pub fn unmap_4k(virt: u64) -> Result<u64, MapError> {
    unmap_in(root_physical_address(), virt, PAGE_SIZE)
}

/// Unmap the page at `virt` of `page_size` bytes from `root`.
///
/// Returns the physical base address of the removed mapping.
pub fn unmap_in(root: u64, virt: u64, page_size: u64) -> Result<u64, MapError> {
    validate_root(root)?;
    if page_size != PAGE_SIZE && page_size != MEGAPAGE_SIZE {
        return Err(MapError::Unaligned);
    }
    if virt % page_size != 0 {
        return Err(MapError::Unaligned);
    }
    if !is_canonical_sv39(virt) {
        return Err(MapError::InvalidAddress);
    }
    let _guard = SV39_LOCK.lock();
    // SAFETY: the root pointer is stable for the lifetime of the address space.
    unsafe {
        let root_table = table_ptr(root);
        reject_shared_kernel_subtree(root, root_table, ((virt >> 30) & 0x1ff) as usize)?;
        let level1 =
            next_table(root_table, ((virt >> 30) & 0x1ff) as usize).ok_or(MapError::NotMapped)?;
        let level1_index = ((virt >> 21) & 0x1ff) as usize;
        let level1_entry = (*level1).entries[level1_index];
        if page_size == MEGAPAGE_SIZE {
            if level1_entry & PTE_VALID == 0 || !pte_is_leaf(level1_entry) {
                return Err(MapError::NotMapped);
            }
            (*level1).entries[level1_index] = 0;
            sfence_vma_page(virt);
            return Ok(pte_pa(level1_entry));
        }
        let level0 = next_table(level1, level1_index).ok_or(MapError::NotMapped)?;
        let slot = &mut (*level0).entries[((virt >> 12) & 0x1ff) as usize];
        if *slot & PTE_VALID == 0 || !pte_is_leaf(*slot) {
            return Err(MapError::NotMapped);
        }
        let phys = pte_pa(*slot);
        *slot = 0;
        drop(slot);
        sfence_vma_page(virt);
        Ok(phys)
    }
}

/// Map a 2 MiB page at `virt` to `phys` in the boot (kernel) root.
pub fn map_2mib(virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    map_2mib_in(root_physical_address(), virt, phys, flags)
}

/// Map a 2 MiB page at `virt` to `phys` with Sv39 leaf `flags` in `root`.
pub fn map_2mib_in(root: u64, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    if virt % MEGAPAGE_SIZE != 0 || phys % MEGAPAGE_SIZE != 0 {
        return Err(MapError::Unaligned);
    }
    if !is_canonical_sv39(virt) {
        return Err(MapError::InvalidAddress);
    }
    validate_root(root)?;
    let leaf_flags = flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
    let user = leaf_flags & PTE_USER != 0;
    let inter_flags = if user {
        PTE_VALID | PTE_USER
    } else {
        PTE_VALID
    };
    let root_index = ((virt >> 30) & 0x1ff) as usize;
    let level1_index = ((virt >> 21) & 0x1ff) as usize;
    let _guard = SV39_LOCK.lock();
    // SAFETY: IRQs are disabled by the lock guard.
    unsafe {
        let root_table = table_ptr(root);
        reject_shared_kernel_subtree(root, root_table, root_index)?;
        let level1 = ensure_table(root_table, root_index, inter_flags)
            .ok_or(MapError::TableAllocationFailed)?;
        if user {
            (*root_table).entries[root_index] |= PTE_USER;
        }
        let slot = &mut (*level1).entries[level1_index];
        if *slot & PTE_VALID != 0 {
            return Err(MapError::AlreadyMapped);
        }
        *slot = pte_for(phys, leaf_flags);
    }
    sfence_vma_page(virt);
    Ok(())
}

/// Replace the leaf flags of the mapping at `virt` in `root`, preserving its
/// physical address. `page_size` selects the Sv39 level (4 KiB or 2 MiB).
pub fn set_flags_in_root(root: u64, virt: u64, page_size: u64, flags: u64) -> Result<(), MapError> {
    validate_root(root)?;
    if page_size != PAGE_SIZE && page_size != MEGAPAGE_SIZE {
        return Err(MapError::Unaligned);
    }
    if virt % page_size != 0 {
        return Err(MapError::Unaligned);
    }
    if !is_canonical_sv39(virt) {
        return Err(MapError::InvalidAddress);
    }
    let leaf_flags = flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
    let user = leaf_flags & PTE_USER != 0;
    let root_index = ((virt >> 30) & 0x1ff) as usize;
    let _guard = SV39_LOCK.lock();
    // SAFETY: the root pointer is stable for the lifetime of the address space.
    unsafe {
        let root_table = table_ptr(root);
        reject_shared_kernel_subtree(root, root_table, root_index)?;
        let level1 = next_table(root_table, root_index).ok_or(MapError::NotMapped)?;
        let level1_index = ((virt >> 21) & 0x1ff) as usize;
        if user {
            // Sv39 requires U=1 at every level of a U-mode translation.
            (*root_table).entries[root_index] |= PTE_USER;
        }
        if page_size == MEGAPAGE_SIZE {
            let slot = &mut (*level1).entries[level1_index];
            if *slot & PTE_VALID == 0 || !pte_is_leaf(*slot) {
                return Err(MapError::NotMapped);
            }
            *slot = pte_for(pte_pa(*slot), leaf_flags);
        } else {
            let level0 = next_table(level1, level1_index).ok_or(MapError::NotMapped)?;
            if user {
                (*level1).entries[level1_index] |= PTE_USER;
            }
            let slot = &mut (*level0).entries[((virt >> 12) & 0x1ff) as usize];
            if *slot & PTE_VALID == 0 || !pte_is_leaf(*slot) {
                return Err(MapError::NotMapped);
            }
            *slot = pte_for(pte_pa(*slot), leaf_flags);
        }
    }
    sfence_vma_page(virt);
    Ok(())
}

/// Walk the boot (kernel) Sv39 tree and translate `virt`.
pub fn translate(virt: u64) -> Option<u64> {
    translate_in_root(root_physical_address(), virt)
}

/// Walk the Sv39 tree rooted at `root` and translate `virt` to a physical
/// address.
///
/// Handles 1 GiB / 2 MiB superpages and 4 KiB leaves. Lock-free: entries are
/// 64-bit aligned words, written atomically by the mapping helpers.
pub fn translate_in_root(root: u64, virt: u64) -> Option<u64> {
    translate_pte_in_root(root, virt).map(|(pa, _pte)| pa)
}

/// Like [`translate_in_root`], but also returns the leaf PTE.
pub fn translate_pte_in_root(root: u64, virt: u64) -> Option<(u64, u64)> {
    if root == 0 || root % PAGE_SIZE != 0 || !is_canonical_sv39(virt) {
        return None;
    }
    // SAFETY: the root pointer is stable for the lifetime of the address space.
    unsafe {
        let root = table_ptr(root);
        let level2_entry = (*root).entries[((virt >> 30) & 0x1ff) as usize];
        if level2_entry & PTE_VALID == 0 {
            return None;
        }
        if pte_is_leaf(level2_entry) {
            let pa = (pte_pa(level2_entry) & !(GIGAPAGE_SIZE - 1)) + (virt & (GIGAPAGE_SIZE - 1));
            return Some((pa, level2_entry));
        }
        let level1 = table_ptr(pte_pa(level2_entry));
        let level1_entry = (*level1).entries[((virt >> 21) & 0x1ff) as usize];
        if level1_entry & PTE_VALID == 0 {
            return None;
        }
        if pte_is_leaf(level1_entry) {
            let pa = (pte_pa(level1_entry) & !(MEGAPAGE_SIZE - 1)) + (virt & (MEGAPAGE_SIZE - 1));
            return Some((pa, level1_entry));
        }
        let level0 = table_ptr(pte_pa(level1_entry));
        let level0_entry = (*level0).entries[((virt >> 12) & 0x1ff) as usize];
        if level0_entry & PTE_VALID == 0 || !pte_is_leaf(level0_entry) {
            return None;
        }
        Some((
            pte_pa(level0_entry) + (virt & (PAGE_SIZE - 1)),
            level0_entry,
        ))
    }
}

/// Allocate a zeroed Sv39 root table from the buddy allocator.
///
/// Returns the physical address of the new root. Callers own the frame and
/// must eventually free it (see `AddressSpace::drop`).
pub fn alloc_root() -> Result<u64, MapError> {
    let _guard = SV39_LOCK.lock();
    // SAFETY: the lock guard disables IRQs and the buddy allocator is
    // initialized before any address space is created.
    unsafe { alloc_zeroed_table_locked() }
}

/// Allocate and zero one page-table frame.
///
/// # Safety
/// IRQs must be disabled and the buddy allocator initialized.
unsafe fn alloc_zeroed_table_locked() -> Result<u64, MapError> {
    let token = unsafe { IrqDisabledToken::token_from_trusted_context() };
    let frame = memory::buddy::alloc(&token, 0).map_err(|_| MapError::TableAllocationFailed)?;
    let pa = frame.start_address.as_u64();
    // SAFETY: freshly allocated order-0 frame, exclusively owned here.
    unsafe {
        core::ptr::write_bytes(table_ptr(pa) as *mut u8, 0, PAGE_SIZE as usize);
    }
    Ok(pa)
}

/// Deep-copy one level-0 table and return the new table's physical address.
///
/// # Safety
/// `src` must be a valid Sv39 level-0 table, IRQs disabled, buddy ready.
unsafe fn copy_level0_locked(src: *const PageTable) -> Result<u64, MapError> {
    let dst_pa = unsafe { alloc_zeroed_table_locked() }?;
    let dst = table_ptr(dst_pa);
    // SAFETY: both tables are valid 512-entry Sv39 tables.
    unsafe {
        (*dst).entries.copy_from_slice(&(*src).entries);
    }
    Ok(dst_pa)
}

/// Return one order-0 page-table frame allocated by the raw Sv39 helpers to
/// the buddy allocator.
///
/// # Safety
/// `pa` must be a page-table frame allocated by `alloc_zeroed_table_locked`.
unsafe fn free_table_frame(pa: u64) {
    let token = unsafe { IrqDisabledToken::token_from_trusted_context() };
    let frame = memory::frame::PhysFrame {
        start_address: crate::arch::xshim::PhysAddr::new(pa),
    };
    memory::buddy::free(&token, frame, 0);
}

/// Deep-copy one level-1 table (and every level-0 table below it) and return
/// the new table's physical address. Superpage leaves are copied verbatim so
/// the copy still sees the kernel's shared physical mappings.
///
/// # Safety
/// `src` must be a valid Sv39 level-1 table, IRQs disabled, buddy ready.
unsafe fn copy_level1_locked(src: *const PageTable) -> Result<u64, MapError> {
    let dst_pa = unsafe { alloc_zeroed_table_locked() }?;
    let dst = table_ptr(dst_pa);
    for index in 0..512 {
        let entry = unsafe { (*src).entries[index] };
        if entry & PTE_VALID == 0 {
            continue;
        }
        if pte_is_leaf(entry) {
            // 2 MiB superpage: share the leaf (read-only from the kernel's
            // point of view; user mappings can never overwrite a valid slot).
            unsafe { (*dst).entries[index] = entry };
            continue;
        }
        let src_l0 = table_ptr(pte_pa(entry));
        let dst_l0 = match unsafe { copy_level0_locked(src_l0) } {
            Ok(pa) => pa,
            Err(error) => {
                // Roll back level-0 tables created for earlier entries.
                for prev in 0..index {
                    let prev_entry = unsafe { (*dst).entries[prev] };
                    if prev_entry & PTE_VALID != 0 && !pte_is_leaf(prev_entry) {
                        unsafe { free_table_frame(pte_pa(prev_entry)) };
                    }
                }
                unsafe { free_table_frame(dst_pa) };
                return Err(error);
            }
        };
        let flags = entry & (PTE_VALID | PTE_USER);
        unsafe { (*dst).entries[index] = pte_for(dst_l0, flags) };
    }
    Ok(dst_pa)
}

/// Release a copied level-1 table and its private level-0 children.
///
/// # Safety
/// `pa` must be a table built by `copy_level1_locked` and not yet freed.
unsafe fn free_copied_level1(pa: u64) {
    let table = table_ptr(pa);
    for index in 0..512 {
        let entry = unsafe { (*table).entries[index] };
        if entry & PTE_VALID != 0 && !pte_is_leaf(entry) {
            unsafe { free_table_frame(pte_pa(entry)) };
        }
    }
    unsafe { free_table_frame(pa) };
}

/// Clone the kernel's root-level mappings into `new_root`.
///
/// - High-half entries (index >= 256, e.g. the vmalloc arena) are shared with
///   the kernel root so later kernel mappings propagate to every address
///   space. They are never modified through a user root (see
///   [`reject_shared_kernel_subtree`]).
/// - Low-half entries (identity RAM, MMIO...) are deep-copied: a user address
///   space gets private level-1 and level-0 tables, so user mappings can
///   never alter the kernel's tables even though Sv39 places the identity map
///   in the same half as user space.
///
/// The leaves themselves (RAM, MMIO) stay shared: they are physical pages
/// mapped supervisor-only.
pub fn clone_kernel_mappings(new_root: u64) -> Result<(), MapError> {
    let kernel_root = root_physical_address();
    if kernel_root == 0 {
        return Err(MapError::UnsupportedRoot(0));
    }
    if new_root == 0 || new_root == kernel_root || new_root % PAGE_SIZE != 0 {
        return Err(MapError::UnsupportedRoot(0));
    }
    let _guard = SV39_LOCK.lock();
    // SAFETY: both roots are valid Sv39 root tables and IRQs are disabled.
    unsafe {
        let src = table_ptr(kernel_root);
        let dst = table_ptr(new_root);
        for index in 0..512 {
            let entry = (*src).entries[index];
            if entry & PTE_VALID == 0 {
                continue;
            }
            if index >= 256 || pte_is_leaf(entry) {
                (*dst).entries[index] = entry;
                continue;
            }
            let new_l1 = match copy_level1_locked(table_ptr(pte_pa(entry))) {
                Ok(new_l1) => new_l1,
                Err(error) => {
                    // Roll back private tables copied for earlier low-half
                    // entries; high-half entries and leaves are shared.
                    for prev in 0..index {
                        let prev_entry = (*dst).entries[prev];
                        if prev_entry & PTE_VALID != 0 && !pte_is_leaf(prev_entry) {
                            free_copied_level1(pte_pa(prev_entry));
                        }
                    }
                    return Err(error);
                }
            };
            let flags = entry & (PTE_VALID | PTE_USER);
            (*dst).entries[index] = pte_for(new_l1, flags);
        }
    }
    Ok(())
}

impl Sv39Mapper {
    pub fn new() -> Self {
        let root = core::ptr::addr_of_mut!(ROOT);
        let level1 = core::ptr::addr_of_mut!(LEVEL1).cast::<PageTable>();
        let level0 = core::ptr::addr_of_mut!(LEVEL0).cast::<PageTable>();
        unsafe {
            (*root).entries.fill(0);
            for index in 0..ROOT_TABLE_COUNT {
                (*level1.add(index)).entries.fill(0);
            }
            for index in 0..LEVEL0_COUNT {
                (*level0.add(index)).entries.fill(0);
            }
        }
        PAGING_ROOT.store(root as u64, Ordering::Release);
        Self {
            root,
            level1,
            level0,
        }
    }

    pub fn root_physical_address(&self) -> u64 {
        self.root as u64
    }

    pub fn map_ram(&mut self, base: u64, size: u64) -> Result<usize, MapError> {
        if base % MEGAPAGE_SIZE != 0 || size % MEGAPAGE_SIZE != 0 {
            return Err(MapError::Unaligned);
        }
        let pages = (size / MEGAPAGE_SIZE) as usize;
        for page in 0..pages {
            let virt = base + page as u64 * MEGAPAGE_SIZE;
            self.map_2mib(virt, virt, RAM_LEAF_FLAGS)?;
        }
        Ok(pages)
    }

    pub fn map_mmio(&mut self, base: u64, size: u64) -> Result<usize, MapError> {
        if size == 0 {
            return Ok(0);
        }
        let end = base
            .checked_add(size)
            .ok_or(MapError::SizeOverflow)?
            .checked_add(PAGE_SIZE - 1)
            .ok_or(MapError::SizeOverflow)?
            & !(PAGE_SIZE - 1);
        let start = base & !(PAGE_SIZE - 1);
        if end <= start {
            return Err(MapError::SizeOverflow);
        }

        if start % MEGAPAGE_SIZE == 0 && end % MEGAPAGE_SIZE == 0 {
            let pages = ((end - start) / MEGAPAGE_SIZE) as usize;
            for page in 0..pages {
                self.map_2mib(
                    start + page as u64 * MEGAPAGE_SIZE,
                    start + page as u64 * MEGAPAGE_SIZE,
                    MMIO_LEAF_FLAGS,
                )?;
            }
            return Ok(pages);
        }

        let pages = ((end - start) / PAGE_SIZE) as usize;
        for page in 0..pages {
            let virt = start + page as u64 * PAGE_SIZE;
            self.map_4k_boot(virt, virt)?;
        }
        Ok(pages)
    }

    pub fn translate(&self, virt: u64) -> Option<u64> {
        translate(virt)
    }

    /// Activate the global Sv39 root on this hart.
    ///
    /// # Safety
    /// The root table must already contain identity mappings for the code
    /// currently executing and for all memory it touches.
    pub unsafe fn activate(&self) {
        let satp = SV39_MODE | (self.root as u64 >> 12);
        // SAFETY: caller guarantees the root maps the running code and data.
        unsafe {
            core::arch::asm!("csrw satp, {0}", in(reg) satp, options(nostack));
            core::arch::asm!("sfence.vma", options(nostack));
        }
        PAGING_ACTIVE.store(true, Ordering::Release);
    }

    fn map_2mib(&mut self, virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
        if virt % MEGAPAGE_SIZE != 0 || phys % MEGAPAGE_SIZE != 0 {
            return Err(MapError::Unaligned);
        }
        let root_index = ((virt >> 30) & 0x1ff) as usize;
        if root_index >= ROOT_TABLE_COUNT {
            return Err(MapError::UnsupportedRoot(root_index));
        }
        let level1_index = ((virt >> 21) & 0x1ff) as usize;
        if level1_index >= LEVEL0_PER_ROOT {
            return Err(MapError::InvalidLevel1(level1_index));
        }
        let level1_phys = (self.level1 as u64) + (root_index as u64) * 0x1000;
        unsafe {
            (*self.root).entries[root_index] = pte_for(level1_phys, PTE_VALID);
            (*self.level1.add(root_index)).entries[level1_index] = pte_for(phys, flags);
        }
        Ok(())
    }

    fn map_4k_boot(&mut self, virt: u64, phys: u64) -> Result<(), MapError> {
        if virt % PAGE_SIZE != 0 || phys % PAGE_SIZE != 0 {
            return Err(MapError::Unaligned);
        }
        let root_index = ((virt >> 30) & 0x1ff) as usize;
        if root_index >= ROOT_TABLE_COUNT {
            return Err(MapError::UnsupportedRoot(root_index));
        }
        let level1_index = ((virt >> 21) & 0x1ff) as usize;
        if level1_index >= LEVEL0_PER_ROOT {
            return Err(MapError::InvalidLevel1(level1_index));
        }
        let level0_index = ((virt >> 12) & 0x1ff) as usize;
        let table_index = root_index * LEVEL0_PER_ROOT + level1_index;
        let level1_phys = (self.level1 as u64) + (root_index as u64) * 0x1000;
        let level0_phys = (self.level0 as u64) + (table_index as u64) * 0x1000;
        unsafe {
            (*self.root).entries[root_index] = pte_for(level1_phys, PTE_VALID);
            (*self.level1.add(root_index)).entries[level1_index] = pte_for(level0_phys, PTE_VALID);
            (*self.level0.add(table_index)).entries[level0_index] = pte_for(phys, MMIO_LEAF_FLAGS);
        }
        Ok(())
    }
}

/// Physical address of the global Sv39 root table (`0` before boot init).
pub fn root_physical_address() -> u64 {
    PAGING_ROOT.load(Ordering::Acquire)
}

/// Whether Sv39 translation is currently enabled on this hart.
pub fn is_active() -> bool {
    PAGING_ACTIVE.load(Ordering::Acquire)
}
