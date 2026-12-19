//! Sv39 paging for riscv64.
//!
//! Boot-time identity mapping uses pre-allocated static tables so that the
//! mapper can run before any allocator exists.  Once the buddy allocator is
//! available, 4 KiB mappings are installed dynamically: missing intermediate
//! tables are allocated from the buddy allocator and wired into the global
//! kernel root.  There is a single root table on RISC-V (no per-process CR3
//! switch yet), so all kernel mappings live in the same Sv39 tree.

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
    UnsupportedRoot(usize),
    InvalidLevel1(usize),
    TooManyRegions,
    TableAllocationFailed,
    AlreadyMapped,
    NotMapped,
    HugePage,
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
/// # Safety
/// `table` must point to a valid Sv39 page table, IRQs must be disabled, and
/// the buddy allocator must be initialized.
unsafe fn ensure_table(table: *mut PageTable, index: usize) -> Option<*mut PageTable> {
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
        (*table).entries[index] = pte_for(pa, PTE_VALID);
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
    pte
}

/// Map a 4 KiB page at `virt` to `phys` with Sv39 leaf `flags`.
///
/// Intermediate tables are allocated from the buddy allocator when missing.
pub fn map_4k(virt: u64, phys: u64, flags: u64) -> Result<(), MapError> {
    if virt % PAGE_SIZE != 0 || phys % PAGE_SIZE != 0 {
        return Err(MapError::Unaligned);
    }
    if root_physical_address() == 0 {
        return Err(MapError::UnsupportedRoot(0));
    }
    let leaf_flags = flags | PTE_VALID | PTE_ACCESSED | PTE_DIRTY;
    let _guard = SV39_LOCK.lock();
    // SAFETY: IRQs are disabled by the lock guard; buddy is initialized once
    // the root exists (boot order: buddy -> Sv39 mapper).
    unsafe {
        let root = root_ptr();
        let level1 = ensure_table(root, ((virt >> 30) & 0x1ff) as usize)
            .ok_or(MapError::TableAllocationFailed)?;
        let level0 = ensure_table(level1, ((virt >> 21) & 0x1ff) as usize)
            .ok_or(MapError::TableAllocationFailed)?;
        let slot = &mut (*level0).entries[((virt >> 12) & 0x1ff) as usize];
        if *slot & PTE_VALID != 0 {
            return Err(MapError::AlreadyMapped);
        }
        *slot = pte_for(phys, leaf_flags);
    }
    sfence_vma_page(virt);
    Ok(())
}

/// Unmap the 4 KiB page at `virt`, returning its physical base address.
pub fn unmap_4k(virt: u64) -> Result<u64, MapError> {
    if virt % PAGE_SIZE != 0 {
        return Err(MapError::Unaligned);
    }
    let _guard = SV39_LOCK.lock();
    // SAFETY: the root pointer is stable for the lifetime of the kernel.
    unsafe {
        let root = root_ptr();
        let level1 = next_table(root, ((virt >> 30) & 0x1ff) as usize).ok_or(MapError::NotMapped)?;
        let level0 =
            next_table(level1, ((virt >> 21) & 0x1ff) as usize).ok_or(MapError::NotMapped)?;
        let slot = &mut (*level0).entries[((virt >> 12) & 0x1ff) as usize];
        if *slot & PTE_VALID == 0 {
            return Err(MapError::NotMapped);
        }
        let phys = pte_pa(*slot);
        *slot = 0;
        drop(slot);
        sfence_vma_page(virt);
        Ok(phys)
    }
}

/// Walk the global Sv39 tree and translate `virt` to a physical address.
///
/// Handles 1 GiB / 2 MiB superpages and 4 KiB leaves.  Lock-free: entries are
/// 64-bit aligned words, written atomically by [`map_4k`]/[`unmap_4k`].
pub fn translate(virt: u64) -> Option<u64> {
    if root_physical_address() == 0 {
        return None;
    }
    // SAFETY: the root pointer is stable for the lifetime of the kernel.
    unsafe {
        let root = root_ptr();
        let level2_entry = (*root).entries[((virt >> 30) & 0x1ff) as usize];
        if level2_entry & PTE_VALID == 0 {
            return None;
        }
        if pte_is_leaf(level2_entry) {
            return Some((pte_pa(level2_entry) & !(GIGAPAGE_SIZE - 1)) + (virt & (GIGAPAGE_SIZE - 1)));
        }
        let level1 = pte_pa(level2_entry) as *const PageTable;
        let level1_entry = (*level1).entries[((virt >> 21) & 0x1ff) as usize];
        if level1_entry & PTE_VALID == 0 {
            return None;
        }
        if pte_is_leaf(level1_entry) {
            return Some((pte_pa(level1_entry) & !(MEGAPAGE_SIZE - 1)) + (virt & (MEGAPAGE_SIZE - 1)));
        }
        let level0 = pte_pa(level1_entry) as *const PageTable;
        let level0_entry = (*level0).entries[((virt >> 12) & 0x1ff) as usize];
        if level0_entry & PTE_VALID == 0 {
            return None;
        }
        Some(pte_pa(level0_entry) + (virt & (PAGE_SIZE - 1)))
    }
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
            (*self.level0.add(table_index)).entries[level0_index] =
                pte_for(phys, MMIO_LEAF_FLAGS);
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
