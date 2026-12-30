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

//! s9vm : second-level translation (hardware page tables).
//!
//! The module builds and walks the tables that translate guest physical
//! addresses (GPA) to host physical addresses (HPA), following the Intel
//! SDM (second-level translation, "EPT"). It is **pure**: it knows
//! neither `HHDM` nor a frame allocator. Memory access to the tables is
//! provided by a [`TableMemory`] (the kernel provides an HHDM
//! implementation, the tests a host-memory implementation).
//!
//! Convention: the addresses handled are **physical** addresses; the
//! [`TableMemory`] provider knows how to read and write them.

/// Size of a base page.
pub const PAGE_SIZE: u64 = 4096;
/// Number of entries per table.
pub const ENTRY_COUNT: usize = 512;
/// Level shifts of the 4-level page-table walk.
pub const SHIFT_PML4: u32 = 39;
pub const SHIFT_PDPT: u32 = 30;
pub const SHIFT_PD: u32 = 21;
pub const SHIFT_PT: u32 = 12;
/// Maximum guest physical address width covered (48 bits).
pub const MAX_GPA: u64 = 1 << 48;
/// Maximum host physical address width encodable by EPT/NPT (52 bits).
pub const MAX_HPA: u64 = 1 << 52;

/// Bits and masks of second-level table entries.
pub mod entry {
    /// Present entry.
    pub const PRESENT: u64 = 1 << 0;
    /// Read allowed (EPT bit 0).
    pub const READ: u64 = 1 << 0;
    /// Write allowed (EPT bit 1).
    pub const WRITE: u64 = 1 << 1;
    /// Execute allowed (EPT bit 2).
    pub const EXECUTE: u64 = 1 << 2;
    /// *Write-back* memory type (bits 5:3 = 6).
    pub const MEMTYPE_WB: u64 = 6 << 3;
    /// Large page (bit 7, 2 MiB page at the PD level).
    pub const LARGE_PAGE: u64 = 1 << 7;
    /// EPT accessed bit (leaf and non-leaf entries, A/D enabled).
    pub const ACCESSED: u64 = 1 << 8;
    /// EPT dirty bit (leaf entries, A/D enabled).
    pub const DIRTY: u64 = 1 << 9;
    /// Mask of the encoded physical address (bits 51:12).
    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
    /// Alignment of a 2 MiB page.
    pub const LARGE_2MB: u64 = 2 * 1024 * 1024;
    /// Alignment of a 1 GiB page.
    pub const LARGE_1GB: u64 = 1024 * 1024 * 1024;
}

/// Permissions for intermediate (non-leaf) EPT entries. EPT permissions are
/// AND-ed across all levels, so an intermediate entry must grant read, write
/// and execute; the effective access is then constrained by the leaf. Omitting
/// execute here would make every guest instruction fetch fault with an EPT
/// violation regardless of the leaf permission.
const INTERMEDIATE_PERMS: u64 = entry::READ | entry::WRITE | entry::EXECUTE;

/// Encoding of the entries of a second-level translation.
///
/// Intel EPT and AMD nested page tables (NPT) share the 4-level walk, the
/// present bit (bit 0), the large-page bit (bit 7) and the address field
/// (bits 51:12); they differ in how permissions are encoded, which is all this
/// enum captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// Intel EPT: R/W/X in bits 2:0, memory type in bits 5:3.
    Ept,
    /// AMD NPT: regular x86 page-table entries. Every access of a guest is
    /// treated as a user access, so `U` (bit 2) is mandatory at every level;
    /// execute permission is the inverse of `NX` (bit 63). Read access is
    /// implied by `P`.
    Npt,
}

/// NPT/x86 `W` bit.
const NPT_WRITE: u64 = 1 << 1;
/// NPT/x86 `U` bit.
const NPT_USER: u64 = 1 << 2;
/// NPT/x86 `NX` bit.
const NPT_NO_EXECUTE: u64 = 1 << 63;

impl Format {
    /// Bits of an intermediate (non-leaf) entry.
    const fn intermediate(self) -> u64 {
        match self {
            Self::Ept => INTERMEDIATE_PERMS,
            // Permissions are AND-ed across levels in NPT too: grant
            // everything here, the leaf restricts.
            Self::Npt => entry::PRESENT | NPT_WRITE | NPT_USER,
        }
    }

    /// Permission and attribute bits of a leaf (without address or `LARGE_PAGE`).
    fn leaf(self, perms: Perms, memtype: EptMemType) -> Result<u64, MmuError> {
        match self {
            Self::Ept => Ok(perms.bits() | memtype.bits()),
            Self::Npt => {
                // A present NPT leaf is always readable: write-only or
                // execute-only mappings cannot be expressed.
                if !perms.read {
                    return Err(MmuError::UnsupportedPerms);
                }
                if memtype != EptMemType::WriteBack {
                    return Err(MmuError::UnsupportedMemType);
                }
                let mut bits = entry::PRESENT | NPT_USER;
                if perms.write {
                    bits |= NPT_WRITE;
                }
                if !perms.execute {
                    bits |= NPT_NO_EXECUTE;
                }
                Ok(bits)
            }
        }
    }
}

/// Architecturally defined EPT memory types accepted by this pure model.
///
/// The field is private and there is no raw-value constructor: callers cannot
/// encode reserved EPT memory types. NPT has no equivalent leaf field, so the
/// explicit-memory-type mapping APIs reject every value except
/// [`Self::WriteBack`] when the translation format is NPT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EptMemType {
    /// Uncacheable (EPT value 0).
    Uncached,
    /// Write combining (EPT value 1).
    WriteCombining,
    /// Write through (EPT value 2).
    WriteThrough,
    /// Write protected (EPT value 3).
    WriteProtected,
    /// Write back (EPT value 6), the default for ordinary RAM.
    WriteBack,
}

impl EptMemType {
    /// Raw EPT bits 5:3.
    pub const fn bits(self) -> u64 {
        match self {
            Self::Uncached => 0,
            Self::WriteCombining => 1 << 3,
            Self::WriteThrough => 2 << 3,
            Self::WriteProtected => 3 << 3,
            Self::WriteBack => entry::MEMTYPE_WB,
        }
    }
}

/// Permissions requested for a mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Perms {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl Perms {
    /// Read-only and execute (guest code).
    pub const fn read_execute() -> Self {
        Self {
            read: true,
            write: false,
            execute: true,
        }
    }

    /// Read/write (guest data).
    pub const fn read_write() -> Self {
        Self {
            read: true,
            write: true,
            execute: false,
        }
    }

    /// All permissions (regular RAM).
    pub const fn read_write_execute() -> Self {
        Self {
            read: true,
            write: true,
            execute: true,
        }
    }

    /// Encodes the permissions into bits 2:0 of an entry.
    pub const fn bits(self) -> u64 {
        let mut bits = 0;
        if self.read {
            bits |= entry::READ;
        }
        if self.write {
            bits |= entry::WRITE;
        }
        if self.execute {
            bits |= entry::EXECUTE;
        }
        bits
    }
}

/// Table manipulation errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MmuError {
    /// The provider has no more table available.
    OutOfMemory,
    /// Invalid address or length.
    InvalidRange,
    /// A 2 MiB page is misaligned.
    Misaligned,
    /// The memory obtained from the provider is not usable.
    BadMemory,
    /// The requested mapping overlaps an existing incompatible mapping.
    Conflict,
    /// The permission combination cannot be encoded by the table format
    /// (NPT cannot express a non-readable mapping).
    UnsupportedPerms,
    /// The requested EPT memory type cannot be represented by this format
    /// (NPT has no leaf memory-type field).
    UnsupportedMemType,
}

/// Memory provider for the tables (allocation, read, write).
///
/// The kernel implements this trait by allocating frames and going through the
/// HHDM; the tests use a host-memory table. Each handle
/// (`table`) identifies a table of 512 8-byte entries.
pub trait TableMemory {
    /// Allocates a zeroed table and returns its handle (physical identifier).
    fn alloc_table(&mut self) -> Option<u64>;
    /// Frees a previously allocated table.
    fn free_table(&mut self, table: u64);
    /// Reads entry `index` of the table.
    fn read_entry(&self, table: u64, index: usize) -> u64;
    /// Writes entry `index` of the table.
    fn write_entry(&mut self, table: u64, index: usize, value: u64);
}

/// Reports one dirty leaf and optionally clears its dirty bit.
fn record_dirty_leaf<M: TableMemory>(
    memory: &mut M,
    table: u64,
    slot: usize,
    value: u64,
    base: u64,
    len: u64,
    clear: bool,
    report: &mut dyn FnMut(u64, u64),
) -> usize {
    if value & entry::DIRTY == 0 {
        return 0;
    }
    report(base, len);
    if clear {
        memory.write_entry(table, slot, value & !entry::DIRTY);
    }
    1
}

/// Root of a second-level translation.
#[derive(Debug)]
pub struct SecondLevel {
    root: u64,
    format: Format,
}

impl SecondLevel {
    /// Creates an empty Intel EPT translation (a zeroed root table).
    pub fn new<M: TableMemory>(memory: &mut M) -> Result<Self, MmuError> {
        Self::with_format(memory, Format::Ept)
    }

    /// Creates an empty AMD NPT translation (a zeroed root table).
    pub fn new_npt<M: TableMemory>(memory: &mut M) -> Result<Self, MmuError> {
        Self::with_format(memory, Format::Npt)
    }

    /// Creates an empty translation in the given entry format.
    pub fn with_format<M: TableMemory>(memory: &mut M, format: Format) -> Result<Self, MmuError> {
        let root = memory.alloc_table().ok_or(MmuError::OutOfMemory)?;
        Ok(Self { root, format })
    }

    /// Entry format of this translation.
    pub const fn format(&self) -> Format {
        self.format
    }

    /// Physical address of the root.
    pub const fn root_phys(&self) -> u64 {
        self.root
    }

    /// Frees the root (the sub-tables must have been freed by
    /// [`Self::unmap`] or by the caller).
    pub fn release<M: TableMemory>(&self, memory: &mut M) {
        memory.free_table(self.root);
    }

    /// Maps a range of `len` bytes (multiple of 4 KiB) in 4 KiB pages.
    ///
    /// `gpa` and `hpa` must be 4 KiB aligned.
    pub fn map_4k<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
    ) -> Result<(), MmuError> {
        self.map_4k_with_memtype(memory, gpa, hpa, len, perms, EptMemType::WriteBack)
    }

    /// Maps a range in 4 KiB pages with an explicit EPT leaf memory type.
    ///
    /// Both complete address ranges are validated before any table allocation
    /// or write. The existing [`Self::map_4k`] API always uses write-back.
    pub fn map_4k_with_memtype<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
        memtype: EptMemType,
    ) -> Result<(), MmuError> {
        validate_range(gpa, hpa, len, PAGE_SIZE)?;
        let leaf = self.format.leaf(perms, memtype)?;
        let pages = len / PAGE_SIZE;
        for index in 0..pages {
            let offset = index * PAGE_SIZE;
            let table = self.ensure_table(memory, gpa + offset, SHIFT_PT)?;
            let slot = index_of(gpa + offset, SHIFT_PT);
            let existing = memory.read_entry(table, slot);
            if existing & entry::PRESENT != 0 && existing & entry::LARGE_PAGE == 0 {
                return Err(MmuError::Conflict);
            }
            memory.write_entry(table, slot, (hpa + offset) | leaf);
        }
        Ok(())
    }

    /// Maps a range of `len` bytes in 2 MiB pages.
    ///
    /// `gpa`, `hpa`, and `len` must be 2 MiB aligned.
    pub fn map_2m<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
    ) -> Result<(), MmuError> {
        self.map_2m_with_memtype(memory, gpa, hpa, len, perms, EptMemType::WriteBack)
    }

    /// Maps a range in 2 MiB pages with an explicit EPT leaf memory type.
    pub fn map_2m_with_memtype<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        len: u64,
        perms: Perms,
        memtype: EptMemType,
    ) -> Result<(), MmuError> {
        let align = entry::LARGE_2MB;
        if len == 0 || gpa % align != 0 || hpa % align != 0 || len % align != 0 {
            return Err(MmuError::Misaligned);
        }
        validate_range(gpa, hpa, len, PAGE_SIZE)?;
        // Reject unsupported formats/types before allocating any sub-table.
        self.format.leaf(perms, memtype)?;
        let mut offset = 0u64;
        while offset < len {
            self.map_2m_leaf_with_memtype(memory, gpa + offset, hpa + offset, perms, memtype)?;
            offset += align;
        }
        Ok(())
    }

    /// Installs one 2 MiB leaf for the 2 MiB-aligned GPA `gpa`.
    ///
    /// Additive helper for callers that build their own mapping plan (for
    /// example a large guest range split into 2 MiB leaves with 4 KiB
    /// head/tail pages). The GPA and HPA must be 2 MiB aligned; the range must
    /// fit below [`MAX_GPA`].
    ///
    /// Returns [`MmuError::Conflict`] when the destination PD slot is already
    /// present. That covers both an existing 2 MiB leaf and a 4 KiB page-table
    /// subtree: granularities are never silently mixed inside one 2 MiB
    /// region. Callers that need to replace an existing 4 KiB mapping must
    /// unmap it first (after unmapping every 4 KiB page of the region).
    pub fn map_2m_leaf<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        perms: Perms,
    ) -> Result<(), MmuError> {
        self.map_2m_leaf_with_memtype(memory, gpa, hpa, perms, EptMemType::WriteBack)
    }

    /// Installs one 2 MiB leaf with an explicit EPT leaf memory type.
    pub fn map_2m_leaf_with_memtype<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        hpa: u64,
        perms: Perms,
        memtype: EptMemType,
    ) -> Result<(), MmuError> {
        let align = entry::LARGE_2MB;
        if gpa % align != 0 || hpa % align != 0 {
            return Err(MmuError::Misaligned);
        }
        validate_range(gpa, hpa, align, PAGE_SIZE)?;
        let leaf = self.format.leaf(perms, memtype)? | entry::LARGE_PAGE;
        let table = self.ensure_table(memory, gpa, SHIFT_PD)?;
        let slot = index_of(gpa, SHIFT_PD);
        if memory.read_entry(table, slot) & entry::PRESENT != 0 {
            return Err(MmuError::Conflict);
        }
        memory.write_entry(table, slot, hpa | leaf);
        Ok(())
    }

    /// Translates a GPA to an HPA, if a leaf exists.
    pub fn translate<M: TableMemory>(&self, memory: &M, gpa: u64) -> Option<u64> {
        if gpa >= MAX_GPA {
            return None;
        }
        let pml4 = memory.read_entry(self.root, index_of(gpa, SHIFT_PML4));
        if pml4 & entry::PRESENT == 0 {
            return None;
        }
        let pdpt_table = pml4 & entry::ADDR_MASK;
        let pdpt = memory.read_entry(pdpt_table, index_of(gpa, SHIFT_PDPT));
        if pdpt & entry::PRESENT == 0 {
            return None;
        }
        if pdpt & entry::LARGE_PAGE != 0 {
            // 1 GiB pages: supported only if the provider has
            // placed them; they are accepted for reading.
            let base = pdpt & entry::ADDR_MASK & !(entry::LARGE_1GB - 1);
            return Some(base | (gpa & (entry::LARGE_1GB - 1)));
        }
        let pd_table = pdpt & entry::ADDR_MASK;
        let pd = memory.read_entry(pd_table, index_of(gpa, SHIFT_PD));
        if pd & entry::PRESENT == 0 {
            return None;
        }
        if pd & entry::LARGE_PAGE != 0 {
            let base = pd & entry::ADDR_MASK & !(entry::LARGE_2MB - 1);
            return Some(base | (gpa & (entry::LARGE_2MB - 1)));
        }
        let pt_table = pd & entry::ADDR_MASK;
        let pt = memory.read_entry(pt_table, index_of(gpa, SHIFT_PT));
        if pt & entry::PRESENT == 0 {
            return None;
        }
        Some((pt & entry::ADDR_MASK) | (gpa & (PAGE_SIZE - 1)))
    }

    /// Walks the EPT leaves, reporting every dirty GPA range in ascending
    /// order, and optionally clears the dirty bits.
    ///
    /// Only Intel EPT with A/D enabled is walked here; NPT has a Dirty bit
    /// (bit 6) but this walker decodes only the EPT A/D entry layout and
    /// reports nothing for NPT. Each reported range is one leaf
    /// (4 KiB, 2 MiB or 1 GiB), aligned on its size. Clearing the bits also
    /// requires the caller to invalidate the second-level translations so the
    /// processor observes the cleared entries.
    pub fn take_dirty<M: TableMemory>(
        &self,
        memory: &mut M,
        clear: bool,
        report: &mut dyn FnMut(u64, u64),
    ) -> usize {
        if self.format != Format::Ept {
            return 0;
        }
        let mut count = 0usize;
        for i4 in 0..ENTRY_COUNT {
            let pml4 = memory.read_entry(self.root, i4);
            if pml4 & entry::PRESENT == 0 {
                continue;
            }
            let pdpt_table = pml4 & entry::ADDR_MASK;
            for i3 in 0..ENTRY_COUNT {
                let pdpt = memory.read_entry(pdpt_table, i3);
                if pdpt & entry::PRESENT == 0 {
                    continue;
                }
                let base3 = ((i4 as u64) << SHIFT_PML4) | ((i3 as u64) << SHIFT_PDPT);
                if pdpt & entry::LARGE_PAGE != 0 {
                    count += record_dirty_leaf(
                        memory,
                        pdpt_table,
                        i3,
                        pdpt,
                        base3,
                        entry::LARGE_1GB,
                        clear,
                        report,
                    );
                    continue;
                }
                let pd_table = pdpt & entry::ADDR_MASK;
                for i2 in 0..ENTRY_COUNT {
                    let pd = memory.read_entry(pd_table, i2);
                    if pd & entry::PRESENT == 0 {
                        continue;
                    }
                    let base2 = base3 | ((i2 as u64) << SHIFT_PD);
                    if pd & entry::LARGE_PAGE != 0 {
                        count += record_dirty_leaf(
                            memory,
                            pd_table,
                            i2,
                            pd,
                            base2,
                            entry::LARGE_2MB,
                            clear,
                            report,
                        );
                        continue;
                    }
                    let pt_table = pd & entry::ADDR_MASK;
                    for i1 in 0..ENTRY_COUNT {
                        let pt = memory.read_entry(pt_table, i1);
                        if pt & entry::PRESENT == 0 {
                            continue;
                        }
                        count += record_dirty_leaf(
                            memory,
                            pt_table,
                            i1,
                            pt,
                            base2 | ((i1 as u64) << SHIFT_PT),
                            PAGE_SIZE,
                            clear,
                            report,
                        );
                    }
                }
            }
        }
        count
    }

    /// Removes a 4 KiB mapping. Returns `true` if a leaf existed.
    ///
    /// Intermediate tables that become empty are not freed (they
    /// can be reused by a later mapping); use
    /// [`Self::release`] after [`Self::release_all`] or let the
    /// provider owner reclaim them.
    pub fn unmap_4k<M: TableMemory>(&self, memory: &mut M, gpa: u64) -> bool {
        let Some(pt_table) = self.leaf_table(memory, gpa, SHIFT_PT) else {
            return false;
        };
        let slot = index_of(gpa, SHIFT_PT);
        let existing = memory.read_entry(pt_table, slot);
        if existing & entry::PRESENT == 0 || existing & entry::LARGE_PAGE != 0 {
            return false;
        }
        memory.write_entry(pt_table, slot, 0);
        true
    }

    /// Removes a 2 MiB mapping. Returns `true` if a leaf existed.
    pub fn unmap_2m<M: TableMemory>(&self, memory: &mut M, gpa: u64) -> bool {
        let Some(pd_table) = self.leaf_table(memory, gpa, SHIFT_PD) else {
            return false;
        };
        let slot = index_of(gpa, SHIFT_PD);
        let existing = memory.read_entry(pd_table, slot);
        if existing & entry::PRESENT == 0 || existing & entry::LARGE_PAGE == 0 {
            return false;
        }
        memory.write_entry(pd_table, slot, 0);
        true
    }

    /// Walks the tables down to the table containing the leaf of the requested
    /// level (`SHIFT_PT` for 4 KiB, `SHIFT_PD` for 2 MiB).
    fn leaf_table<M: TableMemory>(&self, memory: &M, gpa: u64, leaf_shift: u32) -> Option<u64> {
        if gpa >= MAX_GPA {
            return None;
        }
        let pml4 = memory.read_entry(self.root, index_of(gpa, SHIFT_PML4));
        if pml4 & entry::PRESENT == 0 {
            return None;
        }
        let pdpt = memory.read_entry(pml4 & entry::ADDR_MASK, index_of(gpa, SHIFT_PDPT));
        if pdpt & entry::PRESENT == 0 || pdpt & entry::LARGE_PAGE != 0 {
            return None;
        }
        let pd = memory.read_entry(pdpt & entry::ADDR_MASK, index_of(gpa, SHIFT_PD));
        if pd & entry::PRESENT == 0 {
            return None;
        }
        if leaf_shift == SHIFT_PD {
            return Some(pdpt & entry::ADDR_MASK);
        }
        if pd & entry::LARGE_PAGE != 0 {
            return None;
        }
        Some(pd & entry::ADDR_MASK)
    }

    /// Creates (if necessary) the table of level `shift` for the given GPA and
    /// returns its handle. Allocates the missing levels.
    ///
    /// A large leaf met while walking down (a 1 GiB leaf at the PDPT level or a
    /// 2 MiB leaf at the PD level) is reported as [`MmuError::Conflict`]: it
    /// must never be mistaken for a table pointer, which would silently write
    /// page-table entries into guest memory.
    fn ensure_table<M: TableMemory>(
        &self,
        memory: &mut M,
        gpa: u64,
        shift: u32,
    ) -> Result<u64, MmuError> {
        debug_assert!(shift >= SHIFT_PT);
        let pml4_slot = index_of(gpa, SHIFT_PML4);
        let pml4 = memory.read_entry(self.root, pml4_slot);
        let pdpt_table = if pml4 & entry::PRESENT != 0 {
            pml4 & entry::ADDR_MASK
        } else {
            let table = memory.alloc_table().ok_or(MmuError::OutOfMemory)?;
            memory.write_entry(self.root, pml4_slot, table | self.format.intermediate());
            table
        };
        if shift == SHIFT_PDPT {
            return Ok(pdpt_table);
        }
        let pdpt_slot = index_of(gpa, SHIFT_PDPT);
        let pdpt = memory.read_entry(pdpt_table, pdpt_slot);
        let pd_table = if pdpt & entry::PRESENT != 0 {
            if pdpt & entry::LARGE_PAGE != 0 {
                // 1 GiB leaf, not a PD table.
                return Err(MmuError::Conflict);
            }
            pdpt & entry::ADDR_MASK
        } else {
            let table = memory.alloc_table().ok_or(MmuError::OutOfMemory)?;
            memory.write_entry(pdpt_table, pdpt_slot, table | self.format.intermediate());
            table
        };
        if shift == SHIFT_PD {
            return Ok(pd_table);
        }
        let pd_slot = index_of(gpa, SHIFT_PD);
        let pd = memory.read_entry(pd_table, pd_slot);
        let pt_table = if pd & entry::PRESENT != 0 {
            if pd & entry::LARGE_PAGE != 0 {
                // 2 MiB leaf, not a PT table.
                return Err(MmuError::Conflict);
            }
            pd & entry::ADDR_MASK
        } else {
            let table = memory.alloc_table().ok_or(MmuError::OutOfMemory)?;
            memory.write_entry(pd_table, pd_slot, table | self.format.intermediate());
            table
        };
        Ok(pt_table)
    }
}

/// Validates both complete physical ranges before a mapping can allocate or
/// write page tables. End addresses are exclusive, so ending exactly at an
/// architectural limit is valid.
fn validate_range(gpa: u64, hpa: u64, len: u64, align: u64) -> Result<(), MmuError> {
    if len == 0 || gpa % align != 0 || hpa % align != 0 || len % align != 0 {
        return Err(MmuError::InvalidRange);
    }
    let gpa_end = gpa.checked_add(len).ok_or(MmuError::InvalidRange)?;
    let hpa_end = hpa.checked_add(len).ok_or(MmuError::InvalidRange)?;
    if gpa_end > MAX_GPA || hpa_end > MAX_HPA {
        return Err(MmuError::InvalidRange);
    }
    Ok(())
}

/// Index of an address in the table of level `shift`.
const fn index_of(addr: u64, shift: u32) -> usize {
    ((addr >> shift) & 0x1FF) as usize
}

/// Encodes the activation value of second-level translation (`EPTP`).
///
/// Format (SDM): bits 2:0 = memory type (6 = WB), bits 5:3 = walk
/// length minus 1 (3 for 4 levels), bit 6 = A/D, bits 51:12 = root.
pub const fn encode_second_level_pointer(
    root_phys: u64,
    memory_type: u8,
    four_levels: bool,
    accessed_dirty: bool,
) -> u64 {
    let mut value = (memory_type as u64) & 0x7;
    if four_levels {
        value |= 3 << 3;
    }
    if accessed_dirty {
        value |= 1 << 6;
    }
    value | (root_phys & entry::ADDR_MASK)
}
