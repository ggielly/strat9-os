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

//! s9vm : real loader for a Linux `bzImage` (64-bit x86 boot protocol).
//!
//! This is the memory-touching counterpart of the pure [`super::bzimage`],
//! [`super::linuxboot`] and [`super::zeropage`] modules: it parses and plans
//! the image, maps the guest memory, copies the protected-mode kernel, the
//! boot GDT, the command line, the `boot_params` zero page and the optional
//! initrd, and builds the guest's identity page tables.
//!
//! The setup part of the image is **not** copied or executed: a 64-bit loader
//! enters the protected-mode kernel directly (`entry = kernel_base + 0x200`),
//! and the `boot_params` zero page already carries a copy of the setup header
//! ([`super::zeropage`]). Only the protected-mode body is placed at the load
//! address.
//!
//! Every mapping installed by one call is owned by that call: on any failure
//! the ranges are unmapped in reverse order, leaving the world unchanged.
//! Malformed input never panics; it is rejected with
//! [`VmError::Map`]`(`[`MapError::InvalidRange`]`)`.
//!
//! Scope v1: x86 BIOS/PC, Linux 64-bit boot protocol with virtio devices in
//! phase 4. Windows, UEFI and OVMF are out of scope.

use alloc::vec;

use super::{
    bzimage::BzImage,
    caps::HwCaps,
    guest,
    guestpt::{GuestPageTables, IdentityRange},
    linuxboot::{self, LayoutRequest},
    memmap::MapError,
    mmu::{TableMemory, PAGE_SIZE},
    vm::{VmError, WorldMemory},
    zeropage::{self, KernelHeader, ZeroPage},
};

/// Guest RAM size planned for a Linux guest (128 MiB).
///
/// A non-relocatable or large kernel whose `init_size` window does not fit is
/// rejected cleanly by the layout planner instead of over-committing host
/// memory. The loader maps the identity ranges the layout needs plus the
/// remaining guest RAM (see [`linuxboot::ram_fill_ranges`]).
pub const LINUX_RAM_BYTES: u64 = 128 * 1024 * 1024;

/// Boot hand-off state of a loaded Linux kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxLoadInfo {
    /// Guest-physical 64-bit entry point (`kernel_base + 0x200`).
    pub entry: u64,
    /// Guest-physical `struct boot_params` zero page (`0x1_0000`).
    pub boot_params_gpa: u64,
    /// Guest-physical boot GDT (`0x6000`).
    pub gdt_gpa: u64,
    /// Byte limit of the boot GDT.
    pub gdt_limit: u32,
    /// Initial `%rsp`.
    pub stack_top: u64,
    /// Guest page-table root value for `CR3`.
    pub cr3: u64,
    /// Protected-mode kernel load address.
    pub kernel_base: u64,
    /// End of the `init_size` runtime window.
    pub kernel_end: u64,
    /// Guest-physical initrd address (0 when none).
    pub initrd_gpa: u64,
    /// Lowest guest-physical address mapped by the load (inclusive).
    pub span_min: u64,
    /// Highest guest-physical address mapped by the load (exclusive).
    pub span_max: u64,
}

fn invalid() -> VmError {
    VmError::Map(MapError::InvalidRange)
}

/// Parses, plans, maps and populates one Linux `bzImage` in `memory`.
///
/// `rsdp_gpa` is published in `boot_params.acpi_rsdp_addr` when non-zero.
/// The caller must already own `memory` (guarded by the world registry's
/// `memory_busy` flag) and handle any failure cleanup of the world state.
pub fn load_linux_into_world(
    memory: &mut WorldMemory,
    caps: &HwCaps,
    image_bytes: &[u8],
    cmdline: &[u8],
    initrd: Option<&[u8]>,
    rsdp_gpa: u64,
) -> Result<LinuxLoadInfo, VmError> {
    // 1. Pure validation first: no guest memory is touched on bad input.
    let parsed = BzImage::parse(image_bytes).map_err(|_| invalid())?;
    let header = KernelHeader::parse(image_bytes).map_err(|_| invalid())?;

    // Command line: NUL-terminated, bounded by the loader and the header.
    let needs_nul = cmdline.last().copied().unwrap_or(0) != 0;
    let cmdline_len = cmdline
        .len()
        .checked_add(usize::from(needs_nul && !cmdline.is_empty()))
        .unwrap_or(usize::MAX);
    let cmdline_len = if cmdline.is_empty() { 1 } else { cmdline_len };
    if cmdline_len > linuxboot::CMDLINE_MAX {
        return Err(invalid());
    }
    let mut cmdline_buf = vec![0u8; cmdline_len];
    cmdline_buf[..cmdline.len().min(cmdline_len)].copy_from_slice(cmdline);
    let cmdline_str_len = (cmdline_len - 1) as u32;

    let initrd = initrd.filter(|bytes| !bytes.is_empty());
    let initrd_len = initrd.map_or(0u64, |bytes| bytes.len() as u64);

    let request = LayoutRequest {
        ram_bytes: LINUX_RAM_BYTES,
        pref_address: parsed.pref_address(),
        kernel_alignment: parsed.kernel_alignment(),
        init_size: u64::from(parsed.init_size()),
        relocatable: parsed.relocatable(),
        initrd_bytes: initrd_len,
        cmdline_len: cmdline_len as u64,
    };
    let layout = linuxboot::plan(&request).map_err(|_| invalid())?;
    let plan = parsed
        .load_plan(layout.kernel_base)
        .map_err(|_| invalid())?;
    if plan.runtime_start != layout.kernel_base
        || plan.entry_gpa() != layout.entry_gpa()
        || plan.init_size != parsed.init_size()
    {
        return Err(invalid());
    }

    // 2. Boot parameter zero page (validated before mapping).
    let mut boot_params =
        ZeroPage::boot_params_for(layout.cmdline_gpa, LINUX_RAM_BYTES).map_err(|_| invalid())?;
    boot_params = boot_params.with_kernel_header(header).with_loader_id(0xFF);
    boot_params
        .set_cmdline(layout.cmdline_gpa, cmdline_str_len)
        .map_err(|_| invalid())?;
    if layout.initrd_gpa != 0 {
        boot_params
            .set_initrd(layout.initrd_gpa, initrd_len)
            .map_err(|_| invalid())?;
    }
    if rsdp_gpa != 0 {
        boot_params = boot_params.with_rsdp(rsdp_gpa);
    }
    let mut boot_params_bytes = vec![0u8; zeropage::BOOT_PARAMS_SIZE];
    boot_params
        .write(&mut boot_params_bytes)
        .map_err(|_| invalid())?;

    // 3. Map every identity range the layout built (low objects, kernel
    // window, initrd) with the same permissions the guest page tables carry.
    let mut mapped: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    for range in &layout.identity {
        let perms = abi_perms(range);
        if let Err(error) = memory.map(caps, range.start, range.len, perms, 0) {
            rollback(memory, &mapped);
            return Err(error);
        }
        mapped.push(range.start);
    }

    // The kernel builds its own page tables and allocates across the whole
    // E820 RAM (128 MiB), so back every remaining RAM page in the
    // second-level table; the VGA hole stays unmapped as a trap.
    const ABI_RWX: u32 = 1 | 2 | 4;
    let ram_fill = linuxboot::ram_fill_ranges(&layout.identity, LINUX_RAM_BYTES);
    for &(start, len) in &ram_fill {
        if let Err(error) = memory.map(caps, start, len, ABI_RWX, 0) {
            rollback(memory, &mapped);
            return Err(error);
        }
        mapped.push(start);
    }

    // 4. Populate the mapped memory. Any write failure rolls everything back.
    let result = (|| -> Result<u64, VmError> {
        write_guest(memory, layout.gdt_gpa, &guest::boot_gdt_bytes())?;
        write_guest(memory, layout.cmdline_gpa, &cmdline_buf)?;
        write_guest(memory, layout.boot_params_gpa, &boot_params_bytes)?;
        write_guest(memory, layout.kernel_base, parsed.protected_mode())?;
        if let Some(bytes) = initrd {
            write_guest(memory, layout.initrd_gpa, bytes)?;
        }

        // 5. Guest identity page tables, built into the reserved low range
        // through the world's second-level translation.
        let mut tables = WorldTables::new(memory, layout.page_tables_gpa, layout.page_table_pages);
        let page_tables =
            GuestPageTables::build(&mut tables, &layout.identity).map_err(|_| invalid())?;
        Ok(page_tables.cr3())
    })();
    let cr3 = match result {
        Ok(cr3) => cr3,
        Err(error) => {
            rollback(memory, &mapped);
            return Err(error);
        }
    };

    let (span_min, span_max) = layout
        .identity
        .iter()
        .map(|range| (range.start, range.end()))
        .chain(ram_fill.iter().map(|&(start, len)| (start, start + len)))
        .fold((u64::MAX, 0u64), |(min, max), (start, end)| {
            (min.min(start), max.max(end))
        });
    Ok(LinuxLoadInfo {
        entry: layout.entry_gpa(),
        boot_params_gpa: layout.boot_params_gpa,
        gdt_gpa: layout.gdt_gpa,
        gdt_limit: guest::BOOT_GDT_LIMIT,
        stack_top: layout.stack_top,
        cr3,
        kernel_base: layout.kernel_base,
        kernel_end: layout.kernel_end,
        initrd_gpa: layout.initrd_gpa,
        span_min,
        span_max,
    })
}

fn abi_perms(range: &IdentityRange) -> u32 {
    let mut perms = 1;
    if range.perms.writable {
        perms |= 2;
    }
    if range.perms.executable {
        perms |= 4;
    }
    perms
}

fn rollback(memory: &mut WorldMemory, mapped: &[u64]) {
    for gpa in mapped.iter().rev() {
        if !memory.unmap_mapping(*gpa) {
            log::warn!(
                "[s9vm] linux load rollback: mapping at {:#x} not removed",
                gpa
            );
        }
    }
}

/// Copies `bytes` at guest-physical `gpa` through the world translation.
fn write_guest(memory: &WorldMemory, gpa: u64, bytes: &[u8]) -> Result<(), VmError> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let page_offset = (gpa + offset as u64) & (PAGE_SIZE - 1);
        let chunk = core::cmp::min(bytes.len() - offset, (PAGE_SIZE - page_offset) as usize);
        let hpa = memory
            .translate(gpa + offset as u64)
            .ok_or(VmError::Map(MapError::NotMapped))?;
        // SAFETY: `hpa` belongs to a frame reserved for this world and is
        // mapped through the HHDM; `chunk` stays inside one 4 KiB page.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes[offset..].as_ptr(),
                crate::memory::phys_to_virt(hpa) as *mut u8,
                chunk,
            );
        }
        offset += chunk;
    }
    Ok(())
}

/// Page-table provider backed by the world's already-mapped low memory.
struct WorldTables<'a> {
    memory: &'a WorldMemory,
    next: u64,
    end: u64,
}

impl<'a> WorldTables<'a> {
    fn new(memory: &'a WorldMemory, start: u64, pages: u64) -> Self {
        Self {
            memory,
            next: start,
            end: start.saturating_add(pages.saturating_mul(PAGE_SIZE)),
        }
    }

    fn page(&self, table: u64) -> Option<*mut u8> {
        let hpa = self.memory.translate(table)?;
        Some(crate::memory::phys_to_virt(hpa) as *mut u8)
    }
}

impl TableMemory for WorldTables<'_> {
    fn alloc_table(&mut self) -> Option<u64> {
        let next = self.next.checked_add(PAGE_SIZE)?;
        if next > self.end {
            return None;
        }
        let table = self.next;
        self.next = next;
        let page = self.page(table)?;
        // SAFETY: the page is mapped for this world and is a full 4 KiB frame.
        unsafe {
            core::ptr::write_bytes(page, 0, PAGE_SIZE as usize);
        }
        Some(table)
    }

    fn free_table(&mut self, _table: u64) {
        // The frames live inside the world's low mapping; rollback/world
        // destruction releases them.
    }

    fn read_entry(&self, table: u64, index: usize) -> u64 {
        match self.page(table) {
            // SAFETY: index is bounded by the table format (512 u64 entries).
            Some(page) => unsafe { core::ptr::read_volatile(page.add(index * 8) as *const u64) },
            None => 0,
        }
    }

    fn write_entry(&mut self, table: u64, index: usize, value: u64) {
        if let Some(page) = self.page(table) {
            // SAFETY: same invariant as `read_entry`.
            unsafe {
                core::ptr::write_volatile(page.add(index * 8) as *mut u64, value);
            }
        }
    }
}
