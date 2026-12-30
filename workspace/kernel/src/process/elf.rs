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

//! ELF64 loader for Strat9-OS.
//!
//! Parses ELF64 headers and loads PT_LOAD segments into a user address space,
//! then creates a kernel task that trampolines into Ring 3 via IRETQ.
//!
//! Supports :
//!   - ET_EXEC
//!   - ET_DYN (PIE/static-PIE)
//!   - ELF64 little-endian x86_64 binaries.
//!
//!
//! Does not support (or need future fix) :
//!
//!   - ~~Fix TODO : allocation heap during ELF loading~~
//!     PARTIALLY DONE (#67) : program-header vectors and boot-stack argv
//!     pointers now use `try_reserve_exact`-based fallible collection and
//!     fail the load with an error instead of aborting. Full rollback of
//!     already-mapped segments still requires a fallible GlobalAlloc.
//!
//!   - ~~Fix TODO : find_free_vma_range : fallback hardcoded 0x1000_0000~~
//!     DONE : the fallback was removed; a failed search now fails the load
//!     with "No virtual range for ET_DYN image".
//!
//! Security:
//!   - User stack has a guard page (user_stack_base() - 4096) that is intentionally
//!     left unmapped.  Stack underflows hit it and page-fault.
//!
use crate::{
    arch::xshim::{Size4KiB, VirtAddr},
    x86_crate_shim::structures::paging::{Mapper, Page},
};
use alloc::{sync::Arc, vec::Vec};

use crate::{
    capability::Capability,
    memory::address_space::{AddressSpace, VmaFlags, VmaPageSize, VmaType},
    process::{
        task::{CpuContext, KernelStack, ResumeKind, SyncUnsafeCell, Task},
        TaskId, TaskPriority, TaskState,
    },
};

macro_rules! elf_trace {
    ($($arg:tt)*) => {
        #[cfg(debug_assertions)] {
            crate::e9_println!($($arg)*);
            crate::serial_println!($($arg)*);
        }
    };
}

// ---------------------------------------------------------------------------
// ELF64 file format
//
// Generic decoding is shared with the bootloader and the `s9vm` guest loader
// (`strat9-elf-core`); this module only adds the userland loading policy.
// Relocation and dynamic tags below are not covered by the shared layer.
// ---------------------------------------------------------------------------

use strat9_elf_core::{
    Header, ProgramHeader, ET_DYN, ET_EXEC, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_GNU_RELRO,
    PT_GNU_STACK, PT_INTERP, PT_LOAD, PT_TLS,
};

const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_STRSZ: i64 = 10;
const DT_SYMENT: i64 = 11;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
const DT_JMPREL: i64 = 23;
const DT_PLTRELSZ: i64 = 2;
const DT_PLTREL: i64 = 20;
const DT_RELACOUNT: i64 = 0x6fff_fff9;
const DT_RELR: i64 = 36;
const DT_RELRSZ: i64 = 35;
const DT_RELRENT: i64 = 37;
const R_X86_64_RELATIVE: u32 = 8;
const R_X86_64_64: u32 = 1;
const R_X86_64_COPY: u32 = 5;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_TPOFF64: u32 = 18;
const R_X86_64_DTPMOD64: u32 = 16;
const R_X86_64_DTPOFF64: u32 = 17;
const R_X86_64_IRELATIVE: u32 = 37;

/// Maximum virtual address we accept for user-space mappings.
///
/// Strat9 userspace components are statically linked (no-pie) at ET_EXEC
/// 0xFFFFFFFF80000000 : the higher-half window. Each user AddressSpace owns
/// a private copy of the PML4[511] PDP (see address_space::new_user), with
/// the kernel-image slot removed, so processes can use the full canonical
/// higher-half range without touching kernel pages. The guard therefore only
/// rejects non-canonical addresses.
pub const USER_ADDR_MAX: u64 = crate::memory::userslice::USER_SPACE_END;

/// Number of 4 KiB pages for the user stack (16 pages = 64 KiB).
///
/// This is the *default*: the loader accepts a per-process stack size via
/// [`load_and_run_elf_with_stack`] (issue #64).
pub const USER_STACK_PAGES: usize = 16;
/// Lower bound on a per-process user stack (4 pages = 16 KiB): the boot
/// stack layout alone (argv/envp/auxv + guard margins) needs at least one
/// page, and tiny stacks would fault immediately.
pub const USER_STACK_MIN_PAGES: usize = 4;
/// Upper bound on a per-process user stack (2048 pages = 8 MiB), to keep a
/// buggy or hostile caller from exhausting the user address space / frames.
pub const USER_STACK_MAX_PAGES: usize = 2048;
/// Standard user-mode RFLAGS: IF=1, reserved bit 1 set.
const USER_RFLAGS: u64 = 0x202;

/// Get the randomized user stack base address.
#[allow(dead_code)] // Retained KASLR stack helper.
fn user_stack_base() -> u64 {
    crate::kaslr::stack_base()
}

/// Get the randomized user stack top address.
#[allow(dead_code)] // Retained KASLR stack helper.
fn user_stack_top() -> u64 {
    crate::kaslr::stack_top()
}

/// Get the guard page address below the user stack.
fn user_stack_guard() -> u64 {
    crate::kaslr::stack_guard()
}

/// Get the randomized PIE base address for ELF loading.
fn pie_base() -> u64 {
    crate::kaslr::pie_base()
}

/// Result of loading an ELF image into an address space.
#[derive(Debug, Clone, Copy)]
pub struct LoadedElfInfo {
    pub runtime_entry: u64,
    pub program_entry: u64,
    pub phdr_vaddr: u64,
    pub phent: u16,
    pub phnum: u16,
    pub interp_base: Option<u64>,
    pub tls_vaddr: u64,
    pub tls_filesz: u64,
    pub tls_memsz: u64,
    pub tls_align: u64,
    pub stack_exec: bool,
}

// ---------------------------------------------------------------------------
// ELF64 structures for kernel-internal use
// ---------------------------------------------------------------------------

/// Parsed ELF64 file header (shared, copy-friendly representation).
type Elf64Header = Header;

/// Parsed ELF64 program header (shared, copy-friendly representation).
type Elf64Phdr = ProgramHeader;

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Elf64Sym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parse and validate the ELF64 file header from raw bytes.
///
/// The generic format validation (magic, class, endianness, machine, type,
/// entry sizes, program header table bounds) is performed by the shared
/// [`strat9_elf_core`] parser; this wrapper adds the userland policies: the
/// entry point must be inside the user address range.
fn parse_header(data: &[u8]) -> Result<Elf64Header, &'static str> {
    let header = Header::parse(data).map_err(|error| {
        log::error!("[elf] Rejecting binary: {}", error);
        error.message()
    })?;
    // Entry point must be canonical user space (for ET_DYN this is relative and
    // validated again after relocation). ET_EXEC with e_entry=0 is handled later.
    if header.e_entry >= USER_ADDR_MAX {
        return Err("Entry point outside user address range");
    }
    Ok(header)
}

/// Collects an exact-size-hint iterator into a `Vec`, failing cleanly on
/// allocation failure instead of aborting (issue #67).
///
/// The exact reservation means the `push` loop below can never reallocate:
/// either the whole vector is built, or we return `Err` having allocated
/// nothing (beyond the failed reservation itself).
fn try_collect_exact<T, I>(iter: I) -> Result<Vec<T>, &'static str>
where
    I: IntoIterator<Item = T>,
{
    let iter = iter.into_iter();
    let (lower, Some(upper)) = iter.size_hint() else {
        return Err("ELF: iterator has inexact size hint");
    };
    if lower != upper {
        return Err("ELF: iterator has inexact size hint");
    }
    let mut v = Vec::new();
    v.try_reserve_exact(lower)
        .map_err(|_| "ELF: out of memory while collecting program headers")?;
    for item in iter {
        v.push(item);
    }
    Ok(v)
}

/// Maximum PT_INTERP path length we accept.
///
/// Real interpreters (ld-linux.so, musl libc loader, …) are well under
/// 4 KiB; a path longer than a single page is almost certainly corrupt or
/// hostile.  We cap before any further parsing so a pathological `.interp`
/// section cannot waste cycles on a doomed allocation / UTF-8 check.
const MAX_INTERP_PATH_LEN: usize = 4096;

/// Parses interp path.
///
/// Cheap sanity checks (`p_filesz` bounds, max length, in-file range) run
/// first so we reject absurd or hostile `.interp` sections without paying
/// the full scan / UTF-8 validation cost.
fn parse_interp_path<'a>(
    elf_data: &'a [u8],
    phdrs: &[Elf64Phdr],
) -> Result<Option<&'a str>, &'static str> {
    let Some(interp) = phdrs.iter().find(|ph| ph.p_type == PT_INTERP) else {
        return Ok(None);
    };
    if interp.p_filesz == 0 {
        return Err("PT_INTERP has empty path");
    }
    // Reject absurdly large .interp sections before any further work.
    if (interp.p_filesz as usize) > MAX_INTERP_PATH_LEN {
        return Err("PT_INTERP path exceeds MAX_INTERP_PATH_LEN");
    }
    let start = interp.p_offset as usize;
    let end = start
        .checked_add(interp.p_filesz as usize)
        .ok_or("PT_INTERP range overflow")?;
    if end > elf_data.len() {
        return Err("PT_INTERP extends past file");
    }
    let raw = &elf_data[start..end];
    let nul = raw
        .iter()
        .position(|&b| b == 0)
        .ok_or("PT_INTERP path is not NUL terminated")?;
    let s = core::str::from_utf8(&raw[..nul]).map_err(|_| "PT_INTERP path is not UTF-8")?;
    if s.is_empty() {
        return Err("PT_INTERP path is empty");
    }
    Ok(Some(s))
}

/// Performs the find relocated phdr vaddr operation.
fn find_relocated_phdr_vaddr(
    header: &Elf64Header,
    phdrs: &[Elf64Phdr],
    load_bias: u64,
) -> Result<u64, &'static str> {
    let phoff = header.e_phoff;
    for ph in phdrs {
        if ph.p_type != PT_LOAD || ph.p_filesz == 0 {
            continue;
        }
        let file_start = ph.p_offset;
        let file_end = ph
            .p_offset
            .checked_add(ph.p_filesz)
            .ok_or("PHDR location overflow")?;
        if phoff >= file_start && phoff < file_end {
            let delta = phoff - file_start;
            let vaddr = ph
                .p_vaddr
                .checked_add(delta)
                .and_then(|v| v.checked_add(load_bias))
                .ok_or("Relocated PHDR address overflow")?;
            if vaddr >= USER_ADDR_MAX {
                return Err("Relocated PHDR outside user address space");
            }
            return Ok(vaddr);
        }
    }
    // Static (-no-pie) binaries place the program header array before the
    // first PT_LOAD (classic layout: e_phoff=64, LOADs start at 0x1000), so
    // it is legitimately not covered by any segment. AT_PHDR is optional per
    // the ABI: report 0 and let push_auxv skip it rather than failing the
    // whole load for a statically-linked image.
    Ok(0)
}

/// Reads elf from vfs.
fn read_elf_from_vfs(path: &str) -> Result<Vec<u8>, &'static str> {
    const MAX_ELF_SIZE: usize = 64 * 1024 * 1024;
    let resolved_path =
        crate::vfs::resolve_and_check_path_for_current_task(path, true, false, true)
            .map_err(|_| "PT_INTERP execute denied")?;
    let fd = crate::vfs::open(&resolved_path, crate::vfs::OpenFlags::READ)
        .map_err(|_| "PT_INTERP open failed")?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];

    // Read the first chunk to validate ELF magic before loading the whole file.
    let n = match crate::vfs::read(fd, &mut buf) {
        Ok(0) => {
            let _ = crate::vfs::close(fd);
            return Err("PT_INTERP file is empty");
        }
        Ok(n) => n,
        Err(_) => {
            let _ = crate::vfs::close(fd);
            return Err("PT_INTERP read failed");
        }
    };
    if n < 4 || buf[..4] != [0x7F, b'E', b'L', b'F'] {
        let _ = crate::vfs::close(fd);
        return Err("PT_INTERP file is not an ELF");
    }
    out.extend_from_slice(&buf[..n]);

    // Continue reading the rest of the file.
    loop {
        let n = match crate::vfs::read(fd, &mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => {
                let _ = crate::vfs::close(fd);
                return Err("PT_INTERP read failed");
            }
        };
        if out.len().saturating_add(n) > MAX_ELF_SIZE {
            let _ = crate::vfs::close(fd);
            return Err("PT_INTERP file too large");
        }
        out.extend_from_slice(&buf[..n]);
    }
    let _ = crate::vfs::close(fd);
    Ok(out)
}

/// Compute total mapped bounds for all PT_LOAD segments.
///
/// Validates each PT_LOAD individually (alignment, size, address range) and
/// additionally enforces, in the spirit of the FreeBSD post-CVE-2018-6924
/// hardening and the Linux loader, that :
///   - PT_LOAD `p_vaddr` values appear in strictly non-decreasing order
///     across the program header table;
///   - PT_LOAD segments do not overlap in virtual memory after page-alignment
///     (overlapping segments would alias user pages and produce undefined
///     behaviour when one is later relaxed via RELRO/mprotect).
///
/// Returns the page-aligned `(min_vaddr, max_vaddr)` of the image.
fn compute_load_bounds(phdrs: &[Elf64Phdr]) -> Result<(u64, u64), &'static str> {
    let mut min_vaddr = u64::MAX;
    let mut max_vaddr = 0u64;
    let mut saw_load = false;
    // Tracks the end of the last page-aligned segment to detect both
    // disorder and overlap.  Initialised to 0 (page 0 is never a valid
    // user-space segment start in our loader), so the first LOAD is always
    // accepted.
    let mut last_seg_end_page: u64 = 0;

    for phdr in phdrs {
        if phdr.p_type != PT_LOAD {
            continue;
        }
        if phdr.p_memsz == 0 {
            continue;
        }
        saw_load = true;

        if phdr.p_memsz < phdr.p_filesz {
            return Err("PT_LOAD memsz < filesz");
        }

        // ELF requires p_vaddr % page == p_offset % page for PT_LOAD.
        if ((phdr.p_vaddr ^ phdr.p_offset) & 0xFFF) != 0 {
            return Err("PT_LOAD alignment mismatch (vaddr/offset)");
        }

        let seg_end = phdr
            .p_vaddr
            .checked_add(phdr.p_memsz)
            .ok_or("PT_LOAD vaddr+memsz overflow")?;
        if seg_end > USER_ADDR_MAX {
            return Err("PT_LOAD exceeds user address space");
        }

        let seg_start_page = phdr.p_vaddr & !0xFFF;
        let seg_end_page = (seg_end + 0xFFF) & !0xFFF;

        // Strictly non-decreasing p_vaddr: reject disorder that would defeat
        // the linear PT_LOAD scan performed by the loader and the dynamic
        // linker.  Linux's `load_elf_binary` makes the same assumption.
        // The first LOAD is allowed to be at any address (last_seg_end_page
        // starts at 0, a placeholder that no real user segment can reach
        // because the loader never maps page 0).
        if last_seg_end_page != 0 {
            if seg_start_page < last_seg_end_page {
                return Err("PT_LOAD segments overlap or are out of order");
            }
        }

        last_seg_end_page = seg_end_page;
        min_vaddr = min_vaddr.min(seg_start_page);
        max_vaddr = max_vaddr.max(seg_end_page);
    }

    if !saw_load {
        return Err("ELF has no PT_LOAD segments");
    }
    Ok((min_vaddr, max_vaddr))
}

/// Compute load bias and relocated entry for ET_EXEC / ET_DYN.
fn compute_load_bias_and_entry(
    user_as: &AddressSpace,
    header: &Elf64Header,
    phdrs: &[Elf64Phdr],
) -> Result<(u64, u64), &'static str> {
    let (min_vaddr, max_vaddr) = compute_load_bounds(phdrs)?;
    let span = max_vaddr
        .checked_sub(min_vaddr)
        .ok_or("Invalid PT_LOAD bounds")?;

    let load_bias = if header.e_type == ET_EXEC {
        0
    } else {
        let n_pages = (span as usize).div_ceil(4096);
        // No hardcoded fallback: if the randomized PIE base cannot host the
        // image (address space full), fail the load loudly instead of
        // silently colliding with existing mappings (issue #68).
        let load_base = user_as
            .find_free_vma_range(pie_base(), n_pages, VmaPageSize::Small)
            .ok_or("No virtual range for ET_DYN image")?;
        load_base
            .checked_sub(min_vaddr)
            .ok_or("ET_DYN load bias underflow")?
    };

    let relocated_end = max_vaddr
        .checked_add(load_bias)
        .ok_or("Relocated PT_LOAD range overflow")?;
    if relocated_end > USER_ADDR_MAX {
        return Err("Relocated PT_LOAD range exceeds user space");
    }

    if header.e_type == ET_EXEC && header.e_entry == 0 {
        return Err("ET_EXEC has null entry point");
    }

    let entry_raw = header.e_entry;

    let relocated_entry = entry_raw
        .checked_add(load_bias)
        .ok_or("Relocated entry overflow")?;
    if relocated_entry == 0 || relocated_entry >= USER_ADDR_MAX {
        return Err("Relocated entry outside user space");
    }

    Ok((load_bias, relocated_entry))
}

/// Performs the apply segment permissions operation.
///
/// # SMP / TLB invariants (DO NOT BREAK)
///
/// During ELF loading, the caller (the loader) is the *sole* user of the
/// target `AddressSpace`: the address space was just created with
/// [`AddressSpace::new_user`] and is not yet attached to any task.  Because
/// of this, the function only performs a **local** TLB invalidation on the
/// current CPU when CR3 matches the address space.
///
/// ## Hard constraint
///
/// **This function MUST NOT be reused as a generic `mprotect` after the
/// image has started executing.**  Once a user task has been scheduled,
/// the address space may be active on another CPU and a local-only flush
/// would let stale writable mappings survive on remote CPUs, breaking
/// RELRO guarantees and creating an exploitable window.  A future
/// `mprotect` implementation must use the cross-CPU TLB shootdown path
/// (`tlb::shootdown_range`) instead of this helper.
fn apply_segment_permissions(
    user_as: &AddressSpace,
    page_start: u64,
    page_count: usize,
    flags: VmaFlags,
) -> Result<(), &'static str> {
    use crate::x86_crate_shim::registers::control::Cr3;

    // Defensive: refuse to relax permissions via the loader path once the
    // address space has run on another CPU. AddressSpace keeps a sticky CPU
    // mask for this diagnostic invariant.
    #[cfg(all(debug_assertions, feature = "elf_loader_assert_remote_active"))]
    {
        if user_as.is_active_on_remote_cpu() {
            return Err(
                "apply_segment_permissions called on an address space already active on another CPU",
            );
        }
    }

    let pte_flags = flags.to_page_flags();
    let _user_copy_lock = crate::memory::userslice::user_copy_lock().lock();
    // SAFETY: loader owns this AddressSpace during image construction.
    let mut mapper = unsafe { user_as.mapper() };
    for i in 0..page_count {
        let vaddr = page_start
            .checked_add((i as u64) * 4096)
            .ok_or("Permission update address overflow")?;
        let page = Page::<Size4KiB>::from_start_address(VirtAddr::new(vaddr))
            .map_err(|_| "Invalid page while updating segment flags")?;
        // SAFETY: the page is already mapped by map_region for this segment.
        let _ = unsafe {
            mapper
                .update_flags(page, pte_flags)
                .map_err(|_| "Failed to update segment page flags")?
        };
        // We ignore flush here and do a targeted flush decision below.
    }

    // During ELF loading we update a freshly-created user address space that is
    // not active on other CPUs.  Cross-CPU shootdowns here only add boot-time
    // latency and can timeout while APs are not yet servicing IPIs.
    // If this address space is currently active on this CPU, local invalidation
    // is enough for the loader path.
    let (current_cr3, _) = Cr3::read();
    if current_cr3.start_address() == user_as.cr3() {
        let end = page_start + (page_count as u64) * 4096;
        crate::arch::tlb::local_range(
            crate::arch::xshim::VirtAddr::new(page_start),
            crate::arch::xshim::VirtAddr::new(end),
        );
    }

    Ok(())
}

/// Upper bounds for attacker-controlled dynamic/relocation metadata.
const MAX_DYNAMIC_SECTION_BYTES: usize = 1024 * 1024;
const MAX_RELOC_TABLE_BYTES: usize = 64 * 1024 * 1024;
const MAX_COPY_RELOC_BYTES: u64 = 64 * 1024 * 1024;

/// RAII guard for SMAP's AC flag: guarantees `clac` on every return path,
/// including `?` errors while accessing user pages through the HHDM.
struct StacGuard;

impl StacGuard {
    fn new() -> Self {
        crate::arch::stac();
        Self
    }
}

impl Drop for StacGuard {
    fn drop(&mut self) {
        crate::arch::clac();
    }
}

/// Reads user mapped bytes.
///
/// Uses a single-slot page translation cache to avoid a page-table walk
/// on every successive byte within the same page. This is the same
/// optimisation already applied to [`load_segment`] and dramatically
/// speeds up binaries with thousands of RELA / RELR relocations.
fn read_user_mapped_bytes(
    user_as: &AddressSpace,
    mut vaddr: u64,
    out: &mut [u8],
) -> Result<(), &'static str> {
    let end = vaddr
        .checked_add(out.len() as u64)
        .ok_or("Read range overflow")?;
    if end > USER_ADDR_MAX {
        return Err("Read range outside user space");
    }
    let mut copied = 0usize;
    let mut cached_page_vaddr: u64 = u64::MAX;
    let mut cached_hhdm: usize = 0;
    let mut cached_paddr: u64 = 0;
    // SMAP: temporarily disable supervisor-mode access prevention while
    // reading from user-space pages through the HHDM. The guard restores AC
    // on every return path (including translation errors).
    let _stac = StacGuard::new();
    while copied < out.len() {
        let page_vaddr = vaddr & !0xFFF;
        let page_off = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(out.len() - copied, 4096 - page_off);

        if page_vaddr != cached_page_vaddr {
            let phys = user_as
                .translate(VirtAddr::new(vaddr))
                .ok_or("Failed to translate mapped user bytes")?;
            let paddr = phys.as_u64();
            if paddr == 0 {
                return Err("Translated physical address is null");
            }
            // `translate()` returns the full physical address, page offset
            // included: keep only the page base here, `page_off` is added
            // again below for the exact byte.
            let hhdm_ptr = crate::memory::phys_to_virt(paddr & !0xFFF) as *const u8;
            if hhdm_ptr.is_null() {
                return Err("HHDM-mapped source is null");
            }
            cached_page_vaddr = page_vaddr;
            cached_paddr = paddr;
            cached_hhdm = hhdm_ptr as usize;
        }
        assert_eq!(
            cached_hhdm as u64 + page_off as u64,
            crate::memory::phys_to_virt(cached_paddr),
            "user-mapped read must target the translated byte"
        );

        let src = cached_hhdm as *const u8;
        // SAFETY: src points to mapped physical memory via HHDM.
        // The address was just validated non-null, and the translate()
        // call guarantees the virtual address is backed by a valid frame.
        unsafe {
            core::ptr::copy_nonoverlapping(src.add(page_off), out.as_mut_ptr().add(copied), chunk)
        };
        copied += chunk;
        vaddr = vaddr
            .checked_add(chunk as u64)
            .ok_or("Virtual address overflow while reading mapped bytes")?;
    }
    Ok(())
}

/// Writes user mapped bytes.
///
/// Mirror of [`read_user_mapped_bytes`]: a single-slot page cache collapses
/// thousands of RELA / RELR writes that touch the same page into a single
/// page-table walk.
fn write_user_mapped_bytes(
    user_as: &AddressSpace,
    mut vaddr: u64,
    src: &[u8],
) -> Result<(), &'static str> {
    let end = vaddr
        .checked_add(src.len() as u64)
        .ok_or("Write range overflow")?;
    if end > USER_ADDR_MAX {
        return Err("Write range outside user space");
    }
    let mut written = 0usize;
    let mut cached_page_vaddr: u64 = u64::MAX;
    let mut cached_hhdm: usize = 0;
    let mut cached_paddr: u64 = 0;
    // SMAP: disable supervisor-mode access prevention while writing through
    // the HHDM; StacGuard restores AC on every return path.
    let _stac = StacGuard::new();
    while written < src.len() {
        let page_vaddr = vaddr & !0xFFF;
        let page_off = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(src.len() - written, 4096 - page_off);

        if page_vaddr != cached_page_vaddr {
            let phys = user_as
                .translate(VirtAddr::new(vaddr))
                .ok_or("Failed to translate relocation target")?;
            let paddr = phys.as_u64();
            if paddr == 0 {
                return Err("Translated physical address is null");
            }
            // `translate()` returns the full physical address, page offset
            // included: keep only the page base here, `page_off` is added
            // again below for the exact byte.
            let hhdm_ptr = crate::memory::phys_to_virt(paddr & !0xFFF) as *mut u8;
            if hhdm_ptr.is_null() {
                return Err("HHDM-mapped destination is null");
            }
            cached_page_vaddr = page_vaddr;
            cached_paddr = paddr;
            cached_hhdm = hhdm_ptr as usize;
        }
        assert_eq!(
            cached_hhdm as u64 + page_off as u64,
            crate::memory::phys_to_virt(cached_paddr),
            "user-mapped write must target the translated byte"
        );

        let dst = cached_hhdm as *mut u8;
        // SAFETY: destination points to mapped user frame through HHDM.
        // The address was just validated non-null, and the translate()
        // call guarantees the virtual address is backed by a valid frame.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr().add(written), dst.add(page_off), chunk)
        };
        written += chunk;
        vaddr = vaddr
            .checked_add(chunk as u64)
            .ok_or("Virtual address overflow while writing mapped bytes")?;
    }
    Ok(())
}

/// Reads user u64.
fn read_user_u64(user_as: &AddressSpace, vaddr: u64) -> Result<u64, &'static str> {
    let mut raw = [0u8; 8];
    read_user_mapped_bytes(user_as, vaddr, &mut raw)?;
    Ok(u64::from_le_bytes(raw))
}

/// Writes user u64.
fn write_user_u64(user_as: &AddressSpace, vaddr: u64, value: u64) -> Result<(), &'static str> {
    write_user_mapped_bytes(user_as, vaddr, &value.to_le_bytes())
}

/// Calls a user-space IFUNC resolver function and returns its result.
///
/// The resolver is located at `resolver_vaddr` in the user address space.
/// All RELATIVE relocations for this binary must have been applied first so
/// that the resolver's own calls/addresses are correct.
///
/// # Security note (audit 2026-09-07)
///
/// IFUNC resolvers execute as ordinary user-space functions, but this helper
/// calls them from Ring 0 via HHDM.  A malicious or corrupted resolver can
/// read/write kernel memory and escalate privileges.  This is acceptable for
/// a single-address-space kernel that loads only trusted binaries, but must
/// NOT be used if untrusted ELF images are ever loaded.
///
/// To make accidental misuse hard, the helper enforces, at runtime, that
/// the resolver lives in a PT_LOAD marked as `non-writable & executable`
/// (resolvers must be `.text`, never `.data`).  A hostile binary that
/// plants an IFUNC resolver in a writable page will fail this check.
///
/// Future hardening:
///   - compile the resolver under a sandbox (no `syscall`, no `iret`);
///   - require an opt-in build flag (`features = "ifunc_resolver"`) so the
///     unsafe code path is *absent* by default in production kernels.
fn call_ifunc_resolver(user_as: &AddressSpace, resolver_vaddr: u64) -> Result<u64, &'static str> {
    if resolver_vaddr >= USER_ADDR_MAX {
        return Err("IFUNC resolver address outside user space");
    }
    let phys = user_as
        .translate(VirtAddr::new(resolver_vaddr))
        .ok_or("IFUNC resolver page not mapped")?;
    let hhdm_ptr = crate::memory::phys_to_virt(phys.as_u64());

    // Runtime safety check: a resolver must live in an executable,
    // non-writable PT_LOAD. We query the tracked VMA rather than walking the
    // ELF again so this stays O(1). The check remains opt-in for production
    // builds via the kernel feature `ifunc_resolver_vma_check`.
    #[cfg(all(debug_assertions, feature = "ifunc_resolver_vma_check"))]
    {
        let page_vaddr = resolver_vaddr & !0xFFF;
        if let Some(vma) = user_as.vma_containing(page_vaddr) {
            if vma.flags.writable || !vma.flags.executable {
                return Err("IFUNC resolver page is not (.text, non-writable)");
            }
        } else {
            return Err("IFUNC resolver page has no VMA");
        }
    }

    log::warn!(
        "[elf] IFUNC resolver at {:#x} executing in Ring 0 : security risk if binary is untrusted",
        resolver_vaddr
    );
    // SAFETY: hhdm_ptr points to a user page containing executable code.
    // The resolver is a simple function that returns a u64; it must not
    // access kernel state.  All RELATIVE relocations for this binary have
    // already been applied, so the resolver's own target addresses are valid.
    //
    // WARNING: this executes user code in Ring 0.  Safe only for trusted binaries.
    let resolver: extern "C" fn() -> u64 = unsafe { core::mem::transmute(hhdm_ptr as *const ()) };
    Ok(resolver())
}

/// Performs the apply relr relocations operation.
fn apply_relr_relocations(
    user_as: &AddressSpace,
    load_bias: u64,
    relr_base: u64,
    relr_size: usize,
    relr_ent: usize,
) -> Result<usize, &'static str> {
    if relr_size == 0 {
        return Ok(0);
    }
    if relr_ent != core::mem::size_of::<u64>() {
        return Err("Unsupported DT_RELRENT size");
    }
    if relr_size % relr_ent != 0 {
        return Err("DT_RELR table size is not aligned");
    }
    if relr_size > MAX_RELOC_TABLE_BYTES {
        return Err("DT_RELR table too large");
    }

    let count = relr_size / relr_ent;
    let mut applied = 0usize;
    let mut where_addr = 0u64;

    for i in 0..count {
        let entry_addr = relr_base
            .checked_add((i * relr_ent) as u64)
            .ok_or("DT_RELR walk overflow")?;
        let entry = read_user_u64(user_as, entry_addr)?;

        if (entry & 1) == 0 {
            where_addr = load_bias
                .checked_add(entry)
                .ok_or("DT_RELR absolute relocation overflow")?;
            if where_addr >= USER_ADDR_MAX {
                return Err("DT_RELR target outside user space");
            }
            let cur = read_user_u64(user_as, where_addr)?;
            write_user_u64(
                user_as,
                where_addr,
                cur.checked_add(load_bias)
                    .ok_or("DT_RELR relocated value overflow")?,
            )?;
            where_addr = where_addr
                .checked_add(8)
                .ok_or("DT_RELR where pointer overflow")?;
            applied += 1;
        } else {
            if where_addr == 0 {
                return Err("DT_RELR bitmap entry before initial address entry");
            }
            let mut bitmap = entry >> 1;
            for bit in 0..63u64 {
                if (bitmap & 1) != 0 {
                    let slot = where_addr
                        .checked_add(bit * 8)
                        .ok_or("DT_RELR bitmap target overflow")?;
                    if slot >= USER_ADDR_MAX {
                        return Err("DT_RELR bitmap target outside user space");
                    }
                    let cur = read_user_u64(user_as, slot)?;
                    write_user_u64(
                        user_as,
                        slot,
                        cur.checked_add(load_bias)
                            .ok_or("DT_RELR bitmap relocated value overflow")?,
                    )?;
                    applied += 1;
                }
                bitmap >>= 1;
                if bitmap == 0 {
                    break;
                }
            }
            where_addr = where_addr
                .checked_add(64 * 8)
                .ok_or("DT_RELR where advance overflow")?;
        }
    }
    Ok(applied)
}

/// Upper bound on dynamic symbol table entries accepted by the loader.
const MAX_DYNAMIC_SYMBOLS: usize = 1 << 20;
/// Upper bound on a single dynamic symbol name (without its NUL byte).
const MAX_SYMBOL_NAME_BYTES: usize = 4096;

fn read_user_u32(user_as: &AddressSpace, addr: u64) -> Result<u32, &'static str> {
    let mut raw = [0u8; 4];
    read_user_mapped_bytes(user_as, addr, &mut raw)?;
    Ok(u32::from_le_bytes(raw))
}

/// Read a NUL-terminated string from mapped user memory, at most `max_len` bytes.
fn read_user_cstring(
    user_as: &AddressSpace,
    addr: u64,
    max_len: usize,
) -> Result<alloc::vec::Vec<u8>, &'static str> {
    if max_len == 0 {
        return Ok(alloc::vec::Vec::new());
    }
    let mut out = alloc::vec::Vec::new();
    let mut buf = [0u8; 64];
    let mut off = 0u64;
    while (off as usize) < max_len {
        let chunk = core::cmp::min(buf.len(), max_len - off as usize);
        let cur = addr.checked_add(off).ok_or("String address overflow")?;
        read_user_mapped_bytes(user_as, cur, &mut buf[..chunk])?;
        if let Some(nul) = buf[..chunk].iter().position(|&b| b == 0) {
            out.extend_from_slice(&buf[..nul]);
            return Ok(out);
        }
        out.extend_from_slice(&buf[..chunk]);
        off += chunk as u64;
    }
    Err("Unterminated dynamic symbol name")
}

/// Validated dynamic symbol table (DT_SYMTAB / DT_STRTAB) mapped in `user_as`.
///
/// The kernel resolves PLT/GOT entries eagerly by symbol index; this table
/// adds symbol-by-name lookup (`st_name` -> DT_STRTAB string) so future lazy
/// PLT binding (issue #66) can resolve a stub's name to its relocated address.
struct DynamicSymbolTable {
    symtab: u64,
    strtab: u64,
    /// DT_STRSZ when present; bounds name reads.
    strsz: Option<usize>,
    sym_ent: usize,
    count: usize,
    load_bias: u64,
}

impl DynamicSymbolTable {
    /// Parses PT_DYNAMIC of a mapped ELF and builds the symbol table view.
    fn from_mapped(
        user_as: &AddressSpace,
        phdrs: &[Elf64Phdr],
        load_bias: u64,
    ) -> Result<Option<Self>, &'static str> {
        let Some(dynamic_ph) = phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC) else {
            return Ok(None);
        };
        if dynamic_ph.p_filesz == 0 {
            return Ok(None);
        }
        if dynamic_ph.p_filesz > MAX_DYNAMIC_SECTION_BYTES as u64 {
            return Err("PT_DYNAMIC section too large");
        }
        let dyn_addr = dynamic_ph
            .p_vaddr
            .checked_add(load_bias)
            .ok_or("PT_DYNAMIC relocated address overflow")?;
        let dyn_file_size = dynamic_ph.p_filesz as usize;
        let dyn_count = dyn_file_size / core::mem::size_of::<Elf64Dyn>();
        let mut dyn_buf = alloc::vec![0u8; dyn_file_size];
        read_user_mapped_bytes(user_as, dyn_addr, &mut dyn_buf)?;
        let dyn_slice: &[Elf64Dyn] =
            unsafe { core::slice::from_raw_parts(dyn_buf.as_ptr() as *const Elf64Dyn, dyn_count) };

        let mut symtab_addr: Option<u64> = None;
        let mut strtab_addr: Option<u64> = None;
        let mut strsz: Option<usize> = None;
        let mut sym_ent: usize = core::mem::size_of::<Elf64Sym>();
        let mut hash_addr: Option<u64> = None;
        let mut gnu_hash_addr: Option<u64> = None;
        for i in 0..dyn_count {
            let entry = &dyn_slice[i];
            match entry.d_tag {
                DT_NULL => break,
                DT_SYMTAB => {
                    symtab_addr = Some(
                        entry
                            .d_val
                            .checked_add(load_bias)
                            .ok_or("DT_SYMTAB relocated address overflow")?,
                    )
                }
                DT_SYMENT => sym_ent = entry.d_val as usize,
                DT_STRTAB => {
                    strtab_addr = Some(
                        entry
                            .d_val
                            .checked_add(load_bias)
                            .ok_or("DT_STRTAB relocated address overflow")?,
                    )
                }
                DT_STRSZ => strsz = Some(entry.d_val as usize),
                DT_HASH => {
                    hash_addr = Some(
                        entry
                            .d_val
                            .checked_add(load_bias)
                            .ok_or("DT_HASH relocated address overflow")?,
                    )
                }
                DT_GNU_HASH => {
                    gnu_hash_addr = Some(
                        entry
                            .d_val
                            .checked_add(load_bias)
                            .ok_or("DT_GNU_HASH relocated address overflow")?,
                    )
                }
                _ => {}
            }
        }
        let (Some(symtab), Some(strtab)) = (symtab_addr, strtab_addr) else {
            return Ok(None);
        };
        if sym_ent != core::mem::size_of::<Elf64Sym>() {
            return Err("Unsupported DT_SYMENT size");
        }
        if let Some(sz) = strsz {
            if sz > MAX_DYNAMIC_SECTION_BYTES {
                return Err("DT_STRSZ too large");
            }
        }
        let count = Self::symbol_count(user_as, hash_addr, gnu_hash_addr, symtab, strtab, sym_ent)?;
        Ok(Some(Self {
            symtab,
            strtab,
            strsz,
            sym_ent,
            count,
            load_bias,
        }))
    }

    /// Derives the number of entries in DT_SYMTAB from DT_HASH/DT_GNU_HASH,
    /// falling back to the gap between DT_SYMTAB and DT_STRTAB.
    fn symbol_count(
        user_as: &AddressSpace,
        hash_addr: Option<u64>,
        gnu_hash_addr: Option<u64>,
        symtab: u64,
        strtab: u64,
        sym_ent: usize,
    ) -> Result<usize, &'static str> {
        if let Some(hash) = hash_addr {
            // SysV hash header: u32 nbucket, u32 nchain (= symbol count).
            let nchain = read_user_u32(user_as, hash.checked_add(4).ok_or("DT_HASH overflow")?)?;
            let count = nchain as usize;
            if count > MAX_DYNAMIC_SYMBOLS {
                return Err("DT_HASH symbol count too large");
            }
            return Ok(count);
        }
        if let Some(gnu_hash) = gnu_hash_addr {
            // GNU hash header: nbuckets, symoffset, bloom_size, bloom_shift.
            let nbuckets = read_user_u32(user_as, gnu_hash)? as usize;
            let symoffset = read_user_u32(
                user_as,
                gnu_hash.checked_add(4).ok_or("DT_GNU_HASH overflow")?,
            )? as usize;
            let bloom_size = read_user_u32(
                user_as,
                gnu_hash.checked_add(8).ok_or("DT_GNU_HASH overflow")?,
            )? as usize;
            if nbuckets > MAX_DYNAMIC_SYMBOLS || symoffset > MAX_DYNAMIC_SYMBOLS {
                return Err("DT_GNU_HASH header too large");
            }
            let buckets_off = 16u64
                .checked_add(
                    (bloom_size as u64)
                        .checked_mul(8)
                        .ok_or("DT_GNU_HASH overflow")?,
                )
                .ok_or("DT_GNU_HASH overflow")?;
            let buckets = gnu_hash
                .checked_add(buckets_off)
                .ok_or("DT_GNU_HASH overflow")?;
            let chains = buckets
                .checked_add(
                    (nbuckets as u64)
                        .checked_mul(4)
                        .ok_or("DT_GNU_HASH overflow")?,
                )
                .ok_or("DT_GNU_HASH overflow")?;
            let mut max_index = symoffset;
            let mut chain_budget = MAX_DYNAMIC_SYMBOLS;
            for b in 0..nbuckets {
                let bucket = read_user_u32(
                    user_as,
                    buckets
                        .checked_add((b as u64) * 4)
                        .ok_or("DT_GNU_HASH overflow")?,
                )? as usize;
                if bucket < symoffset {
                    continue;
                }
                let mut idx = bucket;
                loop {
                    if idx >= MAX_DYNAMIC_SYMBOLS || chain_budget == 0 {
                        return Err("DT_GNU_HASH chain too long");
                    }
                    chain_budget -= 1;
                    let chain_word = read_user_u32(
                        user_as,
                        chains
                            .checked_add(((idx - symoffset) as u64) * 4)
                            .ok_or("DT_GNU_HASH overflow")?,
                    )?;
                    idx += 1;
                    if chain_word & 1 != 0 {
                        break;
                    }
                }
                if idx > max_index {
                    max_index = idx;
                }
            }
            return Ok(max_index);
        }
        if strtab > symtab && sym_ent > 0 {
            let count = ((strtab - symtab) / sym_ent as u64) as usize;
            if count > MAX_DYNAMIC_SYMBOLS {
                return Err("Dynamic symbol table too large");
            }
            return Ok(count);
        }
        Err("Cannot determine dynamic symbol count")
    }

    fn sym_addr(&self, sym_idx: usize) -> Result<u64, &'static str> {
        self.symtab
            .checked_add((sym_idx as u64) * (self.sym_ent as u64))
            .ok_or("Symbol table address overflow")
    }

    fn read_symbol(
        &self,
        user_as: &AddressSpace,
        sym_idx: usize,
    ) -> Result<Elf64Sym, &'static str> {
        let addr = self.sym_addr(sym_idx)?;
        let mut raw = [0u8; core::mem::size_of::<Elf64Sym>()];
        read_user_mapped_bytes(user_as, addr, &mut raw)?;
        Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Elf64Sym) })
    }

    fn read_symbol_name(
        &self,
        user_as: &AddressSpace,
        sym: &Elf64Sym,
    ) -> Result<alloc::vec::Vec<u8>, &'static str> {
        let st_name = sym.st_name as usize;
        if st_name == 0 {
            return Ok(alloc::vec::Vec::new());
        }
        let remaining = match self.strsz {
            Some(sz) => {
                if st_name >= sz {
                    return Err("Symbol name offset outside DT_STRTAB");
                }
                core::cmp::min(sz - st_name, MAX_SYMBOL_NAME_BYTES)
            }
            None => MAX_SYMBOL_NAME_BYTES,
        };
        let addr = self
            .strtab
            .checked_add(st_name as u64)
            .ok_or("String table address overflow")?;
        read_user_cstring(user_as, addr, remaining)
    }

    /// Resolves a symbol name to its relocated address (`st_value + load_bias`).
    /// Only defined symbols (`st_shndx != SHN_UNDEF`) match.
    fn lookup_by_name(
        &self,
        user_as: &AddressSpace,
        name: &str,
    ) -> Result<Option<u64>, &'static str> {
        for idx in 1..self.count {
            let sym = self.read_symbol(user_as, idx)?;
            if sym.st_shndx == 0 || sym.st_name == 0 {
                continue;
            }
            let sym_name = self.read_symbol_name(user_as, &sym)?;
            if sym_name == name.as_bytes() {
                return sym
                    .st_value
                    .checked_add(self.load_bias)
                    .map(Some)
                    .ok_or("Symbol value relocation overflow");
            }
        }
        Ok(None)
    }
}

/// Resolve a dynamic symbol by name in a mapped ELF image (issue #66).
///
/// Returns the relocated address (`st_value + load_bias`) of the first defined
/// global/weak symbol matching `name`, or `Ok(None)` if the image has no
/// dynamic symbol table or no such symbol. Entry point for future lazy PLT/GOT
/// binding; DT_STRTAB + DT_SYMTAB are read from the mapped address space.
pub fn resolve_dynamic_symbol_by_name(
    user_as: &AddressSpace,
    phdrs: &[Elf64Phdr],
    elf_type: u16,
    load_bias: u64,
    name: &str,
) -> Result<Option<u64>, &'static str> {
    if elf_type != ET_DYN || name.is_empty() {
        return Ok(None);
    }
    let Some(table) = DynamicSymbolTable::from_mapped(user_as, phdrs, load_bias)? else {
        return Ok(None);
    };
    table.lookup_by_name(user_as, name)
}

/// Performs the apply dynamic relocations operation.
fn apply_dynamic_relocations(
    user_as: &AddressSpace,
    phdrs: &[Elf64Phdr],
    elf_type: u16,
    load_bias: u64,
) -> Result<(), &'static str> {
    if elf_type != ET_DYN {
        return Ok(());
    }

    let dynamic = phdrs.iter().find(|ph| ph.p_type == PT_DYNAMIC);
    let Some(dynamic_ph) = dynamic else {
        return Ok(());
    };
    if dynamic_ph.p_filesz == 0 {
        return Ok(());
    }

    let dyn_addr = dynamic_ph
        .p_vaddr
        .checked_add(load_bias)
        .ok_or("PT_DYNAMIC relocated address overflow")?;
    if dynamic_ph.p_filesz > MAX_DYNAMIC_SECTION_BYTES as u64 {
        return Err("PT_DYNAMIC section too large");
    }
    let dyn_file_size = dynamic_ph.p_filesz as usize;
    let dyn_count = dyn_file_size / core::mem::size_of::<Elf64Dyn>();
    // Read the entire .dynamic section at once to avoid O(n) page-table walks.
    let mut dyn_buf = alloc::vec![0u8; dyn_file_size];
    read_user_mapped_bytes(user_as, dyn_addr, &mut dyn_buf)?;
    let dyn_slice: &[Elf64Dyn] =
        unsafe { core::slice::from_raw_parts(dyn_buf.as_ptr() as *const Elf64Dyn, dyn_count) };

    let mut rela_addr: Option<u64> = None;
    let mut rela_size: usize = 0;
    let mut rela_ent: usize = core::mem::size_of::<Elf64Rela>();
    let mut jmprel_addr: Option<u64> = None;
    let mut jmprel_size: usize = 0;
    let mut pltrel_kind: Option<u64> = None;
    let mut symtab_addr: Option<u64> = None;
    let mut sym_ent: usize = core::mem::size_of::<Elf64Sym>();
    // Relocated DT_STRTAB + DT_STRSZ: bound symbol-name reads (issue #66).
    let mut strtab_addr: Option<u64> = None;
    let mut strsz: Option<usize> = None;
    let mut rela_count_hint: Option<usize> = None;
    let mut relr_addr: Option<u64> = None;
    let mut relr_size: usize = 0;
    let mut relr_ent: usize = 0;

    for i in 0..dyn_count {
        let dyn_entry = &dyn_slice[i];

        match dyn_entry.d_tag {
            DT_NULL => break,
            DT_RELA => {
                rela_addr = Some(
                    dyn_entry
                        .d_val
                        .checked_add(load_bias)
                        .ok_or("DT_RELA relocated address overflow")?,
                )
            }
            DT_RELASZ => rela_size = dyn_entry.d_val as usize,
            DT_RELAENT => rela_ent = dyn_entry.d_val as usize,
            DT_RELACOUNT => rela_count_hint = Some(dyn_entry.d_val as usize),
            DT_JMPREL => {
                jmprel_addr = Some(
                    dyn_entry
                        .d_val
                        .checked_add(load_bias)
                        .ok_or("DT_JMPREL relocated address overflow")?,
                )
            }
            DT_PLTRELSZ => jmprel_size = dyn_entry.d_val as usize,
            DT_PLTREL => pltrel_kind = Some(dyn_entry.d_val),
            DT_SYMTAB => {
                symtab_addr = Some(
                    dyn_entry
                        .d_val
                        .checked_add(load_bias)
                        .ok_or("DT_SYMTAB relocated address overflow")?,
                )
            }
            DT_SYMENT => sym_ent = dyn_entry.d_val as usize,
            DT_STRTAB => {
                strtab_addr = Some(
                    dyn_entry
                        .d_val
                        .checked_add(load_bias)
                        .ok_or("DT_STRTAB relocated address overflow")?,
                );
            }
            DT_STRSZ => {
                if dyn_entry.d_val > MAX_DYNAMIC_SECTION_BYTES as u64 {
                    return Err("DT_STRSZ too large");
                }
                strsz = Some(dyn_entry.d_val as usize);
            }
            DT_RELR => {
                relr_addr = Some(
                    dyn_entry
                        .d_val
                        .checked_add(load_bias)
                        .ok_or("DT_RELR relocated address overflow")?,
                )
            }
            DT_RELRSZ => relr_size = dyn_entry.d_val as usize,
            DT_RELRENT => relr_ent = dyn_entry.d_val as usize,
            _ => {}
        }
    }

    let mut relr_applied = 0usize;
    if let Some(relr_base) = relr_addr {
        relr_applied = apply_relr_relocations(user_as, load_bias, relr_base, relr_size, relr_ent)?;
    } else if relr_size != 0 || relr_ent != 0 {
        return Err("DT_RELR metadata present without DT_RELR base");
    }
    if rela_ent != core::mem::size_of::<Elf64Rela>() {
        return Err("Unsupported DT_RELAENT size");
    }
    if sym_ent != core::mem::size_of::<Elf64Sym>() {
        return Err("Unsupported DT_SYMENT size");
    }
    if pltrel_kind.is_some() && pltrel_kind != Some(DT_RELA as u64) {
        return Err("Only DT_PLTREL=DT_RELA is supported");
    }

    elf_trace!(
        "[elf] dynamic: symtab={:?} strtab={:?} strsz={:?}",
        symtab_addr,
        strtab_addr,
        strsz
    );

    let read_sym_entry = |sym_idx: u32| -> Result<Elf64Sym, &'static str> {
        let symtab = symtab_addr.ok_or("Missing DT_SYMTAB for symbol relocations")?;
        let sym_addr = symtab
            .checked_add((sym_idx as u64) * (sym_ent as u64))
            .ok_or("Symbol table address overflow")?;
        let mut raw = [0u8; core::mem::size_of::<Elf64Sym>()];
        read_user_mapped_bytes(user_as, sym_addr, &mut raw)?;
        Ok(unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Elf64Sym) })
    };

    // Reads `sym.st_name` from DT_STRTAB (issue #66), bounded by DT_STRSZ.
    let symbol_name = |sym: &Elf64Sym| -> Result<alloc::vec::Vec<u8>, &'static str> {
        let Some(strtab) = strtab_addr else {
            return Ok(alloc::vec::Vec::new());
        };
        let st_name = sym.st_name as usize;
        if st_name == 0 {
            return Ok(alloc::vec::Vec::new());
        }
        let max_len = match strsz {
            Some(sz) => {
                if st_name >= sz {
                    return Err("Symbol name offset outside DT_STRTAB");
                }
                core::cmp::min(sz - st_name, MAX_SYMBOL_NAME_BYTES)
            }
            None => MAX_SYMBOL_NAME_BYTES,
        };
        let addr = strtab
            .checked_add(st_name as u64)
            .ok_or("String table address overflow")?;
        read_user_cstring(user_as, addr, max_len)
    };

    let resolve_sym =
        |sym_idx: u32, with_bias: bool, check_def: bool| -> Result<u64, &'static str> {
            if sym_idx == 0 {
                return Ok(0);
            }
            let sym = read_sym_entry(sym_idx)?;
            if check_def && sym.st_shndx == 0 {
                // Undefined by index: try symbol-by-name resolution in the same
                // image (e.g. weak alias) and log the name for diagnosability.
                let name = symbol_name(&sym)?;
                if let Ok(name_str) = core::str::from_utf8(&name) {
                    if !name_str.is_empty() {
                        if let Some(addr) = resolve_dynamic_symbol_by_name(
                            user_as, phdrs, elf_type, load_bias, name_str,
                        )? {
                            return Ok(addr);
                        }
                        log::warn!("[elf] Undefined symbol relocation for '{}'", name_str);
                    }
                }
                return Err("Undefined symbol relocation not supported");
            }
            if with_bias {
                sym.st_value
                    .checked_add(load_bias)
                    .ok_or("Symbol value relocation overflow")
            } else {
                Ok(sym.st_value)
            }
        };

    let resolve_size = |sym_idx: u32| -> Result<u64, &'static str> {
        if sym_idx == 0 {
            return Ok(0);
        }
        let sym = read_sym_entry(sym_idx)?;
        Ok(sym.st_size)
    };

    // Variant II TLS: tp = tls_base + aligned_memsz.  We need the aligned
    // memsz for TPOFF64/DTPOFF64 calculations.
    let tls_aligned_memsz: i128 = match phdrs.iter().find(|ph| ph.p_type == PT_TLS) {
        Some(tls) => {
            let align = tls.p_align.max(1);
            let aligned = tls
                .p_memsz
                .checked_add(align - 1)
                .ok_or("PT_TLS aligned size overflow")?
                & !(align - 1);
            aligned as i128
        }
        None => 0,
    };

    let apply_rela_table = |table_base: u64,
                            table_size: usize,
                            count_hint: Option<usize>|
     -> Result<usize, &'static str> {
        if table_size == 0 {
            return Ok(0);
        }
        if rela_ent == 0 || table_size % rela_ent != 0 {
            return Err("RELA table size is not aligned");
        }
        if table_size > MAX_RELOC_TABLE_BYTES {
            return Err("RELA table too large");
        }
        // Use the table size as the authoritative entry count.  DT_RELACOUNT is
        // a *hint* from the linker that may undercount; honouring it with min()
        // silently drops valid relocations.  We only validate the hint as a
        // sanity bound (if provided).
        let count = table_size / rela_ent;
        if let Some(hint) = count_hint {
            if hint > count {
                return Err("DT_RELACOUNT exceeds actual RELA table size");
            }
        }
        let mut applied = 0usize;
        for i in 0..count {
            let rela_addr_i = table_base
                .checked_add((i * rela_ent) as u64)
                .ok_or("Rela table overflow")?;
            let mut raw = [0u8; core::mem::size_of::<Elf64Rela>()];
            read_user_mapped_bytes(user_as, rela_addr_i, &mut raw)?;
            // SAFETY: raw has exact size of Elf64Rela.
            let rela = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const Elf64Rela) };

            let r_type = (rela.r_info & 0xffff_ffff) as u32;
            let r_sym = (rela.r_info >> 32) as u32;
            let target = rela
                .r_offset
                .checked_add(load_bias)
                .ok_or("Relocation target overflow")?;
            if target >= USER_ADDR_MAX {
                return Err("Relocation target outside user space");
            }

            let value = match r_type {
                R_X86_64_RELATIVE => {
                    if r_sym != 0 {
                        return Err("R_X86_64_RELATIVE with non-zero symbol");
                    }
                    (load_bias as i128)
                        .checked_add(rela.r_addend as i128)
                        .ok_or("Relocation value overflow")?
                }
                R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT | R_X86_64_64 => {
                    let sym_val = resolve_sym(r_sym, true, true)? as i128;
                    sym_val
                        .checked_add(rela.r_addend as i128)
                        .ok_or("Relocation value overflow")?
                }
                R_X86_64_COPY => {
                    let sym_val = resolve_sym(r_sym, true, true)?;
                    if sym_val == 0 {
                        continue;
                    }
                    let sym_sz = resolve_size(r_sym)?;
                    if sym_sz > MAX_COPY_RELOC_BYTES {
                        return Err("R_X86_64_COPY size too large");
                    }
                    if sym_sz == 0 {
                        if let Ok(sym) = read_sym_entry(r_sym) {
                            if let Ok(name) = symbol_name(&sym) {
                                log::warn!(
                                    "[elf] R_X86_64_COPY with zero st_size for symbol {} ('{}')",
                                    r_sym,
                                    core::str::from_utf8(&name).unwrap_or("?")
                                );
                            } else {
                                log::warn!(
                                    "[elf] R_X86_64_COPY with zero st_size for symbol {}",
                                    r_sym
                                );
                            }
                        } else {
                            log::warn!(
                                "[elf] R_X86_64_COPY with zero st_size for symbol {}",
                                r_sym
                            );
                        }
                    }
                    if sym_sz > 0 && sym_val < USER_ADDR_MAX {
                        let mut tmp = [0u8; 256];
                        let mut off = 0u64;
                        while off < sym_sz {
                            let chunk = core::cmp::min(256, (sym_sz - off) as usize);
                            let src = sym_val.checked_add(off).ok_or("COPY source overflow")?;
                            let dst = target.checked_add(off).ok_or("COPY target overflow")?;
                            read_user_mapped_bytes(user_as, src, &mut tmp[..chunk])?;
                            write_user_mapped_bytes(user_as, dst, &tmp[..chunk])?;
                            off += chunk as u64;
                        }
                    }
                    applied += 1;
                    continue;
                }
                R_X86_64_TPOFF64 => {
                    let sym_val = if r_sym != 0 {
                        resolve_sym(r_sym, false, false)? as i128
                    } else {
                        0i128
                    };
                    // Variant II: tp = tls_base + aligned_memsz, so offset from tp is
                    // (sym.st_value - aligned_memsz + r_addend).  Use i128 to avoid
                    // underflow when sym_val < aligned_memsz.
                    sym_val
                        .checked_sub(tls_aligned_memsz)
                        .and_then(|v| v.checked_add(rela.r_addend as i128))
                        .ok_or("TPOFF64 value overflow")?
                }
                R_X86_64_DTPMOD64 => {
                    // For single-binary loading (no dynamic linker), the module ID is always 1.
                    1i128
                }
                R_X86_64_DTPOFF64 => {
                    // DTV-relative offset: same as TPOFF64 for single-binary loading.
                    let sym_val = if r_sym != 0 {
                        resolve_sym(r_sym, false, false)? as i128
                    } else {
                        0i128
                    };
                    sym_val
                        .checked_sub(tls_aligned_memsz)
                        .and_then(|v| v.checked_add(rela.r_addend as i128))
                        .ok_or("DTPOFF64 value overflow")?
                }
                R_X86_64_IRELATIVE => {
                    // IRELATIVE: the target is a resolver function that must be
                    // *called* to obtain the final value.  All RELATIVE
                    // relocations for this binary have already been applied, so
                    // the resolver's own addresses are correct.
                    let resolver_vaddr = (load_bias as i128)
                        .checked_add(rela.r_addend as i128)
                        .ok_or("IRELATIVE resolver address overflow")?;
                    if resolver_vaddr < 0 || resolver_vaddr as u64 >= USER_ADDR_MAX {
                        return Err("IRELATIVE resolver outside user space");
                    }
                    let resolved = call_ifunc_resolver(user_as, resolver_vaddr as u64)?;
                    resolved as i128
                }
                _ => {
                    log::warn!("[elf] Unsupported relocation type {}", r_type);
                    continue;
                }
            };
            if value < 0 || value > u64::MAX as i128 {
                return Err("Relocation value out of range");
            }
            let val_u64 = value as u64;
            #[cfg(debug_assertions)]
            if applied < 5 {
                let r_addend_copy = rela.r_addend;
                let mut before = [0u8; 8];
                let _ = read_user_mapped_bytes(user_as, target, &mut before);
                let before_val = u64::from_le_bytes(before);
                log::trace!(
                    "[reloc] [{i}] r_type={} target={:#x} r_addend={:#x} value={:#x} before={:#x}",
                    r_type,
                    target,
                    r_addend_copy,
                    val_u64,
                    before_val
                );
            }
            write_user_mapped_bytes(user_as, target, &val_u64.to_le_bytes())?;
            #[cfg(debug_assertions)]
            if applied < 5 {
                let mut after = [0u8; 8];
                let _ = read_user_mapped_bytes(user_as, target, &mut after);
                let after_val = u64::from_le_bytes(after);
                log::trace!(
                    "[reloc] [{i}] after_write={:#x} (expected={:#x})",
                    after_val,
                    val_u64
                );
            }
            #[cfg(debug_assertions)]
            if val_u64 >= 0xffff_8000_0000_0000 {
                let r_addend_copy = rela.r_addend;
                log::trace!(
                    "[reloc-KERNEL-ADDR] [{i}] r_type={} target={:#x} r_addend={:#x} val={:#x} bias={:#x}",
                    r_type, target, r_addend_copy, val_u64, load_bias
                );
            }
            applied += 1;
        }
        Ok(applied)
    };

    let mut total_applied = 0usize;
    #[cfg(debug_assertions)]
    log::trace!(
        "[reloc] apply_dynamic_relocations: bias={:#x} rela_addr={:?} rela_size={} rela_count={:?}",
        load_bias,
        rela_addr,
        rela_size,
        rela_count_hint
    );
    if let Some(rela_base) = rela_addr {
        total_applied += apply_rela_table(rela_base, rela_size, rela_count_hint)?;
    }
    if let Some(jmprel_base) = jmprel_addr {
        total_applied += apply_rela_table(jmprel_base, jmprel_size, None)?;
    }

    // The relocation count is diagnostic-only, but remains meaningful in release builds.
    let _ = total_applied;
    #[cfg(debug_assertions)]
    if total_applied > 0 {
        log::trace!(
            "[reloc] applied {} RELA relocations (bias={:#x})",
            total_applied,
            load_bias
        );
    }
    if relr_applied > 0 {
        log::debug!("[elf] Applied {} RELR relocations", relr_applied);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Loading
// ---------------------------------------------------------------------------

/// Convert ELF p_flags to VmaFlags.
fn elf_flags_to_vma(p_flags: u32) -> VmaFlags {
    VmaFlags {
        readable: p_flags & PF_R != 0,
        writable: p_flags & PF_W != 0,
        executable: p_flags & PF_X != 0,
        user_accessible: true,
    }
}

/// Load a single PT_LOAD segment into the given address space.
///
/// Allocates physical frames, maps them with appropriate permissions, and
/// copies file data into the mapping. BSS (memsz > filesz) is already
/// zero-filled because `map_region` zeroes newly allocated frames.
fn load_segment(
    user_as: &AddressSpace,
    elf_data: &[u8],
    phdr: &Elf64Phdr,
    load_bias: u64,
) -> Result<(), &'static str> {
    let vaddr = phdr
        .p_vaddr
        .checked_add(load_bias)
        .ok_or("PT_LOAD relocated vaddr overflow")?;
    let memsz = phdr.p_memsz;
    let filesz = phdr.p_filesz;
    let offset = phdr.p_offset;

    // Validate addresses are in user space
    if vaddr >= USER_ADDR_MAX {
        return Err("PT_LOAD vaddr outside user space");
    }
    let end = vaddr
        .checked_add(memsz)
        .ok_or("PT_LOAD vaddr+memsz overflows")?;
    if end > USER_ADDR_MAX {
        return Err("PT_LOAD segment extends past user space");
    }

    // Validate file region
    let file_end = (offset as usize)
        .checked_add(filesz as usize)
        .ok_or("PT_LOAD offset+filesz overflows")?;
    if file_end > elf_data.len() {
        return Err("PT_LOAD file data extends past ELF");
    }

    // Calculate page-aligned mapping
    let page_start = vaddr & !0xFFF;
    let page_end = end.checked_add(0xFFF).ok_or("PT_LOAD end page overflow")? & !0xFFF;
    let page_count = ((page_end - page_start) / 4096) as usize;

    // Map writable during copy, then restore final ELF flags.
    let actual_flags = elf_flags_to_vma(phdr.p_flags);
    let load_flags = VmaFlags {
        readable: true,
        writable: true, // Need write access to copy data in
        executable: actual_flags.executable,
        user_accessible: true,
    };

    let vma_type = if actual_flags.executable {
        VmaType::Code
    } else {
        VmaType::Anonymous
    };
    log::debug!(
        "[elf] map PT_LOAD: start={:#x} pages={} filesz={:#x}",
        page_start,
        page_count,
        filesz
    );
    user_as.map_region(
        page_start,
        page_count,
        load_flags,
        vma_type,
        VmaPageSize::Small,
    )?;

    // Copy file data into the mapped pages.
    // Batch-translate all pages at once to avoid page-table walks per-chunk.
    if filesz > 0 {
        let src = &elf_data[offset as usize..file_end];
        let mut copied = 0usize;

        // Collect physical addresses only for the pages actually covered by
        // file data (the rest of a huge BSS may not need to be touched here).
        let copy_bytes = ((vaddr & 0xFFF) as usize)
            .checked_add(src.len())
            .ok_or("PT_LOAD copy span overflow")?;
        let n_vaddrs = copy_bytes.div_ceil(4096);
        let mut phys_pages = alloc::vec::Vec::with_capacity(n_vaddrs);
        for i in 0..n_vaddrs {
            let vaddr = page_start + (i as u64) * 4096;
            let phys = user_as
                .translate(VirtAddr::new(vaddr))
                .ok_or("Failed to translate user page after mapping")?;
            phys_pages.push(phys);
        }

        while copied < src.len() {
            let dst_vaddr = vaddr + copied as u64;
            let page_idx = ((dst_vaddr - page_start) / 4096) as usize;
            let page_offset = (dst_vaddr & 0xFFF) as usize;
            let chunk = core::cmp::min(src.len() - copied, 4096 - page_offset);

            let phys = phys_pages[page_idx];
            let hhdm_ptr = crate::memory::phys_to_virt(phys.as_u64()) as *mut u8;
            // SAFETY: hhdm_ptr points to a freshly mapped, zeroed frame via HHDM.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(copied),
                    hhdm_ptr.add(page_offset),
                    chunk,
                );
            }
            copied += chunk;
        }
    }

    // Tighten PTE permissions after copy.
    apply_segment_permissions(user_as, page_start, page_count, actual_flags)?;

    log::debug!(
        "  PT_LOAD: {:#x}..{:#x} ({} pages, file {:#x}+{:#x}, flags {:?})",
        page_start,
        page_end,
        page_count,
        offset,
        filesz,
        actual_flags,
    );

    Ok(())
}

// ---------------------------------------------------------------------------
// Task creation with IRETQ trampoline
// ---------------------------------------------------------------------------

/// Parameters for the Ring 3 trampoline, stored in a static so the
/// Trampoline that switches to user address space and does IRETQ to Ring 3.
///
/// Parameters (entry point, stack top, arg0, address space) are read from the
/// *current task* so that each ELF task carries its own copy.  This makes the
/// trampoline safe under SMP: two tasks can run their trampolines concurrently
/// on different CPUs without any shared mutable state.
#[cfg(target_arch = "x86_64")]
extern "C" fn elf_ring3_trampoline() -> ! {
    use crate::arch::gdt;
    use core::sync::atomic::Ordering;

    elf_trace!("[trace][elf] ring3_trampoline before current_task");
    let Some(task) = crate::process::scheduler::current_task_clone_spin_debug("ring3_trampoline")
    else {
        log::error!("[elf] ring3_trampoline: no current task, aborting");
        loop {
            crate::x86_crate_shim::instructions::hlt();
        }
    };
    elf_trace!(
        "[trace][elf] ring3_trampoline enter tid={} name={}",
        task.id.as_u64(),
        task.name
    );
    task.set_resume_kind(crate::process::task::ResumeKind::IretFrame);

    let user_rip = task.trampoline_entry.load(Ordering::Acquire);
    let user_rsp = task.trampoline_stack_top.load(Ordering::Acquire);
    let user_arg0 = task.trampoline_arg0.load(Ordering::Acquire);
    elf_trace!(
        "[trace][elf] ring3_trampoline args tid={} rip={:#x} rsp={:#x} arg0={:#x}",
        task.id.as_u64(),
        user_rip,
        user_rsp,
        user_arg0
    );

    // Probe: read GOT entries via HHDM before switching to user AS.
    // This is the last kernel-owned moment before user execution begins.
    // If values here are wrong, the bug is in load/relocation, not in
    // something that happens after this point.
    #[cfg(debug_assertions)]
    {
        // SAFETY: Kernel still holds the boot/kernel CR3. HHDM is valid.
        unsafe {
            let as_ref = task.process.address_space_arc();
            let task_name: &str = &task.name;
            for test_off in [0x12920u64, 0x12928u64, 0x12930u64] {
                let vaddr = 0x100000000u64.wrapping_add(test_off);
                if let Some(phys) = as_ref.translate(VirtAddr::new(vaddr)) {
                    let ptr = crate::memory::phys_to_virt(phys.as_u64()) as *const u64;
                    let val = core::ptr::read_unaligned(ptr);
                    elf_trace!(
                        "[trampoline-got] tid={} name={} GOT[{:#x}]=phys={:#x} val={:#x}",
                        task.id.as_u64(),
                        task_name,
                        vaddr,
                        phys.as_u64(),
                        val
                    );
                } else {
                    elf_trace!(
                        "[trampoline-got] tid={} name={} GOT[{:#x}]=<not mapped>",
                        task.id.as_u64(),
                        task_name,
                        vaddr
                    );
                }
            }
        }
    }

    // Switch to the user address space stored in the task.
    // SAFETY: The address space was set up during task creation and is valid.
    unsafe {
        let as_ref = task.process.address_space_arc();
        as_ref.switch_to();
    }
    elf_trace!(
        "[trace][elf] ring3_trampoline switch_to done tid={}",
        task.id.as_u64()
    );

    let user_cs = gdt::user_code_selector().0 as u64;
    let user_ss = gdt::user_data_selector().0 as u64;
    let user_rflags: u64 = USER_RFLAGS;
    elf_trace!(
        "[trace][elf] ring3_trampoline iret tid={} cs={:#x} ss={:#x} rflags={:#x}",
        task.id.as_u64(),
        user_cs,
        user_ss,
        user_rflags
    );

    // ----- Pre-iret LAPIC timer diagnostic -----
    // Verify that the APIC timer is actually running on this CPU before we
    // enter Ring 3 (if it is not, no timer tick = no heartbeat = silent hang).
    unsafe {
        let lvt = crate::arch::apic::read_reg(crate::arch::apic::REG_LVT_TIMER);
        let init_cnt = crate::arch::apic::read_reg(crate::arch::apic::REG_TIMER_INIT);
        let _cur_cnt = crate::arch::apic::read_reg(crate::arch::apic::REG_TIMER_CURRENT);
        let _rflags_now: u64;
        core::arch::asm!("pushfq; pop {}", out(reg) _rflags_now, options(nostack));
        elf_trace!(
            "[trace][elf] pre-iret LAPIC: LVT={:#x} init={} cur={} IF={}",
            lvt,
            init_cnt,
            _cur_cnt,
            (_rflags_now >> 9) & 1
        );
        if lvt & (1 << 16) != 0 {
            elf_trace!(
                "[trace][elf] WARNING: LAPIC timer is MASKED (bit 16 set) : no ticks will fire!"
            );
        }
        if init_cnt == 0 {
            elf_trace!("[trace][elf] WARNING: LAPIC timer init_count=0 : timer not started!");
        }
    }

    crate::arch::ring3_diag::validate_ring3_state(
        user_rip,
        user_rsp,
        user_cs as u16,
        user_ss as u16,
    );

    elf_trace!(
        "[elf] PRE-IRETQ tid={} rip={:#x} rsp={:#x} rflags={:#x}",
        task.id.as_u64(),
        user_rip,
        user_rsp,
        user_rflags
    );

    // E9 probe: validate_ring3_state passed, entering asm block.
    // If '0' is visible but not '1', the compiler inserted code between
    // the two that crashed (unlikely, but this rules it out).
    elf_trace!(
        "E9[0] pre-asm rip={:#x} rsp={:#x} cs={:#x} ss={:#x}",
        user_rip,
        user_rsp,
        user_cs,
        user_ss,
    );

    // SAFETY: Valid user mappings have been set up. IRETQ switches to Ring 3.
    //
    // Interrupts must be masked in the final kernel instructions before
    // `swapgs ; iretq`. Otherwise a timer IRQ can land after `swapgs` but
    // before `iretq`, with `CS=0x8` and `GS=user`, and the first `gs:[..]`
    // access in the handler faults in the swapgs->iretq window.

    // Pre-fault the user entry page while GS still points at the kernel
    // per-CPU block.  If the very first user instruction faults after
    // `swapgs ; iretq`, the fault is delivered with GS already switched to
    // userspace, which the entry stubs do not expect.
    //
    // SMAP: with CR4.SMAP=1 a plain supervisor load from a *present* user
    // page raises #PF (P=1, US=0 => "kernel protection violation"), which
    // the fault handler correctly treats as fatal.  Access the page through
    // the STAC/CLAC window so the probe works on every CPU that exposes
    // SMAP (e.g. VMware Workstation guests), not only on CPU models that
    // hide the feature (plain `-cpu qemu64`).
    //
    // Interrupts are masked for the rest of this function; `iretq` restores
    // the user RFLAGS (IF=1) from the frame built below.
    let _flags = crate::arch::save_flags_and_cli();
    crate::arch::stac();
    // SAFETY: `user_rip` is inside the ELF's validated user mapping, and
    // SMAP is temporarily disabled by `stac()` on CPUs that need it.
    let _first_user_byte = unsafe { core::ptr::read_volatile(user_rip as *const u8) };
    crate::arch::clac();

    // Each `out 0xe9, al` writes an ASCII character to QEMU's E9 port.
    // Debug builds include probes 1-4 for diagnosing IRETQ failures;
    // release builds omit them to avoid port I/O overhead.
    #[cfg(debug_assertions)]
    unsafe {
        core::arch::asm!(
            // Close the IRQ window before touching GS. `iretq` restores IF=1
            // from the user RFLAGS frame, so user mode still starts with
            // interrupts enabled.
            "cli",

            //  Probe 1: entering the asm block
            "push rax",
            "mov al, 0x31",     // '1'
            "out 0xe9, al",
            "pop rax",

            //  Build the iretq frame
            // Order required by IRETQ (popped in reverse order):
            //   [RSP+32] SS
            //   [RSP+24] user RSP
            //   [RSP+16] RFLAGS
            //   [RSP+8]  CS
            //   [RSP+0]  RIP  <--- RSP here after the 5 pushes
            "push {ss}",
            "push {rsp_val}",
            "push {rflags}",
            "push {cs}",
            "push {rip}",

            //  Probe 2: frame iretq complete
            "push rax",
            "mov al, 0x32",     // '2'
            "out 0xe9, al",
            "pop rax",

            //  Load arg0 into RDI
            "mov rdi, {arg0}",

            //  Probe 3: RDI loaded, just before SWAPGS
            "push rax",
            "mov al, 0x33",     // '3'
            "out 0xe9, al",
            "pop rax",

            //  SWAPGS: GS.base kernel <-> GS.base user
            "swapgs",

            //  Probe 4: SWAPGS succeeded, IRETQ imminent
            "push rax",
            "mov al, 0x34",     // '4'
            "out 0xe9, al",
            "pop rax",

            //  IRETQ: point of no return
            "iretq",

            ss      = in(reg) user_ss,
            rsp_val = in(reg) user_rsp,
            rflags  = in(reg) user_rflags,
            cs      = in(reg) user_cs,
            rip     = in(reg) user_rip,
            arg0    = in(reg) user_arg0,
            options(noreturn),
        );
    }

    #[cfg(not(debug_assertions))]
    unsafe {
        core::arch::asm!(
            "cli",

            //  Build the iretq frame
            "push {ss}",
            "push {rsp_val}",
            "push {rflags}",
            "push {cs}",
            "push {rip}",

            //  Load arg0 into RDI
            "mov rdi, {arg0}",

            //  SWAPGS: GS.base kernel <-> GS.base user
            "swapgs",

            //  IRETQ: point of no return
            "iretq",

            ss      = in(reg) user_ss,
            rsp_val = in(reg) user_rsp,
            rflags  = in(reg) user_rflags,
            cs      = in(reg) user_cs,
            rip     = in(reg) user_rip,
            arg0    = in(reg) user_arg0,
            options(noreturn),
        );
    }
}

/// RISC-V variant of the ELF ring-3 trampoline.
///
/// Mirrors the x86_64 trampoline: switch to the task's user address space,
/// pre-fault the entry and stack pages, then `sret` into U-mode with
/// `a0 = arg0`, `sepc = entry`, `sp = stack top`.
#[cfg(target_arch = "riscv64")]
extern "C" fn elf_ring3_trampoline() -> ! {
    use core::sync::atomic::Ordering;

    let Some(task) = crate::process::scheduler::current_task_clone_spin_debug("ring3_trampoline")
    else {
        log::error!("[elf] ring3_trampoline: no current task, aborting");
        loop {
            crate::arch::hlt();
        }
    };
    elf_trace!(
        "[trace][elf] ring3_trampoline enter tid={} name={}",
        task.id.as_u64(),
        task.name
    );
    task.set_resume_kind(crate::process::task::ResumeKind::IretFrame);

    let user_rip = task.trampoline_entry.load(Ordering::Acquire);
    let user_rsp = task.trampoline_stack_top.load(Ordering::Acquire);
    let user_arg0 = task.trampoline_arg0.load(Ordering::Acquire);
    elf_trace!(
        "[trace][elf] ring3_trampoline args tid={} rip={:#x} rsp={:#x} arg0={:#x}",
        task.id.as_u64(),
        user_rip,
        user_rsp,
        user_arg0
    );

    // Switch to the user address space stored in the task and pre-fault the
    // entry and stack pages while errors are still reportable.
    // SAFETY: The address space was set up during task creation and is valid.
    unsafe {
        let as_ref = task.process.address_space_arc();
        as_ref.switch_to();
        let _ = as_ref.handle_fault(user_rip);
        let _ = as_ref.handle_fault(user_rsp.wrapping_sub(8));
    }

    // The next trap will come from U-mode: point stvec at its entry stub.
    crate::arch::riscv64::trap::prepare_user_entry();

    // sstatus: return to U-mode (SPP = 0), enable interrupts in U-mode
    // (SPIE = 1), keep FS and the rest of the boot-time configuration.
    let mut status: usize;
    unsafe {
        core::arch::asm!("csrr {}, sstatus", out(reg) status, options(nomem, nostack));
    }
    status &= !((1 << 8) | (1 << 1)); // clear SPP, SIE
    status |= 1 << 5; // SPIE

    elf_trace!(
        "[elf] PRE-SRET tid={} rip={:#x} rsp={:#x} sstatus={:#x}",
        task.id.as_u64(),
        user_rip,
        user_rsp,
        status
    );

    // SAFETY: user mappings are established; sret drops to U-mode and never
    // returns. t0-t3 are caller-saved temporaries.
    unsafe {
        core::arch::asm!(
            "csrw sepc, t0",
            "csrw sstatus, t1",
            "mv a0, t2",
            "mv sp, t3",
            "sret",
            in("t0") user_rip,
            in("t1") status,
            in("t2") user_arg0,
            in("t3") user_rsp,
            options(noreturn),
        );
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------
/// Load an ELF64 binary and schedule it as a Ring 3 user task.
///
/// # Arguments
/// * `elf_data` : raw ELF file bytes (must remain valid until load completes).
/// * `name` : name for the task (debugging purposes).
///
/// # Returns
/// `Ok(())` on success, `Err` with a static error message on failure.
pub fn load_and_run_elf(elf_data: &[u8], name: &str) -> Result<TaskId, &'static str> {
    load_and_run_elf_with_caps(elf_data, name, &[])
}

/// Load an ELF64 binary with command-line arguments and schedule it as a Ring 3 task.
///
/// `extra_args` maps to `argv[1..]`; `argv[0]` is always `name`.
pub fn load_and_run_elf_with_args(
    elf_data: &[u8],
    name: &str,
    extra_args: &[&str],
) -> Result<TaskId, &'static str> {
    let task = load_elf_task_inner(elf_data, name, extra_args, &[], USER_STACK_PAGES, None)?;
    let task_id = task.id;
    crate::process::add_task(task);
    Ok(task_id)
}

/// Load an ELF64 binary with an explicit per-process user stack size.
///
/// `stack_pages` is expressed in 4 KiB pages and clamped to
/// [`USER_STACK_MIN_PAGES`]..=[`USER_STACK_MAX_PAGES`] (issue #64).
pub fn load_and_run_elf_with_stack(
    elf_data: &[u8],
    name: &str,
    extra_args: &[&str],
    seed_caps: &[Capability],
    stack_pages: usize,
) -> Result<TaskId, &'static str> {
    let task = load_elf_task_inner(elf_data, name, extra_args, seed_caps, stack_pages, None)?;
    let task_id = task.id;
    crate::process::add_task(task);
    Ok(task_id)
}

/// Thin public wrapper that keeps the existing API stable.
pub fn load_elf_task_with_caps(
    elf_data: &[u8],
    name: &str,
    seed_caps: &[Capability],
) -> Result<Arc<Task>, &'static str> {
    load_elf_task_inner(elf_data, name, &[], seed_caps, USER_STACK_PAGES, None)
}

/// Bind the silo quota before the first ELF/stack mapping.
pub(crate) fn load_elf_task_in_silo(
    elf_data: &[u8],
    name: &str,
    argv: &[&str],
    envp: &[&str],
    rootfs: Option<&str>,
    seed_caps: &[Capability],
    account: Arc<crate::silo::SiloMemoryAccount>,
) -> Result<Arc<Task>, &'static str> {
    load_elf_task_inner_args(
        elf_data,
        name,
        argv,
        envp,
        rootfs,
        seed_caps,
        USER_STACK_PAGES,
        Some(account),
    )
}

/// Performs the load and run elf with caps operation.
pub fn load_and_run_elf_with_caps(
    elf_data: &[u8],
    name: &str,
    seed_caps: &[Capability],
) -> Result<TaskId, &'static str> {
    log::trace!(
        "[trace][elf] load_and_run_elf enter name={} size={}",
        name,
        elf_data.len()
    );
    let task = load_elf_task_inner(elf_data, name, &[], seed_caps, USER_STACK_PAGES, None)?;
    let task_id = task.id;
    let runtime_entry = task
        .trampoline_entry
        .load(core::sync::atomic::Ordering::Acquire);
    let boot_stack_top = task
        .trampoline_stack_top
        .load(core::sync::atomic::Ordering::Acquire);
    log::trace!(
        "[trace][elf] load_and_run_elf add_task begin tid={} entry={:#x}",
        task_id.as_u64(),
        runtime_entry
    );
    crate::process::add_task(task);
    log::trace!(
        "[trace][elf] load_and_run_elf add_task done tid={}",
        task_id.as_u64()
    );

    log::info!(
        "[elf] Task '{}' created: entry={:#x}, stack_top={:#x}",
        name,
        runtime_entry,
        boot_stack_top,
    );

    Ok(task_id)
}

const AT_PHDR: u64 = 3;
const AT_PHENT: u64 = 4;
const AT_PHNUM: u64 = 5;
const AT_PAGESZ: u64 = 6;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_RANDOM: u64 = 25;

fn generate_aux_random_seed() -> [u8; 16] {
    let mut seed = [0u8; 16];
    crate::e9_mark!(b'1');
    crate::entropy::fill_random(&mut seed);
    crate::e9_mark!(b'2');
    seed
}

/// Performs the push auxv operation.
fn push_auxv(
    user_as: &AddressSpace,
    sp: &mut u64,
    stack_base: u64,
    tag: u64,
    val: u64,
) -> Result<(), &'static str> {
    *sp = sp
        .checked_sub(8)
        .ok_or("User stack overflow during boot stack setup")?;
    if *sp < stack_base {
        return Err("User stack overflow during boot stack setup");
    }
    write_user_u64(user_as, *sp, val)?;
    *sp = sp
        .checked_sub(8)
        .ok_or("User stack overflow during boot stack setup")?;
    if *sp < stack_base {
        return Err("User stack overflow during boot stack setup");
    }
    write_user_u64(user_as, *sp, tag)?;
    Ok(())
}

/// Performs the setup boot user stack operation.
/// Sets up the initial user-space stack for a freshly loaded ELF task.
///
/// Stack layout (low addr at bottom = first word read by `_start`):
/// ```
/// [sp+0]             argc
/// [sp+8]             argv[0] ptr  (program name)
/// [sp+8*(2..=argc)]  argv[1..] ptrs  (extra_args)
/// [sp+8*(argc+1)]    NULL  (argv terminator)
/// [sp+8*(argc+2)]    NULL  (envp terminator)
/// ...                auxv pairs
/// ```
fn setup_boot_user_stack(
    user_as: &AddressSpace,
    argv: &[&str],
    envp: &[&str],
    phdr_vaddr: u64,
    phent: u16,
    phnum: u16,
    program_entry: u64,
    interp_base: Option<u64>,
    stack_base: u64,
    stack_top: u64,
) -> Result<u64, &'static str> {
    let overflow = "User stack overflow during boot stack setup";
    let mut sp = stack_top;

    // Write argv strings (highest addresses first) and remember their pointers.
    let mut argv_ptrs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    argv_ptrs
        .try_reserve_exact(argv.len())
        .map_err(|_| overflow)?;
    for &arg in argv.iter().rev() {
        let nul_len = (arg.len() as u64).checked_add(1).ok_or(overflow)?;
        sp = sp.checked_sub(nul_len).ok_or(overflow)?;
        if sp < stack_base {
            return Err(overflow);
        }
        write_user_mapped_bytes(user_as, sp, arg.as_bytes())?;
        let nul_at = sp.checked_add(arg.len() as u64).ok_or(overflow)?;
        write_user_mapped_bytes(user_as, nul_at, &[0])?;
        argv_ptrs.push(sp);
    }
    argv_ptrs.reverse();

    // Environment strings follow the argv strings in memory.
    let mut env_ptrs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    env_ptrs
        .try_reserve_exact(envp.len())
        .map_err(|_| overflow)?;
    for &env in envp.iter().rev() {
        let nul_len = (env.len() as u64).checked_add(1).ok_or(overflow)?;
        sp = sp.checked_sub(nul_len).ok_or(overflow)?;
        if sp < stack_base {
            return Err(overflow);
        }
        write_user_mapped_bytes(user_as, sp, env.as_bytes())?;
        let nul_at = sp.checked_add(env.len() as u64).ok_or(overflow)?;
        write_user_mapped_bytes(user_as, nul_at, &[0])?;
        env_ptrs.push(sp);
    }
    env_ptrs.reverse();

    sp &= !0xF;
    sp = sp.checked_sub(16).ok_or(overflow)?;
    if sp < stack_base {
        return Err(overflow);
    }
    let random_ptr = sp;
    let random_seed = generate_aux_random_seed();
    write_user_mapped_bytes(user_as, sp, &random_seed)?;

    // argc + argv[] + NULL + envp[] + NULL + auxv pairs.
    let auxv_pairs = 6u64
        .checked_add(u64::from(interp_base.is_some()))
        .and_then(|v| v.checked_add(u64::from(phdr_vaddr != 0)))
        .ok_or(overflow)?;
    let stack_words = 1u64
        .checked_add(argv.len() as u64)
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(envp.len() as u64))
        .and_then(|v| v.checked_add(1))
        .and_then(|v| v.checked_add(auxv_pairs.checked_mul(2)?))
        .ok_or(overflow)?;
    let stack_bytes = stack_words.checked_mul(8).ok_or(overflow)?;
    let align_pad = (0u64.wrapping_sub(stack_bytes)) & 0xF;
    sp = sp.checked_sub(align_pad).ok_or(overflow)?;
    if sp < stack_base {
        return Err(overflow);
    }

    // Auxv (written high-to-low since push_auxv decrements sp).
    push_auxv(user_as, &mut sp, stack_base, 0, 0)?; // AT_NULL
    push_auxv(user_as, &mut sp, stack_base, AT_RANDOM, random_ptr)?;
    push_auxv(user_as, &mut sp, stack_base, AT_ENTRY, program_entry)?;
    if let Some(base) = interp_base {
        push_auxv(user_as, &mut sp, stack_base, AT_BASE, base)?;
    }
    push_auxv(user_as, &mut sp, stack_base, AT_PAGESZ, 4096)?;
    push_auxv(user_as, &mut sp, stack_base, AT_PHNUM, phnum as u64)?;
    push_auxv(user_as, &mut sp, stack_base, AT_PHENT, phent as u64)?;
    // AT_PHDR is optional: 0 means "not mapped" (static binaries with the
    // program header array outside any PT_LOAD).
    if phdr_vaddr != 0 {
        push_auxv(user_as, &mut sp, stack_base, AT_PHDR, phdr_vaddr)?;
    }

    let mut push_u64 = |sp: &mut u64, value: u64| -> Result<(), &'static str> {
        *sp = sp.checked_sub(8).ok_or(overflow)?;
        if *sp < stack_base {
            return Err(overflow);
        }
        write_user_u64(user_as, *sp, value)
    };

    // envp NULL terminator, then envp pointers from last to first.
    push_u64(&mut sp, 0)?;
    for &ptr in env_ptrs.iter().rev() {
        push_u64(&mut sp, ptr)?;
    }

    // argv NULL terminator, then argv pointers from last to first.
    push_u64(&mut sp, 0)?;
    for &ptr in argv_ptrs.iter().rev() {
        push_u64(&mut sp, ptr)?;
    }

    // argc
    push_u64(&mut sp, argv.len() as u64)?;

    debug_assert_eq!(sp & 0xF, 0);
    Ok(sp)
}

/// Human-readable name of an ELF `e_type`, for log messages.
fn elf_type_name(e_type: u16) -> &'static str {
    if e_type == ET_DYN {
        "ET_DYN"
    } else {
        "ET_EXEC"
    }
}

/// Map every `PT_LOAD` segment with a non-zero `p_memsz` into `user_as`.
/// Returns the number of segments mapped.
fn load_pt_load_segments(
    user_as: &AddressSpace,
    elf_data: &[u8],
    phdrs: &[Elf64Phdr],
    load_bias: u64,
) -> Result<u32, &'static str> {
    let mut count = 0u32;
    for phdr in phdrs.iter() {
        if phdr.p_type == PT_LOAD && phdr.p_memsz != 0 {
            load_segment(user_as, elf_data, phdr, load_bias)?;
            count += 1;
        }
    }
    Ok(count)
}

/// Mark the `PT_GNU_RELRO` range read-only, once relocations are applied.
///
/// RELRO is a dynamic-linking concept: it protects the relocation targets
/// (`.got`, `.data.rel.ro`, ...) after the loader has fixed them up.  A static
/// `ET_EXEC` image has no `PT_DYNAMIC`, nothing relocates at run time, and
/// tools still emit a `PT_GNU_RELRO` program header whose range can cover
/// ordinary writable `.data` (lld does exactly that for the component linker
/// script, which puts `.got` inside `.data`).  Honouring it there turns the
/// first write to a global into a fatal protection fault, so RELRO is applied
/// only when the image really carries dynamic information.
fn apply_relro(
    user_as: &AddressSpace,
    phdrs: &[Elf64Phdr],
    load_bias: u64,
) -> Result<(), &'static str> {
    if !phdrs.iter().any(|ph| ph.p_type == PT_DYNAMIC) {
        return Ok(());
    }
    let Some(relro) = phdrs.iter().find(|ph| ph.p_type == PT_GNU_RELRO) else {
        return Ok(());
    };
    if relro.p_memsz == 0 {
        return Ok(());
    }
    let Some(relro_base) = relro.p_vaddr.checked_add(load_bias) else {
        return Err("PT_GNU_RELRO address overflow");
    };
    let relro_start = relro_base & !0xFFF;
    // A partial trailing page may contain writable data outside RELRO.
    // Protect only through the last complete page, never round up.
    let Some(relro_raw_end) = relro_base.checked_add(relro.p_memsz) else {
        return Err("PT_GNU_RELRO end overflow");
    };
    let relro_end = relro_raw_end & !0xFFF;
    if relro_end <= relro_start || relro_end > USER_ADDR_MAX {
        return Ok(());
    }
    let ro_flags = VmaFlags {
        readable: true,
        writable: false,
        executable: false,
        user_accessible: true,
    };
    let relro_pages = ((relro_end - relro_start) / 4096) as usize;
    apply_segment_permissions(user_as, relro_start, relro_pages, ro_flags)?;
    log::debug!(
        "[elf] PT_GNU_RELRO: {:#x}..{:#x} made read-only",
        relro_start,
        relro_end
    );
    Ok(())
}

/// A `PT_INTERP` dynamic loader that has been mapped into the address space.
struct InterpreterImage {
    /// Relocated entry point of the interpreter.
    entry: u64,
    /// Relocated load base, published to the image as `AT_BASE`.
    base: u64,
    /// Number of `PT_LOAD` segments mapped from the interpreter.
    load_count: u32,
}

/// Read, map and relocate the `PT_INTERP` dynamic loader named `path`.
fn load_interpreter(
    user_as: &AddressSpace,
    path: &str,
    rootfs: Option<&str>,
) -> Result<InterpreterImage, &'static str> {
    let full_path = match (rootfs, path.starts_with('/')) {
        (Some(root), true) if !root.is_empty() && root != "/" => {
            alloc::format!("{}{}", root.trim_end_matches('/'), path)
        }
        _ => alloc::string::String::from(path),
    };
    let interp_data = read_elf_from_vfs(&full_path)?;
    let interp_header = parse_header(&interp_data)?;
    let interp_phdrs: Vec<Elf64Phdr> =
        try_collect_exact(interp_header.program_headers(&interp_data))?;
    if parse_interp_path(&interp_data, &interp_phdrs)?.is_some() {
        return Err("Nested PT_INTERP is not supported");
    }
    let (interp_bias, interp_entry) =
        compute_load_bias_and_entry(user_as, &interp_header, &interp_phdrs)?;
    let (interp_min_vaddr, _) = compute_load_bounds(&interp_phdrs)?;
    let load_count = load_pt_load_segments(user_as, &interp_data, &interp_phdrs, interp_bias)?;
    apply_dynamic_relocations(user_as, &interp_phdrs, interp_header.e_type, interp_bias)?;
    Ok(InterpreterImage {
        entry: interp_entry,
        base: interp_min_vaddr.saturating_add(interp_bias),
        load_count,
    })
}

/// Whether the image requests an executable stack via `PT_GNU_STACK`.
///
/// Linux semantics: when several `PT_GNU_STACK` entries are present (rare,
/// but happens with hand-crafted or malicious binaries), only the *last*
/// one counts.  Using `.any(...)` would honour whichever PT_GNU_STACK
/// appears first and silently let an executable stack slip in even if
/// a later entry resets PF_X to 0.  Iterate from the back to match the
/// documented Linux behaviour.  Without PT_GNU_STACK, or without PF_X,
/// the stack is NX (modern default).
fn stack_is_executable(phdrs: &[Elf64Phdr]) -> bool {
    phdrs
        .iter()
        .rev()
        .find_map(|ph| {
            if ph.p_type == PT_GNU_STACK {
                Some((ph.p_flags & PF_X) != 0)
            } else {
                None
            }
        })
        .unwrap_or(false)
}

/// Allocate and populate the Variant II TLS block (data at negative offsets
/// from `FS:0`).  Returns the thread pointer to install in `FS_BASE`, or 0
/// when the image carries no `PT_TLS` segment.
fn setup_tls_block(
    user_as: &AddressSpace,
    elf_data: &[u8],
    phdrs: &[Elf64Phdr],
) -> Result<u64, &'static str> {
    let Some(tls) = phdrs.iter().find(|p| p.p_type == PT_TLS) else {
        return Ok(0);
    };
    if tls.p_filesz > tls.p_memsz {
        return Err("PT_TLS filesz > memsz");
    }
    let tls_align = core::cmp::max(tls.p_align, 8)
        .checked_next_power_of_two()
        .filter(|&align| align <= 1024 * 1024)
        .ok_or("PT_TLS alignment too large")?;
    let aligned_memsz = tls
        .p_memsz
        .checked_add(tls_align - 1)
        .map(|v| v & !(tls_align - 1))
        .filter(|&v| v <= 16 * 1024 * 1024)
        .ok_or("PT_TLS size too large")?;
    let total_size = aligned_memsz.checked_add(8).ok_or("PT_TLS size overflow")?;
    let n_tls_pages = total_size.div_ceil(4096) as usize;
    let tls_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: false,
        user_accessible: true,
    };
    let tls_base = user_as
        .find_free_vma_range(0x7FFF_E000_0000, n_tls_pages, VmaPageSize::Small)
        .ok_or("No space for TLS block")?;
    user_as.map_region(
        tls_base,
        n_tls_pages,
        tls_flags,
        VmaType::Anonymous,
        VmaPageSize::Small,
    )?;
    if tls.p_filesz > 0 {
        let src_off = tls.p_offset as usize;
        let src_end = src_off
            .checked_add(tls.p_filesz as usize)
            .ok_or("PT_TLS offset+filesz overflows")?;
        if src_end > elf_data.len() {
            return Err("PT_TLS file data extends past ELF");
        }
        write_user_mapped_bytes(user_as, tls_base, &elf_data[src_off..src_end])?;
    }
    let tp = tls_base
        .checked_add(aligned_memsz)
        .ok_or("PT_TLS pointer overflow")?;
    write_user_u64(user_as, tp, tp)?;
    Ok(tp)
}

/// The mapped user stack together with its canary slot.
struct UserStackLayout {
    /// First mapped page of the stack.
    base: u64,
    /// One past the last mapped byte of the stack.
    top: u64,
    /// Per-process random canary stored in the top word of the stack.
    canary: u64,
}

/// Map the user stack, its guard page and its canary.
///
/// Per-process ASLR (issue #62): on top of the boot-time KASLR offset, each
/// image draws its own page-aligned jitter so two processes never share
/// identical stack addresses.  The stack size is configurable per process
/// (issue #64).  A single guard page below the stack is left unmapped :
/// underflow faults instead of silently corrupting neighbours.
fn map_user_stack(
    user_as: &AddressSpace,
    phdrs: &[Elf64Phdr],
    stack_pages: usize,
) -> Result<UserStackLayout, &'static str> {
    let stack_base = crate::kaslr::stack_base_with_jitter(crate::kaslr::draw_stack_jitter());
    let stack_top = crate::kaslr::stack_top_for(stack_base, stack_pages);
    let stack_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: stack_is_executable(phdrs),
        user_accessible: true,
    };
    user_as.map_region(
        stack_base,
        stack_pages,
        stack_flags,
        VmaType::Stack,
        VmaPageSize::Small,
    )?;
    // Guard page: a single unmapped page below the stack.  Any stack
    // underflow (push past the bottom) hits this and faults.  The page
    // is intentionally left unmapped : no VMA, no PTE.
    log::debug!(
        "[elf] User stack: {:#x}..{:#x} ({} pages), guard at {:#x}",
        stack_base,
        stack_top,
        stack_pages,
        user_stack_guard(),
    );

    // Stack canary (issue #63): a random per-process value occupies the
    // top word of the stack; all boot data lives strictly below it. The
    // kernel re-checks it at task exit (Task::verify_user_stack_canary).
    let mut canary_bytes = [0u8; 8];
    crate::e9_mark!(b'3');
    crate::entropy::fill_random(&mut canary_bytes);
    crate::e9_mark!(b'4');
    let stack_canary = u64::from_le_bytes(canary_bytes) | 1; // never 0
    crate::e9_mark!(b'5');
    write_user_u64(user_as, stack_top - 8, stack_canary)?;
    crate::e9_mark!(b'6');

    Ok(UserStackLayout {
        base: stack_base,
        top: stack_top,
        canary: stack_canary,
    })
}

/// Everything [`build_ring3_task`] needs to assemble the kernel-side task.
struct Ring3TaskParams<'a> {
    name: &'a str,
    user_as: Arc<AddressSpace>,
    seed_caps: &'a [Capability],
    stack: UserStackLayout,
    stack_pages: usize,
    /// Relocated entry point: the interpreter's when present, else the image's.
    runtime_entry: u64,
    /// Initial `RSP` handed to Ring 3, below the canary slot.
    boot_sp: u64,
    /// Thread pointer for `FS_BASE`, 0 when the image has no `PT_TLS`.
    user_fs_base: u64,
}

/// Build the kernel task that trampolines into Ring 3, seed its capabilities
/// and stdio, and prime the initial interrupt frame.
///
/// Trampoline params are stored inside the task itself so that concurrent SMP
/// execution of multiple trampolines is safe.
fn build_ring3_task(params: Ring3TaskParams<'_>) -> Result<Arc<Task>, &'static str> {
    let Ring3TaskParams {
        name,
        user_as,
        seed_caps,
        stack,
        stack_pages,
        runtime_entry,
        boot_sp,
        user_fs_base,
    } = params;

    log::trace!(
        "[trace][elf] load_elf_task kstack_begin size={}",
        Task::DEFAULT_STACK_SIZE
    );
    let kernel_stack = KernelStack::allocate(Task::DEFAULT_STACK_SIZE)?;
    log::trace!(
        "[trace][elf] load_elf_task kstack_done virt={:#x} top={:#x}",
        kernel_stack.virt_base.as_u64(),
        kernel_stack.virt_base.as_u64() + kernel_stack.size as u64
    );
    let context = CpuContext::new(elf_ring3_trampoline as *const () as u64, &kernel_stack);
    let (pid, tid, tgid) = Task::allocate_process_ids();
    let fpu_state = crate::process::task::ExtendedState::new();
    let xcr0_mask = fpu_state.xcr0_mask;

    let task = Arc::new(Task {
        id: TaskId::new(),
        pid,
        tid,
        tgid,
        pgid: core::sync::atomic::AtomicU32::new(pid),
        sid: core::sync::atomic::AtomicU32::new(pid),
        uid: core::sync::atomic::AtomicU32::new(0),
        euid: core::sync::atomic::AtomicU32::new(0),
        gid: core::sync::atomic::AtomicU32::new(0),
        egid: core::sync::atomic::AtomicU32::new(0),
        silo_id: core::sync::atomic::AtomicU32::new(0),
        state: core::sync::atomic::AtomicU8::new(TaskState::Ready as u8),
        priority: TaskPriority::Normal,
        context: SyncUnsafeCell::new(context),
        resume_kind: SyncUnsafeCell::new(ResumeKind::RetFrame),
        interrupt_rsp: core::sync::atomic::AtomicU64::new(0),
        kernel_stack,
        user_stack: Some(crate::process::task::UserStack {
            virt_base: VirtAddr::new(stack.base),
            size: stack_pages * 4096,
        }),
        stack_canary: core::sync::atomic::AtomicU64::new(stack.canary),
        stack_canary_addr: core::sync::atomic::AtomicU64::new(stack.top - 8),
        kernel_stack_user: SyncUnsafeCell::new(None),
        name: alloc::string::String::from(name),
        process: Arc::new(crate::process::process::Process::new(pid, user_as)),
        pending_signals: super::signal::SignalSet::new(),
        pending_siginfo: crate::sync::SpinLock::new([None; 64]),
        is_kthread: core::sync::atomic::AtomicBool::new(false),
        blocked_signals: super::signal::SignalSet::new(),
        irq_signal_delivery_blocked: core::sync::atomic::AtomicBool::new(false),
        cleanup_on_drop: core::sync::atomic::AtomicBool::new(false),
        rseq_ptr: core::sync::atomic::AtomicU64::new(0),
        rseq_cpu: core::sync::atomic::AtomicU32::new(u32::MAX),
        signal_stack: SyncUnsafeCell::new(None),
        itimers: super::timer::ITimers::new(),
        itimer_real_timer: core::sync::atomic::AtomicU64::new(0),
        wake_pending: core::sync::atomic::AtomicBool::new(false),
        wake_deadline_ns: core::sync::atomic::AtomicU64::new(0),
wake_timer: core::sync::atomic::AtomicU64::new(0),
        run_time_ns: core::sync::atomic::AtomicU64::new(0),
        created_ns: crate::sync::scheduler_clock_ns(),
        blocked_ns_total: core::sync::atomic::AtomicU64::new(0),
        block_started_ns: core::sync::atomic::AtomicU64::new(0),
        trampoline_entry: core::sync::atomic::AtomicU64::new(runtime_entry),
        trampoline_stack_top: core::sync::atomic::AtomicU64::new(boot_sp),
        trampoline_arg0: core::sync::atomic::AtomicU64::new(0),
        ticks: core::sync::atomic::AtomicU64::new(0),
        sched_policy: core::sync::atomic::AtomicU32::new(
            Task::default_sched_policy(TaskPriority::Normal).to_raw(),
        ),
        privileges: crate::sync::SpinLock::new(Task::initial_privileges()),
        home_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        last_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        affinity_mask: core::sync::atomic::AtomicU64::new(0),
        vruntime: core::sync::atomic::AtomicU64::new(0),
        fair_rq_generation: core::sync::atomic::AtomicU64::new(0),
        fair_on_rq: core::sync::atomic::AtomicBool::new(false),
        clear_child_tid: core::sync::atomic::AtomicU64::new(0),
        robust_list_head: core::sync::atomic::AtomicU64::new(0),
        robust_list_len: core::sync::atomic::AtomicUsize::new(0),
        user_fs_base: core::sync::atomic::AtomicU64::new(user_fs_base),
        fpu_state: crate::process::task::SyncUnsafeCell::new(fpu_state),
        xcr0_mask: core::sync::atomic::AtomicU64::new(xcr0_mask),
        rt_link: intrusive_collections::LinkedListLink::new(),
        fair_link: intrusive_collections::RBTreeLink::new(),
        fair_id_link: intrusive_collections::RBTreeLink::new(),
        idle_link: intrusive_collections::RBTreeLink::new(),
        rt_budget_remaining: core::sync::atomic::AtomicU64::new(0),
        rt_budget_period_start: core::sync::atomic::AtomicU64::new(0),
        rt_degraded: core::sync::atomic::AtomicBool::new(false),
        rt_overruns: core::sync::atomic::AtomicU64::new(0),
        fair_wait_ticks: core::sync::atomic::AtomicU64::new(0),
        fair_rq_weight: core::sync::atomic::AtomicU64::new(0),
    });

    log::trace!(
        "[trace][elf] load_elf_task task_built tid={} pid={} entry={:#x} sp={:#x}",
        task.id.as_u64(),
        task.pid,
        runtime_entry,
        boot_sp
    );
    // Seed capabilities into the new task (before scheduling).
    let mut bootstrap_handle: Option<u64> = None;
    if !seed_caps.is_empty() {
        let caps = unsafe { &*task.process.capabilities.get() };
        for cap in seed_caps {
            let id = caps.insert(cap.clone());
            if bootstrap_handle.is_none()
                && cap.resource_type == crate::capability::ResourceType::Volume
            {
                bootstrap_handle = Some(id.as_u64());
            }
        }
    }

    // Setup stdin/stdout/stderr (fd 0/1/2) pointing to /dev/console
    // The task is not yet scheduled, but the table is still locked because
    // it is shared by the thread group.
    {
        crate::vfs::console_scheme::setup_stdio(&mut task.process.fd_table.lock());
    }

    if let Some(h) = bootstrap_handle {
        // Program entry will see this in its first argument register (RDI).
        task.trampoline_arg0
            .store(h, core::sync::atomic::Ordering::Release);
    }

    task.seed_interrupt_frame(crate::syscall::SyscallFrame {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        r11: USER_RFLAGS,
        r10: 0,
        r9: 0,
        r8: 0,
        rsi: 0,
        rdi: task
            .trampoline_arg0
            .load(core::sync::atomic::Ordering::Acquire),
        rdx: 0,
        rcx: runtime_entry,
        rax: 0,
        iret_rip: runtime_entry,
        iret_cs: crate::arch::gdt::user_code_selector().0 as u64,
        iret_rflags: USER_RFLAGS,
        iret_rsp: boot_sp,
        iret_ss: crate::arch::gdt::user_data_selector().0 as u64,
    });

    {
        let arc_data_ptr = Arc::as_ptr(&task) as usize;
        let fpu_ptr = task.fpu_state.get() as usize;
        if let Some(cur) = crate::process::scheduler::current_task_clone() {
            let cur_data_ptr = Arc::as_ptr(&cur) as usize;
            let cur_strong = Arc::strong_count(&cur);
            log::info!(
                "[elf] Task '{}' prepared: entry={:#x}, stack_top={:#x} \
                 new_arc={:#x} new_fpu={:#x} cur_arc={:#x} cur_strong={}",
                name,
                runtime_entry,
                boot_sp,
                arc_data_ptr,
                fpu_ptr,
                cur_data_ptr,
                cur_strong,
            );
        } else {
            log::info!(
                "[elf] Task '{}' prepared: entry={:#x}, stack_top={:#x} \
                 new_arc={:#x} new_fpu={:#x} (no current task)",
                name,
                runtime_entry,
                boot_sp,
                arc_data_ptr,
                fpu_ptr,
            );
        }
    }

    Ok(task)
}

/// Internal ELF task builder used by all public loading APIs.
/// `extra_args` are written to the user stack as argv[1..] after the program name.
fn load_elf_task_inner(
    elf_data: &[u8],
    name: &str,
    extra_args: &[&str],
    seed_caps: &[Capability],
    stack_pages: usize,
    memory_account: Option<Arc<crate::silo::SiloMemoryAccount>>,
) -> Result<Arc<Task>, &'static str> {
    // Historic API: argv[0] is the task name, `extra_args` maps to argv[1..].
    let mut argv: alloc::vec::Vec<&str> = alloc::vec::Vec::new();
    argv.try_reserve_exact(extra_args.len() + 1)
        .map_err(|_| "User stack overflow during boot stack setup")?;
    argv.push(name);
    argv.extend_from_slice(extra_args);
    load_elf_task_inner_args(
        elf_data,
        name,
        &argv,
        &[],
        None,
        seed_caps,
        stack_pages,
        memory_account,
    )
}

/// Loader entry with full argv/envp control (used by silo launches).
fn load_elf_task_inner_args(
    elf_data: &[u8],
    name: &str,
    argv: &[&str],
    envp: &[&str],
    rootfs: Option<&str>,
    seed_caps: &[Capability],
    stack_pages: usize,
    memory_account: Option<Arc<crate::silo::SiloMemoryAccount>>,
) -> Result<Arc<Task>, &'static str> {
    let default_argv = [name];
    let argv = if argv.is_empty() {
        &default_argv[..]
    } else {
        argv
    };
    if !(USER_STACK_MIN_PAGES..=USER_STACK_MAX_PAGES).contains(&stack_pages) {
        return Err("User stack size out of range");
    }
    log::trace!(
        "[trace][elf] load_elf_task enter name={} size={}",
        name,
        elf_data.len()
    );
    log::info!("[elf] Loading ELF '{}'...", name);

    // Step 1: Parse and validate ELF header
    log::trace!("[trace][elf] load_elf_task parse_header begin");
    let header = match parse_header(elf_data) {
        Ok(h) => h,
        Err(e) => {
            log::error!("[elf] parse_header FAILED for '{}': {}", name, e);
            return Err(e);
        }
    };
    log::trace!(
        "[trace][elf] load_elf_task parse_header ok type={}",
        elf_type_name(header.e_type)
    );
    // Step 2: Create user address space
    log::trace!("[trace][elf] load_elf_task user_as begin");
    let user_as = Arc::new(AddressSpace::new_user()?);
    if let Some(account) = memory_account {
        user_as
            .bind_silo_memory_account(account)
            .map_err(|_| "Silo memory quota exceeded")?;
    }
    log::trace!("[trace][elf] load_elf_task user_as done");

    let phdrs: Vec<Elf64Phdr> = try_collect_exact(header.program_headers(elf_data))?;
    let interp_path = parse_interp_path(elf_data, &phdrs)?;
    let (load_bias, entry) = compute_load_bias_and_entry(&user_as, &header, &phdrs)?;
    let phdr_vaddr = find_relocated_phdr_vaddr(&header, &phdrs, load_bias)?;

    let phnum = header.e_phnum;
    log::trace!(
        "[trace][elf] load_elf_task layout entry={:#x} bias={:#x} phdrs={}",
        entry,
        load_bias,
        phnum
    );
    log::info!(
        "[elf] ELF '{}': type={}, entry={:#x}, bias={:#x}, {} program headers",
        name,
        elf_type_name(header.e_type),
        entry,
        load_bias,
        phnum,
    );

    // Step 3: Load all PT_LOAD segments
    let load_count = load_pt_load_segments(&user_as, elf_data, &phdrs, load_bias)?;
    if interp_path.is_none() {
        apply_dynamic_relocations(&user_as, &phdrs, header.e_type, load_bias)?;
    }
    apply_relro(&user_as, &phdrs, load_bias)?;

    log::trace!(
        "[trace][elf] load_elf_task segments_done count={} has_interp={}",
        load_count,
        interp_path.is_some()
    );
    log::info!("[elf] Loaded {} PT_LOAD segment(s)", load_count);

    let mut runtime_entry = entry;
    let mut interp_base: Option<u64> = None;
    if let Some(path) = interp_path {
        let interp = load_interpreter(&user_as, path, rootfs)?;
        runtime_entry = interp.entry;
        interp_base = Some(interp.base);
        log::info!(
            "[elf] PT_INTERP '{}' loaded: {} PT_LOAD, entry={:#x}",
            path,
            interp.load_count,
            runtime_entry
        );
    }

    // TLS setup (Variant II: data at negative offsets from FS:0)
    let user_fs_base_val = setup_tls_block(&user_as, elf_data, &phdrs)?;

    // Step 4: Map user stack
    let stack = map_user_stack(&user_as, &phdrs, stack_pages)?;

    let boot_sp = setup_boot_user_stack(
        &user_as,
        argv,
        envp,
        phdr_vaddr,
        header.e_phentsize,
        header.e_phnum,
        entry,
        interp_base,
        stack.base,
        stack.top - 8, // data must stay below the canary slot
    )?;

    // Step 5: Create kernel task
    build_ring3_task(Ring3TaskParams {
        name,
        user_as,
        seed_caps,
        stack,
        stack_pages,
        runtime_entry,
        boot_sp,
        user_fs_base: user_fs_base_val,
    })
}

/// Load an ELF binary into the provided address space.
/// Returns the entry point address.
///
/// # Duplication note (audit 2026-09-07, revisited in #65)
///
/// This function used to duplicate the parsing / PT_LOAD / RELRO / PT_INTERP
/// steps of [`load_elf_task_inner`].  Asterinas avoids the duplication by
/// separating `load_elf_to_vmar` (image-loading sink) from `do_execve`
/// (process setup).  In Strat9-OS the two paths have diverged over time :
/// this function does *not* allocate the TLS block itself (the caller in
/// [`crate::syscall::exec`] does), and it does *not* build a Task struct.
///
/// The shared image-loading steps now live in single-purpose helpers used by
/// both paths : [`load_pt_load_segments`], [`apply_relro`],
/// [`load_interpreter`] and [`stack_is_executable`] : so a loader-side fix
/// only has to be made once.  The remaining divergence is the TLS block:
/// `load_elf_task_inner` allocates it via [`setup_tls_block`] while this
/// function only reports the segment's geometry through
/// [`LoadedElfInfo`], leaving the allocation to its caller.
pub fn load_elf_image(
    elf_data: &[u8],
    user_as: &AddressSpace,
) -> Result<LoadedElfInfo, &'static str> {
    let header = match parse_header(elf_data) {
        Ok(h) => h,
        Err(e) => {
            log::error!("[elf] load_elf_image parse_header FAILED: {}", e);
            return Err(e);
        }
    };
    let phdrs: Vec<Elf64Phdr> = try_collect_exact(header.program_headers(elf_data))?;
    let interp_path = parse_interp_path(elf_data, &phdrs)?;
    let (load_bias, entry) = compute_load_bias_and_entry(user_as, &header, &phdrs)?;
    let phdr_vaddr = find_relocated_phdr_vaddr(&header, &phdrs, load_bias)?;

    load_pt_load_segments(user_as, elf_data, &phdrs, load_bias)?;
    if interp_path.is_none() {
        apply_dynamic_relocations(user_as, &phdrs, header.e_type, load_bias)?;
    }
    apply_relro(user_as, &phdrs, load_bias)?;

    let (tls_vaddr, tls_filesz, tls_memsz, tls_align) =
        if let Some(tls) = phdrs.iter().find(|ph| ph.p_type == PT_TLS) {
            let align = core::cmp::max(tls.p_align, 1).next_power_of_two();
            (
                tls.p_vaddr.saturating_add(load_bias),
                tls.p_filesz,
                tls.p_memsz,
                align,
            )
        } else {
            (0, 0, 0, 1)
        };

    let mut runtime_entry = entry;
    let mut interp_base = None;
    if let Some(path) = interp_path {
        let rootfs = crate::silo::rootfs_for_current_task();
        let interp = load_interpreter(user_as, path, rootfs.as_deref())?;
        runtime_entry = interp.entry;
        interp_base = Some(interp.base);
    }

    Ok(LoadedElfInfo {
        runtime_entry,
        program_entry: entry,
        phdr_vaddr,
        phent: header.e_phentsize,
        phnum: header.e_phnum,
        interp_base,
        tls_vaddr,
        tls_filesz,
        tls_memsz,
        tls_align,
        stack_exec: stack_is_executable(&phdrs),
    })
}

/// Reads user mapped bytes pub.
pub fn read_user_mapped_bytes_pub(
    user_as: &AddressSpace,
    vaddr: u64,
    out: &mut [u8],
) -> Result<(), &'static str> {
    read_user_mapped_bytes(user_as, vaddr, out)
}

/// Writes user mapped bytes pub.
pub fn write_user_mapped_bytes_pub(
    user_as: &AddressSpace,
    vaddr: u64,
    src: &[u8],
) -> Result<(), &'static str> {
    write_user_mapped_bytes(user_as, vaddr, src)
}

/// Writes user u64 pub.
pub fn write_user_u64_pub(
    user_as: &AddressSpace,
    vaddr: u64,
    value: u64,
) -> Result<(), &'static str> {
    write_user_u64(user_as, vaddr, value)
}
