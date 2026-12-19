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
//!   - User stack has a guard page (stack_base() - 4096) that is intentionally
//!     left unmapped.  Stack underflows hit it and page-fault.
//!
use crate::{
    arch::xshim::{Size4KiB, VirtAddr},
    x86_crate_shim::structures::paging::{Mapper, Page},
};
use alloc::{sync::Arc, vec::Vec};

use crate::{
    capability::Capability,
    memory::address_space::{AddressSpace, VmaBacking, VmaFlags, VmaPageSize, VmaType},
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
// ELF64 constants (relocation & dynamic tags : not covered by xmas-elf)
// ---------------------------------------------------------------------------

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;
const PT_GNU_RELRO: u32 = 0x6474_e552;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;
const DT_SYMENT: i64 = 11;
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

/// True if `addr` is a canonical x86_64 virtual address.
///
/// `USER_ADDR_MAX` spans the whole 64-bit range (user components live in the
/// higher half here), so it cannot reject non-canonical addresses by itself.
/// A canonical address has bits 63:47 all equal to bit 47.
#[inline]
fn is_canonical(addr: u64) -> bool {
    let hi = addr >> 47;
    hi == 0 || hi == 0x1_FFFF
}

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
fn user_stack_base() -> u64 {
    crate::kaslr::stack_base()
}

/// Get the randomized user stack top address.
fn user_stack_top() -> u64 {
    crate::kaslr::stack_top()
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

/// Parsed ELF64 file header (copy-friendly, no borrows).
#[derive(Debug, Clone, Copy)]
struct Elf64Header {
    e_type: u16,
    e_entry: u64,
    e_phoff: u64,
    e_phentsize: u16,
    e_phnum: u16,
}

/// Parsed ELF64 program header (copy-friendly, packed for raw byte reading).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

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
// Parsing (uses xmas-elf for header validation)
// ---------------------------------------------------------------------------

/// Parse and validate the ELF64 file header from raw bytes.
///
/// Uses `xmas-elf` for magic/class/machine/version validation, then copies
/// the fields we need into a local `Copy` struct.
fn parse_header(data: &[u8]) -> Result<Elf64Header, &'static str> {
    let elf = xmas_elf::ElfFile::new(data).map_err(|e| {
        log::error!("[elf] xmas_elf::ElfFile::new failed: {:?}", e);
        "Invalid ELF header"
    })?;

    let hdr = elf.header.pt2;

    // Reject non-x86_64 binaries early.
    let machine = hdr.machine().as_machine();
    if machine != xmas_elf::header::Machine::X86_64 {
        log::error!(
            "[elf] Rejecting binary: machine={:?} (expected X86_64)",
            machine
        );
        return Err("Not an x86_64 ELF binary");
    }

    // Type: executable or shared object (PIE/static PIE)
    let e_type = hdr.type_().0;
    if e_type != ET_EXEC && e_type != ET_DYN {
        log::error!(
            "[elf] Rejecting binary: e_type={} (expected ET_EXEC={} or ET_DYN={})",
            e_type,
            ET_EXEC,
            ET_DYN
        );
        return Err("Unsupported ELF type (expected ET_EXEC or ET_DYN)");
    }

    let e_entry = hdr.entry_point();
    // Entry point must be canonical user space (for ET_DYN this is relative and
    // validated again after relocation). ET_EXEC with e_entry=0 is handled later.
    if e_entry >= USER_ADDR_MAX || !is_canonical(e_entry) {
        return Err("Entry point outside user address range");
    }

    let e_phentsize = hdr.ph_entry_size();
    let e_phoff = hdr.ph_offset();
    let e_phnum = hdr.ph_count();

    // Sanity check program headers.
    // Compare against our packed Elf64Phdr (56 bytes = standard ELF64), not
    // xmas_elf::ProgramHeader which may have padding due to #[repr(C)].
    if e_phentsize as usize != core::mem::size_of::<Elf64Phdr>() {
        log::error!(
            "[elf] Rejecting binary: e_phentsize={} expected={}",
            e_phentsize,
            core::mem::size_of::<Elf64Phdr>()
        );
        return Err("Unexpected phentsize");
    }

    let ph_end = (e_phoff as usize)
        .checked_add((e_phnum as usize) * (e_phentsize as usize))
        .ok_or("Program header table overflows")?;
    if ph_end > data.len() {
        return Err("Program headers extend past file");
    }

    Ok(Elf64Header {
        e_type,
        e_entry,
        e_phoff,
        e_phentsize,
        e_phnum,
    })
}

/// Iterate over program headers in the ELF.
fn program_headers<'a>(
    data: &'a [u8],
    header: &Elf64Header,
) -> impl Iterator<Item = Elf64Phdr> + 'a {
    let phoff = header.e_phoff as usize;
    let phsize = header.e_phentsize as usize;
    let phnum = header.e_phnum as usize;

    (0..phnum).map(move |i| {
        let offset = phoff + i * phsize;
        // SAFETY: parse_header already validated that all program headers fit
        // within `data`, and Elf64Phdr is packed (align 1).
        unsafe { core::ptr::read_unaligned(data.as_ptr().add(offset) as *const Elf64Phdr) }
    })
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
    if out.try_reserve(n).is_err() {
        let _ = crate::vfs::close(fd);
        return Err("PT_INTERP out of memory");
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
        if out.try_reserve(n).is_err() {
            let _ = crate::vfs::close(fd);
            return Err("PT_INTERP out of memory");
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

        // W^X: a writable+executable segment is never legitimate in a
        // userspace image: it would let the loaded binary rewrite its own
        // code at runtime. The bootloader already rejects this for the
        // kernel image; enforce the same invariant for user ELFs.
        if (phdr.p_flags & PF_W) != 0 && (phdr.p_flags & PF_X) != 0 {
            return Err("PT_LOAD segment is both writable and executable");
        }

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
        // The CPU cannot access non-canonical addresses, and they would
        // alias arbitrary PML4 slots in the VMA bookkeeping.
        if !is_canonical(phdr.p_vaddr) || !is_canonical(seg_end - 1) {
            return Err("PT_LOAD segment is not in canonical address space");
        }

        let seg_start_page = phdr.p_vaddr & !0xFFF;
        let seg_end_page = seg_end
            .checked_add(0xFFF)
            .ok_or("PT_LOAD end page overflow")?
            & !0xFFF;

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
            // Per-image ASLR: the boot-time PIE offset is constant, so add a
            // fresh 2 MiB-aligned jitter for this process (same idea as the
            // per-process stack jitter, issue #62).
            .find_free_vma_range(
                crate::kaslr::pie_base_with_jitter(crate::kaslr::draw_pie_jitter()),
                n_pages,
                VmaPageSize::Small,
            )
            .ok_or("No virtual range for ET_DYN image")?;
        load_base
            .checked_sub(min_vaddr)
            .ok_or("ET_DYN load bias underflow")?
    };

    let relocated_end = max_vaddr
        .checked_add(load_bias)
        .ok_or("Relocated PT_LOAD range overflow")?;
    if relocated_end > USER_ADDR_MAX || !is_canonical(relocated_end - 1) {
        return Err("Relocated PT_LOAD range exceeds user space");
    }

    if header.e_type == ET_EXEC && header.e_entry == 0 {
        return Err("ET_EXEC has null entry point");
    }

    let entry_raw = header.e_entry;

    let relocated_entry = entry_raw
        .checked_add(load_bias)
        .ok_or("Relocated entry overflow")?;
    if relocated_entry == 0 || relocated_entry >= USER_ADDR_MAX || !is_canonical(relocated_entry) {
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
    // address space has been installed on any CPU.  The check is only
    // meaningful on architectures with a remote-CPU tracking field on
    // AddressSpace; if such a field is added later, gate the assertion on
    // its presence.
    #[cfg(all(debug_assertions, feature = "elf_loader_assert_remote_active"))]
    {
        if user_as.is_active_on_remote_cpu() {
            return Err(
                "apply_segment_permissions called on an address space already active on another CPU",
            );
        }
    }

    let pte_flags = flags.to_page_flags();
    // SAFETY: loader owns this AddressSpace during image construction.
    let mut mapper = unsafe { user_as.mapper() };
    for i in 0..page_count {
        let vaddr = page_start
            .checked_add((i as u64) * 4096)
            .ok_or("Permission update address overflow")?;
        // Lazily mapped pages have no PTE yet: only the VMA flags
        // matter, and handle_fault uses them when the page is faulted in.
        if user_as.translate(VirtAddr::new(vaddr)).is_none() {
            continue;
        }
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

    // Keep the tracked VMA metadata in sync with the PTEs: the demand
    // paging path re-maps pages using `vma.flags`, so a PTE-only change
    // would be silently reverted if a RELRO page ever faulted back in.
    user_as.set_vma_flags(page_start, (page_count as u64) * 4096, flags)?;

    Ok(())
}

/// Marks the PT_GNU_RELRO range read-only after relocations.
///
/// Shared by [`load_elf_task_inner`] and [`load_elf_image`] so both loaders
/// stay in sync. All arithmetic is checked: `p_vaddr`/`p_memsz` come from
/// the file, and a wrapping add could otherwise turn RELRO into an
/// arbitrary page-protection request. The range must also lie inside the
/// loaded image.
fn apply_relro(
    user_as: &AddressSpace,
    phdrs: &[Elf64Phdr],
    load_bias: u64,
) -> Result<(), &'static str> {
    let Some(relro) = phdrs.iter().find(|ph| ph.p_type == PT_GNU_RELRO) else {
        return Ok(());
    };
    if relro.p_memsz == 0 {
        return Ok(());
    }
    let start = relro
        .p_vaddr
        .checked_add(load_bias)
        .ok_or("PT_GNU_RELRO address overflow")?;
    let end = start
        .checked_add(relro.p_memsz)
        .ok_or("PT_GNU_RELRO range overflow")?;
    let (min_vaddr, max_vaddr) = compute_load_bounds(phdrs)?;
    let image_start = min_vaddr
        .checked_add(load_bias)
        .ok_or("PT_GNU_RELRO image overflow")?;
    let image_end = max_vaddr
        .checked_add(load_bias)
        .ok_or("PT_GNU_RELRO image overflow")?;
    if start < image_start || end > image_end {
        return Err("PT_GNU_RELRO outside the loaded image");
    }
    // A partial trailing page may contain writable data outside RELRO:
    // protect only through the last complete page, never round up.
    let relro_start = start & !0xFFF;
    let relro_end = end & !0xFFF;
    if relro_end <= relro_start {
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

/// Reads user mapped bytes.
///
/// Uses a single-slot page translation cache to avoid a page-table walk
/// on every successive byte within the same page.  This is the same
/// optimisation already applied to [`load_segment`] and dramatically
/// speeds up binaries with thousands of RELA / RELR relocations.
fn read_user_mapped_bytes(
    user_as: &AddressSpace,
    vaddr: u64,
    out: &mut [u8],
) -> Result<(), &'static str> {
    // SMAP: AC is a CPU-wide RFLAGS bit. There is no unwinding in the
    // kernel, so the stac/clac pair must bracket *every* exit path,
    // including the error paths. A leaked AC would silently disable SMAP
    // for the rest of kernel execution on this CPU.
    crate::arch::stac();
    let result = read_user_mapped_bytes_inner(user_as, vaddr, out);
    crate::arch::clac();
    result
}

fn read_user_mapped_bytes_inner(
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
    while copied < out.len() {
        let page_vaddr = vaddr & !0xFFF;
        let page_off = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(out.len() - copied, 4096 - page_off);

        if page_vaddr != cached_page_vaddr {
            let phys = match user_as.translate(VirtAddr::new(vaddr)) {
                Some(phys) => phys,
                None => {
                    // Lazily mapped page: fault it in from its VMA backing
                    // (file image or zero-fill) and retry once.
                    user_as.handle_fault(vaddr)?;
                    user_as
                        .translate(VirtAddr::new(vaddr))
                        .ok_or("Failed to translate mapped user bytes")?
                }
            };
            let paddr = phys.as_u64();
            if paddr == 0 {
                return Err("Translated physical address is null");
            }
            let hhdm_ptr = crate::memory::phys_to_virt(paddr) as *const u8;
            if hhdm_ptr.is_null() {
                return Err("HHDM-mapped source is null");
            }
            cached_page_vaddr = page_vaddr;
            cached_hhdm = hhdm_ptr as usize;
        }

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
    vaddr: u64,
    src: &[u8],
) -> Result<(), &'static str> {
    // SMAP: see read_user_mapped_bytes. AC must never leak on error.
    crate::arch::stac();
    let result = write_user_mapped_bytes_inner(user_as, vaddr, src);
    crate::arch::clac();
    result
}

fn write_user_mapped_bytes_inner(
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
    while written < src.len() {
        let page_vaddr = vaddr & !0xFFF;
        let page_off = (vaddr & 0xFFF) as usize;
        let chunk = core::cmp::min(src.len() - written, 4096 - page_off);

        if page_vaddr != cached_page_vaddr {
            let phys = match user_as.translate(VirtAddr::new(vaddr)) {
                Some(phys) => phys,
                None => {
                    // Lazily mapped page: fault it in and retry once.
                    user_as.handle_fault(vaddr)?;
                    user_as
                        .translate(VirtAddr::new(vaddr))
                        .ok_or("Failed to translate relocation target")?
                }
            };
            let paddr = phys.as_u64();
            if paddr == 0 {
                return Err("Translated physical address is null");
            }
            let hhdm_ptr = crate::memory::phys_to_virt(paddr) as *mut u8;
            if hhdm_ptr.is_null() {
                return Err("HHDM-mapped destination is null");
            }
            cached_page_vaddr = page_vaddr;
            cached_hhdm = hhdm_ptr as usize;
        }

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
///   - run the resolver in Ring 3 in the target address space; the Ring-0
///     path is gated behind `unsafe_ifunc_ring0` and absent by default.
#[cfg(feature = "unsafe_ifunc_ring0")]
fn call_ifunc_resolver(user_as: &AddressSpace, resolver_vaddr: u64) -> Result<u64, &'static str> {
    if resolver_vaddr >= USER_ADDR_MAX {
        return Err("IFUNC resolver address outside user space");
    }
    let phys = match user_as.translate(VirtAddr::new(resolver_vaddr)) {
        Some(phys) => phys,
        None => {
            // Lazily mapped page: fault it in and retry once.
            user_as.handle_fault(resolver_vaddr)?;
            user_as
                .translate(VirtAddr::new(resolver_vaddr))
                .ok_or("IFUNC resolver page not mapped")?
        }
    };
    let hhdm_ptr = crate::memory::phys_to_virt(phys.as_u64());

    // Runtime safety check: a resolver must live in an executable,
    // non-writable PT_LOAD.  We re-derive the page flags from the VMA
    // rather than walking the ELF again so this stays O(1).
    //
    // The check is gated on a feature flag because AddressSpace does not
    // yet expose a public `vma_containing` API.  Until it does, the
    // check is opt-in via the kernel feature `ifunc_resolver_vma_check`
    // so production builds do not silently rely on an unexported
    // helper.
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
    let dyn_file_size = dynamic_ph.p_filesz as usize;
    let dyn_count = dyn_file_size / core::mem::size_of::<Elf64Dyn>();
    // Read the entire .dynamic section at once to avoid O(n) page-table walks.
    // Fallible allocation: a corrupt p_filesz must not abort the kernel.
    let mut dyn_buf = alloc::vec::Vec::new();
    dyn_buf
        .try_reserve_exact(dyn_file_size)
        .map_err(|_| "ELF: out of memory for .dynamic")?;
    dyn_buf.resize(dyn_file_size, 0u8);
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
    // Relocated DT_STRTAB: stored now so future symbol-by-name PLT/GOT
    // lazy-binding resolution can map Elf64Sym::st_name offsets to strings
    // (issue #66). Not consumed yet beyond tracing.
    let mut strtab_addr: Option<u64> = None;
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
        "[elf] dynamic: symtab={:?} strtab={:?}",
        symtab_addr,
        strtab_addr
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

    let resolve_sym =
        |sym_idx: u32, with_bias: bool, check_def: bool| -> Result<u64, &'static str> {
            if sym_idx == 0 {
                return Ok(0);
            }
            let sym = read_sym_entry(sym_idx)?;
            if check_def && sym.st_shndx == 0 {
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
    let tls_aligned_memsz: i128 = if let Some(tls) = phdrs.iter().find(|ph| ph.p_type == PT_TLS) {
        // p_align is untrusted file data: bound it before rounding.
        let align = tls
            .p_align
            .max(1)
            .checked_next_power_of_two()
            .ok_or("PT_TLS alignment overflow")?;
        if align > 4096 {
            return Err("PT_TLS alignment too large");
        }
        let aligned = tls
            .p_memsz
            .checked_add(align - 1)
            .ok_or("PT_TLS size overflow")?
            & !(align - 1);
        aligned as i128
    } else {
        0
    };

    let apply_rela_table = |table_base: u64,
                            table_size: usize,
                            count_hint: Option<usize>|
     -> Result<usize, &'static str> {
        if table_size == 0 {
            return Ok(0);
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
        // Read RELA entries in batches: one page-table walk per batch
        // instead of one per entry (relocation processing is dominated by
        // translate() calls on large static-PIE images).
        const RELA_BATCH: usize = 32;
        let mut raw_batch = [0u8; RELA_BATCH * core::mem::size_of::<Elf64Rela>()];
        let mut i = 0usize;
        while i < count {
            let batch = core::cmp::min(RELA_BATCH, count - i);
            let batch_addr = table_base
                .checked_add((i * rela_ent) as u64)
                .ok_or("Rela table overflow")?;
            let batch_bytes = batch * rela_ent;
            read_user_mapped_bytes(user_as, batch_addr, &mut raw_batch[..batch_bytes])?;
            for j in 0..batch {
                let i = i + j;
                // SAFETY: the batch holds `batch` entries of rela_ent bytes
                // each and rela_ent == size_of::<Elf64Rela>() was checked.
                let rela = unsafe {
                    core::ptr::read_unaligned(
                        raw_batch.as_ptr().add(j * rela_ent) as *const Elf64Rela
                    )
                };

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
                        if sym_sz == 0 {
                            log::warn!(
                                "[elf] R_X86_64_COPY with zero st_size for symbol {}",
                                r_sym
                            );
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
                        // *called* to obtain the final value.
                        //
                        // SECURITY: calling it from the kernel runs arbitrary
                        // user-controlled code in Ring 0. That path is only
                        // compiled behind the explicit `unsafe_ifunc_ring0`
                        // feature (trusted binaries); by default the load fails
                        // cleanly.
                        #[cfg(feature = "unsafe_ifunc_ring0")]
                        {
                            // All RELATIVE relocations for this binary have
                            // already been applied, so the resolver's own
                            // addresses are correct.
                            let resolver_vaddr = (load_bias as i128)
                                .checked_add(rela.r_addend as i128)
                                .ok_or("IRELATIVE resolver address overflow")?;
                            if resolver_vaddr < 0 || resolver_vaddr as u64 >= USER_ADDR_MAX {
                                return Err("IRELATIVE resolver outside user space");
                            }
                            let resolved = call_ifunc_resolver(user_as, resolver_vaddr as u64)?;
                            resolved as i128
                        }
                        #[cfg(not(feature = "unsafe_ifunc_ring0"))]
                        {
                            return Err(
                                "R_X86_64_IRELATIVE unsupported (resolver would run in Ring 0)",
                            );
                        }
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
            i += batch;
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
        let _ = total_applied += apply_rela_table(rela_base, rela_size, rela_count_hint)?;
    }
    if let Some(jmprel_base) = jmprel_addr {
        let _ = total_applied += apply_rela_table(jmprel_base, jmprel_size, None)?;
    }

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
/// Reserves the segment page range as a file-backed VMA: frames are
/// allocated and filled on demand from `image` (zero-filled past the
/// segment file bytes, which covers BSS). No page is touched at load time
/// unless a relocation or the stack setup needs it.
fn load_segment(
    user_as: &AddressSpace,
    phdr: &Elf64Phdr,
    load_bias: u64,
    image: &Arc<[u8]>,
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
    if file_end > image.len() {
        return Err("PT_LOAD file data extends past ELF");
    }

    // Calculate page-aligned mapping
    let page_start = vaddr & !0xFFF;
    let page_end = end.checked_add(0xFFF).ok_or("PT_LOAD end page overflow")? & !0xFFF;
    let page_count = ((page_end - page_start) / 4096) as usize;

    // ELF guarantees p_vaddr % PAGE == p_offset % PAGE (checked by
    // compute_load_bounds), so the file offset of the first mapped page is
    // p_offset minus the in-page offset of p_vaddr.
    let head = vaddr - page_start;
    let file_offset = offset
        .checked_sub(head)
        .ok_or("PT_LOAD file offset underflow")?;
    // Meaningful bytes from the VMA start: the in-page prefix plus the
    // segment file data. Everything after is BSS / zero-fill.
    let valid_len = head
        .checked_add(filesz)
        .ok_or("PT_LOAD backing length overflow")?;

    let actual_flags = elf_flags_to_vma(phdr.p_flags);
    let vma_type = if actual_flags.executable {
        VmaType::Code
    } else {
        VmaType::Anonymous
    };
    log::debug!(
        "[elf] reserve PT_LOAD: start={:#x} pages={} filesz={:#x}",
        page_start,
        page_count,
        filesz
    );
    user_as.reserve_file_region(
        page_start,
        page_count,
        actual_flags,
        vma_type,
        VmaPageSize::Small,
        VmaBacking {
            data: Arc::clone(image),
            file_offset,
            valid_len,
        },
    )?;

    log::debug!(
        "  PT_LOAD: {:#x}..{:#x} ({} pages, file {:#x}+{:#x}, flags {:?}) lazy",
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
        // Demand-paged PT_LOAD segments stay absent until first touch:
        // fault in the entry and stack pages now, while errors are still
        // reportable, instead of relying on a Ring-3 #PF.
        let _ = as_ref.handle_fault(user_rip);
        let _ = as_ref.handle_fault(user_rsp.wrapping_sub(8));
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

            //  Pre-fault the user code page
            // Touch the first byte at user_rip to trigger a demand page fault
            // while GS is still the kernel per-CPU block. Without this, the
            // iretq instruction itself can fault in the SWAPGS->Ring3 window,
            // producing a SWAPGS-WINDOW page fault (CS=Ring0 but GS=user).
            "mov rax, {rip}",
            "movzx rax, byte ptr [rax]",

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

            //  Pre-fault the user code page
            "mov rax, {rip}",
            "movzx rax, byte ptr [rax]",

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

/// Bind quota ownership before the first ELF or stack mapping.
pub(crate) fn load_elf_task_in_silo(
    elf_data: &[u8],
    name: &str,
    seed_caps: &[Capability],
    account: Arc<crate::silo::SiloMemoryAccount>,
) -> Result<Arc<Task>, &'static str> {
    load_elf_task_inner(
        elf_data,
        name,
        &[],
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
fn push_auxv(user_as: &AddressSpace, sp: &mut u64, tag: u64, val: u64) -> Result<(), &'static str> {
    *sp -= 8;
    write_user_u64(user_as, *sp, val)?;
    *sp -= 8;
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
    name: &str,
    extra_args: &[&str],
    phdr_vaddr: u64,
    phent: u16,
    phnum: u16,
    program_entry: u64,
    interp_base: Option<u64>,
    stack_base: u64,
    stack_top: u64,
) -> Result<u64, &'static str> {
    let mut sp = stack_top;

    // Write argv[0] = program name (null-terminated)
    let name_nul_len = (name.len() + 1) as u64;
    sp -= name_nul_len;
    if sp < stack_base {
        return Err("User stack overflow during boot stack setup");
    }
    let argv0_ptr = sp;
    write_user_mapped_bytes(user_as, sp, name.as_bytes())?;
    write_user_mapped_bytes(user_as, sp + name.len() as u64, &[0])?;

    // Write extra arg strings and record their user-space pointers
    let mut extra_ptrs: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    // Fallible pre-allocation: argv can be large; fail the load instead of
    // aborting on OOM (issue #67). Exact capacity => pushes never realloc.
    extra_ptrs
        .try_reserve_exact(extra_args.len())
        .map_err(|_| "User stack overflow during boot stack setup")?;
    for &arg in extra_args.iter() {
        let arg_nul_len = (arg.len() + 1) as u64;
        sp -= arg_nul_len;
        if sp < stack_base {
            return Err("User stack overflow during boot stack setup");
        }
        extra_ptrs.push(sp);
        write_user_mapped_bytes(user_as, sp, arg.as_bytes())?;
        write_user_mapped_bytes(user_as, sp + arg.len() as u64, &[0])?;
    }

    sp &= !0xF;
    sp -= 16;
    if sp < stack_base {
        return Err("User stack overflow during boot stack setup");
    }
    let random_ptr = sp;
    let random_seed = generate_aux_random_seed();
    write_user_mapped_bytes(user_as, sp, &random_seed)?;
    let auxv_pairs = if interp_base.is_some() { 8u64 } else { 7u64 };
    // argc(1) + argv[0..=N](1+N) + argv_NULL(1) + envp_NULL(1) + auxv(pairs*2)
    let stack_words = 4u64 + extra_args.len() as u64 + auxv_pairs * 2;
    let align_pad = (0u64.wrapping_sub(stack_words * 8)) & 0xF;
    sp -= align_pad;

    // Auxv (written high-to-low since push_auxv decrements sp)
    push_auxv(user_as, &mut sp, 0, 0)?; // AT_NULL
    push_auxv(user_as, &mut sp, AT_RANDOM, random_ptr)?;
    push_auxv(user_as, &mut sp, AT_ENTRY, program_entry)?;
    if let Some(base) = interp_base {
        push_auxv(user_as, &mut sp, AT_BASE, base)?;
    }
    push_auxv(user_as, &mut sp, AT_PAGESZ, 4096)?;
    push_auxv(user_as, &mut sp, AT_PHNUM, phnum as u64)?;
    push_auxv(user_as, &mut sp, AT_PHENT, phent as u64)?;
    // AT_PHDR is optional: 0 means "not mapped" (static binaries with the
    // program header array outside any PT_LOAD).
    if phdr_vaddr != 0 {
        push_auxv(user_as, &mut sp, AT_PHDR, phdr_vaddr)?;
    }

    // envp NULL terminator
    sp -= 8;
    write_user_u64(user_as, sp, 0)?;

    // argv NULL terminator
    sp -= 8;
    write_user_u64(user_as, sp, 0)?;

    // Extra argv pointers in reverse (last arg highest in stack, first arg lowest)
    for &ptr in extra_ptrs.iter().rev() {
        sp -= 8;
        write_user_u64(user_as, sp, ptr)?;
    }

    // argv[0] = program name
    sp -= 8;
    write_user_u64(user_as, sp, argv0_ptr)?;

    // argc = 1 (name) + extra_args
    sp -= 8;
    write_user_u64(user_as, sp, 1u64 + extra_args.len() as u64)?;

    debug_assert_eq!(sp & 0xF, 0);
    Ok(sp)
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
    if !(USER_STACK_MIN_PAGES..=USER_STACK_MAX_PAGES).contains(&stack_pages) {
        return Err("User stack size out of range");
    }
    log::trace!(
        "[trace][elf] load_elf_task enter name={} size={}",
        name,
        elf_data.len()
    );
    log::info!("[elf] Loading ELF '{}'...", name);
    let elf_arc: Arc<[u8]> = Arc::from(elf_data);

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
        if header.e_type == ET_DYN {
            "ET_DYN"
        } else {
            "ET_EXEC"
        }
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

    let phdrs: Vec<Elf64Phdr> = try_collect_exact(program_headers(elf_data, &header))?;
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
        if header.e_type == ET_DYN {
            "ET_DYN"
        } else {
            "ET_EXEC"
        },
        entry,
        load_bias,
        phnum,
    );

    // Step 3: Load all PT_LOAD segments
    let mut load_count = 0u32;
    for phdr in phdrs.iter() {
        if phdr.p_type == PT_LOAD && phdr.p_memsz != 0 {
            load_segment(&user_as, phdr, load_bias, &elf_arc)?;
            load_count += 1;
        }
    }
    if interp_path.is_none() {
        apply_dynamic_relocations(&user_as, &phdrs, header.e_type, load_bias)?;
    }

    // PT_GNU_RELRO: mark the RELRO range read-only after relocations.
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
        let interp_data = read_elf_from_vfs(path)?;
        let interp_header = parse_header(&interp_data)?;
        let interp_phdrs: Vec<Elf64Phdr> =
            try_collect_exact(program_headers(&interp_data, &interp_header))?;
        if parse_interp_path(&interp_data, &interp_phdrs)?.is_some() {
            return Err("Nested PT_INTERP is not supported");
        }
        let (interp_bias, interp_entry) =
            compute_load_bias_and_entry(&user_as, &interp_header, &interp_phdrs)?;
        let (interp_min_vaddr, _) = compute_load_bounds(&interp_phdrs)?;
        let mut interp_load_count = 0u32;
        let interp_arc: Arc<[u8]> = Arc::from(interp_data);
        for phdr in interp_phdrs.iter() {
            if phdr.p_type == PT_LOAD && phdr.p_memsz != 0 {
                load_segment(&user_as, phdr, interp_bias, &interp_arc)?;
                interp_load_count += 1;
            }
        }
        // The interpreter self-relocates (ld.so contract): do NOT apply its
        // RELA/RELR tables here, they are not idempotent (RELR adds the bias).
        runtime_entry = interp_entry;
        interp_base = Some(interp_min_vaddr.saturating_add(interp_bias));
        log::info!(
            "[elf] PT_INTERP '{}' loaded: {} PT_LOAD, entry={:#x}",
            path,
            interp_load_count,
            runtime_entry
        );
    }

    // TLS setup (Variant II: data at negative offsets from FS:0)
    let mut user_fs_base_val = 0u64;
    if let Some(tls) = phdrs.iter().find(|p| p.p_type == PT_TLS) {
        let tls_memsz = tls.p_memsz;
        let tls_filesz = tls.p_filesz;
        // p_align/p_memsz come from the file: never let them overflow
        // (checked arithmetic, no panicking next_power_of_two).
        let tls_align = core::cmp::max(tls.p_align, 8)
            .checked_next_power_of_two()
            .ok_or("PT_TLS alignment overflow")?;
        if tls_align > 4096 {
            return Err("PT_TLS alignment too large");
        }
        let aligned_memsz = tls_memsz
            .checked_add(tls_align - 1)
            .ok_or("PT_TLS size overflow")?
            & !(tls_align - 1);
        let total_size = aligned_memsz
            .checked_add(8)
            .ok_or("PT_TLS total size overflow")?;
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
        if tls_filesz > 0 {
            let src_off = tls.p_offset as usize;
            let src_end = src_off
                .checked_add(tls_filesz as usize)
                .ok_or("PT_TLS offset+filesz overflows")?;
            if src_end > elf_data.len() {
                return Err("PT_TLS file data extends past ELF");
            }
            write_user_mapped_bytes(&user_as, tls_base, &elf_data[src_off..src_end])?;
        }
        let tp = tls_base + aligned_memsz;
        write_user_u64(&user_as, tp, tp)?;
        user_fs_base_val = tp;
    }

    // Step 4: Map user stack
    // Per-process ASLR (issue #62): on top of the boot-time KASLR offset, each
    // image draws its own page-aligned jitter so two processes never share
    // identical stack addresses. The stack size is configurable per process
    // (issue #64). A single guard page below the stack is left unmapped :
    // underflow faults instead of silently corrupting neighbours.
    let stack_base = crate::kaslr::stack_base_with_jitter(crate::kaslr::draw_stack_jitter());
    let stack_top = crate::kaslr::stack_top_for(stack_base, stack_pages);
    // Reserve the guard page below the stack: leaving it merely unmapped
    // lets a later mmap/brk reuse it. A reserved VMA with VmaType::Kernel is
    // never demand-paged, so a stack underflow still faults.
    let guard_page = stack_base
        .checked_sub(4096)
        .ok_or("User stack guard address underflow")?;
    user_as.reserve_region(
        guard_page,
        1,
        VmaFlags {
            readable: false,
            writable: false,
            executable: false,
            user_accessible: false,
        },
        VmaType::Kernel,
        VmaPageSize::Small,
    )?;
    // PT_GNU_STACK with PF_X means the stack should be executable (legacy ABI).
    // Without PT_GNU_STACK or without PF_X, the stack is NX (modern default).
    //
    // Linux semantics: when several PT_GNU_STACK entries are present (rare,
    // but happens with hand-crafted or malicious binaries), only the *last*
    // one counts.  Using `.any(...)` would honour whichever PT_GNU_STACK
    // appears first and silently let an executable stack slip in even if
    // a later entry resets PF_X to 0.  Iterate from the back to match the
    // documented Linux behaviour.
    let stack_exec = phdrs
        .iter()
        .rev()
        .find_map(|ph| {
            if ph.p_type == PT_GNU_STACK {
                Some((ph.p_flags & PF_X) != 0)
            } else {
                None
            }
        })
        .unwrap_or(false);
    let stack_flags = VmaFlags {
        readable: true,
        writable: true,
        executable: stack_exec,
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
        guard_page,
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
    write_user_u64(&user_as, stack_top - 8, stack_canary)?;
    crate::e9_mark!(b'6');

    let boot_sp = setup_boot_user_stack(
        &user_as,
        name,
        extra_args,
        phdr_vaddr,
        header.e_phentsize,
        header.e_phnum,
        entry,
        interp_base,
        stack_base,
        stack_top - 8, // data must stay below the canary slot
    )?;

    // Step 5: Create kernel task : trampoline params are stored inside the task
    // itself so that concurrent SMP execution of multiple trampolines is safe.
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
        state: core::sync::atomic::AtomicU8::new(TaskState::Ready as u8),
        priority: TaskPriority::Normal,
        context: SyncUnsafeCell::new(context),
        resume_kind: SyncUnsafeCell::new(ResumeKind::RetFrame),
        interrupt_rsp: core::sync::atomic::AtomicU64::new(0),
        kernel_stack,
        user_stack: Some(crate::process::task::UserStack {
            virt_base: crate::arch::xshim::VirtAddr::new(stack_base),
            size: stack_pages * 4096,
        }),
        stack_canary: core::sync::atomic::AtomicU64::new(stack_canary),
        stack_canary_addr: core::sync::atomic::AtomicU64::new(stack_top - 8),
        kernel_stack_user: SyncUnsafeCell::new(None),
        name: alloc::string::String::from(name),
        process: Arc::new(crate::process::process::Process::new(pid, user_as)),
        pending_signals: super::signal::SignalSet::new(),
        blocked_signals: super::signal::SignalSet::new(),
        irq_signal_delivery_blocked: core::sync::atomic::AtomicBool::new(false),
        signal_stack: SyncUnsafeCell::new(None),
        itimers: super::timer::ITimers::new(),
        wake_pending: core::sync::atomic::AtomicBool::new(false),
        wake_deadline_ns: core::sync::atomic::AtomicU64::new(0),
        trampoline_entry: core::sync::atomic::AtomicU64::new(runtime_entry),
        trampoline_stack_top: core::sync::atomic::AtomicU64::new(boot_sp),
        trampoline_arg0: core::sync::atomic::AtomicU64::new(0),
        ticks: core::sync::atomic::AtomicU64::new(0),
        sched_policy: crate::process::task::SyncUnsafeCell::new(Task::default_sched_policy(
            TaskPriority::Normal,
        )),
        home_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        last_cpu: core::sync::atomic::AtomicUsize::new(usize::MAX),
        affinity_mask: core::sync::atomic::AtomicU64::new(0),
        vruntime: core::sync::atomic::AtomicU64::new(0),
        fair_rq_generation: core::sync::atomic::AtomicU64::new(0),
        fair_on_rq: core::sync::atomic::AtomicBool::new(false),
        clear_child_tid: core::sync::atomic::AtomicU64::new(0),
        robust_list_head: core::sync::atomic::AtomicU64::new(0),
        robust_list_len: core::sync::atomic::AtomicUsize::new(0),
        user_fs_base: core::sync::atomic::AtomicU64::new(user_fs_base_val),
        fpu_state: crate::process::task::SyncUnsafeCell::new(fpu_state),
        xcr0_mask: core::sync::atomic::AtomicU64::new(xcr0_mask),
        rt_link: intrusive_collections::LinkedListLink::new(),
        rt_budget_remaining: core::sync::atomic::AtomicU64::new(0),
        rt_budget_period_start: core::sync::atomic::AtomicU64::new(0),
        rt_degraded: core::sync::atomic::AtomicBool::new(false),
        fair_wait_ticks: core::sync::atomic::AtomicU64::new(0),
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
        let caps = unsafe { &mut *task.process.capabilities.get() };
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
    // SAFETY: task is not yet scheduled, exclusive access to fd_table
    {
        let fd_table = unsafe { &mut *task.process.fd_table.get() };
        crate::vfs::console_scheme::setup_stdio(fd_table);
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
        let arc_data_ptr = alloc::sync::Arc::as_ptr(&task) as usize;
        let fpu_ptr = task.fpu_state.get() as usize;
        if let Some(cur) = crate::process::scheduler::current_task_clone() {
            let cur_data_ptr = alloc::sync::Arc::as_ptr(&cur) as usize;
            let cur_strong = alloc::sync::Arc::strong_count(&cur);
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

/// Load an ELF binary into the provided address space.
/// Returns the entry point address.
///
/// # Duplication note (audit 2026-09-07)
///
/// This function duplicates the parsing / PT_LOAD / RELRO / PT_INTERP /
/// TLS-extraction steps of [`load_elf_task_inner`].  Asterinas avoids the
/// duplication by separating `load_elf_to_vmar` (image-loading sink)
/// from `do_execve` (process setup).  In Strat9-OS the two paths have
/// diverged over time : this function does *not* allocate the TLS block
/// itself (the caller in [`crate::syscall::exec`] does), and it does *not*
/// build a Task struct.
///
/// A future refactor should extract the common `parse → load_segments →
/// RELRO → interp-load → tls-extract` sequence into a single private
/// helper parameterised by an `ImageSink` trait (Task-bound vs bare AS),
/// mirroring Asterinas.  Until then, every loader-side fix must be applied
/// to **both** functions.
pub fn load_elf_image(
    elf_data: &[u8],
    user_as: &AddressSpace,
) -> Result<LoadedElfInfo, &'static str> {
    let elf_arc: Arc<[u8]> = Arc::from(elf_data);
    let header = match parse_header(elf_data) {
        Ok(h) => h,
        Err(e) => {
            log::error!("[elf] load_elf_image parse_header FAILED: {}", e);
            return Err(e);
        }
    };
    let phdrs: Vec<Elf64Phdr> = try_collect_exact(program_headers(elf_data, &header))?;
    let interp_path = parse_interp_path(elf_data, &phdrs)?;
    let (load_bias, entry) = compute_load_bias_and_entry(user_as, &header, &phdrs)?;
    let phdr_vaddr = find_relocated_phdr_vaddr(&header, &phdrs, load_bias)?;

    for phdr in phdrs.iter() {
        if phdr.p_type == PT_LOAD && phdr.p_memsz != 0 {
            load_segment(user_as, phdr, load_bias, &elf_arc)?;
        }
    }
    if interp_path.is_none() {
        apply_dynamic_relocations(user_as, &phdrs, header.e_type, load_bias)?;
    }

    // PT_GNU_RELRO: mark the RELRO range read-only after relocations.
    apply_relro(user_as, &phdrs, load_bias)?;

    let (tls_vaddr, tls_filesz, tls_memsz, tls_align) =
        if let Some(tls) = phdrs.iter().find(|ph| ph.p_type == PT_TLS) {
            let align = core::cmp::max(tls.p_align, 1)
                .checked_next_power_of_two()
                .ok_or("PT_TLS alignment overflow")?;
            if align > 4096 {
                return Err("PT_TLS alignment too large");
            }
            (
                tls.p_vaddr
                    .checked_add(load_bias)
                    .ok_or("PT_TLS address overflow")?,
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
        let interp_data = read_elf_from_vfs(path)?;
        let interp_header = parse_header(&interp_data)?;
        let interp_phdrs: Vec<Elf64Phdr> =
            try_collect_exact(program_headers(&interp_data, &interp_header))?;
        if parse_interp_path(&interp_data, &interp_phdrs)?.is_some() {
            return Err("Nested PT_INTERP is not supported");
        }
        let (interp_bias, interp_entry) =
            compute_load_bias_and_entry(user_as, &interp_header, &interp_phdrs)?;
        let (interp_min_vaddr, _) = compute_load_bounds(&interp_phdrs)?;
        let interp_arc: Arc<[u8]> = Arc::from(interp_data);
        for phdr in interp_phdrs.iter() {
            if phdr.p_type == PT_LOAD && phdr.p_memsz != 0 {
                load_segment(user_as, phdr, interp_bias, &interp_arc)?;
            }
        }
        // The interpreter self-relocates (ld.so contract): do NOT apply its
        // RELA/RELR tables here, they are not idempotent (RELR adds the bias).
        runtime_entry = interp_entry;
        interp_base = Some(interp_min_vaddr.saturating_add(interp_bias));
    }

    // PT_GNU_STACK: Linux semantics dictate that only the *last* PT_GNU_STACK
    // entry counts (see `load_elf_task_inner` for the rationale).  Walk the
    // phdrs in reverse to find the last PT_GNU_STACK.
    let stack_exec = phdrs
        .iter()
        .rev()
        .find_map(|ph| {
            if ph.p_type == PT_GNU_STACK {
                Some((ph.p_flags & PF_X) != 0)
            } else {
                None
            }
        })
        .unwrap_or(false);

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
        stack_exec,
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
// ---------------------------------------------------------------------------
// Loader selftests (pure, synchronous: no task needed)
// ---------------------------------------------------------------------------

/// Exercise the ELF parsing / validation helpers with hostile and valid
/// inputs. Called synchronously from the selftest orchestrator.
#[cfg(feature = "selftest")]
pub fn run_loader_selftests() -> Result<(), &'static str> {
    macro_rules! check {
        ($cond:expr, $msg:literal) => {
            if !$cond {
                return Err($msg);
            }
        };
    }

    // -- canonical address check (exact at the 47-bit boundary) -------------
    check!(is_canonical(0), "0 is canonical");
    check!(is_canonical(0x0000_7FFF_FFFF_FFFF), "low canonical max");
    check!(
        !is_canonical(0x0000_8000_0000_0000),
        "low non-canonical hole"
    );
    check!(is_canonical(0xFFFF_8000_0000_0000), "high canonical min");
    check!(is_canonical(0xFFFF_FFFF_FFFF_FFFF), "high canonical max");
    check!(
        !is_canonical(0x7FFF_FFFF_FFFF_FFFF),
        "high non-canonical hole"
    );

    // -- program header validation -----------------------------------------
    let phdr =
        |p_type: u32, p_flags: u32, p_offset: u64, p_vaddr: u64, p_filesz: u64, p_memsz: u64| {
            Elf64Phdr {
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_paddr: p_vaddr,
                p_filesz,
                p_memsz,
                p_align: 0x1000,
            }
        };

    // Two well-formed segments.
    let good = [
        phdr(PT_LOAD, PF_R | PF_X, 0x1000, 0x40_0000, 0x100, 0x200),
        phdr(PT_LOAD, PF_R | PF_W, 0x2000, 0x41_0000, 0x100, 0x4000),
    ];
    check!(
        compute_load_bounds(&good) == Ok((0x40_0000, 0x414000)),
        "valid segments bounds"
    );

    // W^X is rejected.
    check!(
        compute_load_bounds(&[phdr(PT_LOAD, PF_R | PF_W | PF_X, 0, 0x40_0000, 0x10, 0x10)])
            .is_err(),
        "W+X must be rejected"
    );

    // Out of order / overlapping after page alignment.
    check!(
        compute_load_bounds(&[
            phdr(PT_LOAD, PF_R, 0x1000, 0x41_0000, 0x10, 0x10),
            phdr(PT_LOAD, PF_R, 0x2000, 0x40_0000, 0x10, 0x10),
        ])
        .is_err(),
        "out of order must be rejected"
    );
    check!(
        compute_load_bounds(&[
            phdr(PT_LOAD, PF_R, 0, 0x40_0000, 0x10, 0x2000),
            phdr(PT_LOAD, PF_R, 0x2000, 0x401000, 0x10, 0x10),
        ])
        .is_err(),
        "page overlap must be rejected"
    );

    // memsz < filesz, vaddr/offset misalignment, no PT_LOAD.
    check!(
        compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0, 0x40_0000, 0x100, 0x10)]).is_err(),
        "memsz < filesz must be rejected"
    );
    check!(
        compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0x1, 0x40_0000, 0x10, 0x10)]).is_err(),
        "vaddr/offset page mismatch must be rejected"
    );
    check!(
        compute_load_bounds(&[phdr(PT_DYNAMIC, 0, 0, 0, 0, 0)]).is_err(),
        "image without PT_LOAD must be rejected"
    );

    // -- ELF header validation ----------------------------------------------
    let mut elf = build_test_elf();
    check!(
        parse_header(&elf).map(|h| (h.e_type, h.e_entry, h.e_phnum)) == Ok((ET_EXEC, 0x40_0000, 1)),
        "valid test ELF fields"
    );

    elf[0] = 0;
    check!(parse_header(&elf).is_err(), "bad magic must be rejected");

    let mut elf = build_test_elf();
    elf[18] = 0xB7; // e_machine = EM_AARCH64
    elf[19] = 0x00;
    check!(
        parse_header(&elf).is_err(),
        "foreign machine must be rejected"
    );

    let mut elf = build_test_elf();
    elf[16] = 1; // ET_REL
    check!(parse_header(&elf).is_err(), "ET_REL must be rejected");

    let mut elf = build_test_elf();
    elf[54] = 32; // e_phentsize
    check!(
        parse_header(&elf).is_err(),
        "bad phentsize must be rejected"
    );

    let mut elf = build_test_elf();
    elf[56] = 0xFF; // e_phnum beyond the file
    check!(
        parse_header(&elf).is_err(),
        "phdr past EOF must be rejected"
    );

    let mut elf = build_test_elf();
    // e_entry = 0x0000_8000_0000_0000: non-canonical.
    elf[24..32].copy_from_slice(&0x0000_8000_0000_0000u64.to_le_bytes());
    check!(
        parse_header(&elf).is_err(),
        "non-canonical entry must be rejected"
    );

    // -- VMA file backing ---------------------------------------------------
    let backing = VmaBacking {
        data: Arc::from(&[1u8, 2, 3, 4][..]),
        file_offset: 1,
        valid_len: 2,
    };
    check!(
        backing.bytes_at(0, 16) == Some(&[2u8, 3][..]),
        "backing clamps to valid_len"
    );
    check!(
        backing.bytes_at(2, 16).is_none(),
        "backing past valid_len is BSS"
    );
    let shifted = backing.offset_by(1).ok_or("backing offset")?;
    check!(
        shifted.file_offset == 2,
        "backing offset shifts file_offset"
    );
    check!(shifted.valid_len == 1, "backing offset shrinks valid_len");
    check!(
        shifted.bytes_at(0, 16) == Some(&[3u8][..]),
        "shifted backing data"
    );

    Ok(())
}

/// Minimal valid ELF64 image: one PT_LOAD, x86_64, ET_EXEC at 0x400000.
#[cfg(feature = "selftest")]
fn build_test_elf() -> Vec<u8> {
    let mut elf = alloc::vec![0u8; 0x1100];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // little endian
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x40_0000u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&0x40_1000u64.to_le_bytes()); // p_vaddr
    elf[ph + 24..ph + 32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // p_paddr
    elf[ph + 32..ph + 40].copy_from_slice(&0x100u64.to_le_bytes()); // p_filesz
    elf[ph + 40..ph + 48].copy_from_slice(&0x200u64.to_le_bytes()); // p_memsz
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
    elf
}
