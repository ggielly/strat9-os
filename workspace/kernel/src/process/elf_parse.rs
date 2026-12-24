//! Pure ELF64 parsing / validation helpers for the Strat9-OS loader.
//!
//! Kernel-independent on purpose: this file only depends on `core`,
//! `xmas-elf` and `log`, so it is shared verbatim between the kernel
//! (`workspace/kernel/src/process/elf.rs`) and the host-side fuzz harness
//! (`tools/elf-fuzz`).

// ---------------------------------------------------------------------------
// ELF64 constants
// ---------------------------------------------------------------------------

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

// e_machine values (ELF gABI).
pub const EM_X86_64: u16 = 62;
pub const EM_RISCV: u16 = 243;

/// ELF machine of the running kernel build.
///
/// The kernel only ever executes user images built for its own
/// architecture, so the loader accepts exactly one `e_machine`:
/// `EM_RISCV` on riscv64, `EM_X86_64` everywhere else (x86_64 kernel and
/// the host-side fuzz harness).
#[cfg(target_arch = "riscv64")]
pub const NATIVE_ELF_MACHINE: u16 = EM_RISCV;
#[cfg(not(target_arch = "riscv64"))]
pub const NATIVE_ELF_MACHINE: u16 = EM_X86_64;

/// Maximum virtual address we accept for user-space mappings.
///
/// Strat9 userspace components are statically linked (no-pie) at ET_EXEC
/// 0xFFFFFFFF80000000 : the higher-half window. Each user AddressSpace owns
/// a private copy of the PML4[511] PDP (see address_space::new_user), with
/// the kernel-image slot removed, so processes can use the full canonical
/// higher-half range without touching kernel pages. The guard therefore only
/// rejects non-canonical addresses.
///
/// This is the single source of truth for the parsing code. `process::elf`
/// re-exports it and statically asserts it equals
/// `crate::memory::userslice::USER_SPACE_END` (currently `u64::MAX`).
pub const USER_ADDR_MAX: u64 = u64::MAX;

/// True if `addr` is a canonical x86_64 virtual address.
///
/// `USER_ADDR_MAX` spans the whole 64-bit range (user components live in the
/// higher half here), so it cannot reject non-canonical addresses by itself.
/// A canonical address has bits 63:47 all equal to bit 47.
///
/// NOTE: this is the x86_64 canonical rule. The riscv64 port uses Sv39 (39-bit
/// virtual addresses); the helper stays architecture-neutral because it is
/// shared with the host-side fuzz harness, and the Sv39 range is enforced by
/// the riscv paging backend when the address space is built.
#[inline]
pub fn is_canonical(addr: u64) -> bool {
    let hi = addr >> 47;
    hi == 0 || hi == 0x1_FFFF
}

/// Parsed ELF64 file header (copy-friendly, no borrows).
#[derive(Debug, Clone, Copy)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

/// Parsed ELF64 program header (copy-friendly, packed for raw byte reading).
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

// ---------------------------------------------------------------------------
// Parsing (uses xmas-elf for header validation)
// ---------------------------------------------------------------------------

/// Parse and validate the ELF64 file header from raw bytes.
///
/// Uses `xmas-elf` for magic/class/machine/version validation, then copies
/// the fields we need into a local `Copy` struct. The accepted `e_machine`
/// is the one of the running kernel build ([`NATIVE_ELF_MACHINE`]).
pub fn parse_header(data: &[u8]) -> Result<Elf64Header, &'static str> {
    parse_header_with_machine(data, NATIVE_ELF_MACHINE)
}

/// Parse and validate the ELF64 file header, requiring `expected_machine`.
///
/// Split from [`parse_header`] so the machine check can be exercised for
/// every supported architecture from the host-side fuzz harness, whichever
/// architecture the host itself is.
pub fn parse_header_with_machine(
    data: &[u8],
    expected_machine: u16,
) -> Result<Elf64Header, &'static str> {
    let elf = xmas_elf::ElfFile::new(data).map_err(|e| {
        log::error!("[elf] xmas_elf::ElfFile::new failed: {:?}", e);
        "Invalid ELF header"
    })?;

    let hdr = elf.header.pt2;

    // Reject binaries built for another architecture early.
    // Compare the raw e_machine field: it is the authority, and it keeps
    // this check independent of the xmas-elf `Machine` enum coverage.
    let machine = hdr.machine().as_machine();
    let machine_bytes = data.get(18..20).ok_or("Truncated ELF header")?;
    let raw_machine = u16::from_le_bytes([machine_bytes[0], machine_bytes[1]]);
    if raw_machine != expected_machine {
        log::error!(
            "[elf] Rejecting binary: machine={:?} (e_machine={}), expected e_machine={}",
            machine,
            raw_machine,
            expected_machine
        );
        return Err("Unsupported ELF machine");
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

    let phoff_usize = usize::try_from(e_phoff).map_err(|_| "Program header offset overflows")?;
    let ph_table_bytes = (e_phnum as usize)
        .checked_mul(e_phentsize as usize)
        .ok_or("Program header table overflows")?;
    let ph_end = phoff_usize
        .checked_add(ph_table_bytes)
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
pub fn program_headers<'a>(
    data: &'a [u8],
    header: &Elf64Header,
) -> impl Iterator<Item = Elf64Phdr> + 'a {
    let phoff = header.e_phoff as usize;
    let phsize = header.e_phentsize as usize;
    let phnum = header.e_phnum as usize;

    (0..phnum).filter_map(move |i| {
        let offset = i.checked_mul(phsize)?.checked_add(phoff)?;
        let end = offset.checked_add(phsize)?;
        if end > data.len() || phsize < core::mem::size_of::<Elf64Phdr>() {
            return None;
        }
        // SAFETY: bounds and size were validated above; Elf64Phdr is packed.
        Some(unsafe { core::ptr::read_unaligned(data.as_ptr().add(offset) as *const Elf64Phdr) })
    })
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
pub fn compute_load_bounds(phdrs: &[Elf64Phdr]) -> Result<(u64, u64), &'static str> {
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
