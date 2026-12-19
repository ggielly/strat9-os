//! Host-side harness for the kernel's pure ELF parsing / validation code.
//!
//! [`elf_parse`] is included by path, so the exact same source file that the
//! kernel loader compiles is also compiled here for unit tests and libFuzzer.

#[allow(dead_code)] // Shared file: the harness does not exercise every item.
#[path = "../../../workspace/kernel/src/process/elf_parse.rs"]
mod elf_parse;

/// Run the full parsing pipeline over `data`.
///
/// Mirrors the order used by the kernel loader: header validation first, then
/// program-header decoding, then PT_LOAD bounds computation. Any error simply
/// stops the pipeline; the harness never panics on malformed input.
pub fn run(data: &[u8]) {
    let Ok(header) = elf_parse::parse_header(data) else {
        return;
    };
    let phdrs: Vec<_> = elf_parse::program_headers(data, &header).collect();
    let _ = elf_parse::compute_load_bounds(&phdrs);
}

#[cfg(test)]
mod tests {
    use super::{
        elf_parse::{
            compute_load_bounds, is_canonical, parse_header, parse_header_with_machine,
            program_headers, Elf64Phdr, ET_EXEC, NATIVE_ELF_MACHINE, PF_R, PF_W, PF_X, PT_LOAD,
        },
        run,
    };

    /// Minimal valid ELF64 image: one PT_LOAD, x86_64, ET_EXEC at 0x400000.
    fn build_test_elf() -> Vec<u8> {
        let mut elf = vec![0u8; 0x1100];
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

    fn phdr(
        p_type: u32,
        p_flags: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
    ) -> Elf64Phdr {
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
    }

    #[test]
    fn accepts_valid_elf() {
        let elf = build_test_elf();
        let header = parse_header(&elf).expect("valid ELF must parse");
        assert_eq!(header.e_type, ET_EXEC);
        assert_eq!(header.e_entry, 0x40_0000);
        assert_eq!(header.e_phnum, 1);

        let phdrs: Vec<_> = program_headers(&elf, &header).collect();
        assert_eq!(phdrs.len(), 1);
        // Copy out of the packed struct before comparing: taking a reference
        // to a packed field is UB.
        let p_type = phdrs[0].p_type;
        assert_eq!(p_type, PT_LOAD);
        assert_eq!(compute_load_bounds(&phdrs), Ok((0x40_1000, 0x402000)));

        run(&elf);
    }

    #[test]
    fn machine_check_follows_requested_arch() {
        use super::elf_parse::{EM_RISCV, EM_X86_64};

        // The harness host is x86_64: the native check expects EM_X86_64.
        let mut elf = build_test_elf();
        assert_eq!(NATIVE_ELF_MACHINE, EM_X86_64);
        assert!(parse_header(&elf).is_ok());

        // A RISC-V image is rejected by the native check...
        elf[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
        assert!(parse_header(&elf).is_err());

        // ...but accepted when the riscv64 kernel is the one loading it.
        let header =
            parse_header_with_machine(&elf, EM_RISCV).expect("EM_RISCV must parse on riscv64");
        assert_eq!(header.e_entry, 0x40_0000);
        let phdrs: Vec<_> = program_headers(&elf, &header).collect();
        assert_eq!(compute_load_bounds(&phdrs), Ok((0x40_1000, 0x402000)));

        // And vice versa: an x86_64 image is not accepted as RISC-V.
        let elf = build_test_elf();
        assert!(parse_header_with_machine(&elf, EM_RISCV).is_err());
    }

    #[test]
    fn canonical_check_is_exact_at_47_bits() {
        assert!(is_canonical(0));
        assert!(is_canonical(0x0000_7FFF_FFFF_FFFF));
        assert!(!is_canonical(0x0000_8000_0000_0000));
        assert!(is_canonical(0xFFFF_8000_0000_0000));
        assert!(is_canonical(0xFFFF_FFFF_FFFF_FFFF));
        assert!(!is_canonical(0x7FFF_FFFF_FFFF_FFFF));
    }

    #[test]
    fn rejects_hostile_headers() {
        // Bad magic.
        let mut elf = build_test_elf();
        elf[0] = 0;
        assert!(parse_header(&elf).is_err());
        run(&elf);

        // Foreign machine (EM_AARCH64).
        let mut elf = build_test_elf();
        elf[18] = 0xB7;
        elf[19] = 0x00;
        assert!(parse_header(&elf).is_err());

        // ET_REL.
        let mut elf = build_test_elf();
        elf[16] = 1;
        assert!(parse_header(&elf).is_err());

        // e_phentsize = 32.
        let mut elf = build_test_elf();
        elf[54] = 32;
        assert!(parse_header(&elf).is_err());

        // Program header table past EOF.
        let mut elf = build_test_elf();
        elf[56] = 0xFF;
        assert!(parse_header(&elf).is_err());

        // Non-canonical entry point.
        let mut elf = build_test_elf();
        elf[24..32].copy_from_slice(&0x0000_8000_0000_0000u64.to_le_bytes());
        assert!(parse_header(&elf).is_err());

        // Truncated image.
        let elf = build_test_elf();
        assert!(parse_header(&elf[..64]).is_err());
    }

    #[test]
    fn rejects_hostile_segments() {
        // W^X.
        assert!(compute_load_bounds(&[phdr(
            PT_LOAD,
            PF_R | PF_W | PF_X,
            0,
            0x40_0000,
            0x10,
            0x10
        )])
        .is_err());

        // Out of order.
        assert!(compute_load_bounds(&[
            phdr(PT_LOAD, PF_R, 0x1000, 0x41_0000, 0x10, 0x10),
            phdr(PT_LOAD, PF_R, 0x2000, 0x40_0000, 0x10, 0x10),
        ])
        .is_err());

        // Page overlap after alignment.
        assert!(compute_load_bounds(&[
            phdr(PT_LOAD, PF_R, 0, 0x40_0000, 0x10, 0x2000),
            phdr(PT_LOAD, PF_R, 0x2000, 0x401000, 0x10, 0x10),
        ])
        .is_err());

        // memsz < filesz.
        assert!(compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0, 0x40_0000, 0x100, 0x10)]).is_err());

        // p_vaddr / p_offset page mismatch.
        assert!(compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0x1, 0x40_0000, 0x10, 0x10)]).is_err());

        // No PT_LOAD at all.
        assert!(compute_load_bounds(&[phdr(2, 0, 0, 0, 0, 0)]).is_err());

        // Non-canonical segment start.
        assert!(
            compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0, 0x0000_8000_0000_0000, 0x10, 0x10)])
                .is_err()
        );

        // vaddr + memsz overflow.
        assert!(compute_load_bounds(&[phdr(
            PT_LOAD,
            PF_R,
            0,
            0xFFFF_FFFF_FFFF_F000,
            0x10,
            0x2000
        )])
        .is_err());

        // Empty memsz is skipped, so a lone zero-sized LOAD is rejected.
        assert!(compute_load_bounds(&[phdr(PT_LOAD, PF_R, 0, 0x40_0000, 0, 0)]).is_err());
    }

    #[test]
    fn never_panics_on_pseudo_random_input() {
        // Deterministic 64-bit LCG (Numerical Recipes constants).
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };

        for _ in 0..10_000 {
            let len = (next() as usize) % 4097; // <= 4 KiB
            let mut buf = vec![0u8; len];
            for b in buf.iter_mut() {
                *b = (next() >> 33) as u8;
            }
            run(&buf);
        }
    }

    #[test]
    fn never_panics_on_mutated_valid_elf() {
        let mut state = 0xDEAD_BEEF_CAFE_F00Du64;
        let mut next = move || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            state
        };

        let base = build_test_elf();
        for _ in 0..2_000 {
            let mut elf = base.clone();
            for _ in 0..(next() % 8 + 1) {
                let idx = (next() as usize) % elf.len();
                elf[idx] = (next() >> 32) as u8;
            }
            run(&elf);
        }
    }
}
