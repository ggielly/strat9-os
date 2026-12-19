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

use std::env;

/// Entry point for this component.
fn main() {
    println!("cargo:rustc-check-cfg=cfg(kernel_l2_host)");

    // Get the kernel directory and add it to linker search path
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(v) => v,
        Err(e) => {
            println!("cargo:warning=kernel build.rs: CARGO_MANIFEST_DIR missing: {e}");
            return;
        }
    };
    println!("cargo:rustc-link-search={manifest_dir}");

    // Re-run build script if linker script changes
    println!("cargo:rerun-if-changed=linker.ld");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_arch == "x86_64" {
        let asm_dir = format!("{manifest_dir}/src/framebuffer/x86/asm");

        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/fill_avx2.asm");
        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/blit_avx2.asm");
        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/x86inc.asm");

        // Use nasm-rs to assemble the x86inc.asm-based NASM files (dav1d style)
        // Output format: elf64 for ELF (kernel), win64 for PE (host checks).
        // NASM's win64 backend does not accept `-F dwarf`; host checks on
        // Windows therefore build the objects without debug info.
        let is_windows = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default() == "windows";
        let out_format = if is_windows { "win64" } else { "elf64" };

        let mut assembly = nasm_rs::Build::new();
        // Honor an explicit NASM path (useful on Windows where `nasm` is not
        // always in PATH and nasm-rs probes `nasm` without the `.exe` suffix).
        if let Ok(nasm) = env::var("NASM") {
            assembly.nasm(nasm);
        }
        // nasm-rs otherwise selects MSVC's lib.exe from the HOST platform,
        // which cannot archive the ELF objects of x86_64-unknown-none.
        assembly.archiver_is_msvc(env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default() == "msvc");
        for file in [
            &format!("{asm_dir}/fill_avx2.asm"),
            &format!("{asm_dir}/blit_avx2.asm"),
        ] {
            assembly.file(file);
        }
        assembly.flag(&format!("-I{asm_dir}/"));
        assembly.flag(&format!("-f{out_format}"));
        assembly.flag("-DARCH_X86_64=1");
        if !is_windows {
            // The win64 backend of NASM does not accept DWARF debug output;
            // host checks on Windows build the objects without debug info.
            assembly.flag("-g");
            assembly.flag("-F");
            assembly.flag("dwarf");
        }
        assembly
            .compile("libframebuffer_asm.a")
            .expect("NASM assembly of framebuffer routines failed");

        println!("cargo:rustc-link-lib=static=framebuffer_asm");
    }
}
