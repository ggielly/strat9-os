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

use std::{
    env,
    path::{Path, PathBuf},
};

/// Locate NASM when it is not on PATH, as with the default Windows installer.
fn find_nasm() -> Option<PathBuf> {
    let exe = if cfg!(windows) { "nasm.exe" } else { "nasm" };
    if let Some(path) = env::var_os("PATH") {
        if let Some(found) = env::split_paths(&path)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(exe))
            .find(|candidate| candidate.is_file())
        {
            return Some(found);
        }
    }
    if cfg!(windows) {
        for var in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(base) = env::var_os(var) {
                let candidate = Path::new(&base).join("NASM").join(exe);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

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
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    // The AVX2 assembly entry points are not referenced by current host builds
    // (AVX2 variants are disabled); Windows hosts also lack NASM/MSVC `lib.exe`
    // outside a developer prompt, so skip writing that unused archive there.
    if target_arch == "x86_64" && target_os != "windows" {
        let asm_dir = format!("{manifest_dir}/src/framebuffer/x86/asm");

        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/fill_avx2.asm");
        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/blit_avx2.asm");
        println!("cargo:rerun-if-changed=src/framebuffer/x86/asm/x86inc.asm");

        // Use nasm-rs to assemble the x86inc.asm-based NASM files (dav1d style)
        let mut assembly = nasm_rs::Build::new();
        // Honor an explicit NASM path, then probe PATH and standard Windows
        // install directories (nasm-rs does not append `.exe` on Windows).
        println!("cargo:rerun-if-env-changed=NASM");
        if let Some(nasm) = env::var_os("NASM")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(find_nasm)
        {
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
        assembly.flag("-felf64");
        assembly.flag("-DARCH_X86_64=1");
        assembly.flag("-g");
        assembly.flag("-F");
        assembly.flag("dwarf");
        assembly
            .compile("libframebuffer_asm.a")
            .expect("NASM assembly of framebuffer routines failed");

        println!("cargo:rustc-link-lib=static=framebuffer_asm");
    }
}
