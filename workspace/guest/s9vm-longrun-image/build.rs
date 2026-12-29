// SPDX-License-Identifier: GPL-3.0-or-later
//! Keeps the fixed-address link flags active when cargo is invoked from the
//! repository root with `--manifest-path` (cargo only discovers the crate's
//! `.cargo/config.toml` when run from the crate directory).

fn main() {
    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set");
    println!("cargo:rerun-if-changed=s9vm-longrun-image.ld");
    println!("cargo:rustc-link-arg=-no-pie");
    println!("cargo:rustc-link-arg=-T{manifest_dir}/s9vm-longrun-image.ld");
    println!("cargo:rustc-link-arg=--build-id=none");
}
