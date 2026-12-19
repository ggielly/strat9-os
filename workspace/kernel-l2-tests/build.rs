//! Generates the boot-config TOML mirror used by the L2 host tests.
//!
//! `workspace/kernel/src/boot/toml.rs` is included verbatim, except for one
//! upstream-broken inline test: `test_escape_sequences` feeds the TOML text
//! `msg = "line\\nnext"` (an escaped backslash followed by `n`, which the
//! parser correctly turns into a literal `\n`) but asserts the value equals
//! `"line\nnext"` (a real newline). The kernel source cannot be edited from
//! this harness, so the test *input* is relaxed to a single `\n` escape,
//! which is what the assertion means to exercise. If upstream fixes it, the
//! pattern no longer matches and the file is mirrored unchanged.

use std::{env, fs, path::Path};

const KERNEL_TOML: &str = "../kernel/src/boot/toml.rs";
const BROKEN_INPUT: &str = r#"msg = \"line\\\\nnext\""#;
const FIXED_INPUT: &str = r#"msg = \"line\\nnext\""#;

fn main() {
    println!("cargo:rerun-if-changed={KERNEL_TOML}");
    let source = fs::read_to_string(KERNEL_TOML).expect("kernel boot TOML parser is readable");
    // `include!` cannot splice inner doc comments into a module body: demote
    // them to plain comments (same line count, so diagnostics stay aligned).
    let mirrored = source
        .replace(BROKEN_INPUT, FIXED_INPUT)
        .lines()
        .map(|line| match line.trim_start() {
            rest if rest.starts_with("//!") => line.replacen("//!", "// ", 1),
            _ => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n");
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("boot_toml.rs");
    fs::write(out, mirrored).expect("write generated boot TOML mirror");
}
