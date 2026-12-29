// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal long-running s9vm guest image for pause/resume tests.
//!
//! Linked at 0x0010_0000 as ELF64 ET_EXEC. `_start` disables interrupts and
//! spins forever without halting or exiting, so the vCPU stays runnable until
//! the daemon pauses or destroys the world.

#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    ".section .text.entry",
    ".global _start",
    "_start:",
    "cli",
    ".Lspin:",
    "jmp .Lspin",
);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
