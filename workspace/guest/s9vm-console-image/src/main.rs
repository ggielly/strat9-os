// SPDX-License-Identifier: GPL-3.0-or-later
//! Minimal console echo s9vm guest image.
//!
//! Linked at 0x0010_0000 as ELF64 ET_EXEC. `_start` runs entirely in assembly
//! (the daemon enters with `rsp = 0`): it prints a banner to COM1 and then
//! echoes every received byte back on COM1. Only the data port 0x3F8 and the
//! line status register 0x3FD are touched; no stack is used.

#![no_std]
#![no_main]

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.entry, "ax"
    .global _start
    .type _start, @function
_start:
    cli
    lea rsi, [rip + .Lbanner]
    lea rdi, [rip + .Lbanner_end]
.Lbanner_loop:
    mov dx, 0x3FD
.Lwait_thre:
    in al, dx
    test al, 0x20
    jz .Lwait_thre
    mov dx, 0x3F8
    mov al, [rsi]
    out dx, al
    inc rsi
    cmp rsi, rdi
    jb .Lbanner_loop
.Lecho_loop:
    mov dx, 0x3FD
.Lwait_data:
    in al, dx
    test al, 0x01
    jz .Lwait_data
    mov dx, 0x3F8
    in al, dx
    out dx, al
    jmp .Lecho_loop

    .section .rodata
.Lbanner:
    .ascii "s9vm-console-image: ready\n"
.Lbanner_end:
"#
);

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
