/*
 * Linker script of the s9vm console echo guest image.
 *
 * Fixed-address ET_EXEC linked at guest-physical 0x0010_0000. The daemon
 * installs identity page tables covering GPA 0..4 MiB before entry, so the
 * linked virtual address is also the physical address the guest executes from.
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
SECTIONS
{
    . = 0x00100000;
    .text : ALIGN(16)
    {
        *(.text.entry)
        *(.text .text.*)
    }
    . = ALIGN(4096);
    .rodata : ALIGN(16)
    {
        *(.rodata .rodata.*)
    }
    . = ALIGN(4096);
    .data : ALIGN(16)
    {
        *(.data .data.*)
        *(.got .got.*)
    }
    . = ALIGN(4096);
    .bss : ALIGN(16)
    {
        *(.bss .bss.*)
        *(COMMON)
    }
    /DISCARD/ :
    {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame_hdr)
    }
}
