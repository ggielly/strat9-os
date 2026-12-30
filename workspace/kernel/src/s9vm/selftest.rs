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

//! s9vm : hardware smoke test of the engine.
//!
//! Goal: run minimal guests (64-bit long mode, EPT enabled, page tables built
//! by the kernel) that exercise the full path : guest tables and second-level
//! tables, control-block load, guest entry, exits, kernel fast paths and clean
//! shutdown : without panicking: a failure is logged and boot continues.
//!
//! Phases, selected by the boot option `s9vm.selftest`:
//!
//! - `device` (`1`/`true`): canonical guest, legacy interrupt controller
//!   fast path, I/O exit and `hlt`;
//! - `irq`: interrupt delivery through the interrupt window;
//! - `console`: virtio console transport, both directions;
//! - `blk`: virtio block request replay;
//! - `net`: virtio network transmit;
//! - `loader`: an ELF64 image built in kernel memory, loaded into a world with
//!   [`crate::s9vm::vm::load_image`] (mapping, file-backed copy, BSS zeroing),
//!   then executed: the guest prints its marker on the debug port and halts;
//! - `acpi`: the guest discovers the firmware tables written by
//!   [`crate::s9vm::vm::write_acpi`] (RSDP scan, checksum, XSDT walk, MADT
//!   Local APIC count). It needs a registered vCPU, so it runs at the
//!   `kthread` stage (see [`s9vm_acpi_selftest`]) on a **detached** vCPU
//!   driven by a direct run loop; it is opt-in in the `2`/`all` mode through
//!   `s9vm.selftest.deferred=1`;
//! - `smp`: one world with two vCPUs, each with its own page tables, code page
//!   and stack, driven through the kernel vCPU tasks (`request_run`,
//!   `complete_exit`) in an interleaved order. It validates that the two vCPU
//!   contexts (CR3, RIP, RSP, marker) are independent and persisted across
//!   runs; it is enabled by `s9vm.selftest.deferred=1` or explicitly with
//!   `s9vm.selftest=smp`;
//! - `guestos`: a guest "OS bootstrap": the phase stores a command line and one
//!   module, writes the ACPI tables and the boot-parameter block (magic
//!   `S9VMBP`, memory map, `rsdp_gpa`, counts), then runs a payload built with
//!   [`crate::s9vm::guestprog::guestos`] that validates the block, scans the
//!   legacy window for `RSD PTR `, checks the ACPI 1.0 checksum and reports
//!   `b'O'` plus a status byte on the debug port. It registers a **detached**
//!   vCPU (no scheduler) and runs synchronously at the `kthread` stage; it is
//!   enabled by `s9vm.selftest.deferred=1` or explicitly with
//!   `s9vm.selftest=guestos`;
//! - `dos`: a real-mode 16-bit DOS-class guest booted through the BIOS model
//!   (INT 10h/13h/16h/1Ah), with a 1.44 MiB demo disk; it needs VT-x and the
//!   unrestricted-guest control. `dos_dry` performs and verifies the whole
//!   preparation without VT-x; `freedos` boots the real FreeDOS 1.4 floppy
//!   (`assets/disks/freedos-1.4-boot.img`) with the s9vm stub firmware and
//!   `freedos_dry` verifies its installation without VT-x; `freedos_seabios`
//!   boots the same floppy with the real SeaBIOS/SeaVGABIOS images
//!   (`assets/firmware/`, FDC + DMA + PIC driven by the guest) and
//!   `freedos_seabios_dry` verifies their placement without VT-x;
//! - `longrun`: opt-in long-run check of a guest spinning with interrupts
//!   enabled (`sti; jmp $`) and disabled (`cli; jmp $`); it must stay alive past
//!   the 10 s `RUN` budget instead of ending in an exit storm or timeout. It is
//!   never part of `2`/`all` and runs from a kernel thread at the `kthread`
//!   stage;
//! - `2`/`all`: the six bootstrap phases; `acpi`, `smp` and `guestos` are added
//!   by `s9vm.selftest.deferred=1`.
//!
//! The task path used by `smp` (kernel threads created from a component,
//! bounded `RUN` and destroy) has its own diagnostic,
//! `s9vm.kthread_smoke=1`, which runs on hosts without VT-x and reports
//! PASS/FAIL through the serial log.
//!
//! The guest state is the canonical 64-bit flat shape produced by
//! [`GuestState::long_mode_64`]; it is entered once. Any exit the engine does
//! not expect is logged with its decoded reason so a failure is diagnosable on
//! the target machine without rebuilding.

use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use strat9_abi::vmm::{exit_kind, VmmRegs, VMM_ABI_VERSION};
use strat9_elf_core::{build::ImageWriter, ET_EXEC, PF_R, PF_X};

use crate::{
    memory::frame::{FrameAllocOptions, FramePurpose, PhysFrame},
    s9vm::{
        apic::LocalApic,
        bootparams, bzimage,
        caps::HwCaps,
        dosboot,
        emulate::{interrupt_action, interrupt_deliverable, InterruptAction},
        exit::{reason_name, ExitClass, ExitReason},
        guest::GuestState,
        guestcode::{
            ACPI_CODE, ACPI_MARKER, LOADER_CODE, LOADER_MARKER, SMP_CODE_0, SMP_CODE_1,
            SMP_HLT_OFFSET, SMP_MARKERS, SMP_OUT_INSTRUCTION_LEN, SMP_SHARED_GPA,
        },
        guestprog::guestos,
        guestpt::GuestPageTables,
        linuxboot,
        machine::Machine,
        vcpu::{SecondLevelMemory, Vcpu, VcpuError},
        virtio, virtio_blk, virtio_net, vm, zeropage,
    },
    sync::SpinLock,
};

/// Size of the test guest area: 6 pages (tables + code + stack).
const GUEST_PAGES: u64 = 6;
const GPA_PML4: u64 = 0x0000;
const GPA_PDPT: u64 = 0x1000;
const GPA_PD: u64 = 0x2000;
const GPA_CODE: u64 = 0x3000;
const GPA_STACK: u64 = 0x4000;
const GPA_PT: u64 = 0x5000;
const ENTRY_POINT: u64 = GPA_CODE;
const STACK_TOP: u64 = GPA_STACK + 0x800;

/// Byte written by the guest to the test port (0xE9).
const TEST_BYTE: u8 = 0x41;
/// I/O port used by the test (standard debug port of emulators).
const TEST_PORT: u16 = 0xE9;
/// Master PIC data port, used to check that the kernel *read path* is
/// emulated (the guest reads back the interrupt mask it programmed).
const PIC_DATA_PORT: u16 = 0x21;
/// Interrupt mask read back by the guest after programming the PIC.
const PIC_READBACK: u8 = 0xFF;

// Interrupt-delivery phase.
/// Guest pages for the interrupt test: the first six, plus IDT and GDT pages.
const IRQ_GUEST_PAGES: u64 = 8;
/// Guest-physical address of the IDT page (page 6).
const GPA_IDT: u64 = 0x6000;
/// Guest-physical address of the GDT page (page 7).
const GPA_GDT: u64 = 0x7000;

// Console phase.
/// Guest-physical address of the virtio console transport page.
#[allow(dead_code)] // Retained console self-test MMIO constant.
const CONSOLE_MMIO_BASE: u64 = 0xFEB0_0000;
/// Guest pages of the console phase: tables, code, stack, queues, buffer and
/// the second page directory that maps the MMIO window.
const CONSOLE_GUEST_PAGES: u64 = 9;
/// Guest-physical address of the queue page (descriptor table + rings).
const GPA_QUEUES: u64 = 0x6000;
/// Guest-physical address of the console buffer page.
const GPA_CONSOLE_BUFFER: u64 = 0x7000;
/// Bytes the guest sends to the console.
const CONSOLE_TEXT: &[u8] = b"ok\n";
/// Byte queued by the kernel and delivered through the receive queue.
const CONSOLE_RX_BYTE: u8 = b'R';

const CONSOLE_GPA_PML4: u64 = 0x0000;
const CONSOLE_GPA_PDPT: u64 = 0x1000;
const CONSOLE_GPA_PD: u64 = 0x2000;
const CONSOLE_GPA_PT: u64 = 0x3000;
const CONSOLE_GPA_CODE: u64 = 0x4000;
const CONSOLE_GPA_STACK: u64 = 0x5000;
/// Second page directory, reached through PML4/PDPT entry 3.
const CONSOLE_GPA_PD_HIGH: u64 = 0x8000;
/// 2 MiB-aligned start of the window containing the console transport page.
const CONSOLE_GPA_MMIO_WINDOW: u64 = 0xFEA0_0000;
/// Page-directory index of that window (0xFEA0_0000 >> 21, low 9 bits).
const CONSOLE_PD_MMIO_INDEX: usize = 0x1F5;

/// Guest code of the console phase.
///
/// Programs the virtio console transport (status, transmit queue, queue
/// address registers, ready, notify), then reports through the debug port and
/// halts. All the queue structures are prepared by the kernel, so the guest
/// only exercises the transport page.
const CONSOLE_GUEST_CODE: &[u8] = &[
    0xB8, 0x70, 0x00, 0xB0, 0xFE, // mov eax, CONSOLE_MMIO_BASE + 0x70 (STATUS)
    0xB9, 0x0F, 0x00, 0x00, 0x00, // mov ecx, ACK | DRIVER | FEATURES_OK | DRIVER_OK
    0x89, 0x08, //
    0xB8, 0x30, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_SEL
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1 (transmit queue)
    0x89, 0x08, //
    0xB8, 0x38, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_NUM
    0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0x89, 0x08, //
    0xB8, 0x80, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_DESC_LOW
    0xB9, 0x00, 0x60, 0x00, 0x00, // mov ecx, GPA_QUEUES
    0x89, 0x08, //
    0xB8, 0x90, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_AVAIL_LOW
    0xB9, 0x00, 0x61, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x100
    0x89, 0x08, //
    0xB8, 0xA0, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_USED_LOW
    0xB9, 0x00, 0x62, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x200
    0x89, 0x08, //
    0xB8, 0x44, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_READY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
    0x89, 0x08, //
    0xB8, 0x50, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_NOTIFY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1 (transmit queue)
    0x89, 0x08, //
    // Receive queue: separate tables in the queue page and a buffer at
    // 0x7400. Its notification delivers the byte queued by the kernel.
    0xB8, 0x30, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_SEL
    0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx, 0 (receive queue)
    0x89, 0x08, //
    0xB8, 0x38, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_NUM
    0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0x89, 0x08, //
    0xB8, 0x80, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_DESC_LOW
    0xB9, 0x00, 0x64, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x400
    0x89, 0x08, //
    0xB8, 0x90, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_AVAIL_LOW
    0xB9, 0x00, 0x65, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x500
    0x89, 0x08, //
    0xB8, 0xA0, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_USED_LOW
    0xB9, 0x00, 0x66, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x600
    0x89, 0x08, //
    0xB8, 0x44, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_READY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
    0x89, 0x08, //
    0xB8, 0x50, 0x00, 0xB0, 0xFE, // mov eax, QUEUE_NOTIFY
    0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx, 0 (receive queue)
    0x89, 0x08, //
    0x8A, 0x04, 0x25, 0x00, 0x74, 0x00, 0x00, // mov al, byte [0x7400]
    0xE6, 0xE9, // out 0xE9, al
    0xF4, // hlt
];

// Block phase.
/// Guest-physical address of the virtio block transport page.
#[allow(dead_code)] // Retained block self-test MMIO constant.
const BLK_MMIO_BASE: u64 = 0xFEB0_1000;
/// First byte of the disk sector the guest reads back.
const BLK_MARKER: u8 = b'D';
/// Guest code of the block phase.
///
/// Programs the virtio block transport (status, request queue, queue address
/// registers, ready, notify), then reads the first byte of the data buffer
/// (written by the kernel device model), reports it on the debug port and
/// halts.
const BLK_GUEST_CODE: &[u8] = &[
    0xB8, 0x70, 0x10, 0xB0, 0xFE, // mov eax, BLK_MMIO_BASE + 0x70 (STATUS)
    0xB9, 0x0F, 0x00, 0x00, 0x00, // mov ecx, ACK | DRIVER | FEATURES_OK | DRIVER_OK
    0x89, 0x08, //
    0xB8, 0x30, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_SEL
    0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx, 0 (request queue)
    0x89, 0x08, //
    0xB8, 0x38, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_NUM
    0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0x89, 0x08, //
    0xB8, 0x80, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_DESC_LOW
    0xB9, 0x00, 0x60, 0x00, 0x00, // mov ecx, GPA_QUEUES
    0x89, 0x08, //
    0xB8, 0x90, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_AVAIL_LOW
    0xB9, 0x00, 0x61, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x100
    0x89, 0x08, //
    0xB8, 0xA0, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_USED_LOW
    0xB9, 0x00, 0x62, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x200
    0x89, 0x08, //
    0xB8, 0x44, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_READY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
    0x89, 0x08, //
    0xB8, 0x50, 0x10, 0xB0, 0xFE, // mov eax, QUEUE_NOTIFY
    0xB9, 0x00, 0x00, 0x00, 0x00, // mov ecx, 0 (request queue)
    0x89, 0x08, //
    0x8A, 0x04, 0x25, 0x40, 0x70, 0x00, 0x00, // mov al, byte [0x7040]
    0xE6, 0xE9, // out 0xE9, al
    0xF4, // hlt
];

// Network phase.
/// Guest-physical address of the virtio network transport page.
#[allow(dead_code)] // Retained network self-test MMIO constant.
const NET_MMIO_BASE: u64 = 0xFEB0_2000;
/// Frame the kernel sends through the transmit queue.
const NET_FRAME: &[u8] = b"PING";
/// Marker written by the guest once the transmit queue was notified.
const NET_MARKER: u8 = b'N';
/// Guest code of the network phase.
///
/// Programs the virtio network transport (status, transmit queue, queue
/// address registers, ready, notify), then reports through the debug port and
/// halts. The kernel checks the frame captured by the device model.
const NET_GUEST_CODE: &[u8] = &[
    0xB8, 0x70, 0x20, 0xB0, 0xFE, // mov eax, NET_MMIO_BASE + 0x70 (STATUS)
    0xB9, 0x0F, 0x00, 0x00, 0x00, // mov ecx, ACK | DRIVER | FEATURES_OK | DRIVER_OK
    0x89, 0x08, //
    0xB8, 0x30, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_SEL
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1 (transmit queue)
    0x89, 0x08, //
    0xB8, 0x38, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_NUM
    0xB9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0x89, 0x08, //
    0xB8, 0x80, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_DESC_LOW
    0xB9, 0x00, 0x60, 0x00, 0x00, // mov ecx, GPA_QUEUES
    0x89, 0x08, //
    0xB8, 0x90, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_AVAIL_LOW
    0xB9, 0x00, 0x61, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x100
    0x89, 0x08, //
    0xB8, 0xA0, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_USED_LOW
    0xB9, 0x00, 0x62, 0x00, 0x00, // mov ecx, GPA_QUEUES + 0x200
    0x89, 0x08, //
    0xB8, 0x44, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_READY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1
    0x89, 0x08, //
    0xB8, 0x50, 0x20, 0xB0, 0xFE, // mov eax, QUEUE_NOTIFY
    0xB9, 0x01, 0x00, 0x00, 0x00, // mov ecx, 1 (transmit queue)
    0x89, 0x08, //
    0xB0, NET_MARKER, // mov al, marker
    0xE6, 0xE9, // out 0xE9, al
    0xF4, // hlt
];

// Loader phase.
/// Guest-physical address of the page-table root used by the loaded guest.
const LOADER_GPA_PML4: u64 = 0x0000;
/// Guest-physical address of the page-directory pointer table.
const LOADER_GPA_PDPT: u64 = 0x1000;
/// Guest-physical address of the page directory.
const LOADER_GPA_PD: u64 = 0x2000;
/// Guest-physical address of the page table (identity maps 0..2 MiB).
const LOADER_GPA_PT: u64 = 0x3000;
/// Guest-physical base address where the generated ELF image is loaded.
const LOADER_IMAGE_BASE: u64 = 0x1_0000;
/// Guest-physical page used as the guest stack.
const LOADER_GPA_STACK: u64 = 0x2_0000;
/// Initial guest stack pointer (inside the stack page).
const LOADER_STACK_TOP: u64 = LOADER_GPA_STACK + 0x800;
/// Guest memory permissions of the loader phase (read | write | execute).
const LOADER_GUEST_PERMS: u32 = 7;
/// Offset of the guest code inside the generated image.
const LOADER_CODE_OFFSET: u64 = 0x100;

// ACPI-discovery phase.
//
// The guest scans the legacy BIOS window `ACPI_SCAN_START..ACPI_SCAN_END` for
// the RSDP, validates it, walks the XSDT and the MADT. Every page the payload
// touches is identity-mapped by one page table covering the first 2 MiB, so
// the scan window, the code and the stack share the same flat mapping.
/// Guest-physical address of the page-table root.
const ACPI_GPA_PML4: u64 = 0x0000;
/// Guest-physical address of the page-directory pointer table.
const ACPI_GPA_PDPT: u64 = 0x1000;
/// Guest-physical address of the page directory.
const ACPI_GPA_PD: u64 = 0x2000;
/// Guest-physical address of the page table (identity maps 0..2 MiB).
const ACPI_GPA_PT: u64 = 0x3000;
/// Guest-physical page holding the discovery payload.
const ACPI_GPA_CODE: u64 = 0x1_0000;
/// Guest-physical page used as the guest stack.
const ACPI_GPA_STACK: u64 = 0x1_1000;
/// Initial guest stack pointer (inside the stack page).
const ACPI_STACK_TOP: u64 = ACPI_GPA_STACK + 0x800;
/// First guest-physical address of the scan window (legacy EBDA/BIOS area).
const ACPI_SCAN_START: u64 = vm::ACPI_GPA;
/// End (exclusive) of the scan window covered by the ACPI specification.
const ACPI_SCAN_END: u64 = 0x10_0000;
/// Number of 4 KiB guest pages in the scan window.
const ACPI_SCAN_PAGES: u64 = (ACPI_SCAN_END - ACPI_SCAN_START) / crate::s9vm::mmu::PAGE_SIZE;
/// Guest memory permissions of the page tables, the code and the stack.
const ACPI_GUEST_PERMS: u32 = 7;
/// Read-only guest permissions of the scan window (the guest only reads it).
const ACPI_SCAN_PERMS: u32 = 1;
/// Maximum number of exits driven for the ACPI phase (safety bound).
const ACPI_MAX_EXITS: u32 = 64;

/// Deferred request flag for the ACPI phase (see [`s9vm_acpi_selftest`]).
static ACPI_SELFTEST_REQUESTED: AtomicBool = AtomicBool::new(false);

// Guest-OS bootstrap phase.
//
// The guest behaves like the first stage of a real operating system: it reads
// the boot-parameter block written by `vm::write_boot_params`, checks that the
// fields a kernel needs are populated, discovers the ACPI RSDP in the legacy
// BIOS window and verifies its checksum. Its payload is built with
// `guestprog::guestos` (typed, decoder-validated encodings) instead of a
// hand-written byte array. The phase registers a **detached** vCPU (required by
// `write_acpi`, which describes it in the MADT) and drives it with a direct run
// loop, so it needs neither the scheduler nor a kernel thread.
/// Guest-physical address of the page-table root.
const GUESTOS_GPA_PML4: u64 = 0x0000;
/// Guest-physical address of the page-directory pointer table.
const GUESTOS_GPA_PDPT: u64 = 0x1000;
/// Guest-physical address of the page directory.
const GUESTOS_GPA_PD: u64 = 0x2000;
/// Guest-physical address of the page table (identity maps 0..2 MiB).
const GUESTOS_GPA_PT: u64 = 0x3000;
/// Guest-physical page holding the bootstrap payload.
const GUESTOS_GPA_CODE: u64 = 0x4000;
/// Guest-physical page used as the guest stack.
const GUESTOS_GPA_STACK: u64 = 0x5000;
/// Initial guest stack pointer (inside the stack page).
const GUESTOS_STACK_TOP: u64 = GUESTOS_GPA_STACK + 0x800;
/// Guest-physical page holding the 1024-byte boot-parameter block.
const GUESTOS_GPA_BOOT_PARAMS: u64 = 0x6000;
/// Guest-physical page the initrd/module blob is loaded at.
const GUESTOS_GPA_MODULE: u64 = 0x7000;
/// Guest memory permissions of the page tables, the payload and the stack.
const GUESTOS_GUEST_PERMS: u32 = 7;
/// First guest-physical address of the RSDP scan window.
const GUESTOS_SCAN_START: u64 = vm::ACPI_GPA;
/// End (exclusive) of the RSDP scan window.
const GUESTOS_SCAN_END: u64 = 0x10_0000;
/// Number of 4 KiB guest pages in the scan window.
const GUESTOS_SCAN_PAGES: u64 =
    (GUESTOS_SCAN_END - GUESTOS_SCAN_START) / crate::s9vm::mmu::PAGE_SIZE;
/// Read-only guest permissions of the scan window.
const GUESTOS_SCAN_PERMS: u32 = 1;
/// Command line stored by the phase before the boot block is written.
const GUESTOS_CMDLINE: &[u8] = b"console=serial s9vm.selftest=guestos root=/dev/vda1 ro";
/// Small initrd/module blob stored by the phase (never parsed).
const GUESTOS_MODULE: &[u8] = b"\x7fELF-s9vm-module";
/// Maximum number of exits driven for the guest-OS phase (safety bound).
const GUESTOS_MAX_EXITS: u32 = 128;
/// Maximum number of debug-port bytes collected from the guest.
const GUESTOS_DEBUG_BYTES: usize = 8;

/// Deferred request flag for the guest-OS phase (see
/// [`s9vm_guestos_selftest`]).
static GUESTOS_SELFTEST_REQUESTED: AtomicBool = AtomicBool::new(false);

// Long-run guest phase.
//
// A minimal real-mode guest loops forever (`jmp $`) with interrupts enabled or
// disabled. The kernel must preempt and resume it past the whole RUN budget
// instead of exhausting the internal resumed-exit limit (exit storm) or
// stranding the caller in a timeout.
/// Guest-physical page holding the long-run payload (below the 64 KiB real-mode
/// CS limit).
const LONGRUN_CODE_GPA: u64 = 0x1000;
/// Guest memory permissions of the code page.
const LONGRUN_GUEST_PERMS: u32 = 7;
/// How long one `RUN` must last: the former `SYS_VMM_RUN` timeout.
const LONGRUN_BUDGET_NS: u64 = 10_000_000_000;
/// Margin added after the RUN budget before sampling the world.
const LONGRUN_OBSERVE_MARGIN_NS: u64 = 1_000_000_000;
/// Bounded wait for destroying the long-run world (2 s per attempt).
const LONGRUN_DESTROY_TIMEOUT_NS: u64 = 2_000_000_000;
/// Bounded wait for worker startup and completion (2 s).
const LONGRUN_WAIT_NS: u64 = 2_000_000_000;
/// `sti; jmp $` payload.
const LONGRUN_STI_PAYLOAD: &[u8] = &[0xFB, 0xEB, 0xFE];
/// `cli; jmp $` payload.
const LONGRUN_CLI_PAYLOAD: &[u8] = &[0xFA, 0xEB, 0xFE];
/// Deferred request flag for the long-run phase (see [`s9vm_longrun_selftest`]).
static LONGRUN_SELFTEST_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Shared state between the long-run control task and its vCPU RUN worker.
#[derive(Default)]
struct LongrunWorkerState {
    started: bool,
    started_ns: u64,
    finished: bool,
    result: Option<Result<(), vm::RunError>>,
    elapsed_ns: u64,
}

// SMP (multi-vCPU) phase.
//
// One world hosts two vCPUs. Each vCPU has its own page tables, code page and
// stack page, so the two guest contexts differ in CR3, RIP, RSP and marker;
// both also write their marker into one shared guest page. The phase drives
// the vCPUs through the kernel tasks (`request_run`) in an interleaved order:
// round 0 runs both vCPUs to their `out` exit, round 1 resumes both from their
// saved state to the `hlt` exit.
/// Guest-physical page-table root of the first vCPU.
const SMP_VCPU0_GPA_PML4: u64 = 0x0000;
/// Guest-physical page-directory pointer table of the first vCPU.
const SMP_VCPU0_GPA_PDPT: u64 = 0x1000;
/// Guest-physical page directory of the first vCPU.
const SMP_VCPU0_GPA_PD: u64 = 0x2000;
/// Guest-physical page table of the first vCPU.
const SMP_VCPU0_GPA_PT: u64 = 0x3000;
/// Code page of the first vCPU.
const SMP_VCPU0_GPA_CODE: u64 = 0x1_0000;
/// Stack page of the first vCPU.
const SMP_VCPU0_GPA_STACK: u64 = 0x1_1000;
/// Guest-physical page-table root of the second vCPU.
const SMP_VCPU1_GPA_PML4: u64 = 0x8000;
/// Guest-physical page-directory pointer table of the second vCPU.
const SMP_VCPU1_GPA_PDPT: u64 = 0x9000;
/// Guest-physical page directory of the second vCPU.
const SMP_VCPU1_GPA_PD: u64 = 0xA000;
/// Guest-physical page table of the second vCPU.
const SMP_VCPU1_GPA_PT: u64 = 0xB000;
/// Code page of the second vCPU.
const SMP_VCPU1_GPA_CODE: u64 = 0x1_2000;
/// Stack page of the second vCPU.
const SMP_VCPU1_GPA_STACK: u64 = 0x1_3000;
/// Guest memory permissions of the SMP page tables, code and stacks.
const SMP_GUEST_PERMS: u32 = 7;
/// Maximum number of `request_run` calls driven by the SMP phase.
const SMP_MAX_RUNS: u32 = 8;
/// Bounded wait for the two SMP RUN completions / idle transition (2 s).
const SMP_EXIT_TIMEOUT_NS: u64 = 2_000_000_000;

/// Static description of one vCPU of the SMP phase.
struct SmpLayout {
    pml4: u64,
    pdpt: u64,
    pd: u64,
    pt: u64,
    code: u64,
    stack: u64,
    stack_top: u64,
    marker: u8,
    payload: &'static [u8],
}

/// Layouts of the two vCPUs, in APIC-id order.
const SMP_LAYOUTS: [SmpLayout; 2] = [
    SmpLayout {
        pml4: SMP_VCPU0_GPA_PML4,
        pdpt: SMP_VCPU0_GPA_PDPT,
        pd: SMP_VCPU0_GPA_PD,
        pt: SMP_VCPU0_GPA_PT,
        code: SMP_VCPU0_GPA_CODE,
        stack: SMP_VCPU0_GPA_STACK,
        stack_top: SMP_VCPU0_GPA_STACK + 0x800,
        marker: SMP_MARKERS[0],
        payload: SMP_CODE_0,
    },
    SmpLayout {
        pml4: SMP_VCPU1_GPA_PML4,
        pdpt: SMP_VCPU1_GPA_PDPT,
        pd: SMP_VCPU1_GPA_PD,
        pt: SMP_VCPU1_GPA_PT,
        code: SMP_VCPU1_GPA_CODE,
        stack: SMP_VCPU1_GPA_STACK,
        stack_top: SMP_VCPU1_GPA_STACK + 0x800,
        marker: SMP_MARKERS[1],
        payload: SMP_CODE_1,
    },
];

/// Bounded wait for one smoke RUN (500 ms).
const KTHREAD_SMOKE_RUN_NS: u64 = 500_000_000;
/// Bounded wait for destroying the smoke world (2 s).
const KTHREAD_SMOKE_DESTROY_NS: u64 = 2_000_000_000;
/// Deferred request flag for the SMP phase (see [`s9vm_smp_selftest`]).
static SMP_SELFTEST_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Flat 64-bit code descriptor (selector `0x08`).
///
/// Interrupt delivery reloads `CS` from the gate selector, which requires the
/// code-segment descriptor to exist in the GDT: without a GDT the delivery
/// raises `#GP`, and with no handler for `#GP` the guest triple-faults.
const GDT_CODE64: u64 = 0x00AF_9A00_0000_FFFF;
/// Flat data descriptor (selector `0x10`).
const GDT_DATA: u64 = 0x00CF_9200_0000_FFFF;
/// Vector delivered by the kernel.
const IRQ_VECTOR: u8 = 0x20;
/// Byte written by the interrupt handler to the debug port.
const IRQ_BYTE: u8 = 0x42;
/// Offset of the handler inside the code page.
const IRQ_HANDLER_OFFSET: u64 = 8;

/// Guest code of the interrupt phase.
///
/// Entry: `sti` ; `nop` ; `hlt` ; padding. Handler (offset 8): writes the
/// marker byte to the debug port, then halts.
const IRQ_GUEST_CODE: [u8; 16] = [
    0xFB, 0x90, 0xF4, 0x00, 0x00, 0x00, 0x00, 0x00, // sti ; nop ; hlt
    0xB0, IRQ_BYTE, 0xE6, 0xE9, 0xF4, 0x00, 0x00, 0x00, // mov al,0x42; out 0xE9,al; hlt
];

/// Errors of the smoke test.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelftestError {
    OutOfMemory,
    Mmu,
    Vcpu(VcpuError),
    BadExit(&'static str),
    VmFail(u32),
}

impl From<VcpuError> for SelftestError {
    fn from(value: VcpuError) -> Self {
        Self::Vcpu(value)
    }
}

/// Detailed result, logged by the caller.
pub struct SelftestReport {
    pub io_exits: u32,
    pub halt_exits: u32,
    pub total_exits: u32,
    /// Exits replayed by the kernel device model (never reported to policy).
    pub emulated_exits: u32,
    /// Last value read by the guest from the PIC data port.
    pub pic_readback: Option<u8>,
    /// Guest time slices that expired during the test.
    pub timer_exits: u32,
    pub observed_byte: Option<u8>,
    /// Name of the guest-state variant that entered successfully.
    pub variant: &'static str,
}

/// Allocates a zeroed frame for the guest.
fn alloc_frame() -> Result<PhysFrame, SelftestError> {
    crate::sync::with_irqs_disabled(|token| {
        FrameAllocOptions::new()
            .purpose(FramePurpose::KernelData)
            .allocate(token)
    })
    .map_err(|_| SelftestError::OutOfMemory)
}

/// Writes a 64-bit value into a frame through the HHDM.
fn write_u64(frame: &PhysFrame, offset: usize, value: u64) {
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is 4 KiB and `offset` is a valid offset.
    unsafe {
        core::ptr::write_volatile(base.add(offset) as *mut u64, value);
    }
}

/// Writes bytes at `offset` inside a frame through the HHDM.
fn write_bytes_at(frame: &PhysFrame, offset: usize, bytes: &[u8]) {
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is 4 KiB and `offset + bytes.len()` stays inside it.
    unsafe {
        for (index, byte) in bytes.iter().enumerate() {
            core::ptr::write_volatile(base.add(offset + index), *byte);
        }
    }
}

/// Writes bytes into a frame through the HHDM.
fn write_bytes(frame: &PhysFrame, bytes: &[u8]) {
    let base = crate::memory::phys_to_virt(frame.start_address.as_u64()) as *mut u8;
    // SAFETY: the frame is 4 KiB and `bytes` fits in one page.
    unsafe {
        for (index, byte) in bytes.iter().enumerate() {
            core::ptr::write_volatile(base.add(index), *byte);
        }
    }
}

/// Enters the canonical guest and drives its exits. Returns a report on success.
fn run_guest(
    caps: &HwCaps,
    second_level_pointer: u64,
    guest: &GuestState,
) -> Result<SelftestReport, SelftestError> {
    let mut vcpu = Vcpu::new(caps, second_level_pointer)?;

    // Local validation before entry: a state refused here would produce a
    // "VM entry with invalid guest state" that is difficult to diagnose.
    let fixed = crate::s9vm::guest::FixedBits {
        cr0_fixed0: caps.cr0_fixed0,
        cr0_fixed1: caps.cr0_fixed1,
        cr4_fixed0: caps.cr4_fixed0,
        cr4_fixed1: caps.cr4_fixed1,
    };
    if let Err(error) = guest.validate(&fixed, caps.unrestricted_guest) {
        log::warn!("[s9vm] guest state refused by validate(): {:?}", error);
    }

    // SAFETY: VT-x is active on this CPU (checked by the caller), interrupts
    // are disabled at the bootstrap stage, and the control
    // block has just been created for this vCPU.
    Vcpu::set_write_trace(true);
    unsafe {
        vcpu.load()?;
        let error = vcpu.instruction_error();
        if error != 0 {
            log::warn!("[s9vm] instruction error after load: {:#x}", error);
        }
        vcpu.configure_host()?;
        let error = vcpu.instruction_error();
        if error != 0 {
            log::warn!("[s9vm] instruction error after host state: {:#x}", error);
        }
        vcpu.configure(caps, guest)?;
        let error = vcpu.instruction_error();
        if error != 0 {
            log::warn!("[s9vm] instruction error after guest state: {:#x}", error);
        }
        if let Some((field, error)) = Vcpu::write_trace_failure() {
            log::warn!(
                "[s9vm] first rejected vmwrite: field={:#x} error={:#x}",
                field,
                error
            );
        }
    }
    Vcpu::set_write_trace(false);

    let mut report = SelftestReport {
        io_exits: 0,
        halt_exits: 0,
        total_exits: 0,
        emulated_exits: 0,
        pic_readback: None,
        timer_exits: 0,
        observed_byte: None,
        variant: "",
    };

    // Kernel device model: exits on these devices are replayed in place.
    let mut machine = Machine::new();
    let mut apic = LocalApic::new(0);

    let mut outcome: Result<(), SelftestError> = Ok(());
    for _ in 0..64 {
        // SAFETY: `run` contract (block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                // SAFETY: the control block is still loaded; useful
                // diagnostic for `VmFail(8/9)` failures.
                unsafe {
                    log::warn!("[s9vm] {}", vcpu.host_diagnostics());
                }
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        let class = ExitReason::decode(exit.raw_reason).class();
        // Kernel fast path first: modeled device accesses are replayed in
        // place and never reach the policy path.
        if matches!(
            class,
            ExitClass::IoPort | ExitClass::Msr | ExitClass::EptViolation
        ) {
            // SAFETY: the control block is loaded and the guest is not
            // running (we are in the exit handler).
            match unsafe { machine.handle(&mut vcpu, &mut apic, &exit) } {
                Ok(true) => {
                    report.emulated_exits += 1;
                    let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                    let is_in = (exit.qualification >> 3) & 0x1 != 0;
                    if class == ExitClass::IoPort && port == PIC_DATA_PORT && is_in {
                        report.pic_readback = Some((vcpu.guest().rax & 0xFF) as u8);
                    }
                    continue;
                }
                Ok(false) | Err(_) => {}
            }
        }
        match class {
            ExitClass::IoPort => {
                report.io_exits += 1;
                // I/O qualification: port in bits 16..31.
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.observed_byte = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                log::info!(
                    "[s9vm] I/O exit port={:#x} byte={:?} rip={:#x} len={}",
                    port,
                    report.observed_byte,
                    vcpu.guest().rip,
                    exit.instruction_length
                );
                // On a VM exit caused by an I/O instruction, GUEST_RIP points at
                // the instruction itself, not the next one: the processor does
                // not auto-advance. Skip it with the reported instruction length,
                // otherwise the resume re-executes the `out` forever.
                // SAFETY: the control block is loaded and the guest is inactive.
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt | ExitClass::InterruptWindow => {
                // At boot, host interrupts are masked: we simply
                // resume the guest.
            }
            ExitClass::PreemptionTimer => {
                // The guest time slice expired before the test finished: the
                // test is short, so this only happens on a very slow host.
                report.timer_exits += 1;
            }
            ExitClass::EntryFailure => {
                // SAFETY: the control block is still loaded; diagnostic
                // of the guest field refused by the processor.
                unsafe {
                    log::warn!("[s9vm] {}", vcpu.guest_diagnostics());
                }
                outcome = Err(SelftestError::BadExit("entry failure"));
                break;
            }
            _ => {
                let reason = ExitReason::decode(exit.raw_reason).reason;
                log::warn!(
                    "[s9vm] unexpected exit: reason={:#x} ({}) class={:?} qual={:#x} \
                     rip={:#x} exits={}",
                    reason,
                    reason_name(reason),
                    class,
                    exit.qualification,
                    vcpu.guest().rip,
                    report.total_exits,
                );
                // SAFETY: the control block is still loaded.
                unsafe {
                    log::warn!("[s9vm] {}", vcpu.guest_diagnostics());
                }
                outcome = Err(SelftestError::BadExit("unexpected exit"));
                break;
            }
        }
    }

    // SAFETY: the vCPU is no longer active; we unload its control block.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(())
            if report.io_exits == 1
                && report.halt_exits >= 1
                && report.emulated_exits >= 1
                && report.pic_readback == Some(PIC_READBACK) =>
        {
            Ok(report)
        }
        Ok(()) => Err(SelftestError::BadExit("guest device fast path failed")),
        Err(error) => Err(error),
    }
}

fn read_guest_pdptes(
    pages: &[(u64, &PhysFrame)],
    cr3: u64,
) -> Result<[u64; 4], SelftestError> {
    let base = cr3 & !0x1F;
    let page = base & !0xFFF;
    let offset = (base - page) as usize;
    let frame = pages
        .iter()
        .find(|(gpa, _)| *gpa == page)
        .map(|(_, frame)| *frame)
        .ok_or(SelftestError::BadExit("cr transition CR3 page"))?;
    let hpa = frame.start_address.as_u64() + offset as u64;
    let mut bytes = [0u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: HHDM maps the allocated frame.
        *byte = unsafe { *((crate::memory::phys_to_virt(hpa) as *const u8).add(index)) };
    }
    Ok(crate::s9vm::guest::pdptes_from_bytes(&bytes))
}

fn run_cr_transition(caps: &HwCaps) -> Result<(), SelftestError> {
    let gdt = alloc_frame()?;
    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let target = alloc_frame()?;
    let gdtr = alloc_frame()?;

    write_u64(&gdt, 0, 0);
    write_u64(&gdt, 8, 0x00AF_9A00_0000_FFFF);
    write_u64(&gdt, 16, 0x00CF_9200_0000_FFFF);
    write_bytes(&gdtr, &[0x17, 0x00, 0x00, 0x10, 0x00, 0x00]);

    write_u64(&pml4, 0, 0x3000 | 0x3);
    write_u64(&pdpt, 0, 0x4000 | 0x3);
    write_u64(&pd, 0, 0x83);

    write_bytes(
        &code,
        &[
            0x66, 0x0F, 0x01, 0x16, 0x00, 0x11,
            0x66, 0xB8, 0x00, 0x20, 0x00, 0x00,
            0x0F, 0x22, 0xD8,
            0x66, 0xB8, 0x20, 0x00, 0x00, 0x00,
            0x0F, 0x22, 0xE0,
            0x66, 0x31, 0xC0, 0x0F, 0xA2,
            0x66, 0xB9, 0x80, 0x00, 0x00, 0xC0,
            0x66, 0xB8, 0x00, 0x01, 0x00, 0x00,
            0x66, 0x31, 0xD2,
            0x0F, 0x30,
            0x66, 0x31, 0xC0, 0x0F, 0xA2,
            0x0F, 0x20, 0xC0,
            0x66, 0x0D, 0x01, 0x00, 0x00, 0x80,
            0x0F, 0x22, 0xC0,
            0x66, 0xEA, 0x00, 0x80, 0x00, 0x00, 0x08, 0x00,
        ],
    );
    write_bytes(&target, &[0xB0, b'T', 0xE6, 0xE9, 0xF4]);

    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (0x1000u64, &gdt),
        (0x1100, &gdtr),
        (0x2000, &pml4),
        (0x3000, &pdpt),
        (0x4000, &pd),
        (0x5000, &code),
        (0x6000, &stack),
        (0x8000, &target),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?
    }
    let pointer = second_level.pointer(caps);
    let guest = GuestState::real_mode(0x5000, 0x6FF0);
    let mut vcpu = Vcpu::new(caps, pointer)?;
    let fixed = crate::s9vm::guest::FixedBits {
        cr0_fixed0: caps.cr0_fixed0,
        cr0_fixed1: caps.cr0_fixed1,
        cr4_fixed0: caps.cr4_fixed0,
        cr4_fixed1: caps.cr4_fixed1,
    };
    guest
        .validate(&fixed, caps.unrestricted_guest)
        .map_err(|_| SelftestError::BadExit("cr transition guest state"))?;
    // SAFETY: VT-x active, interrupts disabled, block owned by this vCPU.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }
    let mut machine = Machine::new();
    let mut apic = LocalApic::new(0);
    let mut seen = false;
    for _ in 0..64 {
        // SAFETY: block loaded; interrupts disabled by the selftest caller.
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                // SAFETY: block still loaded.
                unsafe {
                    log::warn!("[s9vm] crtrans: {}", vcpu.guest_diagnostics());
                }
                return Err(SelftestError::from(error));
            }
        };
        let class = exit.class();
        if class == ExitClass::ControlRegister {
            // SAFETY: block loaded, guest inactive.
            if unsafe { vcpu.handle_cr_exit(exit.qualification, exit.instruction_length) }? {
                if vcpu.pdpte_reload_pending() {
                    let pdptes = read_guest_pdptes(&pages, vcpu.guest().cr3)?;
                    vcpu.set_pdptes(pdptes);
                    // SAFETY: block loaded, guest inactive.
                    unsafe { vcpu.write_pdptes()? };
                }
                continue;
            }
        }
        if matches!(class, ExitClass::Msr | ExitClass::Cpuid | ExitClass::EptViolation) {
            // SAFETY: block loaded, guest inactive.
            if matches!(
                unsafe { machine.handle(&mut vcpu, &mut apic, &exit) },
                Ok(true)
            ) {
                if class == ExitClass::Msr {
                    // SAFETY: block loaded, guest inactive.
                    unsafe { vcpu.sync_msr_state()? };
                }
                continue;
            }
        }
        if class == ExitClass::IoPort && ((exit.qualification >> 16) & 0xFFFF) as u16 == 0xE9 {
            let byte = (vcpu.guest().rax & 0xFF) as u8;
            // SAFETY: block loaded, guest inactive.
            unsafe { vcpu.advance_rip(u64::from(exit.instruction_length))? };
            if byte == b'T' {
                seen = true;
            }
            continue;
        }
        if class == ExitClass::Halt && seen {
            break;
        }
        // SAFETY: block loaded.
        unsafe {
            log::warn!(
                "[s9vm] crtrans unexpected exit {:#x}: {}",
                exit.raw_reason,
                vcpu.guest_diagnostics()
            );
        }
        return Err(SelftestError::BadExit("cr transition failed"));
    }
    // SAFETY: vCPU inactive.
    unsafe {
        let _ = vcpu.clear();
    }
    if seen {
        log::info!("[s9vm] crtrans PASS: real -> long transition");
        Ok(())
    } else {
        Err(SelftestError::BadExit("cr transition marker missing"))
    }
}

/// Runs the smoke test. Returns the report of the first variant that entered.
pub fn run(caps: &HwCaps) -> Result<SelftestReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }

    // Guest pages: PML4, PDPT, PD, code, stack, PT.
    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let pt = alloc_frame()?;

    // Guest paging tables: GVA = GPA identity over 6 pages.
    //
    // The entries must hold *guest-physical* addresses (the GPA_* constants),
    // not the host-physical frame addresses: the guest MMU walk yields GPAs,
    // which the EPT then translates to HPAs. Writing HPAs here sends the walk
    // to an unmapped GPA (EPT violation on the second level).
    write_u64(&pml4, 0, GPA_PDPT | 0x3);
    write_u64(&pdpt, 0, GPA_PD | 0x3);
    write_u64(&pd, 0, GPA_PT | 0x3);
    for page in 0..GUEST_PAGES {
        let gpa = page * crate::s9vm::mmu::PAGE_SIZE;
        write_u64(&pt, page as usize * 8, gpa | 0x3);
    }

    // Guest code:
    //   1. program the master 8259A (ICW1..ICW4) through ports 0x20/0x21;
    //   2. mask every line, then read the mask back (kernel fast path);
    //   3. write one byte to the debug port (policy path) and halt.
    // Steps 1 and 2 must be serviced by the kernel without a policy exit.
    write_bytes(
        &code,
        &[
            0xB0,
            0x11,
            0xE6,
            0x20, // mov al, 0x11 ; out 0x20, al (ICW1)
            0xB0,
            0x20,
            0xE6,
            0x21, // mov al, 0x20 ; out 0x21, al (ICW2)
            0xB0,
            0x04,
            0xE6,
            0x21, // mov al, 0x04 ; out 0x21, al (ICW3)
            0xB0,
            0x01,
            0xE6,
            0x21, // mov al, 0x01 ; out 0x21, al (ICW4)
            0xB0,
            0x00,
            0xE6,
            0x21, // mov al, 0x00 ; out 0x21, al (unmask)
            0xE4,
            0x21, // in al, 0x21 (mask = 0x00)
            0xB0,
            PIC_READBACK,
            0xE6,
            0x21, // mov al, 0xFF ; out 0x21, al
            0xE4,
            0x21, // in al, 0x21 (mask = 0xFF)
            0xB0,
            TEST_BYTE,
            0xE6,
            TEST_PORT as u8, // mov al, byte ; out 0xE9, al
            0xF4,            // hlt
        ],
    );

    // Second-level translation: GPA → HPA for the 6 pages.
    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (GPA_PML4, &pml4),
        (GPA_PDPT, &pdpt),
        (GPA_PD, &pd),
        (GPA_CODE, &code),
        (GPA_STACK, &stack),
        (GPA_PT, &pt),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?;
    }
    let pointer = second_level.pointer(caps);

    let guest = GuestState::long_mode_64(ENTRY_POINT, STACK_TOP, GPA_PML4);
    match run_guest(caps, pointer, &guest) {
        Ok(mut report) => {
            run_cr_transition(caps)?;
            report.variant = "canonical";
            log::info!("[s9vm] guest entered (canonical 64-bit flat state)");
            Ok(report)
        }
        Err(error) => {
            log::warn!("[s9vm] guest failed: {:?}", error);
            Err(error)
        }
    }
}

/// Report of the interrupt-delivery phase.
pub struct InterruptReport {
    pub total_exits: u32,
    pub window_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    pub injected: u32,
    pub observed_byte: Option<u8>,
}

/// Interrupt-delivery test.
///
/// The guest installs an interrupt gate for [`IRQ_VECTOR`], enables
/// interrupts, and expects the vector injected by the kernel. This exercises
/// the interrupt window: the guest is not interruptible at entry (`IF = 0`),
/// so the kernel arms interrupt-window exiting; the `sti` opens the window,
/// the kernel injects the pending vector, and the handler runs.
pub fn run_interrupt(caps: &HwCaps) -> Result<InterruptReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }

    // Guest pages: tables, code, stack, IDT.
    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let pt = alloc_frame()?;
    let idt = alloc_frame()?;
    let gdt = alloc_frame()?;

    // Identity guest paging over the eight pages.
    write_u64(&pml4, 0, GPA_PDPT | 0x3);
    write_u64(&pdpt, 0, GPA_PD | 0x3);
    write_u64(&pd, 0, GPA_PT | 0x3);
    for page in 0..IRQ_GUEST_PAGES {
        let gpa = page * crate::s9vm::mmu::PAGE_SIZE;
        write_u64(&pt, page as usize * 8, gpa | 0x3);
    }

    write_bytes(&code, &IRQ_GUEST_CODE);

    // Interrupt gate: present, DPL 0, 64-bit interrupt gate (type 0xE).
    let handler = GPA_CODE + IRQ_HANDLER_OFFSET;
    let low = (handler & 0xFFFF)
        | (0x8 << 16)          // code selector
        | (0x8E << 40)         // type: present, DPL 0, 64-bit interrupt gate
        | (((handler >> 16) & 0xFFFF) << 48);
    let high = handler >> 32;
    let entry_offset = usize::from(IRQ_VECTOR) * 16;
    write_u64(&idt, entry_offset, low);
    write_u64(&idt, entry_offset + 8, high);

    // Minimal GDT: null, 64-bit code (0x08), flat data (0x10).
    write_u64(&gdt, 8, GDT_CODE64);
    write_u64(&gdt, 16, GDT_DATA);

    // Second-level translation.
    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (GPA_PML4, &pml4),
        (GPA_PDPT, &pdpt),
        (GPA_PD, &pd),
        (GPA_CODE, &code),
        (GPA_STACK, &stack),
        (GPA_PT, &pt),
        (GPA_IDT, &idt),
        (GPA_GDT, &gdt),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?;
    }
    let pointer = second_level.pointer(caps);

    // The guest starts with interrupts disabled; the kernel will arm the
    // interrupt window.
    let mut guest = GuestState::long_mode_64(ENTRY_POINT, STACK_TOP, GPA_PML4);
    guest.idtr_base = GPA_IDT;
    guest.idtr_limit = u32::from(IRQ_VECTOR) * 16 + 15;
    // Interrupt delivery reloads CS from the gate selector, which reads the
    // code-segment descriptor from the GDT.
    guest.gdtr_base = GPA_GDT;
    guest.gdtr_limit = 16 + 7;

    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x is active on this CPU (checked above), interrupts are
    // disabled, and the block was just created for this vCPU.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut apic = LocalApic::new(0);
    apic.inject(IRQ_VECTOR);

    let mut report = InterruptReport {
        total_exits: 0,
        window_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        injected: 0,
        observed_byte: None,
    };
    let mut window_armed = false;
    let mut outcome: Result<(), SelftestError> = Ok(());

    for _ in 0..32 {
        // Same delivery policy as the execution loop: RFLAGS.IF plus the
        // interruptibility state (blocking by STI/MOV SS suppresses delivery).
        let pending = apic.pending_vector();
        let mut interruptible = vcpu.guest().rflags & (1 << 9) != 0;
        if interruptible && pending.is_some() {
            // SAFETY: block loaded, guest inactive.
            match unsafe { vcpu.interruptibility() } {
                Ok(state) => interruptible = interrupt_deliverable(true, state),
                Err(error) => {
                    outcome = Err(SelftestError::from(error));
                    break;
                }
            }
        }
        match interrupt_action(pending.is_some(), interruptible, window_armed) {
            InterruptAction::Inject => {
                if let Some(vector) = pending {
                    // SAFETY: the block is loaded and the guest is inactive.
                    unsafe {
                        vcpu.inject_interrupt(vector)?;
                    }
                    let _ = apic.service();
                    report.injected += 1;
                }
                if window_armed {
                    // SAFETY: same contract.
                    unsafe {
                        vcpu.set_interrupt_window_exiting(caps, false)?;
                    }
                    window_armed = false;
                }
            }
            InterruptAction::ArmWindow => {
                // SAFETY: same contract.
                window_armed = unsafe { vcpu.set_interrupt_window_exiting(caps, true)? };
                if !window_armed {
                    outcome = Err(SelftestError::BadExit("interrupt window unavailable"));
                    break;
                }
            }
            InterruptAction::DisarmWindow => {
                // SAFETY: same contract.
                unsafe {
                    vcpu.set_interrupt_window_exiting(caps, false)?;
                }
                window_armed = false;
            }
            InterruptAction::None => {}
        }

        // SAFETY: `run` contract (block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        match ExitReason::decode(exit.raw_reason).class() {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.observed_byte = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                // SAFETY: block loaded, guest inactive.
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::InterruptWindow => {
                report.window_exits += 1;
            }
            ExitClass::PreemptionTimer => {}
            ExitClass::ExternalInterrupt => {}
            other => {
                log::warn!(
                    "[s9vm] interrupt test: unexpected exit class={:?} reason={:#x} \
                     qual={:#x} intr={:#x} rflags={:#x} rip={:#x} window={}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    exit.interrupt_info,
                    vcpu.guest().rflags,
                    vcpu.guest().rip,
                    window_armed
                );
                outcome = Err(SelftestError::BadExit("unexpected interrupt-test exit"));
                break;
            }
        }
    }

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(())
            if report.injected >= 1
                && report.halt_exits >= 1
                && report.observed_byte == Some(IRQ_BYTE) =>
        {
            Ok(report)
        }
        Ok(()) => Err(SelftestError::BadExit("interrupt was not delivered")),
        Err(error) => Err(error),
    }
}

/// Report of the console phase.
pub struct ConsoleReport {
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    pub total_exits: u32,
    pub emulated_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    pub marker: Option<u8>,
    pub output: Vec<u8>,
}

/// Console transport test.
///
/// The kernel prepares a transmit queue (descriptor, available ring, buffer)
/// **and** a receive queue in guest memory, and queues one input byte. The
/// guest programs the transport page, notifies the transmit queue (the device
/// must collect the buffer) and then the receive queue (the device must write
/// the queued byte into the guest buffer). The guest reports that byte on the
/// debug port. This validates both directions of the transport: EPT
/// violation, instruction replay, register file, split-queue access to guest
/// memory, and the input/output routing.
pub fn run_console(caps: &HwCaps) -> Result<ConsoleReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }

    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let pt = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let queues = alloc_frame()?;
    let buffer = alloc_frame()?;
    let pd_high = alloc_frame()?;

    // Identity guest paging over the nine pages, plus a 2 MiB identity page
    // covering the device MMIO window. Without it the guest would take a page
    // fault (unmapped linear address) *before* the EPT violation that the
    // transport emulation relies on, and with no IDT that is a triple fault.
    write_u64(&pml4, 0, CONSOLE_GPA_PDPT | 0x3);
    write_u64(&pdpt, 0, CONSOLE_GPA_PD | 0x3);
    write_u64(&pdpt, 3 * 8, CONSOLE_GPA_PD_HIGH | 0x3);
    write_u64(&pd, 0, CONSOLE_GPA_PT | 0x3);
    write_u64(
        &pd_high,
        CONSOLE_PD_MMIO_INDEX * 8,
        CONSOLE_GPA_MMIO_WINDOW | 0x83, // present | read-write | 2 MiB page
    );
    for page in 0..CONSOLE_GUEST_PAGES {
        let gpa = page * crate::s9vm::mmu::PAGE_SIZE;
        write_u64(&pt, page as usize * 8, gpa | 0x3);
    }

    write_bytes(&code, CONSOLE_GUEST_CODE);

    // Transmit queue prepared by the kernel:
    // - descriptor 0 at offset 0: device-readable buffer;
    // - available ring at offset 0x100: one published descriptor;
    // - used ring at offset 0x200: zeroed.
    let descriptor: [u8; 16] = {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&GPA_CONSOLE_BUFFER.to_le_bytes());
        bytes[8..12].copy_from_slice(&(CONSOLE_TEXT.len() as u32).to_le_bytes());
        bytes
    };
    write_bytes(&queues, &descriptor);
    // flags = 0, idx = 1, ring[0] = 0 (transmit).
    write_u64(&queues, 0x100, 1 << 16);

    // Receive queue: descriptor 0 at +0x400 points to the buffer at +0x7400
    // and is device-writable; available ring at +0x500 publishes it.
    let receive = [0u8; 16];
    let mut receive = receive;
    receive[..8].copy_from_slice(&(GPA_CONSOLE_BUFFER + 0x400).to_le_bytes());
    receive[8..12].copy_from_slice(&16u32.to_le_bytes());
    receive[12..14].copy_from_slice(&virtio::DESC_F_WRITE.to_le_bytes());
    write_bytes(&queues, &[]);
    write_bytes_at(&queues, 0x400, &receive);
    write_u64(&queues, 0x500, 1 << 16);

    write_bytes(&buffer, CONSOLE_TEXT);

    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (CONSOLE_GPA_PML4, &pml4),
        (CONSOLE_GPA_PDPT, &pdpt),
        (CONSOLE_GPA_PD, &pd),
        (CONSOLE_GPA_PT, &pt),
        (CONSOLE_GPA_CODE, &code),
        (CONSOLE_GPA_STACK, &stack),
        (GPA_QUEUES, &queues),
        (GPA_CONSOLE_BUFFER, &buffer),
        (CONSOLE_GPA_PD_HIGH, &pd_high),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?;
    }
    let pointer = second_level.pointer(caps);

    let guest = GuestState::long_mode_64(
        CONSOLE_GPA_CODE,
        CONSOLE_GPA_STACK + 0x800,
        CONSOLE_GPA_PML4,
    );
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x is active on this CPU, interrupts are disabled and the
    // control block was just created for this vCPU.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut machine = Machine::new();
    // One byte is waiting in the console input queue before the guest starts.
    machine.devices_mut().console.push_input(&[CONSOLE_RX_BYTE]);
    let mut apic = LocalApic::new(0);
    let mut report = ConsoleReport {
        external_interrupt_exits: 0,
        total_exits: 0,
        emulated_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        marker: None,
        output: Vec::new(),
    };
    let mut outcome: Result<(), SelftestError> = Ok(());

    for _ in 0..64 {
        // SAFETY: `run` contract (block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        let class = ExitReason::decode(exit.raw_reason).class();
        if matches!(
            class,
            ExitClass::IoPort | ExitClass::Msr | ExitClass::EptViolation
        ) {
            // SAFETY: block loaded, guest inactive.
            match unsafe { machine.handle(&mut vcpu, &mut apic, &exit) } {
                Ok(true) => {
                    report.emulated_exits += 1;
                    report.output.extend(machine.drain_console());
                    let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                    if class == ExitClass::IoPort && port == TEST_PORT {
                        report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                    }
                    continue;
                }
                Ok(false) | Err(_) => {}
            }
        }
        match class {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                // SAFETY: block loaded, guest inactive.
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                log::warn!(
                    "[s9vm] console test: unexpected exit class={:?} reason={:#x} \
                     qual={:#x} gpa={:#x} rip={:#x}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    exit.guest_physical_address,
                    vcpu.guest().rip
                );
                outcome = Err(SelftestError::BadExit("unexpected console-test exit"));
                break;
            }
        }
    }

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(())
            if report.halt_exits >= 1
                && report.marker == Some(CONSOLE_RX_BYTE)
                && report.output == CONSOLE_TEXT =>
        {
            Ok(report)
        }
        Ok(()) => Err(SelftestError::BadExit("console data was not delivered")),
        Err(error) => Err(error),
    }
}

/// Report of the block phase.
pub struct BlockReport {
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    pub total_exits: u32,
    pub emulated_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    pub marker: Option<u8>,
    pub requests: u32,
    pub status: u8,
}

/// Block transport test.
///
/// The kernel publishes a read request in guest memory (header, 512-byte data
/// buffer, status byte) and pre-fills disk sector 0. The guest programs the
/// transport, notifies the request queue, and reads back the first byte of the
/// data buffer. This validates the block model end to end: EPT violation,
/// instruction replay, request parsing, disk access and completion.
pub fn run_blk(caps: &HwCaps) -> Result<BlockReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }

    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let pt = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let queues = alloc_frame()?;
    let buffer = alloc_frame()?;
    let pd_high = alloc_frame()?;

    // Same guest layout as the console phase: identity pages plus a 2 MiB
    // identity page covering the device MMIO window.
    write_u64(&pml4, 0, CONSOLE_GPA_PDPT | 0x3);
    write_u64(&pdpt, 0, CONSOLE_GPA_PD | 0x3);
    write_u64(&pdpt, 3 * 8, CONSOLE_GPA_PD_HIGH | 0x3);
    write_u64(&pd, 0, CONSOLE_GPA_PT | 0x3);
    write_u64(
        &pd_high,
        CONSOLE_PD_MMIO_INDEX * 8,
        CONSOLE_GPA_MMIO_WINDOW | 0x83,
    );
    for page in 0..CONSOLE_GUEST_PAGES {
        let gpa = page * crate::s9vm::mmu::PAGE_SIZE;
        write_u64(&pt, page as usize * 8, gpa | 0x3);
    }

    write_bytes(&code, BLK_GUEST_CODE);

    // Request prepared by the kernel:
    // - header at buffer+0x000 (type IN, sector 0);
    // - data buffer at buffer+0x040;
    // - status byte at buffer+0x400;
    // - descriptor chain: header (readable), data (writable), status (writable).
    write_u64(&buffer, 0, u64::from(virtio_blk::request::IN));
    write_u64(&buffer, 8, 0); // sector 0
    let mut descriptors = [0u8; 3 * 16];
    let header = virtio::Descriptor {
        addr: GPA_CONSOLE_BUFFER + 0x000,
        len: 16,
        flags: virtio::DESC_F_NEXT,
        next: 1,
    };
    let data = virtio::Descriptor {
        addr: GPA_CONSOLE_BUFFER + 0x040,
        len: 512,
        flags: virtio::DESC_F_NEXT | virtio::DESC_F_WRITE,
        next: 2,
    };
    let status = virtio::Descriptor {
        addr: GPA_CONSOLE_BUFFER + 0x400,
        len: 1,
        flags: virtio::DESC_F_WRITE,
        next: 0,
    };
    descriptors[..16].copy_from_slice(&header.encode());
    descriptors[16..32].copy_from_slice(&data.encode());
    descriptors[32..].copy_from_slice(&status.encode());
    write_bytes(&queues, &descriptors);
    // Available ring: idx = 1, ring[0] = 0.
    write_u64(&queues, 0x100, 1 << 16);

    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (CONSOLE_GPA_PML4, &pml4),
        (CONSOLE_GPA_PDPT, &pdpt),
        (CONSOLE_GPA_PD, &pd),
        (CONSOLE_GPA_PT, &pt),
        (CONSOLE_GPA_CODE, &code),
        (CONSOLE_GPA_STACK, &stack),
        (GPA_QUEUES, &queues),
        (GPA_CONSOLE_BUFFER, &buffer),
        (CONSOLE_GPA_PD_HIGH, &pd_high),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?;
    }
    let pointer = second_level.pointer(caps);

    let guest = GuestState::long_mode_64(
        CONSOLE_GPA_CODE,
        CONSOLE_GPA_STACK + 0x800,
        CONSOLE_GPA_PML4,
    );
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x active, interrupts disabled, control block freshly created.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut machine = Machine::new();
    // Disk content: first sector starts with the marker the guest reads back.
    let mut sector = [0u8; 512];
    sector[0] = BLK_MARKER;
    sector[1] = b'K';
    machine.devices_mut().blk.write_sector(0, &sector);
    let mut apic = LocalApic::new(0);

    let mut report = BlockReport {
        external_interrupt_exits: 0,
        total_exits: 0,
        emulated_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        marker: None,
        requests: 0,
        status: 0,
    };
    let mut outcome: Result<(), SelftestError> = Ok(());

    for _ in 0..64 {
        // SAFETY: `run` contract.
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        let class = ExitReason::decode(exit.raw_reason).class();
        if matches!(
            class,
            ExitClass::IoPort | ExitClass::Msr | ExitClass::EptViolation
        ) {
            // SAFETY: block loaded, guest inactive.
            match unsafe { machine.handle(&mut vcpu, &mut apic, &exit) } {
                Ok(true) => {
                    report.emulated_exits += 1;
                    let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                    if class == ExitClass::IoPort && port == TEST_PORT {
                        report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                    }
                    continue;
                }
                Ok(false) | Err(_) => {}
            }
        }
        match class {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                // SAFETY: block loaded, guest inactive.
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                log::warn!(
                    "[s9vm] block test: unexpected exit class={:?} reason={:#x} qual={:#x} \
                     gpa={:#x} rip={:#x}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    exit.guest_physical_address,
                    vcpu.guest().rip
                );
                outcome = Err(SelftestError::BadExit("unexpected block-test exit"));
                break;
            }
        }
    }

    report.requests = machine.devices().blk.completed();
    report.status = machine.devices().blk.last_status();

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(())
            if report.halt_exits >= 1
                && report.marker == Some(BLK_MARKER)
                && report.status == virtio_blk::request_status::OK
                && report.requests >= 1 =>
        {
            Ok(report)
        }
        Ok(()) => Err(SelftestError::BadExit("block request was not served")),
        Err(error) => Err(error),
    }
}

/// Report of the network phase.
pub struct NetworkReport {
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    pub total_exits: u32,
    pub emulated_exits: u32,
    pub halt_exits: u32,
    pub marker: Option<u8>,
    pub transmitted: u32,
    pub payload: Vec<u8>,
}

/// Network transport test.
///
/// The kernel publishes a transmit packet (10-byte virtio_net_hdr + payload)
/// in guest memory; the guest programs the transport and notifies the transmit
/// queue. The device model must capture the payload. This validates the
/// network transport page end to end.
pub fn run_net(caps: &HwCaps) -> Result<NetworkReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }

    let pml4 = alloc_frame()?;
    let pdpt = alloc_frame()?;
    let pd = alloc_frame()?;
    let pt = alloc_frame()?;
    let code = alloc_frame()?;
    let stack = alloc_frame()?;
    let queues = alloc_frame()?;
    let buffer = alloc_frame()?;
    let pd_high = alloc_frame()?;

    write_u64(&pml4, 0, CONSOLE_GPA_PDPT | 0x3);
    write_u64(&pdpt, 0, CONSOLE_GPA_PD | 0x3);
    write_u64(&pdpt, 3 * 8, CONSOLE_GPA_PD_HIGH | 0x3);
    write_u64(&pd, 0, CONSOLE_GPA_PT | 0x3);
    write_u64(
        &pd_high,
        CONSOLE_PD_MMIO_INDEX * 8,
        CONSOLE_GPA_MMIO_WINDOW | 0x83,
    );
    for page in 0..CONSOLE_GUEST_PAGES {
        let gpa = page * crate::s9vm::mmu::PAGE_SIZE;
        write_u64(&pt, page as usize * 8, gpa | 0x3);
    }

    write_bytes(&code, NET_GUEST_CODE);

    // Transmit packet: zeroed network header, then the frame; one readable
    // descriptor publishes it.
    let mut packet = alloc::vec![0u8; virtio_net::NET_HDR_SIZE];
    packet.extend_from_slice(NET_FRAME);
    write_bytes(&buffer, &packet);
    let descriptor = virtio::Descriptor {
        addr: GPA_CONSOLE_BUFFER,
        len: packet.len() as u32,
        flags: 0,
        next: 0,
    };
    write_bytes(&queues, &descriptor.encode());
    // Available ring: idx = 1, ring[0] = 0.
    write_u64(&queues, 0x100, 1 << 16);

    let mut second_level = SecondLevelMemory::new().map_err(|_| SelftestError::Mmu)?;
    let pages = [
        (CONSOLE_GPA_PML4, &pml4),
        (CONSOLE_GPA_PDPT, &pdpt),
        (CONSOLE_GPA_PD, &pd),
        (CONSOLE_GPA_PT, &pt),
        (CONSOLE_GPA_CODE, &code),
        (CONSOLE_GPA_STACK, &stack),
        (GPA_QUEUES, &queues),
        (GPA_CONSOLE_BUFFER, &buffer),
        (CONSOLE_GPA_PD_HIGH, &pd_high),
    ];
    for (gpa, frame) in pages {
        second_level
            .map_4k(
                gpa,
                frame.start_address.as_u64(),
                crate::s9vm::mmu::Perms::read_write_execute(),
            )
            .map_err(|_| SelftestError::Mmu)?;
    }
    let pointer = second_level.pointer(caps);

    let guest = GuestState::long_mode_64(
        CONSOLE_GPA_CODE,
        CONSOLE_GPA_STACK + 0x800,
        CONSOLE_GPA_PML4,
    );
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x active, interrupts disabled, control block freshly created.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut machine = Machine::new();
    let mut apic = LocalApic::new(0);
    let mut report = NetworkReport {
        external_interrupt_exits: 0,
        total_exits: 0,
        emulated_exits: 0,
        halt_exits: 0,
        marker: None,
        transmitted: 0,
        payload: Vec::new(),
    };
    let mut outcome: Result<(), SelftestError> = Ok(());

    for _ in 0..64 {
        // SAFETY: `run` contract.
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        let class = ExitReason::decode(exit.raw_reason).class();
        if matches!(
            class,
            ExitClass::IoPort | ExitClass::Msr | ExitClass::EptViolation
        ) {
            // SAFETY: block loaded, guest inactive.
            match unsafe { machine.handle(&mut vcpu, &mut apic, &exit) } {
                Ok(true) => {
                    report.emulated_exits += 1;
                    let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                    if class == ExitClass::IoPort && port == TEST_PORT {
                        report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                    }
                    continue;
                }
                Ok(false) | Err(_) => {}
            }
        }
        match class {
            ExitClass::IoPort => {
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                // SAFETY: block loaded, guest inactive.
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                log::warn!(
                    "[s9vm] network test: unexpected exit class={:?} reason={:#x} qual={:#x} \
                     gpa={:#x} rip={:#x}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    exit.guest_physical_address,
                    vcpu.guest().rip
                );
                outcome = Err(SelftestError::BadExit("unexpected network-test exit"));
                break;
            }
        }
    }

    report.transmitted = machine.devices().net.frames_sent();
    report.payload = machine.drain_network();

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(())
            if report.halt_exits >= 1
                && report.marker == Some(NET_MARKER)
                && report.transmitted >= 1
                && report.payload == NET_FRAME =>
        {
            Ok(report)
        }
        Ok(()) => Err(SelftestError::BadExit("network frame was not transmitted")),
        Err(error) => Err(error),
    }
}

/// Report of the image-loader phase.
pub struct LoaderReport {
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    pub total_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    /// Byte written by the loaded guest on the debug port.
    pub marker: Option<u8>,
    /// Guest-physical entry point returned by the loader.
    pub entry: u64,
    /// Guest-physical image base address.
    pub image_base: u64,
    /// Guest pages covered by the loaded image span.
    pub pages: u64,
}

/// Writes a little-endian `u16` at `offset` inside a byte buffer.
fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian `u32` at `offset` inside a byte buffer.
fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes a little-endian `u64` at `offset` inside a byte buffer.
fn put_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Builds a minimal ELF64 guest image in kernel memory.
///
/// Layout: ELF64 header, one `PT_LOAD` program header, then the guest code at
/// [`LOADER_CODE_OFFSET`]. The segment is loaded at [`LOADER_IMAGE_BASE`], its
/// file-backed prefix (`p_filesz`) covers the header and the code, and its
/// memory size (`p_memsz`) is one full page: the loader must zero the rest of
/// the page (BSS).
fn loader_image() -> Vec<u8> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;
    let code_offset = LOADER_CODE_OFFSET as usize;
    // Payload: zero padding up to the code page offset, then the code bytes.
    let mut image = vec![0u8; code_offset];
    image.extend_from_slice(LOADER_CODE);
    let file_size = image.len() as u64;

    // File header and program header table, written by the shared builder.
    {
        let mut builder =
            ImageWriter::new(&mut image, ET_EXEC, LOADER_IMAGE_BASE + LOADER_CODE_OFFSET)
                .expect("static loader image: header fits");
        builder
            .add_load(
                PF_R | PF_X,
                0,
                LOADER_IMAGE_BASE,
                file_size,
                page_size,
                page_size,
            )
            .expect("static loader image: program header fits");
        let _ = builder.finish();
    }
    image
}

/// Returns the HHDM pointer of the guest page at `gpa` in a world.
fn world_page(world_id: u64, gpa: u64) -> Result<*mut u8, SelftestError> {
    let hpa = vm::debug_translate(world_id, gpa).ok_or(SelftestError::Mmu)?;
    Ok(crate::memory::phys_to_virt(hpa) as *mut u8)
}

/// Writes a 64-bit page-table entry at `offset` inside the guest page at `gpa`.
fn write_world_u64(
    world_id: u64,
    gpa: u64,
    offset: usize,
    value: u64,
) -> Result<(), SelftestError> {
    let end = offset.checked_add(8);
    if offset % 8 != 0 || end.map_or(true, |end| end > crate::s9vm::mmu::PAGE_SIZE as usize) {
        return Err(SelftestError::BadExit("write crosses a page boundary"));
    }
    let page = world_page(world_id, gpa)?;
    // SAFETY: the page belongs to a world reserved for this test, is mapped by
    // the HHDM, and the bounds check above keeps the aligned `offset + 8`
    // inside the 4 KiB page.
    unsafe {
        core::ptr::write_volatile(page.add(offset) as *mut u64, value);
    }
    Ok(())
}

/// Reads one byte of the guest page at `gpa` in a world.
fn read_world_byte(world_id: u64, gpa: u64) -> Result<u8, SelftestError> {
    let page = world_page(world_id, gpa)?;
    // SAFETY: same invariant as `write_world_u64`; the first byte is inside
    // the page.
    Ok(unsafe { core::ptr::read_volatile(page) })
}

/// Reads `out.len()` bytes at `gpa` in a world; the range must stay inside one
/// guest page.
fn read_world_bytes(world_id: u64, gpa: u64, out: &mut [u8]) -> Result<(), SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE as usize;
    let offset = (gpa as usize) & (page_size - 1);
    if out.len() > page_size || offset + out.len() > page_size {
        return Err(SelftestError::BadExit("read crosses a page boundary"));
    }
    let page = world_page(world_id, gpa)?;
    // SAFETY: the page belongs to a world reserved for this test, is mapped by
    // the HHDM, and the bounds check above keeps the read inside the page.
    unsafe {
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = core::ptr::read_volatile(page.add(index));
        }
    }
    Ok(())
}

/// Writes `bytes` at the start of the guest page at `gpa` in a world.
fn write_world_bytes(world_id: u64, gpa: u64, bytes: &[u8]) -> Result<(), SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE as usize;
    if bytes.len() > page_size {
        return Err(SelftestError::BadExit("payload crosses a page boundary"));
    }
    let page = world_page(world_id, gpa)?;
    // SAFETY: the page belongs to a world reserved for this test, is mapped by
    // the HHDM, and the length check above keeps the write inside the page.
    unsafe {
        for (index, byte) in bytes.iter().enumerate() {
            core::ptr::write_volatile(page.add(index), *byte);
        }
    }
    Ok(())
}

/// Image-loader test.
///
/// Builds a small ELF64 image in kernel memory and loads it into a fresh world
/// with [`vm::load_image`]: guest pages mapped through `map_memory`, file-backed
/// bytes copied page by page (GPA -> HPA -> HHDM), zero-filled tail. The image
/// is then entered exactly like the other phases: the guest writes its marker
/// on the debug port and halts. The guest page tables are the canonical
/// identity layout; the run uses the world's own second-level tables
/// (`vm::second_level_pointer`), so the executed image and its EPT are exactly
/// the ones `map_memory`/`load_image` produced.
pub fn run_loader(caps: &HwCaps) -> Result<LoaderReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }
    // The world is destroyed on every path, including failures.
    let record = vm::create(b"s9vm-loader", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_loader_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Loader phase without the guest entry.
///
/// Runs exactly the loader memory path of [`run_loader`] (world memory
/// mapping, guest page tables, [`vm::load_image`] with its copy and BSS
/// zero-fill, the post-load checks, then the world teardown) but stops before
/// the `Vcpu` is created. It therefore needs **no VT-x**: it is the diagnostic
/// of choice to check the frame/world bookkeeping of the loader on any host,
/// and it names a regression in that path from the serial log alone.
pub fn run_loader_dry(caps: &HwCaps) -> Result<LoaderReport, SelftestError> {
    let record = vm::create(b"s9vm-loader-dry", 0).ok_or(SelftestError::VmFail(1))?;
    let result = loader_dry_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Body of the dry loader phase; the caller owns and destroys the world.
fn loader_dry_in_world(caps: &HwCaps, world_id: u64) -> Result<LoaderReport, SelftestError> {
    let loaded = prepare_loader_world(caps, world_id)?;
    Ok(LoaderReport {
        external_interrupt_exits: 0,
        total_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        marker: None,
        entry: loaded.entry,
        image_base: loaded.image_base,
        pages: loaded.span_pages(),
    })
}

/// Maps the loader test's world memory, installs the guest page tables and
/// loads the ELF image, checking the copy and the BSS zero-fill.
///
/// Shared by the full loader phase and the VT-x-free dry run.
fn prepare_loader_world(caps: &HwCaps, world_id: u64) -> Result<vm::LoadedImage, SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;

    // 1. Guest memory backing the page tables and the stack. The image pages
    //    are mapped by the loader itself, which also allocates them.
    for gpa in [
        LOADER_GPA_PML4,
        LOADER_GPA_PDPT,
        LOADER_GPA_PD,
        LOADER_GPA_PT,
        LOADER_GPA_STACK,
    ] {
        vm::map_memory(world_id, caps, gpa, page_size, LOADER_GUEST_PERMS, 0)
            .map_err(|_| SelftestError::VmFail(2))?;
    }

    // 2. Identity guest paging over the pages the guest touches. A single page
    //    table maps the first 2 MiB, which covers every GPA of the phase.
    write_world_u64(world_id, LOADER_GPA_PML4, 0, LOADER_GPA_PDPT | 0x3)?;
    write_world_u64(world_id, LOADER_GPA_PDPT, 0, LOADER_GPA_PD | 0x3)?;
    write_world_u64(world_id, LOADER_GPA_PD, 0, LOADER_GPA_PT | 0x3)?;
    for gpa in [
        LOADER_GPA_PML4,
        LOADER_GPA_PDPT,
        LOADER_GPA_PD,
        LOADER_GPA_PT,
        LOADER_IMAGE_BASE,
        LOADER_GPA_STACK,
    ] {
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, LOADER_GPA_PT, index * 8, gpa | 0x3)?;
    }

    // 3. Loads the image through the kernel loader.
    let image = loader_image();
    let loaded = vm::load_image(world_id, caps, &image, LOADER_IMAGE_BASE)
        .map_err(|_| SelftestError::VmFail(3))?;
    let expected_entry = LOADER_IMAGE_BASE + LOADER_CODE_OFFSET;
    if loaded.entry != expected_entry
        || loaded.image_base != LOADER_IMAGE_BASE
        || loaded.span_min != LOADER_IMAGE_BASE
        || loaded.span_max != LOADER_IMAGE_BASE + page_size
    {
        return Err(SelftestError::BadExit("loader returned an unexpected plan"));
    }
    // The copy and the zero-fill are observable through the world translation:
    // first opcode of the guest code, then one byte of the BSS tail.
    if read_world_byte(world_id, loaded.entry)? != LOADER_CODE[0] {
        return Err(SelftestError::BadExit("image data was not copied"));
    }
    if read_world_byte(world_id, LOADER_IMAGE_BASE + 0x800)? != 0 {
        return Err(SelftestError::BadExit("image BSS was not zeroed"));
    }
    Ok(loaded)
}

/// Body of the loader phase; the caller owns and destroys the world.
fn run_loader_in_world(caps: &HwCaps, world_id: u64) -> Result<LoaderReport, SelftestError> {
    let loaded = prepare_loader_world(caps, world_id)?;

    // Uses the world's own second-level translation tables: the run must
    // exercise the EPT built by `map_memory` and the loader, not a copy.
    let pointer = vm::second_level_pointer(world_id, caps).map_err(|_| SelftestError::VmFail(4))?;

    // The vCPU allocation is the first typed frame allocation of this phase
    // (the buddy allocator itself only seeds segment bitmaps during boot):
    // report the frame-metadata state right before it, so a "not initialized"
    // panic is attributable to the boot plan or to a post-boot clobber.
    let (meta_base, meta_frames, meta_init, plan_ram, plan_bytes) =
        crate::memory::frame::metadata_snapshot();
    log::info!(
        "[s9vm] loadertest: creating the vCPU (metadata base={meta_base:#x} \
         frames={meta_frames} init={meta_init:#x} plan_ram={plan_ram:#x} \
         plan_bytes={plan_bytes})"
    );

    // Enters the loaded image: RIP is the relocated entry point returned by
    // the loader, RSP points into the guest stack page.
    let guest = GuestState::long_mode_64(loaded.entry, LOADER_STACK_TOP, LOADER_GPA_PML4);
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x is active on this CPU (checked by the caller), interrupts
    // are disabled and the control block was just created for this vCPU.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut report = LoaderReport {
        external_interrupt_exits: 0,
        total_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        marker: None,
        entry: loaded.entry,
        image_base: loaded.image_base,
        pages: loaded.span_pages(),
    };
    let mut outcome: Result<(), SelftestError> = Ok(());
    for _ in 0..32 {
        // SAFETY: `run` contract (block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        match ExitReason::decode(exit.raw_reason).class() {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    report.marker = Some((vcpu.guest().rax & 0xFF) as u8);
                }
                // SAFETY: the control block is loaded and the guest is
                // inactive (we are in the exit handler).
                unsafe {
                    vcpu.advance_rip(u64::from(exit.instruction_length))?;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                // Report enough context to tell a bad guest payload from a
                // bad page table: how far the guest got (marker, I/O count) and
                // where it faulted.
                log::warn!(
                    "[s9vm] loader test: unexpected exit class={:?} reason={:#x} \
                     qual={:#x} rip={:#x} marker={:?} io={} total={}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    vcpu.guest().rip,
                    report.marker,
                    report.io_exits,
                    report.total_exits
                );
                outcome = Err(SelftestError::BadExit("unexpected loader-test exit"));
                break;
            }
        }
    }

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    match outcome {
        Ok(()) if report.halt_exits >= 1 && report.marker == Some(LOADER_MARKER) => Ok(report),
        Ok(()) => Err(SelftestError::BadExit(
            "loaded image did not report its marker",
        )),
        Err(error) => Err(error),
    }
}

/// Report of the boot-protocol loader dry run.
pub struct BootProtocolReport {
    /// Guest-physical address the protected-mode image was copied to.
    pub kernel_base: u64,
    /// Length of the copied protected-mode part.
    pub kernel_bytes: u64,
    /// `init_size` window the kernel needs.
    pub init_size: u64,
    /// Guest-physical address of the 64-bit entry point.
    pub entry: u64,
    /// Guest-physical address of the boot parameter page.
    pub boot_params_gpa: u64,
    /// Guest-physical address of the command line.
    pub cmdline_gpa: u64,
    /// Guest-physical address of the entry-contract GDT.
    pub gdt_gpa: u64,
    /// Number of 4 KiB tables the guest page tables use.
    pub table_pages: u64,
    /// Number of identity ranges handed to the guest.
    pub identity_ranges: usize,
}

/// Builds a minimal boot-protocol image in kernel memory.
///
/// Layout: one boot sector, four setup sectors (`setup_sects = 4`), then a
/// 64 KiB protected-mode body. The setup header carries the fields a loader
/// reads: `HdrS`, the boot flag, protocol 2.15, `LOADED_HIGH`, the 64-bit entry
/// (`XLF_KERNEL_64`), a relocatable image with a 2 MiB alignment and an 8 MiB
/// `init_size`. The body starts with the bytes the 64-bit entry point would
/// execute; the dry run checks they landed at `entry = base + 0x200`.
fn boot_protocol_image() -> Vec<u8> {
    const SETUP_SECTORS: u8 = 4;
    const PROTECTED_MODE_LEN: usize = 64 * 1024;
    const HEADER_VERSION: u16 = 0x020F;
    const INIT_SIZE: u32 = 8 * 1024 * 1024;
    const KERNEL_ALIGNMENT: u32 = 2 * 1024 * 1024;

    let setup_bytes = (usize::from(SETUP_SECTORS) + 1) * bzimage::SECTOR_SIZE;
    let mut image = vec![0u8; setup_bytes + PROTECTED_MODE_LEN];
    // Setup header (boot protocol offsets).
    image[0x1F1] = SETUP_SECTORS;
    put_u16(&mut image, 0x1FE, bzimage::BOOT_FLAG);
    put_u32(&mut image, 0x202, bzimage::HEADER_MAGIC);
    put_u16(&mut image, 0x206, HEADER_VERSION);
    image[0x210] = 0xFF; // type_of_loader: undefined
    image[0x211] = bzimage::LOADED_HIGH | 0x80; // LOADED_HIGH | CAN_USE_HEAP
    put_u32(&mut image, 0x214, bzimage::DEFAULT_CODE32_START as u32);
    put_u32(&mut image, 0x22C, zeropage::DEFAULT_INITRD_ADDR_MAX); // initrd_addr_max
    put_u32(&mut image, 0x230, KERNEL_ALIGNMENT);
    image[0x234] = 1; // relocatable
    image[0x235] = 12; // min_alignment: 4 KiB
    put_u16(&mut image, 0x236, bzimage::XLF_KERNEL_64);
    put_u32(&mut image, 0x238, zeropage::DEFAULT_CMDLINE_SIZE);
    put_u32(&mut image, 0x23C, bzimage::SUBARCH_PC);
    put_u64(&mut image, 0x258, bzimage::DEFAULT_CODE32_START);
    put_u32(&mut image, 0x260, INIT_SIZE);
    // Protected-mode body: a deterministic pattern with the entry bytes at
    // offset 0x200 (the 64-bit entry is the loaded base plus 0x200).
    for (index, byte) in image[setup_bytes..].iter_mut().enumerate() {
        *byte = (index & 0xFF) as u8;
    }
    image[setup_bytes + bzimage::ENTRY_OFFSET_64 as usize] = 0xFA; // cli
    image[setup_bytes + bzimage::ENTRY_OFFSET_64 as usize + 1] = 0xF4; // hlt
    image
}

/// Page-table provider writing the guest tables straight into world memory.
///
/// The tables are allocated from the low-memory reservation computed by the
/// layout planner and reached through the world's second-level translation
/// (the same path the loader uses for the image), so the dry run exercises the
/// exact memory path a real boot would.
struct WorldTables {
    world_id: u64,
    next: u64,
    end: u64,
    frames: Vec<u64>,
}

impl WorldTables {
    fn new(world_id: u64, start: u64, pages: u64) -> Self {
        Self {
            world_id,
            next: start,
            end: start + pages * crate::s9vm::mmu::PAGE_SIZE,
            frames: Vec::new(),
        }
    }

    fn page(&self, table: u64) -> Option<*mut u8> {
        world_page(self.world_id, table).ok()
    }
}

impl crate::s9vm::mmu::TableMemory for WorldTables {
    fn alloc_table(&mut self) -> Option<u64> {
        let page_size = crate::s9vm::mmu::PAGE_SIZE;
        if self.next + page_size > self.end {
            return None;
        }
        let table = self.next;
        self.next += page_size;
        self.frames.push(table);
        let page = self.page(table)?;
        // SAFETY: the page belongs to the world, is mapped by the HHDM and is
        // a full 4 KiB frame; zeroing it is the provider contract.
        unsafe {
            core::ptr::write_bytes(page, 0, page_size as usize);
        }
        Some(table)
    }

    fn free_table(&mut self, _table: u64) {
        // The world owns the frames: destroying the world releases them and
        // the second-level mapping at once.
    }

    fn read_entry(&self, table: u64, index: usize) -> u64 {
        match self.page(table) {
            Some(page) => {
                // SAFETY: the index is bounded by the table format (512
                // entries) and the page is a full frame.
                unsafe { core::ptr::read_volatile(page.add(index * 8) as *const u64) }
            }
            None => 0,
        }
    }

    fn write_entry(&mut self, table: u64, index: usize, value: u64) {
        if let Some(page) = self.page(table) {
            // SAFETY: same invariant as `read_entry`.
            unsafe {
                core::ptr::write_volatile(page.add(index * 8) as *mut u64, value);
            }
        }
    }
}

/// Writes `bytes` at `gpa` across page boundaries in a world.
fn write_world_range(world_id: u64, gpa: u64, bytes: &[u8]) -> Result<(), SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE as usize;
    let mut offset = 0;
    while offset < bytes.len() {
        let current = gpa + offset as u64;
        let in_page = (current as usize) & (page_size - 1);
        let chunk = (page_size - in_page).min(bytes.len() - offset);
        let page = world_page(world_id, current & !(page_size as u64 - 1))?;
        // SAFETY: the page belongs to the world, is mapped by the HHDM, and
        // `chunk` keeps the write inside the page.
        unsafe {
            for index in 0..chunk {
                core::ptr::write_volatile(page.add(in_page + index), bytes[offset + index]);
            }
        }
        offset += chunk;
    }
    Ok(())
}

/// Reads `out.len()` bytes at `gpa` across page boundaries in a world.
fn read_world_range(world_id: u64, gpa: u64, out: &mut [u8]) -> Result<(), SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE as usize;
    let mut offset = 0;
    while offset < out.len() {
        let current = gpa + offset as u64;
        let in_page = (current as usize) & (page_size - 1);
        let chunk = (page_size - in_page).min(out.len() - offset);
        let page = world_page(world_id, current & !(page_size as u64 - 1))?;
        // SAFETY: same invariant as `write_world_range`.
        unsafe {
            for index in 0..chunk {
                out[offset + index] = core::ptr::read_volatile(page.add(in_page + index));
            }
        }
        offset += chunk;
    }
    Ok(())
}

/// Boot-protocol loader dry run: no VT-x, no guest entry.
///
/// Runs the whole 64-bit boot preparation : parse the image, plan the memory
/// layout, map the guest memory, copy the protected-mode part, build the boot
/// parameter page with its e820 map, install the command line and the entry
/// GDT, build the guest page tables through the world translation : then
/// verifies the result from the world memory and tears the world down.
///
/// It is the deterministic regression of the boot path on any host, and the
/// last checkpoint before the same sequence is entered on VT-x hardware.
pub fn run_boot_protocol_dry(caps: &HwCaps) -> Result<BootProtocolReport, SelftestError> {
    let record = vm::create(b"s9vm-boot-dry", 0).ok_or(SelftestError::VmFail(1))?;
    let result = boot_protocol_dry_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Body of the boot-protocol dry run; the caller owns and destroys the world.
fn boot_protocol_dry_in_world(
    caps: &HwCaps,
    world_id: u64,
) -> Result<BootProtocolReport, SelftestError> {
    const RAM_BYTES: u64 = 64 * 1024 * 1024;
    const CMDLINE: &[u8] = b"console=ttyS0\0";

    // 1. Read and validate the image, then plan the layout from its header.
    let image = boot_protocol_image();
    let parsed = match bzimage::BzImage::parse(&image) {
        Ok(parsed) => parsed,
        Err(error) => {
            log::warn!("[s9vm] bootdry: image parse error {error:?}");
            return Err(SelftestError::BadExit("image rejected"));
        }
    };
    let request = linuxboot::LayoutRequest {
        ram_bytes: RAM_BYTES,
        pref_address: parsed.pref_address(),
        kernel_alignment: parsed.kernel_alignment(),
        init_size: u64::from(parsed.init_size()),
        relocatable: parsed.relocatable(),
        initrd_bytes: 0,
        cmdline_len: CMDLINE.len() as u64,
    };
    let layout = match linuxboot::plan(&request) {
        Ok(layout) => layout,
        Err(error) => {
            log::warn!("[s9vm] bootdry: layout error {error:?}");
            return Err(SelftestError::BadExit("boot layout rejected"));
        }
    };
    let plan = match parsed.load_plan(layout.kernel_base) {
        Ok(plan) => plan,
        Err(error) => {
            log::warn!("[s9vm] bootdry: image plan error {error:?}");
            return Err(SelftestError::BadExit("image plan rejected"));
        }
    };
    if plan.runtime_start != layout.kernel_base
        || plan.entry_gpa() != layout.entry_gpa()
        || plan.init_size != parsed.init_size()
    {
        return Err(SelftestError::BadExit("layout and image plan disagree"));
    }

    // 2. Guest memory: the low range holding every boot object, and the
    //    kernel window the entry contract requires to be identity mapped.
    let page_size = crate::s9vm::mmu::PAGE_SIZE;
    let window = (u64::from(parsed.init_size()) + page_size - 1) & !(page_size - 1);
    vm::map_memory(
        world_id,
        caps,
        0,
        linuxboot::LOW_IDENTITY_END,
        LOADER_GUEST_PERMS,
        0,
    )
    .map_err(|_| SelftestError::VmFail(2))?;
    vm::map_memory(
        world_id,
        caps,
        layout.kernel_base,
        window,
        LOADER_GUEST_PERMS,
        0,
    )
    .map_err(|_| SelftestError::VmFail(3))?;

    // 3. Entry-contract GDT and command line.
    write_world_range(
        world_id,
        layout.gdt_gpa,
        &crate::s9vm::guest::boot_gdt_bytes(),
    )?;
    write_world_range(world_id, layout.cmdline_gpa, CMDLINE)?;

    // 4. Boot parameter page: e820 map, header copy, pointers.
    let header =
        zeropage::KernelHeader::parse(&image).map_err(|_| SelftestError::BadExit("bad header"))?;
    let mut boot_params = zeropage::ZeroPage::boot_params_for(layout.cmdline_gpa, RAM_BYTES)
        .map_err(|_| SelftestError::BadExit("boot params rejected"))?;
    boot_params = boot_params.with_kernel_header(header).with_loader_id(0xFF);
    boot_params
        .set_cmdline(layout.cmdline_gpa, CMDLINE.len() as u32)
        .map_err(|_| SelftestError::BadExit("command line rejected"))?;
    let mut boot_params_bytes = vec![0u8; zeropage::BOOT_PARAMS_SIZE];
    boot_params
        .write(&mut boot_params_bytes)
        .map_err(|_| SelftestError::BadExit("boot params write rejected"))?;
    write_world_range(world_id, layout.boot_params_gpa, &boot_params_bytes)?;

    // 5. Copy the protected-mode kernel to its load address.
    write_world_range(world_id, layout.kernel_base, parsed.protected_mode())?;

    // 6. Guest page tables, built through the world translation.
    let mut tables = WorldTables::new(world_id, layout.page_tables_gpa, layout.page_table_pages);
    let page_tables = GuestPageTables::build(&mut tables, &layout.identity)
        .map_err(|_| SelftestError::BadExit("guest page tables rejected"))?;

    // 7. Verify the plan from guest memory: the entry bytes, the boot
    //    parameters, the command line and the mapping of every boot object.
    let mut entry_bytes = [0u8; 2];
    read_world_range(world_id, layout.entry_gpa(), &mut entry_bytes)?;
    let body = parsed.protected_mode();
    let entry_index = bzimage::ENTRY_OFFSET_64 as usize;
    if entry_bytes != [body[entry_index], body[entry_index + 1]] {
        log::warn!(
            "[s9vm] bootdry: entry bytes {entry_bytes:x?} expected {:x?} \
             (entry={:#x} body_len={} setup={} base={:#x})",
            [body[entry_index], body[entry_index + 1]],
            layout.entry_gpa(),
            body.len(),
            parsed.setup_bytes(),
            layout.kernel_base
        );
        return Err(SelftestError::BadExit("entry bytes were not copied"));
    }
    let mut magic = [0u8; 4];
    read_world_range(world_id, layout.boot_params_gpa + 0x202, &mut magic)?;
    if magic != bzimage::HEADER_MAGIC.to_le_bytes() {
        return Err(SelftestError::BadExit("boot params header was not written"));
    }
    let mut cmdline = [0u8; 4];
    read_world_range(world_id, layout.cmdline_gpa, &mut cmdline)?;
    if &cmdline != b"cons" {
        return Err(SelftestError::BadExit("command line was not written"));
    }
    for address in [
        layout.boot_params_gpa,
        layout.cmdline_gpa,
        layout.gdt_gpa,
        layout.page_tables_gpa,
        layout.entry_gpa(),
        layout.kernel_base,
    ] {
        let (physical, leaf) = page_tables
            .translate(&tables, address)
            .ok_or(SelftestError::BadExit("boot object is not identity mapped"))?;
        if physical != address || leaf & 1 == 0 {
            return Err(SelftestError::BadExit("guest mapping is wrong"));
        }
    }

    Ok(BootProtocolReport {
        kernel_base: layout.kernel_base,
        kernel_bytes: plan.kernel_bytes,
        init_size: u64::from(plan.init_size),
        entry: layout.entry_gpa(),
        boot_params_gpa: layout.boot_params_gpa,
        cmdline_gpa: layout.cmdline_gpa,
        gdt_gpa: layout.gdt_gpa,
        table_pages: page_tables.table_count() as u64,
        identity_ranges: layout.identity.len(),
    })
}

/// Report of the ACPI-discovery phase.
pub struct AcpiReport {
    pub total_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    /// First byte written by the guest on the debug port (`b'A'` on success).
    pub marker: Option<u8>,
    /// Local APIC entries counted by the guest in the MADT.
    pub madt_apics: u8,
    /// Local APIC entries the kernel expects (one per registered vCPU).
    pub expected_apics: u8,
    /// Guest-physical address of the RSDP the guest validated.
    pub rsdp: u64,
}

/// ACPI-discovery test.
///
/// Creates a fresh world with one registered vCPU (the MADT describes it),
/// maps a flat identity window covering the page tables, the payload, the
/// stack and the legacy BIOS scan window, asks the engine to write the
/// firmware tables with [`vm::write_acpi`], then runs the guest payload
/// [`ACPI_CODE`] with the world's own second-level tables.
///
/// The world (and its vCPU task) is destroyed on every path.
pub fn run_acpi(caps: &HwCaps) -> Result<AcpiReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }
    // The world is destroyed on every path, including failures.
    let record = vm::create(b"s9vm-acpi", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_acpi_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Body of the ACPI phase; the caller owns and destroys the world.
fn run_acpi_in_world(caps: &HwCaps, world_id: u64) -> Result<AcpiReport, SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;

    // 1. A registered vCPU is required: `write_acpi` builds the MADT from the
    //    world's vCPU APIC identifiers. This phase therefore runs from a
    //    kernel thread (see `s9vm_acpi_selftest`), never from the early
    //    bootstrap where the scheduler is not available yet.
    log::info!("[s9vm] acpitest: registering the world vCPU");
    let _vcpu_id = vm::create_vcpu_detached(world_id, 0).map_err(|_| SelftestError::VmFail(2))?;
    log::info!("[s9vm] acpitest: mapping guest pages");
    let expected_apics = vm::get(world_id)
        .map(|record| record.vcpu_count as u8)
        .unwrap_or(0);
    if expected_apics == 0 {
        return Err(SelftestError::BadExit("ACPI phase has no vCPU"));
    }

    // 2. Guest memory: page tables, payload, stack, then the whole scan
    //    window. The scan window is read-only for the guest; the copy done by
    //    `write_acpi` goes through the HHDM and does not need EPT write
    //    permission.
    for gpa in [
        ACPI_GPA_PML4,
        ACPI_GPA_PDPT,
        ACPI_GPA_PD,
        ACPI_GPA_PT,
        ACPI_GPA_CODE,
        ACPI_GPA_STACK,
    ] {
        vm::map_memory(world_id, caps, gpa, page_size, ACPI_GUEST_PERMS, 0)
            .map_err(|_| SelftestError::VmFail(3))?;
    }
    vm::map_memory(
        world_id,
        caps,
        ACPI_SCAN_START,
        ACPI_SCAN_PAGES * page_size,
        ACPI_SCAN_PERMS,
        0,
    )
    .map_err(|_| SelftestError::VmFail(4))?;

    // 3. Identity guest paging: one page table maps the first 2 MiB, which
    //    covers the tables, the payload, the stack and the scan window.
    write_world_u64(world_id, ACPI_GPA_PML4, 0, ACPI_GPA_PDPT | 0x3)?;
    write_world_u64(world_id, ACPI_GPA_PDPT, 0, ACPI_GPA_PD | 0x3)?;
    write_world_u64(world_id, ACPI_GPA_PD, 0, ACPI_GPA_PT | 0x3)?;
    for gpa in [
        ACPI_GPA_PML4,
        ACPI_GPA_PDPT,
        ACPI_GPA_PD,
        ACPI_GPA_PT,
        ACPI_GPA_CODE,
        ACPI_GPA_STACK,
    ] {
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, ACPI_GPA_PT, index * 8, gpa | 0x3)?;
    }
    for page in 0..ACPI_SCAN_PAGES {
        let gpa = ACPI_SCAN_START + page * page_size;
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, ACPI_GPA_PT, index * 8, gpa | 0x3)?;
    }

    // 4. Payload and firmware tables.
    write_world_bytes(world_id, ACPI_GPA_CODE, ACPI_CODE)?;
    log::info!("[s9vm] acpitest: writing the firmware tables");
    vm::write_acpi(world_id, caps, vm::ACPI_GPA).map_err(|_| SelftestError::VmFail(5))?;
    // The copy is observable through the world translation: first byte of the
    // RSDP signature.
    if read_world_byte(world_id, vm::ACPI_GPA)? != b'R' {
        return Err(SelftestError::BadExit("ACPI image was not copied"));
    }

    // 5. Uses the world's own second-level translation tables.
    let pointer = vm::second_level_pointer(world_id, caps).map_err(|_| SelftestError::VmFail(6))?;

    // 6. Enters the payload; the stack lives in its own identity-mapped page.
    let guest = GuestState::long_mode_64(ACPI_GPA_CODE, ACPI_STACK_TOP, ACPI_GPA_PML4);
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x is active on this CPU (checked by the caller), the control
    // block was just created for this vCPU and no other CPU runs it.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut report = AcpiReport {
        total_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        external_interrupt_exits: 0,
        marker: None,
        madt_apics: 0,
        expected_apics,
        rsdp: vm::ACPI_GPA,
    };
    // The guest is entered from a kernel thread here; mask host interrupts for
    // the duration of the direct run loop, as the bootstrap phases do.
    log::info!("[s9vm] acpitest: entering the guest");
    let saved_flags = crate::arch::save_flags_and_cli();
    let mut debug_out = [0u8; 4];
    let mut debug_len = 0usize;
    let mut outcome: Result<(), SelftestError> = Ok(());
    for _ in 0..ACPI_MAX_EXITS {
        // SAFETY: `run` contract (control block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        match ExitReason::decode(exit.raw_reason).class() {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    let guest = vcpu.guest();
                    if debug_len < debug_out.len() {
                        debug_out[debug_len] = (guest.rax & 0xFF) as u8;
                        debug_len += 1;
                    }
                }
                // SAFETY: the control block is loaded and the guest is
                // inactive (we are in the exit handler).
                if let Err(error) = unsafe { vcpu.advance_rip(u64::from(exit.instruction_length)) }
                {
                    outcome = Err(SelftestError::from(error));
                    break;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                log::warn!(
                    "[s9vm] acpi test: unexpected exit class={:?} reason={:#x} \
                     qual={:#x} rip={:#x} marker={:?} io={} total={}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    vcpu.guest().rip,
                    report.marker,
                    report.io_exits,
                    report.total_exits
                );
                outcome = Err(SelftestError::BadExit("unexpected ACPI-test exit"));
                break;
            }
        }
    }
    crate::arch::restore_flags(saved_flags);

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    report.marker = if debug_len > 0 {
        Some(debug_out[0])
    } else {
        None
    };
    report.madt_apics = if debug_len > 1 { debug_out[1] } else { 0 };

    if let Err(error) = outcome {
        return Err(error);
    }
    if report.halt_exits == 0 {
        log::warn!(
            "[s9vm] acpi test: guest never halted (marker={:?} io={} total={})",
            report.marker,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("ACPI guest did not halt"));
    }
    if report.marker != Some(ACPI_MARKER) {
        log::warn!(
            "[s9vm] acpi test: guest rejected the tables (marker={:?} expected={} io={} total={})",
            report.marker,
            ACPI_MARKER,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("ACPI guest rejected the tables"));
    }
    if report.madt_apics != expected_apics {
        log::warn!(
            "[s9vm] acpi test: MADT Local APIC count={} expected={} \
             marker={:?} io={} total={}",
            report.madt_apics,
            expected_apics,
            report.marker,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("unexpected MADT Local APIC count"));
    }
    Ok(report)
}

/// Kthread-stage hook: vCPU kernel-task smoke test.
///
/// Enabled by `s9vm.kthread_smoke=1`. It proves the scheduling path used by a
/// real guest: the world and its vCPU are created (`create_vcpu` spawns the
/// kernel task from this kernel thread), a bounded RUN is requested (under a
/// host without VT-x this completes with `HardwareNotReady`, which already
/// proves the task was scheduled and executed), and the world is destroyed with
/// a bounded wait. A silent task-drop in the scheduler shows up as RUN timeout
/// or destroy timeout, with an explicit FAIL log instead of a silent hang.
#[cfg(target_arch = "x86_64")]
#[component::init_component(kthread, priority = 49)]
fn s9vm_kthread_smoke() -> Result<(), component::ComponentInitError> {
    // Read the option here, not at the early `s9vm_init` stage: this path must
    // run on hosts without VT-x (QEMU TCG) where the engine activation is
    // skipped, and the boot environment is still available at the kthread
    // stage.
    let requested = crate::boot_args()
        .and_then(|args| args.env_get("s9vm.kthread_smoke"))
        .map(|value| value == "1" || value == "true")
        .unwrap_or(false);
    if !requested {
        return Ok(());
    }
    // The kthread stage still runs on the boot context, before the preemptive
    // scheduler starts: blocking here would deadlock the boot. Spawn a task
    // that runs once the scheduler is live; if this spawn is dropped, the
    // QEMU boot test never sees the PASS marker (which is the diagnostic).
    match crate::process::kthread::spawn("s9vm-kthread-smoke", run_kthread_smoke) {
        Ok(task) => log::info!(
            "[s9vm] kthread-smoke: runner task {} spawned (kthread stage)",
            task.as_u64()
        ),
        Err(error) => log::warn!("[s9vm] kthread-smoke FAIL: cannot spawn runner ({})", error),
    }
    Ok(())
}

/// Body of the vCPU kernel-task smoke test.
fn run_kthread_smoke() {
    let Some(record) = vm::create(b"s9vm-kthread-smoke", 0) else {
        log::warn!("[s9vm] kthread-smoke FAIL: cannot create the world");
        return;
    };
    let world_id = record.id;
    let vcpu = match vm::create_vcpu(world_id, 0) {
        Ok(vcpu) => vcpu,
        Err(error) => {
            log::warn!(
                "[s9vm] kthread-smoke FAIL: create_vcpu failed ({:?})",
                error
            );
            let _ = vm::destroy_timeout(world_id, KTHREAD_SMOKE_DESTROY_NS);
            return;
        }
    };
    log::info!(
        "[s9vm] kthread-smoke: world={} vcpu={} created (active_cpus={})",
        world_id,
        vcpu,
        crate::s9vm::active_cpu_count()
    );

    // Let the freshly spawned task reach its wait loop (and let a sibling CPU
    // pick it up if the scheduler placed it there).
    for _ in 0..4 {
        crate::process::sleep_current_task_ticks(1);
    }
    let alive = vm::vcpu_snapshots(world_id)
        .map(|vcpus| vcpus.iter().any(|snapshot| snapshot.id == vcpu))
        .unwrap_or(false);
    if !alive {
        log::warn!("[s9vm] kthread-smoke FAIL: vCPU disappeared after creation");
        let _ = vm::destroy_timeout(world_id, KTHREAD_SMOKE_DESTROY_NS);
        return;
    }

    // A RUN proves the task actually executes: under a host without VT-x the
    // request completes with HardwareNotReady, which is the expected result
    // here (TCG has no VMX). With VT-x active the smoke world has no mapped
    // guest memory (the smoke test only exercises the scheduling path), so
    // the request completes with NoMemory once the task reached `run_vcpu`;
    // both outcomes prove the vCPU task was scheduled and executed. A timeout
    // means the task was never scheduled.
    let run = vm::request_run_timeout(vcpu, KTHREAD_SMOKE_RUN_NS);
    let run_ok = matches!(
        run,
        Ok(()) | Err(vm::RunError::HardwareNotReady) | Err(vm::RunError::NoMemory)
    );
    log::info!("[s9vm] kthread-smoke: bounded RUN completed ({:?})", run);

    let started = crate::process::scheduler::ticks();
    let destroyed = vm::destroy_timeout(world_id, KTHREAD_SMOKE_DESTROY_NS);
    let elapsed = crate::process::scheduler::ticks().saturating_sub(started);
    let destroyed_ok = destroyed.is_some();
    if run_ok && destroyed_ok {
        log::info!(
            "[s9vm] kthread-smoke PASS: run={:?} destroy_ticks={} vcpu={}",
            run,
            elapsed,
            vcpu
        );
    } else {
        log::warn!(
            "[s9vm] kthread-smoke FAIL: run={:?} destroyed={} destroy_ticks={}",
            run,
            destroyed_ok,
            elapsed
        );
    }
}

/// Kthread-stage hook: runs the ACPI phase synchronously.
///
/// The phase used to spawn its own kernel thread (to get a scheduler for a
/// registered vCPU). It now registers a **detached** vCPU (no kernel task) and
/// drives it with a direct `Vcpu` loop, so it needs neither the scheduler nor
/// a nested kernel thread: it runs synchronously in this hook and cannot leave
/// a task waiting forever behind it.
#[cfg(target_arch = "x86_64")]
#[component::init_component(kthread, priority = 50)]
fn s9vm_acpi_selftest() -> Result<(), component::ComponentInitError> {
    if !ACPI_SELFTEST_REQUESTED.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    run_acpi_task();
    Ok(())
}

/// Body of the ACPI selftest (synchronous).
fn run_acpi_task() {
    let Some(caps) = crate::s9vm::detect_vmx() else {
        log::warn!("[s9vm] acpitest FAIL: platform capabilities unavailable");
        return;
    };
    log::info!(
        "[s9vm] acpitest: running (active_cpus={})",
        crate::s9vm::active_cpu_count()
    );
    match run_acpi(&caps) {
        Ok(report) => log::info!(
            "[s9vm] acpitest PASS: total={} io={} hlt={} extirq={} marker={:?} rsdp={:#x} \
             madt_apics={} expected={}",
            report.total_exits,
            report.io_exits,
            report.halt_exits,
            report.external_interrupt_exits,
            report.marker,
            report.rsdp,
            report.madt_apics,
            report.expected_apics
        ),
        Err(error) => log::warn!("[s9vm] acpitest FAIL: {:?}", error),
    }
}

/// Report of the guest-OS bootstrap phase.
pub struct GuestOsReport {
    pub total_exits: u32,
    pub io_exits: u32,
    pub halt_exits: u32,
    /// Host external-interrupt exits serviced through the normal STI window.
    pub external_interrupt_exits: u32,
    /// First byte written by the guest on the debug port (`b'O'` on success).
    pub marker: Option<u8>,
    /// Second byte: the validation count on success, the failure step otherwise.
    pub status: Option<u8>,
    /// `cmdline_len` the guest read from the boot-parameter block.
    pub guest_cmdline_len: Option<u8>,
    /// `memory_count` the guest read from the boot-parameter block.
    pub guest_memory_count: Option<u8>,
    /// `cmdline_len` decoded by the kernel from the same block.
    pub cmdline_len: u32,
    /// `memory_count` decoded by the kernel from the same block.
    pub memory_count: u32,
    /// Number of initrd/module entries decoded by the kernel.
    pub module_count: u32,
    /// ACPI RSDP guest-physical address advertised by the block.
    pub rsdp: u64,
}

/// Guest-OS bootstrap test.
///
/// Creates a fresh world with one **detached** vCPU (no kernel task), maps the
/// guest page tables, payload, stack and boot-parameter page, stores a command
/// line and one module, writes the firmware tables and the boot-parameter
/// block, then runs the payload built by
/// [`crate::s9vm::guestprog::guestos::build_payload`] with the world's own
/// second-level tables.
///
/// The world is destroyed on every path.
pub fn run_guestos(caps: &HwCaps) -> Result<GuestOsReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }
    let record = vm::create(b"s9vm-guestos", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_guestos_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Body of the guest-OS phase; the caller owns and destroys the world.
fn run_guestos_in_world(caps: &HwCaps, world_id: u64) -> Result<GuestOsReport, SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;

    // 1. A detached vCPU is enough: `write_acpi` builds the MADT from the
    //    registered vCPU identifiers, and the phase drives the vCPU itself.
    log::info!("[s9vm] guestostest: registering the world vCPU");
    let _vcpu_id = vm::create_vcpu_detached(world_id, 0).map_err(|_| SelftestError::VmFail(2))?;

    // 2. Guest memory: page tables, payload, stack, boot-parameter page, and
    //    the read-only legacy scan window.
    log::info!("[s9vm] guestostest: mapping guest pages");
    for gpa in [
        GUESTOS_GPA_PML4,
        GUESTOS_GPA_PDPT,
        GUESTOS_GPA_PD,
        GUESTOS_GPA_PT,
        GUESTOS_GPA_CODE,
        GUESTOS_GPA_STACK,
        GUESTOS_GPA_BOOT_PARAMS,
    ] {
        vm::map_memory(world_id, caps, gpa, page_size, GUESTOS_GUEST_PERMS, 0)
            .map_err(|_| SelftestError::VmFail(3))?;
    }
    vm::map_memory(
        world_id,
        caps,
        GUESTOS_SCAN_START,
        GUESTOS_SCAN_PAGES * page_size,
        GUESTOS_SCAN_PERMS,
        0,
    )
    .map_err(|_| SelftestError::VmFail(4))?;

    // 3. Identity guest paging: one page table maps the first 2 MiB, which
    //    covers the tables, the payload, the stack, the boot block and the
    //    scan window.
    write_world_u64(world_id, GUESTOS_GPA_PML4, 0, GUESTOS_GPA_PDPT | 0x3)?;
    write_world_u64(world_id, GUESTOS_GPA_PDPT, 0, GUESTOS_GPA_PD | 0x3)?;
    write_world_u64(world_id, GUESTOS_GPA_PD, 0, GUESTOS_GPA_PT | 0x3)?;
    for gpa in [
        GUESTOS_GPA_PML4,
        GUESTOS_GPA_PDPT,
        GUESTOS_GPA_PD,
        GUESTOS_GPA_PT,
        GUESTOS_GPA_CODE,
        GUESTOS_GPA_STACK,
        GUESTOS_GPA_BOOT_PARAMS,
    ] {
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, GUESTOS_GPA_PT, index * 8, gpa | 0x3)?;
    }
    for page in 0..GUESTOS_SCAN_PAGES {
        let gpa = GUESTOS_SCAN_START + page * page_size;
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, GUESTOS_GPA_PT, index * 8, gpa | 0x3)?;
    }

    // 4. Command line and initrd/module: `write_boot_params` copies both into
    //    the block, so the guest can check that they are non-zero.
    log::info!("[s9vm] guestostest: storing the command line and one module");
    let cmdline_len =
        vm::set_cmdline(world_id, GUESTOS_CMDLINE).map_err(|_| SelftestError::VmFail(5))?;
    log::info!(
        "[s9vm] guestostest: command line stored ({} byte(s))",
        cmdline_len
    );
    vm::load_module(world_id, caps, GUESTOS_GPA_MODULE, GUESTOS_MODULE)
        .map_err(|_| SelftestError::VmFail(6))?;
    if read_world_byte(world_id, GUESTOS_GPA_MODULE)? != GUESTOS_MODULE[0] {
        return Err(SelftestError::BadExit("guestos module was not copied"));
    }

    // 5. Firmware tables (the RSDP the guest scans for) then the hand-off
    //    block.
    log::info!("[s9vm] guestostest: writing the firmware tables and boot block");
    vm::write_acpi(world_id, caps, vm::ACPI_GPA).map_err(|_| SelftestError::VmFail(7))?;
    if read_world_byte(world_id, vm::ACPI_GPA)? != b'R' {
        return Err(SelftestError::BadExit("guestos ACPI image was not copied"));
    }
    vm::write_boot_params(world_id, GUESTOS_GPA_BOOT_PARAMS)
        .map_err(|_| SelftestError::VmFail(8))?;

    // 6. Kernel-side decode of the same block: the guest report is compared
    //    against an independent read of guest memory, not against the values
    //    the kernel believes it wrote.
    let mut block = [0u8; bootparams::SIZE];
    read_world_bytes(world_id, GUESTOS_GPA_BOOT_PARAMS, &mut block)?;
    let params = bootparams::BootParams::decode(&block).map_err(|error| {
        log::warn!("[s9vm] guestostest FAIL: boot block: {:?}", error);
        SelftestError::BadExit("guestos boot block is invalid")
    })?;
    if params.cmdline_len() != GUESTOS_CMDLINE.len()
        || params.memory_count() == 0
        || params.module_count() != 1
        || params.rsdp_gpa() != vm::ACPI_GPA
    {
        log::warn!(
            "[s9vm] guestostest FAIL: block fields cmdline={} expected={} mem={} \
             modules={} rsdp={:#x}",
            params.cmdline_len(),
            GUESTOS_CMDLINE.len(),
            params.memory_count(),
            params.module_count(),
            params.rsdp_gpa()
        );
        return Err(SelftestError::BadExit("guestos boot block fields"));
    }

    // 7. Payload built with the typed assembler.
    let layout = guestos::GuestOsLayout {
        boot_params_gpa: GUESTOS_GPA_BOOT_PARAMS,
        acpi_gpa: vm::ACPI_GPA,
        scan_start_gpa: GUESTOS_SCAN_START,
        scan_end_gpa: GUESTOS_SCAN_END,
    };
    let payload = guestos::build_payload(&layout).map_err(|error| {
        log::warn!("[s9vm] guestostest FAIL: payload build: {:?}", error);
        SelftestError::BadExit("guestos payload build failed")
    })?;
    if payload.len() > page_size as usize {
        return Err(SelftestError::BadExit("guestos payload crosses a page"));
    }
    write_world_bytes(world_id, GUESTOS_GPA_CODE, payload.emit_bytes())?;

    // 8. Uses the world's own second-level translation tables.
    let pointer = vm::second_level_pointer(world_id, caps).map_err(|_| SelftestError::VmFail(9))?;

    // 9. Enters the payload; the stack lives in its own identity-mapped page.
    let guest = GuestState::long_mode_64(GUESTOS_GPA_CODE, GUESTOS_STACK_TOP, GUESTOS_GPA_PML4);
    let mut vcpu = Vcpu::new(caps, pointer)?;
    // SAFETY: VT-x is active on this CPU (checked by the caller), the control
    // block was just created for this vCPU and no other CPU runs it.
    unsafe {
        vcpu.load()?;
        vcpu.configure_host()?;
        vcpu.configure(caps, &guest)?;
    }

    let mut report = GuestOsReport {
        total_exits: 0,
        io_exits: 0,
        halt_exits: 0,
        external_interrupt_exits: 0,
        marker: None,
        status: None,
        guest_cmdline_len: None,
        guest_memory_count: None,
        cmdline_len: params.cmdline_len() as u32,
        memory_count: params.memory_count() as u32,
        module_count: params.module_count() as u32,
        rsdp: params.rsdp_gpa(),
    };
    log::info!("[s9vm] guestostest: entering the guest");
    let saved_flags = crate::arch::save_flags_and_cli();
    let mut debug_out = [0u8; GUESTOS_DEBUG_BYTES];
    let mut debug_len = 0usize;
    let mut outcome: Result<(), SelftestError> = Ok(());
    for _ in 0..GUESTOS_MAX_EXITS {
        // SAFETY: `run` contract (control block loaded, IRQs disabled).
        let exit = match unsafe { vcpu.run() } {
            Ok(exit) => exit,
            Err(error) => {
                outcome = Err(SelftestError::from(error));
                break;
            }
        };
        report.total_exits += 1;
        match ExitReason::decode(exit.raw_reason).class() {
            ExitClass::IoPort => {
                report.io_exits += 1;
                let port = ((exit.qualification >> 16) & 0xFFFF) as u16;
                if port == TEST_PORT {
                    let guest = vcpu.guest();
                    if debug_len < debug_out.len() {
                        debug_out[debug_len] = (guest.rax & 0xFF) as u8;
                        debug_len += 1;
                    }
                }
                // SAFETY: the control block is loaded and the guest is
                // inactive (we are in the exit handler).
                if let Err(error) = unsafe { vcpu.advance_rip(u64::from(exit.instruction_length)) }
                {
                    outcome = Err(SelftestError::from(error));
                    break;
                }
            }
            ExitClass::Halt => {
                report.halt_exits += 1;
                break;
            }
            ExitClass::ExternalInterrupt => {
                report.external_interrupt_exits += 1;
                crate::s9vm::vcpu::service_pending_host_interrupts();
            }
            ExitClass::InterruptWindow | ExitClass::PreemptionTimer => {}
            other => {
                log::warn!(
                    "[s9vm] guestos test: unexpected exit class={:?} reason={:#x} \
                     qual={:#x} rip={:#x} marker={:?} io={} total={}",
                    other,
                    exit.raw_reason,
                    exit.qualification,
                    vcpu.guest().rip,
                    report.marker,
                    report.io_exits,
                    report.total_exits
                );
                outcome = Err(SelftestError::BadExit("unexpected guestos-test exit"));
                break;
            }
        }
    }
    crate::arch::restore_flags(saved_flags);

    // SAFETY: the vCPU is no longer active.
    unsafe {
        let _ = vcpu.clear();
    }

    if let Err(error) = outcome {
        return Err(error);
    }
    report.marker = debug_out.first().copied().filter(|_| debug_len > 0);
    report.status = if debug_len > 1 {
        Some(debug_out[1])
    } else {
        None
    };
    if debug_len > 2 {
        report.guest_cmdline_len = Some(debug_out[2]);
    }
    if debug_len > 3 {
        report.guest_memory_count = Some(debug_out[3]);
    }

    if report.halt_exits == 0 {
        log::warn!(
            "[s9vm] guestostest FAIL: guest never halted marker={:?} io={} total={}",
            report.marker,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("guestos guest did not halt"));
    }
    if report.marker == Some(guestos::FAIL_MARKER) {
        log::warn!(
            "[s9vm] guestostest FAIL: guest rejected step {:?} io={} total={}",
            report.status,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("guestos guest reported a failure"));
    }
    if report.marker != Some(guestos::PASS_MARKER) {
        log::warn!(
            "[s9vm] guestostest FAIL: marker={:?} expected={} io={} total={}",
            report.marker,
            guestos::PASS_MARKER,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit("guestos guest did not report PASS"));
    }
    if report.status != Some(guestos::STATUS_OK) {
        log::warn!(
            "[s9vm] guestostest FAIL: status={:?} expected={} io={} total={}",
            report.status,
            guestos::STATUS_OK,
            report.io_exits,
            report.total_exits
        );
        return Err(SelftestError::BadExit(
            "guestos guest reported a bad status",
        ));
    }
    if report.guest_cmdline_len != Some(report.cmdline_len as u8)
        || report.guest_memory_count != Some(report.memory_count as u8)
    {
        log::warn!(
            "[s9vm] guestostest FAIL: guest read cmdline={:?} mem={:?}, kernel decoded \
             cmdline={} mem={}",
            report.guest_cmdline_len,
            report.guest_memory_count,
            report.cmdline_len,
            report.memory_count
        );
        return Err(SelftestError::BadExit(
            "guestos guest read different block fields",
        ));
    }
    Ok(report)
}

/// Report of the SMP (multi-vCPU) phase.
pub struct SmpReport {
    /// Number of vCPUs in the world (always 2 for this phase).
    pub vcpus: u32,
    /// Markers read back from the shared guest page, per vCPU index.
    pub markers: [Option<u8>; 2],
    /// Policy exits observed for each vCPU (`out` + `hlt`).
    pub exits_per_vcpu: [u32; 2],
    /// Total policy exits observed.
    pub exits: u32,
    /// `hlt` exits observed (one per vCPU).
    pub hlt: u32,
    /// `RUN` calls that reached the hardware (`WorldStats::runs`).
    pub runs: u64,
    /// APIC identifiers of the two vCPUs, sorted.
    pub apic_ids: [u32; 2],
    /// Final guest `RIP` of each vCPU (distinct code pages).
    pub rips: [u64; 2],
    /// Final guest `RSP` of each vCPU (distinct stacks).
    pub rsps: [u64; 2],
    /// Guest `CR3` of each vCPU (distinct page tables).
    pub cr3s: [u64; 2],
    /// True when both vCPU tasks overlapped on distinct scheduler CPUs.
    pub concurrent: bool,
    /// Number of scheduler CPUs visible to the phase.
    pub scheduler_cpus: u32,
    /// Wall-clock TSC cycles spent in the two concurrent RUN rounds.
    pub wall_cycles: u64,
    /// True when both RUN requests were queued back-to-back in every round.
    pub requested_together: bool,
    /// Number of RUNs executed by each vCPU task.
    pub runs_per_vcpu: [u64; 2],
}

/// Builds the ABI register block that starts one SMP vCPU.
///
/// The long-mode guest state supplies the canonical CR0/CR4/EFER and the flat
/// segments; the caller only chooses the entry point, the stack and the page
/// tables, which is what makes the two vCPU contexts independent.
fn smp_guest_regs(entry: u64, stack_top: u64, cr3: u64) -> VmmRegs {
    let guest = GuestState::long_mode_64(entry, stack_top, cr3);
    VmmRegs {
        abi_version: VMM_ABI_VERSION,
        flags: 0,
        rax: guest.rax,
        rbx: guest.rbx,
        rcx: guest.rcx,
        rdx: guest.rdx,
        rsi: guest.rsi,
        rdi: guest.rdi,
        rbp: guest.rbp,
        rsp: guest.rsp,
        r8: guest.r8,
        r9: guest.r9,
        r10: guest.r10,
        r11: guest.r11,
        r12: guest.r12,
        r13: guest.r13,
        r14: guest.r14,
        r15: guest.r15,
        rip: guest.rip,
        rflags: guest.rflags,
        cr0: guest.cr0,
        cr3: guest.cr3,
        cr4: guest.cr4,
        efer: guest.efer,
    }
}

/// Writes the identity page tables of one SMP vCPU.
///
/// The vCPU only touches its own code page, its own stack page and the shared
/// marker page, so the leaf page table maps exactly those three pages. The
/// table pages themselves are reached only by the hardware page walker.
fn smp_write_page_tables(
    world_id: u64,
    layout: &SmpLayout,
    page_size: u64,
) -> Result<(), SelftestError> {
    write_world_u64(world_id, layout.pml4, 0, layout.pdpt | 0x3)?;
    write_world_u64(world_id, layout.pdpt, 0, layout.pd | 0x3)?;
    write_world_u64(world_id, layout.pd, 0, layout.pt | 0x3)?;
    for gpa in [layout.code, layout.stack, SMP_SHARED_GPA] {
        let index = (gpa / page_size) as usize;
        write_world_u64(world_id, layout.pt, index * 8, gpa | 0x3)?;
    }
    Ok(())
}

/// SMP (multi-vCPU) test.
///
/// Creates one world with two vCPUs (APIC ids 0 and 1), each with its own page
/// tables, code page and stack page, plus one shared guest page. The phase
/// drives the kernel vCPU tasks through `request_run` in an **interleaved**
/// order: round 0 runs both vCPUs to their `out` exit (the markers are written
/// to the shared page), round 1 resumes both from their saved context to the
/// `hlt` exit. Both contexts therefore survive a context switch between the
/// two vCPUs; this validates independent, persisted vCPU state, not parallel
/// host execution.
///
/// The world (and its vCPU tasks) is destroyed on every path.
/// SMP (multi-vCPU) test: two vCPUs executed concurrently when possible.
///
/// The phase queues both RUN requests through `vm::request_run_async` (kernel
/// internal, non-blocking), then collects both policy exits from the shared
/// queue. Expected serial line on a host with working VT-x and more than one
/// scheduler CPU:
///
/// ```text
/// [s9vm] smptest PASS: vcpus=2 ... concurrent=<bool> cpus=<n> \
///     requested_together=true wall_cycles=<cycles> runs_per_vcpu=[2, 2]
/// ```
///
/// `concurrent=true` requires both vCPUs to be observed with `in_guest` set at
/// the same time **and** more than one scheduler CPU; a single-CPU scheduler
/// legitimately reports `false` (both RUNs are queued but serialized).
pub fn run_smp(caps: &HwCaps) -> Result<SmpReport, SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }
    let record = vm::create(b"s9vm-smp", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_smp_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

/// Body of the SMP phase; the caller owns and destroys the world.
fn run_smp_in_world(caps: &HwCaps, world_id: u64) -> Result<SmpReport, SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;

    // 1. Two vCPUs in the same world; the MADT/APIC ids are 0 and 1.
    log::info!("[s9vm] smptest: creating two vCPUs");
    let vcpus = [
        vm::create_vcpu(world_id, 0).map_err(|_| SelftestError::VmFail(2))?,
        vm::create_vcpu(world_id, 1).map_err(|_| SelftestError::VmFail(3))?,
    ];
    log::info!("[s9vm] smptest: mapping guest pages");

    // 2. Guest memory: per-vCPU page tables, code and stack, plus one shared
    //    page both vCPUs write to.
    for layout in SMP_LAYOUTS.iter() {
        for gpa in [
            layout.pml4,
            layout.pdpt,
            layout.pd,
            layout.pt,
            layout.code,
            layout.stack,
        ] {
            vm::map_memory(world_id, caps, gpa, page_size, SMP_GUEST_PERMS, 0)
                .map_err(|_| SelftestError::VmFail(4))?;
        }
    }
    vm::map_memory(
        world_id,
        caps,
        SMP_SHARED_GPA,
        page_size,
        SMP_GUEST_PERMS,
        0,
    )
    .map_err(|_| SelftestError::VmFail(5))?;

    // 3. Per-vCPU page tables, payload and initial register block.
    for (index, layout) in SMP_LAYOUTS.iter().enumerate() {
        smp_write_page_tables(world_id, layout, page_size)?;
        write_world_bytes(world_id, layout.code, layout.payload)?;
        let regs = smp_guest_regs(layout.code, layout.stack_top, layout.pml4);
        vm::set_vcpu_regs(vcpus[index], &regs).map_err(|_| {
            log::warn!(
                "[s9vm] smp test: vCPU {} rejected its register block",
                index
            );
            SelftestError::BadExit("smp register block rejected")
        })?;
    }

    // 4. Concurrent execution. `request_run_async` posts the RUN and returns
    //    immediately, so both vCPU tasks are runnable at the same time. The
    //    exits are then collected from the shared queue while snapshots are
    //    sampled: `in_guest` on both vCPUs is the actual overlap evidence
    //    (unlike `executing`, which only says the request is queued).
    let scheduler_cpus = crate::arch::smp::cpu_count().max(1) as u32;
    let mut markers: [Option<u8>; 2] = [None; 2];
    let mut exits_per_vcpu: [u32; 2] = [0; 2];
    let mut hlt = 0u32;
    let mut total_runs = 0u32;
    let concurrent;
    let mut overlap_observed = false;
    let mut requested_together = false;
    let mut wall_cycles = 0u64;
    for round in 0..2u32 {
        let round_start = unsafe { core::arch::x86_64::_rdtsc() };
        let mut requested = [false; 2];
        for (index, vcpu) in vcpus.iter().enumerate() {
            if total_runs >= SMP_MAX_RUNS {
                return Err(SelftestError::BadExit("smp RUN budget exhausted"));
            }
            match vm::request_run_async(*vcpu) {
                Ok(()) => requested[index] = true,
                Err(error) => {
                    log::warn!(
                        "[s9vm] smp test: vCPU {} round {} async RUN failed: {:?} \
                         markers={:?} exits={:?} hlt={}",
                        index,
                        round,
                        error,
                        markers,
                        exits_per_vcpu,
                        hlt
                    );
                    return Err(SelftestError::BadExit("smp async RUN failed"));
                }
            }
            total_runs += 1;
        }
        requested_together = requested.iter().all(|value| *value);

        // Collect both exits with a bounded poll; sampling the snapshots while
        // waiting is what detects (or disproves) overlap.
        let deadline_ticks = crate::process::scheduler::ticks()
            .saturating_add((SMP_EXIT_TIMEOUT_NS / crate::arch::timer::NS_PER_TICK).max(1));
        let mut events: [Option<strat9_abi::vmm::VmmExitEvent>; 2] = [None, None];
        let mut collected = 0usize;
        while collected < 2 {
            if let Some(snapshots) = vm::vcpu_snapshots(world_id) {
                if snapshots.len() == 2 && snapshots.iter().all(|snapshot| snapshot.in_guest) {
                    overlap_observed = true;
                }
            }
            if vm::exit_count(world_id).unwrap_or(0) > 0 {
                let event = vm::pop_exit(world_id)
                    .map_err(|_| SelftestError::BadExit("smp exit queue empty after RUN"))?;
                let index = if event.vcpu_id == vcpus[0] {
                    0
                } else if event.vcpu_id == vcpus[1] {
                    1
                } else {
                    log::warn!(
                        "[s9vm] smp test: exit for unknown vCPU {} (expected {:?})",
                        event.vcpu_id,
                        vcpus
                    );
                    return Err(SelftestError::BadExit("smp exit for unknown vCPU"));
                };
                if events[index].is_some() {
                    return Err(SelftestError::BadExit("smp duplicate exit for vCPU"));
                }
                events[index] = Some(event);
                collected += 1;
                continue;
            }
            if crate::process::scheduler::ticks() >= deadline_ticks {
                // Name the state of both vCPU tasks: a missing exit is either a
                // failed run (the error is published) or a task that never ran
                // (the request is still marked in flight).
                let states = [vm::run_completion(vcpus[0]), vm::run_completion(vcpus[1])];
                log::warn!(
                    "[s9vm] smp test: round {} exit timeout collected={} exits={:?} \
                         hlt={} overlap={} cpus={} states={:?}",
                    round,
                    collected,
                    exits_per_vcpu,
                    hlt,
                    overlap_observed,
                    scheduler_cpus,
                    states
                );
                return Err(SelftestError::BadExit("smp exit timeout"));
            }
            crate::process::sleep_current_task_ticks(1);
        }
        wall_cycles = wall_cycles
            .saturating_add(unsafe { core::arch::x86_64::_rdtsc().saturating_sub(round_start) });

        for (index, layout) in SMP_LAYOUTS.iter().enumerate() {
            let event = events[index]
                .take()
                .ok_or(SelftestError::BadExit("smp missing exit for vCPU"))?;
            exits_per_vcpu[index] += 1;
            match event.kind {
                exit_kind::IO_PORT => {
                    if round != 0 || event.port as u16 != TEST_PORT || event.flags != 0 {
                        log::warn!(
                            "[s9vm] smp test: vCPU {} unexpected I/O exit round={} \
                             port={:#x} flags={:#x}",
                            index,
                            round,
                            event.port,
                            event.flags
                        );
                        return Err(SelftestError::BadExit("smp unexpected I/O exit"));
                    }
                    vm::complete_exit(
                        vcpus[index],
                        u64::from(layout.marker),
                        SMP_OUT_INSTRUCTION_LEN,
                    )
                    .map_err(|_| SelftestError::BadExit("smp complete_exit failed"))?;
                }
                exit_kind::HALT => {
                    if round != 1 {
                        log::warn!("[s9vm] smp test: vCPU {} halted in round {}", index, round);
                        return Err(SelftestError::BadExit("smp early hlt"));
                    }
                    hlt += 1;
                }
                other => {
                    log::warn!(
                        "[s9vm] smp test: vCPU {} round {} unexpected exit kind={} \
                         port={:#x} flags={:#x} gpa={:#x}",
                        index,
                        round,
                        other,
                        event.port,
                        event.flags,
                        event.gpa
                    );
                    return Err(SelftestError::BadExit("smp unexpected exit"));
                }
            }
        }

        // The vCPU task publishes `run_done` just after the exit; wait for it
        // with the bounded async-completion helper before the next round.
        for vcpu in vcpus {
            if let Err(error) = vm::wait_run_complete(vcpu, SMP_EXIT_TIMEOUT_NS) {
                log::warn!(
                    "[s9vm] smp test: vCPU {} did not complete round {}: {:?}",
                    vcpu,
                    round,
                    error
                );
                return Err(SelftestError::BadExit("smp vCPU run not completed"));
            }
        }
    }
    // Real overlap needs more than one scheduler CPU; with one CPU the two
    // tasks are runnable together but serialized by the scheduler.
    concurrent = overlap_observed && scheduler_cpus > 1 && requested_together;

    // 5. Markers: the shared page is the authoritative trace (written by the
    //    guest before the exit), and each vCPU context must also still hold
    //    its own marker in RAX.
    for index in 0..2 {
        let byte = read_world_byte(world_id, SMP_SHARED_GPA + index as u64)?;
        markers[index] = Some(byte);
    }

    let mut rips = [0u64; 2];
    let mut rsps = [0u64; 2];
    let mut cr3s = [0u64; 2];
    for (index, layout) in SMP_LAYOUTS.iter().enumerate() {
        let regs = vm::get_vcpu_regs(vcpus[index])
            .ok_or(SelftestError::BadExit("smp vCPU register block missing"))?;
        rips[index] = regs.rip;
        rsps[index] = regs.rsp;
        cr3s[index] = regs.cr3;
        if (regs.rax & 0xFF) as u8 != layout.marker {
            log::warn!(
                "[s9vm] smp test: vCPU {} RAX marker={:#x} expected={:#x}",
                index,
                regs.rax & 0xFF,
                layout.marker
            );
            return Err(SelftestError::BadExit(
                "smp marker lost from the register block",
            ));
        }
    }

    let expected_rip = [
        SMP_VCPU0_GPA_CODE + SMP_HLT_OFFSET,
        SMP_VCPU1_GPA_CODE + SMP_HLT_OFFSET,
    ];
    let expected_rsp = [SMP_VCPU0_GPA_STACK + 0x800, SMP_VCPU1_GPA_STACK + 0x800];
    let expected_cr3 = [SMP_VCPU0_GPA_PML4, SMP_VCPU1_GPA_PML4];
    if rips != expected_rip
        || rsps != expected_rsp
        || cr3s != expected_cr3
        || rips[0] == rips[1]
        || rsps[0] == rsps[1]
        || cr3s[0] == cr3s[1]
    {
        log::warn!(
            "[s9vm] smp test: contexts not independent rips={:?} rsps={:?} cr3s={:?}",
            rips,
            rsps,
            cr3s
        );
        return Err(SelftestError::BadExit(
            "smp vCPU contexts are not independent",
        ));
    }

    // 6. APIC identifiers, per-vCPU run counters and engine counters.
    let mut apic_ids = [0u32; 2];
    let mut runs_per_vcpu = [0u64; 2];
    {
        let snapshots = vm::vcpu_snapshots(world_id)
            .ok_or(SelftestError::BadExit("smp world snapshots missing"))?;
        if snapshots.len() != 2 {
            return Err(SelftestError::BadExit("smp world does not have two vCPUs"));
        }
        apic_ids[0] = snapshots[0].apic_id;
        apic_ids[1] = snapshots[1].apic_id;
        apic_ids.sort_unstable();
        for (index, vcpu) in vcpus.iter().enumerate() {
            runs_per_vcpu[index] = snapshots
                .iter()
                .find(|snapshot| snapshot.id == *vcpu)
                .map(|snapshot| snapshot.runs)
                .unwrap_or(0);
        }
    }
    if apic_ids != [0, 1] {
        log::warn!("[s9vm] smp test: unexpected APIC ids {:?}", apic_ids);
        return Err(SelftestError::BadExit("smp unexpected APIC ids"));
    }
    if runs_per_vcpu != [2, 2] {
        log::warn!(
            "[s9vm] smp test: per-vCPU runs {:?} expected [2, 2] (total stats runs pending)",
            runs_per_vcpu
        );
        return Err(SelftestError::BadExit("smp per-vCPU run counters mismatch"));
    }

    let stats = vm::stats(world_id).ok_or(SelftestError::BadExit("smp stats missing"))?;
    let pending = vm::exit_count(world_id).unwrap_or(0);
    let total_exits = exits_per_vcpu[0] + exits_per_vcpu[1];
    if hlt != 2
        || total_exits != 4
        || pending != 0
        || stats.runs < u64::from(total_runs)
        || stats.policy_exits != u64::from(total_exits)
    {
        log::warn!(
            "[s9vm] smp test: counters hlt={} exits={:?} pending={} runs={} \
             policy_exits={} markers={:?}",
            hlt,
            exits_per_vcpu,
            pending,
            stats.runs,
            stats.policy_exits,
            markers
        );
        return Err(SelftestError::BadExit("smp exit counters mismatch"));
    }

    if markers != [Some(SMP_MARKERS[0]), Some(SMP_MARKERS[1])] {
        log::warn!(
            "[s9vm] smp test: shared markers={:?} expected={:?}",
            markers,
            SMP_MARKERS
        );
        return Err(SelftestError::BadExit("smp shared markers mismatch"));
    }

    Ok(SmpReport {
        vcpus: 2,
        markers,
        exits_per_vcpu,
        exits: total_exits,
        hlt,
        runs: stats.runs,
        apic_ids,
        rips,
        rsps,
        cr3s,
        concurrent,
        scheduler_cpus,
        wall_cycles,
        requested_together,
        runs_per_vcpu,
    })
}

// ---------------------------------------------------------------------------
// Autonomous AP + hardware IPI selftest payloads
// ---------------------------------------------------------------------------

const SMP_AUTO_BSP_CODE: u64 = 0x0001_0000;
const SMP_AUTO_BSP_STACK: u64 = 0x0001_1000;
const SMP_AUTO_IVT_PAGE: u64 = 0x0000_0000;
const SMP_AUTO_AP_CODE: u64 = 0x0002_0000;
const SMP_AUTO_AP_HANDLER: u64 = 0x0002_1000;
const SMP_AUTO_AP_STACK: u64 = 0x0002_2000;
const SMP_AUTO_MARKER_INIT: u64 = SMP_SHARED_GPA;
const SMP_AUTO_MARKER_WAKE: u64 = SMP_SHARED_GPA + 4;

/// BSP real-mode program: INIT AP1, SIPI vector 0x20, report `out 0xE9,'1'`,
/// then resume and send fixed IPI vector 0x42 to AP1, report `'2'`, halt.
const SMP_AUTO_BSP_PAYLOAD: &[u8] = &[
    0x67, 0x66, 0xC7, 0x05, 0x10, 0x03, 0xE0, 0xFE, 0x00, 0x00, 0x00, 0x01, 0x67, 0x66, 0xC7, 0x05,
    0x00, 0x03, 0xE0, 0xFE, 0x00, 0x45, 0x00, 0x00, 0x67, 0x66, 0xC7, 0x05, 0x00, 0x03, 0xE0, 0xFE,
    0x20, 0x06, 0x00, 0x00, 0xB0, b'1', 0xE6, 0xE9, // out 0xE9, al (exit 1, length 2)
    0x67, 0x66, 0xC7, 0x05, 0x10, 0x03, 0xE0, 0xFE, 0x00, 0x00, 0x00, 0x01, 0x67, 0x66, 0xC7, 0x05,
    0x00, 0x03, 0xE0, 0xFE, 0x42, 0x00, 0x00, 0x00, 0xB0, b'2', 0xE6,
    0xE9, // out 0xE9, al (exit 2, length 2)
    0xF4,
];

/// AP real-mode program at vector 0x20<<12: store 'A' at the shared page,
/// enable interrupts, then halt (autonomous HLT, absorbed by the kernel).
const SMP_AUTO_AP_PAYLOAD: &[u8] = &[
    0x67, 0x66, 0xC7, 0x05, 0x00, 0x40, 0x01, 0x00, 0x41, 0x00, 0x00, 0x00, 0xFB, // sti
    0xF4, // hlt
];

/// Real-mode IPI handler for vector 0x42 at 0x21000: store 'W' then halt.
const SMP_AUTO_AP_HANDLER_PAYLOAD: &[u8] = &[
    0x67, 0x66, 0xC7, 0x05, 0x04, 0x40, 0x01, 0x00, 0x57, 0x00, 0x00, 0x00, 0xF4, // hlt
];

/// IVT entry for vector 0x42 pointing at `0x2000:0x1000` (linear 0x21000).
const SMP_AUTO_IVT_ENTRY: [u8; 4] = [0x00, 0x10, 0x00, 0x20];

fn smp_real_mode_regs(rip: u64, rsp: u64) -> VmmRegs {
    VmmRegs {
        abi_version: strat9_abi::vmm::VMM_ABI_VERSION,
        rip,
        rsp,
        rflags: 0x2,
        cr0: 0x20,
        cr3: 0,
        cr4: 0x2000,
        efer: 0,
        ..Default::default()
    }
}

fn smp_selftest_wait_exit(
    world_id: u64,
    timeout_ns: u64,
) -> Result<strat9_abi::vmm::VmmExitEvent, SelftestError> {
    let deadline_ticks = crate::process::scheduler::ticks()
        .saturating_add((timeout_ns / crate::arch::timer::NS_PER_TICK).max(1));
    loop {
        if vm::exit_count(world_id).unwrap_or(0) > 0 {
            return vm::pop_exit(world_id)
                .map_err(|_| SelftestError::BadExit("smp auto exit queue empty"));
        }
        if crate::process::scheduler::ticks() >= deadline_ticks {
            return Err(SelftestError::BadExit("smp auto exit timeout"));
        }
        crate::process::sleep_current_task_ticks(1);
    }
}

fn smp_selftest_wait_marker(
    world_id: u64,
    gpa: u64,
    expected: u8,
    timeout_ns: u64,
) -> Result<(), SelftestError> {
    let deadline_ticks = crate::process::scheduler::ticks()
        .saturating_add((timeout_ns / crate::arch::timer::NS_PER_TICK).max(1));
    loop {
        if read_world_byte(world_id, gpa)? == expected {
            return Ok(());
        }
        if crate::process::scheduler::ticks() >= deadline_ticks {
            log::warn!(
                "[s9vm] smpautotest FAIL: marker at {:#x} expected {:#x} got {:#x}",
                gpa,
                expected,
                read_world_byte(world_id, gpa)?
            );
            return Err(SelftestError::BadExit("smp auto AP marker timeout"));
        }
        crate::process::sleep_current_task_ticks(1);
    }
}

/// Real-VMX selftest of INIT/SIPI boot, autonomous AP, absorbed HLT and wake
/// by a hardware IPI delivered through the guest local APIC.
fn run_smp_autonomous(caps: &HwCaps) -> Result<(), SelftestError> {
    if !caps.can_run() {
        return Err(SelftestError::BadExit("platform cannot run"));
    }
    let record = vm::create(b"s9vm-smpauto", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_smp_autonomous_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

fn run_smp_autonomous_in_world(caps: &HwCaps, world_id: u64) -> Result<(), SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;
    let vcpu_bsp = vm::create_vcpu(world_id, 0).map_err(|_| SelftestError::VmFail(2))?;
    let vcpu_ap = vm::create_vcpu(world_id, 1).map_err(|_| SelftestError::VmFail(3))?;
    for gpa in [
        SMP_AUTO_IVT_PAGE,
        SMP_AUTO_BSP_CODE,
        SMP_AUTO_BSP_STACK,
        SMP_AUTO_AP_CODE,
        SMP_AUTO_AP_HANDLER,
        SMP_AUTO_AP_STACK,
        SMP_SHARED_GPA,
    ] {
        vm::map_memory(world_id, caps, gpa, page_size, SMP_GUEST_PERMS, 0)
            .map_err(|_| SelftestError::VmFail(4))?;
    }
    write_world_bytes(world_id, SMP_AUTO_BSP_CODE, SMP_AUTO_BSP_PAYLOAD)?;
    write_world_bytes(world_id, SMP_AUTO_AP_CODE, SMP_AUTO_AP_PAYLOAD)?;
    write_world_bytes(world_id, SMP_AUTO_AP_HANDLER, SMP_AUTO_AP_HANDLER_PAYLOAD)?;
    write_world_bytes(world_id, 0x108, &SMP_AUTO_IVT_ENTRY)?;
    let bsp_regs = smp_real_mode_regs(SMP_AUTO_BSP_CODE, SMP_AUTO_BSP_STACK + 0x800);
    let ap_regs = smp_real_mode_regs(0, SMP_AUTO_AP_STACK + 0x800);
    vm::set_vcpu_regs(vcpu_bsp, &bsp_regs)
        .map_err(|_| SelftestError::BadExit("smpauto BSP regs rejected"))?;
    vm::set_vcpu_regs(vcpu_ap, &ap_regs)
        .map_err(|_| SelftestError::BadExit("smpauto AP regs rejected"))?;

    // Round 1: BSP sends INIT + SIPI via APIC MMIO, then exits on '1'.
    vm::request_run_async(vcpu_bsp)
        .map_err(|_| SelftestError::BadExit("smpauto BSP first RUN failed"))?;
    let event = smp_selftest_wait_exit(world_id, SMP_EXIT_TIMEOUT_NS)?;
    if event.vcpu_id != vcpu_bsp
        || event.kind != exit_kind::IO_PORT
        || event.port != u32::from(TEST_PORT)
        || (event.value & 0xFF) as u8 != b'1'
    {
        return Err(SelftestError::BadExit("smpauto unexpected BSP first exit"));
    }
    vm::complete_exit(vcpu_bsp, 0, SMP_OUT_INSTRUCTION_LEN)
        .map_err(|_| SelftestError::BadExit("smpauto complete_exit 1 failed"))?;
    vm::wait_run_complete(vcpu_bsp, SMP_EXIT_TIMEOUT_NS)
        .map_err(|_| SelftestError::BadExit("smpauto BSP first run not completed"))?;
    // The AP runs autonomously after SIPI, writes 'A' and halts (no exit).
    smp_selftest_wait_marker(world_id, SMP_AUTO_MARKER_INIT, b'A', SMP_EXIT_TIMEOUT_NS)?;
    if vm::exit_count(world_id).unwrap_or(0) != 0 {
        return Err(SelftestError::BadExit(
            "smpauto AP HLT leaked a policy exit",
        ));
    }
    let (runs1, halts1, wakeups1, waits1) =
        vm::auto_sched_stats(vcpu_ap).ok_or(SelftestError::BadExit("smpauto stats missing"))?;
    if runs1 < 1 || halts1 < 1 || wakeups1 != 0 || waits1 != 0 {
        return Err(SelftestError::BadExit("smpauto bad AP stats after HLT"));
    }

    // Round 2: BSP sends fixed IPI vector 0x42 to AP1, then exits on '2'.
    vm::request_run_async(vcpu_bsp)
        .map_err(|_| SelftestError::BadExit("smpauto BSP second RUN failed"))?;
    let event = smp_selftest_wait_exit(world_id, SMP_EXIT_TIMEOUT_NS)?;
    if event.vcpu_id != vcpu_bsp
        || event.kind != exit_kind::IO_PORT
        || event.port != u32::from(TEST_PORT)
        || (event.value & 0xFF) as u8 != b'2'
    {
        return Err(SelftestError::BadExit("smpauto unexpected BSP second exit"));
    }
    vm::complete_exit(vcpu_bsp, 0, SMP_OUT_INSTRUCTION_LEN)
        .map_err(|_| SelftestError::BadExit("smpauto complete_exit 2 failed"))?;
    vm::wait_run_complete(vcpu_bsp, SMP_EXIT_TIMEOUT_NS)
        .map_err(|_| SelftestError::BadExit("smpauto BSP second run not completed"))?;
    // The IPI wakes the halted AP; its IVT handler writes 'W' then halts.
    smp_selftest_wait_marker(world_id, SMP_AUTO_MARKER_WAKE, b'W', SMP_EXIT_TIMEOUT_NS)?;
    if vm::exit_count(world_id).unwrap_or(0) != 0 {
        return Err(SelftestError::BadExit(
            "smpauto AP wake HLT leaked a policy exit",
        ));
    }
    let (runs2, halts2, wakeups2, waits2) =
        vm::auto_sched_stats(vcpu_ap).ok_or(SelftestError::BadExit("smpauto stats missing"))?;
    if runs2 < 2 || halts2 < 2 || wakeups2 < 1 || waits2 != 0 {
        return Err(SelftestError::BadExit("smpauto bad AP stats after IPI"));
    }
    let bsp_stats = vm::auto_sched_stats(vcpu_bsp)
        .ok_or(SelftestError::BadExit("smpauto BSP stats missing"))?;
    if bsp_stats != (0, 0, 0, 0) {
        return Err(SelftestError::BadExit("smpauto BSP is not autonomous"));
    }
    log::info!(
        "[s9vm] smpautotest PASS: ap_auto_runs={} ap_halts={} ap_wakeups={} \
         markers=[A,W] bsp_non_autonomous=true",
        runs2,
        halts2,
        wakeups2
    );
    Ok(())
}

/// Report of the APICv hardware activation selftest.
pub struct ApicvReport {
    pub supported: bool,
    pub enabled: bool,
    pub marker: Option<u8>,
}

/// Validates real VMX APICv activation (secondary/pin controls, virtual-APIC
/// page, posted descriptor) by enabling it on a vCPU and completing a guest
/// run with the new controls programmed.
fn run_apicv(caps: &HwCaps) -> Result<ApicvReport, SelftestError> {
    let supported = super::apicv_vmx::plan(
        caps.apic_register_virt,
        caps.virtual_interrupt_delivery,
        caps.posted_interrupts,
        caps.secondary_proc_allowed.may_be_one,
        caps.pin_allowed.may_be_one,
    )
    .is_some();
    if !supported || !caps.can_run() {
        return Ok(ApicvReport {
            supported: false,
            enabled: false,
            marker: None,
        });
    }
    let record = vm::create(b"s9vm-apicv", 0).ok_or(SelftestError::VmFail(1))?;
    let result = run_apicv_in_world(caps, record.id);
    let _ = vm::destroy(record.id);
    result
}

fn run_apicv_in_world(caps: &HwCaps, world_id: u64) -> Result<ApicvReport, SelftestError> {
    let page_size = crate::s9vm::mmu::PAGE_SIZE;
    let vcpu = vm::create_vcpu(world_id, 0).map_err(|_| SelftestError::VmFail(2))?;
    let code_gpa = 0x0001_0000u64;
    vm::map_memory(world_id, caps, code_gpa, page_size, SMP_GUEST_PERMS, 0)
        .map_err(|_| SelftestError::VmFail(3))?;
    // mov al,'A'; out 0xE9, al; hlt.
    write_world_bytes(world_id, code_gpa, &[0xB0, b'A', 0xE6, 0xE9, 0xF4])?;
    let regs = smp_real_mode_regs(code_gpa, 0x0001_1800);
    vm::set_vcpu_regs(vcpu, &regs).map_err(|_| SelftestError::BadExit("apicv regs rejected"))?;
    if vm::set_apicv_hw(vcpu, true) != Some(true) {
        return Err(SelftestError::BadExit("apicv enable rejected"));
    }
    vm::request_run_async(vcpu).map_err(|_| SelftestError::BadExit("apicv RUN failed"))?;
    let event = smp_selftest_wait_exit(world_id, SMP_EXIT_TIMEOUT_NS)?;
    let marker = ((event.kind == exit_kind::IO_PORT) && event.port == u32::from(TEST_PORT))
        .then(|| (event.value & 0xFF) as u8);
    vm::complete_exit(vcpu, 0, 2).map_err(|_| SelftestError::BadExit("apicv complete_exit"))?;
    vm::wait_run_complete(vcpu, SMP_EXIT_TIMEOUT_NS)
        .map_err(|_| SelftestError::BadExit("apicv run not completed"))?;
    if marker != Some(b'A') {
        return Err(SelftestError::BadExit("apicv guest marker missing"));
    }
    Ok(ApicvReport {
        supported: true,
        enabled: true,
        marker,
    })
}

/// Kthread-stage hook: runs the deferred SMP phase.
///
/// Like the ACPI phase, the SMP phase needs registered vCPUs and therefore the
/// scheduler: it is requested during the early bootstrap and executed here in
/// its own kernel thread.
#[cfg(target_arch = "x86_64")]
#[component::init_component(kthread, priority = 51)]
fn s9vm_smp_selftest() -> Result<(), component::ComponentInitError> {
    if !SMP_SELFTEST_REQUESTED.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    match crate::process::kthread::spawn("s9vm-smp-selftest", run_smp_task) {
        Ok(_) => {}
        Err(error) => log::warn!(
            "[s9vm] smptest FAIL: cannot spawn the guest task ({})",
            error
        ),
    }
    Ok(())
}

/// Body of the deferred SMP selftest task.
fn run_smp_task() {
    let Some(caps) = crate::s9vm::detect_vmx() else {
        log::warn!("[s9vm] smptest FAIL: platform capabilities unavailable");
        return;
    };
    log::info!(
        "[s9vm] smptest: task start (active_cpus={})",
        crate::s9vm::active_cpu_count()
    );
    match run_smp(&caps) {
        Ok(report) => log::info!(
            "[s9vm] smptest PASS: vcpus={} markers={:?} exits={} hlt={} runs={} \
             apic_ids={:?} rips={:?} rsps={:?} cr3s={:?} concurrent={} cpus={} \
             requested_together={} wall_cycles={} runs_per_vcpu={:?}",
            report.vcpus,
            report.markers,
            report.exits,
            report.hlt,
            report.runs,
            report.apic_ids,
            report.rips,
            report.rsps,
            report.cr3s,
            report.concurrent,
            report.scheduler_cpus,
            report.requested_together,
            report.wall_cycles,
            report.runs_per_vcpu
        ),
        Err(error) => log::warn!("[s9vm] smptest FAIL: {:?}", error),
    }
    match run_smp_autonomous(&caps) {
        Ok(()) => {}
        Err(error) => log::warn!("[s9vm] smpautotest FAIL: {:?}", error),
    }
    match run_apicv(&caps) {
        Ok(report) if report.supported && report.enabled => log::info!(
            "[s9vm] apicvtest PASS: enabled={} marker={:?}",
            report.enabled,
            report.marker
        ),
        Ok(_) => log::info!("[s9vm] apicvtest SKIP: host capabilities do not allow APICv"),
        Err(error) => log::warn!("[s9vm] apicvtest FAIL: {:?}", error),
    }
}

/// Kthread-stage hook: runs the guest-OS bootstrap phase synchronously.
///
/// The phase registers a **detached** vCPU and drives it with a direct `Vcpu`
/// loop, so it does not need the scheduler; it runs at this stage because the
/// firmware and boot-parameter writers expect a live boot environment.
#[cfg(target_arch = "x86_64")]
#[component::init_component(kthread, priority = 52)]
fn s9vm_guestos_selftest() -> Result<(), component::ComponentInitError> {
    if !GUESTOS_SELFTEST_REQUESTED.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    run_guestos_task();
    Ok(())
}

/// Body of the guest-OS selftest (synchronous).
fn run_guestos_task() {
    let Some(caps) = crate::s9vm::detect_vmx() else {
        log::warn!("[s9vm] guestostest FAIL: platform capabilities unavailable");
        return;
    };
    log::info!(
        "[s9vm] guestostest: running (active_cpus={})",
        crate::s9vm::active_cpu_count()
    );
    match run_guestos(&caps) {
        Ok(report) => log::info!(
            "[s9vm] guestostest PASS: total={} io={} hlt={} extirq={} marker={:?} magic=ok \
             mem={} cmdline={} rsdp={:#x} status={:?} modules={} guest_cmdline={:?} \
             guest_mem={:?}",
            report.total_exits,
            report.io_exits,
            report.halt_exits,
            report.external_interrupt_exits,
            report.marker,
            report.memory_count,
            report.cmdline_len,
            report.rsdp,
            report.status,
            report.module_count,
            report.guest_cmdline_len,
            report.guest_memory_count
        ),
        Err(error) => log::warn!("[s9vm] guestostest FAIL: {:?}", error),
    }
}

/// Kthread-stage hook: runs the deferred long-run guest phase.
///
/// Like the SMP phase, the long-run check drives a registered vCPU through its
/// kernel task and therefore needs the scheduler; the early bootstrap only
/// requests it and a dedicated kernel thread executes it.
#[cfg(target_arch = "x86_64")]
#[component::init_component(kthread, priority = 53)]
fn s9vm_longrun_selftest() -> Result<(), component::ComponentInitError> {
    if !LONGRUN_SELFTEST_REQUESTED.swap(false, Ordering::AcqRel) {
        return Ok(());
    }
    let spawned = if let Some(task) = crate::process::current_task_clone() {
        crate::process::kthread::spawn_with_process(
            "s9vm-longrun-selftest",
            task.process.clone(),
            crate::process::TaskPriority::Idle,
            Some(0),
            run_longrun_task,
        )
    } else {
        crate::process::kthread::spawn("s9vm-longrun-selftest", run_longrun_task)
    };
    match spawned {
        Ok(_) => {}
        Err(error) => log::warn!(
            "[s9vm] longruntest FAIL: cannot spawn the control task ({})",
            error
        ),
    }
    Ok(())
}

/// Bounded world destruction for the long-run phase (retries once).
fn longrun_destroy(world_id: u64) -> bool {
    for _ in 0..2 {
        if vm::destroy_timeout(world_id, LONGRUN_DESTROY_TIMEOUT_NS).is_some() {
            return true;
        }
    }
    false
}

/// Body of the deferred long-run selftest task: runs both variants.
fn run_longrun_task() {
    let caps = crate::s9vm::detect_vmx();
    let mut passed = 0u32;
    let mut failed = 0u32;
    for (variant, payload) in [("sti", LONGRUN_STI_PAYLOAD), ("cli", LONGRUN_CLI_PAYLOAD)] {
        let ok = match caps.as_ref() {
            Some(caps) => run_longrun_variant(caps, variant, payload),
            None => {
                log::warn!(
                    "[s9vm] longruntest FAIL: variant={} detail=platform capabilities unavailable",
                    variant
                );
                false
            }
        };
        if ok {
            passed += 1;
        } else {
            failed += 1;
        }
    }
    log::info!(
        "[s9vm] longruntest done: passed={} failed={}",
        passed,
        failed
    );
}

/// Runs one long-run variant in a fresh world and reports exactly one verdict.
///
/// The world is destroyed on every path, including setup and spawn failures.
fn run_longrun_variant(caps: &HwCaps, variant: &str, payload: &[u8]) -> bool {
    let Some(record) = vm::create(b"s9vm-longrun", 0) else {
        log::warn!(
            "[s9vm] longruntest FAIL: variant={} detail=cannot create the world",
            variant
        );
        return false;
    };
    let world_id = record.id;

    let mut setup_error: Option<&'static str> = None;
    let mut vcpu = 0u64;
    match vm::create_vcpu(world_id, 0) {
        Ok(id) => vcpu = id,
        Err(_) => setup_error = Some("create_vcpu failed"),
    }
    if setup_error.is_none()
        && vm::map_memory(
            world_id,
            caps,
            LONGRUN_CODE_GPA,
            crate::s9vm::mmu::PAGE_SIZE,
            LONGRUN_GUEST_PERMS,
            0,
        )
        .is_err()
    {
        setup_error = Some("map_memory failed");
    }
    if setup_error.is_none() {
        if let Err(error) = write_world_bytes(world_id, LONGRUN_CODE_GPA, payload) {
            log::warn!("[s9vm] longruntest setup write failed: {:?}", error);
            setup_error = Some("write payload failed");
        }
    }
    if setup_error.is_none() {
        let regs = smp_real_mode_regs(LONGRUN_CODE_GPA, LONGRUN_CODE_GPA + 0x800);
        if vm::set_vcpu_regs(vcpu, &regs).is_err() {
            setup_error = Some("set_vcpu_regs failed");
        }
    }
    if let Some(detail) = setup_error {
        let destroy_ok = longrun_destroy(world_id);
        log::warn!(
            "[s9vm] longruntest FAIL: variant={} detail={} destroy_ok={}",
            variant,
            detail,
            destroy_ok
        );
        return false;
    }

    let state = Arc::new(SpinLock::<LongrunWorkerState>::new(
        LongrunWorkerState::default(),
    ));
    let worker_state = Arc::clone(&state);
    if let Err(error) = crate::process::kthread::spawn("s9vm-longrun-worker", move || {
        {
            let mut guard = worker_state.lock();
            guard.started = true;
            guard.started_ns = crate::process::scheduler::now_ns();
        }
        let start = crate::process::scheduler::now_ns();
        let result = vm::request_run(vcpu);
        let elapsed_ns = crate::process::scheduler::now_ns().saturating_sub(start);
        let mut guard = worker_state.lock();
        guard.result = Some(result);
        guard.elapsed_ns = elapsed_ns;
        guard.finished = true;
    }) {
        let destroy_ok = longrun_destroy(world_id);
        log::warn!(
            "[s9vm] longruntest FAIL: variant={} detail=cannot spawn worker ({}) destroy_ok={}",
            variant,
            error,
            destroy_ok
        );
        return false;
    }

    // Bounded wait for the worker to enter its RUN request.
    let start_deadline = crate::process::scheduler::now_ns().saturating_add(LONGRUN_WAIT_NS);
    let worker_started = loop {
        if state.lock().started {
            break true;
        }
        if crate::process::scheduler::now_ns() >= start_deadline {
            break false;
        }
        crate::process::sleep_current_task_ticks(1);
    };
    let base_ns = if worker_started {
        state.lock().started_ns
    } else {
        crate::process::scheduler::now_ns()
    };

    // Observation point: strictly more than the RUN budget after the worker
    // started its request.
    let observe_deadline = base_ns
        .saturating_add(LONGRUN_BUDGET_NS)
        .saturating_add(LONGRUN_OBSERVE_MARGIN_NS);
    while crate::process::scheduler::now_ns() < observe_deadline {
        crate::process::sleep_current_task_ticks(1);
    }

    let alive_after_10s = vm::vcpu_snapshots(world_id)
        .map(|vcpus| {
            vcpus
                .iter()
                .any(|snapshot| snapshot.id == vcpu && (snapshot.in_guest || snapshot.executing))
        })
        .unwrap_or(false);
    let timer_exits = vm::stats(world_id)
        .map(|stats| stats.timer_exits)
        .unwrap_or(0);

    let pause_ok = vm::pause(world_id).is_ok() && vm::is_paused(world_id);

    // The pause alone must end the RUN: wait for it before destroying.
    let result_deadline = crate::process::scheduler::now_ns().saturating_add(LONGRUN_WAIT_NS);
    let (worker_returned, result, elapsed_ns) = loop {
        let guard = state.lock();
        if guard.finished {
            break (true, guard.result, guard.elapsed_ns);
        }
        drop(guard);
        if crate::process::scheduler::now_ns() >= result_deadline {
            break (false, None, 0);
        }
        crate::process::sleep_current_task_ticks(1);
    };
    let destroy_ok = longrun_destroy(world_id);

    let result_clean = matches!(result, Some(Err(vm::RunError::Paused)));
    let passed = worker_started
        && alive_after_10s
        && result_clean
        && elapsed_ns > LONGRUN_BUDGET_NS
        && pause_ok
        && destroy_ok
        && worker_returned;
    if passed {
        log::info!(
            "[s9vm] longruntest PASS: variant={} run_result={:?} elapsed_ns={} timer_exits={} \
alive_after_10s={} pause_ok={} destroy_ok={} worker_returned={}",
            variant,
            result,
            elapsed_ns,
            timer_exits,
            alive_after_10s,
            pause_ok,
            destroy_ok,
            worker_returned
        );
    } else {
        log::warn!(
            "[s9vm] longruntest FAIL: variant={} run_result={:?} elapsed_ns={} timer_exits={} \
alive_after_10s={} pause_ok={} destroy_ok={} worker_returned={} worker_started={}",
            variant,
            result,
            elapsed_ns,
            timer_exits,
            alive_after_10s,
            pause_ok,
            destroy_ok,
            worker_returned,
            worker_started
        );
    }
    passed
}

/// Runs a VT-x-free dry run when the boot configuration asks for it.
///
/// Two modes are accepted:
///
/// - `s9vm.selftest=loader_dry` exercises the world memory mapping, the kernel
///   ELF loader (copy + BSS zero-fill) and the world teardown;
/// - `s9vm.selftest=linux_dry` exercises the whole 64-bit boot preparation:
///   image parse, layout plan, guest memory mapping, protected-mode copy, boot
///   parameter page with its e820 map, command line, entry GDT and the guest
///   page tables built through the world translation.
///
/// Neither enters a guest, so both work on hosts where VT-x is unavailable and
/// turn the boot path into a deterministic smoke test. They are called before
/// the VT-x detection in [`crate::s9vm::init`], with a default capability set
/// (the world memory layer does not depend on the hardware controls).
pub fn maybe_run_loader_dry_from_boot_env() {
    let mode = crate::boot_args()
        .and_then(|args| args.env_get("s9vm.selftest"))
        .unwrap_or("");
    if mode == "linux_dry" {
        log::info!("[s9vm] boot-protocol dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match run_boot_protocol_dry(&caps) {
            Ok(report) => log::info!(
                "[s9vm] bootdry PASS: kernel={:#x} bytes={} init_size={} entry={:#x} \
                 params={:#x} cmdline={:#x} gdt={:#x} tables={} ranges={} \
                 (parse + layout + zero page + guest tables, no guest entry)",
                report.kernel_base,
                report.kernel_bytes,
                report.init_size,
                report.entry,
                report.boot_params_gpa,
                report.cmdline_gpa,
                report.gdt_gpa,
                report.table_pages,
                report.identity_ranges
            ),
            Err(error) => log::warn!("[s9vm] bootdry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "dos_dry" {
        log::info!("[s9vm] DOS boot dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_dos_dry(&caps) {
            Ok(report) => log::info!(
                "[s9vm] dosdry PASS: boot={:#x} entry={:#x} sectors={} \
                 (low memory + BIOS ROM + IVT/BDA + boot sector + disk, no guest entry)",
                report.boot_sector_gpa,
                report.entry,
                report.disk_sectors
            ),
            Err(error) => log::warn!("[s9vm] dosdry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "freedos_hello_dry" {
        log::info!("[s9vm] FreeDOS Hello/DIR dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_freedos_hello_dry(&caps) {
            Ok(report) => log::info!(
                "[s9vm] freedos-hello-dry PASS: boot={:#x} entry={:#x} sectors={} \
                 (Hello/DIR image installed, no guest entry)",
                report.boot_sector_gpa,
                report.entry,
                report.disk_sectors
            ),
            Err(error) => log::warn!("[s9vm] freedos-hello-dry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "freedos_seabios_dry" {
        log::info!("[s9vm] FreeDOS/SeaBIOS dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_freedos_seabios_dry(&caps) {
            Ok(report) => log::info!(
                "[s9vm] freedos-seabios-dry PASS: reset={:#x} sectors={} \
                 (256 KiB SeaBIOS at 0xC0000 + SeaVGABIOS in its zero prefix + \
                 4 MiB window, no guest entry)",
                report.entry,
                report.disk_sectors
            ),
            Err(error) => log::warn!("[s9vm] freedos-seabios-dry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "freedos_dry" {
        log::info!("[s9vm] FreeDOS boot dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_freedos_dry(&caps) {
            Ok(report) => log::info!(
                "[s9vm] freedosdry PASS: boot={:#x} entry={:#x} sectors={} \
                 (low memory + BIOS ROM + IVT/BDA + FreeDOS boot sector + disk, \
                 no guest entry)",
                report.boot_sector_gpa,
                report.entry,
                report.disk_sectors
            ),
            Err(error) => log::warn!("[s9vm] freedosdry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "freedos_prepare_dry" {
        log::info!("[s9vm] FreeDOS boot-preparation dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_freedos_prepare_dry(&caps) {
            Ok(()) => log::info!(
                "[s9vm] freedos-prepare-dry PASS: world mapped with its second-level tables, \
                 firmware and disk installed, INT 13h adapter reads and writes (no guest entry)"
            ),
            Err(error) => log::warn!("[s9vm] freedos-prepare-dry FAIL: {:?}", error),
        }
        return;
    }
    if mode == "freedos_session_dry" {
        log::info!("[s9vm] FreeDOS live-session dry run requested (no VT-x required)");
        let caps = HwCaps::default();
        match dosboot::run_freedos_session_dry(&caps) {
            Ok(()) => log::info!(
                "[s9vm] freedos-session-dry PASS: world mapped, image installed, console input/\
                 output and VGA text round-tripped, disk write persisted (no guest entry)"
            ),
            Err(error) => log::warn!("[s9vm] freedos-session-dry FAIL: {:?}", error),
        }
        return;
    }
    if mode != "loader_dry" {
        return;
    }
    log::info!("[s9vm] image-loader dry run requested (no VT-x required)");
    let caps = HwCaps::default();
    match run_loader_dry(&caps) {
        Ok(report) => log::info!(
            "[s9vm] loaderdry PASS: entry={:#x} base={:#x} pages={} \
             (world memory + loader, no guest entry)",
            report.entry,
            report.image_base,
            report.pages
        ),
        Err(error) => log::warn!("[s9vm] loaderdry FAIL: {:?}", error),
    }
}

///
/// Does nothing if VT-x is not active. Never panics.
///
/// The ACPI, SMP and guest-OS phases need a registered vCPU or a live boot
/// environment, so when requested they are deferred to the `kthread` stage
/// through [`s9vm_acpi_selftest`], [`s9vm_smp_selftest`] and
/// [`s9vm_guestos_selftest`]; the other phases run here, during the early
/// bootstrap.
pub fn maybe_run_from_boot_env(caps: &HwCaps) {
    // Value: 1/true = device fast path; 2/all = every phase; irq, console,
    // blk, net, loader, acpi, smp, guestos = one phase only.
    let mode = crate::boot_args()
        .and_then(|args| args.env_get("s9vm.selftest"))
        .unwrap_or("");
    if mode.is_empty() || mode == "0" || mode == "false" {
        return;
    }
    // Frame-metadata state at the start of the phase sequence: the typed frame
    // API (`Vcpu::new`, process page tables) panics with a clear message when
    // the array is unavailable, and this line tells whether it was already
    // missing at the start of the selftests or lost later.
    let (meta_base, meta_frames, meta_init, plan_ram, plan_bytes) =
        crate::memory::frame::metadata_snapshot();
    log::info!(
        "[s9vm] selftest start: metadata base={meta_base:#x} frames={meta_frames} \
         init={meta_init:#x} plan_ram={plan_ram:#x} plan_bytes={plan_bytes}"
    );
    let device_phase = matches!(mode, "1" | "true" | "2" | "all");
    let interrupt_phase = matches!(mode, "2" | "all" | "irq");
    let console_phase = matches!(mode, "2" | "all" | "console");
    let block_phase = matches!(mode, "2" | "all" | "blk");
    let network_phase = matches!(mode, "2" | "all" | "net");
    let loader_phase = matches!(mode, "2" | "all" | "loader");
    // The DOS phase boots a real-mode 16-bit guest through the BIOS model. It
    // needs VT-x (real-mode entry) and the `unrestricted guest` control; on a
    // host without them the phase reports SKIP, and `dos_dry` covers the whole
    // preparation without VT-x.
    let dos_phase = mode == "dos";
    // FreeDOS 1.4 boot through the same BIOS model, from the real boot floppy
    // shipped under `assets/disks/`. It also needs VT-x and the
    // `unrestricted guest` control; `freedos_dry` covers the preparation.
    let freedos_phase = mode == "freedos";
    let freedos_seabios_phase = mode == "freedos_seabios";
    let freedos_hello_phase = mode == "freedos_hello";
    // Live DOS session: boots through the session API, types `dir` through the
    // console queue and checks the listing. This is the interactive path
    // (resumed vCPU, 8259 delivery, 8042 keyboard) exercised without an
    // operator.
    let freedos_session_phase = mode == "freedos_session";
    // The phases that need a registered vCPU run from kernel threads at the
    // `kthread` stage. They are opt-in for the `2`/`all` mode: they exercise
    // the newest kernel-thread path, so a boot that must stay predictable can
    // keep them out while still running the six bootstrap phases.
    let deferred_enabled = crate::boot_args()
        .and_then(|args| args.env_get("s9vm.selftest.deferred"))
        .map(|value| value == "1" || value == "true")
        .unwrap_or(false);
    let all_phases = matches!(mode, "2" | "all");
    let acpi_phase = mode == "acpi" || (all_phases && deferred_enabled);
    // The SMP phase drives registered vCPUs through their kernel tasks. It is
    // enabled with the other deferred phases now that the task path has a
    // bounded RUN/destroy diagnostic (`s9vm.kthread_smoke`), and can still be
    // selected explicitly.
    let smp_phase = mode == "smp" || (all_phases && deferred_enabled);
    // The guest-OS bootstrap phase registers a detached vCPU and drives it
    // directly (no scheduler), but it is deferred with the other
    // firmware-hand-off phases so the default boot keeps its six phases.
    let guestos_phase = mode == "guestos" || (all_phases && deferred_enabled);
    // The long-run phase is strictly opt-in: never part of `2`/`all`.
    let longrun_phase = mode == "longrun";
    if all_phases && !deferred_enabled {
        log::info!(
            "[s9vm] deferred phases (acpi, smp, guestos) not requested; set \
             s9vm.selftest.deferred=1 to run them"
        );
    }

    if acpi_phase {
        // The ACPI phase registers a vCPU, which needs the scheduler: defer it
        // to the kthread stage instead of deadlocking the bootstrap.
        ACPI_SELFTEST_REQUESTED.store(true, Ordering::Release);
        log::info!("[s9vm] ACPI-discovery test requested (kthread stage)");
    }
    if smp_phase {
        // Same constraint as ACPI: two registered vCPUs require the scheduler.
        SMP_SELFTEST_REQUESTED.store(true, Ordering::Release);
        log::info!("[s9vm] SMP (two-vCPU) test requested (kthread stage, experimental)");
    }
    if guestos_phase {
        GUESTOS_SELFTEST_REQUESTED.store(true, Ordering::Release);
        log::info!("[s9vm] guest-OS bootstrap test requested (kthread stage)");
    }
    if longrun_phase {
        LONGRUN_SELFTEST_REQUESTED.store(true, Ordering::Release);
        log::info!("[s9vm] long-run (STI/CLI) test requested (kthread stage)");
    }

    if device_phase {
        log::info!("[s9vm] hardware smoke test requested");
        match run(caps) {
            Ok(report) => log::info!(
                "[s9vm] selftest PASS: variant={} exits={} io={} hlt={} emulated={} pic={:?} byte={:?}",
                report.variant,
                report.total_exits,
                report.io_exits,
                report.halt_exits,
                report.emulated_exits,
                report.pic_readback,
                report.observed_byte
            ),
            Err(error) => log::warn!("[s9vm] selftest FAIL: {:?}", error),
        }
    }

    if console_phase {
        log::info!("[s9vm] console-transport test requested");
        match run_console(caps) {
            Ok(report) => log::info!(
                "[s9vm] consoletest PASS: exits={} emulated={} io={} hlt={} marker={:?} bytes={}",
                report.total_exits,
                report.emulated_exits,
                report.io_exits,
                report.halt_exits,
                report.marker,
                report.output.len()
            ),
            Err(error) => log::warn!("[s9vm] consoletest FAIL: {:?}", error),
        }
    }

    if network_phase {
        log::info!("[s9vm] network-transport test requested");
        match run_net(caps) {
            Ok(report) => log::info!(
                "[s9vm] nettest PASS: exits={} emulated={} hlt={} marker={:?} transmitted={} payload={}",
                report.total_exits,
                report.emulated_exits,
                report.halt_exits,
                report.marker,
                report.transmitted,
                report.payload.len()
            ),
            Err(error) => log::warn!("[s9vm] nettest FAIL: {:?}", error),
        }
    }

    if block_phase {
        log::info!("[s9vm] block-transport test requested");
        match run_blk(caps) {
            Ok(report) => log::info!(
                "[s9vm] blktest PASS: exits={} emulated={} io={} hlt={} marker={:?} requests={} status={}",
                report.total_exits,
                report.emulated_exits,
                report.io_exits,
                report.halt_exits,
                report.marker,
                report.requests,
                report.status
            ),
            Err(error) => log::warn!("[s9vm] blktest FAIL: {:?}", error),
        }
    }

    if interrupt_phase {
        log::info!("[s9vm] interrupt-delivery test requested");
        match run_interrupt(caps) {
            Ok(report) => log::info!(
                "[s9vm] irqtest PASS: exits={} windows={} injected={} io={} hlt={} byte={:?}",
                report.total_exits,
                report.window_exits,
                report.injected,
                report.io_exits,
                report.halt_exits,
                report.observed_byte
            ),
            Err(error) => log::warn!("[s9vm] irqtest FAIL: {:?}", error),
        }
    }

    if loader_phase {
        log::info!("[s9vm] image-loader test requested");
        match run_loader(caps) {
            Ok(report) => log::info!(
                "[s9vm] loadertest PASS: entry={:#x} base={:#x} pages={} exits={} io={} hlt={} marker={:?}",
                report.entry,
                report.image_base,
                report.pages,
                report.total_exits,
                report.io_exits,
                report.halt_exits,
                report.marker
            ),
            Err(error) => log::warn!("[s9vm] loadertest FAIL: {:?}", error),
        }
    }

    if dos_phase {
        log::info!("[s9vm] DOS real-mode boot requested (VT-x required)");
        match dosboot::run_dos(caps) {
            Ok(report) => log::info!(
                "[s9vm] dostest PASS: boot={:#x} entry={:#x} marker={:?} exits={} \
                 io={} bios={} hlt={} sectors={} text={:?}",
                report.boot_sector_gpa,
                report.entry,
                report.marker,
                report.total_exits,
                report.io_exits,
                report.bios_calls,
                report.halt_exits,
                report.disk_sectors,
                report.text
            ),
            Err(dosboot::DosError::Unsupported) => log::warn!(
                "[s9vm] dostest SKIP: real-mode entry needs VT-x and the \
                 unrestricted-guest control"
            ),
            Err(error) => log::warn!("[s9vm] dostest FAIL: {:?}", error),
        }
    }

    if freedos_phase {
        log::info!("[s9vm] FreeDOS real-mode boot requested (VT-x required)");
        match dosboot::run_freedos(caps) {
            Ok(report) => log::info!(
                "[s9vm] freedostest PASS: boot={:#x} entry={:#x} marker={:?} exits={} \
                 io={} bios={} hlt={} sectors={} text={:?}",
                report.boot_sector_gpa,
                report.entry,
                report.marker,
                report.total_exits,
                report.io_exits,
                report.bios_calls,
                report.halt_exits,
                report.disk_sectors,
                report.text
            ),
            Err(dosboot::DosError::Unsupported) => log::warn!(
                "[s9vm] freedostest SKIP: real-mode entry needs VT-x and the \
                 unrestricted-guest control"
            ),
            Err(error) => log::warn!("[s9vm] freedostest FAIL: {:?}", error),
        }
    }

    if freedos_seabios_phase {
        log::info!("[s9vm] FreeDOS SeaBIOS boot requested (VT-x required)");
        match dosboot::run_freedos_seabios(caps) {
            Ok(report) => log::info!(
                "[s9vm] freedos-seabios PASS: reset={:#x} marker={:?} exits={} io={} \
                 bios={} hlt={} sectors={} text={:?}",
                report.entry,
                report.marker,
                report.total_exits,
                report.io_exits,
                report.bios_calls,
                report.halt_exits,
                report.disk_sectors,
                report.text
            ),
            Err(dosboot::DosError::Unsupported) => log::warn!(
                "[s9vm] freedos-seabios SKIP: real-mode entry needs VT-x and the \
                 unrestricted-guest control"
            ),
            Err(error) => log::warn!("[s9vm] freedos-seabios FAIL: {:?}", error),
        }
    }

    if freedos_hello_phase {
        log::info!("[s9vm] FreeDOS Hello/DIR boot requested (VT-x required)");
        match dosboot::run_freedos_hello(caps) {
            Ok(report) => log::info!(
                "[s9vm] freedos-hello PASS: reset={:#x} marker={:?} exits={} io={} \
                 hlt={} sectors={} text={:?}",
                report.entry,
                report.marker,
                report.total_exits,
                report.io_exits,
                report.halt_exits,
                report.disk_sectors,
                report.text
            ),
            Err(dosboot::DosError::Unsupported) => log::warn!(
                "[s9vm] freedos-hello SKIP: real-mode entry needs VT-x and the \
                 unrestricted-guest control"
            ),
            Err(error) => log::warn!("[s9vm] freedos-hello FAIL: {:?}", error),
        }
    }

    if freedos_session_phase {
        log::info!("[s9vm] FreeDOS live session requested (VT-x required)");
        match dosboot::run_freedos_session_selftest(caps) {
            Ok(()) => log::info!(
                "[s9vm] freedos-session PASS: booted to the prompt, typed `dir` and round-tripped a \
                 file over the session console"
            ),
            Err(dosboot::DosError::Unsupported) => log::warn!(
                "[s9vm] freedos-session SKIP: real-mode entry needs VT-x and the \
                 unrestricted-guest control"
            ),
            Err(error) => log::warn!("[s9vm] freedos-session FAIL: {:?}", error),
        }
    }
}
