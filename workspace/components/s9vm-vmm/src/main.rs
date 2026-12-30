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

//! s9vm-vmm: first userspace policy for the s9vm virtualization subsystem.
//!
//! The component is auto-started as the primary strate of its SYS silo (that
//! silo holds the SILO_ADMIN capability required by `SYS_VMM_CREATE`). It
//! drives a complete world lifecycle through the syscall surface, without any
//! kernel-side helper:
//!
//! 1. `SYS_VMM_CREATE` : a world named `demo` owned by silo id 0;
//! 2. `SYS_VMM_LIST` : enumerate worlds and find `demo`;
//! 3. `SYS_VMM_MAP_MEM` : two scratch guest pages (RAM, R/W) at GPA
//!    `0x0000_6000`;
//! 4. `SYS_VMM_CREATE_VCPU` : one vCPU (APIC id 0);
//! 5. `SYS_VMM_LOAD_IMAGE` : a self-contained ELF64 image built in this
//!    component (see [`build_guest_image`]) at GPA 0: identity page tables in
//!    guest memory (PML4/PDPT/PD, 2 MiB page), one RX/RW segment holding the
//!    guest code, one BSS stack page. Nothing is executed by the loader;
//! 6. `SYS_VMM_SET_REGS` / `SYS_VMM_VCPU_REGS` : 64-bit flat long mode
//!    (`CR0`, `CR3 = 0`, `CR4`, `EFER`), `RIP = 0x3000`, `RSP = 0x4800`;
//! 7. `SYS_VMM_BOOT_INFO` : the guest boot-information page (best effort);
//! 8. `SYS_VMM_INFO` / `SYS_VMM_STATS` / `SYS_VMM_VCPU_LIST` : introspection;
//! 9. `SYS_VMM_PAUSE` / `SYS_VMM_RUN` (expects `EAGAIN` while paused) /
//!    `SYS_VMM_RESUME`;
//! 10. `SYS_VMM_RUN` + `SYS_VMM_EXIT_HANDLER` / `SYS_VMM_EXIT_COMPLETE` : the
//!     policy loop answers the guest `out 0xE9` I/O exit (the kernel device
//!     model does not model port 0xE9, so it reaches the policy) and the final
//!     `hlt` exit;
//! 11. `SYS_VMM_DESTROY_VCPU` / `SYS_VMM_DESTROY` : clean teardown.
//!
//! The guest payload is:
//!
//! ```text
//! mov al, 'K'
//! out 0xE9, al      ; -> IO_PORT policy exit (port 0xE9, byte 'K')
//! hlt               ; -> HALT policy exit
//! jmp $             ; never reached
//! ```
//!
//! # Real guest kernel mode (`/initfs/s9vm-guest`)
//!
//! When the image builder stages `/initfs/s9vm-guest`, the component boots it
//! instead of the demo. The guest kernel is an `ET_EXEC` image linked at guest
//! physical `0x0010_0000`; it expects to be entered in 64-bit long mode with
//! `RDI` = guest-physical address of the boot-parameter block, identity-mapped
//! memory for the first 4 MiB, `CR3 = 0`, and the debug-port protocol `G`,
//! `M`, `A` followed by `hlt`.
//!
//! Scope note: v1 targets x86 BIOS guests (OS text/VBE console) and phase 4
//! adds graphical Linux with virtio devices, including a staged disk larger
//! than 16 MiB provisioned in chunks; Windows, UEFI and OVMF are out of scope
//! for v1.
//!
//! Boot sequence (all through the syscall surface):
//!
//! 1. read `/initfs/s9vm-guest` (≤ 16 MiB) into a static buffer; if the file is
//!    missing the built-in demo above runs instead (logged explicitly). A Linux
//!    `bzImage` (detected by `"HdrS"` at `0x202` / boot flag `0xAA55`) takes
//!    the 64-bit boot-protocol path (`SYS_VMM_LOAD_LINUX` 612) instead of the
//!    ELF loader;
//! 2. `SYS_VMM_CREATE "guest"` then `SYS_VMM_CREATE_VCPU` (APIC id 0);
//! 3. `SYS_VMM_SET_CMDLINE` with the command line
//!    `console=ttyS0 root=/dev/vda rw init=/init s9vm.guest=1 s9vm.initrd=1
//!    initrd=s9vm-initrd`;
//! 4. `SYS_VMM_LOAD_IMAGE` at `0x0010_0000` (the linked base, so no
//!    relocation: `VmmImageInfo.entry` is used as `RIP`);
//! 5. identity page tables loaded as a **raw blob** with
//!    `SYS_VMM_LOAD_MODULE` at GPA 0 : this is the documented use of
//!    `LOAD_MODULE` (verbatim bytes, not parsed as ELF):
//!
//!    ```text
//!    0x0000  PML4[0] = 0x1000 | P|RW          -> PDPT
//!    0x1000  PDPT[0] = 0x2000 | P|RW          -> PD
//!    0x2000  PD[0]   = 0x0000_0000 | P|RW|PS  -> identity 0..2 MiB
//!    0x2008  PD[1]   = 0x0020_0000 | P|RW|PS  -> identity 2..4 MiB
//!    ```
//!
//!    (`CR3 = 0` makes the guest read the PML4 from GPA 0.)
//! 6. initrd archive loaded as a **second raw module** at GPA `0x0020_0000`:
//!    `/initfs/s9vm-initrd` when the image builder staged one, otherwise a
//!    built-in `newc` cpio archive (one placeholder `init` file). Both modules
//!    are published to the guest by the boot-parameter block;
//! 7. `SYS_VMM_MAP_MEM` one page at GPA `0x8000` for the boot parameters and
//!    `SYS_VMM_ACPI` at `0x000E_0000` (needs the vCPU and mapped memory);
//! 8. The world virtio-blk device is provisioned: a staged
//!    `/initfs/s9vm-disk` is streamed in 64 KiB chunks through
//!    `SYS_VMM_DISK_BEGIN` (608) and `SYS_VMM_DISK_WRITE` (609), so disks
//!    larger than the 16 MiB single-call `SYS_VMM_LOAD_DISK` bound work (up to
//!    `VMM_DISK_MAX_CHUNKED_BYTES`); otherwise a 4 KiB built-in image is loaded
//!    through `SYS_VMM_LOAD_DISK` (593) whose first sector carries the
//!    `S9VMDISK` label contract (magic at offset 0, version, sector size,
//!    sector count, image length, `0x55AA` signature);
//! 9. `SYS_VMM_BOOT_PARAMS` at `0x8000` (published after
//!    ACPI/cmdline/modules/disk, so the RSDP, command line, module ranges and
//!    block-device content are final);
//! 10. `SYS_VMM_SET_REGS`: `RIP = entry`, `RSP = 0` (the guest sets its stack),
//!     `RDI = 0x8000`, `RFLAGS = 2`, `CR0 = 0x8001_0023`, `CR3 = 0`,
//!     `CR4 = 0x26A0`, `EFER = 0xD01`;
//! 11. `SYS_VMM_RUN` + `SYS_VMM_EXIT_HANDLER`/`SYS_VMM_EXIT_COMPLETE` loop,
//!     bounded to 64 exits plus a 30 s watchdog. PASS requires the ordered
//!     `G`, `M`, `A` bytes on debug port `0xE9` and a `HALT` exit (extra bytes
//!     emitted by newer guest kernels are ignored). Completion policy: I/O and
//!     HLT exits are completed with value 0 and RIP advance 0 (hardware already
//!     advanced RIP); any other exit class is logged and completed as a no-op,
//!     so an unexpected exit only consumes the bounded budget instead of
//!     wedging the policy;
//! 12. teardown on every path: `SYS_VMM_DESTROY_VCPU` then `SYS_VMM_DESTROY`.
//!
//! Expected serial output on a VT-x host (Linux/KVM or nested VT-x):
//!
//! ```text
//! [s9vm-vmm] found /initfs/s9vm-guest (N bytes): real guest mode
//! [s9vm-vmm] ===== s9vm userspace policy (real guest, N bytes) =====
//! [s9vm-vmm] guest 1/10: SYS_VMM_SET_CMDLINE (87 bytes)
//! [s9vm-vmm] guest 2/10: SYS_VMM_LOAD_IMAGE (N bytes at gpa=0x100000)
//! [s9vm-vmm] guest 3/10: SYS_VMM_LOAD_MODULE page tables (12288 bytes at gpa=0x0)
//! [s9vm-vmm] page tables: PML4@0x0 -> PDPT@0x1000 -> PD@0x2000, identity leaves 0..0x400000 (2 MiB pages)
//! [s9vm-vmm] guest 4/10: SYS_VMM_LOAD_MODULE initrd (M bytes, built-in)
//! [s9vm-vmm] initrd: M bytes at gpa=0x200000
//! [s9vm-vmm] guest 5/10: SYS_VMM_MAP_MEM boot params gpa=0x8000 len=0x1000
//! [s9vm-vmm] guest 6/10: SYS_VMM_ACPI gpa=0xe0000
//! [s9vm-vmm] guest 7/10: SYS_VMM_LOAD_DISK (4096 bytes, built-in)
//! [s9vm-vmm] disk: 4096 bytes (8 sectors), world device content provisioned
//! [s9vm-vmm] guest 8/10: SYS_VMM_BOOT_PARAMS gpa=0x8000
//! [s9vm-vmm] guest 9/10: SYS_VMM_SET_REGS rip=0x100000 rsp=0 rdi=0x8000
//! [s9vm-vmm] guest 10/10: SYS_VMM_RUN + policy loop
//! [s9vm-vmm] guest debug byte 0x47   (G)
//! [s9vm-vmm] guest debug byte 0x4d   (M)
//! [s9vm-vmm] guest debug byte 0x41   (A)
//! [s9vm-vmm] guest halted (HLT policy exit)
//! [s9vm-vmm] guest summary: exits=4 markers=3/3 halt=true last_exit=4 (halt)
//! [s9vm-vmm] teardown: DESTROY_VCPU=ok DESTROY=ok
//! [s9vm-vmm] RESULT: PASS (real guest: G/M/A + HLT)
//! ```
//!
//! Without VT-x (TCG) `SYS_VMM_CREATE` returns `ENOTSUP` and the component
//! reports `RESULT: SKIP`; without the SILO_ADMIN capability it reports
//! `RESULT: BLOCKED`.
//!
//! # Daemon START guest images (`/initfs/s9vm-image-<name>`)
//!
//! The `/srv/s9vm/vmm` daemon's START request carries an optional image name
//! (`[A-Za-z0-9._-]`, at most [`IMAGE_NAME_MAX`] bytes, no leading `.`, no
//! `..`). The daemon never accepts a path: it builds the fixed read-only path
//! `/initfs/s9vm-image-<name>` in a stack buffer. An empty name keeps the
//! built-in demo/spin guest. The file is read through the bounded `/initfs`
//! helper (≤ 16 MiB, short-read retry, oversized rejected).
//!
//! File images must be either an ELF64 little-endian x86-64 `ET_EXEC`/`ET_DYN`
//! image (`PT_LOAD` segments, executable entry) or a Linux `bzImage` (64-bit
//! boot protocol, detected by `"HdrS"` at `0x202` and boot flag `0xAA55`).
//! For ELF: `ET_EXEC` is loaded at its linked page-aligned minimum `PT_LOAD`
//! virtual address; `ET_DYN` is loaded at guest-physical `0x100000`. The guest
//! is entered in long mode (`CR3 = 0`, `RIP = entry`, `RSP = 0`, `RDI = 0`);
//! identity page tables covering GPA 0..4 MiB are loaded at GPA 0 unless the
//! image spans `0..0x3000` itself. For `bzImage`: `SYS_VMM_LOAD_LINUX` (612)
//! maps the boot objects, the kernel window and the optional staged initrd and
//! returns the 64-bit entry contract (`RIP = entry`, `RSP = stack_top`,
//! `RSI = boot_params_gpa`, `CR3 = cr3`, `CS = 0x10`, `DS/ES/SS = 0x18`) with
//! the Linux command line `console=ttyS0 root=/dev/vda rw s9vm.guest=1`.
//!
//! Failures leave no mappings and release the vCPU, returning the slot to
//! `CREATED` so the same world id can be started again. Missing files return
//! `STATUS_NOT_FOUND`; malformed, oversized, overlapping or loader-rejected
//! images return `STATUS_INVALID_IMAGE`; allocation/quota failures return
//! `STATUS_LIMIT`; other failures return `STATUS_INTERNAL`.
//!
//! # Expected serial output
//!
//! ```text
//! [s9vm-vmm] ===== s9vm userspace policy (demo) =====
//! [s9vm-vmm] step 1/11: SYS_VMM_CREATE 'demo'
//! [s9vm-vmm] world handle=1
//! ...
//! [s9vm-vmm] policy exit kind=3 (io_port) port=0xe9 size=1 value=0x4b
//! [s9vm-vmm] policy: completing the 0xE9 I/O exit
//! [s9vm-vmm] policy exit kind=4 (halt)
//! [s9vm-vmm] policy: guest halted, completing the exit
//! ...
//! [s9vm-vmm] RESULT: PASS (full userspace policy cycle)
//! ```
//!
//! When the engine is inactive (QEMU TCG, no VT-x) the same boot logs
//! `RESULT: SKIP` after the enumeration fallback. When the boot silo does not
//! hold the SILO_ADMIN capability, `SYS_VMM_CREATE` fails with `EPERM` and the
//! component logs `RESULT: BLOCKED` (see the exit-code table below).
//!
//! # Exit codes
//!
//! | Code | Meaning                                                        |
//! |------|----------------------------------------------------------------|
//! | 0    | PASS: the full world/vCPU policy cycle completed               |
//! | 1    | FAIL: a required syscall failed (list/stats/run/teardown)      |
//! | 2    | SKIP: VT-x is not detected (TCG/no nested virt), no world kept |
//! | 3    | BLOCKED: SYS_VMM_CREATE denied (no SILO_ADMIN capability)      |
//!
//! A failed step is logged with its `errno` name; the component never panics.
//!
//! # Display broker (v1 scope)
//!
//! The daemon brokers the kernel display syscalls 605-607 (`DISPLAY_INFO`,
//! `DISPLAY_READ`, `DISPLAY_INPUT`) and the shared pixel region
//! (`DISPLAY_OPEN`, `DISPLAY_SYNC`, `DISPLAY_CLOSE`). v1 targets the x86
//! 16/32-bit BIOS display path (text console then VBE pixels); Windows, UEFI
//! and OVMF guests are out of scope. Text output is served through
//! `DisplayInfo`/`DisplayRead` without a shared region; pixel modes use the
//! shared region opened by `DisplayOpen` (one region of at most
//! [`s9vm_control::DISPLAY_REGION_MAX_LEN`] bytes per session, at most
//! [`MAX_DISPLAY_SESSIONS`] sessions). The phase-0 engine (boot/HLT/VGA) lives
//! on another branch.

#![no_std]
#![no_main]

mod display;

use core::{
    fmt::{self, Write as _},
    panic::PanicInfo,
};
use s9vm_control::{
    valid_image_name, write_region_header, DecodeError, DisplayRect, DisplayRegionHeader, Header,
    Request, Response, VmEntry, VmList, DISPLAY_EVENT_LEN, DISPLAY_FLAG_ABSOLUTE,
    DISPLAY_FLAG_CURSOR, DISPLAY_FLAG_FULL, DISPLAY_MAX_HEIGHT, DISPLAY_MAX_RECTS,
    DISPLAY_MAX_WIDTH, DISPLAY_MODE_OFF, DISPLAY_MODE_PIXELS, DISPLAY_MODE_TEXT,
    DISPLAY_REGION_HEADER, DISPLAY_REGION_MAX_LEN, HEADER_LEN, IMAGE_NAME_MAX, MAX_CONSOLE_READ,
    MAX_CONSOLE_WRITE, MAX_DISPLAY_EVENTS, MAX_DISPLAY_READ, MAX_LIST_ENTRIES, MAX_PAYLOAD,
    STATUS_ALREADY_EXISTS, STATUS_BAD_STATE, STATUS_INTERNAL, STATUS_INVALID_IMAGE,
    STATUS_INVALID_NAME, STATUS_LIMIT, STATUS_NOT_FOUND, VMM_NAME_MAX,
};
use spin::Mutex;
use strat9_abi::vmm::{
    exit_kind, regs_flags, VmmExitEvent, VmmImageInfo, VmmInfo, VmmLinuxInfo, VmmLinuxRequest,
    VmmRegs, VmmVcpuInfo, VmmWorldEntry, VmmWorldStats, VMM_ABI_VERSION,
    VMM_DISK_MAX_CHUNKED_BYTES, VMM_DISK_SECTOR_SIZE, VMM_LINUX_ABI_VERSION, VMM_LINUX_IMAGE_MAX,
    VMM_LINUX_INITRD_MAX,
};
use strat9_elf_core::{build::ImageWriter, Header as ElfHeader, ET_EXEC, PF_R, PF_W, PF_X};
use strat9_syscall::{
    call,
    data::{FileStat, IpcMessage, TimeSpec},
    error::Error,
    flag, number, CLOCK_MONOTONIC,
};

/// Clean PASS: the full policy cycle ran.
const EXIT_PASS: usize = 0;
/// A required syscall failed.
const EXIT_FAIL: usize = 1;
/// The platform has no VT-x (TCG): the engine cannot create a world.
const EXIT_SKIP: usize = 2;
/// SYS_VMM_CREATE was denied: the silo does not hold the SILO_ADMIN capability.
const EXIT_BLOCKED: usize = 3;

/// World name required by the demo.
const WORLD_NAME: &[u8] = b"demo";

// ---------------------------------------------------------------------------
// Real guest kernel mode (`/initfs/s9vm-guest`)
// ---------------------------------------------------------------------------

/// Guest kernel image written to the initfs by the image builder.
const PATH_GUEST_IMAGE: &str = "/initfs/s9vm-guest";
/// Optional initrd archive staged by the image builder (`newc` cpio format).
const PATH_INITRD: &str = "/initfs/s9vm-initrd";
/// Optional boot disk image staged by the image builder (`S9VMDISK` label).
const PATH_DISK_IMAGE: &str = "/initfs/s9vm-disk";
/// Fixed prefix of daemon-selected guest images under `/initfs`.
const IMAGE_PATH_PREFIX: &[u8] = b"/initfs/s9vm-image-";
/// Longest fixed image path (prefix plus [`IMAGE_NAME_MAX`] bytes).
const IMAGE_PATH_MAX: usize = IMAGE_PATH_PREFIX.len() + IMAGE_NAME_MAX;
/// Load base for `ET_DYN` guest images.
const DYN_IMAGE_GPA: u64 = 0x10_0000;
/// Base page size used to align ELF load spans.
const ELF_PAGE_SIZE: u64 = 0x1000;
/// Hard cap on the guest image size (16 MiB): the ELF guest and a Linux
/// `bzImage` share the same bounded buffer, matching the `UserSlice` bound.
const GUEST_IMAGE_MAX: usize = 16 * 1024 * 1024;
const _: () = assert!(GUEST_IMAGE_MAX == VMM_LINUX_IMAGE_MAX);
/// Command line passed to a Linux `bzImage` guest (no panic parameter;
/// serial console and the virtio disk root of phase 4).
const LINUX_CMDLINE: &[u8] = b"console=ttyS0 root=/dev/vda rw s9vm.guest=1";
/// Boot protocol magic `"HdrS"` at offset `0x202`.
const BZIMAGE_HEADER_OFFSET: usize = 0x202;
/// Boot flag `0xAA55` at offset `0x1FE`.
const BZIMAGE_BOOT_FLAG_OFFSET: usize = 0x1FE;
/// Hard cap on the initrd archive size (16 MiB), matching the ABI.
const INITRD_MAX_BYTES: usize = 16 * 1024 * 1024;
const _: () = assert!(INITRD_MAX_BYTES == VMM_LINUX_INITRD_MAX);
/// Guest-physical address the initrd module is loaded at (inside the identity
/// window, above the kernel image: `0x100000..0x103000`).
const INITRD_GPA: u64 = 0x0020_0000;
/// Size of the generated boot disk image: one sector for the label plus seven
/// zero sectors, a valid sector-multiple content for the virtio-blk device.
const DISK_IMAGE_LEN: usize = 4096;
/// Streaming buffer size for `load_initfs_disk_chunked`.
const DISK_CHUNK_LEN: usize = 64 * 1024;
/// World name used by the real-guest mode.
const GUEST_WORLD_NAME: &[u8] = b"guest";
/// The guest kernel is an ET_EXEC image linked at 0x0010_0000; loading it at
/// that guest-physical base keeps every linked address unchanged.
const GUEST_IMAGE_GPA: u64 = 0x10_0000;
/// Command line published to the guest (at most 256 bytes).
const GUEST_CMDLINE: &[u8] =
    b"console=ttyS0 root=/dev/vda rw init=/init s9vm.guest=1 s9vm.initrd=1 initrd=s9vm-initrd";
/// Raw identity page-table blob: PML4@0x0000, PDPT@0x1000, PD@0x2000.
const PAGE_TABLE_BLOB_GPA: u64 = 0x0;
const PAGE_TABLE_BLOB_LEN: usize = 0x3000;
/// Identity-mapped window covered by the blob (0..4 MiB, 2 MiB leaves).
const IDENTITY_WINDOW: u64 = 0x40_0000;
/// Guest boot-parameter block (one page) and the ACPI window.
const BOOT_PARAMS_GPA: u64 = 0x8000;
const BOOT_PARAMS_LEN: u64 = 0x1000;
const ACPI_WINDOW_GPA: u64 = 0x000E_0000;
/// Policy loop bounds for the real guest.
const MAX_GUEST_EXITS: u32 = 64;
const MAX_EMPTY_POLLS: u32 = 32;
// Keep the boot guest attempt short: when the guest stalls (e.g. VMware
// nested VT-x) the daemon must still bind /srv/s9vm/vmm and hand the CPU back
// to the desktop within the service-readiness budget.
const GUEST_WATCHDOG_MS: u64 = 3_000;
/// Debug-port protocol bytes the guest kernel must emit before halting.
const GUEST_MARKERS: [u8; 3] = [b'G', b'M', b'A'];
/// Bound on `EAGAIN` retries while reading a scheme file.
const MAX_READ_RETRIES: u32 = 4096;
/// Scratch guest RAM mapped through `SYS_VMM_MAP_MEM` (2 pages).
const SCRATCH_GPA: u64 = 0x6000;
const SCRATCH_LEN: u64 = 0x2000;
/// Guest image load base (guest-physical).
const IMAGE_GPA: u64 = 0x0;
/// Guest entry point inside the image.
const GUEST_ENTRY: u64 = 0x3000;
/// Guest stack top (inside the BSS stack page of the image).
const GUEST_STACK_TOP: u64 = 0x4800;
/// Size of the generated guest image (ELF header, tables, code page).
const IMAGE_LEN: usize = 0x5000;
/// Page-table page addresses inside the image (identity mapped 0..2 MiB).
const GPA_PML4: u64 = 0x0;
const GPA_PDPT: u64 = 0x1000;
const GPA_PD: u64 = 0x2000;
/// Maximum number of policy exits handled before giving up.
const MAX_POLICY_EXITS: usize = 8;
/// I/O port used by the guest to reach the policy.
const POLICY_PORT: u32 = 0xE9;

// Canonical 64-bit flat long-mode values, same shape as the kernel selftest
// (`GuestState::long_mode_64`): PE|MP|NE|PG|WP, PAE|PGE|OSFXSR|OSXMMEXCPT|VMXE,
// SCE|LME|LMA|NXE.
const CR0_LONG_MODE: u64 = 0x8001_0023;
const CR4_LONG_MODE: u64 = 0x26A0;
const EFER_LONG_MODE: u64 = 0xD01;
const RFLAGS_RESERVED: u64 = 0x2;
/// `SYS_VMM_MAP_MEM` permission bits: read + write.
const PERM_READ_WRITE: u64 = 0b011;
/// Memory type write-back.
const MEMTYPE_WRITEBACK: u64 = 0;
/// Fixed VBE linear framebuffer window reserved before START
/// (`workspace/kernel/src/s9vm/vbe.rs`; scope v1: x86 BIOS guests only).
const DISPLAY_LFB_GPA: u64 = 0xE000_0000;
const DISPLAY_LFB_LEN: u64 = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Logging (no allocation)
// ---------------------------------------------------------------------------

/// Fixed-size line buffer flushed to the kernel log.
struct LogBuf {
    buf: [u8; 224],
    len: usize,
}

impl LogBuf {
    /// Creates an empty buffer.
    const fn new() -> Self {
        Self {
            buf: [0u8; 224],
            len: 0,
        }
    }
}

impl fmt::Write for LogBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Formats one line and sends it to the kernel log (`SYS_DEBUG_LOG`).
fn log_fmt(args: fmt::Arguments<'_>) {
    let mut line = LogBuf::new();
    let _ = line.write_fmt(args);
    let _ = call::debug_log(&line.buf[..line.len]);
}

/// Logs one line, prefixed with the component name.
macro_rules! log {
    ($($arg:tt)*) => {
        log_fmt(format_args!($($arg)*))
    };
}

// ---------------------------------------------------------------------------
// SYS_VMM_* syscall wrappers
// ---------------------------------------------------------------------------

/// `SYS_VMM_CREATE`: create a world, returns a VMM capability handle.
fn vmm_create(name: &[u8], silo_id: u64) -> Result<u64, Error> {
    // SAFETY: the buffer and its length are a valid userspace read range; the
    // kernel copies the name before returning.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_CREATE,
            name.as_ptr() as usize,
            name.len(),
            silo_id as usize,
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_DESTROY`: destroy a world and its vCPUs.
fn vmm_destroy(world: u64) -> Result<(), Error> {
    // SAFETY: plain integer argument.
    unsafe { strat9_syscall::syscall1(number::SYS_VMM_DESTROY, world as usize) }.map(|_| ())
}

/// `SYS_VMM_MAP_MEM`: map guest RAM into a world.
fn vmm_map_mem(world: u64, gpa: u64, len: u64, perms: u64, memtype: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe {
        strat9_syscall::syscall5(
            number::SYS_VMM_MAP_MEM,
            world as usize,
            gpa as usize,
            len as usize,
            perms as usize,
            memtype as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_CREATE_VCPU`: create one vCPU, returns a vCPU capability handle.
fn vmm_create_vcpu(world: u64, apic_id: u64) -> Result<u64, Error> {
    // SAFETY: plain integer arguments.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_CREATE_VCPU,
            world as usize,
            apic_id as usize,
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_DESTROY_VCPU`: destroy one vCPU.
fn vmm_destroy_vcpu(vcpu: u64) -> Result<(), Error> {
    // SAFETY: plain integer argument.
    unsafe { strat9_syscall::syscall1(number::SYS_VMM_DESTROY_VCPU, vcpu as usize) }.map(|_| ())
}

/// `SYS_VMM_LOAD_LINUX` (612): load a Linux `bzImage` (64-bit boot protocol).
fn vmm_load_linux(
    world: u64,
    image: &[u8],
    cmdline: &[u8],
    initrd: &[u8],
    info: &mut VmmLinuxInfo,
) -> Result<(), Error> {
    let request = VmmLinuxRequest {
        abi_version: VMM_LINUX_ABI_VERSION,
        reserved: 0,
        image_ptr: image.as_ptr() as u64,
        image_len: image.len() as u64,
        cmdline_ptr: cmdline.as_ptr() as u64,
        cmdline_len: cmdline.len() as u64,
        initrd_ptr: if initrd.is_empty() {
            0
        } else {
            initrd.as_ptr() as u64
        },
        initrd_len: initrd.len() as u64,
    };
    // SAFETY: `image`, `cmdline` and `initrd` are live userspace buffers and
    // `request` / `info` are live userspace structs for the duration of the call.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_LOAD_LINUX,
            world as usize,
            &request as *const VmmLinuxRequest as usize,
            info as *mut VmmLinuxInfo as usize,
        )
    }
    .map(|_| ())
}

/// Detects a Linux x86 boot-protocol image by its setup header.
fn is_bzimage(bytes: &[u8]) -> bool {
    bytes.len() > BZIMAGE_HEADER_OFFSET + 4
        && &bytes[BZIMAGE_HEADER_OFFSET..BZIMAGE_HEADER_OFFSET + 4] == b"HdrS"
        && bytes[BZIMAGE_BOOT_FLAG_OFFSET] == 0x55
        && bytes[BZIMAGE_BOOT_FLAG_OFFSET + 1] == 0xAA
}

/// `SYS_VMM_LOAD_IMAGE`: load an ELF64 image at a guest-physical base.
fn vmm_load_image(
    world: u64,
    gpa: u64,
    image: &[u8],
    info: &mut VmmImageInfo,
) -> Result<(), Error> {
    // SAFETY: both pointers reference live userspace buffers for the duration
    // of the call; the kernel copies the image and writes the result struct.
    unsafe {
        strat9_syscall::syscall5(
            number::SYS_VMM_LOAD_IMAGE,
            world as usize,
            gpa as usize,
            image.as_ptr() as usize,
            image.len(),
            info as *mut VmmImageInfo as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_LOAD_MODULE`: copy a raw blob into guest memory at `gpa`.
///
/// This is the intended way to seed data the loader must not parse as ELF: the
/// identity page-table blob is written this way (the kernel maps the range
/// read/write and records it as a module, published by `SYS_VMM_BOOT_PARAMS`).
fn vmm_load_module(world: u64, gpa: u64, bytes: &[u8]) -> Result<(), Error> {
    // SAFETY: `bytes` is a live userspace buffer; the kernel copies it before
    // returning.
    unsafe {
        strat9_syscall::syscall4(
            number::SYS_VMM_LOAD_MODULE,
            world as usize,
            gpa as usize,
            bytes.as_ptr() as usize,
            bytes.len(),
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_LOAD_DISK`: replace the world block-device image.
fn vmm_load_disk(world: u64, image: &[u8]) -> Result<(), Error> {
    // SAFETY: `image` is a live userspace buffer; the kernel copies it before
    // returning.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_LOAD_DISK,
            world as usize,
            image.as_ptr() as usize,
            image.len(),
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_DISK_BEGIN` (608): size and reset a world disk for chunked writes.
fn vmm_disk_begin(world: u64, total_bytes: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_DISK_BEGIN,
            world as usize,
            total_bytes as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_DISK_WRITE` (609): write one bounded chunk at a byte offset.
fn vmm_disk_write(world: u64, offset: u64, bytes: &[u8]) -> Result<(), Error> {
    // SAFETY: `bytes` is a live userspace buffer; the kernel copies it before
    // returning.
    unsafe {
        strat9_syscall::syscall4(
            number::SYS_VMM_DISK_WRITE,
            world as usize,
            offset as usize,
            bytes.as_ptr() as usize,
            bytes.len(),
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_SET_CMDLINE`: store the guest kernel command line.
fn vmm_set_cmdline(world: u64, bytes: &[u8]) -> Result<u64, Error> {
    // SAFETY: `bytes` is a live userspace buffer read by the kernel.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_SET_CMDLINE,
            world as usize,
            bytes.as_ptr() as usize,
            bytes.len(),
        )
    }
    .map(|stored| stored as u64)
}

/// `SYS_VMM_ACPI`: write the guest firmware description tables.
fn vmm_acpi(world: u64, gpa: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe { strat9_syscall::syscall2(number::SYS_VMM_ACPI, world as usize, gpa as usize) }
        .map(|_| ())
}

/// `SYS_VMM_BOOT_PARAMS`: write the guest boot-parameter block.
fn vmm_boot_params(world: u64, gpa: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe { strat9_syscall::syscall2(number::SYS_VMM_BOOT_PARAMS, world as usize, gpa as usize) }
        .map(|_| ())
}

/// `SYS_VMM_SET_REGS`: write the vCPU register block.
fn vmm_set_regs(vcpu: u64, regs: &VmmRegs) -> Result<(), Error> {
    // SAFETY: `regs` is a live userspace buffer read by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_SET_REGS,
            vcpu as usize,
            regs as *const VmmRegs as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_VCPU_REGS`: read the current register block of a vCPU.
fn vmm_vcpu_regs(vcpu: u64, regs: &mut VmmRegs) -> Result<(), Error> {
    // SAFETY: `regs` is a live userspace buffer written by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_VCPU_REGS,
            vcpu as usize,
            regs as *mut VmmRegs as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_BOOT_INFO`: write the guest boot-information page.
fn vmm_boot_info(world: u64, gpa: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe { strat9_syscall::syscall2(number::SYS_VMM_BOOT_INFO, world as usize, gpa as usize) }
        .map(|_| ())
}

/// `SYS_VMM_INFO`: read a world snapshot.
fn vmm_info(world: u64, info: &mut VmmInfo) -> Result<(), Error> {
    // SAFETY: `info` is a live userspace buffer written by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_INFO,
            world as usize,
            info as *mut VmmInfo as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_STATS`: read the cumulative counters of a world.
fn vmm_stats(world: u64, stats: &mut VmmWorldStats) -> Result<(), Error> {
    // SAFETY: `stats` is a live userspace buffer written by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_STATS,
            world as usize,
            stats as *mut VmmWorldStats as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_LIST`: enumerate worlds, returns the total count.
fn vmm_list(world: u64, entries: &mut [VmmWorldEntry]) -> Result<u64, Error> {
    // SAFETY: `entries` is a live userspace buffer, capacity matches its length.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_LIST,
            world as usize,
            entries.as_mut_ptr() as usize,
            entries.len(),
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_VCPU_LIST`: enumerate vCPUs, returns the total count.
fn vmm_vcpu_list(world: u64, entries: &mut [VmmVcpuInfo]) -> Result<u64, Error> {
    // SAFETY: `entries` is a live userspace buffer, capacity matches its length.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_VCPU_LIST,
            world as usize,
            entries.as_mut_ptr() as usize,
            entries.len(),
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_PAUSE`: pause a world (`RUN` then reports `EAGAIN`).
fn vmm_pause(world: u64) -> Result<(), Error> {
    // SAFETY: plain integer argument.
    unsafe { strat9_syscall::syscall1(number::SYS_VMM_PAUSE, world as usize) }.map(|_| ())
}

/// `SYS_VMM_RESUME`: resume a paused world.
fn vmm_resume(world: u64) -> Result<(), Error> {
    // SAFETY: plain integer argument.
    unsafe { strat9_syscall::syscall1(number::SYS_VMM_RESUME, world as usize) }.map(|_| ())
}

/// `SYS_VMM_RUN`: block until the vCPU queues one policy exit.
fn vmm_run(vcpu: u64) -> Result<(), Error> {
    // SAFETY: plain integer argument.
    unsafe { strat9_syscall::syscall1(number::SYS_VMM_RUN, vcpu as usize) }.map(|_| ())
}

/// `SYS_VMM_EXIT_HANDLER`: pop one exit event (returns 1 when written, 0 when
/// the queue is empty).
fn vmm_exit_handler(world: u64, event: &mut VmmExitEvent) -> Result<u64, Error> {
    // SAFETY: `event` is a live userspace buffer written by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            number::SYS_VMM_EXIT_HANDLER,
            world as usize,
            event as *mut VmmExitEvent as usize,
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_EXIT_COMPLETE`: complete a policy exit (RAX value, RIP advance).
fn vmm_exit_complete(vcpu: u64, value: u64, advance: u64) -> Result<(), Error> {
    // SAFETY: plain integer arguments.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_EXIT_COMPLETE,
            vcpu as usize,
            value as usize,
            advance as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_CONSOLE_INPUT`: queue bytes for the guest console (non-blocking,
/// may accept fewer bytes than offered).
fn vmm_console_input(world: u64, bytes: &[u8]) -> Result<u64, Error> {
    // SAFETY: `bytes` is a live userspace buffer; the kernel copies it before
    // returning.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_CONSOLE_INPUT,
            world as usize,
            bytes.as_ptr() as usize,
            bytes.len(),
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_CONSOLE_OUTPUT`: drain guest console output into `buf`
/// (non-blocking; returns the number of bytes written, possibly zero).
fn vmm_console_output(world: u64, buf: &mut [u8]) -> Result<u64, Error> {
    // SAFETY: `buf` is a live userspace buffer; the kernel writes at most
    // `buf.len()` bytes into it.
    unsafe {
        strat9_syscall::syscall3(
            number::SYS_VMM_CONSOLE_OUTPUT,
            world as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        )
    }
    .map(|value| value as u64)
}

// ---------------------------------------------------------------------------
// Guest image (ELF64 with identity page tables)
// ---------------------------------------------------------------------------

/// Storage for the generated demo guest image (kept out of the task stack).
static mut GUEST_IMAGE: [u8; IMAGE_LEN] = [0u8; IMAGE_LEN];
/// Storage for the edited guest kernel image read from `/initfs/s9vm-guest`.
static mut GUEST_ELF: [u8; GUEST_IMAGE_MAX] = [0u8; GUEST_IMAGE_MAX];
/// Raw identity page-table blob loaded at GPA 0 through `SYS_VMM_LOAD_MODULE`.
static mut PAGE_TABLE_BLOB: [u8; PAGE_TABLE_BLOB_LEN] = [0u8; PAGE_TABLE_BLOB_LEN];
/// Storage for the initrd archive loaded through `SYS_VMM_LOAD_MODULE`.
static mut INITRD: [u8; INITRD_MAX_BYTES] = [0u8; INITRD_MAX_BYTES];
/// Storage for the boot disk image loaded through `SYS_VMM_LOAD_DISK`.
static mut DISK_IMAGE: [u8; DISK_IMAGE_LEN] = [0u8; DISK_IMAGE_LEN];
/// Streaming buffer for the chunked initfs disk loader.
static mut DISK_CHUNK: [u8; DISK_CHUNK_LEN] = [0u8; DISK_CHUNK_LEN];

/// Returns the writable guest-image buffer.
fn guest_image_buffer() -> &'static mut [u8] {
    // SAFETY: the component is single-threaded and the buffer is used before
    // any concurrent access; `addr_of_mut!` avoids creating a `static mut`
    // reference.
    unsafe {
        core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(GUEST_IMAGE) as *mut u8, IMAGE_LEN)
    }
}

/// Returns the writable buffer that receives `/initfs/s9vm-guest`.
fn guest_elf_buffer() -> &'static mut [u8] {
    // SAFETY: same single-threaded contract as `guest_image_buffer`.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(GUEST_ELF) as *mut u8,
            GUEST_IMAGE_MAX,
        )
    }
}

/// Returns the writable identity page-table blob.
fn page_table_blob_buffer() -> &'static mut [u8] {
    // SAFETY: same single-threaded contract as `guest_image_buffer`.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(PAGE_TABLE_BLOB) as *mut u8,
            PAGE_TABLE_BLOB_LEN,
        )
    }
}

/// Returns the writable initrd buffer.
fn initrd_buffer() -> &'static mut [u8] {
    // SAFETY: same single-threaded contract as `guest_image_buffer`.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(INITRD) as *mut u8,
            INITRD_MAX_BYTES,
        )
    }
}

/// Returns the writable boot disk image buffer.
fn disk_image_buffer() -> &'static mut [u8] {
    // SAFETY: same single-threaded contract as `guest_image_buffer`.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(DISK_IMAGE) as *mut u8,
            DISK_IMAGE_LEN,
        )
    }
}

/// Returns the writable streaming buffer for the chunked disk loader.
fn disk_chunk_buffer() -> &'static mut [u8] {
    // SAFETY: same single-threaded contract as `guest_image_buffer`.
    unsafe {
        core::slice::from_raw_parts_mut(
            core::ptr::addr_of_mut!(DISK_CHUNK) as *mut u8,
            DISK_CHUNK_LEN,
        )
    }
}

/// Builds the raw identity page-table blob for the guest kernel.
///
/// Layout (guest-physical, loaded verbatim at [`PAGE_TABLE_BLOB_GPA`] by
/// `SYS_VMM_LOAD_MODULE`):
///
/// ```text
/// 0x0000  PML4[0] = 0x1000 | P|RW          -> PDPT
/// 0x1000  PDPT[0] = 0x2000 | P|RW          -> PD
/// 0x2000  PD[0]   = 0x0000_0000 | P|RW|PS  -> identity 0..2 MiB
/// 0x2008  PD[1]   = 0x0020_0000 | P|RW|PS  -> identity 2..4 MiB
/// ```
///
/// The guest kernel is entered with `CR3 = 0`, so its first PML4 entry is read
/// from GPA 0. The guest image itself lives at GPA 0x0010_0000 (inside the
/// second 2 MiB leaf), while the blob, boot parameters (0x8000) and ACPI
/// (0xE0000) all fall inside the first leaf.
fn build_page_table_blob() -> &'static [u8] {
    let blob = page_table_blob_buffer();
    for byte in blob.iter_mut() {
        *byte = 0;
    }
    put_u64(blob, 0x0000, GPA_PDPT | 0b11);
    put_u64(blob, 0x1000, GPA_PD | 0b11);
    put_u64(blob, 0x2000, 0x0 | 0b1000_0011);
    put_u64(blob, 0x2008, 0x20_0000 | 0b1000_0011);
    &page_table_blob_buffer()[..PAGE_TABLE_BLOB_LEN]
}

/// Writes a little-endian `u64` at `offset`.
fn put_u64(buffer: &mut [u8], offset: usize, value: u64) {
    buffer[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

/// Builds the complete guest ELF image in the static buffer.
///
/// Layout (guest-physical addresses, loaded at [`IMAGE_GPA`]):
///
/// ```text
/// 0x0000  PML4   entry[0] = 0x1000 | P|RW
/// 0x1000  PDPT   entry[0] = 0x2000 | P|RW
/// 0x2000  PD     entry[0] = 0x0000 | P|RW|PS   (identity 0..2 MiB)
/// 0x3000  code   mov al,'K'; out 0xE9,al; hlt; jmp $
/// 0x4000  stack  BSS page (zeroed by the loader)
/// ```
///
/// File offsets mirror the virtual addresses with a one-page shift for the
/// page-table segment (ELF requires `p_vaddr % page == p_offset % page`).
fn build_guest_image() -> &'static [u8] {
    let image = guest_image_buffer();
    for byte in image.iter_mut() {
        *byte = 0;
    }

    // ELF64 file header and program header table (shared writer).
    {
        let mut builder = ImageWriter::new(&mut image[..], ET_EXEC, GUEST_ENTRY)
            .expect("demo guest image: header fits");
        // Segment 1: page tables (file 0x1000 -> GPA 0x0000, 3 pages, RW).
        builder
            .add_load(PF_R | PF_W, 0x1000, 0x0000, 0x3000, 0x3000, 0x1000)
            .expect("demo guest image: page-table segment fits");
        // Segment 2: code page + BSS stack page (file 0x4000 -> GPA 0x3000,
        // 1 page file-backed, 2 pages of memory, RWX).
        builder
            .add_load(PF_R | PF_W | PF_X, 0x4000, 0x3000, 0x1000, 0x2000, 0x1000)
            .expect("demo guest image: code segment fits");
        let _ = builder.finish();
    }

    // Identity page tables: PML4[0] -> PDPT, PDPT[0] -> PD, PD[0] -> 2 MiB page.
    let table = 0x1000usize;
    put_u64(image, table + 0x000, GPA_PDPT | 0b11);
    put_u64(image, table + 0x1000, GPA_PD | 0b11);
    put_u64(image, table + 0x2000, 0x0000 | 0b1000_0011);

    // Guest code at GPA 0x3000 (file offset 0x4000).
    let code = 0x4000usize;
    image[code] = 0xB0; // mov al, imm8
    image[code + 1] = b'K';
    image[code + 2] = 0xE6; // out imm8, al
    image[code + 3] = 0xE9;
    image[code + 4] = 0xF4; // hlt
    image[code + 5] = 0xEB; // jmp $
    image[code + 6] = 0xFE;

    &guest_image_buffer()[..IMAGE_LEN]
}

/// The demo image with `jmp $` as first instruction: it never exits on its own.
fn build_spin_image() -> &'static [u8] {
    let _ = build_guest_image();
    let image = guest_image_buffer();
    image[0x4000..0x4002].copy_from_slice(&[0xEB, 0xFE]);
    &guest_image_buffer()[..IMAGE_LEN]
}

/// Builds the canonical initial register block of the guest.
fn guest_registers() -> VmmRegs {
    VmmRegs {
        abi_version: VMM_ABI_VERSION,
        flags: 0,
        rax: 0,
        rbx: 0,
        rcx: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rbp: 0,
        rsp: GUEST_STACK_TOP,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rip: GUEST_ENTRY,
        rflags: RFLAGS_RESERVED,
        cr0: CR0_LONG_MODE,
        cr3: GPA_PML4,
        cr4: CR4_LONG_MODE,
        efer: EFER_LONG_MODE,
    }
}

// ---------------------------------------------------------------------------
// Boot assets: initrd archive and boot disk image
// ---------------------------------------------------------------------------

/// Length of a `newc` cpio header: six magic bytes and thirteen 8-digit
/// hexadecimal fields.
const CPIO_HEADER_LEN: usize = 110;

/// Writes `value` as eight uppercase hexadecimal ASCII digits.
fn write_hex8(out: &mut [u8], value: u32) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for (index, byte) in out.iter_mut().enumerate().take(8) {
        *byte = HEX[((value >> (4 * (7 - index))) & 0xF) as usize];
    }
}

/// Appends `bytes` at `offset`, NUL-terminated when `with_nul`, padded to a
/// four-byte boundary. Returns the number of bytes written.
fn append_padded(out: &mut [u8], offset: usize, bytes: &[u8], with_nul: bool) -> Option<usize> {
    let payload = bytes.len() + usize::from(with_nul);
    let padded = payload.checked_add((4 - payload % 4) % 4)?;
    let slice = out.get_mut(offset..offset.checked_add(padded)?)?;
    slice[..bytes.len()].copy_from_slice(bytes);
    Some(padded)
}

/// Writes one `newc` cpio entry (header, name, data) at the start of `out`.
///
/// Returns the number of bytes written, or `None` if `out` is too small.
fn cpio_entry(out: &mut [u8], name: &[u8], data: &[u8], inode: u32) -> Option<usize> {
    if out.len() < CPIO_HEADER_LEN {
        return None;
    }
    out[..6].copy_from_slice(b"070701");
    write_hex8(&mut out[6..14], inode);
    write_hex8(&mut out[14..22], 0o100644); // mode: regular file, 0644
    write_hex8(&mut out[22..30], 0); // uid
    write_hex8(&mut out[30..38], 0); // gid
    write_hex8(&mut out[38..46], 1); // nlink
    write_hex8(&mut out[46..54], 0); // mtime
    write_hex8(&mut out[54..62], data.len() as u32);
    write_hex8(&mut out[62..70], 0); // devmajor
    write_hex8(&mut out[70..78], 0); // devminor
    write_hex8(&mut out[78..86], 0); // rdevmajor
    write_hex8(&mut out[86..94], 0); // rdevminor
    write_hex8(&mut out[94..102], (name.len() + 1) as u32);
    write_hex8(&mut out[102..110], 0); // check

    let mut cursor = CPIO_HEADER_LEN;
    cursor = cursor.checked_add(append_padded(out, cursor, name, true)?)?;
    cursor = cursor.checked_add(append_padded(out, cursor, data, false)?)?;
    Some(cursor)
}

/// Builds the minimal initrd archive (`newc` cpio containing `init`).
///
/// A real archive format is used so the guest kernel can mount or extract it
/// with a normal cpio reader; the payload is a placeholder script until the
/// guest has an actual userland. Returns an empty slice if the static buffer
/// cannot hold the archive (impossible with the current sizes, handled without
/// panicking).
fn build_initrd_archive() -> &'static [u8] {
    let buffer = initrd_buffer();
    for byte in buffer.iter_mut() {
        *byte = 0;
    }
    let init_script: &[u8] = b"#!/bin/sh\nexit 0\n";
    let entries: [(&[u8], &[u8], u32); 2] = [(b"init", init_script, 1), (b"TRAILER!!!", &[], 0)];
    let mut cursor = 0usize;
    for (name, data, inode) in entries {
        let Some(written) = cpio_entry(&mut buffer[cursor..], name, data, inode) else {
            return &initrd_buffer()[..0];
        };
        cursor += written;
    }
    &initrd_buffer()[..cursor]
}

/// Builds the boot disk image: one labeled sector followed by zero sectors.
///
/// The label documents the on-disk contract the guest block driver can rely on
/// before it has a filesystem parser: magic, version, sector size, sector count
/// and image length, with the classic `0x55AA` signature in the boot sector.
fn build_disk_image() -> &'static [u8] {
    let image = disk_image_buffer();
    for byte in image.iter_mut() {
        *byte = 0;
    }
    image[0..8].copy_from_slice(b"S9VMDISK");
    put_u32(image, 8, 1); // label version
    put_u32(image, 12, VMM_DISK_SECTOR_SIZE as u32);
    put_u64(
        image,
        16,
        (DISK_IMAGE_LEN / VMM_DISK_SECTOR_SIZE as usize) as u64,
    );
    put_u64(image, 24, DISK_IMAGE_LEN as u64);
    let note: &[u8] = b"s9vm boot disk: label sector only (no filesystem yet)";
    image[64..64 + note.len()].copy_from_slice(note);
    image[510] = 0x55;
    image[511] = 0xAA;
    &disk_image_buffer()[..DISK_IMAGE_LEN]
}

/// Writes a little-endian `u32` at `offset`.
fn put_u32(buffer: &mut [u8], offset: usize, value: u32) {
    buffer[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Real guest kernel mode (helpers)
// ---------------------------------------------------------------------------

/// Returns a monotonic timestamp in milliseconds, or 0 when the clock is not
/// available (the exit-count bound keeps the watchdog effective in that case).
fn monotonic_ms() -> u64 {
    let mut ts = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match call::clock_gettime(CLOCK_MONOTONIC, &mut ts) {
        Ok(_) => (ts.tv_sec.max(0) as u64)
            .saturating_mul(1000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000),
        Err(_) => 0,
    }
}

/// State of the optional real-guest image file.
enum GuestImageState {
    /// File present, `n` bytes copied into the static buffer.
    Present(usize),
    /// File absent: the built-in demo is used.
    Absent,
}

/// Failure while reading `/initfs/s9vm-guest` or a staged disk image.
enum GuestLoadError {
    /// The file could not be opened for a reason other than absence.
    Open(Error),
    /// A read failed after the bounded retry budget.
    Read(Error),
    /// The image is larger than the stage's bound.
    TooLarge,
    /// `SYS_VMM_DISK_BEGIN` failed.
    Begin(Error),
    /// `SYS_VMM_DISK_WRITE` failed.
    Write(Error),
}

impl GuestLoadError {
    /// Short reason used in logs.
    fn name(&self) -> &'static str {
        match self {
            Self::Open(_) => "open-failed",
            Self::Read(_) => "read-failed",
            Self::TooLarge => "image-too-large",
            Self::Begin(_) => "disk-begin-failed",
            Self::Write(_) => "disk-write-failed",
        }
    }

    /// Underlying `errno` name when the failure came from a syscall.
    fn errno(&self) -> &'static str {
        match self {
            Self::Open(error) | Self::Read(error) | Self::Begin(error) | Self::Write(error) => {
                error.name()
            }
            Self::TooLarge => "E2BIG",
        }
    }
}

/// Reads one small `/initfs` file into `buffer` (single bounded pass).
///
/// Returns `Ok(None)` when the entry is not staged: the kernel-backed
/// `/initfs` scheme reports a missing entry as `BadHandle` (EBADF) instead of
/// `NotFound`, and both mean "not staged". A file larger than `buffer` is
/// rejected rather than silently truncated.
fn read_initfs_file(path: &str, buffer: &mut [u8]) -> Result<Option<usize>, GuestLoadError> {
    let fd = match call::open(path, flag::O_RDONLY) {
        Ok(fd) => fd,
        Err(Error::NotFound) | Err(Error::BadHandle) => return Ok(None),
        Err(error) => return Err(GuestLoadError::Open(error)),
    };
    let mut total = 0usize;
    let mut retries = 0u32;
    let result = loop {
        if total == buffer.len() {
            // Buffer full: prove there is no extra byte, otherwise reject.
            let mut probe = [0u8; 1];
            match call::read(fd, &mut probe) {
                Ok(0) => break Ok(Some(total)),
                Ok(_) => break Err(GuestLoadError::TooLarge),
                Err(error) if error.is_retryable() => {
                    retries += 1;
                    if retries > MAX_READ_RETRIES {
                        break Err(GuestLoadError::Read(error));
                    }
                    let _ = call::sched_yield();
                }
                Err(error) => break Err(GuestLoadError::Read(error)),
            }
        }
        match call::read(fd, &mut buffer[total..]) {
            Ok(0) => break Ok(Some(total)),
            Ok(count) => {
                total += count;
                retries = 0;
            }
            Err(error) if error.is_retryable() => {
                retries += 1;
                if retries > MAX_READ_RETRIES {
                    break Err(GuestLoadError::Read(error));
                }
                let _ = call::sched_yield();
            }
            Err(error) => break Err(GuestLoadError::Read(error)),
        }
    };
    let _ = call::close(fd);
    result
}

/// Streams an `/initfs` disk image into the world via `SYS_VMM_DISK_BEGIN`
/// (608) and `SYS_VMM_DISK_WRITE` (609), in 64 KiB chunks.
///
/// Returns `Ok(None)` when the file is not staged, otherwise the file size in
/// bytes. The disk capacity is the file size rounded up to a 512-byte sector,
/// so files larger than the 16 MiB single-call `SYS_VMM_LOAD_DISK` bound
/// (and up to `VMM_DISK_MAX_CHUNKED_BYTES`) are supported without a static
/// image buffer. Each chunk is written at its sector-aligned byte offset; the
/// call fails with `TooLarge` above the ABI disk bound.
///
/// Host tests cover the device resize/range-write primitives and the ABI
/// constants; the initfs streaming loop itself runs in the live guest image
/// and is not covered by a host unit test.
fn load_initfs_disk_chunked(world: u64, path: &str) -> Result<Option<usize>, GuestLoadError> {
    let fd = match call::open(path, flag::O_RDONLY) {
        Ok(fd) => fd,
        Err(Error::NotFound) | Err(Error::BadHandle) => return Ok(None),
        Err(error) => return Err(GuestLoadError::Open(error)),
    };
    let result = (|| -> Result<usize, GuestLoadError> {
        let mut stat = FileStat::zeroed();
        call::fstat(fd, &mut stat).map_err(GuestLoadError::Read)?;
        let file_len = stat.st_size;
        if file_len == 0 {
            return Err(GuestLoadError::Read(Error::InvalidArgument));
        }
        if file_len > VMM_DISK_MAX_CHUNKED_BYTES {
            return Err(GuestLoadError::TooLarge);
        }
        let target = file_len
            .checked_add(VMM_DISK_SECTOR_SIZE - 1)
            .map(|len| (len / VMM_DISK_SECTOR_SIZE) * VMM_DISK_SECTOR_SIZE)
            .ok_or(GuestLoadError::TooLarge)?;
        if target == 0 || target > VMM_DISK_MAX_CHUNKED_BYTES {
            return Err(GuestLoadError::TooLarge);
        }
        vmm_disk_begin(world, target).map_err(GuestLoadError::Begin)?;
        let chunk = disk_chunk_buffer();
        let mut offset = 0u64;
        let mut retries = 0u32;
        while offset < file_len {
            let want = core::cmp::min((file_len - offset) as usize, chunk.len());
            match call::read(fd, &mut chunk[..want]) {
                Ok(0) => return Err(GuestLoadError::Read(Error::InvalidArgument)),
                Ok(count) => {
                    vmm_disk_write(world, offset, &chunk[..count])
                        .map_err(GuestLoadError::Write)?;
                    offset += count as u64;
                    retries = 0;
                }
                Err(error) if error.is_retryable() => {
                    retries += 1;
                    if retries > MAX_READ_RETRIES {
                        return Err(GuestLoadError::Read(error));
                    }
                    let _ = call::sched_yield();
                }
                Err(error) => return Err(GuestLoadError::Read(error)),
            }
        }
        Ok(file_len as usize)
    })();
    let _ = call::close(fd);
    result.map(Some)
}

/// Builds the fixed `/initfs/s9vm-image-<name>` path in `buffer`.
fn build_image_path<'a>(name: &[u8], buffer: &'a mut [u8; IMAGE_PATH_MAX]) -> Option<&'a str> {
    if name.is_empty() || !valid_image_name(name) {
        return None;
    }
    let total = IMAGE_PATH_PREFIX.len() + name.len();
    buffer[..IMAGE_PATH_PREFIX.len()].copy_from_slice(IMAGE_PATH_PREFIX);
    buffer[IMAGE_PATH_PREFIX.len()..total].copy_from_slice(name);
    core::str::from_utf8(&buffer[..total]).ok()
}

/// Validates the ELF header/segments and computes `(load_base, self_contained)`.
///
/// `self_contained` is true when the image itself spans GPA `0..0x3000` and
/// therefore provides its own page tables. A partial overlap with that range
/// is rejected before any mapping is installed.
fn image_layout(bytes: &[u8]) -> Result<(u64, bool), u8> {
    let header = ElfHeader::parse(bytes).map_err(|_| STATUS_INVALID_IMAGE)?;
    let mut base_vaddr: Option<u64> = None;
    let mut span_end: u64 = 0;
    for phdr in header.program_headers(bytes) {
        if !phdr.is_load() {
            continue;
        }
        let segment = phdr
            .load_segment(bytes.len())
            .map_err(|_| STATUS_INVALID_IMAGE)?
            .ok_or(STATUS_INVALID_IMAGE)?;
        let page_start = segment.vaddr & !(ELF_PAGE_SIZE - 1);
        let page_end = segment
            .vaddr
            .checked_add(segment.memsz)
            .and_then(|end| end.checked_add(ELF_PAGE_SIZE - 1))
            .map(|end| end & !(ELF_PAGE_SIZE - 1))
            .ok_or(STATUS_INVALID_IMAGE)?;
        base_vaddr = Some(match base_vaddr {
            Some(base) => base.min(page_start),
            None => page_start,
        });
        span_end = span_end.max(page_end);
    }
    let base_vaddr = base_vaddr.ok_or(STATUS_INVALID_IMAGE)?;
    let load_base = if header.is_exec() {
        base_vaddr
    } else {
        DYN_IMAGE_GPA
    };
    let span = span_end
        .checked_sub(base_vaddr)
        .ok_or(STATUS_INVALID_IMAGE)?;
    let span_min = load_base;
    let span_max = load_base.checked_add(span).ok_or(STATUS_INVALID_IMAGE)?;
    let blob_end = PAGE_TABLE_BLOB_GPA + PAGE_TABLE_BLOB_LEN as u64;
    let overlaps = span_min < blob_end && span_max > PAGE_TABLE_BLOB_GPA;
    let self_contained = if overlaps {
        if span_min != PAGE_TABLE_BLOB_GPA || span_max < blob_end {
            return Err(STATUS_INVALID_IMAGE);
        }
        true
    } else {
        false
    };
    Ok((load_base, self_contained))
}

/// Maps a `SYS_VMM_LOAD_IMAGE`/`LOAD_MODULE` failure onto a protocol status.
fn map_image_error(error: Error) -> u8 {
    match error {
        Error::InvalidArgument | Error::ExecFormatError => STATUS_INVALID_IMAGE,
        Error::OutOfMemory | Error::NoSpace => STATUS_LIMIT,
        _ => STATUS_INTERNAL,
    }
}

/// Reads `/initfs/s9vm-guest` into the static buffer (bounded to 16 MiB).
///
/// A truncated ELF would be rejected later with a useless error, so an
/// oversized file is rejected here.
fn load_guest_image() -> Result<GuestImageState, GuestLoadError> {
    match read_initfs_file(PATH_GUEST_IMAGE, guest_elf_buffer())? {
        Some(len) => Ok(GuestImageState::Present(len)),
        None => Ok(GuestImageState::Absent),
    }
}

/// Logs the read-only enumeration fallback used when `SYS_VMM_CREATE` cannot
/// succeed (engine inactive or missing SILO_ADMIN capability).
fn log_enumerate_fallback() {
    let mut entries: [VmmWorldEntry; 4] = [VmmWorldEntry::default(); 4];
    match vmm_list(0, &mut entries) {
        Ok(total) => log!("[s9vm-vmm] LIST total={}", total),
        Err(error) => log!("[s9vm-vmm] LIST failed: {}", log_errno(error)),
    }
    let mut vcpus: [VmmVcpuInfo; 4] = [VmmVcpuInfo::default(); 4];
    match vmm_vcpu_list(0, &mut vcpus) {
        Ok(total) => log!("[s9vm-vmm] VCPU_LIST total={}", total),
        Err(error) => log!("[s9vm-vmm] VCPU_LIST failed: {}", log_errno(error)),
    }
}

/// Creates a world, mapping the three documented creation outcomes to a stable
/// exit code instead of a capability handle.
fn create_world(name: &[u8]) -> Result<u64, usize> {
    match vmm_create(name, 0) {
        Ok(handle) => Ok(handle),
        Err(Error::NotSupported) => {
            log!("[s9vm-vmm] SYS_VMM_CREATE: ENOTSUP (VT-x not detected: engine inactive)");
            log_enumerate_fallback();
            log!("[s9vm-vmm] RESULT: SKIP (s9vm engine inactive: VT-x absent)");
            Err(EXIT_SKIP)
        }
        Err(Error::PermissionDenied) => {
            // `CREATE` calls `require_silo_admin()` first: a boot silo only
            // receives SILO_ADMIN through the SILO_FLAG_ADMIN silo flag, which
            // the boot chain does not set today. Report the access-control gap
            // instead of a generic failure.
            log!("[s9vm-vmm] SYS_VMM_CREATE: EPERM (SILO_ADMIN capability required)");
            log_enumerate_fallback();
            log!(
                "[s9vm-vmm] RESULT: BLOCKED (boot silo lacks SILO_ADMIN; \
                 see tools/scripts/ for the silo flags contract)"
            );
            Err(EXIT_BLOCKED)
        }
        Err(error) => {
            log!(
                "[s9vm-vmm] RESULT: FAIL (SYS_VMM_CREATE: {})",
                log_errno(error)
            );
            Err(EXIT_FAIL)
        }
    }
}

/// Guest run report collected from the debug-port protocol.
struct GuestRunReport {
    /// `true` when the full `G`,`M`,`A` sequence was seen before a `HALT`.
    pass: bool,
    /// A `HALT` policy exit was handled.
    halt: bool,
    /// Number of policy exits handled.
    exits: u32,
    /// Last decoded exit kind.
    last_kind: u32,
    /// Guest-physical address of the last exit that reported one (0 otherwise).
    last_gpa: u64,
    /// Debug bytes seen on port 0xE9 (first 16).
    seen: [u8; 16],
    /// Number of valid entries in `seen`.
    seen_len: usize,
    /// Number of expected markers matched in order.
    matched: usize,
}

/// Completes one policy exit, applying the guest RIP advance the hardware did
/// not perform.
///
/// For an `OUT` I/O-port exit the engine leaves `GUEST_RIP` at the faulting
/// instruction, so the policy must advance it by the reported instruction
/// length; an `IN` exit additionally needs a value (there is no device behind
/// the policy port, so read back `0xFF`). Every other exit is completed as a
/// no-op.
fn complete_policy_exit(vcpu: u64, event: &VmmExitEvent) -> Result<(), Error> {
    match event.kind {
        exit_kind::IO_PORT => {
            let direction_in = event.flags & 1 != 0;
            let value = if direction_in { 0xFF } else { 0 };
            let advance = u64::from(event.instruction_length).max(1);
            vmm_exit_complete(vcpu, value, advance)
        }
        _ => vmm_exit_complete(vcpu, 0, 0),
    }
}

/// Runs the guest and drains its policy exits until it halts or a bound trips.
///
/// Completion policy:
/// * `IO_PORT` (including the 0xE9 debug byte) → completed with value 0 and
///   RIP advance 0: the hardware already advanced RIP for `OUT`/`IN`, and the
///   policy only consumes the side effect;
/// * `HALT` → completed with value 0 / advance 0, then the loop stops;
/// * `TRANSLATION` (guest touched a guest-physical address the world does not
///   map) → the address and access type are logged, the exit is completed and
///   the run aborts: a policy cannot create EPT mappings, so re-entering would
///   only replay the fault;
/// * any other exit (MMIO, MSR, exception, timer) → completed as a no-op
///   (value 0, advance 0). The real guest kernel only needs the debug port and
///   HLT; an unexpected exit class is logged and bounded by [`MAX_GUEST_EXITS`]
///   and the wall-clock watchdog instead of being emulated.
fn run_guest_policy_loop(world: u64, vcpu: u64) -> Result<GuestRunReport, Error> {
    let mut report = GuestRunReport {
        pass: false,
        halt: false,
        exits: 0,
        last_kind: 0,
        last_gpa: 0,
        seen: [0u8; 16],
        seen_len: 0,
        matched: 0,
    };
    let started = monotonic_ms();
    let mut empty_polls = 0u32;
    // Last printable marker published by the guest: a small binary code that
    // follows one names the optional step that failed, in the guest's own
    // vocabulary (the codes are listed in the guest README).
    let mut last_marker = 0u8;

    while report.exits < MAX_GUEST_EXITS && !report.halt {
        if started != 0 && monotonic_ms().saturating_sub(started) > GUEST_WATCHDOG_MS {
            log!(
                "[s9vm-vmm] guest: watchdog timeout after {} ms",
                GUEST_WATCHDOG_MS
            );
            break;
        }
        match vmm_run(vcpu) {
            Ok(()) => {}
            Err(Error::Again) => {
                empty_polls += 1;
                if empty_polls > MAX_EMPTY_POLLS {
                    log!("[s9vm-vmm] guest: watchdog (no exit after RUN)");
                    break;
                }
                let _ = call::sched_yield();
                continue;
            }
            Err(error) => return Err(error),
        }
        empty_polls = 0;

        // Drain every queued exit before re-entering the guest.
        loop {
            let mut event = VmmExitEvent::default();
            if vmm_exit_handler(world, &mut event)? == 0 {
                break;
            }
            report.exits += 1;
            report.last_kind = event.kind;
            report.last_gpa = event.gpa;
            log!(
                "[s9vm-vmm] guest exit kind={} ({}) port={:#x} size={} value={:#x} gpa={:#x} flags={:#x}",
                event.kind,
                exit_kind_name(event.kind),
                event.port,
                event.size,
                event.value,
                event.gpa,
                event.flags
            );
            if event.kind == exit_kind::IO_PORT && event.port == POLICY_PORT {
                let byte = (event.value & 0xFF) as u8;
                if byte < 0x20 {
                    log!(
                        "[s9vm-vmm] guest failure marker={} code={}",
                        if last_marker == 0 {
                            '?'
                        } else {
                            last_marker as char
                        },
                        byte
                    );
                } else {
                    log!(
                        "[s9vm-vmm] guest debug byte 0x{:02x} ({})",
                        byte,
                        guest_marker_name(byte)
                    );
                    last_marker = byte;
                }
                if report.seen_len < report.seen.len() {
                    report.seen[report.seen_len] = byte;
                    report.seen_len += 1;
                }
                if report.matched < GUEST_MARKERS.len() && byte == GUEST_MARKERS[report.matched] {
                    report.matched += 1;
                }
            }
            if event.kind == exit_kind::HALT {
                report.halt = true;
                log!("[s9vm-vmm] guest halted (HLT policy exit)");
            }
            if event.kind == exit_kind::TRANSLATION {
                // The guest used a guest-physical address the world does not
                // map (and no device model claims). A policy cannot create EPT
                // mappings, so re-entering would only replay the fault: report
                // the address and abort cleanly.
                log!(
                    "[s9vm-vmm] guest accessed an unmapped guest-physical address {:#x} \
                     (access flags={}), aborting the guest run",
                    event.gpa,
                    event.flags
                );
                // The faulting address alone does not say whether the guest
                // used a bad pointer or its page tables were corrupted; the
                // register block does. `rip`/`cr3`/`r12` are the most useful
                // when the fault happens inside a table walk.
                let mut regs = VmmRegs::default();
                if vmm_vcpu_regs(vcpu, &mut regs).is_ok() {
                    log!(
                        "[s9vm-vmm] guest regs on abort: rip={:#x} rsp={:#x} cr3={:#x} \
                         r12={:#x} r13={:#x} r14={:#x} r15={:#x} rsi={:#x} rdi={:#x}",
                        regs.rip,
                        regs.rsp,
                        regs.cr3,
                        regs.r12,
                        regs.r13,
                        regs.r14,
                        regs.r15,
                        regs.rsi,
                        regs.rdi
                    );
                }
                complete_policy_exit(vcpu, &event)?;
                report.pass = false;
                log!(
                    "[s9vm-vmm] run guest summary: exits={} markers={}/{} halted={} last_exit={} ({}) last_gpa={:#x}",
                    report.exits,
                    report.matched,
                    GUEST_MARKERS.len(),
                    report.halt,
                    report.last_kind,
                    exit_kind_name(report.last_kind),
                    report.last_gpa
                );
                return Ok(report);
            }
            complete_policy_exit(vcpu, &event)?;
            if report.halt || report.exits >= MAX_GUEST_EXITS {
                break;
            }
        }
    }

    report.pass = report.halt && report.matched == GUEST_MARKERS.len();
    log!(
        "[s9vm-vmm] guest summary: exits={} markers={}/{} halt={} last_exit={} ({}) last_gpa={:#x}",
        report.exits,
        report.matched,
        GUEST_MARKERS.len(),
        report.halt,
        report.last_kind,
        exit_kind_name(report.last_kind),
        report.last_gpa
    );
    if report.seen_len > 0 {
        let mut seen = LogBuf::new();
        let _ = seen.write_str("[s9vm-vmm] guest bytes seen:");
        for index in 0..report.seen_len {
            let _ = seen.write_fmt(format_args!(" 0x{:02x}", report.seen[index]));
        }
        let _ = call::debug_log(&seen.buf[..seen.len]);
    }
    Ok(report)
}

/// Builds the initial 64-bit boot-protocol register block of a Linux guest.
fn linux_registers(info: &VmmLinuxInfo) -> VmmRegs {
    let mut regs = guest_registers();
    regs.flags = regs_flags::BOOT_PROTOCOL_64;
    regs.rip = info.entry;
    regs.rsp = info.stack_top;
    regs.rsi = info.boot_params_gpa;
    regs.rdi = 0;
    regs.rbx = 0;
    regs.rbp = 0;
    regs.rflags = RFLAGS_RESERVED;
    regs.cr3 = info.cr3;
    regs
}

/// Loads a Linux `bzImage` into a world, attaching a staged initrd if present.
fn prepare_linux_guest(world: u64, image: &[u8]) -> Result<VmmLinuxInfo, Error> {
    let initrd: &[u8] = match read_initfs_file(PATH_INITRD, initrd_buffer()) {
        Ok(Some(len)) => &initrd_buffer()[..len],
        _ => &[],
    };
    let mut info = VmmLinuxInfo::default();
    vmm_load_linux(world, image, LINUX_CMDLINE, initrd, &mut info)?;
    log!(
        "[s9vm-vmm] LOAD_LINUX entry={:#x} base={:#x} end={:#x} boot_params={:#x} \
gdt={:#x} stack={:#x} cr3={:#x} initrd={:#x} span={:#x}..{:#x}",
        info.entry,
        info.kernel_base,
        info.kernel_end,
        info.boot_params_gpa,
        info.gdt_gpa,
        info.stack_top,
        info.cr3,
        info.initrd_gpa,
        info.span_min,
        info.span_max
    );
    Ok(info)
}

/// Boots a Linux `bzImage` real guest and drains its policy exits.
fn boot_linux_guest(world: u64, vcpu: u64, image: &[u8]) -> Result<bool, Error> {
    let info = prepare_linux_guest(world, image)?;
    vmm_set_regs(vcpu, &linux_registers(&info))?;
    log!(
        "[s9vm-vmm] guest linux: SYS_VMM_RUN rip={:#x} rsp={:#x} rsi={:#x} cr3={:#x}",
        info.entry,
        info.stack_top,
        info.boot_params_gpa,
        info.cr3
    );
    let report = run_guest_policy_loop(world, vcpu)?;
    Ok(report.halt)
}

/// Boots the real guest image: boot sequence, registers and run loop.
///
/// Ordering matters on the kernel side:
/// * `LOAD_IMAGE`/`LOAD_MODULE`/`MAP_MEM` must run before `ACPI` and
///   `BOOT_PARAMS` (both need a mapped guest memory);
/// * `ACPI` needs the vCPU (the MADT describes its APIC ids) and must run
///   before `BOOT_PARAMS` (the boot block publishes the RSDP address);
/// * `SET_CMDLINE`/`LOAD_MODULE` must run before `BOOT_PARAMS` (it publishes
///   the command line and module ranges);
/// * `LOAD_DISK` only needs the world, but is issued before `BOOT_PARAMS` so
///   the guest boots with its final block-device content.
fn boot_real_guest(world: u64, vcpu: u64, image_len: usize) -> Result<bool, Error> {
    let staged = &guest_elf_buffer()[..image_len];
    if is_bzimage(staged) {
        log!(
            "[s9vm-vmm] detected Linux bzImage ({} bytes): boot protocol 64",
            image_len
        );
        return boot_linux_guest(world, vcpu, staged);
    }
    // 1. Kernel command line (published by BOOT_PARAMS).
    log!(
        "[s9vm-vmm] guest 1/10: SYS_VMM_SET_CMDLINE ({} bytes)",
        GUEST_CMDLINE.len()
    );
    let stored = vmm_set_cmdline(world, GUEST_CMDLINE)?;
    log!("[s9vm-vmm] SET_CMDLINE stored={}", stored);
    if stored as usize != GUEST_CMDLINE.len() {
        log!("[s9vm-vmm] WARNING: command line was not stored completely");
    }

    // 2. Guest ELF at its linked guest-physical base (0x0010_0000).
    log!(
        "[s9vm-vmm] guest 2/10: SYS_VMM_LOAD_IMAGE ({} bytes at gpa={:#x})",
        image_len,
        GUEST_IMAGE_GPA
    );
    let image = &guest_elf_buffer()[..image_len];
    let mut image_info = VmmImageInfo::default();
    vmm_load_image(world, GUEST_IMAGE_GPA, image, &mut image_info)?;
    log!(
        "[s9vm-vmm] LOAD_IMAGE entry={:#x} base={:#x} span={:#x}..{:#x}",
        image_info.entry,
        image_info.image_base,
        image_info.span_min,
        image_info.span_max
    );
    if image_info.entry == 0 {
        log!("[s9vm-vmm] WARNING: image entry is 0 (unexpected for an ET_EXEC kernel)");
    }

    // 3. Identity page tables as a raw blob through LOAD_MODULE.
    log!(
        "[s9vm-vmm] guest 3/10: SYS_VMM_LOAD_MODULE page tables ({} bytes at gpa={:#x})",
        PAGE_TABLE_BLOB_LEN,
        PAGE_TABLE_BLOB_GPA
    );
    let blob = build_page_table_blob();
    vmm_load_module(world, PAGE_TABLE_BLOB_GPA, blob)?;
    log!(
        "[s9vm-vmm] page tables: PML4@0x0 -> PDPT@0x1000 -> PD@0x2000, \
         identity leaves 0..{:#x} (2 MiB pages)",
        IDENTITY_WINDOW
    );

    // 4. Initrd archive as a second raw module, published in the boot block.
    let initrd = match read_initfs_file(PATH_INITRD, initrd_buffer()) {
        Ok(Some(len)) => {
            log!(
                "[s9vm-vmm] guest 4/10: SYS_VMM_LOAD_MODULE initrd ({} bytes from {})",
                len,
                PATH_INITRD
            );
            &initrd_buffer()[..len]
        }
        Ok(None) => {
            let built = build_initrd_archive();
            log!(
                "[s9vm-vmm] guest 4/10: SYS_VMM_LOAD_MODULE initrd ({} bytes, built-in)",
                built.len()
            );
            built
        }
        Err(error) => {
            // The archive is optional: a read failure must not prevent the
            // guest from booting, so fall back to the built-in archive.
            log!(
                "[s9vm-vmm] WARNING: reading {} failed ({}: {}), using the built-in initrd",
                PATH_INITRD,
                error.name(),
                error.errno()
            );
            build_initrd_archive()
        }
    };
    if !initrd.is_empty() {
        vmm_load_module(world, INITRD_GPA, initrd)?;
        log!(
            "[s9vm-vmm] initrd: {} bytes at gpa={:#x}",
            initrd.len(),
            INITRD_GPA
        );
    } else {
        log!("[s9vm-vmm] WARNING: initrd archive could not be built, booting without it");
    }

    // 5. Guest boot-parameter page (mapped before BOOT_PARAMS writes it).
    log!(
        "[s9vm-vmm] guest 5/10: SYS_VMM_MAP_MEM boot params gpa={:#x} len={:#x}",
        BOOT_PARAMS_GPA,
        BOOT_PARAMS_LEN
    );
    vmm_map_mem(
        world,
        BOOT_PARAMS_GPA,
        BOOT_PARAMS_LEN,
        PERM_READ_WRITE,
        MEMTYPE_WRITEBACK,
    )?;

    // 6. ACPI tables (needs the vCPU and a mapped world memory).
    log!(
        "[s9vm-vmm] guest 6/10: SYS_VMM_ACPI gpa={:#x}",
        ACPI_WINDOW_GPA
    );
    vmm_acpi(world, ACPI_WINDOW_GPA)?;

    // 7. Block-device content: a staged image is streamed in chunks (also
    //    supports disks larger than the 16 MiB single-call LOAD_DISK bound);
    //    otherwise the built-in labelled disk is loaded in one call.
    let disk_len = match load_initfs_disk_chunked(world, PATH_DISK_IMAGE) {
        Ok(Some(len)) => {
            log!(
                "[s9vm-vmm] guest 7/10: SYS_VMM_DISK_BEGIN/WRITE ({} bytes from {}, chunked)",
                len,
                PATH_DISK_IMAGE
            );
            len
        }
        Ok(None) => {
            let built = build_disk_image();
            log!(
                "[s9vm-vmm] guest 7/10: SYS_VMM_LOAD_DISK ({} bytes, built-in)",
                built.len()
            );
            vmm_load_disk(world, built)?;
            built.len()
        }
        Err(error) => {
            log!(
                "[s9vm-vmm] WARNING: reading {} failed ({}: {}), using the built-in disk",
                PATH_DISK_IMAGE,
                error.name(),
                error.errno()
            );
            let built = build_disk_image();
            vmm_load_disk(world, built)?;
            built.len()
        }
    };
    log!(
        "[s9vm-vmm] disk: {} bytes ({} sectors), world device content provisioned",
        disk_len,
        (disk_len as u64 + VMM_DISK_SECTOR_SIZE - 1) / VMM_DISK_SECTOR_SIZE
    );

    // 8. Boot parameters (after ACPI, cmdline, modules and disk).
    log!(
        "[s9vm-vmm] guest 8/10: SYS_VMM_BOOT_PARAMS gpa={:#x}",
        BOOT_PARAMS_GPA
    );
    vmm_boot_params(world, BOOT_PARAMS_GPA)?;

    // 9. Initial registers: long mode, identity tables at CR3=0, RSP=0 (the
    //    guest sets up its own stack in _start), RDI = guest-physical address of
    //    the boot-parameter block (the guest kernel ABI passes it in RDI).
    log!(
        "[s9vm-vmm] guest 9/10: SYS_VMM_SET_REGS rip={:#x} rsp=0 rdi={:#x}",
        image_info.entry,
        BOOT_PARAMS_GPA
    );
    let mut regs = guest_registers();
    regs.rip = image_info.entry;
    regs.rsp = 0;
    regs.rdi = BOOT_PARAMS_GPA;
    vmm_set_regs(vcpu, &regs)?;

    // 10. Run and drain policy exits.
    log!("[s9vm-vmm] guest 10/10: SYS_VMM_RUN + policy loop");
    let report = run_guest_policy_loop(world, vcpu)?;
    Ok(report.pass)
}

/// Runs the real guest path and always tears the world down.
///
/// On every path the vCPU is destroyed first and the world second; teardown
/// failures are logged but do not mask the boot result.
fn run_guest_cycle(world: u64, image_len: usize) -> Result<bool, Error> {
    let vcpu = match vmm_create_vcpu(world, 0) {
        Ok(vcpu) => vcpu,
        Err(error) => {
            let _ = vmm_destroy(world);
            log!("[s9vm-vmm] teardown: world destroyed (no vCPU)");
            return Err(error);
        }
    };
    log!("[s9vm-vmm] vcpu handle={}", vcpu);

    let boot = boot_real_guest(world, vcpu, image_len);

    let vcpu_destroy = vmm_destroy_vcpu(vcpu);
    let world_destroy = vmm_destroy(world);
    log!(
        "[s9vm-vmm] teardown: DESTROY_VCPU={} DESTROY={}",
        if vcpu_destroy.is_ok() { "ok" } else { "failed" },
        if world_destroy.is_ok() {
            "ok"
        } else {
            "failed"
        }
    );

    match (boot, vcpu_destroy, world_destroy) {
        (Err(error), _, _) => Err(error),
        (Ok(_), Err(error), _) => Err(error),
        (Ok(_), Ok(()), Err(error)) => Err(error),
        (Ok(pass), Ok(()), Ok(())) => Ok(pass),
    }
}

/// Real-guest mode entry point.
fn run_guest_mode(image_len: usize) -> usize {
    log!(
        "[s9vm-vmm] ===== s9vm userspace policy (real guest, {} bytes) =====",
        image_len
    );
    let world = match create_world(GUEST_WORLD_NAME) {
        Ok(world) => world,
        Err(code) => return code,
    };
    log!("[s9vm-vmm] world handle={} name='guest'", world);

    match run_guest_cycle(world, image_len) {
        Ok(true) => {
            log!("[s9vm-vmm] RESULT: PASS (real guest: G/M/A + HLT)");
            EXIT_PASS
        }
        Ok(false) => {
            log!("[s9vm-vmm] RESULT: FAIL (real guest did not complete G/M/A + HLT)");
            EXIT_FAIL
        }
        Err(error) => {
            log!(
                "[s9vm-vmm] RESULT: FAIL (real guest boot: {})",
                log_errno(error)
            );
            EXIT_FAIL
        }
    }
}

// ---------------------------------------------------------------------------
// Policy helpers
// ---------------------------------------------------------------------------

/// Parses a 1- or 2-digit value from the `versions` field of a struct.
fn log_errno(error: Error) -> &'static str {
    error.name()
}

/// Returns the exit-kind name used in the logs.
fn exit_kind_name(kind: u32) -> &'static str {
    match kind {
        exit_kind::MMIO_READ => "mmio_read",
        exit_kind::MMIO_WRITE => "mmio_write",
        exit_kind::IO_PORT => "io_port",
        exit_kind::HALT => "halt",
        exit_kind::TRANSLATION => "translation",
        exit_kind::EXCEPTION => "exception",
        exit_kind::PREEMPTION_TIMER => "preemption_timer",
        _ => "other",
    }
}

/// Returns the meaning of a guest debug-port byte.
///
/// Bytes `G`, `M`, `A` are the mandatory boot markers; the others are the
/// optional progress markers newer guest kernels emit (private GDT/IDT,
/// paging, APIC probe, initrd, failure and panic paths). Unknown bytes are
/// reported as `unknown` so a protocol mismatch is visible in the log.
fn guest_marker_name(byte: u8) -> &'static str {
    match byte {
        b'G' => "boot params magic ok",
        b'M' => "memory map ok",
        b'A' => "ACPI RSDP ok",
        b'K' => "GDT/IDT/paging/cmdline ok",
        b'R' => "initrd module ok",
        b'I' => "initrd archive ok",
        b'r' => "initrd not present",
        b'N' => "initrd init content extracted",
        b'n' => "initrd init content absent",
        b'S' => "ACPI tables ok",
        b's' => "ACPI tables unavailable",
        b'T' => "APIC timer ok",
        b't' => "APIC timer unavailable",
        b'C' => "virtio-console output ok",
        b'c' => "virtio-console unavailable",
        b'D' => "virtio-block label ok",
        b'd' => "virtio-block unavailable",
        b'V' => "timer interrupt observed",
        b'v' => "timer interrupt not observed",
        b'X' => "virtio-net frame transmitted",
        b'x' => "virtio-net unavailable",
        b'Q' => "virtio-rng bytes returned",
        b'q' => "virtio-rng unavailable",
        b'U' => "virtio-balloon inflate/deflate ok",
        b'u' => "virtio-balloon unavailable",
        b'Y' => "virtio-vsock echo ok",
        b'y' => "virtio-vsock unavailable",
        b'W' => "legacy UART online",
        b'w' => "legacy UART unavailable",
        b'Z' => "CMOS clock read",
        b'z' => "CMOS clock unavailable",
        b'F' => "failure (next byte is the code)",
        b'E' => "exception (next byte is the vector)",
        b'P' => "panic",
        _ => "unknown",
    }
}

/// Runs the policy loop after the guest was started.
///
/// Returns `(policy_exits, debug_port_seen, halt_seen)`.
fn run_policy_loop(world: u64, vcpu: u64) -> Result<(u32, bool, bool), Error> {
    let mut policy_exits = 0u32;
    let mut debug_port_seen = false;
    let mut halt_seen = false;

    for _ in 0..MAX_POLICY_EXITS {
        vmm_run(vcpu)?;
        let mut event = VmmExitEvent::default();
        match vmm_exit_handler(world, &mut event)? {
            0 => {
                log!("[s9vm-vmm] no exit queued after RUN");
                break;
            }
            _ => {
                policy_exits += 1;
                log!(
                    "[s9vm-vmm] policy exit kind={} ({}) port={:#x} size={} value={:#x}",
                    event.kind,
                    exit_kind_name(event.kind),
                    event.port,
                    event.size,
                    event.value
                );
                if event.kind == exit_kind::IO_PORT && event.port == POLICY_PORT {
                    debug_port_seen = true;
                    log!("[s9vm-vmm] policy: completing the 0xE9 I/O exit");
                }
                if event.kind == exit_kind::HALT {
                    halt_seen = true;
                    log!("[s9vm-vmm] policy: guest halted, completing the exit");
                }
                // I/O instructions already advanced RIP in hardware; other
                // exits are completed without advancing (the guest enters at a
                // fresh instruction after this demo).
                complete_policy_exit(vcpu, &event)?;
                if halt_seen {
                    break;
                }
            }
        }
    }
    Ok((policy_exits, debug_port_seen, halt_seen))
}

/// Component entry: real guest kernel when `/initfs/s9vm-guest` is staged,
/// built-in demo otherwise.
fn run() -> usize {
    match load_guest_image() {
        Ok(GuestImageState::Present(len)) => {
            log!(
                "[s9vm-vmm] found {} guest image ({} bytes): real guest mode",
                PATH_GUEST_IMAGE,
                len
            );
            run_guest_mode(len)
        }
        Ok(GuestImageState::Absent) => {
            log!(
                "[s9vm-vmm] {} not found: using the built-in demo guest",
                PATH_GUEST_IMAGE
            );
            run_demo()
        }
        Err(error) => {
            // Defensive: a read failure must not prevent the policy demo from
            // running. Report the reason and fall back to the built-in guest.
            log!(
                "[s9vm-vmm] cannot read {} ({} / {}): using the built-in demo guest",
                PATH_GUEST_IMAGE,
                error.name(),
                error.errno()
            );
            run_demo()
        }
    }
}

/// Runs the built-in demo guest and returns the documented exit code.
fn run_demo() -> usize {
    log!("[s9vm-vmm] ===== s9vm userspace policy (demo) =====");

    // Step 1: create the world. `CREATE` is a silo-administration operation.
    log!("[s9vm-vmm] step 1/11: SYS_VMM_CREATE 'demo'");
    let world = match create_world(WORLD_NAME) {
        Ok(world) => world,
        Err(code) => return code,
    };
    log!("[s9vm-vmm] world handle={}", world);

    // Every later failure must destroy the world before returning.
    let outcome = run_world_cycle(world);
    match outcome {
        Ok(()) => {
            log!("[s9vm-vmm] RESULT: PASS (full userspace policy cycle)");
            EXIT_PASS
        }
        Err(error) => {
            log!("[s9vm-vmm] RESULT: FAIL ({})", log_errno(error));
            let _ = vmm_destroy(world);
            EXIT_FAIL
        }
    }
}

/// Drives the world lifecycle once `SYS_VMM_CREATE` succeeded.
fn run_world_cycle(world: u64) -> Result<(), Error> {
    // Step 2: enumerate worlds and check the new one is visible.
    log!("[s9vm-vmm] step 2/11: SYS_VMM_LIST");
    let mut entries: [VmmWorldEntry; 4] = [VmmWorldEntry::default(); 4];
    let total = vmm_list(world, &mut entries)?;
    let mut found = false;
    for entry in entries
        .iter()
        .take(core::cmp::min(total as usize, entries.len()))
    {
        let name = core::str::from_utf8(entry.name_slice()).unwrap_or("<non-utf8>");
        log!(
            "[s9vm-vmm] LIST world id={} name={} state={} vcpus={} pages={}",
            entry.vmm_id,
            name,
            entry.state,
            entry.vcpu_count,
            entry.mapped_pages
        );
        if entry.name_slice() == WORLD_NAME {
            found = true;
        }
    }
    log!("[s9vm-vmm] LIST total={} found_demo={}", total, found);
    if !found {
        log!("[s9vm-vmm] WARNING: the new world is not visible in LIST");
    }

    // Step 3: map two scratch guest pages.
    log!(
        "[s9vm-vmm] step 3/11: SYS_VMM_MAP_MEM gpa={:#x} len={:#x}",
        SCRATCH_GPA,
        SCRATCH_LEN
    );
    vmm_map_mem(
        world,
        SCRATCH_GPA,
        SCRATCH_LEN,
        PERM_READ_WRITE,
        MEMTYPE_WRITEBACK,
    )?;
    log!("[s9vm-vmm] MAP_MEM ok (2 pages of guest RAM)");

    // Step 4: create one vCPU.
    log!("[s9vm-vmm] step 4/11: SYS_VMM_CREATE_VCPU apic_id=0");
    let vcpu = vmm_create_vcpu(world, 0)?;
    log!("[s9vm-vmm] vcpu handle={}", vcpu);

    // Step 5: load the generated ELF64 guest image at GPA 0.
    log!(
        "[s9vm-vmm] step 5/11: SYS_VMM_LOAD_IMAGE ({} bytes at gpa={:#x})",
        IMAGE_LEN,
        IMAGE_GPA
    );
    let image = build_guest_image();
    let mut image_info = VmmImageInfo::default();
    vmm_load_image(world, IMAGE_GPA, image, &mut image_info)?;
    log!(
        "[s9vm-vmm] LOAD_IMAGE entry={:#x} base={:#x} span={:#x}..{:#x}",
        image_info.entry,
        image_info.image_base,
        image_info.span_min,
        image_info.span_max
    );

    // Step 6: install the initial guest registers.
    log!(
        "[s9vm-vmm] step 6/11: SYS_VMM_SET_REGS rip={:#x} rsp={:#x}",
        GUEST_ENTRY,
        GUEST_STACK_TOP
    );
    let regs = guest_registers();
    vmm_set_regs(vcpu, &regs)?;
    let mut readback = VmmRegs::default();
    vmm_vcpu_regs(vcpu, &mut readback)?;
    log!(
        "[s9vm-vmm] VCPU_REGS rip={:#x} rsp={:#x} cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x}",
        readback.rip,
        readback.rsp,
        readback.cr0,
        readback.cr3,
        readback.cr4,
        readback.efer
    );
    if readback.rip != GUEST_ENTRY {
        log!("[s9vm-vmm] WARNING: RIP readback mismatch");
    }

    // Step 7: guest boot-information page (best effort on this ABI vintage).
    log!(
        "[s9vm-vmm] step 7/11: SYS_VMM_BOOT_INFO gpa={:#x}",
        SCRATCH_GPA
    );
    match vmm_boot_info(world, SCRATCH_GPA) {
        Ok(()) => log!("[s9vm-vmm] BOOT_INFO ok"),
        Err(error) => log!("[s9vm-vmm] BOOT_INFO skipped: {}", log_errno(error)),
    }

    // Step 8: introspection (INFO / STATS / VCPU_LIST).
    log!("[s9vm-vmm] step 8/11: INFO / STATS / VCPU_LIST");
    let mut info = VmmInfo::default();
    vmm_info(world, &mut info)?;
    log!(
        "[s9vm-vmm] INFO state={} vcpus={} pages={} exits={}",
        info.state,
        info.vcpu_count,
        info.mapped_pages,
        info.exit_total
    );
    let mut stats = VmmWorldStats::default();
    vmm_stats(world, &mut stats)?;
    log!(
        "[s9vm-vmm] STATS runs={} policy_exits={} emulated_io={} paused={}",
        stats.runs,
        stats.policy_exits,
        stats.emulated_io,
        stats.paused
    );
    let mut vcpus: [VmmVcpuInfo; 4] = [VmmVcpuInfo::default(); 4];
    let vcpu_total = vmm_vcpu_list(world, &mut vcpus)?;
    let mut apic_id = 0u32;
    if vcpu_total > 0 {
        apic_id = vcpus[0].apic_id;
        log!(
            "[s9vm-vmm] VCPU_LIST total={} vcpu_id={} apic_id={}",
            vcpu_total,
            vcpus[0].vcpu_id,
            vcpus[0].apic_id
        );
    } else {
        log!("[s9vm-vmm] VCPU_LIST total=0");
    }

    // Step 9: pause / RUN (expects EAGAIN) / resume.
    log!("[s9vm-vmm] step 9/11: SYS_VMM_PAUSE / RUN(EAGAIN) / RESUME");
    vmm_pause(world)?;
    match vmm_run(vcpu) {
        Err(Error::Again) => log!("[s9vm-vmm] RUN while paused -> EAGAIN (expected)"),
        Ok(()) => log!("[s9vm-vmm] WARNING: RUN accepted while paused"),
        Err(error) => log!("[s9vm-vmm] RUN while paused -> {}", log_errno(error)),
    }
    vmm_stats(world, &mut stats)?;
    log!("[s9vm-vmm] STATS paused={}", stats.paused);
    vmm_resume(world)?;

    // Step 10: run the guest and answer its exits.
    log!("[s9vm-vmm] step 10/11: SYS_VMM_RUN + policy loop");
    let (policy_exits, debug_seen, halt_seen) = run_policy_loop(world, vcpu)?;
    vmm_stats(world, &mut stats)?;
    log!(
        "[s9vm-vmm] STATS runs={} policy_exits={} emulated_io={} pending={}",
        stats.runs,
        stats.policy_exits,
        stats.emulated_io,
        stats.exits_pending
    );
    log!(
        "[s9vm-vmm] policy summary: exits={} debug_port={} halted={}",
        policy_exits,
        debug_seen,
        halt_seen
    );
    if policy_exits == 0 {
        log!("[s9vm-vmm] WARNING: the guest produced no policy exit");
    }
    let _ = apic_id;

    // Step 11: clean teardown.
    log!("[s9vm-vmm] step 11/11: DESTROY_VCPU / DESTROY");
    vmm_destroy_vcpu(vcpu)?;
    let mut remaining: [VmmVcpuInfo; 4] = [VmmVcpuInfo::default(); 4];
    match vmm_vcpu_list(world, &mut remaining) {
        Ok(total) => log!("[s9vm-vmm] VCPU_LIST after destroy total={}", total),
        Err(error) => log!("[s9vm-vmm] VCPU_LIST after destroy: {}", log_errno(error)),
    }
    vmm_destroy(world)?;
    log!("[s9vm-vmm] teardown complete");
    Ok(())
}

// ---------------------------------------------------------------------------
// /srv/s9vm/vmm control daemon
// ---------------------------------------------------------------------------

/// IPC path served by the daemon.
const DAEMON_PATH: &[u8] = b"/srv/s9vm/vmm";
/// Maximum number of worlds tracked by the daemon.
const MAX_WORLDS: usize = MAX_LIST_ENTRIES;

/// One live world in the fixed daemon table.
#[derive(Clone, Copy)]
struct VmSlot {
    live: bool,
    id: u64,
    handle: u64,
    vcpu: u64,
    tid: u64,
    name: [u8; VMM_NAME_MAX],
    name_len: u8,
    state: u32,
}

impl VmSlot {
    const EMPTY: Self = Self {
        live: false,
        id: 0,
        handle: 0,
        vcpu: 0,
        tid: 0,
        name: [0u8; VMM_NAME_MAX],
        name_len: 0,
        state: 0,
    };
}

/// Worker stack size (32 KiB) and fixed storage for one worker per slot.
const WORKER_STACK_SIZE: usize = 32 * 1024;
static mut WORKER_STACKS: [[u8; WORKER_STACK_SIZE]; MAX_WORLDS] =
    [[0u8; WORKER_STACK_SIZE]; MAX_WORLDS];

/// Maximum concurrent display sessions (one per webadmin-visible world).
const MAX_DISPLAY_SESSIONS: usize = 4;

/// One shared-pixel display session opened through DISPLAY_OPEN.
#[derive(Clone, Copy)]
struct DisplaySession {
    live: bool,
    id: u64,
    session: u32,
    world: u64,
    region: usize,
    region_len: usize,
    export: usize,
    seq: u32,
    mode: u8,
    format: u8,
    width: u32,
    height: u32,
    stride: u32,
    full_pending: bool,
    absolute: bool,
}

impl DisplaySession {
    const EMPTY: Self = Self {
        live: false,
        id: 0,
        session: 0,
        world: 0,
        region: 0,
        region_len: 0,
        export: 0,
        seq: 0,
        mode: 0,
        format: 0,
        width: 0,
        height: 0,
        stride: 0,
        full_pending: false,
        absolute: false,
    };
}

/// Fixed-size daemon state, protected for future background run threads.
struct DaemonState {
    slots: [VmSlot; MAX_WORLDS],
    sessions: [DisplaySession; MAX_DISPLAY_SESSIONS],
    next_session: u32,
}

impl DaemonState {
    const fn new() -> Self {
        Self {
            slots: [VmSlot::EMPTY; MAX_WORLDS],
            sessions: [DisplaySession::EMPTY; MAX_DISPLAY_SESSIONS],
            next_session: 0,
        }
    }
}

static DAEMON: Mutex<DaemonState> = Mutex::new(DaemonState::new());

/// Maps a kernel create failure onto a protocol status.
fn map_create_error(error: Error) -> u8 {
    match error {
        Error::OutOfMemory | Error::NoSpace => STATUS_LIMIT,
        _ => STATUS_INTERNAL,
    }
}

/// Builds the LIST response from the live slots.
fn daemon_list() -> Response {
    let state = DAEMON.lock();
    let placeholder = match VmEntry::new(0, 0, 0, 0, b"x") {
        Some(entry) => entry,
        None => {
            return Response::Error {
                code: STATUS_INTERNAL,
            }
        }
    };
    let mut entries = [placeholder; MAX_LIST_ENTRIES];
    let mut count = 0usize;
    for slot in state.slots.iter() {
        if !slot.live || count == MAX_LIST_ENTRIES {
            continue;
        }
        let name = &slot.name[..slot.name_len as usize];
        let vcpu_count = if slot.vcpu != 0 { 1 } else { 0 };
        if let Some(entry) = VmEntry::new(slot.id, slot.state, vcpu_count, 0, name) {
            entries[count] = entry;
            count += 1;
        }
    }
    match VmList::new(&entries[..count]) {
        Some(list) => Response::List(list),
        None => Response::Error { code: STATUS_LIMIT },
    }
}

/// Creates a world and records it in the first free slot.
fn daemon_create(name: &[u8]) -> Response {
    let mut state = DAEMON.lock();
    let len = name.len();
    for slot in state.slots.iter() {
        if slot.live && slot.name_len as usize == len && &slot.name[..len] == name {
            return Response::Error {
                code: STATUS_ALREADY_EXISTS,
            };
        }
    }
    let Some(index) = state.slots.iter().position(|slot| !slot.live) else {
        return Response::Error { code: STATUS_LIMIT };
    };
    match vmm_create(name, 0) {
        Ok(handle) => {
            let mut info = VmmInfo::default();
            if vmm_info(handle, &mut info).is_err() || info.vmm_id == 0 {
                let _ = vmm_destroy(handle);
                return Response::Error {
                    code: STATUS_INTERNAL,
                };
            }
            let id = info.vmm_id;
            if state.slots.iter().any(|slot| slot.live && slot.id == id) {
                let _ = vmm_destroy(handle);
                return Response::Error {
                    code: STATUS_INTERNAL,
                };
            }
            let mut padded = [0u8; VMM_NAME_MAX];
            padded[..len].copy_from_slice(name);
            state.slots[index] = VmSlot {
                live: true,
                id,
                handle,
                vcpu: 0,
                tid: 0,
                name: padded,
                name_len: len as u8,
                state: strat9_abi::vmm::state::CREATED,
            };
            Response::Created { id }
        }
        Err(error) => Response::Error {
            code: map_create_error(error),
        },
    }
}

/// Returns the 16-byte aligned top of the worker stack for `index`.
fn worker_stack_top(index: usize) -> usize {
    let index = if index < MAX_WORLDS { index } else { 0 };
    // SAFETY: `addr_of_mut!` avoids creating a `static mut` reference and each
    // slot index owns one stack; only one worker per slot is spawned at a time.
    unsafe {
        let base = core::ptr::addr_of_mut!(WORKER_STACKS) as *mut u8;
        let slot = base.add(index * WORKER_STACK_SIZE);
        (slot as usize + WORKER_STACK_SIZE) & !0xFusize
    }
}

/// Spawns the background worker for a slot already marked RUNNING.
fn daemon_spawn_worker(index: usize, handle: u64) -> Result<(), Error> {
    let entry = vmm_worker_entry as *const () as usize;
    let stack_top = worker_stack_top(index);
    let tid = call::thread_create(entry, stack_top, index, 0)?;
    let mut reap = false;
    {
        let mut state = DAEMON.lock();
        if let Some(slot) = state.slots.get_mut(index) {
            if slot.live
                && slot.handle == handle
                && slot.state == strat9_abi::vmm::state::RUNNING
                && slot.tid == 0
            {
                slot.tid = tid as u64;
            } else {
                slot.tid = 0;
                reap = true;
            }
        } else {
            reap = true;
        }
    }
    if reap {
        let _ = call::thread_join(tid, None);
    }
    Ok(())
}

/// Background thread: runs the vCPU and completes its policy exits.
extern "C" fn vmm_worker_entry(arg0: usize) -> ! {
    let index = arg0;
    loop {
        let (handle, vcpu) = {
            let state = DAEMON.lock();
            match state.slots.get(index) {
                Some(slot) if slot.live => (slot.handle, slot.vcpu),
                _ => (0, 0),
            }
        };
        if handle == 0 || vcpu == 0 {
            break;
        }
        match vmm_run(vcpu) {
            Ok(()) => {
                let mut events = 0u32;
                let mut saw_halt = false;
                loop {
                    let mut event = VmmExitEvent::default();
                    match vmm_exit_handler(handle, &mut event) {
                        Ok(0) => break,
                        Ok(_) => {
                            events += 1;
                            if event.kind == exit_kind::HALT {
                                saw_halt = true;
                            }
                            if complete_policy_exit(vcpu, &event).is_err() {
                                break;
                            }
                            if saw_halt {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if saw_halt {
                    let mut state = DAEMON.lock();
                    if let Some(slot) = state.slots.get_mut(index) {
                        if slot.live && slot.handle == handle {
                            slot.state = strat9_abi::vmm::state::STOPPED;
                        }
                    }
                    log!(
                        "[s9vm-vmm] daemon worker slot={} halted events={}",
                        index,
                        events
                    );
                    break;
                }
            }
            Err(Error::Again) => {
                let mut state = DAEMON.lock();
                if let Some(slot) = state.slots.get_mut(index) {
                    if slot.live && slot.handle == handle {
                        slot.state = strat9_abi::vmm::state::PAUSED;
                    }
                }
                break;
            }
            Err(_) => {
                let mut state = DAEMON.lock();
                if let Some(slot) = state.slots.get_mut(index) {
                    if slot.live && slot.handle == handle {
                        slot.state = strat9_abi::vmm::state::STOPPED;
                    }
                }
                log!("[s9vm-vmm] daemon worker slot={} run failed", index);
                break;
            }
        }
    }
    call::thread_exit(0)
}

/// Releases a failed START's vCPU and returns the slot to `CREATED`.
fn daemon_abort_start(index: usize, id: u64, vcpu: u64) {
    let _ = vmm_destroy_vcpu(vcpu);
    let mut state = DAEMON.lock();
    if let Some(slot) = state.slots.get_mut(index) {
        if slot.live && slot.id == id {
            slot.vcpu = 0;
            slot.tid = 0;
            slot.state = strat9_abi::vmm::state::CREATED;
        }
    }
}

/// Marks a loaded slot `RUNNING` and spawns its worker.
fn daemon_activate_start(index: usize, id: u64, handle: u64, vcpu: u64) -> Response {
    {
        let mut state = DAEMON.lock();
        if let Some(slot) = state.slots.get_mut(index) {
            slot.vcpu = vcpu;
            slot.tid = 0;
            slot.state = strat9_abi::vmm::state::RUNNING;
        }
    }
    if daemon_spawn_worker(index, handle).is_err() {
        daemon_abort_start(index, id, vcpu);
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    log!("[s9vm-vmm] daemon START id={} vcpu={}", id, vcpu);
    Response::Ok
}

/// Starts a created world: configures the vCPU and spawns a worker.
fn daemon_start(id: u64, spin: bool, image_name: &[u8]) -> Response {
    let (index, handle) = {
        let state = DAEMON.lock();
        let Some(index) = state
            .slots
            .iter()
            .position(|slot| slot.live && slot.id == id)
        else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        let slot = state.slots[index];
        if slot.state == strat9_abi::vmm::state::RUNNING
            || slot.state == strat9_abi::vmm::state::PAUSED
            || slot.vcpu != 0
        {
            return Response::Error {
                code: STATUS_BAD_STATE,
            };
        }
        (index, slot.handle)
    };
    // VBE linear framebuffer has a fixed GPA and must be mapped before the
    // first RUN (v1 scope: x86 BIOS guests; phase 0 boot uses the same hook).
    if vmm_map_mem(
        handle,
        DISPLAY_LFB_GPA,
        DISPLAY_LFB_LEN,
        PERM_READ_WRITE,
        MEMTYPE_WRITEBACK,
    )
    .is_err()
    {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }

    if image_name.is_empty() {
        let vcpu = match vmm_create_vcpu(handle, 0) {
            Ok(vcpu) => vcpu,
            Err(_) => {
                return Response::Error {
                    code: STATUS_INTERNAL,
                };
            }
        };
        let mut info = VmmImageInfo::default();
        let image = if spin {
            build_spin_image()
        } else {
            build_guest_image()
        };
        if vmm_load_image(handle, 0, image, &mut info).is_err()
            || vmm_set_regs(vcpu, &guest_registers()).is_err()
        {
            daemon_abort_start(index, id, vcpu);
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
        return daemon_activate_start(index, id, handle, vcpu);
    }

    if !valid_image_name(image_name) {
        return Response::Error {
            code: STATUS_INVALID_NAME,
        };
    }
    let mut path_buf = [0u8; IMAGE_PATH_MAX];
    let Some(path) = build_image_path(image_name, &mut path_buf) else {
        return Response::Error {
            code: STATUS_INVALID_NAME,
        };
    };
    let buffer = guest_elf_buffer();
    let len = match read_initfs_file(path, &mut buffer[..]) {
        Ok(Some(len)) => len,
        Ok(None) => {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        }
        Err(GuestLoadError::TooLarge) => {
            return Response::Error {
                code: STATUS_INVALID_IMAGE,
            };
        }
        Err(_) => {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    };
    let image = &buffer[..len];
    if is_bzimage(image) {
        let vcpu = match vmm_create_vcpu(handle, 0) {
            Ok(vcpu) => vcpu,
            Err(_) => {
                return Response::Error {
                    code: STATUS_INTERNAL,
                };
            }
        };
        let info = match prepare_linux_guest(handle, image) {
            Ok(info) => info,
            Err(error) => {
                daemon_abort_start(index, id, vcpu);
                return Response::Error {
                    code: map_image_error(error),
                };
            }
        };
        if vmm_set_regs(vcpu, &linux_registers(&info)).is_err() {
            daemon_abort_start(index, id, vcpu);
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
        log!(
            "[s9vm-vmm] daemon START linux id={} entry={:#x} stack={:#x} rsi={:#x} cr3={:#x}",
            id,
            info.entry,
            info.stack_top,
            info.boot_params_gpa,
            info.cr3
        );
        return daemon_activate_start(index, id, handle, vcpu);
    }
    let (load_base, self_contained) = match image_layout(image) {
        Ok(layout) => layout,
        Err(code) => {
            return Response::Error { code };
        }
    };
    let vcpu = match vmm_create_vcpu(handle, 0) {
        Ok(vcpu) => vcpu,
        Err(_) => {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    };
    let mut info = VmmImageInfo::default();
    if let Err(error) = vmm_load_image(handle, load_base, image, &mut info) {
        daemon_abort_start(index, id, vcpu);
        return Response::Error {
            code: map_image_error(error),
        };
    }
    if !self_contained {
        let blob = build_page_table_blob();
        if let Err(error) = vmm_load_module(handle, PAGE_TABLE_BLOB_GPA, blob) {
            daemon_abort_start(index, id, vcpu);
            return Response::Error {
                code: map_image_error(error),
            };
        }
    }
    let mut regs = guest_registers();
    regs.rip = info.entry;
    regs.rsp = 0;
    regs.rdi = 0;
    regs.cr3 = 0;
    if vmm_set_regs(vcpu, &regs).is_err() {
        daemon_abort_start(index, id, vcpu);
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    daemon_activate_start(index, id, handle, vcpu)
}

/// Pauses a running world from the main thread (does not wait for the worker).
fn daemon_pause(id: u64) -> Response {
    let handle = {
        let state = DAEMON.lock();
        let Some(slot) = state.slots.iter().find(|slot| slot.live && slot.id == id) else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        if slot.state != strat9_abi::vmm::state::RUNNING {
            return Response::Error {
                code: STATUS_BAD_STATE,
            };
        }
        slot.handle
    };
    match vmm_pause(handle) {
        Ok(()) => {
            let mut state = DAEMON.lock();
            if let Some(slot) = state
                .slots
                .iter_mut()
                .find(|slot| slot.live && slot.id == id)
            {
                slot.state = strat9_abi::vmm::state::PAUSED;
            }
            log!("[s9vm-vmm] daemon PAUSE id={}", id);
            Response::Ok
        }
        Err(_) => Response::Error {
            code: STATUS_INTERNAL,
        },
    }
}

/// Resumes a paused world and spawns a fresh worker for its vCPU.
fn daemon_resume(id: u64) -> Response {
    let (index, handle, vcpu, tid) = {
        let state = DAEMON.lock();
        let Some(index) = state
            .slots
            .iter()
            .position(|slot| slot.live && slot.id == id)
        else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        let slot = state.slots[index];
        if slot.state != strat9_abi::vmm::state::PAUSED || slot.vcpu == 0 {
            return Response::Error {
                code: STATUS_BAD_STATE,
            };
        }
        (index, slot.handle, slot.vcpu, slot.tid)
    };
    let _ = vcpu;
    if tid != 0 {
        let _ = call::thread_join(tid as usize, None);
    }
    if vmm_resume(handle).is_err() {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    {
        let mut state = DAEMON.lock();
        if let Some(slot) = state.slots.get_mut(index) {
            slot.state = strat9_abi::vmm::state::RUNNING;
            slot.tid = 0;
        }
    }
    if daemon_spawn_worker(index, handle).is_err() {
        let _ = vmm_pause(handle);
        let mut state = DAEMON.lock();
        if let Some(slot) = state.slots.get_mut(index) {
            slot.state = strat9_abi::vmm::state::PAUSED;
        }
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    log!("[s9vm-vmm] daemon RESUME id={}", id);
    Response::Ok
}

/// Stops a running worker, tears down the vCPU/world and frees the slot.
fn daemon_destroy(id: u64) -> Response {
    let (index, handle, vcpu, tid, state) = {
        let state = DAEMON.lock();
        let Some(index) = state
            .slots
            .iter()
            .position(|slot| slot.live && slot.id == id)
        else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        let slot = state.slots[index];
        (index, slot.handle, slot.vcpu, slot.tid, slot.state)
    };
    if vcpu != 0 {
        if state == strat9_abi::vmm::state::RUNNING {
            let _ = vmm_pause(handle);
        }
        if tid != 0 {
            let _ = call::thread_join(tid as usize, None);
        }
        let _ = vmm_destroy_vcpu(vcpu);
    }
    let destroyed = vmm_destroy(handle).is_ok();
    if destroyed {
        let mut state = DAEMON.lock();
        if let Some(slot) = state.slots.get_mut(index) {
            if slot.live && slot.id == id {
                *slot = VmSlot::EMPTY;
            }
        }
        daemon_display_drop_world(id);
        log!("[s9vm-vmm] daemon DESTROY id={}", id);
        Response::Ok
    } else {
        Response::Error {
            code: STATUS_INTERNAL,
        }
    }
}

/// Drains pending console output for a live world (non-blocking).
fn daemon_console_read(id: u64) -> Response {
    let handle = {
        let state = DAEMON.lock();
        let Some(slot) = state.slots.iter().find(|slot| slot.live && slot.id == id) else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        slot.handle
    };
    let mut buf = [0u8; MAX_CONSOLE_READ];
    match vmm_console_output(handle, &mut buf) {
        Ok(count) if count as usize <= MAX_CONSOLE_READ => Response::ConsoleData {
            len: count as u16,
            bytes: buf,
        },
        Ok(_) => Response::Error {
            code: STATUS_INTERNAL,
        },
        Err(Error::NotFound) => Response::Error {
            code: STATUS_NOT_FOUND,
        },
        Err(_) => Response::Error {
            code: STATUS_INTERNAL,
        },
    }
}

/// Queues console input for a live world (non-blocking, may accept short).
fn daemon_console_write(id: u64, bytes: &[u8]) -> Response {
    let handle = {
        let state = DAEMON.lock();
        let Some(slot) = state.slots.iter().find(|slot| slot.live && slot.id == id) else {
            return Response::Error {
                code: STATUS_NOT_FOUND,
            };
        };
        slot.handle
    };
    if bytes.is_empty() {
        return Response::ConsoleWritten { accepted: 0 };
    }
    if bytes.len() > MAX_CONSOLE_WRITE {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    match vmm_console_input(handle, bytes) {
        Ok(accepted) => Response::ConsoleWritten {
            accepted: accepted.min(u16::MAX as u64) as u16,
        },
        Err(Error::NotFound) => Response::Error {
            code: STATUS_NOT_FOUND,
        },
        Err(_) => Response::Error {
            code: STATUS_INTERNAL,
        },
    }
}

// ---------------------------------------------------------------------------
// Display broker (SYS_VMM_DISPLAY_INFO/READ/INPUT, 605..=607)
// ---------------------------------------------------------------------------

/// Page size used for the shared display region mapping.
const DISPLAY_PAGE_SIZE: usize = 4096;
const DISPLAY_PROT_NONE: usize = 0;
const DISPLAY_PROT_READ_WRITE: usize = 3;
const DISPLAY_MAP_PRIVATE: usize = 2;
const DISPLAY_MAP_ANONYMOUS: usize = 0x20;
/// Maximum bytes requested from `SYS_VMM_DISPLAY_READ` per call.
const DISPLAY_READ_CHUNK: usize = 4096;

/// Maps a kernel display syscall error onto a protocol status.
fn map_display_error(error: Error) -> Response {
    Response::Error {
        code: match error {
            Error::NotFound => STATUS_NOT_FOUND,
            Error::Again | Error::Busy => STATUS_BAD_STATE,
            _ => STATUS_INTERNAL,
        },
    }
}

/// Resolves the kernel world handle of a live VM id.
fn daemon_world_handle(id: u64) -> Option<u64> {
    let state = DAEMON.lock();
    state
        .slots
        .iter()
        .find(|slot| slot.live && slot.id == id)
        .map(|slot| slot.handle)
}

/// Releases a daemon-side display region (export handle + mapping).
fn display_region_release(export: usize, region: usize, region_len: usize) {
    if export != 0 {
        let _ = call::handle_close(export);
    }
    if region != 0 {
        let _ = unsafe { call::funmap(region, region_len) };
    }
}

/// Maps a zeroed, page-aligned RW anonymous region exportable by the kernel.
///
/// A one-page PROT_NONE guard is mapped first so the kernel cannot merge this
/// VMA into the preceding one (which would make `mem_region_export` fail).
fn display_region_map(len: usize) -> Option<usize> {
    let len = (len.checked_add(DISPLAY_PAGE_SIZE - 1)?) & !(DISPLAY_PAGE_SIZE - 1);
    let guard = match unsafe {
        strat9_syscall::syscall6(
            number::SYS_MMAP,
            0,
            DISPLAY_PAGE_SIZE,
            DISPLAY_PROT_NONE,
            DISPLAY_MAP_PRIVATE | DISPLAY_MAP_ANONYMOUS,
            0,
            0,
        )
    } {
        Ok(addr) if addr != 0 => Some(addr),
        _ => None,
    };
    let mapped = unsafe {
        strat9_syscall::syscall6(
            number::SYS_MMAP,
            0,
            len,
            DISPLAY_PROT_READ_WRITE,
            DISPLAY_MAP_PRIVATE | DISPLAY_MAP_ANONYMOUS,
            0,
            0,
        )
    };
    if let Some(guard) = guard {
        let _ = unsafe { call::funmap(guard, DISPLAY_PAGE_SIZE) };
    }
    let addr = mapped.ok()?;
    if addr == 0 {
        return None;
    }
    // Anonymous mmap is lazy; fault/zero every page so export succeeds.
    // SAFETY: fresh RW anonymous mapping of `len` bytes owned by this daemon.
    unsafe {
        core::ptr::write_bytes(addr as *mut u8, 0, len);
    }
    Some(addr)
}

/// Copies the kernel dirty rectangles into protocol rectangles.
fn display_rects_from(info: &display::VmmDisplayInfo) -> ([DisplayRect; DISPLAY_MAX_RECTS], usize) {
    let mut rects = [DisplayRect::ZERO; DISPLAY_MAX_RECTS];
    let count = (info.rect_count as usize).min(DISPLAY_MAX_RECTS);
    for (i, rect) in rects.iter_mut().take(count).enumerate() {
        let src = info.rects[i];
        *rect = DisplayRect {
            x: src.x,
            y: src.y,
            width: src.width,
            height: src.height,
        };
    }
    (rects, count)
}

/// `DisplayInfo`: snapshot kernel display metadata and drain dirty rects.
fn daemon_display_info(id: u64) -> Response {
    let Some(handle) = daemon_world_handle(id) else {
        return Response::Error {
            code: STATUS_NOT_FOUND,
        };
    };
    let mut info = display::VmmDisplayInfo::ZERO;
    if let Err(error) = display::vmm_display_info(handle, &mut info) {
        return map_display_error(error);
    }
    let (rects, count) = display_rects_from(&info);
    Response::DisplayInfo {
        mode: info.mode as u8,
        format: info.format as u8,
        flags: info.flags as u8,
        reserved: 0,
        seq: info.seq,
        width: info.width,
        height: info.height,
        stride: info.stride,
        cursor_x: info.cursor_x,
        cursor_y: info.cursor_y,
        rect_count: count as u8,
        rects,
    }
}

/// `DisplayRead`: read up to [`MAX_DISPLAY_READ`] surface bytes from the world.
fn daemon_display_read(
    id: u64,
    seq: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    offset: u32,
) -> Response {
    let Some(handle) = daemon_world_handle(id) else {
        return Response::Error {
            code: STATUS_NOT_FOUND,
        };
    };
    let request = display::VmmDisplayReadRequest {
        abi_version: display::DISPLAY_ABI_VERSION,
        seq,
        x,
        y,
        width,
        height,
        offset,
        reserved: 0,
    };
    let mut buf = [0u8; MAX_DISPLAY_READ];
    match display::vmm_display_read(handle, &request, &mut buf) {
        Ok(n) if n as usize <= MAX_DISPLAY_READ => Response::DisplayData {
            seq,
            len: n as u16,
            bytes: buf,
        },
        Ok(_) => Response::Error {
            code: STATUS_INTERNAL,
        },
        Err(error) => map_display_error(error),
    }
}

/// `DisplayInput`: forward up to [`MAX_DISPLAY_EVENTS`] decoded input events.
fn daemon_display_input(id: u64, events: &[u8]) -> Response {
    if events.len() % DISPLAY_EVENT_LEN != 0
        || events.len() > MAX_DISPLAY_EVENTS * DISPLAY_EVENT_LEN
    {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    let Some(handle) = daemon_world_handle(id) else {
        return Response::Error {
            code: STATUS_NOT_FOUND,
        };
    };
    let count = events.len() / DISPLAY_EVENT_LEN;
    if count == 0 {
        return Response::DisplayWritten { accepted: 0 };
    }
    let mut decoded = [display::VmmDisplayInputEvent::default(); MAX_DISPLAY_EVENTS];
    for (i, slot) in decoded.iter_mut().take(count).enumerate() {
        let base = i * DISPLAY_EVENT_LEN;
        let Some(event) = display::decode_input_event(&events[base..base + DISPLAY_EVENT_LEN])
        else {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        };
        *slot = event;
    }
    match display::vmm_display_input(handle, &decoded[..count]) {
        Ok(accepted) => Response::DisplayWritten {
            accepted: accepted.min(u16::MAX as u64) as u16,
        },
        Err(error) => map_display_error(error),
    }
}

/// `DisplayOpen`: map and export a shared region, grant it to the webadmin
/// port owner, and record the session.
fn daemon_display_open(id: u64, port_path: &str) -> Response {
    let Some(handle) = daemon_world_handle(id) else {
        return Response::Error {
            code: STATUS_NOT_FOUND,
        };
    };
    {
        let state = DAEMON.lock();
        if state.sessions.iter().any(|s| s.live && s.id == id) {
            return Response::Error {
                code: STATUS_ALREADY_EXISTS,
            };
        }
        if !state.sessions.iter().any(|s| !s.live) {
            return Response::Error { code: STATUS_LIMIT };
        }
    }
    let port = match call::ipc_connect(port_path.as_bytes()) {
        Ok(port) => port,
        Err(error) => return map_display_error(error),
    };
    let region_len = DISPLAY_REGION_MAX_LEN as usize;
    let Some(region) = display_region_map(region_len) else {
        let _ = call::handle_close(port);
        return Response::Error { code: STATUS_LIMIT };
    };
    let export = match call::mem_region_export(region) {
        Ok(export) => export,
        Err(_) => {
            let _ = call::handle_close(port);
            let _ = unsafe { call::funmap(region, region_len) };
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    };
    let client_handle = match call::handle_grant_to(export, port, number::CAP_RIGHT_READ) {
        Ok(handle) => handle,
        Err(error) => {
            let _ = call::handle_close(port);
            display_region_release(export, region, region_len);
            return map_display_error(error);
        }
    };
    let _ = call::handle_close(port);
    let mut info = display::VmmDisplayInfo::ZERO;
    if let Err(error) = display::vmm_display_info(handle, &mut info) {
        display_region_release(export, region, region_len);
        return map_display_error(error);
    }
    let mode = info.mode as u8;
    let format = info.format as u8;
    {
        // SAFETY: live RW mapping owned by this session, released on failure.
        let bytes = unsafe { core::slice::from_raw_parts_mut(region as *mut u8, region_len) };
        let mut header = DisplayRegionHeader::EMPTY;
        header.mode = mode;
        header.format = format;
        header.flags = DISPLAY_FLAG_FULL as u16
            | ((info.flags as u8) & (DISPLAY_FLAG_CURSOR | DISPLAY_FLAG_ABSOLUTE)) as u16;
        header.seq = info.seq;
        header.width = info.width;
        header.height = info.height;
        header.stride = info.stride;
        header.cursor_x = info.cursor_x;
        header.cursor_y = info.cursor_y;
        header.rect_count = 0;
        if write_region_header(bytes, &header).is_err() {
            display_region_release(export, region, region_len);
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    let session = {
        let mut state = DAEMON.lock();
        let Some(index) = state.sessions.iter().position(|s| !s.live) else {
            drop(state);
            display_region_release(export, region, region_len);
            return Response::Error { code: STATUS_LIMIT };
        };
        state.next_session = state.next_session.wrapping_add(1);
        if state.next_session == 0 {
            state.next_session = 1;
        }
        let session = state.next_session;
        state.sessions[index] = DisplaySession {
            live: true,
            id,
            session,
            world: handle,
            region,
            region_len,
            export,
            seq: info.seq,
            mode,
            format,
            width: info.width,
            height: info.height,
            stride: info.stride,
            full_pending: true,
            absolute: (info.flags as u8 & DISPLAY_FLAG_ABSOLUTE) != 0,
        };
        session
    };
    Response::DisplayOpened {
        session,
        region_handle: client_handle as u64,
        region_len: DISPLAY_REGION_MAX_LEN,
        mode,
        format,
        seq: info.seq,
        width: info.width,
        height: info.height,
        stride: info.stride,
        cursor_x: info.cursor_x,
        cursor_y: info.cursor_y,
    }
}

/// `DisplaySync`: pull dirty surface rectangles into the shared region and
/// rewrite its header.
fn daemon_display_sync(id: u64, session_id: u32) -> Response {
    let sess = {
        let state = DAEMON.lock();
        match state
            .sessions
            .iter()
            .find(|s| s.live && s.id == id && s.session == session_id)
        {
            Some(sess) => *sess,
            None => {
                return Response::Error {
                    code: STATUS_NOT_FOUND,
                };
            }
        }
    };
    let mut info = display::VmmDisplayInfo::ZERO;
    if let Err(error) = display::vmm_display_info(sess.world, &mut info) {
        return map_display_error(error);
    }
    let mode = info.mode as u8;
    let format = info.format as u8;
    let kflags =
        info.flags as u8 & (DISPLAY_FLAG_CURSOR | DISPLAY_FLAG_FULL | DISPLAY_FLAG_ABSOLUTE);
    let absolute = (kflags & DISPLAY_FLAG_ABSOLUTE) != 0;
    let (mut rects, count) = display_rects_from(&info);
    let geometry_changed = mode != sess.mode
        || format != sess.format
        || info.width != sess.width
        || info.height != sess.height
        || info.stride != sess.stride;
    let full = geometry_changed || (kflags & DISPLAY_FLAG_FULL) != 0 || sess.full_pending;
    if mode != DISPLAY_MODE_OFF
        && (info.width > DISPLAY_MAX_WIDTH || info.height > DISPLAY_MAX_HEIGHT)
    {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    let has_surface = mode != DISPLAY_MODE_OFF && info.width > 0 && info.height > 0;
    if full {
        rects = [DisplayRect::ZERO; DISPLAY_MAX_RECTS];
        if has_surface {
            rects[0] = DisplayRect {
                x: 0,
                y: 0,
                width: info.width,
                height: info.height,
            };
        }
    }
    let mut flags = kflags;
    if full {
        flags |= DISPLAY_FLAG_FULL;
    }
    let rect_count = if full {
        if has_surface {
            1
        } else {
            0
        }
    } else {
        count
    };
    let unchanged = !full && count == 0 && info.seq == sess.seq && absolute == sess.absolute;
    if !unchanged {
        if sess.region == 0 || sess.region_len < DISPLAY_REGION_HEADER as usize {
            return Response::Error {
                code: STATUS_BAD_STATE,
            };
        }
        // SAFETY: live RW mapping owned by this session until DisplayClose.
        let region =
            unsafe { core::slice::from_raw_parts_mut(sess.region as *mut u8, sess.region_len) };
        let bpp: usize = match mode {
            DISPLAY_MODE_TEXT => 2,
            DISPLAY_MODE_PIXELS => 4,
            _ => 0,
        };
        if bpp != 0 {
            for rect in rects.iter().take(rect_count) {
                let rx = rect.x.min(info.width);
                let ry = rect.y.min(info.height);
                let rw = rect.width.min(info.width.saturating_sub(rx));
                let rh = rect.height.min(info.height.saturating_sub(ry));
                if rw == 0 || rh == 0 {
                    continue;
                }
                let row_bytes = rw as usize * bpp;
                for row in 0..rh {
                    let sy = ry + row;
                    let dst = DISPLAY_REGION_HEADER as usize
                        + ((sy as usize) * (info.width as usize) + rx as usize) * bpp;
                    if dst
                        .checked_add(row_bytes)
                        .map_or(true, |end| end > sess.region_len)
                    {
                        return Response::Error {
                            code: STATUS_INTERNAL,
                        };
                    }
                    let mut done = 0usize;
                    while done < row_bytes {
                        let want = (row_bytes - done).min(DISPLAY_READ_CHUNK);
                        let request = display::VmmDisplayReadRequest {
                            abi_version: display::DISPLAY_ABI_VERSION,
                            seq: info.seq,
                            x: rx,
                            y: sy,
                            width: rw,
                            height: 1,
                            offset: done as u32,
                            reserved: 0,
                        };
                        let slice = &mut region[dst + done..dst + done + want];
                        match display::vmm_display_read(sess.world, &request, slice) {
                            Ok(n) if n as usize > 0 && n as usize <= want => {
                                done += n as usize;
                            }
                            Ok(_) => {
                                return Response::Error {
                                    code: STATUS_INTERNAL,
                                };
                            }
                            Err(error) => return map_display_error(error),
                        }
                    }
                }
            }
        }
        let mut header = DisplayRegionHeader::EMPTY;
        header.mode = mode;
        header.format = format;
        header.flags = flags as u16;
        header.seq = info.seq;
        header.width = info.width;
        header.height = info.height;
        header.stride = info.stride;
        header.cursor_x = info.cursor_x;
        header.cursor_y = info.cursor_y;
        header.rect_count = rect_count as u32;
        header.rects = rects;
        if write_region_header(region, &header).is_err() {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        let mut state = DAEMON.lock();
        if let Some(slot) = state
            .sessions
            .iter_mut()
            .find(|s| s.live && s.id == id && s.session == session_id)
        {
            slot.seq = info.seq;
            slot.mode = mode;
            slot.format = format;
            slot.width = info.width;
            slot.height = info.height;
            slot.stride = info.stride;
            slot.full_pending = false;
            slot.absolute = absolute;
        }
    }
    Response::DisplaySynced {
        mode,
        format,
        flags,
        rect_count: rect_count as u8,
        seq: info.seq,
        width: info.width,
        height: info.height,
        stride: info.stride,
        cursor_x: info.cursor_x,
        cursor_y: info.cursor_y,
        rects,
    }
}

/// `DisplayClose`: release a session (idempotent).
fn daemon_display_close(id: u64, session_id: u32) -> Response {
    let removed = {
        let mut state = DAEMON.lock();
        let Some(index) = state
            .sessions
            .iter()
            .position(|s| s.live && s.id == id && s.session == session_id)
        else {
            return Response::Ok;
        };
        let sess = state.sessions[index];
        state.sessions[index] = DisplaySession::EMPTY;
        sess
    };
    display_region_release(removed.export, removed.region, removed.region_len);
    Response::Ok
}

/// Releases every display session owned by a destroyed world.
fn daemon_display_drop_world(id: u64) {
    let mut dropped = [DisplaySession::EMPTY; MAX_DISPLAY_SESSIONS];
    let mut count = 0usize;
    {
        let mut state = DAEMON.lock();
        for slot in state.sessions.iter_mut() {
            if slot.live && slot.id == id {
                if count < MAX_DISPLAY_SESSIONS {
                    dropped[count] = *slot;
                    count += 1;
                }
                *slot = DisplaySession::EMPTY;
            }
        }
    }
    for sess in dropped.iter().take(count) {
        display_region_release(sess.export, sess.region, sess.region_len);
    }
}

/// Decodes one IPC payload and dispatches the request.
fn daemon_handle_request(payload: &[u8]) -> Response {
    if payload.len() < HEADER_LEN {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    let header = match Header::decode(&payload[..HEADER_LEN]) {
        Ok(header) => header,
        Err(_) => {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    };
    let total = HEADER_LEN + header.payload_len as usize;
    if total > payload.len() || total > MAX_PAYLOAD {
        return Response::Error {
            code: STATUS_INTERNAL,
        };
    }
    let request = match Request::decode(&payload[..total]) {
        Ok(request) => request,
        Err(DecodeError::InvalidName | DecodeError::InvalidPath) => {
            return Response::Error {
                code: STATUS_INVALID_NAME,
            };
        }
        Err(_) => {
            return Response::Error {
                code: STATUS_INTERNAL,
            };
        }
    };
    match request {
        Request::List => daemon_list(),
        Request::Create { name } => daemon_create(name),
        Request::Destroy { id } => daemon_destroy(id),
        Request::Start { id, image } => daemon_start(id, false, image),
        Request::Pause { id } => daemon_pause(id),
        Request::Resume { id } => daemon_resume(id),
        Request::ConsoleRead { id } => daemon_console_read(id),
        Request::ConsoleWrite { id, bytes } => daemon_console_write(id, bytes),
        Request::DisplayInfo { id } => daemon_display_info(id),
        Request::DisplayRead {
            id,
            seq,
            x,
            y,
            width,
            height,
            offset,
        } => daemon_display_read(id, seq, x, y, width, height, offset),
        Request::DisplayInput { id, events } => daemon_display_input(id, events),
        Request::DisplayOpen { id, port_path } => daemon_display_open(id, port_path),
        Request::DisplaySync { id, session } => daemon_display_sync(id, session),
        Request::DisplayClose { id, session } => daemon_display_close(id, session),
    }
}

/// Encodes and sends the response to the last received message.
fn daemon_reply(msg: &IpcMessage, response: Response) {
    let mut reply = IpcMessage::new(IpcMessage::REPLY_MSG_TYPE);
    reply.sender = msg.sender;
    if response.encode(&mut reply.payload).is_ok() {
        let _ = call::ipc_reply(&reply);
    }
}

/// Creates the IPC port and binds `/srv/s9vm/vmm` with bounded retries.
fn daemon_bind() -> Option<usize> {
    const RETRIES: usize = 20;
    let mut port = None;
    for attempt in 0..RETRIES {
        match call::ipc_create_port(0) {
            Ok(handle) => {
                port = Some(handle);
                break;
            }
            Err(_) => daemon_backoff(attempt),
        }
    }
    let port = port?;
    for attempt in 0..RETRIES {
        if call::ipc_bind_port(port, DAEMON_PATH).is_ok() {
            return Some(port);
        }
        daemon_backoff(attempt);
    }
    None
}

fn daemon_backoff(attempt: usize) {
    for _ in 0..(64 * (attempt + 1)) {
        let _ = call::sched_yield();
    }
}

/// Selftest console image name and expected banner/probe bytes.
const SELFTEST_CONSOLE_NAME: &[u8] = b"console";
const SELFTEST_CONSOLE_IMAGE: &[u8] = b"console";
const SELFTEST_BANNER: &[u8] = b"s9vm-console-image: ready\n";
const SELFTEST_PROBE: &[u8] = b"s9vm-echo-probe";
/// Bounded polling for console output: wall-clock and iteration cap.
const SELFTEST_CONSOLE_TIMEOUT_MS: u64 = 5000;
const SELFTEST_CONSOLE_MAX_POLLS: usize = 100_000;
const SELFTEST_CONSOLE_SEEN_MAX: usize = 256;

fn bytes_contain(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Drains console output until `needle` appears or the bounded poll expires.
fn selftest_console_wait_for(id: u64, needle: &[u8]) -> bool {
    let mut seen = [0u8; SELFTEST_CONSOLE_SEEN_MAX];
    let mut seen_len = 0usize;
    let started = monotonic_ms();
    for _ in 0..SELFTEST_CONSOLE_MAX_POLLS {
        match daemon_console_read(id) {
            Response::ConsoleData { len, bytes } => {
                let n = len as usize;
                if n > MAX_CONSOLE_READ {
                    return false;
                }
                if n > 0 {
                    if seen_len + n > seen.len() {
                        let drop = (seen_len + n - seen.len()).min(seen_len);
                        seen.copy_within(drop..seen_len, 0);
                        seen_len -= drop;
                    }
                    let keep = n.min(seen.len());
                    seen[seen_len..seen_len + keep].copy_from_slice(&bytes[n - keep..n]);
                    seen_len += keep;
                    if bytes_contain(&seen[..seen_len], needle) {
                        return true;
                    }
                }
            }
            _ => return false,
        }
        if started != 0 && monotonic_ms().saturating_sub(started) > SELFTEST_CONSOLE_TIMEOUT_MS {
            return false;
        }
        let _ = call::sched_yield();
    }
    false
}

/// Drives one world through the whole lifecycle before serving clients. A
/// PAUSE that does not stop the RUN hangs RESUME on the join, failing the gate.
fn daemon_selftest() -> bool {
    let send = |request: Request| {
        let mut payload = [0u8; MAX_PAYLOAD];
        match request.encode(&mut payload) {
            Ok(len) => daemon_handle_request(&payload[..len]),
            Err(_) => Response::Error {
                code: STATUS_INTERNAL,
            },
        }
    };
    let ok = |response: Response| matches!(response, Response::Ok);
    let spin_ok = match send(Request::Create { name: b"selftest" }) {
        Response::Created { id } => {
            let mut passed = ok(daemon_start(id, true, b""));
            for _ in 0..2 {
                daemon_backoff(8);
                passed = passed && ok(send(Request::Pause { id }));
                passed = passed && ok(send(Request::Resume { id }));
            }
            daemon_backoff(8);
            // Destroy a running world, whatever happened above, to leave no slot behind.
            let destroyed = ok(send(Request::Destroy { id }));
            passed && destroyed && !ok(send(Request::Destroy { id }))
        }
        _ => false,
    };
    let console_ok = match send(Request::Create {
        name: SELFTEST_CONSOLE_NAME,
    }) {
        Response::Created { id } => {
            let mut passed = false;
            if ok(send(Request::Start {
                id,
                image: SELFTEST_CONSOLE_IMAGE,
            })) {
                let banner = selftest_console_wait_for(id, SELFTEST_BANNER);
                let wrote = matches!(
                    send(Request::ConsoleWrite {
                        id,
                        bytes: SELFTEST_PROBE,
                    }),
                    Response::ConsoleWritten { accepted } if accepted as usize == SELFTEST_PROBE.len()
                );
                let echo = wrote && selftest_console_wait_for(id, SELFTEST_PROBE);
                passed = banner && wrote && echo;
            }
            let destroyed = ok(send(Request::Destroy { id }));
            passed && destroyed && !ok(send(Request::Destroy { id }))
        }
        _ => false,
    };
    log!(
        "[s9vm-vmm] daemon selftest console {}",
        if console_ok { "PASS" } else { "FAIL" }
    );
    spin_ok && console_ok
}

/// Serves `/srv/s9vm/vmm` forever. Returns only when the port cannot be bound.
fn run_daemon() {
    let Some(port) = daemon_bind() else {
        log!("[s9vm-vmm] daemon: cannot bind {}", "/srv/s9vm/vmm");
        return;
    };
    let verdict = if daemon_selftest() { "PASS" } else { "FAIL" };
    log!("[s9vm-vmm] daemon selftest {}", verdict);
    log!("[s9vm-vmm] daemon listening on /srv/s9vm/vmm");
    let mut msg = IpcMessage::new(0);
    loop {
        match call::ipc_recv(port, &mut msg) {
            Ok(_) => {
                let response = daemon_handle_request(&msg.payload);
                daemon_reply(&msg, response);
            }
            Err(Error::Interrupted) => continue,
            Err(_) => {
                let _ = call::sched_yield();
            }
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("s9vm-vmm", info);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    let code = run();
    // The daemon is the service: start it even when the boot guest attempt
    // failed so dependents never time out on /srv/s9vm/vmm.
    run_daemon();
    call::exit(code);
}
