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

//! s9vm : in-kernel emulation of a minimal guest device set.
//!
//! Every access a guest makes to the legacy PIC pair, to the local APIC page
//! or to the I/O APIC page causes a VM exit. Reporting those exits to policy
//! would move the whole device model into the ABI, cost two world switches per
//! interrupt acknowledgement, and let a guest drive the host scheduling with
//! device traffic. The kernel therefore keeps a small model of these devices
//! and *replays* the faulting instruction: the guest never observes the exit.
//!
//! # Contents
//!
//! - [`PhysMemory`]: the only side effect of the module (physical memory
//! access); the kernel uses the higher-half direct map, the tests a byte
//! vector;
//! - [`MemoryView`]: guest-linear and guest-physical reads/writes, built on the
//! two page-table walks ([`walk_second_level`], [`walk_guest`]);
//! - [`GuestContext`]: the few vCPU facts the replay needs (general registers,
//! instruction pointer, `CR3`, paging state);
//! - [`Devices`]: the modeled devices;
//! - [`handle_exit`]: the entry point, called once per exit, which returns
//! whether the exit was fully consumed.
//!
//! Everything here is pure apart from `PhysMemory`: page walks, instruction
//! replay and device behaviour are all covered by host tests. The kernel
//! supplies `PhysMemory` and `GuestContext` (see `machine.rs`).
//!
//! # Graphical console devices
//!
//! The devices wired here target v1's x86 16/32-bit BIOS guests: Bochs VBE on
//! `0x1CE`/`0x1CF` (fixed LFB at [`vbe::LFB_BASE`]) and the PS/2 mouse behind
//! the 8042. virtio-gpu and two virtio-input personalities (keyboard and
//! tablet) are exposed to Linux guests in phase 4. Windows, UEFI and OVMF are
//! out of scope for v1; phase 0 (boot/HLT and the VGA 16-bit fix) is on
//! another branch.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    apic::{reg as apic_reg, x2apic, LocalApic, TSC_DEADLINE_MSR},
    decode::{self, Decoded, MemoryAccess, PortAccess, StringAccess, StringOp},
    dma::{self, Dma},
    exit::ExitClass,
    fdc::{self, FloppyController},
    fwcfg::{self, FwCfg},
    hpet::{self, Hpet},
    ioapic::{IoApic, PIN_COUNT},
    keyboard::KeyboardController,
    msr::MsrModel,
    pci::{self, PciHostBridge},
    pic::Pic,
    pit::{self, Pit},
    rtc::{self, CmosRtc},
    system::{cr8_to_tpr, decode_cr8_access, tpr_to_cr8, Cr8Access, SystemControl},
    uart::{self, Uart},
    vga::Vga,
    virtio,
    virtio::QueueMemory,
    virtio_balloon::VirtioBalloon,
    virtio_blk::VirtioBlk,
    virtio_console::VirtioConsole,
    virtio_net::VirtioNet,
    virtio_rng::VirtioRng,
    virtio_vsock::VirtioVsock,
};

// Declared under `emulate` so host test crates that include `emulate.rs` via
// `#[path]` pick them up automatically; re-exported at `s9vm::vbe` etc.
#[path = "vbe.rs"]
pub mod vbe;
#[path = "virtio_gpu.rs"]
pub mod virtio_gpu;
#[path = "virtio_input.rs"]
pub mod virtio_input;

use vbe::Vbe;
use virtio_gpu::VirtioGpu;
use virtio_input::VirtioInput;

/// Page size of the second-level and guest page tables.
pub const PAGE_SIZE: u64 = 4096;
/// Page offset mask.
const PAGE_OFFSET_MASK: u64 = PAGE_SIZE - 1;
/// Bits of an EPT (second-level) table entry holding the physical address.
const EPT_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Physical address mask for a 2 MiB EPT entry.
const EPT_2M_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000;
/// Physical address mask for a 1 GiB EPT entry.
const EPT_1G_ADDR_MASK: u64 = 0x000F_FFFF_C000_0000;
/// Bits of a guest table entry holding the physical address.
const GUEST_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Physical address mask for a 2 MiB guest page.
const GUEST_2M_ADDR_MASK: u64 = 0x000F_FFFF_FFE0_0000;
/// Physical address mask for a 1 GiB guest page.
const GUEST_1G_ADDR_MASK: u64 = 0x000F_FFFF_C000_0000;
/// Large-page bit of a PDPTE/PDE.
const LARGE_PAGE: u64 = 1 << 7;
/// Present bit of a guest table entry.
const GUEST_PRESENT: u64 = 1 << 0;
/// Maximum guest physical address width covered (48 bits).
const MAX_GPA: u64 = 1 << 48;

/// Read permission bit of an EPT/NPT second-level entry (EPT bit 0).
const EPT_READ: u64 = 1 << 0;
/// Write permission bit of an EPT/NPT second-level entry (EPT bit 1).
const EPT_WRITE: u64 = 1 << 1;

/// Device-state blob identifier used in world snapshots.
pub const DEVICE_STATE_ID: u32 = 1;
/// Base of the local APIC page in the conventional guest memory map.
pub const APIC_BASE: u64 = 0xFEE0_0000;
/// Base of the I/O APIC page in the conventional guest memory map.
pub const IOAPIC_BASE: u64 = 0xFEC0_0000;
/// Base of the virtio console transport page (virtio-mmio layout).
pub const CONSOLE_BASE: u64 = 0xFEB0_0000;
/// Base of the virtio block transport page (virtio-mmio layout).
pub const BLK_BASE: u64 = 0xFEB0_1000;
/// Interrupt vector used to signal the block device.
pub const BLK_IRQ_VECTOR: u8 = 0x22;
/// Base of the virtio network transport page (virtio-mmio layout).
pub const NET_BASE: u64 = 0xFEB0_2000;
/// Interrupt vector used to signal the network device.
pub const NET_IRQ_VECTOR: u8 = 0x23;
/// Base of the virtio entropy transport page (virtio-mmio layout).
pub const RNG_BASE: u64 = 0xFEB0_3000;
/// Interrupt vector used to signal the entropy device.
pub const RNG_IRQ_VECTOR: u8 = 0x24;
/// Base of the virtio balloon transport page (virtio-mmio layout).
pub const BALLOON_BASE: u64 = 0xFEB0_4000;
/// Interrupt vector used to signal the balloon device.
pub const BALLOON_IRQ_VECTOR: u8 = 0x25;
/// Base of the virtio vsock transport page (virtio-mmio layout).
pub const VSOCK_BASE: u64 = 0xFEB0_5000;
/// Interrupt vector used to signal the vsock device.
pub const VSOCK_IRQ_VECTOR: u8 = 0x26;
/// Base of the virtio-gpu transport page (virtio-mmio layout, phase 4).
pub const GPU_BASE: u64 = 0xFEB0_6000;
/// Interrupt vector used to signal virtio-gpu.
pub const GPU_IRQ_VECTOR: u8 = 0x27;
/// Base of the virtio-input keyboard transport page (virtio-mmio layout).
pub const INPUT_KEYBOARD_BASE: u64 = 0xFEB0_7000;
/// Interrupt vector used to signal the virtio-input keyboard.
pub const INPUT_KEYBOARD_IRQ_VECTOR: u8 = 0x29;
/// Base of the virtio-input tablet transport page (virtio-mmio layout).
pub const INPUT_TABLET_BASE: u64 = 0xFEB0_8000;
/// Interrupt vector used to signal the virtio-input tablet.
pub const INPUT_TABLET_IRQ_VECTOR: u8 = 0x2A;
/// I/O APIC line wired to the console.
pub const CONSOLE_IRQ_LINE: usize = 16;
/// I/O APIC line wired to the block device.
pub const BLK_IRQ_LINE: usize = 17;
/// I/O APIC line wired to the network device.
pub const NET_IRQ_LINE: usize = 18;
/// I/O APIC line wired to the entropy device.
pub const RNG_IRQ_LINE: usize = 20;
/// I/O APIC line wired to the balloon device.
pub const BALLOON_IRQ_LINE: usize = 21;
/// I/O APIC line wired to the vsock device.
pub const VSOCK_IRQ_LINE: usize = 22;
/// I/O APIC line wired to virtio-gpu.
pub const GPU_IRQ_LINE: usize = 23;
/// I/O APIC line wired to the virtio-input keyboard.
pub const INPUT_KEYBOARD_IRQ_LINE: usize = 24;
/// I/O APIC line wired to the virtio-input tablet.
pub const INPUT_TABLET_IRQ_LINE: usize = 25;
/// Interrupt vector used to signal the console.
///
/// The virtio-mmio transport does not define its own interrupt: the platform
/// wires the device to an interrupt line. Until the policy layer routes device
/// lines through the I/O APIC, the kernel uses a fixed vector, which keeps the
/// device usable by a driver that programs the corresponding IDT entry.
pub const CONSOLE_IRQ_VECTOR: u8 = 0x21;
/// First and last MSR of the x2APIC window (`0x800..=0x8FF`).
pub const X2APIC_MSR_FIRST: u32 = 0x800;
pub const X2APIC_MSR_LAST: u32 = 0x8FF;

/// Base of the legacy PIC ports.
pub const PIC_BASE_PORT: u16 = 0x20;
/// POST/delay diagnostic port: writes are discarded, reads return zero.
pub const POST_PORT: u16 = 0x80;
/// QEMU debug console port (`-debugcon`): SeaBIOS' `dprintf` output.
pub const DEBUG_PORT: u16 = 0x402;
/// Fixed capacity of the debug-console ring. Old bytes are overwritten.
pub const DEBUG_CON_CAPACITY: usize = 16 * 1024;

/// Interrupt vector the I/O APIC delivers for the 8254 timer line.
pub const PIT_IRQ_VECTOR: u8 = 0x20;
/// Interrupt vector the I/O APIC delivers for the COM1 line.
pub const UART_IRQ_VECTOR: u8 = 0x24;
/// Interrupt vector the I/O APIC delivers for the RTC line.
pub const RTC_IRQ_VECTOR: u8 = 0x28;
/// Dedicated platform GSI used for HPET comparator events.
pub const HPET_IRQ_LINE: usize = 19;
/// Interrupt vector the I/O APIC delivers for the HPET line.
pub const HPET_IRQ_VECTOR: u8 = 0x30;

/// Global system interrupt an ISA interrupt line is wired to.
///
/// The MADT's interrupt source overrides describe the non-identity wiring
/// (notably `IRQ0 -> GSI2` for the 8254 cascade); every other line is
/// identity-mapped. Raising a device line on the I/O APIC must use the GSI,
/// not the ISA number, or a guest that follows the firmware tables never
/// receives the interrupt.
pub fn isa_gsi(irq: u8) -> usize {
    for entry in &super::acpi::ISA_OVERRIDES {
        if entry.irq_source == irq {
            return entry.gsi as usize;
        }
    }
    usize::from(irq)
}

/// ISA interrupt line wired to a global system interrupt.
///
/// Inverse of [`isa_gsi`]: a device raises a *pin* (a GSI) and the 8259 pair is
/// programmed with the *ISA IRQ* numbers, so the model needs the reverse
/// mapping to drive both interrupt controllers. GSIs above the ISA range
/// (16..) have no 8259 line and return `None`.
pub fn gsi_isa_irq(gsi: usize) -> Option<u8> {
    for entry in &super::acpi::ISA_OVERRIDES {
        if entry.gsi as usize == gsi {
            return Some(entry.irq_source);
        }
    }
    if gsi < 16 {
        Some(gsi as u8)
    } else {
        None
    }
}

/// Emulation error. Any error means "not emulated here": the caller reports
/// the exit to policy, exactly as if this module did not exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmuError {
    /// The access targets memory that cannot be translated.
    Unmapped,
    /// The instruction could not be fetched or decoded.
    BadInstruction,
    /// The instruction, port or device is outside the modeled subset.
    Unsupported,
}

/// Physical memory access used by the page walks and the instruction replay.
///
/// Implementations must be safe to call with any physical address obtained
/// from a table walk: the kernel maps the whole physical address space in the
/// higher-half direct map, and the tests back it with a byte vector.
pub trait PhysMemory {
    /// Copies `out.len()` bytes from `phys` into `out`.
    fn read_bytes(&mut self, phys: u64, out: &mut [u8]) -> bool;
    /// Reads a little-endian 64-bit value.
    fn read_u64(&mut self, phys: u64) -> Option<u64> {
        let mut bytes = [0u8; 8];
        if self.read_bytes(phys, &mut bytes) {
            Some(u64::from_le_bytes(bytes))
        } else {
            None
        }
    }
    /// Copies `bytes` to `phys`.
    fn write_bytes(&mut self, phys: u64, bytes: &[u8]) -> bool;
}

/// Walks the second-level (EPT) tables and returns the host-physical address
/// backing `gpa`, with the size of the page that mapped it.
///
/// `ept_root` is the `EPT_POINTER` value: only bits 51:12 are significant for
/// the walk (the low bits carry the memory type, the walk length and the
/// accessed/dirty policy).
pub fn walk_second_level<M: PhysMemory + ?Sized>(
    memory: &mut M,
    ept_root: u64,
    gpa: u64,
) -> Option<(u64, u64)> {
    walk_second_level_with_access(memory, ept_root, gpa, EPT_READ)
}

/// Walks the second-level tables requiring `required` permissions at every
/// level (EPT/NPT permissions are the AND of every level's bits).
fn walk_second_level_with_access<M: PhysMemory + ?Sized>(
    memory: &mut M,
    ept_root: u64,
    gpa: u64,
    required: u64,
) -> Option<(u64, u64)> {
    if gpa >= MAX_GPA {
        return None;
    }
    let table = ept_root & EPT_ADDR_MASK;

    let entry = memory.read_u64(table + index(gpa, 39) * 8)?;
    if entry & required == 0 {
        return None;
    }
    let table = entry & EPT_ADDR_MASK;

    let entry = memory.read_u64(table + index(gpa, 30) * 8)?;
    if entry & required == 0 {
        return None;
    }
    if entry & LARGE_PAGE != 0 {
        // 1 GiB page: the whole address is taken from this entry.
        return Some(((entry & EPT_1G_ADDR_MASK) | (gpa & 0x3FFF_FFFF), 1 << 30));
    }
    let table = entry & EPT_ADDR_MASK;

    let entry = memory.read_u64(table + index(gpa, 21) * 8)?;
    if entry & required == 0 {
        return None;
    }
    if entry & LARGE_PAGE != 0 {
        // 2 MiB page.
        return Some((entry & EPT_2M_ADDR_MASK | (gpa & 0x1F_FFFF), 1 << 21));
    }
    let table = entry & EPT_ADDR_MASK;

    let entry = memory.read_u64(table + index(gpa, 12) * 8)?;
    if entry & required == 0 {
        return None;
    }
    Some((
        (entry & EPT_ADDR_MASK) | (gpa & PAGE_OFFSET_MASK),
        PAGE_SIZE,
    ))
}

/// Walks the guest page tables and returns the guest-physical address for the
/// linear address `linear`.
///
/// `cr3` is the guest `CR3` (its low 12 bits are ignored); `ept_root` is used
/// to reach the guest tables, which are themselves guest-physical. Returning
/// `None` means the guest access cannot be resolved. When the guest has
/// paging disabled, the linear address *is* the physical address and the
/// caller must not use this function (see [`MemoryView`]).
pub fn walk_guest<M: PhysMemory + ?Sized>(
    memory: &mut M,
    ept_root: u64,
    cr3: u64,
    linear: u64,
) -> Option<u64> {
    if !is_canonical_linear(linear) {
        return None;
    }
    let table = cr3 & EPT_ADDR_MASK;
    let entry = read_physical_u64(memory, ept_root, table + index(linear, 39) * 8)?;
    if entry & GUEST_PRESENT == 0 {
        return None;
    }
    let table = entry & GUEST_ADDR_MASK;

    let entry = read_physical_u64(memory, ept_root, table + index(linear, 30) * 8)?;
    if entry & GUEST_PRESENT == 0 {
        return None;
    }
    if entry & LARGE_PAGE != 0 {
        return Some((entry & GUEST_1G_ADDR_MASK) | (linear & 0x3FFF_FFFF));
    }
    let table = entry & GUEST_ADDR_MASK;

    let entry = read_physical_u64(memory, ept_root, table + index(linear, 21) * 8)?;
    if entry & GUEST_PRESENT == 0 {
        return None;
    }
    if entry & LARGE_PAGE != 0 {
        return Some((entry & GUEST_2M_ADDR_MASK) | (linear & 0x1F_FFFF));
    }
    let table = entry & GUEST_ADDR_MASK;

    let entry = read_physical_u64(memory, ept_root, table + index(linear, 12) * 8)?;
    if entry & GUEST_PRESENT == 0 {
        return None;
    }
    Some((entry & GUEST_ADDR_MASK) | (linear & PAGE_OFFSET_MASK))
}

/// True when `linear` is canonical for 4-level paging (48-bit).
const fn is_canonical_linear(linear: u64) -> bool {
    let upper = linear >> 47;
    upper == 0 || upper == 0x1_FFFF
}

/// Reads a 64-bit value at a guest-physical address.
fn read_physical_u64<M: PhysMemory + ?Sized>(
    memory: &mut M,
    ept_root: u64,
    gpa: u64,
) -> Option<u64> {
    let (hpa, _) = walk_second_level(memory, ept_root, gpa & !0x7)?;
    memory.read_u64(hpa)
}

/// Page-table index of `address` at `shift` (39, 30, 21 or 12).
const fn index(address: u64, shift: u32) -> u64 {
    (address >> shift) & 0x1FF
}

static DEFAULT_PORTS: [AtomicU64; 1024] = [const { AtomicU64::new(0) }; 1024];
static DEFAULT_MMIO: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

/// First time an unmodelled port is reported, limited to one log per port.
pub fn first_default_port(port: u16) -> bool {
    let word = (port >> 6) as usize;
    let bit = 1u64 << (port & 63);
    DEFAULT_PORTS[word].fetch_or(bit, Ordering::Relaxed) & bit == 0
}

/// First time an unmodelled MMIO page is reported.
pub fn first_default_mmio(gpa: u64) -> bool {
    let page = ((gpa >> 12) & 0xFFF) as usize;
    let word = page >> 6;
    let bit = 1u64 << (page & 63);
    DEFAULT_MMIO[word].fetch_or(bit, Ordering::Relaxed) & bit == 0
}

/// Machine profile selecting the default device policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineProfile {
    /// Historical ELF guests: unknown exits go to policy.
    Direct,
    /// PC profile: unknown ports/MMIO read all ones, writes ignored.
    Pc,
}

/// The vCPU facts the replay needs.
///
/// Register indices follow the x86 encoding order: `0` = RAX, `1` = RCX,
/// `2` = RDX, `3` = RBX, `4` = RSP, `5` = RBP, `6` = RSI, `7` = RDI, then
/// `8..=15` = R8..R15.
pub trait GuestContext {
    /// Reads a general-purpose register.
    fn gpr(&self, register: u8) -> u64;
    /// Writes a general-purpose register.
    fn set_gpr(&mut self, register: u8, value: u64);
    /// Guest instruction pointer.
    fn rip(&self) -> u64;
    /// Sets the guest instruction pointer.
    fn set_rip(&mut self, rip: u64);
    /// Guest `CR3`.
    fn cr3(&self) -> u64;
    /// True if guest paging is active (long mode with `CR0.PG` set).
    fn paging(&self) -> bool;

    /// Guest `RFLAGS`. The direction flag drives string-I/O addressing.
    fn rflags(&self) -> u64 {
        0
    }

    /// Base of the `ES` segment (destination of `INS`).
    fn es_base(&self) -> u64 {
        0
    }

    /// Base of the `DS` segment (source of `OUTS`).
    fn ds_base(&self) -> u64 {
        0
    }

    /// Base of the `CS` segment (instruction fetch).
    fn cs_base(&self) -> u64 {
        0
    }

    /// True when the code segment defaults to 16-bit operands/addresses.
    fn default_16bit(&self) -> bool {
        false
    }

    /// Per-vCPU MSR shadow model, when the caller provides one.
    ///
    /// The default is `None`, which makes replayed `RDMSR`/`WRMSR` exits
    /// unhandleable (`Ok(false)`): the caller must then report them to policy.
    /// A caller that omits the model can never let an unmodelled guest MSR
    /// write reach the host MSR file, because the MSR bitmap intercepts all
    /// writes and this path fails closed.
    fn msr_model(&mut self) -> Option<&mut MsrModel> {
        None
    }
    /// Queues `#GP(0)` for the next entry; false when unsupported.
    fn inject_general_protection(&mut self) -> bool {
        false
    }
    /// Host TSC used to virtualise `IA32_TSC`.
    fn host_tsc(&self) -> u64 {
        0
    }
    /// Reports an unknown or rejected MSR access.
    fn note_unknown_msr(&mut self, _msr: u32) {}
    /// Active machine profile.
    fn profile(&self) -> MachineProfile {
        MachineProfile::Direct
    }
    /// Reports a read/write of an unmodelled port.
    fn note_default_port(&mut self, _port: u16, _write: bool, _size: u8) {}
    /// Reports a read/write of an unmodelled MMIO address.
    fn note_default_mmio(&mut self, _gpa: u64, _write: bool, _size: u8) {}
}

/// A window on guest memory.
///
/// Linear addresses go through the guest page tables when paging is active;
/// physical addresses go through the second-level tables. Accesses crossing a
/// page boundary are split, so an instruction fetch near the end of a page is
/// still valid.
pub struct MemoryView<'a> {
    memory: &'a mut dyn PhysMemory,
    ept_root: u64,
    cr3: u64,
    paging: bool,
}

impl<'a> MemoryView<'a> {
    /// Builds a view. `ept_root` is the `EPT_POINTER` value of the vCPU.
    pub fn new(memory: &'a mut dyn PhysMemory, ept_root: u64, cr3: u64, paging: bool) -> Self {
        Self {
            memory,
            ept_root,
            cr3,
            paging,
        }
    }

    /// Translates a linear address to a guest-physical address.
    pub fn translate_gpa(&mut self, linear: u64) -> Option<u64> {
        if self.paging {
            walk_guest(self.memory, self.ept_root, self.cr3, linear)
        } else {
            Some(linear)
        }
    }

    /// Returns true when every page of a linear byte range translates for a
    /// guest read (guest and second-level tables, read permission).
    pub fn linear_range_valid(&mut self, linear: u64, len: u64) -> bool {
        self.linear_range_valid_access(linear, len, EPT_READ)
    }

    /// Returns true when every page of a linear byte range translates for a
    /// guest write (guest and second-level tables, write permission).
    pub fn linear_write_range_valid(&mut self, linear: u64, len: u64) -> bool {
        self.linear_range_valid_access(linear, len, EPT_WRITE)
    }

    fn linear_range_valid_access(&mut self, linear: u64, len: u64, required: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = linear.checked_add(len) else {
            return false;
        };
        let mut address = linear;
        loop {
            let Some(gpa) = self.translate_gpa(address) else {
                return false;
            };
            if walk_second_level_with_access(self.memory, self.ept_root, gpa, required).is_none() {
                return false;
            }
            let page_remaining = PAGE_SIZE - (address & PAGE_OFFSET_MASK);
            if page_remaining >= end - address {
                return true;
            }
            address += page_remaining;
        }
    }

    /// Translates a linear address to a host-physical address for `required`
    /// second-level permissions.
    fn translate_access(&mut self, linear: u64, required: u64) -> Option<u64> {
        let gpa = self.translate_gpa(linear)?;
        let (hpa, _) = walk_second_level_with_access(self.memory, self.ept_root, gpa, required)?;
        Some(hpa)
    }

    /// Translates a linear address to a host-physical address for a read.
    fn translate(&mut self, linear: u64) -> Option<u64> {
        self.translate_access(linear, EPT_READ)
    }

    /// Reads `out.len()` bytes starting at a linear address.
    pub fn read(&mut self, linear: u64, out: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < out.len() {
            let Some(address) = linear.checked_add(done as u64) else {
                return false;
            };
            let Some(hpa) = self.translate(address) else {
                return false;
            };
            let chunk = core::cmp::min(
                out.len() - done,
                (PAGE_SIZE - (address & PAGE_OFFSET_MASK)) as usize,
            );
            if !self.memory.read_bytes(hpa, &mut out[done..done + chunk]) {
                return false;
            }
            done += chunk;
        }
        true
    }

    /// Writes `bytes` starting at a linear address.
    pub fn write(&mut self, linear: u64, bytes: &[u8]) -> bool {
        let mut done = 0usize;
        while done < bytes.len() {
            let Some(address) = linear.checked_add(done as u64) else {
                return false;
            };
            let Some(hpa) = self.translate_access(address, EPT_WRITE) else {
                return false;
            };
            let chunk = core::cmp::min(
                bytes.len() - done,
                (PAGE_SIZE - (address & PAGE_OFFSET_MASK)) as usize,
            );
            if !self.memory.write_bytes(hpa, &bytes[done..done + chunk]) {
                return false;
            }
            done += chunk;
        }
        true
    }

    /// Reads `out.len()` bytes at a guest-physical address.
    pub fn read_physical(&mut self, gpa: u64, out: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < out.len() {
            let Some(address) = gpa.checked_add(done as u64) else {
                return false;
            };
            let Some((hpa, _)) = walk_second_level(self.memory, self.ept_root, address) else {
                return false;
            };
            let chunk = core::cmp::min(
                out.len() - done,
                (PAGE_SIZE - (address & PAGE_OFFSET_MASK)) as usize,
            );
            if !self.memory.read_bytes(hpa, &mut out[done..done + chunk]) {
                return false;
            }
            done += chunk;
        }
        true
    }

    /// Writes `bytes` at a guest-physical address.
    pub fn write_physical(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        let mut done = 0usize;
        while done < bytes.len() {
            let Some(address) = gpa.checked_add(done as u64) else {
                return false;
            };
            let Some((hpa, _)) =
                walk_second_level_with_access(self.memory, self.ept_root, address, EPT_WRITE)
            else {
                return false;
            };
            let chunk = core::cmp::min(
                bytes.len() - done,
                (PAGE_SIZE - (address & PAGE_OFFSET_MASK)) as usize,
            );
            if !self.memory.write_bytes(hpa, &bytes[done..done + chunk]) {
                return false;
            }
            done += chunk;
        }
        true
    }

    /// Fetches and decodes the instruction at the guest instruction pointer.
    fn fetch(&mut self, guest: &dyn GuestContext) -> Result<Decoded, EmuError> {
        let ip = guest.rip();
        // Instruction fetch is `CS.base + IP` in real and 16-bit protected
        // mode. SeaBIOS' 16-bit code runs with `CS.base = 0xF0000`, so reading
        // at RIP alone would decode bytes from the wrong address.
        let linear = guest.cs_base().wrapping_add(ip);
        let mut bytes = [0u8; decode::MAX_INSTRUCTION];
        if !self.read(linear, &mut bytes) {
            return Err(EmuError::Unmapped);
        }
        // The decoder's `next_rip` is an IP offset, not a linear address.
        decode::decode_with_default_16bit(
            &bytes,
            ip,
            |register| guest.gpr(register),
            guest.default_16bit(),
        )
        .map_err(|_| EmuError::BadInstruction)
    }
}

/// Returns the VGA window offset for a guest-physical address inside
/// `A0000-AFFFF`.
fn vga_aperture_offset(gpa: u64) -> Option<u32> {
    let offset = gpa.checked_sub(VGA_APERTURE_BASE)?;
    (offset < VGA_APERTURE_LEN).then_some(offset as u32)
}

/// Executes one decoded `MOVS`/`STOS` memory instruction, routing accesses in
/// the VGA `A0000-AFFFF` aperture through the 8-bit VGA model and other
/// accesses through guest physical memory.
///
/// Address and counter width follow the architectural address size: 16 bits
/// in real/16-bit protected mode, 32 bits with `0x67` in 64-bit mode, 64 bits
/// otherwise. The direction flag selects increment/decrement. A repeated
/// instruction stops after [`MAX_STRING_ITERATIONS`] elements and leaves `RIP`
/// on the instruction when `RCX != 0` so the next exit resumes it; on a memory
/// fault it also leaves `RIP` on the instruction and returns `false` after
/// committing only the elements that completed. Returns `true` when the exit
/// was consumed (at least the first iteration touched VGA, or `RCX == 0`).
pub fn execute_string_memory(
    devices: &mut Devices,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    access: &StringAccess,
) -> bool {
    if !matches!(access.size, 1 | 2 | 4 | 8) {
        return false;
    }
    let address_bits = if guest.default_16bit() {
        if access.address_size_override {
            32
        } else {
            16
        }
    } else if access.address_size_override {
        32
    } else {
        64
    };
    let mask = address_mask(address_bits);
    let size = access.size;
    let source_base = guest.ds_base();
    let dest_base = guest.es_base();
    let mut si = guest.gpr(6) & mask;
    let mut di = guest.gpr(7) & mask;
    let mut count = if access.repeat { guest.gpr(1) & mask } else { 1 };
    let negative = guest.rflags() & (1 << 10) != 0;
    let step = if negative {
        -i64::from(size)
    } else {
        i64::from(size)
    };

    // Reject a non-VGA string edge before mutating any state. The EPT exit
    // is only ours when this instruction actually reaches the VGA window.
    if access.repeat && count == 0 {
        guest.set_rip(access.next_rip);
        return true;
    }
    let source_vga =
        access.op == StringOp::Movs && linear_touches_vga(view, source_base, si, size);
    let dest_vga = linear_touches_vga(view, dest_base, di, size);
    if !source_vga && !dest_vga {
        return false;
    }

    let mut iterations = if access.repeat {
        core::cmp::min(count, MAX_STRING_ITERATIONS)
    } else {
        1
    };
    while iterations != 0 {
        if access.op == StringOp::Movs {
            let Some((value, _)) = read_element_linear(devices, view, source_base, si, size) else {
                return false;
            };
            if write_element_linear(devices, view, dest_base, di, size, value).is_none() {
                return false;
            }
        } else if write_element_linear(devices, view, dest_base, di, size, guest.gpr(0)).is_none()
        {
            return false;
        }
        si = (si as i64).wrapping_add(step) as u64 & mask;
        di = (di as i64).wrapping_add(step) as u64 & mask;
        if access.repeat {
            count -= 1;
            write_address_register(guest, 1, count, address_bits);
        }
        write_address_register(guest, 6, si, address_bits);
        write_address_register(guest, 7, di, address_bits);
        iterations -= 1;
        if access.repeat && count == 0 {
            guest.set_rip(access.next_rip);
            return true;
        }
    }
    if !access.repeat {
        guest.set_rip(access.next_rip);
    }
    true
}

/// Mask for an address/counter width in bits.
const fn address_mask(bits: u8) -> u64 {
    match bits {
        16 => 0xFFFF,
        32 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

/// Updates an address/counter register for the architectural operand width.
/// 32-bit writes zero-extend, 16-bit writes preserve the upper bits.
fn write_address_register(
    guest: &mut dyn GuestContext,
    register: u8,
    value: u64,
    bits: u8,
) {
    match bits {
        16 => {
            let current = guest.gpr(register);
            guest.set_gpr(register, (current & !0xFFFF) | (value & 0xFFFF));
        }
        32 => guest.set_gpr(register, value & 0xFFFF_FFFF),
        _ => guest.set_gpr(register, value),
    }
}

/// True when any byte of one element at `base:index` translates into the VGA
/// aperture. Translation only, no device side effects.
fn linear_touches_vga(
    view: &mut MemoryView<'_>,
    base: u64,
    index: u64,
    size: u8,
) -> bool {
    for offset in 0..u64::from(size) {
        let Some(linear) = base.checked_add(index).and_then(|a| a.checked_add(offset)) else {
            continue;
        };
        if let Some(gpa) = view.translate_gpa(linear) {
            if vga_aperture_offset(gpa).is_some() {
                return true;
            }
        }
    }
    false
}

/// Reads one element byte-by-byte from VGA or guest physical memory.
fn read_element_linear(
    devices: &mut Devices,
    view: &mut MemoryView<'_>,
    base: u64,
    index: u64,
    size: u8,
) -> Option<(u64, bool)> {
    let mut value = 0u64;
    let mut touched_vga = false;
    for offset in 0..u64::from(size) {
        let linear = base.checked_add(index)?.checked_add(offset)?;
        let gpa = view.translate_gpa(linear)?;
        let byte = if let Some(vga_offset) = vga_aperture_offset(gpa) {
            touched_vga = true;
            devices.vga.mem_read(vga_offset)
        } else {
            let mut byte = [0u8; 1];
            if !view.read_physical(gpa, &mut byte) {
                return None;
            }
            byte[0]
        };
        value |= u64::from(byte) << (8 * offset);
    }
    Some((value, touched_vga))
}

/// Writes one element byte-by-byte to VGA or guest physical memory.
fn write_element_linear(
    devices: &mut Devices,
    view: &mut MemoryView<'_>,
    base: u64,
    index: u64,
    size: u8,
    value: u64,
) -> Option<bool> {
    let mut touched_vga = false;
    for offset in 0..u64::from(size) {
        let linear = base.checked_add(index)?.checked_add(offset)?;
        let gpa = view.translate_gpa(linear)?;
        let byte = ((value >> (8 * offset)) & 0xFF) as u8;
        if let Some(vga_offset) = vga_aperture_offset(gpa) {
            touched_vga = true;
            devices.vga.mem_write(vga_offset, byte);
        } else if !view.write_physical(gpa, &[byte]) {
            return None;
        }
    }
    Some(touched_vga)
}

/// Applies one decoded memory access to the VGA aperture byte-by-byte.
///
/// The VGA window is 8-bit: wider accesses are split into little-endian byte
/// lanes at consecutive offsets modulo 64 KiB. Reads go through the normal
/// register-extension path, writes use the immediate/register source.
fn serve_vga_memory(
    devices: &mut Devices,
    guest: &mut dyn GuestContext,
    access: &MemoryAccess,
    gpa: u64,
) -> bool {
    if access.register_size == 0 || !matches!(access.size, 1 | 2 | 4 | 8) {
        return false;
    }
    let Some(base_offset) = vga_aperture_offset(gpa) else {
        return false;
    };
    if access.write {
        let value = access
            .immediate
            .unwrap_or_else(|| guest.gpr(access.register));
        for lane in 0..usize::from(access.size) {
            let offset = base_offset.wrapping_add(lane as u32) & 0xFFFF;
            devices.vga.mem_write(offset, (value >> (8 * lane)) as u8);
        }
    } else {
        let mut value = 0u64;
        for lane in 0..usize::from(access.size) {
            let offset = base_offset.wrapping_add(lane as u32) & 0xFFFF;
            let byte = devices.vga.mem_read(offset);
            value |= u64::from(byte) << (8 * lane);
        }
        write_extended_register(guest, access, value);
    }
    true
}

impl QueueMemory for MemoryView<'_> {
    fn read_gpa(&mut self, gpa: u64, out: &mut [u8]) -> bool {
        self.read_physical(gpa, out)
    }

    fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        self.write_physical(gpa, bytes)
    }

    fn gpa_range_valid(&mut self, gpa: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = gpa.checked_add(len) else {
            return false;
        };
        let mut address = gpa;
        loop {
            if walk_second_level(self.memory, self.ept_root, address).is_none() {
                return false;
            }
            let page_remaining = PAGE_SIZE - (address & PAGE_OFFSET_MASK);
            if page_remaining >= end - address {
                return true;
            }
            address += page_remaining;
        }
    }
}

/// PCI device slots used by the modeled virtio functions (bus 0).
pub const PCI_CONSOLE_SLOT: u8 = 2;
/// PCI slot of the block function.
pub const PCI_BLK_SLOT: u8 = 3;
/// PCI slot of the network function.
pub const PCI_NET_SLOT: u8 = 4;
/// PCI slot of the virtio entropy function (slot 5).
pub const PCI_RNG_SLOT: u8 = 5;
/// PCI slot of the virtio balloon function (slot 6).
pub const PCI_BALLOON_SLOT: u8 = 6;
/// PCI slot of the virtio vsock function (slot 7).
pub const PCI_VSOCK_SLOT: u8 = 7;
/// PCI slot of the virtio-gpu function (slot 8).
pub const PCI_GPU_SLOT: u8 = 8;
/// PCI slot of the virtio-input keyboard function (slot 9).
pub const PCI_INPUT_KEYBOARD_SLOT: u8 = 9;
/// PCI slot of the virtio-input tablet function (slot 10).
pub const PCI_INPUT_TABLET_SLOT: u8 = 10;

/// Device model owned by a world: the chipset devices shared by all its
/// vCPUs. The local APIC is per-vCPU and lives in the vCPU slot; the exit
/// handlers receive it separately.
#[derive(Debug)]
pub struct Devices {
    /// Cascaded 8259A pair.
    pub pic: Pic,
    /// I/O APIC (MMIO page).
    pub ioapic: IoApic,
    /// 8254 programmable interval timer (legacy ports 0x40..=0x43).
    pub pit: Pit,
    /// MC146818 CMOS real-time clock (ports 0x70/0x71).
    pub rtc: CmosRtc,
    /// 16550A serial port, COM1 (ports 0x3F8..=0x3FF).
    pub uart: Uart,
    /// 8042 keyboard controller (ports 0x60/0x64).
    pub keyboard: KeyboardController,
    /// VGA register file and status port (0x3B0..=0x3DF).
    pub vga: Vga,
    /// Bochs VBE DISPI register file (ports 0x1CE/0x1CF) and fixed LFB.
    pub vbe: Vbe,
    /// 8237 DMA controller register files (0x00..=0x0F, 0x81..=0x8F, 0xC0..=0xDF).
    pub dma: Dma,
    /// 82077AA floppy controller and its 1.44 MiB drive.
    pub fdc: FloppyController,
    /// Chipset system-control ports (`0x92` A20, `0xCF9` reset).
    pub system: SystemControl,
    /// QEMU `fw_cfg` selector/data pair.
    pub fw_cfg: FwCfg,
    /// SeaBIOS `dprintf` output captured from the QEMU debug port `0x402`.
    debug_con: [u8; DEBUG_CON_CAPACITY],
    debug_con_head: usize,
    debug_con_len: usize,
    /// PCI host bridge: configuration mechanism #1 and the virtio functions
    /// the guest discovers through it (no MSI generation yet).
    pub pci: PciHostBridge,
    /// High-precision event timer (MMIO page at `0xFED0_0000`).
    pub hpet: Hpet,
    /// Virtio console (MMIO transport page).
    pub console: VirtioConsole,
    /// Virtio block device (MMIO transport page).
    pub blk: VirtioBlk,
    /// Virtio network device (MMIO transport page).
    pub net: VirtioNet,
    /// Virtio entropy device (MMIO transport page).
    pub rng: VirtioRng,
    /// Virtio balloon device (MMIO transport page).
    pub balloon: VirtioBalloon,
    /// Virtio vsock device (MMIO transport page).
    pub vsock: VirtioVsock,
    /// Virtio-gpu 2D device (MMIO transport page, also exposed on PCI).
    pub virtio_gpu: VirtioGpu,
    /// Virtio-input keyboard personality (MMIO transport, also on PCI).
    pub virtio_keyboard: VirtioInput,
    /// Virtio-input tablet personality (MMIO transport, also on PCI).
    pub virtio_tablet: VirtioInput,
    /// Deliver ISA interrupt lines to the 8259 pair only.
    ///
    /// A PC firmware (SeaBIOS, a DOS ROM) installs its `INT 08h`/`INT 0Eh`
    /// handlers and expects the legacy vectors `0x08..=0x0F`. The local-APIC
    /// delivery path reserves vectors below `0x10`, so such a guest needs the
    /// runner to acknowledge the 8259 and inject the programmed vector itself.
    /// When this flag is set, [`set_device_line`] no longer injects the I/O
    /// APIC vector and [`flush_pic`] leaves the request in the `IRR` for the
    /// runner.
    legacy_pic: bool,
    /// One-shot delay before the next legacy IRQ delivery.
    ///
    /// The floppy controller completes a command instantly in the model, while
    /// real hardware takes long enough for SeaBIOS to enter `floppy_wait_irq`
    /// and clear its BDA flag before the interrupt arrives. One preemption
    /// interval of grace reproduces that ordering; the request stays in the
    /// 8259 `IRR` meanwhile.
    legacy_irq_grace: u8,
}

impl Devices {
    /// Creates the device model.
    ///
    /// The I/O APIC redirection table is pre-programmed for the device lines
    /// (`CONSOLE_IRQ_LINE`, `BLK_IRQ_LINE`, `NET_IRQ_LINE`) with the default
    /// vectors and unmasked; the guest may reprogram them, and the kernel
    /// reads the table when a device raises its line.
    pub fn new() -> Self {
        Self::new_with_virtio(true)
    }

    /// Creates the device model of a **legacy PC** with no PCI virtio
    /// functions.
    ///
    /// A real firmware enumerates every PCI function and attaches the drivers
    /// it knows; the s9vm virtio functions are modern virtio-pci devices, but
    /// their BARs and capabilities are not needed to boot a floppy. Keeping
    /// them out of the SeaBIOS world removes an entire probe path from the
    /// firmware boot.
    pub fn new_legacy() -> Self {
        Self::new_with_virtio(false)
    }

    fn new_with_virtio(virtio: bool) -> Self {
        let mut ioapic = IoApic::new(0);
        ioapic.set_pin(CONSOLE_IRQ_LINE, CONSOLE_IRQ_VECTOR, false);
        ioapic.set_pin(BLK_IRQ_LINE, BLK_IRQ_VECTOR, false);
        ioapic.set_pin(NET_IRQ_LINE, NET_IRQ_VECTOR, false);
        ioapic.set_pin(RNG_IRQ_LINE, RNG_IRQ_VECTOR, false);
        ioapic.set_pin(BALLOON_IRQ_LINE, BALLOON_IRQ_VECTOR, false);
        ioapic.set_pin(VSOCK_IRQ_LINE, VSOCK_IRQ_VECTOR, false);
        ioapic.set_pin(GPU_IRQ_LINE, GPU_IRQ_VECTOR, false);
        ioapic.set_pin(INPUT_KEYBOARD_IRQ_LINE, INPUT_KEYBOARD_IRQ_VECTOR, false);
        ioapic.set_pin(INPUT_TABLET_IRQ_LINE, INPUT_TABLET_IRQ_VECTOR, false);
        // Device interrupt lines are level-triggered (virtio asserts until the
        // guest acknowledges the interrupt status): model the trigger mode so
        // the remote-IRR/EOI path is exercised.
        ioapic.set_pin_mode(CONSOLE_IRQ_LINE, CONSOLE_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(BLK_IRQ_LINE, BLK_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(NET_IRQ_LINE, NET_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(RNG_IRQ_LINE, RNG_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(BALLOON_IRQ_LINE, BALLOON_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(VSOCK_IRQ_LINE, VSOCK_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(GPU_IRQ_LINE, GPU_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(
            INPUT_KEYBOARD_IRQ_LINE,
            INPUT_KEYBOARD_IRQ_VECTOR,
            false,
            true,
            false,
        );
        ioapic.set_pin_mode(
            INPUT_TABLET_IRQ_LINE,
            INPUT_TABLET_IRQ_VECTOR,
            false,
            true,
            false,
        );
        // Legacy devices, on the global system interrupts the MADT advertises
        // (IRQ0 -> GSI2 for the 8254 cascade, IRQ4 serial, IRQ8 RTC). A guest
        // that does not reprogram the redirection table still receives them;
        // any real OS overrides these entries with its own policy.
        let pit_pin = isa_gsi(pit::IRQ_LINE);
        ioapic.set_pin_mode(pit_pin, PIT_IRQ_VECTOR, false, false, false);
        let uart_pin = isa_gsi(uart::IRQ_LINE);
        ioapic.set_pin_mode(uart_pin, UART_IRQ_VECTOR, false, true, false);
        let rtc_pin = isa_gsi(rtc::IRQ_LINE);
        ioapic.set_pin_mode(rtc_pin, RTC_IRQ_VECTOR, false, true, false);
        ioapic.set_pin_mode(HPET_IRQ_LINE, HPET_IRQ_VECTOR, false, true, false);
        // Modern virtio-PCI functions are exposed on bus 0 by default for
        // full machines, and their queue engine is bound to the same device
        // models as the legacy virtio-MMIO transports (see `serve_pci_mmio`).
        let mut pci = PciHostBridge::new();
        if virtio {
            let _ = pci.add_virtio(PCI_CONSOLE_SLOT, pci::virtio_device_type::CONSOLE);
            let _ = pci.add_virtio(PCI_BLK_SLOT, pci::virtio_device_type::BLOCK);
            let _ = pci.add_virtio(PCI_NET_SLOT, pci::virtio_device_type::NET);
            let _ = pci.add_virtio(PCI_RNG_SLOT, pci::virtio_device_type::RNG);
            let _ = pci.add_virtio(PCI_BALLOON_SLOT, pci::virtio_device_type::BALLOON);
            let _ = pci.add_virtio(PCI_VSOCK_SLOT, pci::virtio_device_type::VSOCK);
        }
        Self {
            pic: Pic::new(),
            ioapic,
            pit: Pit::new(),
            rtc: CmosRtc::new(),
            uart: Uart::new(),
            keyboard: KeyboardController::new(),
            vga: Vga::new(),
            vbe: Vbe::new(),
            dma: Dma::new(),
            fdc: FloppyController::new(),
            system: SystemControl::new(),
            fw_cfg: FwCfg::new(),
            debug_con: [0; DEBUG_CON_CAPACITY],
            debug_con_head: 0,
            debug_con_len: 0,
            pci,
            hpet: Hpet::new(),
            console: VirtioConsole::new(),
            blk: VirtioBlk::new(64 * 1024),
            net: VirtioNet::new(),
            rng: VirtioRng::new(),
            balloon: VirtioBalloon::new(),
            vsock: VirtioVsock::new(),
            virtio_gpu: VirtioGpu::new(),
            virtio_keyboard: VirtioInput::new_keyboard(),
            virtio_tablet: VirtioInput::new_tablet(),
            legacy_pic: false,
            legacy_irq_grace: 0,
        }
    }

    /// Registers the virtio-gpu and virtio-input PCI functions.
    ///
    /// Kept separate from [`Self::new`] because the host snapshot tests pin the
    /// legacy six-function inventory of a bare `Devices::new()`; [`Machine::new`]
    /// calls this so world machines expose the display/input PCI functions.
    ///
    /// [`Machine::new`]: super::machine::Machine::new
    pub fn add_display_pci(&mut self) {
        let _ = self.pci.add_virtio(PCI_GPU_SLOT, pci::virtio_device_type::GPU);
        let _ = self.pci.add_virtio(
            PCI_INPUT_KEYBOARD_SLOT,
            pci::virtio_device_type::INPUT,
        );
        let _ = self.pci.add_virtio(
            PCI_INPUT_TABLET_SLOT,
            pci::virtio_device_type::INPUT,
        );
    }

    /// Serialises the mutable device state (block disk, RNG generator, balloon
/// page set, legacy peripherals and display/input models) into one opaque
/// blob for snapshot/migration.
///
/// `S9DEVS4` layout: magic `S9DEVS4\0` (8 bytes), length-prefixed blobs for
/// block, RNG and balloon (each carrying its transport, queues, cursors and
/// business state), then extra slice count (u32, 18) and length-prefixed
/// slices: console, net, vsock, hpet, rtc, pic, pit, uart, vga, keyboard,
/// fdc, fw_cfg, ioapic, pci, vbe, virtio-gpu, virtio-keyboard, virtio-tablet.
pub fn snapshot_state(&self) -> Vec<u8> {
    let blobs = [
        self.blk.snapshot_state(),
        self.rng.snapshot_state(),
        self.balloon.snapshot_state(),
    ];
    let extras = [
        self.console.snapshot_state(),
        self.net.snapshot_state(),
        self.vsock.snapshot_state(),
        self.hpet.snapshot_state(),
        self.rtc.snapshot_state(),
        self.pic.snapshot_state(),
        self.pit.snapshot_state(),
        self.uart.snapshot_state(),
        self.vga.snapshot_state(),
        self.keyboard.snapshot_state(),
        self.fdc.snapshot_state(),
        self.fw_cfg.snapshot_state(),
        self.ioapic.snapshot_state(),
        self.pci.snapshot_state(),
        self.vbe.snapshot_state(),
        self.virtio_gpu.snapshot_state(),
        self.virtio_keyboard.snapshot_state(),
        self.virtio_tablet.snapshot_state(),
    ];
    let mut capacity = 8 + 4 + 4;
    for blob in &blobs {
        capacity += 4 + blob.len();
    }
    for extra in &extras {
        capacity += 4 + extra.len();
    }
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(b"S9DEVS4\0");
    for blob in &blobs {
        out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
        out.extend_from_slice(blob);
    }
    out.extend_from_slice(&(extras.len() as u32).to_le_bytes());
    for extra in &extras {
        out.extend_from_slice(&(extra.len() as u32).to_le_bytes());
        out.extend_from_slice(extra);
    }
    out
}

/// Restores a blob produced by [`Self::snapshot_state`].
///
/// Accepts `S9DEVS4` (three device blobs + 18 extra slices) and the legacy
/// `S9DEVS3` format (inline disk/RNG/PFN fields + 14 slices): a legacy blob
/// restores the legacy devices and resets the newer display/input models to
/// their defaults.
pub fn restore_state(&mut self, bytes: &[u8]) -> bool {
        if bytes.len() < 8 {
            return false;
        }
        let backup = self.snapshot_state();
        let restored = match &bytes[..8] {
            b"S9DEVS4\0" => self.restore_s9devs4(&bytes[8..]),
            b"S9DEVS3\0" => self.restore_s9devs3(&bytes[8..]),
            _ => false,
        };
        if !restored {
            // Roll back any device already overwritten by a partial restore.
            let _ = self.restore_s9devs4(&backup[8..]);
        }
        restored
    }

fn restore_s9devs4(&mut self, bytes: &[u8]) -> bool {
    let mut cursor = 0usize;
    let Some(blk_blob) = Self::read_snapshot_blob(bytes, &mut cursor) else {
        return false;
    };
    let Some(rng_blob) = Self::read_snapshot_blob(bytes, &mut cursor) else {
        return false;
    };
    let Some(balloon_blob) = Self::read_snapshot_blob(bytes, &mut cursor) else {
        return false;
    };
    let Some(extra_count) = Self::read_snapshot_u32(bytes, &mut cursor) else {
        return false;
    };
    if extra_count != 18 {
        return false;
    }
    let mut slices: [&[u8]; 18] = [&[]; 18];
    for slot in &mut slices {
        let Some(slice) = Self::read_snapshot_blob(bytes, &mut cursor) else {
            return false;
        };
        *slot = slice;
    }
    if cursor != bytes.len() {
        return false;
    }
    if !self.console.restore_state(slices[0])
        || !self.net.restore_state(slices[1])
        || !self.vsock.restore_state(slices[2])
        || !self.hpet.restore_state(slices[3])
        || !self.rtc.restore_state(slices[4])
        || !self.pic.restore_state(slices[5])
        || !self.pit.restore_state(slices[6])
        || !self.uart.restore_state(slices[7])
        || !self.vga.restore_state(slices[8])
        || !self.keyboard.restore_state(slices[9])
        || !self.fdc.restore_state(slices[10])
        || !self.fw_cfg.restore_state(slices[11])
        || !self.ioapic.restore_state(slices[12])
        || !self.pci.restore_state(slices[13])
        || !self.vbe.restore_state(slices[14])
        || !self.virtio_gpu.restore_state(slices[15])
        || !self.virtio_keyboard.restore_state(slices[16])
        || !self.virtio_tablet.restore_state(slices[17])
    {
        return false;
    }
    self.blk.restore_state(blk_blob)
        && self.rng.restore_state(rng_blob)
        && self.balloon.restore_state(balloon_blob)
}

fn restore_s9devs3(&mut self, bytes: &[u8]) -> bool {
    if bytes.len() < 1 + 4 {
        return false;
    }
    let read_only = bytes[0] != 0;
    let disk_len = u32::from_le_bytes(bytes[1..5].try_into().unwrap_or([0; 4])) as usize;
    let mut cursor = 5usize;
    let Some(disk_end) = cursor.checked_add(disk_len) else {
        return false;
    };
    if disk_end > bytes.len() || disk_len != self.blk.disk().len() {
        return false;
    }
    let disk = &bytes[cursor..disk_end];
    cursor = disk_end;
    if bytes.len() < cursor + 8 + 4 + 8 + 4 {
        return false;
    }
    let rng_state = u64::from_le_bytes(bytes[cursor..cursor + 8].try_into().unwrap_or([0; 8]));
    cursor += 8;
    let rng_completed =
        u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap_or([0; 4]));
    cursor += 4;
    let rng_bytes = u64::from_le_bytes(bytes[cursor..cursor + 8].try_into().unwrap_or([0; 8]));
    cursor += 8;
    let pfn_count =
        u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap_or([0; 4])) as usize;
    cursor += 4;
    let Some(pfn_end) = cursor.checked_add(pfn_count.saturating_mul(4)) else {
        return false;
    };
    if pfn_end + 4 > bytes.len() || pfn_count > super::virtio_balloon::MAX_BALLOONED_PFNS {
        return false;
    }
    let mut pfns = Vec::with_capacity(pfn_count);
    for index in 0..pfn_count {
        let start = cursor + index * 4;
        pfns.push(u32::from_le_bytes(
            bytes[start..start + 4].try_into().unwrap_or([0; 4]),
        ));
    }
    cursor = pfn_end;
    let extra_count =
        u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap_or([0; 4])) as usize;
    cursor += 4;
    if extra_count != 14 {
        return false;
    }
    let mut slices: [&[u8]; 14] = [&[]; 14];
    for slot in &mut slices {
        let Some(slice) = Self::read_snapshot_blob(bytes, &mut cursor) else {
            return false;
        };
        *slot = slice;
    }
    if cursor != bytes.len() {
        return false;
    }
    if !self.console.restore_state(slices[0])
        || !self.net.restore_state(slices[1])
        || !self.vsock.restore_state(slices[2])
        || !self.hpet.restore_state(slices[3])
        || !self.rtc.restore_state(slices[4])
        || !self.pic.restore_state(slices[5])
        || !self.pit.restore_state(slices[6])
        || !self.uart.restore_state(slices[7])
        || !self.vga.restore_state(slices[8])
        || !self.keyboard.restore_state(slices[9])
        || !self.fdc.restore_state(slices[10])
        || !self.fw_cfg.restore_state(slices[11])
        || !self.ioapic.restore_state(slices[12])
        || !self.pci.restore_state(slices[13])
    {
        return false;
    }
    self.vbe = Vbe::new();
    self.virtio_gpu = VirtioGpu::new();
    self.virtio_keyboard = VirtioInput::new_keyboard();
    self.virtio_tablet = VirtioInput::new_tablet();
    self.blk.set_read_only(read_only);
    self.blk.restore_disk(disk);
    self.rng.restore_generator(rng_state, rng_completed, rng_bytes);
    self.balloon.restore_ballooned(&pfns);
    true
}

fn read_snapshot_u32(bytes: &[u8], cursor: &mut usize) -> Option<u32> {
    let end = cursor.checked_add(4)?;
    let value = u32::from_le_bytes(bytes.get(*cursor..end)?.try_into().ok()?);
    *cursor = end;
    Some(value)
}

fn read_snapshot_blob<'a>(bytes: &'a [u8], cursor: &mut usize) -> Option<&'a [u8]> {
    let len = Self::read_snapshot_u32(bytes, cursor)? as usize;
    let end = cursor.checked_add(len)?;
    let slice = bytes.get(*cursor..end)?;
    *cursor = end;
    Some(slice)
}

/// Loads the floppy image the controller serves.
    pub fn load_floppy(&mut self, image: &[u8]) {
        self.fdc.load_image(image);
    }

    /// Registers a `fw_cfg` file for the firmware (for example a VGA option
    /// ROM under `vgaroms/vgabios-stdvga.bin`).
    pub fn add_fw_cfg_file(&mut self, name: &str, data: &[u8]) {
        let _ = self.fw_cfg.add_file(name, data);
    }

    /// Takes the bytes the firmware wrote to the QEMU debug console.
    pub fn drain_debug_con(&mut self) -> Vec<u8> {
        let mut output = Vec::new();
        if output.try_reserve(self.debug_con_len).is_err() {
            return output;
        }
        for offset in 0..self.debug_con_len {
            let index = (self.debug_con_head + offset) % DEBUG_CON_CAPACITY;
            output.push(self.debug_con[index]);
        }
        self.debug_con_head = 0;
        self.debug_con_len = 0;
        output
    }

    /// Appends one debug-console byte without allocating.
    fn push_debug_con(&mut self, byte: u8) {
        if self.debug_con_len < DEBUG_CON_CAPACITY {
            let index = (self.debug_con_head + self.debug_con_len) % DEBUG_CON_CAPACITY;
            self.debug_con[index] = byte;
            self.debug_con_len += 1;
        } else {
            self.debug_con[self.debug_con_head] = byte;
            self.debug_con_head = (self.debug_con_head + 1) % DEBUG_CON_CAPACITY;
        }
    }

    /// Selects legacy 8259 interrupt delivery (see the field documentation).
    pub fn set_legacy_pic(&mut self, enabled: bool) {
        self.legacy_pic = enabled;
    }

    /// True when legacy 8259 delivery is selected.
    pub const fn legacy_pic(&self) -> bool {
        self.legacy_pic
    }

    /// Delays the next legacy IRQ delivery by one preemption interval.
    pub fn defer_legacy_irq(&mut self) {
        self.legacy_irq_grace = 1;
    }

    /// Consumes one legacy-IRQ grace interval. Returns true while delivery
    /// must still be postponed.
    pub fn legacy_irq_deferred(&mut self) -> bool {
        if self.legacy_irq_grace == 0 {
            return false;
        }
        self.legacy_irq_grace = 0;
        true
    }

    /// Re-evaluates every level-triggered device line before guest entry.
    ///
    /// I/O APIC destinations are evaluated against every vCPU. ISA/PIC lines
    /// are also raised in the shared 8259 pair, and a deliverable legacy vector
    /// is injected into `current_apic`. An invalid current index leaves the PIC
    /// request pending for the next valid vCPU instead of panicking.
    /// Level of every emulated device interrupt line.
    fn interrupt_line_states(&self) -> [(usize, bool); 13] {
        [
            (CONSOLE_IRQ_LINE, self.console.interrupt_status() != 0),
            (BLK_IRQ_LINE, self.blk.interrupt_status() != 0),
            (NET_IRQ_LINE, self.net.interrupt_status() != 0),
            (RNG_IRQ_LINE, self.rng.interrupt_status() != 0),
            (BALLOON_IRQ_LINE, self.balloon.interrupt_status() != 0),
            (VSOCK_IRQ_LINE, self.vsock.interrupt_status() != 0),
            (GPU_IRQ_LINE, self.virtio_gpu.interrupt_status() != 0),
            (
                INPUT_KEYBOARD_IRQ_LINE,
                self.virtio_keyboard.interrupt_status() != 0,
            ),
            (
                INPUT_TABLET_IRQ_LINE,
                self.virtio_tablet.interrupt_status() != 0,
            ),
            (HPET_IRQ_LINE, self.hpet.irq_asserted()),
            (isa_gsi(uart::IRQ_LINE), self.uart.irq_asserted()),
            (isa_gsi(rtc::IRQ_LINE), self.rtc.irq_asserted()),
            (isa_gsi(12), self.keyboard.mouse_irq_pending()),
        ]
    }

    /// True when at least one emulated device line is currently asserted.
    ///
    /// The run loop uses this to skip locking every local APIC of the world
    /// when no interrupt can be routed by the device sync.
    pub fn any_interrupt_line_asserted(&self) -> bool {
        self.interrupt_line_states()
            .iter()
            .any(|(_, raised)| *raised)
    }

    pub(crate) fn sync_interrupt_lines(&mut self, apics: &mut [LocalApic], current_apic: usize) {
        let lines = self.interrupt_line_states();
        for (line, asserted) in lines {
            if self.legacy_pic {
                // Legacy firmware owns PIC acknowledgement and injection.
                if let Some(irq) = gsi_isa_irq(line) {
                    if asserted {
                        self.pic.raise(irq);
                    } else {
                        self.pic.lower(irq);
                    }
                }
                continue;
            }
            self.ioapic.route_to_apics(line, asserted, apics);
            let Some(irq) = gsi_isa_irq(line) else {
                continue;
            };
            if asserted {
                self.pic.raise(irq);
                if let Some(apic) = apics.get_mut(current_apic) {
                    flush_pic(self, apic);
                }
            } else {
                self.pic.lower(irq);
            }
        }
    }

    /// True if the port belongs to a device modeled here.
    pub fn handles_port(port: u16) -> bool {
        port_kind(port).is_some()
    }
}

/// True if `port` is one of the PCI configuration mechanism #1 registers.
/// Device class serving one legacy I/O port.
///
/// The kernel classifies an exiting port once, instead of asking every device
/// model in turn whether the port belongs to it. The table is also what keeps
/// the two overlapping legacy ranges unambiguous: the system-control port
/// `0xCF9` lives inside the PCI configuration window and must win.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortKind {
    /// Cascaded 8259A pair.
    Pic,
    /// 8254 programmable interval timer.
    Pit,
    /// MC146818 CMOS clock.
    Rtc,
    /// 16550A serial port.
    Uart,
    /// 8042 keyboard controller.
    Keyboard,
    /// VGA register file.
    Vga,
    /// Bochs VBE DISPI index/data ports.
    Vbe,
    /// 8237 DMA controller pair.
    Dma,
    /// 82077 floppy controller.
    Fdc,
    /// A20 and reset control.
    System,
    /// QEMU firmware configuration interface.
    FwCfg,
    /// PCI configuration mechanism #1.
    Pci,
    /// Platform POST diagnostic port.
    Post,
    /// Firmware debug console port.
    Debug,
}

/// Classifies one legacy I/O port (`None` when no device model serves it).
pub const fn port_kind(port: u16) -> Option<PortKind> {
    match port {
        0x20 | 0x21 | 0xA0 | 0xA1 => Some(PortKind::Pic),
        0x40..=0x43 => Some(PortKind::Pit),
        0x70 | 0x71 => Some(PortKind::Rtc),
        0x3F8..=0x3FF => Some(PortKind::Uart),
        0x60 | 0x64 => Some(PortKind::Keyboard),
        // 0x3B0..=0x3BF (mono) and 0x3C0..=0x3DF (colour) are adjacent.
        0x3B0..=0x3DF => Some(PortKind::Vga),
        0x1CE | 0x1CF => Some(PortKind::Vbe),
        0x00..=0x0F | 0x81..=0x8F | 0xC0..=0xDF => Some(PortKind::Dma),
        0x3F0..=0x3F5 | 0x3F7 => Some(PortKind::Fdc),
        // `0xCF9` is inside the PCI window below: it must be matched first.
        0x92 | 0xCF9 => Some(PortKind::System),
        0x510 | 0x511 => Some(PortKind::FwCfg),
        0xCF8..=0xCFF => Some(PortKind::Pci),
        0x80 => Some(PortKind::Post),
        // QEMU firmware debug console (not the DOS `0xE9` marker port, which
        // the DOS runner intercepts before the device model).
        0x402 => Some(PortKind::Debug),
        _ => None,
    }
}

pub fn handles_pci_port(port: u16) -> bool {
    (pci::CONFIG_ADDRESS..pci::CONFIG_ADDRESS + 4).contains(&port)
        || (pci::CONFIG_DATA..pci::CONFIG_DATA + 4).contains(&port)
}

impl Default for Devices {
    fn default() -> Self {
        Self::new()
    }
}

/// What the execution loop must do before entering the guest to deliver a
/// pending interrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptAction {
    /// A deliverable vector is waiting and the guest is interruptible: inject
    /// it at the next entry.
    Inject,
    /// A deliverable vector is waiting but the guest has interrupts disabled:
    /// arm interrupt-window exiting so the vector is injected as soon as the
    /// guest enables interrupts.
    ArmWindow,
    /// No vector is waiting any more: disarm interrupt-window exiting,
    /// otherwise the processor would exit after every guest instruction.
    DisarmWindow,
    /// Nothing to do.
    None,
}

/// Decides the interrupt-delivery action for one guest entry.
///
/// `pending` is `true` when the local APIC has a deliverable vector,
/// `interruptible` mirrors `RFLAGS.IF`, and `window_armed` tells whether
/// interrupt-window exiting is currently armed.
pub const fn interrupt_action(
    pending: bool,
    interruptible: bool,
    window_armed: bool,
) -> InterruptAction {
    match (pending, interruptible, window_armed) {
        (true, true, _) => InterruptAction::Inject,
        (true, false, _) => InterruptAction::ArmWindow,
        (false, _, true) => InterruptAction::DisarmWindow,
        (false, _, false) => InterruptAction::None,
    }
}

/// "Blocking by STI" bit of `GUEST_INTERRUPTIBILITY_INFO`.
pub const INTERRUPTIBILITY_STI_BLOCKING: u32 = 1 << 0;
/// "Blocking by MOV SS" bit of `GUEST_INTERRUPTIBILITY_INFO`.
pub const INTERRUPTIBILITY_MOV_SS_BLOCKING: u32 = 1 << 1;

/// True if a pending external interrupt can be delivered in this guest state.
///
/// `rflags_if` mirrors `RFLAGS.IF` and `interruptibility` the control-block
/// `GUEST_INTERRUPTIBILITY_INFO` field. Delivery is inhibited while the guest
/// is blocked by `STI` or by `MOV SS`: injecting a vector during that window
/// makes the processor drop it : VM-entry interruption delivery is suppressed,
/// but the vector was already taken out of the APIC, so it is lost. The
/// execution loop must arm interrupt-window exiting instead, so the vector is
/// injected as soon as the shadow clears.
pub const fn interrupt_deliverable(rflags_if: bool, interruptibility: u32) -> bool {
    rflags_if
        && interruptibility & (INTERRUPTIBILITY_STI_BLOCKING | INTERRUPTIBILITY_MOV_SS_BLOCKING)
            == 0
}

/// Tries to consume an exit by replaying the faulting instruction.
///
/// Returns `Ok(true)` when the exit was fully handled and the guest state has
/// been advanced: the caller can resume the guest immediately. `Ok(false)`
/// means the exit is outside the modeled subset and must be reported to
/// policy. An error is treated like `Ok(false)`; it exists so the caller can
/// log why the fast path declined.
pub fn handle_exit(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    class: ExitClass,
    qualification: u64,
    guest_physical_address: u64,
) -> Result<bool, EmuError> {
    handle_exit_with_length(
        devices,
        apic,
        view,
        guest,
        class,
        qualification,
        guest_physical_address,
        0,
    )
}

/// [`handle_exit`] with the instruction length needed by string port I/O.
pub fn handle_exit_with_length(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    class: ExitClass,
    qualification: u64,
    guest_physical_address: u64,
    instruction_length: u32,
) -> Result<bool, EmuError> {
    match class {
        ExitClass::IoPort => handle_port_exit(
            devices,
            apic,
            view,
            guest,
            qualification,
            instruction_length,
        ),
        ExitClass::EptViolation => handle_mmio_exit(
            devices,
            apic,
            view,
            guest,
            qualification,
            guest_physical_address,
        ),
        ExitClass::Msr => handle_msr_exit(apic, devices, view, guest),
        ExitClass::ControlRegister => {
            handle_cr_exit(apic, view, guest, qualification, instruction_length)
        }
        _ => Ok(false),
    }
}

/// Handles a control-register exit that targets CR8 (the architectural view
/// of the local APIC TPR).
///
/// VT-x supplies the GPR and direction in the exit qualification. AMD-V
/// interrupts CR8 reads/writes without that qualification, so when it is
/// absent (or not a CR8 access) the instruction at RIP is decoded instead.
fn handle_cr_exit(
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    qualification: u64,
    instruction_length: u32,
) -> Result<bool, EmuError> {
    if let Some(access) = decode_cr8_access(qualification) {
        let next_rip = guest.rip().wrapping_add(u64::from(instruction_length));
        match access {
            Cr8Access::Read { register } => {
                guest.set_gpr(register, tpr_to_cr8(apic.tpr()));
            }
            Cr8Access::Write { register } => {
                let value = guest.gpr(register);
                apic.mmio_write(apic_reg::TPR, u32::from(cr8_to_tpr(value)));
            }
        }
        guest.set_rip(next_rip);
        return Ok(true);
    }
    let linear = guest.cs_base().wrapping_add(guest.rip());
    let mut bytes = [0u8; decode::MAX_INSTRUCTION];
    if !view.read(linear, &mut bytes) {
        return Ok(false);
    }
    let Some(access) = decode::decode_cr8(&bytes, guest.rip()) else {
        return Ok(false);
    };
    if access.write {
        let value = guest.gpr(access.register);
        apic.mmio_write(apic_reg::TPR, u32::from(cr8_to_tpr(value)));
    } else {
        guest.set_gpr(access.register, tpr_to_cr8(apic.tpr()));
    }
    guest.set_rip(access.next_rip);
    Ok(true)
}

/// Maximum elements moved in one replayed `INS`/`OUTS` instruction.
///
/// A firmware file transfer is at most a few hundred KiB; a guest asking for
/// billions of iterations would stall the host inside a single exit (the run
/// loop only regains control between instructions).
const MAX_STRING_IO_ELEMENTS: u64 = 1 << 20;

/// Base of the legacy VGA 64 KiB aperture (`A0000-AFFFF`).
pub const VGA_APERTURE_BASE: u64 = 0xA0000;
/// Length of the legacy VGA 64 KiB aperture (`A0000-AFFFF`).
pub const VGA_APERTURE_LEN: u64 = 0x10000;
/// Maximum string elements replayed per exit.
///
/// A guest `REP` loop touching the VGA window is restarted on the next exit
/// when this budget is exhausted with `RCX != 0`, so a huge count cannot
/// monopolise the host inside one exit (at most 1024 elements / 8 KiB of
/// qwords per exit).
pub const MAX_STRING_ITERATIONS: u64 = 1024;

/// Handles an I/O instruction exit (`IN`/`OUT`).
fn handle_port_exit(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    qualification: u64,
    instruction_length: u32,
) -> Result<bool, EmuError> {
    // Exit qualification: bits 2:0 = size - 1, bit 3 = direction (1 = IN),
    // bits 5:4 = string/repeated, bits 31:16 = port.
    let string = (qualification >> 4) & 0x1 != 0;
    let repeated = (qualification >> 5) & 0x1 != 0;
    let port = ((qualification >> 16) & 0xFFFF) as u16;
    if string || repeated {
        return handle_string_port(
            devices,
            apic,
            view,
            guest,
            port,
            qualification,
            repeated,
            instruction_length,
        );
    }
    // Some processors/VMM combinations report `rep insb`/`rep insw` with the
    // string bits clear. That quirk is what the firmware file transfer depends
    // on (SeaBIOS reads the VGA ROM through `fw_cfg` with `rep insb`), so the
    // encoding is only inspected for that data port. Every other scalar
    // access is described completely by the exit qualification: inspecting the
    // instruction bytes here would fetch and decode them on every legacy port
    // exit, which is the dominant cost of a DOS boot.
    if port == fwcfg::DATA_PORT {
        let mut op = [0u8; 3];
        if view.read(guest.cs_base().wrapping_add(guest.rip()), &mut op) {
            let mut index = 0usize;
            let rep = op[0] == 0xF3;
            if rep {
                index += 1;
            }
            let mut size = 1u8;
            if index < op.len() && op[index] == 0x66 {
                size = 2;
                index += 1;
            }
            if index < op.len() && matches!(op[index], 0x6C..=0x6F) {
                let is_in = matches!(op[index], 0x6C | 0x6D);
                let synthesized = (qualification & !0x3F)
                    | u64::from(size - 1)
                    | (u64::from(is_in) << 3)
                    | 0x10
                    | if rep { 0x20 } else { 0 };
                return handle_string_port(
                    devices,
                    apic,
                    view,
                    guest,
                    port,
                    synthesized,
                    rep,
                    instruction_length,
                );
            }
        }
    }
    let handled_port = Devices::handles_port(port);
    let size = ((qualification & 0x7) + 1) as u8;
    if !matches!(size, 1 | 2 | 4) {
        return Ok(false);
    }
    let is_in = (qualification >> 3) & 0x1 != 0;
    if instruction_length == 0 {
        // No usable instruction length (some callers synthesise exits): fall
        // back to decoding the instruction so the guest still advances.
        let Decoded::Port(access) = view.fetch(guest)? else {
            return Ok(false);
        };
        if access.port != port || access.size != size || access.write == is_in {
            return Ok(false);
        }
        if handled_port {
            if !serve_port(devices, apic, view, guest, &access) {
                return Ok(false);
            }
        } else if guest.profile() == MachineProfile::Pc {
            if !access.write {
                write_register(
                    guest,
                    access.register,
                    access.size,
                    width_mask(u64::from(size)),
                );
            }
            guest.note_default_port(port, access.write, size);
        } else {
            return Ok(false);
        }
        guest.set_rip(access.next_rip);
        return Ok(true);
    }
    // Scalar IN/OUT always uses the accumulator; the qualification gives the
    // size and direction, so no instruction decode is needed.
    let access = PortAccess {
        port,
        size,
        write: !is_in,
        register: 0,
        next_rip: guest.rip().wrapping_add(u64::from(instruction_length)),
    };
    if !handled_port {
        if guest.profile() != MachineProfile::Pc {
            return Ok(false);
        }
        if !access.write {
            write_register(guest, 0, size, width_mask(u64::from(size)));
        }
        guest.note_default_port(port, access.write, size);
        guest.set_rip(access.next_rip);
        return Ok(true);
    }
    if !serve_port(devices, apic, view, guest, &access) {
        return Ok(false);
    }
    guest.set_rip(access.next_rip);
    Ok(true)
}

/// Handles a repeated or single `INS`/`OUTS` string transfer.
///
/// String port I/O is the transport of the QEMU `fw_cfg` interface: SeaBIOS
/// reads firmware files with `rep insb`, so the replay must move `RCX`
/// elements between the port and `ES:DI`/`DS:SI`, honouring the direction flag.
/// The port itself is served by the normal device model, one element at a
/// time, so side effects (a serial byte, a `fw_cfg` cursor) happen in order.
fn handle_string_port(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    port: u16,
    qualification: u64,
    repeated: bool,
    instruction_length: u32,
) -> Result<bool, EmuError> {
    let handled_port = Devices::handles_port(port);
    if !handled_port && guest.profile() != MachineProfile::Pc {
        return Ok(false);
    }
    let size = ((qualification & 0x7) + 1) as u8;
    if !matches!(size, 1 | 2 | 4) {
        return Ok(false);
    }
    let is_in = (qualification >> 3) & 0x1 != 0;
    if !handled_port {
        guest.note_default_port(port, !is_in, size);
    }
    let mut remaining = if repeated { guest.gpr(1) } else { 1 };
    if remaining > MAX_STRING_IO_ELEMENTS {
        return Ok(false);
    }
    let negative = guest.rflags() & (1 << 10) != 0;
    let step = i64::from(size) * if negative { -1 } else { 1 };
    let base = if is_in {
        guest.es_base()
    } else {
        guest.ds_base()
    };
    let mut index = if is_in { guest.gpr(7) } else { guest.gpr(6) };

    // Prevalidate the complete transfer before consuming a single port byte.
    // This makes a faulting REP INS transactional with respect to device side
    // effects (notably the fw_cfg data cursor).
    if remaining != 0 {
        let width = u64::from(size);
        let Some(total_bytes) = remaining.checked_mul(width) else {
            return Ok(false);
        };
        let start = if negative {
            let Some(back) = remaining.checked_sub(1).and_then(|n| n.checked_mul(width)) else {
                return Ok(false);
            };
            let Some(start) = index.checked_sub(back) else {
                return Ok(false);
            };
            start
        } else {
            index
        };
        let Some(linear) = base.checked_add(start) else {
            return Ok(false);
        };
        let valid = if is_in {
            view.linear_write_range_valid(linear, total_bytes)
        } else {
            view.linear_range_valid(linear, total_bytes)
        };
        if !valid {
            return Ok(false);
        }
    }

    while remaining != 0 {
        let address = base.wrapping_add(index);
        if is_in {
            let value;
            if !handled_port {
                value = width_mask(u64::from(size));
            } else if port == fwcfg::DATA_PORT {
                if size != 1 {
                    restore_string_state(guest, is_in, index, remaining, repeated);
                    return Ok(false);
                }
                value = u64::from(devices.fw_cfg.read_byte());
            } else {
                // `INS` writes the port data to `ES:DI`, not to the
                // accumulator: save it around the device access.
                let previous = guest.gpr(0);
                let access = PortAccess {
                    port,
                    size,
                    write: false,
                    register: 0,
                    next_rip: guest.rip(),
                };
                if !serve_port(devices, apic, view, guest, &access) {
                    restore_string_state(guest, is_in, index, remaining, repeated);
                    return Ok(false);
                }
                value = guest.gpr(0);
                guest.set_gpr(0, previous);
            }
            let bytes = value.to_le_bytes();
            if !view.write(address, &bytes[..usize::from(size)]) {
                // The port byte was already consumed: count this element as
                // transferred so that a retry does not read it twice.
                restore_string_state(
                    guest,
                    is_in,
                    (index as i64).wrapping_add(step) as u64,
                    remaining - 1,
                    repeated,
                );
                return Ok(false);
            }
        } else {
            let mut bytes = [0u8; 8];
            if !view.read(address, &mut bytes[..usize::from(size)]) {
                restore_string_state(guest, is_in, index, remaining, repeated);
                return Ok(false);
            }
            // `OUTS` does not modify the accumulator: the memory value is
            // installed only for the duration of the device access and the
            // previous accumulator is restored afterwards.
            let previous = guest.gpr(0);
            let mask: u64 = match size {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            };
            let value = u64::from_le_bytes(bytes);
            guest.set_gpr(0, (previous & !mask) | (value & mask));
            let access = PortAccess {
                port,
                size,
                write: true,
                register: 0,
                next_rip: guest.rip(),
            };
            let served = !handled_port || serve_port(devices, apic, view, guest, &access);
            guest.set_gpr(0, previous);
            if !served {
                restore_string_state(guest, is_in, index, remaining, repeated);
                return Ok(false);
            }
        }
        index = (index as i64).wrapping_add(step) as u64;
        remaining -= 1;
    }
    if is_in {
        guest.set_gpr(7, index);
    } else {
        guest.set_gpr(6, index);
    }
    if repeated {
        guest.set_gpr(1, 0);
    }
    let length = if instruction_length == 0 {
        2
    } else {
        instruction_length
    };
    guest.set_rip(guest.rip().wrapping_add(u64::from(length)));
    Ok(true)
}

/// Leaves a partially replayed `INS`/`OUTS` in the architectural state of an
/// interrupted `REP`: the index and the remaining count describe exactly what
/// has not been transferred yet, so a retry continues instead of duplicating
/// the port side effects already produced.
fn restore_string_state(
    guest: &mut dyn GuestContext,
    is_in: bool,
    index: u64,
    remaining: u64,
    repeated: bool,
) {
    if is_in {
        guest.set_gpr(7, index);
    } else {
        guest.set_gpr(6, index);
    }
    if repeated {
        guest.set_gpr(1, remaining);
    }
}

/// Applies one decoded port access to the device model.
///
/// Byte-wide legacy devices (8259, 8254, CMOS RTC, 16550) are served here;
/// device interrupt lines are re-evaluated after the access so a guest that
/// unmasks an interrupt sees it without another exit.
fn is_byte_port(kind: PortKind) -> bool {
    matches!(
        kind,
        PortKind::Pic
            | PortKind::Pit
            | PortKind::Rtc
            | PortKind::Uart
            | PortKind::Keyboard
            | PortKind::Vga
            | PortKind::Dma
            | PortKind::Fdc
            | PortKind::System
            | PortKind::Post
            | PortKind::Debug
    )
}

fn serve_wide_bytes(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    access: &PortAccess,
) -> bool {
    let count = access.size as u16;
    for offset in 0..count {
        let Some(kind) = port_kind(access.port.wrapping_add(offset)) else {
            return false;
        };
        if !is_byte_port(kind) {
            return false;
        }
    }
    let original = guest.gpr(access.register);
    if access.write {
        let mut ok = true;
        for offset in 0..count {
            guest.set_gpr(access.register, original >> (8 * u32::from(offset)));
            let byte = PortAccess {
                port: access.port.wrapping_add(offset),
                size: 1,
                write: true,
                register: access.register,
                next_rip: access.next_rip,
            };
            if !serve_port(devices, apic, view, guest, &byte) {
                ok = false;
                break;
            }
        }
        guest.set_gpr(access.register, original);
        ok
    } else {
        let mut value = 0u64;
        for offset in 0..count {
            guest.set_gpr(access.register, 0);
            let byte = PortAccess {
                port: access.port.wrapping_add(offset),
                size: 1,
                write: false,
                register: access.register,
                next_rip: access.next_rip,
            };
            if !serve_port(devices, apic, view, guest, &byte) {
                guest.set_gpr(access.register, original);
                return false;
            }
            value |= (guest.gpr(access.register) & 0xFF) << (8 * u32::from(offset));
        }
        write_register(guest, access.register, access.size, value);
        true
    }
}

fn serve_port(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    access: &PortAccess,
) -> bool {
    // Classify the port once. `handle_port_exit` and `handle_string_port`
    // already called `Devices::handles_port`, so probing every device model
    // again here re-derived the same answer on every legacy exit : the table is
    // now the only source of that decision.
    let kind = match port_kind(access.port) {
        Some(kind) => kind,
        None => return false,
    };
    if access.size > 1 && is_byte_port(kind) {
        return serve_wide_bytes(devices, apic, view, guest, access);
    }
    if kind == PortKind::Pic {
        // The 8259A pair is byte-wide; a wider access is not PC-compatible.
        if access.size != 1 {
            return false;
        }
        if access.write {
            let value = (guest.gpr(access.register) & 0xFF) as u8;
            devices.pic.write(access.port, value);
            // Unmasking a line or ending an interrupt can make a pending
            // request deliverable: re-evaluate the cascade immediately so the
            // guest sees it without waiting for another device event.
            flush_pic(devices, apic);
            deliver_pending_pit(devices, apic);
        } else {
            let Some(value) = devices.pic.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Pit {
        // The 8254 is byte-wide.
        if access.size != 1 {
            return false;
        }
        let offset = u32::from(access.port - pit::BASE_PORT);
        if access.write {
            let value = (guest.gpr(access.register) & 0xFF) as u8;
            devices.pit.write(offset, value);
        } else {
            let value = devices.pit.read(offset);
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Rtc {
        // The CMOS index/data ports are byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.port == rtc::INDEX_PORT {
            if access.write {
                devices
                    .rtc
                    .write_index((guest.gpr(access.register) & 0xFF) as u8);
            } else {
                // The index port is write-only on the real chip.
                write_register(guest, access.register, access.size, 0xFF);
            }
        } else if access.write {
            devices
                .rtc
                .write_data((guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let value = devices.rtc.read_data();
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Uart {
        // COM1 is byte-wide.
        if access.size != 1 {
            return false;
        }
        let offset = u32::from(access.port - uart::BASE_PORT);
        if access.write {
            let value = (guest.gpr(access.register) & 0xFF) as u8;
            devices.uart.write(offset, value);
        } else {
            let value = devices.uart.read(offset);
            write_register(guest, access.register, access.size, u64::from(value));
        }
        // The UART interrupt line is level-triggered: it stays asserted until
        // the driver services the source, so mirror the model's line state.
        set_device_line(
            devices,
            apic,
            isa_gsi(uart::IRQ_LINE),
            devices.uart.irq_asserted(),
        );
        return true;
    }
    if kind == PortKind::Keyboard {
        // The 8042 is byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.write {
            devices
                .keyboard
                .write(access.port, (guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let Some(value) = devices.keyboard.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Vbe {
        // Bochs DISPI is word-wide; accept byte accesses too for old probes.
        if !matches!(access.size, 1 | 2) {
            return false;
        }
        if access.write {
            let value = (guest.gpr(access.register) & 0xFFFF) as u16;
            devices.vbe.port_out(access.port, value);
        } else {
            let value = devices.vbe.port_in(access.port);
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Vga {
        // VGA registers are byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.write {
            devices
                .vga
                .write(access.port, (guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let Some(value) = devices.vga.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Dma {
        // The 8237 register files are byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.write {
            devices
                .dma
                .write(access.port, (guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let Some(value) = devices.dma.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Fdc {
        // The 82077 interface is byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.write {
            let event = devices
                .fdc
                .write(access.port, (guest.gpr(access.register) & 0xFF) as u8);
            match event {
                fdc::FdcEvent::None => {}
                fdc::FdcEvent::Irq => {
                    devices.fdc.take_irq();
                    devices.pic.raise(fdc::IRQ_LINE);
                }
                fdc::FdcEvent::Transfer(transfer) => {
                    perform_floppy_dma(devices, view, transfer);
                    devices.fdc.take_irq();
                    devices.pic.raise(fdc::IRQ_LINE);
                }
            }
        } else {
            let Some(value) = devices.fdc.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::System {
        // The system-control ports are byte-wide.
        if access.size != 1 {
            return false;
        }
        if access.write {
            devices
                .system
                .write(access.port, (guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let Some(value) = devices.system.read(access.port) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::FwCfg {
        if access.port == fwcfg::CTL_PORT {
            // The selector is written with `outw` by SeaBIOS; accept a byte
            // access too, like the QEMU device.
            if access.size > 2 {
                return false;
            }
            if access.write {
                devices
                    .fw_cfg
                    .select((guest.gpr(access.register) & 0xFFFF) as u16);
            } else {
                write_register(
                    guest,
                    access.register,
                    access.size,
                    u64::from(devices.fw_cfg.selector()),
                );
            }
            return true;
        }
        if access.size != 1 {
            return false;
        }
        if access.write {
            devices
                .fw_cfg
                .write_byte((guest.gpr(access.register) & 0xFF) as u8);
        } else {
            let value = devices.fw_cfg.read_byte();
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Pci {
        // Configuration mechanism #1: one 32-bit CAM register and one 32-bit
        // data register. The model also accepts byte and word accesses on the
        // data register (some early probes use them).
        if access.write {
            let value = guest.gpr(access.register) as u32;
            if !devices.pci.io_write(access.port, access.size, value) {
                return false;
            }
            // A configuration write may enable/unmask MSI-X and release
            // pending vectors: deliver them to the local APIC.
            for (address, data) in devices.pci.take_pending_msi() {
                deliver_msi(apic, address, data);
            }
        } else {
            let Some(value) = devices.pci.io_read(access.port, access.size) else {
                return false;
            };
            write_register(guest, access.register, access.size, u64::from(value));
        }
        return true;
    }
    if kind == PortKind::Post {
        // Diagnostic port: writes are discarded, reads return zero.
        if !access.write {
            write_register(guest, access.register, access.size, 0);
        }
        return true;
    }
    if kind == PortKind::Debug {
        // QEMU debug console: keep the firmware's `dprintf` output for the
        // runner diagnostics; reads return zero.
        if access.write {
            devices.push_debug_con((guest.gpr(access.register) & 0xFF) as u8);
        } else {
            write_register(guest, access.register, access.size, 0);
        }
        return true;
    }
    false
}

/// Performs the DMA channel-2 transfer a floppy command requested.
///
/// The controller decoded the CHS parameters and queued its result bytes; the
/// physical transfer is the caller's job. The 8237 channel gives the 24-bit
/// address and the byte count (minus one); a firmware transfer is always
/// sector-aligned and never crosses a 64 KiB boundary, which SeaBIOS verifies
/// before programming the channel.
fn perform_floppy_dma(
    devices: &mut Devices,
    view: &mut MemoryView<'_>,
    transfer: fdc::FdcTransfer,
) {
    let Some(channel) = devices.dma.channel(dma::FLOPPY_CHANNEL) else {
        return;
    };
    let address = channel.physical_address() as u64;
    let capacity = channel
        .remaining()
        .min(u32::from(transfer.sectors) * fdc::SECTOR_SIZE as u32);
    let mut sector = [0u8; fdc::SECTOR_SIZE];
    let mut done: u32 = 0;
    for index in 0..u32::from(transfer.sectors) {
        if done + fdc::SECTOR_SIZE as u32 > capacity {
            break;
        }
        let lba = transfer.lba + u64::from(index);
        let offset = address + u64::from(done);
        let moved = if transfer.write {
            view.read_physical(offset, &mut sector) && devices.fdc.write_sector(lba, &sector)
        } else {
            devices.fdc.read_sector(lba, &mut sector) && view.write_physical(offset, &sector)
        };
        if !moved {
            break;
        }
        done += fdc::SECTOR_SIZE as u32;
    }
    devices.dma.complete(dma::FLOPPY_CHANNEL, done);
}

/// Handles an `RDMSR`/`WRMSR` exit.
///
/// The x2APIC window (`0x800..=0x8FF`) is modeled when the guest actually uses
/// the x2APIC interface: the kernel enables MSR bitmaps for that window, so the
/// exit tells us the guest executed the instruction. `IA32_TSC_DEADLINE`
/// (`0x6E0`) is also routed to the local APIC timer even outside the x2APIC
/// window, because it is the programming interface of the TSC-deadline mode.
/// All other intercepted MSRs are replayed against the per-vCPU [`MsrModel`].
///
/// An unmodelled MSR or an invalid value injects `#GP(0)` and consumes the
/// exit. Only a missing model reports the exit to policy (`Ok(false)`).
///
/// `ECX` holds the MSR number, `EDX:EAX` the value (`rdmsr` writes them).
fn handle_msr_exit(
    apic: &mut LocalApic,
    devices: &mut Devices,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
) -> Result<bool, EmuError> {
    let Decoded::Msr(access) = view.fetch(guest)? else {
        return Ok(false);
    };
    // RCX (encoding order index 1) selects the MSR.
    let msr = guest.gpr(1) as u32;
    let in_x2apic_window = (X2APIC_MSR_FIRST..=X2APIC_MSR_LAST).contains(&msr);
    let is_tsc_deadline = msr == TSC_DEADLINE_MSR;

    if !in_x2apic_window && !is_tsc_deadline {
        if access.write {
            let value = ((guest.gpr(2) & 0xFFFF_FFFF) << 32) | (guest.gpr(0) & 0xFFFF_FFFF);
            let Some(model) = guest.msr_model() else {
                return Ok(false);
            };
            if model.write(msr, value).is_err() {
                guest.note_unknown_msr(msr);
                if !guest.inject_general_protection() {
                    return Ok(false);
                }
                return Ok(true);
            }
            // The caller refreshes the guest state/control block for the
            // returned effect (`MsrWrite`) before the next entry.
        } else {
            let value = {
                let Some(model) = guest.msr_model() else {
                    return Ok(false);
                };
                match model.read(msr) {
                    Ok(value) if msr == super::msr::IA32_TSC => {
                        guest.host_tsc().wrapping_add(value)
                    }
                    Ok(value) => value,
                    Err(_) => {
                        guest.note_unknown_msr(msr);
                        if !guest.inject_general_protection() {
                            return Ok(false);
                        }
                        return Ok(true);
                    }
                }
            };
            write_register(guest, 0, 4, value & 0xFFFF_FFFF);
            write_register(guest, 2, 4, value >> 32);
        }
        guest.set_rip(access.next_rip);
        return Ok(true);
    }

    if in_x2apic_window {
        debug_assert!((X2APIC_MSR_FIRST..=X2APIC_MSR_LAST).contains(&msr));
    }
    let eoi_vector = (access.write && in_x2apic_window && msr == x2apic::EOI)
        .then(|| in_service_vector(apic))
        .flatten();
    if access.write {
        let value = ((guest.gpr(2) & 0xFFFF_FFFF) << 32) | (guest.gpr(0) & 0xFFFF_FFFF);
        if is_tsc_deadline {
            apic.set_tsc_deadline(value);
        } else if !apic.x2apic_write(msr, value) {
            return Ok(false);
        }
    } else {
        let value = if is_tsc_deadline {
            Some(apic.tsc_deadline())
        } else {
            apic.x2apic_read(msr)
        };
        let Some(value) = value else {
            return Ok(false);
        };
        // RDMSR writes EAX and EDX; 32-bit destinations clear their upper half.
        write_register(guest, 0, 4, value & 0xFFFF_FFFF);
        write_register(guest, 2, 4, value >> 32);
    }
    if let Some(vector) = eoi_vector {
        devices
            .ioapic
            .eoi_to_apics(vector, core::slice::from_mut(apic));
        deliver_pending_pit(devices, apic);
    }
    guest.set_rip(access.next_rip);
    Ok(true)
}

/// Handles an EPT violation on a modeled device page.
///
/// The device pages are intentionally *not* mapped in the second-level tables:
/// the violation is what makes the access visible, and the replay below
/// services it from the device model.
fn handle_default_mmio(
    guest: &mut dyn GuestContext,
    access: &MemoryAccess,
    gpa: u64,
) -> bool {
    if access.write {
        guest.note_default_mmio(gpa, true, access.size);
    } else {
        guest.note_default_mmio(gpa, false, access.size);
        write_extended_register(guest, access, width_mask(u64::from(access.size)));
    }
    guest.set_rip(access.next_rip);
    true
}

fn handle_mmio_exit(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    qualification: u64,
    address: u64,
) -> Result<bool, EmuError> {
    // Bit 2 of the qualification is the instruction access (SDM table 28-7:
    // bit 0 read, bit 1 write, bit 2 instruction; bit 3 is the "readable"
    // protection bit, not a fetch indicator). Only data accesses are modeled.
    if (qualification >> 2) & 0x1 != 0 {
        return Ok(false);
    }
    let access = match view.fetch(guest)? {
        Decoded::Memory(access) => access,
        Decoded::String(access) => {
            if vga_aperture_offset(address).is_none() {
                return Ok(false);
            }
            if !execute_string_memory(devices, view, guest, &access) {
                return Ok(false);
            }
            return Ok(true);
        }
        _ => return Ok(false),
    };
    // CMP/TEST probes need architectural flag updates. They are deliberately
    // left to policy rather than performing a device read with wrong flags.
    if access.register_size == 0 {
        return Ok(false);
    }
    let Some(gpa) = view.translate_gpa(access.address) else {
        return Err(EmuError::Unmapped);
    };
    // The exit physical address is authoritative: a violation raised while
    // delivering an exception or interrupt pushes to the stack must not be
    // replayed as the memory operand of the instruction at RIP.
    if gpa != address {
        return Ok(false);
    }
    gpa.checked_add(u64::from(access.size))
        .ok_or(EmuError::Unmapped)?;
    if vga_aperture_offset(gpa).is_some() {
        if !serve_vga_memory(devices, guest, &access, gpa) {
            return Ok(false);
        }
        guest.set_rip(access.next_rip);
        return Ok(true);
    }
    let Some(page) = device_page(gpa) else {
        // A PCI function BAR is not a fixed device page: resolve the translated
        // guest-physical address through the bridge's live placement map.
        if !serve_pci_mmio(devices, apic, view, guest, &access, gpa) {
            if guest.profile() == MachineProfile::Pc {
                return Ok(handle_default_mmio(guest, &access, gpa));
            }
            return Ok(false);
        }
        guest.set_rip(access.next_rip);
        return Ok(true);
    };
    // The HPET has 64-bit registers: serve it before the 32-bit merge path.
    if page == DevicePage::Hpet {
        if !serve_hpet(devices, apic, guest, &access, gpa) {
            return Ok(false);
        }
        guest.set_rip(access.next_rip);
        return Ok(true);
    }
    // Only plain register/memory transfers of 1, 2 or 4 bytes are modeled.
    if !matches!(access.size, 1 | 2 | 4) {
        return Ok(false);
    }
    if !serve_mmio(devices, apic, view, guest, page, &access, gpa) {
        return Ok(false);
    }
    guest.set_rip(access.next_rip);
    Ok(true)
}

/// Applies one decoded memory access to the high-precision event timer.
///
/// The model exposes 32- and 64-bit registers; an unaligned access or any other
/// width is outside the subset and is reported to policy.
fn serve_hpet(
    devices: &mut Devices,
    apic: &mut LocalApic,
    guest: &mut dyn GuestContext,
    access: &MemoryAccess,
    gpa: u64,
) -> bool {
    let offset = (gpa - hpet::BASE_GPA) as u16;
    if gpa % u64::from(access.size) != 0 {
        return false;
    }
    let handled = if access.write {
        let value = access
            .immediate
            .unwrap_or_else(|| guest.gpr(access.register));
        devices.hpet.write(offset, access.size, value)
    } else {
        let Some(value) = devices.hpet.read(offset, access.size) else {
            return false;
        };
        write_extended_register(guest, access, value);
        true
    };
    if handled {
        set_device_line(devices, apic, HPET_IRQ_LINE, devices.hpet.irq_asserted());
    }
    handled
}

/// Applies one decoded memory access to a PCI function BAR.
///
/// The access must be naturally aligned for its size: the configuration and
/// transport windows are made of 32-bit registers, and a misaligned access is
/// outside the modeled subset (the exit is reported to policy).
/// Backing device model of a virtio-PCI function on bus 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PciVirtioTarget {
    Console,
    Blk,
    Net,
    Rng,
    Balloon,
    Vsock,
    Gpu,
    InputKeyboard,
    InputTablet,
}

fn pci_virtio_target(slot: u8) -> Option<PciVirtioTarget> {
    match slot {
        PCI_CONSOLE_SLOT => Some(PciVirtioTarget::Console),
        PCI_BLK_SLOT => Some(PciVirtioTarget::Blk),
        PCI_NET_SLOT => Some(PciVirtioTarget::Net),
        PCI_RNG_SLOT => Some(PciVirtioTarget::Rng),
        PCI_BALLOON_SLOT => Some(PciVirtioTarget::Balloon),
        PCI_VSOCK_SLOT => Some(PciVirtioTarget::Vsock),
        PCI_GPU_SLOT => Some(PciVirtioTarget::Gpu),
        PCI_INPUT_KEYBOARD_SLOT => Some(PciVirtioTarget::InputKeyboard),
        PCI_INPUT_TABLET_SLOT => Some(PciVirtioTarget::InputTablet),
        _ => None,
    }
}

/// Writes one virtio-MMIO register to the backing model.
fn pci_virtio_reg_write<M: QueueMemory + ?Sized>(
    devices: &mut Devices,
    target: PciVirtioTarget,
    offset: u32,
    value: u32,
    memory: &mut M,
) {
    match target {
        PciVirtioTarget::Console => devices.console.write(offset, value, memory),
        PciVirtioTarget::Blk => devices.blk.write(offset, value, memory),
        PciVirtioTarget::Net => devices.net.write(offset, value, memory),
        PciVirtioTarget::Rng => devices.rng.write(offset, value, memory),
        PciVirtioTarget::Balloon => devices.balloon.write(offset, value, memory),
        PciVirtioTarget::Vsock => devices.vsock.write(offset, value, memory),
        PciVirtioTarget::Gpu => devices.virtio_gpu.write(offset, value, memory),
        PciVirtioTarget::InputKeyboard => {
            devices.virtio_keyboard.write(offset, value, memory)
        }
        PciVirtioTarget::InputTablet => {
            devices.virtio_tablet.write(offset, value, memory)
        }
    }
}

fn pci_virtio_irq_status(devices: &Devices, target: PciVirtioTarget) -> u32 {
    match target {
        PciVirtioTarget::Console => devices.console.interrupt_status(),
        PciVirtioTarget::Blk => devices.blk.interrupt_status(),
        PciVirtioTarget::Net => devices.net.interrupt_status(),
        PciVirtioTarget::Rng => devices.rng.interrupt_status(),
        PciVirtioTarget::Balloon => devices.balloon.interrupt_status(),
        PciVirtioTarget::Vsock => devices.vsock.interrupt_status(),
        PciVirtioTarget::Gpu => devices.virtio_gpu.interrupt_status(),
        PciVirtioTarget::InputKeyboard => devices.virtio_keyboard.interrupt_status(),
        PciVirtioTarget::InputTablet => devices.virtio_tablet.interrupt_status(),
    }
}

/// Mirrors a PCI common-configuration write (modern virtio layout) into the
/// corresponding virtio-MMIO model so features, queue programming and device
/// status stay in sync with the queue engine.
fn mirror_pci_virtio_common<M: QueueMemory + ?Sized>(
    devices: &mut Devices,
    target: PciVirtioTarget,
    offset: u32,
    value: u32,
    memory: &mut M,
) {
    // Virtio-MMIO register offsets.
    const DRIVER_FEATURES_SEL: u32 = 0x024;
    const DRIVER_FEATURES: u32 = 0x020;
    const STATUS: u32 = 0x070;
    const QUEUE_SEL: u32 = 0x030;
    const QUEUE_NUM: u32 = 0x038;
    const QUEUE_READY: u32 = 0x044;
    const QUEUE_DESC_LOW: u32 = 0x080;
    const QUEUE_DESC_HIGH: u32 = 0x084;
    const QUEUE_AVAIL_LOW: u32 = 0x090;
    const QUEUE_AVAIL_HIGH: u32 = 0x094;
    const QUEUE_USED_LOW: u32 = 0x0A0;
    const QUEUE_USED_HIGH: u32 = 0x0A4;
    match offset {
        0x08 => {
            pci_virtio_reg_write(devices, target, DRIVER_FEATURES_SEL, 0, memory);
            pci_virtio_reg_write(devices, target, DRIVER_FEATURES, value, memory);
        }
        0x0C => {
            pci_virtio_reg_write(devices, target, DRIVER_FEATURES_SEL, 1, memory);
            pci_virtio_reg_write(devices, target, DRIVER_FEATURES, value, memory);
        }
        0x14 => pci_virtio_reg_write(devices, target, STATUS, value, memory),
        0x16 => pci_virtio_reg_write(devices, target, QUEUE_SEL, value, memory),
        0x18 => pci_virtio_reg_write(devices, target, QUEUE_NUM, value, memory),
        0x1C => pci_virtio_reg_write(devices, target, QUEUE_READY, value, memory),
        0x20 => pci_virtio_reg_write(devices, target, QUEUE_DESC_LOW, value, memory),
        0x24 => pci_virtio_reg_write(devices, target, QUEUE_DESC_HIGH, value, memory),
        0x28 => pci_virtio_reg_write(devices, target, QUEUE_AVAIL_LOW, value, memory),
        0x2C => pci_virtio_reg_write(devices, target, QUEUE_AVAIL_HIGH, value, memory),
        0x30 => pci_virtio_reg_write(devices, target, QUEUE_USED_LOW, value, memory),
        0x34 => pci_virtio_reg_write(devices, target, QUEUE_USED_HIGH, value, memory),
        _ => {}
    }
}

fn serve_pci_mmio(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    access: &MemoryAccess,
    gpa: u64,
) -> bool {
    if gpa % u64::from(access.size) != 0 {
        return false;
    }
    if access.write {
        let value = access
            .immediate
            .unwrap_or_else(|| guest.gpr(access.register)) as u32;
        let window = devices
            .pci
            .memory_map()
            .find(gpa)
            .map(|window| (window.base, window.address.device));
        let handled = devices.pci.mmio_write(gpa, access.size, value);
        if handled {
            if let Some((base, slot)) = window {
                if let Some(target) = pci_virtio_target(slot) {
                    let offset = gpa.saturating_sub(base) as u32;
                    if offset < u32::from(pci::virtio_window::ISR) {
                        mirror_pci_virtio_common(devices, target, offset, value, view);
                    } else if offset >= u32::from(pci::virtio_window::NOTIFY)
                        && offset < u32::from(pci::virtio_window::DEVICE_CFG)
                        && access.size == 2
                    {
                        let queue = (offset - u32::from(pci::virtio_window::NOTIFY)) / 2;
                        pci_virtio_reg_write(devices, target, 0x050, queue, view);
                        let irq = pci_virtio_irq_status(devices, target);
                        if irq != 0 {
                            pci_virtio_reg_write(devices, target, 0x064, irq, view);
                        }
                    }
                }
            }
            for (address, data) in devices.pci.take_pending_msi() {
                deliver_msi(apic, address, data);
            }
        }
        handled
    } else {
        let Some(value) = devices.pci.mmio_read(gpa, access.size) else {
            return false;
        };
        write_extended_register(guest, access, u64::from(value));
        true
    }
}

/// Device page targeted by a guest-physical address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevicePage {
    /// Local APIC MMIO page.
    Apic,
    /// I/O APIC MMIO page.
    IoApic,
    /// Virtio console transport page.
    Console,
    /// Virtio block transport page.
    Blk,
    /// Virtio network transport page.
    Net,
    /// Virtio entropy transport page.
    Rng,
    /// Virtio balloon transport page.
    Balloon,
    /// Virtio vsock transport page.
    Vsock,
    /// Virtio-gpu transport page.
    Gpu,
    /// Virtio-input keyboard transport page.
    InputKeyboard,
    /// Virtio-input tablet transport page.
    InputTablet,
    /// High-precision event timer page.
    Hpet,
}

/// Identifies the modeled device page containing `address`.
pub fn device_page(address: u64) -> Option<DevicePage> {
    let page = address & !PAGE_OFFSET_MASK;
    if page == APIC_BASE {
        Some(DevicePage::Apic)
    } else if page == IOAPIC_BASE {
        Some(DevicePage::IoApic)
    } else if page == CONSOLE_BASE {
        Some(DevicePage::Console)
    } else if page == BLK_BASE {
        Some(DevicePage::Blk)
    } else if page == NET_BASE {
        Some(DevicePage::Net)
    } else if page == RNG_BASE {
        Some(DevicePage::Rng)
    } else if page == BALLOON_BASE {
        Some(DevicePage::Balloon)
    } else if page == VSOCK_BASE {
        Some(DevicePage::Vsock)
    } else if page == GPU_BASE {
        Some(DevicePage::Gpu)
    } else if page == INPUT_KEYBOARD_BASE {
        Some(DevicePage::InputKeyboard)
    } else if page == INPUT_TABLET_BASE {
        Some(DevicePage::InputTablet)
    } else if page == hpet::BASE_GPA {
        Some(DevicePage::Hpet)
    } else {
        None
    }
}

/// Base of the x86 APIC MSI address window.
pub const MSI_ADDRESS_BASE: u64 = 0xFEE0_0000;
/// Mask selecting the fixed MSI address prefix (bits 31:20).
pub const MSI_ADDRESS_MASK: u64 = 0xFFF0_0000;

/// Decodes an x86 MSI write into `(vector, destination APIC id)`.
///
/// Supported subset (the one a virtio-MSI driver emits):
///
/// - address: low 32 bits only, `0xFEE0_0000` prefix (bits 31:20 = `0xFEE`),
///   destination APIC id in bits 19:12, and all low 12 bits zero (physical
///   destination, no redirect hint); high 32 bits zero;
/// - data: fixed delivery mode, edge trigger and no level/flag bits, i.e.
///   everything above the low vector byte is zero; the vector must be a
///   usable interrupt vector (`>= 16`).
///
/// Returns `None` for any other address/data combination; the caller then
/// ignores the write instead of injecting a bogus vector.
pub fn msi_write(address: u64, data: u32) -> Option<(u8, u8)> {
    if address >> 32 != 0 || address & 0xFFF != 0 {
        return None;
    }
    if address & MSI_ADDRESS_MASK != MSI_ADDRESS_BASE {
        return None;
    }
    if data & 0xFFFF_FF00 != 0 {
        return None;
    }
    let vector = (data & 0xFF) as u8;
    if vector < 16 {
        return None;
    }
    let destination = ((address >> 12) & 0xFF) as u8;
    Some((vector, destination))
}

/// Delivers an MSI write directly to the local APIC (no I/O APIC involved).
///
/// Returns `true` when the address/data pair is in the supported subset and
/// the vector was injected into the local IRR. The destination APIC id is
/// decoded but there is a single modeled LAPIC, so it does not route.
pub fn deliver_msi(apic: &mut LocalApic, address: u64, data: u32) -> bool {
    match msi_write(address, data) {
        Some((vector, _destination)) => {
            apic.inject(vector);
            true
        }
        None => false,
    }
}

/// Returns the highest in-service vector of the local APIC.
fn in_service_vector(apic: &LocalApic) -> Option<u8> {
    for index in (0..8usize).rev() {
        let word = apic.mmio_read(apic_reg::ISR + index * 16);
        if word != 0 {
            return Some((index as u8) * 32 + (31 - word.leading_zeros() as u8));
        }
    }
    None
}

/// Applies a logical level to a device line and injects the vector, if any.
///
/// A device pin is wired to the I/O APIC and, on a PC chipset, to the 8259 pair
/// as well. Both controllers are driven so a guest that keeps the legacy pair
/// (or that has not reprogrammed the I/O APIC yet) still receives the
/// interrupt; the 8259 only delivers when it is initialised and unmasked, so a
/// guest in APIC mode : which masks the pair : is unaffected.
pub(crate) fn set_device_line(
    devices: &mut Devices,
    apic: &mut LocalApic,
    line: usize,
    asserted: bool,
) {
    if devices.legacy_pic {
        // A legacy firmware owns the 8259 vectors (`0x08..=0x0F`), which the
        // local APIC never delivers. Drive the pair only; the runner
        // acknowledges it and injects the programmed vector directly.
        if let Some(irq) = gsi_isa_irq(line) {
            if asserted {
                devices.pic.raise(irq);
            } else {
                devices.pic.lower(irq);
            }
        }
        return;
    }
    devices
        .ioapic
        .route_to_apics(line, asserted, core::slice::from_mut(apic));
    let Some(irq) = gsi_isa_irq(line) else {
        return;
    };
    if asserted {
        devices.pic.raise(irq);
        flush_pic(devices, apic);
    } else {
        devices.pic.lower(irq);
    }
}

/// Delivers at most one pending 8259 request to the local APIC.
///
/// The 8259 asserts its `INT` output while a request is pending; the processor
/// acknowledges it during the interrupt cycle, which is the moment the model
/// must move the request from the `IRR` to the `ISR` and hand the vector to the
/// local APIC. Only one vector is taken per call: the local APIC `IRR` is what
/// queues the rest, and taking more would acknowledge requests the guest has
/// not seen yet. The PIC's fixed-priority rules allow a higher-priority request
/// to nest while blocking the same or a lower-priority in-service request.
pub(crate) fn flush_pic(devices: &mut Devices, apic: &mut LocalApic) {
    if devices.legacy_pic {
        // The legacy runner owns delivery: it must see the request in the IRR
        // to inject the `0x08..=0x0F` vector itself.
        return;
    }
    // The PIC performs fixed-priority arbitration against its own ISR. Do not
    // suppress a higher-priority request merely because any request is in
    // service.
    if let Some(vector) = devices.pic.acknowledge() {
        apic.inject(vector);
    }
}

/// Raises then lowers `pin` on the I/O APIC, delivering exactly one edge.
///
/// Used by the 8254 timer, whose channel-0 expiry is a pulse: an edge-triggered
/// redirection entry accepts it on the rising transition only, and a
/// level-triggered entry latches it in the remote-IRR and is serviced by the
/// guest's EOI.
pub fn pulse_device_line(devices: &mut Devices, apic: &mut LocalApic, pin: usize) {
    set_device_line(devices, apic, pin, true);
    set_device_line(devices, apic, pin, false);
}

fn deliver_pending_pit(devices: &mut Devices, apic: &mut LocalApic) {
    if devices.pit.take_pending_irq() {
        pulse_device_line(devices, apic, isa_gsi(pit::IRQ_LINE));
    }
}

/// Applies one decoded memory access to a device page.
fn serve_mmio(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    guest: &mut dyn GuestContext,
    page: DevicePage,
    access: &MemoryAccess,
    gpa: u64,
) -> bool {
    let offset = (gpa & PAGE_OFFSET_MASK) as usize;
    let end = match offset.checked_add(usize::from(access.size)) {
        Some(end) if end <= PAGE_SIZE as usize => end,
        _ => return false,
    };
    // Byte lanes may share a dword, but an access may never straddle two
    // architectural registers. Device register files are dword-indexed, so
    // the containing word is read and written at the aligned `word_offset`
    // and the value is shifted into its byte lanes here.
    if offset / 4 != (end - 1) / 4 {
        return false;
    }
    let word_offset = offset & !0x3;
    let shift = ((offset as u32) & 0x3) * 8;
    let mask = width_mask(u64::from(access.size));
    if access.write {
        let value = access
            .immediate
            .unwrap_or_else(|| guest.gpr(access.register));
        let word = read_mmio(devices, apic, page, word_offset);
        let merged = (word & !((mask as u32) << shift)) | (((value as u32) & mask as u32) << shift);
        write_mmio(devices, apic, view, page, word_offset, merged);
    } else {
        let word = read_mmio(devices, apic, page, word_offset);
        let value = (u64::from(word) >> shift) & mask;
        write_extended_register(guest, access, value);
    }
    true
}

/// Reads the 32-bit device register containing `offset`.
fn read_mmio(devices: &Devices, apic: &LocalApic, page: DevicePage, offset: usize) -> u32 {
    match page {
        DevicePage::Apic => apic.mmio_read(offset),
        DevicePage::IoApic => devices.ioapic.mmio_read(offset),
        DevicePage::Console => devices.console.read(offset as u32),
        DevicePage::Blk => devices.blk.read(offset as u32),
        DevicePage::Net => devices.net.read(offset as u32),
        DevicePage::Rng => devices.rng.read(offset as u32),
        DevicePage::Balloon => devices.balloon.read(offset as u32),
        DevicePage::Vsock => devices.vsock.read(offset as u32),
        DevicePage::Gpu => devices.virtio_gpu.read(offset as u32),
        DevicePage::InputKeyboard => devices.virtio_keyboard.read(offset as u32),
        DevicePage::InputTablet => devices.virtio_tablet.read(offset as u32),
        // The HPET has 32/64-bit registers and is served before this path.
        DevicePage::Hpet => 0,
    }
}

/// Writes the 32-bit device register containing `offset`.
fn write_mmio(
    devices: &mut Devices,
    apic: &mut LocalApic,
    view: &mut MemoryView<'_>,
    page: DevicePage,
    offset: usize,
    value: u32,
) {
    match page {
        DevicePage::Apic => {
            let eoi_vector = (offset == apic_reg::EOI)
                .then(|| in_service_vector(apic))
                .flatten();
            apic.mmio_write(offset, value);
            if let Some(vector) = eoi_vector {
                devices
                    .ioapic
                    .eoi_to_apics(vector, core::slice::from_mut(apic));
                deliver_pending_pit(devices, apic);
            }
        }
        DevicePage::IoApic => {
            devices.ioapic.mmio_write(offset, value);
            // A redirection entry may have been unmasked or reprogrammed while
            // its input line was already asserted.
            for pin in 0..PIN_COUNT {
                if devices.ioapic.line_asserted(pin) {
                    devices
                        .ioapic
                        .route_to_apics(pin, true, core::slice::from_mut(apic));
                }
            }
        }
        DevicePage::Console => {
            devices.console.write(offset as u32, value, view);
            // The line stays asserted until the guest acknowledges the virtio
            // interrupt status; a level-triggered entry therefore re-raises on
            // EOI while the status is still pending.
            let asserted = devices.console.interrupt_status() != 0;
            set_device_line(devices, apic, CONSOLE_IRQ_LINE, asserted);
        }
        DevicePage::Blk => {
            devices.blk.write(offset as u32, value, view);
            let asserted = devices.blk.interrupt_status() != 0;
            set_device_line(devices, apic, BLK_IRQ_LINE, asserted);
        }
        DevicePage::Net => {
            devices.net.write(offset as u32, value, view);
            let asserted = devices.net.interrupt_status() != 0;
            set_device_line(devices, apic, NET_IRQ_LINE, asserted);
        }
        DevicePage::Rng => {
            devices.rng.write(offset as u32, value, view);
            let asserted = devices.rng.interrupt_status() != 0;
            set_device_line(devices, apic, RNG_IRQ_LINE, asserted);
        }
        DevicePage::Balloon => {
            devices.balloon.write(offset as u32, value, view);
            let asserted = devices.balloon.interrupt_status() != 0;
            set_device_line(devices, apic, BALLOON_IRQ_LINE, asserted);
        }
        DevicePage::Vsock => {
            devices.vsock.write(offset as u32, value, view);
            let asserted = devices.vsock.interrupt_status() != 0;
            set_device_line(devices, apic, VSOCK_IRQ_LINE, asserted);
        }
        DevicePage::Gpu => {
            devices.virtio_gpu.write(offset as u32, value, view);
            let asserted = devices.virtio_gpu.interrupt_status() != 0;
            set_device_line(devices, apic, GPU_IRQ_LINE, asserted);
        }
        DevicePage::InputKeyboard => {
            devices.virtio_keyboard.write(offset as u32, value, view);
            let asserted = devices.virtio_keyboard.interrupt_status() != 0;
            set_device_line(devices, apic, INPUT_KEYBOARD_IRQ_LINE, asserted);
        }
        DevicePage::InputTablet => {
            devices.virtio_tablet.write(offset as u32, value, view);
            let asserted = devices.virtio_tablet.interrupt_status() != 0;
            set_device_line(devices, apic, INPUT_TABLET_IRQ_LINE, asserted);
        }
        // The HPET has 32/64-bit registers and is served before this path.
        DevicePage::Hpet => {}
    }
}

/// Writes `size` bytes of `value` into a general-purpose register.
///
/// Byte and word writes preserve the upper bits; 32-bit writes zero-extend to
/// 64 bits, as every 32-bit x86-64 destination does.
fn write_register(guest: &mut dyn GuestContext, register: u8, size: u8, value: u64) {
    match size {
        4 => guest.set_gpr(register, u64::from(value as u32)),
        8 => guest.set_gpr(register, value),
        1 | 2 => {
            let mask = width_mask(u64::from(size));
            let current = guest.gpr(register);
            guest.set_gpr(register, (current & !mask) | (value & mask));
        }
        _ => {}
    }
}

/// Applies MOVZX/MOVSX widening before updating the destination register.
fn write_extended_register(guest: &mut dyn GuestContext, access: &MemoryAccess, value: u64) {
    let value = match access.extension {
        decode::Extension::None | decode::Extension::Zero => value,
        decode::Extension::Sign => {
            let bits = u32::from(access.size) * 8;
            let shift = 64 - bits;
            ((value << shift) as i64 >> shift) as u64
        }
    };
    write_register(guest, access.register, access.register_size, value);
}

/// Mask of the low `size` bytes.
const fn width_mask(size: u64) -> u64 {
    match size {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}
