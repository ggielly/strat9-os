//! L2: in-kernel emulation layer (page walks, device replay).
//!
//! The module under test is pure: physical memory is a byte vector, the
//! vCPU is replaced by an explicit register block. This exercises the exact
//! code the exit handler runs on the target machine.

extern crate alloc;

#[path = "../../kernel/src/s9vm/acpi.rs"]
mod acpi;
#[path = "../../kernel/src/s9vm/apic.rs"]
mod apic;
#[path = "../../kernel/src/s9vm/bios.rs"]
mod bios;
#[path = "../../kernel/src/s9vm/bootparams.rs"]
mod bootparams;
#[path = "../../kernel/src/s9vm/decode.rs"]
mod decode;
#[path = "../../kernel/src/s9vm/dma.rs"]
mod dma;
#[path = "../../kernel/src/s9vm/emulate.rs"]
mod emulate;
#[path = "../../kernel/src/s9vm/exit.rs"]
mod exit;
#[path = "../../kernel/src/s9vm/fdc.rs"]
mod fdc;
#[path = "../../kernel/src/s9vm/fwcfg.rs"]
mod fwcfg;
#[path = "../../kernel/src/s9vm/hpet.rs"]
mod hpet;
#[path = "../../kernel/src/s9vm/ioapic.rs"]
mod ioapic;
#[path = "../../kernel/src/s9vm/keyboard.rs"]
mod keyboard;
#[path = "../../kernel/src/s9vm/msr.rs"]
mod msr;
#[path = "../../kernel/src/s9vm/pci.rs"]
mod pci;
#[path = "../../kernel/src/s9vm/pic.rs"]
mod pic;
#[path = "../../kernel/src/s9vm/pit.rs"]
mod pit;
#[path = "../../kernel/src/s9vm/rtc.rs"]
mod rtc;
#[path = "../../kernel/src/rtc_math.rs"]
mod rtc_math;
#[path = "../../kernel/src/s9vm/system.rs"]
mod system;
#[path = "../../kernel/src/s9vm/uart.rs"]
mod uart;
#[path = "../../kernel/src/s9vm/vga.rs"]
mod vga;
#[path = "../../kernel/src/s9vm/state.rs"]
mod state;
#[path = "../../kernel/src/s9vm/virtio.rs"]
mod virtio;
#[path = "../../kernel/src/s9vm/virtio_balloon.rs"]
mod virtio_balloon;
#[path = "../../kernel/src/s9vm/virtio_blk.rs"]
mod virtio_blk;
#[path = "../../kernel/src/s9vm/virtio_console.rs"]
mod virtio_console;
#[path = "../../kernel/src/s9vm/virtio_net.rs"]
mod virtio_net;
#[path = "../../kernel/src/s9vm/virtio_rng.rs"]
mod virtio_rng;
#[path = "../../kernel/src/s9vm/virtio_vsock.rs"]
mod virtio_vsock;

use emulate::{
    handle_exit, handle_exit_with_length, interrupt_action, interrupt_deliverable, walk_guest,
    walk_second_level, DevicePage, Devices, GuestContext, InterruptAction, MemoryView, PhysMemory,
    CONSOLE_BASE, CONSOLE_IRQ_LINE, CONSOLE_IRQ_VECTOR, INTERRUPTIBILITY_MOV_SS_BLOCKING,
    INTERRUPTIBILITY_STI_BLOCKING, IOAPIC_BASE,
};
use exit::ExitClass;
use virtio::QueueMemory;

// Physical layout of the synthetic machine (all identity mapped in EPT).
const EPT_PML4: u64 = 0x0000;
const EPT_PDPT: u64 = 0x1000;
const EPT_PD: u64 = 0x2000;
const GUEST_PML4: u64 = 0x4000;
const GUEST_PDPT: u64 = 0x5000;
const GUEST_PD: u64 = 0x6000;
const GUEST_PT: u64 = 0x7000;
const GUEST_PD_HIGH: u64 = 0x2_0000;
const CODE_PAGE: u64 = 0x8000;
const DATA_PAGE: u64 = 0x9000;
const MEMORY_SIZE: usize = 0x20_0000;

const APIC_TPR: u64 = 0xFEE0_0080;
const IOAPIC_SELECT: u64 = 0xFEC0_0000;

/// Physical memory backed by a byte vector.
struct TestMemory {
    bytes: alloc::vec::Vec<u8>,
}

impl TestMemory {
    fn new() -> Self {
        Self {
            bytes: alloc::vec![0u8; MEMORY_SIZE],
        }
    }

    fn write_u64(&mut self, address: u64, value: u64) {
        let offset = address as usize;
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn slice(&self, address: u64, len: usize) -> &[u8] {
        &self.bytes[address as usize..address as usize + len]
    }

    fn write_bytes(&mut self, address: u64, bytes: &[u8]) {
        let offset = address as usize;
        self.bytes[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
}

impl PhysMemory for TestMemory {
    fn read_bytes(&mut self, phys: u64, out: &mut [u8]) -> bool {
        let start = phys as usize;
        let Some(slice) = self.bytes.get(start..start + out.len()) else {
            return false;
        };
        out.copy_from_slice(slice);
        true
    }

    fn write_bytes(&mut self, phys: u64, bytes: &[u8]) -> bool {
        let start = phys as usize;
        let Some(slice) = self.bytes.get_mut(start..start + bytes.len()) else {
            return false;
        };
        slice.copy_from_slice(bytes);
        true
    }
}

impl virtio::QueueMemory for TestMemory {
    fn read_gpa(&mut self, gpa: u64, out: &mut [u8]) -> bool {
        self.read_bytes(gpa, out)
    }

    fn write_gpa(&mut self, gpa: u64, bytes: &[u8]) -> bool {
        let start = gpa as usize;
        let Some(slice) = self.bytes.get_mut(start..start + bytes.len()) else {
            return false;
        };
        slice.copy_from_slice(bytes);
        true
    }
}

/// Explicit guest register block (x86 encoding order).
struct TestGuest {
    regs: [u64; 16],
    rip: u64,
    cr3: u64,
    paging: bool,
    msr: Option<msr::MsrModel>,
    inject_supported: bool,
    injected_gp: bool,
    host_tsc: u64,
    profile: emulate::MachineProfile,
    default_ports: u32,
    default_mmios: u32,
    unknown_msrs: u32,
    rflags: u64,
}

impl TestGuest {
    fn new(rip: u64) -> Self {
        Self {
            regs: [0; 16],
            rip,
            cr3: GUEST_PML4,
            paging: true,
            msr: None,
            inject_supported: false,
            injected_gp: false,
            host_tsc: 0,
            profile: emulate::MachineProfile::Direct,
            default_ports: 0,
            default_mmios: 0,
            unknown_msrs: 0,
            rflags: 0,
        }
    }
}

impl GuestContext for TestGuest {
    fn gpr(&self, register: u8) -> u64 {
        self.regs[register as usize]
    }

    fn set_gpr(&mut self, register: u8, value: u64) {
        self.regs[register as usize] = value;
    }

    fn rip(&self) -> u64 {
        self.rip
    }

    fn set_rip(&mut self, rip: u64) {
        self.rip = rip;
    }

    fn cr3(&self) -> u64 {
        self.cr3
    }

    fn paging(&self) -> bool {
        self.paging
    }

    fn msr_model(&mut self) -> Option<&mut msr::MsrModel> {
        self.msr.as_mut()
    }

    fn inject_general_protection(&mut self) -> bool {
        if !self.inject_supported {
            return false;
        }
        self.injected_gp = true;
        true
    }

    fn host_tsc(&self) -> u64 {
        self.host_tsc
    }

    fn profile(&self) -> emulate::MachineProfile {
        self.profile
    }

    fn note_default_port(&mut self, _port: u16, _write: bool, _size: u8) {
        self.default_ports += 1;
    }

    fn note_default_mmio(&mut self, _gpa: u64, _write: bool, _size: u8) {
        self.default_mmios += 1;
    }

    fn note_unknown_msr(&mut self, _msr: u32) {
        self.unknown_msrs += 1;
    }

    fn rflags(&self) -> u64 {
        self.rflags
    }
}

/// Builds the synthetic machine: 2 MiB EPT page, identity guest page tables.
fn machine() -> TestMemory {
    let mut memory = TestMemory::new();

    // EPT: PML4[0] -> PDPT, PDPT[0] -> PD, PD[0] = 2 MiB page at HPA 0.
    // Bits: read | write | execute | large page.
    memory.write_u64(EPT_PML4, EPT_PDPT | 0x7);
    memory.write_u64(EPT_PDPT, EPT_PD | 0x7);
    memory.write_u64(EPT_PD, 0x0 | 0x7 | 0x80);

    // Guest: identity map the low 64 KiB with 4 KiB pages.
    memory.write_u64(GUEST_PML4, GUEST_PDPT | 0x3);
    memory.write_u64(GUEST_PDPT, GUEST_PD | 0x3);
    memory.write_u64(GUEST_PD, GUEST_PT | 0x3);
    for page in 0..16u64 {
        memory.write_u64(GUEST_PT + page * 8, page * 0x1000 | 0x3);
    }
    // Identity-map the high MMIO region so replay can translate linear device
    // addresses to their GPA before consulting the device/BAR maps. These
    // addresses are below 2^39, so they use PML4[0] and PDPT[3].
    memory.write_u64(GUEST_PDPT + 3 * 8, GUEST_PD_HIGH | 0x3);
    for index in 0..512u64 {
        let gpa = 0xC000_0000 + (index << 21);
        memory.write_u64(GUEST_PD_HIGH + index * 8, gpa | 0x83);
    }
    memory
}

/// Loads `code` at the start of the code page.
fn load_code(memory: &mut TestMemory, code: &[u8]) -> u64 {
    memory.write_bytes(CODE_PAGE, code);
    CODE_PAGE
}

/// Builds a view on the synthetic machine.
fn view<'a>(memory: &'a mut TestMemory, guest: &TestGuest) -> MemoryView<'a> {
    MemoryView::new(memory, EPT_PML4, guest.cr3, guest.paging)
}

#[test]
fn second_level_walk_translates_through_a_large_page() {
    let mut memory = machine();
    let (hpa, page_size) = walk_second_level(&mut memory, EPT_PML4, 0x1234).expect("mapped");
    assert_eq!(hpa, 0x1234);
    assert_eq!(page_size, 1 << 21);
}

#[test]
fn second_level_walk_rejects_unmapped_address() {
    let mut memory = machine();
    assert!(walk_second_level(&mut memory, EPT_PML4, 0x40_0000).is_none());
}

#[test]
fn second_level_walk_rejects_non_readable_entry() {
    let mut memory = machine();
    // Clear the read bit of the leaf: an EPT walk must refuse the access.
    memory.write_u64(EPT_PD, 0x0 | 0x2 | 0x80);
    assert!(walk_second_level(&mut memory, EPT_PML4, 0x10).is_none());
}

#[test]
fn guest_walk_follows_four_levels() {
    let mut memory = machine();
    assert_eq!(
        walk_guest(&mut memory, EPT_PML4, GUEST_PML4, 0x1234),
        Some(0x1234)
    );
}

#[test]
fn guest_walk_reports_absent_page() {
    let mut memory = machine();
    // Clear the present bit of the last page-table entry.
    memory.write_u64(GUEST_PT + 8 * 4, 0);
    assert!(walk_guest(&mut memory, EPT_PML4, GUEST_PML4, 0x4000).is_none());
}

#[test]
fn guest_walk_accepts_two_megabyte_mapping() {
    let mut memory = machine();
    // Replace the guest PD entry with a 2 MiB page covering 0..2 MiB.
    memory.write_u64(GUEST_PD, 0x0 | 0x3 | 0x80);
    assert_eq!(
        walk_guest(&mut memory, EPT_PML4, GUEST_PML4, 0x1_2345),
        Some(0x1_2345)
    );
}

#[test]
fn memory_view_reads_across_a_page_boundary() {
    let mut memory = machine();
    // Last two bytes of the code page, first two bytes of the data page.
    memory.write_bytes(CODE_PAGE - 2, &[0xAA, 0xBB]);
    memory.write_bytes(CODE_PAGE, &[0x01, 0x02]);
    let guest = TestGuest::new(CODE_PAGE);
    let mut view = view(&mut memory, &guest);
    let mut bytes = [0u8; 4];
    assert!(view.read(CODE_PAGE - 2, &mut bytes));
    assert_eq!(bytes, [0xAA, 0xBB, 0x01, 0x02]);
}

#[test]
fn out_to_pic_data_port_is_emulated() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x21]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0xFF;
    let mut devices = Devices::new();
    // OUT: size-1 = 0, direction bit 3 = 0, port in bits 31:16.
    let qualification = u64::from(0x21u16) << 16;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(devices.pic.master().mask(), 0xFF);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn in_from_pic_data_port_returns_the_programmed_mask() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE4, 0x21]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0xFFFF_FFFF_FFFF_0000;
    let mut devices = Devices::new();
    devices.pic.write(pic::port::MASTER_DATA, 0x42);
    // IN: direction bit 3 = 1.
    let qualification = (u64::from(0x21u16) << 16) | 0x8;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("emulated");
    assert!(handled);
    // Only AL is written: the upper bits of RAX are preserved.
    assert_eq!(guest.regs[0], 0xFFFF_FFFF_FFFF_0042);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn repeated_insb_reads_the_fw_cfg_signature_into_guest_memory() {
    let mut memory = machine();
    // `rep insb` (F3 6C); the decoder is bypassed for string I/O, but RIP and
    // the instruction length still describe it.
    let rip = load_code(&mut memory, &[0xF3, 0x6C]);
    let mut guest = TestGuest::new(rip);
    guest.regs[7] = DATA_PAGE; // ES:DI
    guest.regs[1] = 4; // RCX
    let mut devices = Devices::new();
    devices.fw_cfg.select(fwcfg::SIGNATURE);
    // size-1 = 0, direction IN = bit 3, string = bit 4, repeated = bit 5.
    let qualification = (u64::from(fwcfg::DATA_PORT) << 16) | 0x08 | 0x10 | 0x20;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("string I/O");
    assert!(handled);
    let mut signature = [0u8; 4];
    assert!(view.read(DATA_PAGE, &mut signature));
    assert_eq!(&signature, b"QEMU");
    assert_eq!(guest.regs[7], DATA_PAGE + 4);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn rep_insb_is_recognised_even_without_string_qualification_bits() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xF3, 0x6C]);
    let mut guest = TestGuest::new(rip);
    guest.regs[7] = DATA_PAGE;
    guest.regs[1] = 4;
    let mut devices = Devices::new();
    devices.fw_cfg.select(fwcfg::SIGNATURE);
    // Only the port is reported: bits 4/5 (string/repeated) are clear, as some
    // VMMs do for `rep insb`.
    let qualification = u64::from(fwcfg::DATA_PORT) << 16;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("string I/O");
    assert!(handled);
    let mut signature = [0u8; 4];
    assert!(view.read(DATA_PAGE, &mut signature));
    assert_eq!(&signature, b"QEMU");
    assert_eq!(guest.regs[7], DATA_PAGE + 4);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn unmodeled_port_is_left_to_policy() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0xE9]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let qualification = u64::from(0xE9u16) << 16;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("no error");
    assert!(!handled);
    assert_eq!(guest.rip, rip);
}

#[test]
fn post_port_discards_writes_and_advances() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x80]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0x10;
    let mut devices = Devices::new();
    let qualification = u64::from(0x80u16) << 16;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(devices.pic.master().mask(), 0xFF);
}

#[test]
fn apic_page_write_is_emulated() {
    let mut memory = machine();
    // mov [rax], ecx
    let rip = load_code(&mut memory, &[0x89, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    guest.regs[1] = 0x30;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Data access, write: bit 1 set, bit 2 (instruction access) clear.
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        APIC_TPR,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(apic.tpr(), 0x30);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn ept_violation_at_a_different_gpa_is_left_to_policy() {
    let mut memory = machine();
    // mov [rax], ecx
    let rip = load_code(&mut memory, &[0x89, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    guest.regs[1] = 0x30;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        0x17fe,
    )
    .expect("no error");
    assert!(!handled);
    assert_eq!(apic.tpr(), 0);
    assert_eq!(guest.rip, rip);
}

#[test]
fn apic_page_read_returns_the_register_value() {
    let mut memory = machine();
    // mov ecx, [rax]
    let rip = load_code(&mut memory, &[0x8B, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    apic.mmio_write(0x80, 0x70);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        APIC_TPR,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(guest.regs[1], 0x70);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn apic_page_read_does_not_clobber_unrelated_registers() {
    let mut memory = machine();
    // mov ecx, [rax]
    let rip = load_code(&mut memory, &[0x8B, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    guest.regs[1] = 0xDEAD_BEEF_DEAD_BEEF;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    apic.mmio_write(0x80, 0x10);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        APIC_TPR,
    )
    .expect("emulated");
    assert!(handled);
    // A 32-bit destination is zero-extended into RCX.
    assert_eq!(guest.regs[1], 0x0000_0010);
}

#[test]
fn ioapic_page_access_uses_the_indirect_window() {
    let mut memory = machine();
    // mov [rax], ecx then mov ecx, [rax + 0x10]
    let rip = load_code(&mut memory, &[0x89, 0x08, 0x8B, 0x48, 0x10]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = IOAPIC_SELECT;
    guest.regs[1] = 0x01; // select the version register
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        IOAPIC_SELECT,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(devices.ioapic.selected(), 0x01);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        IOAPIC_SELECT + 0x10,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(guest.regs[1], u64::from(ioapic::VERSION));
    assert_eq!(guest.rip, rip + 5);
}
#[test]
fn ioapic_page_offsets_beyond_the_register_window_do_not_alias() {
    let mut memory = machine();
    // mov [rax], ecx
    let rip = load_code(&mut memory, &[0x89, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = IOAPIC_BASE + 0x100;
    guest.regs[1] = 0x01;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        IOAPIC_BASE + 0x100,
    )
    .expect("emulated");
    assert!(handled);
    // 0x100 is not the selector register at 0x00.
    assert_eq!(devices.ioapic.selected(), 0);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn instruction_fetch_violation_is_left_to_policy() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x8B, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        // Instruction access (SDM table 28-7: bit 2 = instruction, bit 3 =
        // "readable" protection).
        0b100,
        APIC_TPR,
    )
    .expect("no error");
    assert!(!handled);
    assert_eq!(guest.rip, rip);
}

#[test]
fn device_page_identifies_the_modeled_pages() {
    assert_eq!(emulate::device_page(0xFEE0_0F00), Some(DevicePage::Apic));
    assert_eq!(
        emulate::device_page(IOAPIC_BASE + 4),
        Some(DevicePage::IoApic)
    );
    assert_eq!(emulate::device_page(0x1000), None);
}

#[test]
fn modeled_ports_are_advertised() {
    assert!(Devices::handles_port(0x20));
    assert!(Devices::handles_port(0x21));
    assert!(Devices::handles_port(0xA0));
    assert!(Devices::handles_port(0xA1));
    assert!(Devices::handles_port(0x80));
    assert!(!Devices::handles_port(0xE9));
    // Legacy platform devices are modeled in-kernel: COM1, the 8254 and the
    // CMOS RTC are replayed instead of being reported to policy.
    assert!(Devices::handles_port(0x3F8));
    assert!(Devices::handles_port(0x43));
    assert!(Devices::handles_port(0x70));
}

#[test]
fn wrmsr_programs_the_x2apic_tpr() {
    let mut memory = machine();
    // wrmsr: ECX = MSR number, EDX:EAX = value.
    let rip = load_code(&mut memory, &[0x0F, 0x30]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = 0x808; // IA32_X2APIC_TPR
    guest.regs[2] = 0;
    guest.regs[0] = 0x30;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(apic.tpr(), 0x30);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn rdmsr_reads_the_x2apic_tpr_into_edx_eax() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = 0x808;
    guest.regs[0] = 0xFFFF_FFFF_FFFF_0000;
    guest.regs[2] = 0xFFFF_FFFF_FFFF_0000;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    apic.mmio_write(0x80, 0x50);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("emulated");
    assert!(handled);
    // EAX and EDX are 32-bit destinations, so their upper halves are cleared.
    assert_eq!(guest.regs[0], 0x0000_0050);
    assert_eq!(guest.regs[2], 0x0000_0000);
    assert_eq!(guest.rip, rip + 2);
}
#[test]
fn rdmsr_reads_the_x2apic_id_below_the_tpr_msr() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = u64::from(apic::x2apic::ID);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(7);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("emulated");
    assert!(handled);
    // x2APIC ID is 0x802, below TPR (0x808), and reports the APIC id in
    // bits 31:24 of EAX like the xAPIC ID register.
    assert_eq!(guest.regs[0], 0x0700_0000);
    assert_eq!(guest.regs[2], 0);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn msr_outside_the_x2apic_window_is_left_to_policy() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = 0x10; // IA32_TSC
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("no error");
    assert!(!handled);
    assert_eq!(guest.rip, rip);
}

#[test]
fn unmodeled_x2apic_msr_is_left_to_policy() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = 0x8FF; // last MSR of the window, not modeled
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("no error");
    assert!(!handled);
    assert_eq!(guest.rip, rip);
}

#[test]
fn interrupt_action_injects_when_the_guest_is_interruptible() {
    assert_eq!(interrupt_action(true, true, false), InterruptAction::Inject);
    // A window that is still armed is disarmed after the injection.
    assert_eq!(interrupt_action(true, true, true), InterruptAction::Inject);
}

#[test]
fn interrupt_action_arms_the_window_when_interrupts_are_disabled() {
    assert_eq!(
        interrupt_action(true, false, false),
        InterruptAction::ArmWindow
    );
    // Already armed: the action is idempotent.
    assert_eq!(
        interrupt_action(true, false, true),
        InterruptAction::ArmWindow
    );
}

#[test]
fn interrupt_action_disarms_the_window_when_nothing_is_pending() {
    assert_eq!(
        interrupt_action(false, false, true),
        InterruptAction::DisarmWindow
    );
    assert_eq!(
        interrupt_action(false, true, true),
        InterruptAction::DisarmWindow
    );
    assert_eq!(interrupt_action(false, true, false), InterruptAction::None);
    assert_eq!(interrupt_action(false, false, false), InterruptAction::None);
}

#[test]
fn interrupt_deliverable_rejects_the_sti_and_mov_ss_shadows() {
    // IF = 0: nothing can be delivered whatever the shadow bits say.
    assert!(!interrupt_deliverable(false, 0));
    assert!(!interrupt_deliverable(false, 0b01));

    // IF = 1 and no shadow: deliverable.
    assert!(interrupt_deliverable(true, 0));
    // Only the low two bits matter; the upper bits are reserved / unrelated.
    assert!(interrupt_deliverable(true, 0b1100));

    // Blocking by STI: the vector must wait for the shadow to clear, otherwise
    // VM-entry interruption delivery silently discards it after the APIC
    // already moved it to the in-service register.
    assert!(!interrupt_deliverable(true, INTERRUPTIBILITY_STI_BLOCKING));
    // Blocking by MOV SS, same rule.
    assert!(!interrupt_deliverable(
        true,
        INTERRUPTIBILITY_MOV_SS_BLOCKING
    ));
    // Both set is rejected too.
    assert!(!interrupt_deliverable(
        true,
        INTERRUPTIBILITY_STI_BLOCKING | INTERRUPTIBILITY_MOV_SS_BLOCKING
    ));
}

// ---------------------------------------------------------------------------
// virtio console transport page
// ---------------------------------------------------------------------------

const CONSOLE_DESC: u64 = 0x9000;
const CONSOLE_AVAIL: u64 = 0xA000;
const CONSOLE_USED: u64 = 0xB000;
const CONSOLE_BUFFER: u64 = 0xC000;

/// Writes one MMIO register of a device page through a replayed instruction.
fn mmio_write(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    base: u64,
    offset: u64,
    value: u32,
) -> bool {
    let rip = load_code(memory, &[0x89, 0x08]); // mov [rax], ecx
    guest.rip = rip;
    guest.regs[0] = base + offset;
    guest.regs[1] = u64::from(value);
    let mut view = MemoryView::new(memory, EPT_PML4, guest.cr3, guest.paging);
    handle_exit(
        devices,
        apic,
        &mut view,
        guest,
        ExitClass::EptViolation,
        0b010,
        base + offset,
    )
    .expect("no error")
}

/// Reads one MMIO register of a device page through a replayed instruction.
fn mmio_read(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    base: u64,
    offset: u64,
) -> u32 {
    let rip = load_code(memory, &[0x8B, 0x08]); // mov ecx, [rax]
    guest.rip = rip;
    guest.regs[0] = base + offset;
    let mut view = MemoryView::new(memory, EPT_PML4, guest.cr3, guest.paging);
    handle_exit(
        devices,
        apic,
        &mut view,
        guest,
        ExitClass::EptViolation,
        0b001,
        base + offset,
    )
    .expect("no error");
    guest.regs[1] as u32
}

/// Writes one console transport register.
fn console_write(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    offset: u64,
    value: u32,
) -> bool {
    mmio_write(devices, apic, memory, guest, CONSOLE_BASE, offset, value)
}

/// Reads one console transport register.
fn console_read(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    offset: u64,
) -> u32 {
    mmio_read(devices, apic, memory, guest, CONSOLE_BASE, offset)
}

/// Programs a console queue through the transport registers.
fn console_program_queue(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    queue: u32,
) {
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_SEL),
        queue,
    );
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_NUM),
        8,
    );
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_DESC_LOW),
        CONSOLE_DESC as u32,
    );
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_AVAIL_LOW),
        CONSOLE_AVAIL as u32,
    );
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_USED_LOW),
        CONSOLE_USED as u32,
    );
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_READY),
        1,
    );
}

#[test]
fn console_page_is_identified() {
    assert_eq!(
        emulate::device_page(CONSOLE_BASE + 0x50),
        Some(DevicePage::Console)
    );
}

#[test]
fn console_registers_are_reachable_through_the_transport_page() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    assert_eq!(
        console_read(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            u64::from(virtio_console::reg::MAGIC)
        ),
        virtio_console::MAGIC
    );
    assert_eq!(
        console_read(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            u64::from(virtio_console::reg::DEVICE_ID)
        ),
        virtio_console::DEVICE_ID
    );
}

#[test]
fn console_transmit_queue_is_serviced_by_the_kernel() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);

    // Driver status: acknowledged, driver, features ok, DRIVER_OK.
    console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::STATUS),
        virtio_console::status::ACKNOWLEDGE
            | virtio_console::status::DRIVER
            | virtio_console::status::FEATURES_OK
            | virtio_console::status::DRIVER_OK,
    );
    console_program_queue(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        virtio_console::QUEUE_TX,
    );

    // Guest descriptor: buffer with "ok".
    let descriptor = virtio::Descriptor {
        addr: CONSOLE_BUFFER,
        len: 2,
        flags: 0,
        next: 0,
    };
    memory.write_bytes(CONSOLE_DESC, &descriptor.encode());
    memory.write_bytes(CONSOLE_BUFFER, b"ok");
    memory.write_u64(CONSOLE_AVAIL, 0);
    memory.write_bytes(CONSOLE_AVAIL + 4, &0u16.to_le_bytes());
    memory.write_bytes(CONSOLE_AVAIL + 2, &1u16.to_le_bytes());

    assert!(console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::QUEUE_NOTIFY),
        virtio_console::QUEUE_TX,
    ));
    assert_eq!(devices.console.output(), b"ok");
    assert_eq!(devices.console.drain_output(), b"ok");
}

#[test]
fn console_receive_queue_reaches_the_guest_buffers() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);

    console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::STATUS),
        virtio_console::status::ACKNOWLEDGE
            | virtio_console::status::DRIVER
            | virtio_console::status::FEATURES_OK
            | virtio_console::status::DRIVER_OK,
    );
    console_program_queue(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        virtio_console::QUEUE_RX,
    );

    let descriptor = virtio::Descriptor {
        addr: CONSOLE_BUFFER,
        len: 8,
        flags: virtio::DESC_F_WRITE,
        next: 0,
    };
    memory.write_bytes(CONSOLE_DESC, &descriptor.encode());
    memory.write_bytes(CONSOLE_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(CONSOLE_AVAIL + 4, &0u16.to_le_bytes());

    devices.console.push_input(b"input");
    assert!(console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::QUEUE_NOTIFY),
        virtio_console::QUEUE_RX,
    ));
    assert_eq!(memory.slice(CONSOLE_BUFFER, 5), b"input");
}

#[test]
fn console_queue_register_writes_are_visible_to_the_guest() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    console_program_queue(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        virtio_console::QUEUE_TX,
    );
    assert_eq!(
        console_read(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            u64::from(virtio_console::reg::QUEUE_READY)
        ),
        1
    );
    assert_eq!(
        console_read(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            u64::from(virtio_console::reg::QUEUE_NUM)
        ),
        8
    );
}

#[test]
fn console_output_raises_the_console_vector() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);

    console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::STATUS),
        virtio_console::status::ACKNOWLEDGE
            | virtio_console::status::DRIVER
            | virtio_console::status::FEATURES_OK
            | virtio_console::status::DRIVER_OK,
    );
    console_program_queue(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        virtio_console::QUEUE_TX,
    );

    let descriptor = virtio::Descriptor {
        addr: CONSOLE_BUFFER,
        len: 2,
        flags: 0,
        next: 0,
    };
    memory.write_bytes(CONSOLE_DESC, &descriptor.encode());
    memory.write_bytes(CONSOLE_BUFFER, b"hi");
    memory.write_bytes(CONSOLE_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(CONSOLE_AVAIL + 4, &0u16.to_le_bytes());

    console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::QUEUE_NOTIFY),
        virtio_console::QUEUE_TX,
    );
    assert_eq!(devices.console.output(), b"hi");
    assert_eq!(apic.pending_vector(), Some(CONSOLE_IRQ_VECTOR));
}

#[test]
fn console_interrupt_is_only_raised_while_reported() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // A plain register write must not raise the vector.
    console_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        u64::from(virtio_console::reg::QUEUE_SEL),
        0,
    );
    assert_eq!(apic.pending_vector(), None);
}

// ---------------------------------------------------------------------------
// virtio block transport page
// ---------------------------------------------------------------------------

const BLK_DESC: u64 = 0x9000;
const BLK_AVAIL: u64 = 0xA000;
const BLK_USED: u64 = 0xB000;
const BLK_HEADER: u64 = 0xC000;
const BLK_DATA: u64 = 0xD000;
const BLK_STATUS: u64 = 0xE000;

/// Programs the block request queue through the transport registers.
fn blk_program_queue(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
) {
    for (offset, value) in [
        (virtio_blk::reg::QUEUE_SEL, 0),
        (virtio_blk::reg::QUEUE_NUM, 8),
        (virtio_blk::reg::QUEUE_DESC_LOW, BLK_DESC as u32),
        (virtio_blk::reg::QUEUE_AVAIL_LOW, BLK_AVAIL as u32),
        (virtio_blk::reg::QUEUE_USED_LOW, BLK_USED as u32),
        (virtio_blk::reg::QUEUE_READY, 1),
    ] {
        mmio_write(
            devices,
            apic,
            memory,
            guest,
            emulate::BLK_BASE,
            u64::from(offset),
            value,
        );
    }
}

#[test]
fn block_page_is_identified() {
    assert_eq!(
        emulate::device_page(emulate::BLK_BASE + 0x50),
        Some(DevicePage::Blk)
    );
}

#[test]
fn block_read_request_is_served_through_the_transport_page() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);

    mmio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        emulate::BLK_BASE,
        u64::from(virtio_blk::reg::STATUS),
        virtio_blk::status::ACKNOWLEDGE
            | virtio_blk::status::DRIVER
            | virtio_blk::status::FEATURES_OK
            | virtio_blk::status::DRIVER_OK,
    );
    blk_program_queue(&mut devices, &mut apic, &mut memory, &mut guest);

    // Disk: sector 0 starts with 'D'.
    let mut sector = [0u8; 512];
    sector[0] = b'D';
    devices.blk.write_sector(0, &sector);

    // Request: header (IN, sector 0), data buffer, status byte.
    memory.write_u64(BLK_HEADER, u64::from(virtio_blk::request::IN));
    memory.write_u64(BLK_HEADER + 8, 0);
    let chain = [
        virtio::Descriptor {
            addr: BLK_HEADER,
            len: 16,
            flags: virtio::DESC_F_NEXT,
            next: 1,
        },
        virtio::Descriptor {
            addr: BLK_DATA,
            len: 512,
            flags: virtio::DESC_F_NEXT | virtio::DESC_F_WRITE,
            next: 2,
        },
        virtio::Descriptor {
            addr: BLK_STATUS,
            len: 1,
            flags: virtio::DESC_F_WRITE,
            next: 0,
        },
    ];
    for (index, descriptor) in chain.iter().enumerate() {
        memory.write_bytes(
            BLK_DESC + index as u64 * virtio::DESCRIPTOR_SIZE,
            &descriptor.encode(),
        );
    }
    memory.write_bytes(BLK_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(BLK_AVAIL + 4, &0u16.to_le_bytes());

    mmio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        emulate::BLK_BASE,
        u64::from(virtio_blk::reg::QUEUE_NOTIFY),
        0,
    );
    assert_eq!(memory.slice(BLK_DATA, 1), b"D");
    assert_eq!(
        memory.slice(BLK_STATUS, 1)[0],
        virtio_blk::request_status::OK
    );
    assert_eq!(devices.blk.completed(), 1);
    assert_eq!(apic.pending_vector(), Some(emulate::BLK_IRQ_VECTOR));
}

// ---------------------------------------------------------------------------
// virtio network transport page
// ---------------------------------------------------------------------------

#[test]
fn network_page_is_identified() {
    assert_eq!(
        emulate::device_page(emulate::NET_BASE + 0x50),
        Some(DevicePage::Net)
    );
}

#[test]
fn network_frame_is_captured_through_the_transport_page() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);

    mmio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        emulate::NET_BASE,
        u64::from(virtio_net::reg::STATUS),
        virtio_net::status::ACKNOWLEDGE
            | virtio_net::status::DRIVER
            | virtio_net::status::FEATURES_OK
            | virtio_net::status::DRIVER_OK,
    );
    // Transmit queue (1).
    for (offset, value) in [
        (virtio_net::reg::QUEUE_SEL, 1),
        (virtio_net::reg::QUEUE_NUM, 8),
        (virtio_net::reg::QUEUE_DESC_LOW, CONSOLE_DESC as u32),
        (virtio_net::reg::QUEUE_AVAIL_LOW, CONSOLE_AVAIL as u32),
        (virtio_net::reg::QUEUE_USED_LOW, CONSOLE_USED as u32),
        (virtio_net::reg::QUEUE_READY, 1),
    ] {
        mmio_write(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            emulate::NET_BASE,
            u64::from(offset),
            value,
        );
    }

    // Packet: zeroed network header + payload, one readable descriptor.
    let mut packet = alloc::vec![0u8; virtio_net::NET_HDR_SIZE];
    packet.extend_from_slice(b"frame");
    memory.write_bytes(CONSOLE_BUFFER, &packet);
    let descriptor = virtio::Descriptor {
        addr: CONSOLE_BUFFER,
        len: packet.len() as u32,
        flags: 0,
        next: 0,
    };
    memory.write_bytes(CONSOLE_DESC, &descriptor.encode());
    memory.write_bytes(CONSOLE_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(CONSOLE_AVAIL + 4, &0u16.to_le_bytes());

    mmio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        emulate::NET_BASE,
        u64::from(virtio_net::reg::QUEUE_NOTIFY),
        1,
    );
    assert_eq!(devices.net.output(), b"frame");
    assert_eq!(devices.net.frames_sent(), 1);
    assert_eq!(apic.pending_vector(), Some(emulate::NET_IRQ_VECTOR));
}

// ---------------------------------------------------------------------------
// I/O APIC routing of device lines
// ---------------------------------------------------------------------------

/// Programs one I/O APIC redirection entry through the MMIO page.
fn program_ioapic_entry(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    pin: u32,
    low_word: u32,
) {
    mmio_write(
        devices,
        apic,
        memory,
        guest,
        IOAPIC_BASE,
        ioapic::REG_SELECT as u64,
        ioapic::REDIRECTION_BASE + pin * 2,
    );
    mmio_write(
        devices,
        apic,
        memory,
        guest,
        IOAPIC_BASE,
        ioapic::REG_WINDOW as u64,
        low_word,
    );
}

/// Notifies the console transmit queue with one small buffer.
fn console_send(
    memory: &mut TestMemory,
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    guest: &mut TestGuest,
) {
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::STATUS),
        virtio_console::status::ACKNOWLEDGE
            | virtio_console::status::DRIVER
            | virtio_console::status::FEATURES_OK
            | virtio_console::status::DRIVER_OK,
    );
    console_program_queue(devices, apic, memory, guest, virtio_console::QUEUE_TX);
    let descriptor = virtio::Descriptor {
        addr: CONSOLE_BUFFER,
        len: 1,
        flags: 0,
        next: 0,
    };
    memory.write_bytes(CONSOLE_DESC, &descriptor.encode());
    memory.write_bytes(CONSOLE_BUFFER, b"x");
    memory.write_bytes(CONSOLE_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(CONSOLE_AVAIL + 4, &0u16.to_le_bytes());
    console_write(
        devices,
        apic,
        memory,
        guest,
        u64::from(virtio_console::reg::QUEUE_NOTIFY),
        virtio_console::QUEUE_TX,
    );
}

#[test]
fn device_line_defaults_to_the_console_vector() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    console_send(&mut memory, &mut devices, &mut apic, &mut guest);
    assert_eq!(apic.pending_vector(), Some(CONSOLE_IRQ_VECTOR));
}

#[test]
fn guest_can_remap_the_device_line() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Remap console line 16 to vector 0x40, unmasked.
    program_ioapic_entry(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        CONSOLE_IRQ_LINE as u32,
        0x40,
    );
    console_send(&mut memory, &mut devices, &mut apic, &mut guest);
    assert_eq!(apic.pending_vector(), Some(0x40));
}

#[test]
fn masked_device_line_delivers_nothing() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Mask the console line: low word with bit 16 set.
    program_ioapic_entry(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        CONSOLE_IRQ_LINE as u32,
        (1 << 16) | 0x21,
    );
    console_send(&mut memory, &mut devices, &mut apic, &mut guest);
    assert_eq!(apic.pending_vector(), None);
}

// MSI delivery model

#[test]
fn msi_decodes_vector_and_destination() {
    let address = emulate::MSI_ADDRESS_BASE | (2 << 12);
    assert_eq!(emulate::msi_write(address, 0x40), Some((0x40, 2)));
    assert_eq!(emulate::msi_write(address, 0xFF), Some((0xFF, 2)));
}

#[test]
fn msi_rejects_malformed_address_and_data() {
    // Wrong base, non-zero low bits, high 32 bits, reserved data bits.
    assert_eq!(emulate::msi_write(0xFEE0_0004, 0x40), None);
    assert_eq!(emulate::msi_write(0xFEC0_0000, 0x40), None);
    assert_eq!(emulate::msi_write(0x1_FEE0_0000, 0x40), None);
    assert_eq!(
        emulate::msi_write(emulate::MSI_ADDRESS_BASE, 0x1_0040),
        None
    );
    assert_eq!(emulate::msi_write(emulate::MSI_ADDRESS_BASE, 0x0F), None);
}

#[test]
fn msi_delivers_directly_to_the_local_apic() {
    let mut apic = apic::LocalApic::new(0);
    assert!(emulate::deliver_msi(
        &mut apic,
        emulate::MSI_ADDRESS_BASE | (3 << 12),
        0x45
    ));
    assert_eq!(apic.pending_vector(), Some(0x45));
    assert!(!emulate::deliver_msi(&mut apic, 0, 0x45));
    assert_eq!(apic.pending_vector(), Some(0x45));
}

#[test]
fn msi_adversarial_values_do_not_panic() {
    let mut apic = apic::LocalApic::new(0);
    for address in [0, 1, u64::MAX, 0xFEE0_0FFF, 0xFEEF_F000] {
        for data in [0, 1, 0xFFFF_FFFF, 0x0000_00FF, 0x0000_0F00] {
            let _ = emulate::msi_write(address, data);
            let _ = emulate::deliver_msi(&mut apic, address, data);
        }
    }
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Legacy platform devices (8254 timer, 16550 COM1, CMOS RTC) on the port path.
// ---------------------------------------------------------------------------

/// Replays one port access on the synthetic machine.
fn replay_port(
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    port: u16,
    is_in: bool,
) -> bool {
    let qualification = (u64::from(port) << 16) | if is_in { 0x8 } else { 0 };
    let mut view = view(memory, guest);
    handle_exit(
        devices,
        apic,
        &mut view,
        guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("emulated port access")
}

#[test]
fn legacy_device_ports_are_claimed() {
    // COM1 is above 0xFF: the guest reaches it through DX (`out dx, al`).
    assert!(Devices::handles_port(uart::BASE_PORT));
    assert!(Devices::handles_port(uart::BASE_PORT + 7));
    assert!(Devices::handles_port(pit::BASE_PORT));
    assert!(Devices::handles_port(pit::BASE_PORT + 3));
    assert!(Devices::handles_port(rtc::INDEX_PORT));
    assert!(Devices::handles_port(rtc::DATA_PORT));
    assert!(!Devices::handles_port(0xE9));
    assert!(!Devices::handles_port(uart::BASE_PORT + 8));
}

#[test]
fn uart_write_reaches_the_model_and_advances_rip() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xEE]); // out dx, al
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = u64::from(b'A');
    guest.regs[2] = u64::from(uart::BASE_PORT); // DX
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        uart::BASE_PORT,
        false
    ));
    assert_eq!(devices.uart.drain_output(), b"A");
    assert_eq!(guest.rip, rip + 1);
}

#[test]
fn uart_status_read_reports_a_ready_transmitter() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xEC]); // in al, dx
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0xFFFF_FFFF_FFFF_0000;
    guest.regs[2] = u64::from(uart::BASE_PORT + 5); // DX = LSR
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        uart::BASE_PORT + 5,
        true
    ));
    // THR empty and transmitter empty; only AL changes.
    assert_eq!(guest.regs[0] & 0xFF, 0x60);
    assert_eq!(guest.regs[0] & !0xFF, 0xFFFF_FFFF_FFFF_0000);
    assert_eq!(guest.rip, rip + 1);
}

#[test]
fn pit_programming_reaches_the_model() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x43, 0xE6, 0x40, 0xE6, 0x40]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Mode/command register: channel 0, lo/hi access, mode 3, binary.
    for (offset, value) in [(0u16, 0x36u64), (1, 0x00), (2, 0x10)] {
        guest.regs[0] = value;
        let port = if offset == 0 { 0x43 } else { 0x40 };
        assert!(replay_port(
            &mut memory,
            &mut guest,
            &mut devices,
            &mut apic,
            port,
            false
        ));
    }
    // Count 0x1000: the periodic output pulses once per period.
    assert!(!devices.pit.advance(1));
    assert!(devices.pit.advance(0x1000));
    assert_eq!(guest.rip, rip + 6);
}

#[test]
fn rtc_index_and_data_reads_return_the_calendar() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x70, 0xE4, 0x71]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    devices.rtc.set_unix_time(1);
    // Select register 0 (seconds) through the index port.
    guest.regs[0] = 0;
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        0x70,
        false
    ));
    // Read it through the data port: BCD seconds of epoch + 1 s.
    guest.regs[0] = 0xFFFF_FFFF_FFFF_0000;
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        0x71,
        true
    ));
    assert_eq!(guest.regs[0] & 0xFF, 0x01);
    assert_eq!(guest.rip, rip + 4);
}

#[test]
fn uart_interrupt_line_is_level_triggered_on_the_ioapic() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xEE, 0xEE]); // out dx, al twice (IER)
    let mut guest = TestGuest::new(rip);
    guest.regs[2] = u64::from(uart::BASE_PORT + 1);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Receive-data interrupt enabled, then input arrives: the model asserts
    // its line and the dispatch injects the pre-programmed COM1 vector.
    guest.regs[0] = 0x01;
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        uart::BASE_PORT + 1,
        false
    ));
    assert!(!devices.uart.irq_asserted());
    devices.uart.push_input(b"x");
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        uart::BASE_PORT + 1,
        false
    ));
    assert!(devices.uart.irq_asserted());
    assert_eq!(
        apic.pending_vector(),
        Some(emulate::UART_IRQ_VECTOR),
        "the dispatch must inject the pre-programmed COM1 vector"
    );
}

// ---------------------------------------------------------------------------
// Legacy interrupt delivery through the 8259 pair (PIC mode).
// ---------------------------------------------------------------------------

/// Programs the 8259 pair like an operating system does: master vector base
/// 0x20, slave 0x28, cascade on IRQ2, every line unmasked. The reset vector
/// base (0x08) is below the processor's reserved vector range, so a delivered
/// vector would never be accepted by the local APIC.
fn init_legacy_pic(devices: &mut Devices) {
    devices.pic.write(pic::port::MASTER_COMMAND, 0x11);
    devices.pic.write(pic::port::MASTER_DATA, 0x20);
    devices.pic.write(pic::port::MASTER_DATA, 0x04);
    devices.pic.write(pic::port::MASTER_DATA, 0x01);
    devices.pic.write(pic::port::SLAVE_COMMAND, 0x11);
    devices.pic.write(pic::port::SLAVE_DATA, 0x28);
    devices.pic.write(pic::port::SLAVE_DATA, 0x02);
    devices.pic.write(pic::port::SLAVE_DATA, 0x01);
    devices.pic.write(pic::port::MASTER_DATA, 0x00);
    devices.pic.write(pic::port::SLAVE_DATA, 0x00);
}

#[test]
fn gsi_to_isa_line_reverses_the_madt_overrides() {
    // IRQ0 is wired to GSI2 (8254 cascade), IRQ9 to GSI9; the rest is the
    // identity. GSIs above the ISA range have no 8259 line.
    assert_eq!(emulate::gsi_isa_irq(emulate::isa_gsi(0)), Some(0));
    assert_eq!(emulate::gsi_isa_irq(emulate::isa_gsi(9)), Some(9));
    // IRQ2 is the 8259 cascade: it has no device and its identity GSI2 is the
    // same pin the MADT override gives to IRQ0, so it cannot round-trip. Every
    // line that a device can actually raise does.
    for irq in [1u8, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 14, 15] {
        assert_eq!(
            emulate::gsi_isa_irq(emulate::isa_gsi(irq)),
            Some(irq),
            "IRQ{irq} must round-trip through its GSI"
        );
    }
    assert_eq!(emulate::gsi_isa_irq(16), None);
    assert_eq!(emulate::gsi_isa_irq(64), None);
}

#[test]
fn a_timer_expiry_reaches_the_8259_pair_in_pic_mode() {
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    init_legacy_pic(&mut devices);
    mask_ioapic_pins(&mut devices);
    // The 8254 channel-0 line is GSI2 on a PC: the pair must acknowledge IRQ0
    // and the vector must reach the local APIC.
    emulate::pulse_device_line(&mut devices, &mut apic, emulate::isa_gsi(pit::IRQ_LINE));
    assert_eq!(devices.pic.master().isr(), 0x01);
    assert_eq!(devices.pic.master().irr(), 0x00);
    assert_eq!(apic.pending_vector(), Some(0x20));
}

#[test]
fn the_guest_end_of_interrupt_releases_the_8259_in_service_register() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x20]); // out 0x20, al (non-specific EOI)
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0x20;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    init_legacy_pic(&mut devices);
    mask_ioapic_pins(&mut devices);
    emulate::pulse_device_line(&mut devices, &mut apic, emulate::isa_gsi(pit::IRQ_LINE));
    assert_eq!(devices.pic.master().isr(), 0x01);
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        pic::port::MASTER_COMMAND,
        false
    ));
    assert_eq!(devices.pic.master().isr(), 0x00);
}

#[test]
fn a_masked_8259_line_is_latched_and_delivered_on_unmask() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xE6, 0x21]); // out 0x21, al (mask write)
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0x00; // unmask every master line
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    init_legacy_pic(&mut devices);
    mask_ioapic_pins(&mut devices);
    devices.pic.write(pic::port::MASTER_DATA, 0xFF); // mask everything
    emulate::pulse_device_line(&mut devices, &mut apic, emulate::isa_gsi(pit::IRQ_LINE));
    assert_eq!(
        apic.pending_vector(),
        None,
        "a masked line must not deliver"
    );
    assert_eq!(devices.pic.master().isr(), 0x00);
    // Unmasking through the port path makes the pending request deliverable.
    assert!(replay_port(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        pic::port::MASTER_DATA,
        false
    ));
    assert_eq!(apic.pending_vector(), Some(0x20));
    assert_eq!(devices.pic.master().isr(), 0x01);
}

#[test]
fn a_level_line_is_not_acknowledged_twice_while_in_service() {
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    init_legacy_pic(&mut devices);
    mask_ioapic_pins(&mut devices);
    let line = emulate::isa_gsi(uart::IRQ_LINE);
    emulate::set_device_line(&mut devices, &mut apic, line, true);
    assert_eq!(devices.pic.master().isr(), 1 << uart::IRQ_LINE);
    assert_eq!(devices.pic.master().irr(), 0x00);
    assert_eq!(apic.pending_vector(), Some(0x24));
    // The line stays high: a second evaluation must not create a second
    // in-service request, because the guest has not acknowledged the first.
    emulate::set_device_line(&mut devices, &mut apic, line, true);
    assert_eq!(devices.pic.master().isr(), 1 << uart::IRQ_LINE);
    assert_eq!(apic.pending_vector(), Some(0x24));
    // The pair is edge-triggered by default: deasserting the line leaves both
    // the in-service bit and the latched edge to the guest, exactly like the
    // real ladder (the edge is acknowledged, not the level).
    emulate::set_device_line(&mut devices, &mut apic, line, false);
    assert_eq!(devices.pic.master().isr(), 1 << uart::IRQ_LINE);
    assert_eq!(devices.pic.master().irr(), 1 << uart::IRQ_LINE);
}

#[test]
fn a_slave_line_is_delivered_through_the_cascade_in_pic_mode() {
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    init_legacy_pic(&mut devices);
    mask_ioapic_pins(&mut devices);
    // The CMOS clock is ISA IRQ8, on the slave chip.
    emulate::pulse_device_line(&mut devices, &mut apic, emulate::isa_gsi(rtc::IRQ_LINE));
    assert_eq!(devices.pic.master().isr(), 1 << pic::CASCADE_IRQ);
    assert_eq!(devices.pic.slave().isr(), 0x01);
    assert_eq!(apic.pending_vector(), Some(0x28));
}
/// Masks every I/O APIC pin, as firmware does before an operating system picks
/// its interrupt mode. The model pre-programs the device pins unmasked so a
/// guest that follows the MADT works without a routing policy; a guest that
/// keeps the legacy pair must see the 8259 path alone.
fn mask_ioapic_pins(devices: &mut Devices) {
    for pin in 0..ioapic::PIN_COUNT {
        let vector = devices
            .ioapic
            .vector_for_pin(pin)
            .unwrap_or(emulate::PIT_IRQ_VECTOR);
        devices.ioapic.set_pin(pin, vector, true);
    }
}
// ---------------------------------------------------------------------------
// PCI configuration mechanism #1 (host bridge + virtio functions).
// ---------------------------------------------------------------------------

/// Replays one port access of an explicit width (the generic helper above is
/// byte-wide, which is what the legacy devices use).
fn replay_port_sized(
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    port: u16,
    is_in: bool,
    size: u8,
) -> bool {
    let qualification =
        (u64::from(port) << 16) | if is_in { 0x8 } else { 0 } | u64::from(size.saturating_sub(1));
    let mut view = view(memory, guest);
    handle_exit(
        devices,
        apic,
        &mut view,
        guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("emulated port access")
}

/// Writes the 32-bit CAM register (port 0xCF8) from EAX.
fn pci_write_cam(
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    value: u32,
) {
    let rip = load_code(memory, &[0xEF]); // out dx, eax
    guest.rip = rip;
    guest.regs[0] = u64::from(value);
    guest.regs[2] = u64::from(pci::CONFIG_ADDRESS);
    assert!(replay_port_sized(
        memory,
        guest,
        devices,
        apic,
        pci::CONFIG_ADDRESS,
        false,
        4
    ));
}

/// Reads one configuration dword (port 0xCFC) into EAX.
fn pci_read_data(
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
) -> u32 {
    let rip = load_code(memory, &[0xED]); // in eax, dx
    guest.rip = rip;
    guest.regs[2] = u64::from(pci::CONFIG_DATA);
    assert!(replay_port_sized(
        memory,
        guest,
        devices,
        apic,
        pci::CONFIG_DATA,
        true,
        4
    ));
    guest.regs[0] as u32
}

#[test]
fn pci_configuration_ports_are_claimed() {
    assert!(emulate::handles_pci_port(pci::CONFIG_ADDRESS));
    assert!(emulate::handles_pci_port(pci::CONFIG_DATA + 3));
    assert!(!emulate::handles_pci_port(pci::CONFIG_ADDRESS - 1));
    assert!(!emulate::handles_pci_port(pci::CONFIG_DATA + 4));
    assert!(Devices::handles_port(pci::CONFIG_ADDRESS));
    assert!(Devices::handles_port(pci::CONFIG_DATA));
}

#[test]
fn pci_host_bridge_answers_its_identity() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xED]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Enable, bus 0, device 0, function 0, register 0.
    pci_write_cam(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        0x8000_0000,
    );
    let identity = pci_read_data(&mut memory, &mut guest, &mut devices, &mut apic);
    assert_eq!(identity & 0xFFFF, pci::HOST_BRIDGE_VENDOR_ID as u32);
    assert_eq!(identity >> 16, pci::HOST_BRIDGE_DEVICE_ID as u32);
}

#[test]
fn pci_exposes_virtio_functions_by_default_and_hides_them_in_legacy_mode() {
    let devices = Devices::new();
    assert_eq!(
        devices.pci.enumerate().len(),
        7,
        "host bridge plus 6 virtio functions"
    );
    let legacy = Devices::new_legacy();
    assert_eq!(legacy.pci.enumerate().len(), 1, "legacy mode: host bridge only");
}

#[test]
fn pci_virtio_functions_are_visible_on_bus_zero() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xED]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    for (slot, device_type) in [
        (emulate::PCI_CONSOLE_SLOT, pci::virtio_device_type::CONSOLE),
        (emulate::PCI_BLK_SLOT, pci::virtio_device_type::BLOCK),
        (emulate::PCI_NET_SLOT, pci::virtio_device_type::NET),
    ] {
        let cam = 0x8000_0000u32 | (u32::from(slot) << 11);
        pci_write_cam(&mut memory, &mut guest, &mut devices, &mut apic, cam);
        let identity = pci_read_data(&mut memory, &mut guest, &mut devices, &mut apic);
        assert_eq!(
            identity & 0xFFFF,
            pci::VIRTIO_VENDOR_ID as u32,
            "slot {slot} must expose the virtio vendor id"
        );
        assert_eq!(
            identity >> 16,
            u32::from(pci::VIRTIO_MODERN_DEVICE_ID_BASE + u16::from(device_type)),
            "slot {slot} must expose the modern virtio device id"
        );
    }
}

#[test]
fn pci_disabled_cam_reads_all_ones() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xED]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Without the enable bit the bridge answers as if the bus floated.
    pci_write_cam(&mut memory, &mut guest, &mut devices, &mut apic, 0);
    assert_eq!(
        pci_read_data(&mut memory, &mut guest, &mut devices, &mut apic),
        0xFFFF_FFFF
    );
}

#[test]
fn pci_virtio_bar_can_be_sized_and_placed_by_the_guest() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xEF, 0xED]);
    let mut guest = TestGuest::new(rip);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    // Console function BAR0 (offset 0x10).
    let cam = 0x8000_0000u32 | (u32::from(emulate::PCI_CONSOLE_SLOT) << 11) | 0x10;
    pci_write_cam(&mut memory, &mut guest, &mut devices, &mut apic, cam);
    // Program a 64-bit memory BAR at 0xFE00_0000.
    let rip = load_code(&mut memory, &[0xEF]);
    guest.rip = rip;
    guest.regs[0] = 0xFE00_0000;
    guest.regs[2] = u64::from(pci::CONFIG_DATA);
    assert!(replay_port_sized(
        &mut memory,
        &mut guest,
        &mut devices,
        &mut apic,
        pci::CONFIG_DATA,
        false,
        4
    ));
    let placed = devices.pci.memory_map().windows().len();
    assert!(placed >= 1, "the programmed BAR must appear in the map");
    assert_eq!(
        devices.pci.memory_map().find(0xFE00_0000).map(|w| w.size),
        Some(pci::VIRTIO_BAR_SIZE)
    );
}
// ---------------------------------------------------------------------------
// High-precision event timer (MMIO page at 0xFED0_0000).
// ---------------------------------------------------------------------------

#[test]
fn the_hpet_page_is_a_modeled_device_page() {
    assert_eq!(
        emulate::device_page(hpet::BASE_GPA),
        Some(emulate::DevicePage::Hpet)
    );
    assert_eq!(
        emulate::device_page(hpet::BASE_GPA + hpet::MMIO_SIZE as u64 - 4),
        Some(emulate::DevicePage::Hpet)
    );
    assert_eq!(emulate::device_page(hpet::BASE_GPA + 0x1000), None);
}

#[test]
fn hpet_capability_register_is_readable_through_the_device_page() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x48, 0x8B, 0x08]); // mov rcx, [rax]
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = hpet::BASE_GPA + u64::from(hpet::CAPS_ID);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b011,
        hpet::BASE_GPA + u64::from(hpet::CAPS_ID),
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(guest.regs[1], devices.hpet.caps().encode());
}

#[test]
fn hpet_configuration_and_counter_are_visible_to_the_guest() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x89, 0x08]); // mov [rax], ecx
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = hpet::BASE_GPA + u64::from(hpet::CONFIG);
    guest.regs[1] = u64::from(hpet::CONFIG_ENABLE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut config_view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut config_view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        hpet::BASE_GPA + u64::from(hpet::CONFIG),
    )
    .expect("emulated"));
    assert!(devices.hpet.enabled());
    // The counter advances with the device time base and reads back 64-bit.
    devices.hpet.advance_ticks(1000);
    assert_eq!(devices.hpet.counter(), 1000);
    let rip = load_code(&mut memory, &[0x48, 0x8B, 0x08]); // mov rcx, [rax]
    guest.rip = rip;
    guest.regs[0] = hpet::BASE_GPA + u64::from(hpet::COUNTER);
    let mut counter_view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut counter_view,
        &mut guest,
        ExitClass::EptViolation,
        0b011,
        hpet::BASE_GPA + u64::from(hpet::COUNTER),
    )
    .expect("emulated"));
    assert_eq!(guest.regs[1], 1000);
}
// ---------------------------------------------------------------------------
// I/O port dispatch table
// ---------------------------------------------------------------------------

#[test]
fn port_dispatcher_agrees_with_every_device_model() {
    // The table replaces a chain of per-model probes: it must claim exactly the
    // ports those probes claimed, otherwise a legacy access would silently fall
    // through to policy or be replayed by the wrong model.
    for port in 0..=u16::MAX {
        let expected = pic::Pic::handles_port(port)
            || port == emulate::POST_PORT
            || port == emulate::DEBUG_PORT
            || pit::handles_port(port)
            || rtc::handles_port(port)
            || uart::handles_port(port)
            || keyboard::handles_port(port)
            || vga::handles_port(port)
            || dma::handles_port(port)
            || fdc::handles_port(port)
            || system::handles_port(port)
            || fwcfg::handles_port(port)
            || emulate::handles_pci_port(port);
        assert_eq!(
            emulate::port_kind(port).is_some(),
            expected,
            "port {port:#06x}"
        );
        assert_eq!(Devices::handles_port(port), expected, "port {port:#06x}");
    }
    // `0xCF9` lives inside the PCI configuration window and is the reset port.
    assert_eq!(emulate::port_kind(0xCF9), Some(emulate::PortKind::System));
    assert_eq!(emulate::port_kind(0xCF8), Some(emulate::PortKind::Pci));
    // The DOS `0xE9` marker port is not part of the device model.
    assert_eq!(emulate::port_kind(0xE9), None);
}

#[test]
fn scalar_port_exit_does_not_decode_the_instruction() {
    // The fast path takes size, direction and port from the exit qualification
    // and advances RIP by the reported instruction length. RIP points at zeroed
    // memory here: decoding it would produce a different length or fail.
    let mut memory = machine();
    let mut guest = TestGuest::new(0x1000);
    guest.regs[0] = 0xFF;
    let mut devices = Devices::new();
    let mut view = view(&mut memory, &guest);
    // OUT to the PIC data port, byte access, instruction length 2.
    let qualification = u64::from(0x21u16) << 16;
    let handled = handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("emulated");
    assert!(handled);
    assert_eq!(guest.rip, 0x1002);
    assert_eq!(devices.pic.master().mask(), 0xFF);
}

// ---------------------------------------------------------------------------
// Legacy keyboard chain: 8042 -> guest INT 9 -> BDA ring -> firmware INT 16h
// ---------------------------------------------------------------------------

/// Adapter presenting the [`TestMemory`] byte vector as BIOS linear memory.
struct BiosLinearMemory<'a> {
    memory: &'a mut TestMemory,
}

impl bios::BiosMemory for BiosLinearMemory<'_> {
    fn read_u8(&mut self, linear: u32) -> Option<u8> {
        let mut byte = [0u8; 1];
        self.read(linear, &mut byte).then_some(byte[0])
    }

    fn write_u8(&mut self, linear: u32, value: u8) -> bool {
        self.write(linear, &[value])
    }

    fn read(&mut self, linear: u32, out: &mut [u8]) -> bool {
        self.memory.read_bytes(u64::from(linear), out)
    }

    fn write(&mut self, linear: u32, bytes: &[u8]) -> bool {
        let start = linear as usize;
        let Some(end) = start.checked_add(bytes.len()) else {
            return false;
        };
        if end > self.memory.bytes.len() {
            return false;
        }
        self.memory.write_bytes(u64::from(linear), bytes);
        true
    }
}

/// Disk backend with no medium: `INT 16h` never touches it.
struct NoDisk;

impl bios::BiosDisk for NoDisk {
    fn sectors(&self) -> u64 {
        0
    }

    fn read_sector(&mut self, _sector: u64, _out: &mut [u8; 512]) -> bool {
        false
    }
}

#[test]
fn dos_keyboard_chain_delivers_a_typed_key_through_the_bda_ring() {
    // A real BIOS lets DOS keep `INT 16h` (the vector still points at the
    // firmware), so the scancode path the guest actually runs is:
    // 8042 data port -> DOS `INT 9` copies scan+ASCII into the BDA ring ->
    // firmware `INT 16h` consumes that ring. Each half was tested alone; this
    // test drives the whole chain with the bytes a DOS handler writes.
    let mut codes = alloc::vec::Vec::new();
    keyboard::text_to_scancodes(b"d", &mut codes);
    let make = codes[0];
    assert_eq!(make, 0x20, "make code of `d`");

    let mut memory = machine();
    let mut guest = TestGuest::new(0x1000);
    let mut devices = Devices::new();
    assert!(devices.keyboard.push_scancode(make));
    // The 8042 latches IRQ1; `service_keyboard` raises the line and the guest
    // `INT 9` handler is what reads the data port.
    devices.pic.raise(1);

    // `IN AL, 0x60`: byte access, direction IN (bit 3), instruction length 2.
    {
        let mut view = view(&mut memory, &guest);
        let qualification = (u64::from(0x60u16) << 16) | 0x08;
        assert!(handle_exit_with_length(
            &mut devices,
            &mut apic::LocalApic::new(0),
            &mut view,
            &mut guest,
            ExitClass::IoPort,
            qualification,
            0,
            2,
        )
        .expect("replayed"));
    }
    assert_eq!(guest.regs[0] & 0xFF, u64::from(make));
    assert_eq!(guest.rip, 0x1002);
    assert!(
        !devices.keyboard.has_scancode(),
        "the port read consumed it"
    );

    // DOS `INT 9`: store scan/ASCII at the tail entry and advance the tail.
    use bios::BiosMemory as _;
    let mut memory = BiosLinearMemory {
        memory: &mut memory,
    };
    bios::initialise_bda(&mut memory);
    assert!(memory.write(bios::BDA_KEY_BUFFER, &[make, b'd']));
    // head = first slot + 2 (one entry queued), tail = first slot.
    assert!(memory.write(
        bios::BDA_KEYBOARD_HEAD,
        &(bios::KEY_BUFFER_FIRST_OFFSET + 2).to_le_bytes()
    ));
    assert!(memory.write(
        bios::BDA_KEYBOARD_TAIL,
        &bios::KEY_BUFFER_FIRST_OFFSET.to_le_bytes()
    ));

    // Firmware `INT 16h AH=00` must return exactly the queued key.
    let mut state = bios::BiosState::new();
    let mut registers = bios::BiosRegisters::new();
    let mut disk = NoDisk;
    let _ = state.handle(0x16, &mut registers, &mut memory, &mut disk);
    assert_eq!(
        registers.ax,
        (u16::from(make) << 8) | u16::from(b'd'),
        "INT 16h returned the ring entry"
    );
    let tail = {
        let bytes = memory.memory.slice(u64::from(bios::BDA_KEYBOARD_TAIL), 2);
        u16::from_le_bytes([bytes[0], bytes[1]])
    };
    assert_eq!(tail, bios::KEY_BUFFER_FIRST_OFFSET + 2, "tail advanced");

    // A second read finds the ring empty: AX = 0 and ZF set in the scratch byte.
    let mut registers = bios::BiosRegisters::new();
    let _ = state.handle(0x16, &mut registers, &mut memory, &mut disk);
    assert_eq!(registers.ax, 0);
    let scratch = memory.memory.slice(u64::from(bios::SCRATCH_GPA), 1)[0];
    assert_eq!(scratch & bios::SCRATCH_ZF, bios::SCRATCH_ZF);
}

#[test]
fn mmio_translates_linear_address_before_device_resolution() {
    let mut memory = machine();
    // Linear 0x1_0000 is deliberately mapped to the APIC GPA.
    memory.write_u64(GUEST_PT + 16 * 8, emulate::APIC_BASE | 0x3);
    let rip = load_code(&mut memory, &[0x89, 0x08]); // mov [rax], ecx
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0x1_0080;
    guest.regs[1] = 0x30;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        emulate::APIC_BASE + apic::reg::TPR as u64,
    )
    .expect("translated MMIO"));
    assert_eq!(apic.tpr(), 0x30);
}

#[test]
fn mmio_rejects_an_access_crossing_register_boundaries() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x89, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = CONSOLE_BASE + 0x4F;
    guest.regs[1] = 1;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(!handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        CONSOLE_BASE + 0x4F,
    )
    .expect("register crossing rejected"));
    assert_eq!(guest.rip, rip);
    assert_eq!(devices.console.read(virtio_console::reg::QUEUE_SEL), 0);
}

#[test]
fn mmio_immediate_write_does_not_use_the_source_register() {
    let mut memory = machine();
    // mov dword [rax], 1
    let rip = load_code(&mut memory, &[0xC7, 0x00, 1, 0, 0, 0]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = CONSOLE_BASE + u64::from(virtio_console::reg::QUEUE_SEL);
    guest.regs[1] = 0xFFFF_FFFF;
    let address = guest.regs[0];
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        address,
    )
    .expect("immediate MMIO write"));
    assert_eq!(devices.console.read(virtio_console::reg::QUEUE_SEL), 1);
}

#[test]
fn mmio_movsx_sign_extends_before_a_64_bit_register_write() {
    let mut memory = machine();
    // movsx rcx, byte [rax]
    let rip = load_code(&mut memory, &[0x48, 0x0F, 0xBE, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = APIC_TPR;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    apic.mmio_write(apic::reg::TPR, 0xFF80);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        APIC_TPR,
    )
    .expect("MOVSX replay"));
    assert_eq!(guest.regs[1], 0xFFFF_FFFF_FFFF_FF80);
}

#[test]
fn mmio_cmp_probe_is_rejected_without_side_effects() {
    let mut memory = machine();
    // cmp [rax], ecx
    let rip = load_code(&mut memory, &[0x39, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = CONSOLE_BASE + u64::from(virtio_console::reg::QUEUE_SEL);
    let address = guest.regs[0];
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(!handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        address,
    )
    .expect("CMP probe rejected"));
    assert_eq!(guest.rip, rip);
}

#[test]
fn rep_insb_prevalidation_does_not_consume_fw_cfg_bytes() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xF3, 0x6C]);
    let mut guest = TestGuest::new(rip);
    guest.regs[7] = 0xFFFF; // crosses from the last mapped page into 0x1_0000
    guest.regs[1] = 4;
    let mut devices = Devices::new();
    devices.fw_cfg.select(fwcfg::SIGNATURE);
    let qualification = (u64::from(fwcfg::DATA_PORT) << 16) | 0x08 | 0x10 | 0x20;
    let mut view = view(&mut memory, &guest);
    assert!(!handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("prevalidation failure"));
    assert_eq!(guest.rip, rip);
    assert_eq!(guest.regs[1], 4);

    // A retry at a mapped destination still starts at the signature's first
    // byte, proving the failed transfer consumed no device data.
    guest.regs[7] = DATA_PAGE;
    assert!(handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("retry"));
    assert_eq!(&memory.slice(DATA_PAGE, 4), b"QEMU");
}

#[test]
fn debug_console_ring_is_bounded_and_drains_without_allocation_failure() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xEE]); // out dx, al
    let mut guest = TestGuest::new(rip);
    guest.regs[2] = u64::from(emulate::DEBUG_PORT);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    let qualification = u64::from(emulate::DEBUG_PORT) << 16;
    for byte in 0..(emulate::DEBUG_CON_CAPACITY as u32 + 3) {
        guest.rip = rip;
        guest.regs[0] = u64::from(byte);
        assert!(handle_exit_with_length(
            &mut devices,
            &mut apic,
            &mut view,
            &mut guest,
            ExitClass::IoPort,
            qualification,
            0,
            1,
        )
        .expect("debug byte"));
    }
    let drained = devices.drain_debug_con();
    assert_eq!(drained.len(), emulate::DEBUG_CON_CAPACITY);
    assert_eq!(drained[0], 3);
    assert_eq!(
        drained[drained.len() - 1] as u32,
        (emulate::DEBUG_CON_CAPACITY as u32 + 2) & 0xFF
    );
    assert!(devices.drain_debug_con().is_empty());
}

#[test]
fn hpet_comparator_event_is_routed_before_guest_entry() {
    let mut devices = Devices::new();
    let mut apics = [apic::LocalApic::new(0)];
    devices
        .hpet
        .write(hpet::CONFIG, 4, u64::from(hpet::CONFIG_ENABLE));
    devices
        .hpet
        .write(hpet::COMPARATOR_BASE, 4, u64::from(hpet::TIMER_INT_ENABLE));
    devices.hpet.write(hpet::COMPARATOR_BASE + 8, 8, 10);
    assert!(devices.hpet.advance_ticks(10).contains(0));
    devices.sync_interrupt_lines(&mut apics, 0);
    assert_eq!(apics[0].pending_vector(), Some(emulate::HPET_IRQ_VECTOR));
}

#[test]
fn sync_routes_a_used_entry_to_every_matching_vcpu() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut seed_apic = apic::LocalApic::new(0);
    console_send(&mut memory, &mut devices, &mut seed_apic, &mut guest);
    // Logical destination mask 0b11, vector 0x41, level-triggered.
    let pin = CONSOLE_IRQ_LINE as u32;
    devices
        .ioapic
        .mmio_write(ioapic::REG_SELECT, ioapic::REDIRECTION_BASE + pin * 2);
    devices
        .ioapic
        .mmio_write(ioapic::REG_WINDOW, (1 << 11) | (1 << 15) | 0x41);
    devices
        .ioapic
        .mmio_write(ioapic::REG_SELECT, ioapic::REDIRECTION_BASE + pin * 2 + 1);
    devices.ioapic.mmio_write(ioapic::REG_WINDOW, 0b11 << 24);

    let mut apics = [apic::LocalApic::new(0), apic::LocalApic::new(1)];
    apics[0].mmio_write(apic::reg::LDR, 1 << 24);
    apics[1].mmio_write(apic::reg::LDR, 2 << 24);
    devices.sync_interrupt_lines(&mut apics, 0);
    assert_eq!(apics[0].pending_vector(), Some(0x41));
    assert_eq!(apics[1].pending_vector(), Some(0x41));
}

#[test]
fn sync_injects_pic_legacy_vector_into_the_current_vcpu() {
    let mut devices = Devices::new();
    init_legacy_pic(&mut devices);
    let mut apics = [apic::LocalApic::new(0), apic::LocalApic::new(1)];
    devices.uart.write(1, 1); // enable receive-data interrupt
    devices.uart.push_input(b"x");

    // The I/O APIC's physical destination 0 receives the APIC-mode vector,
    // while the shared PIC injects its legacy vector into current vCPU 1.
    devices.sync_interrupt_lines(&mut apics, 1);
    assert_eq!(apics[0].pending_vector(), Some(emulate::UART_IRQ_VECTOR));
    assert_eq!(apics[1].pending_vector(), Some(emulate::UART_IRQ_VECTOR));
    assert_eq!(devices.pic.master().isr(), 1 << uart::IRQ_LINE);
}

#[test]
fn second_level_walk_rejects_gpas_above_the_48_bit_limit() {
    let mut memory = machine();
    // The low 48-bit alias is mapped; bits 48+ must not alias it.
    assert!(walk_second_level(&mut memory, EPT_PML4, 0x1234).is_some());
    assert!(walk_second_level(&mut memory, EPT_PML4, (1u64 << 48) | 0x1234).is_none());
}

#[test]
fn memory_view_enforces_ept_write_permission() {
    let mut memory = machine();
    // Clear the EPT write bit on the 2 MiB leaf, keeping read/execute.
    memory.write_u64(EPT_PD, 0x0 | 0x5 | 0x80);
    let guest = TestGuest::new(CODE_PAGE);
    let mut view = view(&mut memory, &guest);
    let mut byte = [0u8; 1];
    assert!(view.read(DATA_PAGE, &mut byte));
    assert!(!view.write(DATA_PAGE, &[0x5A]));
    assert!(!view.write_physical(DATA_PAGE, &[0x5A]));
}

#[test]
fn linear_and_gpa_ranges_ending_on_a_page_boundary_validate() {
    let mut memory = machine();
    let guest = TestGuest::new(CODE_PAGE);
    let mut view = view(&mut memory, &guest);
    // The guest page table maps 0x0000..0x10000 and the EPT leaf maps
    // 0x000000..0x200000: both ranges end exactly at a mapped boundary.
    assert!(view.linear_range_valid(0xF000, 0x1000));
    assert!(!view.linear_range_valid(0xF000, 0x1001));
    assert!(view.gpa_range_valid(0x1F_FFF0, 16));
    assert!(!view.gpa_range_valid(0x1F_FFF0, 17));
}

#[test]
fn apic_page_byte_read_extracts_the_containing_dword_lane() {
    let mut memory = machine();
    // mov cl, byte [rax]
    let rip = load_code(&mut memory, &[0x8A, 0x08]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = emulate::APIC_BASE + 0x23;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(5);
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        emulate::APIC_BASE + 0x23,
    )
    .expect("byte MMIO read");
    assert!(handled);
    // APIC id 5 lives in bits 31:24 of the ID dword at offset 0x20.
    assert_eq!(guest.regs[1] & 0xFF, 5);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn string_ins_prevalidation_honours_ept_write_permission() {
    let mut memory = machine();
    // Deny writes in the second-level tables.
    memory.write_u64(EPT_PD, 0x0 | 0x5 | 0x80);
    let rip = load_code(&mut memory, &[0xF3, 0x6C]);
    let mut guest = TestGuest::new(rip);
    guest.regs[7] = DATA_PAGE;
    guest.regs[1] = 4;
    let mut devices = Devices::new();
    devices.fw_cfg.select(fwcfg::SIGNATURE);
    let qualification =
        (u64::from(fwcfg::DATA_PORT) << 16) | 0x08 | 0x10 | 0x20;
    let mut view = view(&mut memory, &guest);
    let handled = handle_exit_with_length(
        &mut devices,
        &mut apic::LocalApic::new(0),
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("no host error");
    assert!(!handled);
    assert_eq!(guest.rip, rip);
    assert_eq!(guest.regs[7], DATA_PAGE);
    // The fw_cfg cursor was not advanced by the refused transfer.
    assert_eq!(devices.fw_cfg.read_byte(), b'Q');
}

#[test]
fn control_register_exit_replays_cr8_from_instruction_bytes() {
    let mut memory = machine();
    // 44 0F 22 C1 : mov cr8, rcx (REX.R selects CR8, rm=1 selects RCX).
    let rip = load_code(&mut memory, &[0x44, 0x0F, 0x22, 0xC1]);
    let mut guest = TestGuest::new(rip);
    guest.regs[1] = 0x02;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut memory_view = view(&mut memory, &guest);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut memory_view,
        &mut guest,
        ExitClass::ControlRegister,
        0,
        0,
    )
    .expect("emulated cr8 write");
    assert!(handled);
    assert_eq!(apic.tpr(), 0x20);
    assert_eq!(guest.rip, rip + 4);
    drop(memory_view);

    // 44 0F 20 C0 : mov rax, cr8.
    let rip = load_code(&mut memory, &[0x44, 0x0F, 0x20, 0xC0]);
    let mut guest = TestGuest::new(rip);
    let mut memory_view = view(&mut memory, &guest);
    apic.mmio_write(apic::reg::TPR, 0x70);
    let handled = handle_exit(
        &mut devices,
        &mut apic,
        &mut memory_view,
        &mut guest,
        ExitClass::ControlRegister,
        0,
        0,
    )
    .expect("emulated cr8 read");
    assert!(handled);
    assert_eq!(guest.regs[0], 7);
    assert_eq!(guest.rip, rip + 4);
}

#[test]
fn device_state_snapshot_roundtrips() {
    let mut devices = Devices::new();
    assert!(devices.blk.write_sector(0, b"SNAP-DEV"));
    devices.rng.mix_seed(0x1234_5678);
    devices.console.push_input(b"console-in");
    devices.net.push_frame(b"frame-bytes");
    assert!(devices.hpet.write(
        hpet::CONFIG,
        4,
        u64::from(hpet::CONFIG_ENABLE)
    ));
    devices.hpet.advance_ticks(123);
    devices.rtc.set_unix_time(1_700_000_000);
    devices.pic.raise(1);
    devices.pit.write(0, 0x34);
    devices.pit.write(0, 0x05);
    devices.uart.push_input(b"uart-in");
    devices.uart.write(3, 0x83);
    devices.vga.write(0x3D4, 0x0C);
    devices.vga.write(0x3C8, 1);
    devices.vga.write(0x3C9, 0x3F);
    devices.vga.write(0x3C9, 0x15);
    devices.vga.write(0x3C9, 0x2A);
    devices.keyboard.push_scancode(0x1E);
    assert!(devices.keyboard.push_mouse_state(5, -3, 0x01));
    devices.vbe.xres = 640;
    devices.vbe.yres = 480;
    devices.vbe.bpp = 32;
    devices.vbe.enable = 0x41;
    assert!(devices.virtio_gpu.set_scanout_size(640, 480));
    devices.virtio_gpu.raise_config_event(0x1);
    devices
        .virtio_keyboard
        .push_event(1, 30, 1);
    devices
        .virtio_tablet
        .push_event(3, 0, 1234);
    devices.fdc.load_image(&vec![0x5A; 512 * 9]);
    let _ = devices.fw_cfg.add_file("etc/roundtrip", b"fw-cfg-data");
    devices.ioapic.set_pin(2, 0x55, false);
    let virtio_address =
        pci::PciAddress::bus0(emulate::PCI_CONSOLE_SLOT, 0).expect("console function");
    assert!(devices.pci.config_write(
        virtio_address,
        pci::config::BAR0,
        4,
        0xFE00_0000
    ));
    assert!(devices.pci.config_write(virtio_address, pci::config::BAR1, 4, 0));
    assert!(devices
        .pci
        .mmio_write(0xFE00_0000 + u64::from(pci::virtio_window::MSIX_TABLE) + 16, 4, 0xFEE0_0000));
    assert!(devices
        .pci
        .mmio_write(0xFE00_0000 + u64::from(pci::virtio_window::MSIX_TABLE) + 24, 4, 0x33));
    let msix_cap = devices
        .pci
        .function(virtio_address)
        .unwrap()
        .msix_capability()
        .unwrap()
        .config_offset as u16;
    assert!(devices.pci.config_write(
        virtio_address,
        msix_cap + 2,
        2,
        u32::from(pci::msix_control::ENABLE)
    ));
    let snapshot = devices.snapshot_state();
    assert_eq!(&snapshot[..8], b"S9DEVS4\0");
    let mut restored = Devices::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.vbe.xres, 640);
    assert_eq!(restored.vga.palette_entry(1), [0xFF, 0x55, 0xAA]);
    assert_eq!(restored.keyboard.mouse().pending_bytes(), 3);
    assert_eq!(restored.virtio_gpu.scanout_size(), (640, 480));
    assert_eq!(restored.virtio_gpu.events_read(), 1);
    assert_eq!(restored.virtio_keyboard.pending_events(), 1);
    assert_eq!(restored.virtio_tablet.pending_events(), 1);
    assert_eq!(restored.pci.enumerate().len(), 7);
    assert!(restored.pci.function(virtio_address).is_some());
    assert_eq!(
        restored.pci.memory_map().find(0xFE00_0000).map(|w| w.size),
        Some(pci::VIRTIO_BAR_SIZE)
    );
    assert!(restored.keyboard.has_scancode());
    assert_eq!(&restored.blk.disk()[..8], b"SNAP-DEV");
    assert_eq!(restored.console.pending_input(), 10);
    assert_eq!(restored.net.pending_frames(), 1);
    assert_eq!(restored.hpet.counter(), devices.hpet.counter());
    assert!(restored.hpet.enabled());
    assert_eq!(restored.rtc.ram(0), devices.rtc.ram(0));
    assert!(!restored.restore_state(&snapshot[..snapshot.len() - 1]));
}

/// Reads a little-endian u32 and advances `pos`.
fn test_read_u32(bytes: &[u8], pos: &mut usize) -> u32 {
    let value = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    value
}

/// Reads a length-prefixed byte blob and advances `pos`.
fn test_read_blob<'a>(bytes: &'a [u8], pos: &mut usize) -> &'a [u8] {
    let len = test_read_u32(bytes, pos) as usize;
    let slice = &bytes[*pos..*pos + len];
    *pos += len;
    slice
}

/// Rewrites an S9DEVS4 snapshot as a legacy S9DEVS3 blob: inline disk/RNG/PFN
/// fields and the first 14 slices, with the VGA and keyboard slices truncated
/// to their legacy lengths.
fn legacy_s9devs3_from_s9devs4(snapshot: &[u8]) -> Vec<u8> {
    assert_eq!(&snapshot[..8], b"S9DEVS4\0");
    let mut modern = 8usize;
    let blk = test_read_blob(snapshot, &mut modern);
    let rng = test_read_blob(snapshot, &mut modern);
    let balloon = test_read_blob(snapshot, &mut modern);
    let extra_count_pos = modern;
    assert_eq!(test_read_u32(snapshot, &mut modern), 18);

    // Block blob: header(6) + read_only(1) + transport(44) + queue(31) +
    // completed(4) + last_status(1) + disk length + disk.
    let read_only = blk[6];
    let disk_len_at = 6 + 1 + 44 + 31 + 4 + 1;
    let disk_len = u32::from_le_bytes(blk[disk_len_at..disk_len_at + 4].try_into().unwrap()) as usize;
    let disk = &blk[disk_len_at + 4..disk_len_at + 4 + disk_len];

    // RNG blob: header(6) + transport(44) + queue(31) + state(8) +
    // completed(4) + bytes(8).
    let rng_at = 6 + 44 + 31;
    let rng_state = u64::from_le_bytes(rng[rng_at..rng_at + 8].try_into().unwrap());
    let rng_completed = u32::from_le_bytes(rng[rng_at + 8..rng_at + 12].try_into().unwrap());
    let rng_bytes = u64::from_le_bytes(rng[rng_at + 12..rng_at + 20].try_into().unwrap());

    // Balloon blob: header(6) + transport(44) + two queues(62) +
    // completed(4) + count(4) + PFNs.
    let mut bp = 6 + 44 + 31 + 31 + 4;
    let pfn_count = test_read_u32(balloon, &mut bp) as usize;
    let mut pfns = Vec::with_capacity(pfn_count);
    for _ in 0..pfn_count {
        pfns.push(test_read_u32(balloon, &mut bp));
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"S9DEVS3\0");
    out.push(read_only);
    out.extend_from_slice(&(disk.len() as u32).to_le_bytes());
    out.extend_from_slice(disk);
    out.extend_from_slice(&rng_state.to_le_bytes());
    out.extend_from_slice(&rng_completed.to_le_bytes());
    out.extend_from_slice(&rng_bytes.to_le_bytes());
    out.extend_from_slice(&(pfns.len() as u32).to_le_bytes());
    for pfn in pfns {
        out.extend_from_slice(&pfn.to_le_bytes());
    }
    out.extend_from_slice(&14u32.to_le_bytes());
    for index in 0..14 {
        let slice = test_read_blob(snapshot, &mut modern);
        let slice = if index == 8 && slice.len() > 96 {
            &slice[..96]
        } else if index == 9 && slice.len() > 57 {
            &slice[..57]
        } else {
            slice
        };
        out.extend_from_slice(&(slice.len() as u32).to_le_bytes());
        out.extend_from_slice(slice);
    }
    let _ = extra_count_pos;
    out
}

#[test]
fn device_state_snapshot_restores_legacy_s9devs3() {
    let mut devices = Devices::new();
    devices.console.push_input(b"legacy");
    devices.vga.write(0x3C8, 0);
    devices.vga.write(0x3C9, 0x3F);
    devices.vga.write(0x3C9, 0);
    devices.vga.write(0x3C9, 0);
    devices.keyboard.push_scancode(0x1E);
    assert!(devices.keyboard.push_mouse_state(5, -3, 0x01));
    devices.vbe.xres = 640;
    assert!(devices.virtio_gpu.set_scanout_size(640, 480));
    devices.virtio_gpu.raise_config_event(0xF);
    devices.virtio_tablet.push_event(3, 0, 1234);
    let modern = devices.snapshot_state();
    let legacy = legacy_s9devs3_from_s9devs4(&modern);

    let mut restored = Devices::new();
    restored.vbe.xres = 999;
    restored.virtio_gpu.raise_config_event(0xF);
    restored.virtio_keyboard.push_event(1, 30, 1);
    restored.virtio_tablet.push_event(3, 0, 9);
    assert!(restored.restore_state(&legacy));
    assert_eq!(restored.console.pending_input(), 6);
    assert!(restored.keyboard.has_scancode());
    assert!(!restored.keyboard.mouse().has_data());
    assert_eq!(restored.vga.palette_entry(0), [0, 0, 0]);
    assert_eq!(restored.vbe.xres, 0);
    assert_eq!(restored.virtio_gpu.events_read(), 0);
    assert_eq!(restored.virtio_keyboard.pending_events(), 0);
    assert_eq!(restored.virtio_tablet.pending_events(), 0);
    assert_eq!(&restored.snapshot_state()[..8], b"S9DEVS4\0");
}

#[test]
fn device_state_snapshot_rejects_forged_headers_without_panic() {
    let mut devices = Devices::new();
    let snapshot = devices.snapshot_state();
    assert_eq!(&snapshot[..8], b"S9DEVS4\0");
    assert!(!devices.restore_state(&[]));
    assert!(!devices.restore_state(&snapshot[..snapshot.len() - 1]));
    let mut bad_magic = snapshot.clone();
    bad_magic[0] = b'X';
    assert!(!devices.restore_state(&bad_magic));
    let mut bad_blob_len = snapshot.clone();
    bad_blob_len[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!devices.restore_state(&bad_blob_len));

    let mut cursor = 8usize;
    let mut blob_ranges = Vec::new();
    for _ in 0..3 {
        let start = cursor;
        let _ = test_read_blob(&snapshot, &mut cursor);
        blob_ranges.push((start, cursor));
    }
    let extra_count = test_read_u32(&snapshot, &mut cursor) as usize;
    assert_eq!(extra_count, 18);
    let mut bad_extra_count = snapshot.clone();
    bad_extra_count[cursor - 4..cursor].copy_from_slice(&19u32.to_le_bytes());
    assert!(!devices.restore_state(&bad_extra_count));
    let first_slice_len = cursor;
    let mut bad_slice_len = snapshot.clone();
    bad_slice_len[first_slice_len..first_slice_len + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(!devices.restore_state(&bad_slice_len));
    let mut bad_blob_magic = snapshot.clone();
    let blk_start = blob_ranges[0].0 + 4;
    bad_blob_magic[blk_start] = b'X';
    assert!(!devices.restore_state(&bad_blob_magic));
}

/// Emulated guest MMIO write of 1, 2 or 4 bytes to a PCI BAR.
fn pci_virtio_write(
    devices: &mut Devices,
    apic: &mut apic::LocalApic,
    memory: &mut TestMemory,
    guest: &mut TestGuest,
    gpa: u64,
    size: u8,
    value: u32,
) -> bool {
    let code: &[u8] = match size {
        1 => &[0x88, 0x08],       // mov [rax], cl
        2 => &[0x66, 0x89, 0x08], // mov [rax], cx
        _ => &[0x89, 0x08],       // mov [rax], ecx
    };
    let rip = load_code(memory, code);
    guest.rip = rip;
    guest.regs[0] = gpa;
    guest.regs[1] = u64::from(value);
    let mut memory_view = view(memory, guest);
    handle_exit(
        devices,
        apic,
        &mut memory_view,
        guest,
        ExitClass::EptViolation,
        0b010,
        gpa,
    )
    .expect("no error")
}

#[test]
fn pci_virtio_block_queue_engine_serves_requests_through_bar() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let address =
        pci::PciAddress::bus0(emulate::PCI_BLK_SLOT, 0).expect("block function");
    let base = 0xFE00_0000u64;
    assert!(devices.pci.config_write(address, pci::config::BAR0, 4, base as u32));
    assert!(devices.pci.config_write(address, pci::config::BAR1, 4, 0));
    let common = base + u64::from(pci::virtio_window::COMMON);
    // Feature negotiation and DRIVER_OK through the PCI common config.
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        common + 0x0C,
        4,
        1
    ));
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        common + 0x14,
        1,
        virtio_blk::status::ACKNOWLEDGE
            | virtio_blk::status::DRIVER
            | virtio_blk::status::FEATURES_OK
            | virtio_blk::status::DRIVER_OK
    ));
    for (offset, size, value) in [
        (0x16u64, 2u8, 0u32),
        (0x18, 2, 8),
        (0x20, 4, BLK_DESC as u32),
        (0x24, 4, (BLK_DESC >> 32) as u32),
        (0x28, 4, BLK_AVAIL as u32),
        (0x2C, 4, (BLK_AVAIL >> 32) as u32),
        (0x30, 4, BLK_USED as u32),
        (0x34, 4, (BLK_USED >> 32) as u32),
        (0x1C, 2, 1),
    ] {
        assert!(pci_virtio_write(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            common + offset,
            size,
            value
        ));
    }
    // Backing disk: sector 0 starts with 'D'.
    let mut sector = [0u8; 512];
    sector[0] = b'D';
    devices.blk.write_sector(0, &sector);
    // Request chain: header (IN, sector 0), 512-byte data, status.
    memory.write_u64(BLK_HEADER, u64::from(virtio_blk::request::IN));
    memory.write_u64(BLK_HEADER + 8, 0);
    let chain = [
        virtio::Descriptor {
            addr: BLK_HEADER,
            len: 16,
            flags: virtio::DESC_F_NEXT,
            next: 1,
        },
        virtio::Descriptor {
            addr: BLK_DATA,
            len: 512,
            flags: virtio::DESC_F_NEXT | virtio::DESC_F_WRITE,
            next: 2,
        },
        virtio::Descriptor {
            addr: BLK_STATUS,
            len: 1,
            flags: virtio::DESC_F_WRITE,
            next: 0,
        },
    ];
    for (index, descriptor) in chain.iter().enumerate() {
        memory.write_bytes(
            BLK_DESC + index as u64 * virtio::DESCRIPTOR_SIZE,
            &descriptor.encode(),
        );
    }
    memory.write_bytes(BLK_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(BLK_AVAIL + 4, &0u16.to_le_bytes());
    // Driver notify through the PCI notify window drives the queue engine.
    let notify_off = devices
        .pci
        .virtio(address)
        .unwrap()
        .common
        .read(0x1E, 2)
        .unwrap();
    let notify = base
        + u64::from(pci::virtio_window::NOTIFY)
        + u64::from(notify_off) * 2;
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        notify,
        2,
        0
    ));
    assert_eq!(memory.slice(BLK_DATA, 1), b"D");
    assert_eq!(
        memory.slice(BLK_STATUS, 1)[0],
        virtio_blk::request_status::OK
    );
    assert_eq!(devices.blk.completed(), 1);
    assert_ne!(devices.pci.virtio(address).unwrap().isr_status() & 0x01, 0);
}

#[test]
fn pci_virtio_rng_queue_engine_serves_requests_through_bar() {
    let mut memory = machine();
    let mut guest = TestGuest::new(CODE_PAGE);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let address = pci::PciAddress::bus0(emulate::PCI_RNG_SLOT, 0).expect("rng function");
    let base = 0xFE00_0000u64;
    assert!(devices.pci.config_write(address, pci::config::BAR0, 4, base as u32));
    assert!(devices.pci.config_write(address, pci::config::BAR1, 4, 0));
    let common = base + u64::from(pci::virtio_window::COMMON);
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        common + 0x0C,
        4,
        1
    ));
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        common + 0x14,
        1,
        virtio_blk::status::ACKNOWLEDGE
            | virtio_blk::status::DRIVER
            | virtio_blk::status::FEATURES_OK
            | virtio_blk::status::DRIVER_OK
    ));
    for (offset, size, value) in [
        (0x16u64, 2u8, 0u32),
        (0x18, 2, 8),
        (0x20, 4, BLK_DESC as u32),
        (0x24, 4, (BLK_DESC >> 32) as u32),
        (0x28, 4, BLK_AVAIL as u32),
        (0x2C, 4, (BLK_AVAIL >> 32) as u32),
        (0x30, 4, BLK_USED as u32),
        (0x34, 4, (BLK_USED >> 32) as u32),
        (0x1C, 2, 1),
    ] {
        assert!(pci_virtio_write(
            &mut devices,
            &mut apic,
            &mut memory,
            &mut guest,
            common + offset,
            size,
            value
        ));
    }
    let descriptor = virtio::Descriptor {
        addr: BLK_DATA,
        len: 32,
        flags: virtio::DESC_F_WRITE,
        next: 0,
    };
    memory.write_bytes(BLK_DESC, &descriptor.encode());
    memory.write_bytes(BLK_AVAIL + 2, &1u16.to_le_bytes());
    memory.write_bytes(BLK_AVAIL + 4, &0u16.to_le_bytes());
    let notify_off = devices
        .pci
        .virtio(address)
        .unwrap()
        .common
        .read(0x1E, 2)
        .unwrap();
    let notify = base
        + u64::from(pci::virtio_window::NOTIFY)
        + u64::from(notify_off) * 2;
    assert!(pci_virtio_write(
        &mut devices,
        &mut apic,
        &mut memory,
        &mut guest,
        notify,
        2,
        0
    ));
    assert_eq!(devices.rng.completed(), 1);
    assert!(devices.rng.bytes_generated() >= 32);
    assert_eq!(
        u16::from_le_bytes(memory.slice(BLK_USED + 2, 2).try_into().unwrap()),
        1
    );
    assert_ne!(devices.pci.virtio(address).unwrap().isr_status() & 0x01, 0);
}

#[test]
fn pci_virtio_msix_notification_reaches_local_apic() {
    let mut memory = machine();
    let mut guest = TestGuest::new(0);
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let address =
        pci::PciAddress::bus0(emulate::PCI_CONSOLE_SLOT, 0).expect("valid slot");
    let base = 0xFE00_0000u64;
    assert!(devices.pci.config_write(
        address,
        pci::config::BAR0,
        4,
        base as u32
    ));
    assert!(devices.pci.config_write(
        address,
        pci::config::BAR1,
        4,
        (base >> 32) as u32
    ));
    let table = base + u64::from(pci::virtio_window::MSIX_TABLE);
    assert!(devices.pci.mmio_write(table + 16, 4, 0xFEE0_0000));
    assert!(devices.pci.mmio_write(table + 24, 4, 0x33));
    let cap = devices
        .pci
        .function(address)
        .unwrap()
        .msix_capability()
        .unwrap()
        .config_offset as u16;
    assert!(devices.pci.config_write(
        address,
        cap + 2,
        2,
        u32::from(pci::msix_control::ENABLE)
    ));
    assert!(devices.pci.mmio_write(base + 0x18, 2, 8));
    assert!(devices.pci.mmio_write(base + 0x1A, 2, 1));
    assert!(devices.pci.mmio_write(base + 0x20, 4, 0x2000));
    assert!(devices.pci.mmio_write(base + 0x28, 4, 0x3000));
    assert!(devices.pci.mmio_write(base + 0x30, 4, 0x4000));
    assert!(devices.pci.mmio_write(base + 0x1C, 2, 1));
    let off = devices.pci.mmio_read(base + 0x1E, 2).unwrap();
    let notify = base + u64::from(pci::virtio_window::NOTIFY) + u64::from(off) * 2;
    // Guest instruction: `mov [rax], cx` (16-bit notify write).
    let rip = load_code(&mut memory, &[0x66, 0x89, 0x08]);
    guest.rip = rip;
    guest.regs[0] = notify;
    guest.regs[1] = 0;
    let mut memory_view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut memory_view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        notify,
    )
    .expect("emulated notify write"));
    assert_eq!(
        apic.pending_vector(),
        Some(0x33),
        "the MSI-X message must be injected into the local APIC"
    );
}

#[test]
fn unknown_msr_injects_general_protection_and_does_not_advance_rip() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    guest.msr = Some(msr::MsrModel::new());
    guest.inject_supported = true;
    guest.regs[1] = 0x1234;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("msr replay"));
    assert!(guest.injected_gp);
    assert_eq!(guest.unknown_msrs, 1);
    assert_eq!(guest.rip, rip);
}

#[test]
fn rdmsr_tsc_adds_host_tsc_to_the_model_offset() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x0F, 0x32]);
    let mut guest = TestGuest::new(rip);
    let mut model = msr::MsrModel::new();
    model.set_tsc_offset(0x1000);
    guest.msr = Some(model);
    guest.host_tsc = 0x1_0000_0000;
    guest.regs[1] = 0x10;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::Msr,
        0,
        0,
    )
    .expect("msr replay"));
    assert_eq!(guest.regs[0], 0x1000);
    assert_eq!(guest.regs[2], 1);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn wide_out_to_vga_crtc_is_split_into_byte_ports() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0x66, 0xEF]);
    let mut guest = TestGuest::new(rip);
    guest.regs[0] = 0x1234;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let qualification = (0x3D4u64 << 16) | 0x1;
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit_with_length(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
        2,
    )
    .expect("wide VGA out"));
    assert_eq!(guest.regs[0], 0x1234);
    assert_eq!(guest.rip, rip + 2);
}
#[test]
fn pc_profile_unknown_port_reads_all_ones_and_write_is_ignored() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xED]);
    let mut guest = TestGuest::new(rip);
    guest.profile = emulate::MachineProfile::Pc;
    guest.regs[0] = 0x1122_3344_5566_7788;
    guest.regs[2] = 0x300;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    assert!(replay_port_sized(
        &mut memory, &mut guest, &mut devices, &mut apic, 0x300, true, 4
    ));
    assert_eq!(guest.regs[0], 0xFFFF_FFFF);
    assert_eq!(guest.rip, rip + 1);
    assert_eq!(guest.default_ports, 1);

    let rip = load_code(&mut memory, &[0xEF]);
    guest.rip = rip;
    guest.regs[0] = 0x1234_5678;
    guest.regs[2] = 0x301;
    assert!(replay_port_sized(
        &mut memory, &mut guest, &mut devices, &mut apic, 0x301, false, 4
    ));
    assert_eq!(guest.regs[0], 0x1234_5678);
    assert_eq!(guest.rip, rip + 1);
    assert_eq!(guest.default_ports, 2);
}

#[test]
fn pc_profile_unknown_ins_string_reads_all_ones() {
    let mut memory = machine();
    let rip = load_code(&mut memory, &[0xF3, 0x6C]);
    let mut guest = TestGuest::new(rip);
    guest.profile = emulate::MachineProfile::Pc;
    guest.regs[1] = 3;
    guest.regs[7] = DATA_PAGE;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let qualification = (0x302u64 << 16) | 0x8 | 0x10 | 0x20;
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::IoPort,
        qualification,
        0,
    )
    .expect("default string port"));
    assert_eq!(guest.regs[1], 0);
    assert_eq!(guest.regs[7], DATA_PAGE + 3);
    assert_eq!(guest.default_ports, 1);
}

#[test]
fn pc_profile_unknown_mmio_reads_all_ones() {
    let mut memory = machine();
    // mov eax, [0x9000]: 8B 04 25 00 90 00 00
    let rip = load_code(&mut memory, &[0x8B, 0x04, 0x25, 0x00, 0x90, 0x00, 0x00]);
    let mut guest = TestGuest::new(rip);
    guest.profile = emulate::MachineProfile::Pc;
    let mut devices = Devices::new();
    let mut apic = apic::LocalApic::new(0);
    let mut view = view(&mut memory, &guest);
    assert!(handle_exit(
        &mut devices,
        &mut apic,
        &mut view,
        &mut guest,
        ExitClass::EptViolation,
        0b001,
        0x9000,
    )
    .expect("default mmio"));
    assert_eq!(guest.regs[0], 0xFFFF_FFFF);
    assert_eq!(guest.rip, rip + 7);
    assert_eq!(guest.default_mmios, 1);
}
fn enable_vga_chain4(devices: &mut Devices) {
    devices.vga.write(0x3C4, 4);
    devices.vga.write(0x3C5, 0x0E);
    // Mode 13h doubleword addressing (CR14 bit 6), as programmed by the BIOS.
    devices.vga.write(0x3D4, 0x14);
    devices.vga.write(0x3D5, 0x40);
}

#[test]
fn ept_vga_aperture_serves_mov_write_and_read_byte_lanes() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let base = emulate::VGA_APERTURE_BASE;

    // mov [rsi], al
    let rip = load_code(&mut memory, &[0x88, 0x06]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.regs[0] = 0x5A;
    guest.regs[6] = base + 0x123;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x123,
        )
        .expect("vga byte write"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(devices.vga.linear_byte(0x123), 0x5A);

    // mov [rsi], eax splits into four little-endian byte lanes.
    let rip = load_code(&mut memory, &[0x89, 0x06]);
    guest.rip = rip;
    guest.regs[0] = 0x1122_3344;
    guest.regs[6] = base + 0x200;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x200,
        )
        .expect("vga dword write"));
    }
    assert_eq!(
        [
            devices.vga.linear_byte(0x200),
            devices.vga.linear_byte(0x201),
            devices.vga.linear_byte(0x202),
            devices.vga.linear_byte(0x203),
        ],
        [0x44, 0x33, 0x22, 0x11]
    );

    // mov eax, [rsi] reads the same little-endian lanes and zero-extends.
    let rip = load_code(&mut memory, &[0x8B, 0x06]);
    guest.rip = rip;
    guest.regs[0] = 0xFFFF_FFFF_FFFF_FFFF;
    guest.regs[6] = base + 0x200;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b001,
            base + 0x200,
        )
        .expect("vga dword read"));
    }
    assert_eq!(guest.regs[0], 0x1122_3344);
    assert_eq!(guest.rip, rip + 2);
}

#[test]
fn ept_vga_rep_stosb_writes_and_respects_budget() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let base = emulate::VGA_APERTURE_BASE;
    let rip = load_code(&mut memory, &[0xF3, 0xAA]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.regs[0] = 0x41;
    guest.regs[1] = 4;
    guest.regs[7] = base + 0x100;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x100,
        )
        .expect("rep stosb"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(guest.regs[7], base + 0x104);
    for offset in 0x100..0x104 {
        assert_eq!(devices.vga.linear_byte(offset), 0x41);
    }

    // Budget exhaustion leaves RIP on the instruction for the next exit.
    let count = emulate::MAX_STRING_ITERATIONS + 5;
    guest.rip = rip;
    guest.regs[1] = count;
    guest.regs[7] = base + 0x400;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x400,
        )
        .expect("rep stosb budget"));
    }
    assert_eq!(guest.rip, rip);
    assert_eq!(guest.regs[1], 5);
    assert_eq!(guest.regs[7], base + 0x400 + emulate::MAX_STRING_ITERATIONS);
    let remainder_address = guest.regs[7];
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            remainder_address,
        )
        .expect("rep stosb remainder"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(devices.vga.linear_byte(0x400), 0x41);
    assert_eq!(
        devices.vga.linear_byte(0x400 + (count - 1) as u32),
        0x41
    );
}

#[test]
fn ept_vga_rep_stosb_honours_direction_flag() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let base = emulate::VGA_APERTURE_BASE;
    let rip = load_code(&mut memory, &[0xF3, 0xAA]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.rflags = 1 << 10;
    guest.regs[0] = 0x33;
    guest.regs[1] = 2;
    guest.regs[7] = base + 0x300;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x300,
        )
        .expect("rep stosb down"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(guest.regs[7], base + 0x2FE);
    assert_eq!(devices.vga.linear_byte(0x300), 0x33);
    assert_eq!(devices.vga.linear_byte(0x2FF), 0x33);
}

#[test]
fn ept_vga_rep_movsb_copies_both_directions() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let base = emulate::VGA_APERTURE_BASE;
    for i in 0..4u32 {
        devices.vga.write_linear_byte(0x300 + i, 0xA0 + i as u8);
    }
    let rip = load_code(&mut memory, &[0xF3, 0xA4]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.regs[1] = 4;
    guest.regs[6] = base + 0x300;
    guest.regs[7] = DATA_PAGE;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b001,
            base + 0x300,
        )
        .expect("rep movsb from vga"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(guest.regs[6], base + 0x304);
    assert_eq!(guest.regs[7], DATA_PAGE + 4);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(
        &memory.bytes[DATA_PAGE as usize..DATA_PAGE as usize + 4],
        &[0xA0, 0xA1, 0xA2, 0xA3]
    );

    device_write_guest(&mut memory, DATA_PAGE + 0x10, &[0x50, 0x51, 0x52, 0x53]);
    guest.rip = rip;
    guest.regs[1] = 4;
    guest.regs[6] = DATA_PAGE + 0x10;
    guest.regs[7] = base + 0x500;
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x500,
        )
        .expect("rep movsb to vga"));
    }
    assert_eq!(guest.rip, rip + 2);
    assert_eq!(guest.regs[1], 0);
    for i in 0..4u32 {
        assert_eq!(devices.vga.linear_byte(0x500 + i), 0x50 + i as u8);
    }
}

#[test]
fn ept_vga_rep_stosb_address_size_override_zero_extends_counters() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let base = emulate::VGA_APERTURE_BASE;
    let rip = load_code(&mut memory, &[0x67, 0xF3, 0xAA]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.regs[0] = 0x77;
    guest.regs[1] = 0x1_0000_0003;
    guest.regs[7] = 0x1_0000_0000 | (base + 0x600);
    {
        let mut memory_view = view(&mut memory, &guest);
        assert!(handle_exit(
            &mut devices,
            &mut apic,
            &mut memory_view,
            &mut guest,
            ExitClass::EptViolation,
            0b010,
            base + 0x600,
        )
        .expect("rep stosb 32-bit"));
    }
    assert_eq!(guest.rip, rip + 3);
    assert_eq!(guest.regs[1], 0);
    assert_eq!(guest.regs[7], base + 0x603);
    assert_eq!(devices.vga.linear_byte(0x600), 0x77);
    assert_eq!(devices.vga.linear_byte(0x602), 0x77);
    assert_eq!(devices.vga.linear_byte(0x603), 0);
}

#[test]
fn ept_string_outside_vga_is_not_consumed() {
    let mut memory = machine();
    let mut devices = Devices::new();
    enable_vga_chain4(&mut devices);
    let mut apic = apic::LocalApic::new(0);
    let rip = load_code(&mut memory, &[0xF3, 0xAA]);
    let mut guest = TestGuest::new(rip);
    guest.paging = false;
    guest.regs[0] = 0x11;
    guest.regs[1] = 1;
    guest.regs[7] = DATA_PAGE;
    let mut memory_view = view(&mut memory, &guest);
    assert!(!handle_exit(
        &mut devices,
        &mut apic,
        &mut memory_view,
        &mut guest,
        ExitClass::EptViolation,
        0b010,
        DATA_PAGE,
    )
    .expect("outside vga"));
    assert_eq!(guest.rip, rip);
    assert_eq!(guest.regs[1], 1);
}

fn device_write_guest(memory: &mut TestMemory, gpa: u64, bytes: &[u8]) {
    let start = gpa as usize;
    memory.bytes[start..start + bytes.len()].copy_from_slice(bytes);
}

#[test]
fn devices_snapshot_preserves_virtio_transport_and_blk_status() {
    let mut devices = Devices::new();
    let mut memory = TestMemory::new();
    enable_blk(&mut devices.blk, &mut memory);
    enable_net(&mut devices.net, &mut memory);
    assert!(devices.blk.ready());
    assert!(devices.blk.features_ok());
    assert!(devices.blk.queue_ready());
    assert!(devices.net.ready());
    assert!(devices.net.rx_ready());
    assert_eq!(devices.net.driver_features(), 1u64 << 32);

    let snapshot = devices.snapshot_state();
    let mut restored = Devices::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert_eq!(restored.blk.status(), devices.blk.status());
    assert_eq!(restored.blk.driver_features(), devices.blk.driver_features());
    assert_eq!(
        restored.blk.negotiated_features(),
        devices.blk.negotiated_features()
    );
    assert_eq!(
        restored.blk.interrupt_status(),
        devices.blk.interrupt_status()
    );
    assert!(restored.blk.features_ok());
    assert!(restored.blk.ready());
    assert!(restored.blk.queue_ready());
    assert_eq!(restored.net.status(), devices.net.status());
    assert_eq!(restored.net.driver_features(), devices.net.driver_features());
    assert_eq!(
        restored.net.interrupt_status(),
        devices.net.interrupt_status()
    );
    assert!(restored.net.ready());
    assert!(restored.net.rx_ready());
    assert!(restored.net.tx_ready());

    // A forged slice or corrupted transport state is rejected.
    assert!(!Devices::new().restore_state(&snapshot[..snapshot.len() - 1]));
    let mut forged = snapshot.clone();
    forged[12] ^= 0xFF;
    assert!(!Devices::new().restore_state(&forged));
}

fn enable_blk(device: &mut virtio_blk::VirtioBlk, memory: &mut TestMemory) {
    device.write(virtio_blk::reg::DRIVER_FEATURES_SEL, 1, memory);
    device.write(virtio_blk::reg::DRIVER_FEATURES, 1, memory);
    device.write(virtio_blk::reg::QUEUE_SEL, 0, memory);
    device.write(virtio_blk::reg::QUEUE_NUM, 8, memory);
    device.write(virtio_blk::reg::QUEUE_DESC_LOW, 0x1000, memory);
    device.write(virtio_blk::reg::QUEUE_AVAIL_LOW, 0x2000, memory);
    device.write(virtio_blk::reg::QUEUE_USED_LOW, 0x3000, memory);
    device.write(virtio_blk::reg::QUEUE_READY, 1, memory);
    device.write(
        virtio_blk::reg::STATUS,
        virtio_blk::status::ACKNOWLEDGE
            | virtio_blk::status::DRIVER
            | virtio_blk::status::FEATURES_OK
            | virtio_blk::status::DRIVER_OK,
        memory,
    );
}

fn enable_net(device: &mut virtio_net::VirtioNet, memory: &mut TestMemory) {
    device.write(virtio_net::reg::DRIVER_FEATURES_SEL, 1, memory);
    device.write(virtio_net::reg::DRIVER_FEATURES, 1, memory);
    for (select, desc, avail, used) in [(0u32, 0x1000u32, 0x2000u32, 0x3000u32), (1, 0x5000, 0x6000, 0x7000)] {
        device.write(virtio_net::reg::QUEUE_SEL, select, memory);
        device.write(virtio_net::reg::QUEUE_NUM, 8, memory);
        device.write(virtio_net::reg::QUEUE_DESC_LOW, desc, memory);
        device.write(virtio_net::reg::QUEUE_AVAIL_LOW, avail, memory);
        device.write(virtio_net::reg::QUEUE_USED_LOW, used, memory);
        device.write(virtio_net::reg::QUEUE_READY, 1, memory);
    }
    device.write(
        virtio_net::reg::STATUS,
        virtio_net::status::ACKNOWLEDGE
            | virtio_net::status::DRIVER
            | virtio_net::status::FEATURES_OK
            | virtio_net::status::DRIVER_OK,
        memory,
    );
}

fn last_slice_layout(snapshot: &[u8]) -> (usize, usize) {
    let mut cursor = 8usize;
    for _ in 0..3 {
        let len = u32::from_le_bytes(snapshot[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4 + len;
    }
    let count = u32::from_le_bytes(snapshot[cursor..cursor + 4].try_into().unwrap()) as usize;
    assert_eq!(count, 18);
    cursor += 4;
    for _ in 0..count - 1 {
        let len = u32::from_le_bytes(snapshot[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4 + len;
    }
    let len = u32::from_le_bytes(snapshot[cursor..cursor + 4].try_into().unwrap()) as usize;
    (cursor, cursor + 4 + len)
}

#[test]
fn devices_restore_is_atomic_when_the_last_slice_is_corrupted() {
    let mut source = Devices::new();
    source.console.push_input(b"migrated-state");
    let snapshot = source.snapshot_state();

    let mut target = Devices::new();
    let mut memory = TestMemory::new();
    enable_blk(&mut target.blk, &mut memory);
    target.console.push_input(b"local-state");
    let before = target.snapshot_state();
    assert_ne!(before, snapshot);

    let (len_pos, end) = last_slice_layout(&snapshot);
    assert_eq!(end, snapshot.len());
    let mut corrupted = snapshot.clone();
    let last_len = u32::from_le_bytes(corrupted[len_pos..len_pos + 4].try_into().unwrap());
    corrupted[len_pos..len_pos + 4].copy_from_slice(&(last_len - 1).to_le_bytes());
    corrupted.pop();
    assert!(!target.restore_state(&corrupted));
    assert_eq!(target.snapshot_state(), before);
}
