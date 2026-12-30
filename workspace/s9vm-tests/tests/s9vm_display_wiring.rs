//! L2: display/input wiring inside the s9vm device model.
//!
//! Pins the glue added for the graphical console: VBE ports through the exit
//! replay, the 8042 AUX mouse sharing the keyboard controller, and the
//! virtio-gpu/virtio-input PCI identities. v1 targets x86 16/32-bit BIOS
//! guests; Windows/UEFI/OVMF stay out of scope.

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

use alloc::vec::Vec;
use emulate::{handle_exit_with_length, Devices, GuestContext, MemoryView, PhysMemory, PortKind};
use exit::ExitClass;
use keyboard::KeyboardController;

struct Memory {
    bytes: Vec<u8>,
}

impl Memory {
    fn new() -> Self {
        Self {
            bytes: alloc::vec![0u8; 0x10000],
        }
    }
}

impl PhysMemory for Memory {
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

struct Guest {
    regs: [u64; 16],
    rip: u64,
}

impl Guest {
    fn new() -> Self {
        Self {
            regs: [0; 16],
            rip: 0,
        }
    }
}

impl GuestContext for Guest {
    fn gpr(&self, register: u8) -> u64 {
        self.regs[usize::from(register)]
    }
    fn set_gpr(&mut self, register: u8, value: u64) {
        self.regs[usize::from(register)] = value;
    }
    fn rip(&self) -> u64 {
        self.rip
    }
    fn set_rip(&mut self, rip: u64) {
        self.rip = rip;
    }
    fn cr3(&self) -> u64 {
        0
    }
    fn paging(&self) -> bool {
        false
    }
}

fn port_access(devices: &mut Devices, guest: &mut Guest, memory: &mut Memory, port: u16, write: bool, size: u8, value: u64) -> bool {
    guest.regs[0] = value;
    let mut view = MemoryView::new(memory, 0, 0, false);
    let mut apic = apic::LocalApic::new(0);
    // Bit 3 is 1 for IN, 0 for OUT.
    let qual = (u64::from(port) << 16) | (u64::from(!write) << 3) | u64::from(size - 1);
    handle_exit_with_length(
        devices,
        &mut apic,
        &mut view,
        guest,
        ExitClass::IoPort,
        qual,
        0,
        4,
    )
    .expect("port exit")
}

#[test]
fn vbe_ports_are_routed_through_the_exit_replay() {
    let mut devices = Devices::new();
    let mut guest = Guest::new();
    let mut memory = Memory::new();
    // Bochs DISPI: select XRES (1), write 640, select it again and read back.
    assert!(port_access(&mut devices, &mut guest, &mut memory, 0x1CE, true, 2, 1));
    assert!(port_access(&mut devices, &mut guest, &mut memory, 0x1CF, true, 2, 640));
    assert!(port_access(&mut devices, &mut guest, &mut memory, 0x1CE, true, 2, 1));
    assert!(port_access(&mut devices, &mut guest, &mut memory, 0x1CF, false, 2, 0));
    assert_eq!(guest.regs[0] & 0xFFFF, 640);
    assert_eq!(devices.vbe.xres, 640);
    assert_eq!(emulate::port_kind(0x1CE), Some(PortKind::Vbe));
    assert_eq!(emulate::port_kind(0x1CF), Some(PortKind::Vbe));
    assert_eq!(emulate::device_page(emulate::GPU_BASE), Some(emulate::DevicePage::Gpu));
    assert_eq!(
        emulate::device_page(emulate::INPUT_KEYBOARD_BASE),
        Some(emulate::DevicePage::InputKeyboard)
    );
    assert_eq!(
        emulate::device_page(emulate::INPUT_TABLET_BASE),
        Some(emulate::DevicePage::InputTablet)
    );
}

#[test]
fn keyboard_delegates_aux_mouse_and_reports_aux_status() {
    let mut controller = KeyboardController::new();
    controller.write(keyboard::STATUS_PORT, 0xA8);
    controller.write(keyboard::STATUS_PORT, 0xD4);
    controller.write(keyboard::DATA_PORT, 0xF4);
    let status = controller.read(keyboard::STATUS_PORT).expect("status");
    assert_ne!(status & 0x01, 0, "OUTPUT_FULL");
    assert_ne!(status & 0x20, 0, "AUX");
    assert_eq!(controller.read(keyboard::DATA_PORT), Some(0xFA));

    assert!(controller.push_mouse_state(5, -3, 0x01));
    assert!(controller.mouse_irq_pending());
    let status = controller.read(keyboard::STATUS_PORT).expect("status");
    assert_ne!(status & 0x01, 0);
    assert_ne!(status & 0x20, 0);
    let bytes = [
        controller.read(keyboard::DATA_PORT).unwrap(),
        controller.read(keyboard::DATA_PORT).unwrap(),
        controller.read(keyboard::DATA_PORT).unwrap(),
    ];
    assert_eq!(bytes, [0x09, 5, 0xFD]);
    assert!(!controller.mouse_irq_pending());
    assert_eq!(controller.read(keyboard::STATUS_PORT).unwrap() & 0x21, 0);
}

#[test]
fn keyboard_snapshot_roundtrips_mouse_and_accepts_legacy_prefix() {
    let mut controller = KeyboardController::new();
    controller.push_scancode(0x1E);
    controller.write(keyboard::STATUS_PORT, 0xA8);
    controller.write(keyboard::STATUS_PORT, 0xD4);
    controller.write(keyboard::DATA_PORT, 0xF4);
    let _ = controller.read(keyboard::DATA_PORT);
    assert!(controller.push_mouse_state(5, -3, 0x01));
    let snapshot = controller.snapshot_state();
    let mut restored = KeyboardController::new();
    assert!(restored.restore_state(&snapshot));
    assert_eq!(restored.snapshot_state(), snapshot);
    assert!(restored.has_scancode());
    assert!(restored.mouse_irq_pending());
    assert_eq!(restored.mouse().pending_bytes(), 3);

    // Legacy 57-byte controller-only slice resets the mouse to default.
    let legacy = &snapshot[..8 + 1 + 32 + 1 + 1 + 12 + 2];
    let mut legacy_restored = KeyboardController::new();
    assert!(legacy_restored.restore_state(legacy));
    assert!(legacy_restored.has_scancode());
    assert!(!legacy_restored.mouse().has_data());
}

#[test]
fn pci_exposes_gpu_and_input_identities() {
    let mut devices = Devices::new();
    assert_eq!(devices.pci.enumerate().len(), 7);
    devices.add_display_pci();
    assert_eq!(devices.pci.enumerate().len(), 10);
    let gpu = pci::VirtioCommonConfig::new(pci::virtio_device_type::GPU).unwrap();
    assert_eq!(gpu.num_queues(), 2);
    assert_eq!(gpu.device_features(), pci::virtio_features::VERSION_1);
    let input = pci::VirtioCommonConfig::new(pci::virtio_device_type::INPUT).unwrap();
    assert_eq!(input.num_queues(), 2);
    assert_eq!(input.device_features(), pci::virtio_features::VERSION_1);
}
