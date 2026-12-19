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

//! RISC-V facade re-exports (mirrors the x86_64 `facade` surface).
//!
//! Everything the neutral kernel code reaches via `crate::arch::*`.
//! Items marked "transitional stub" exist only so the riscv64 build
//! progresses; each is replaced by real code in a later jalon.

pub use super::riscv64::{
    boot_timestamp, cli, cpuid, hlt, interrupts_enabled, rdtsc, restore_flags, save_flags_and_cli,
    serial, speaker, sti, vgabuf,
};

pub use crate::arch::riscv64::vga_canvas::Canvas;

/// Neutral MAX_CPUS constant for riscv64 (matches x86_64 value).
pub const MAX_CPUS: usize = 32;

/// Merged VGA surface for riscv64: backend stubs + canvas.
pub mod vga {
    pub use crate::arch::riscv64::vga::*;
    // UI widget types (no-op surface for riscv64 serial console)
    pub enum DockEdge {
        Left,
        Right,
        Top,
        Bottom,
    }
    pub struct UiRect;
    pub struct UiLabel;
    pub struct UiPanel;
    pub struct UiTable;
    pub struct UiProgressBar;
    pub struct UiDockLayout;
    pub struct TerminalWidget;

    pub use crate::arch::riscv64::vga_canvas::Canvas;
}

// ---------------------------------------------------------------------------
// Transitional per-cpu stub. Real implementation via sscratch: jalon R2.5.
// ---------------------------------------------------------------------------
pub mod percpu {
    pub use super::MAX_CPUS;

    pub fn current_cpu_index() -> usize {
        0
    }
    pub fn current_cpu_index_fast() -> usize {
        0
    }
    pub fn cpu_count() -> usize {
        1
    }
    pub fn get_cpu_count() -> usize {
        1
    }
    pub fn init_boot_cpu(_hartid: u32) -> usize {
        0
    }
    pub fn init_gs_base(_idx: usize) {}
    pub fn set_kernel_rsp_current(_rsp: u64) {}
    pub fn mark_tlb_ready_current() {}
    pub fn tlb_ready(_index: usize) -> bool {
        true
    }
    pub fn set_signal_pending_current_for_task(_task_id: u64) {}
    pub fn set_signal_pending_for_cpu(_cpu: usize, _task_id: u64) {}
    pub fn take_signal_hint_current() -> Option<u64> {
        None
    }
    pub fn restore_signal_hint_current(_task_id: u64) {}
    pub fn clear_signal_hint_for_task(_task_id: u64) {}
    pub fn is_online(index: usize) -> bool {
        index == 0
    }
    pub fn online_count() -> usize {
        1
    }
    pub fn online_cpu_indices(out: &mut [usize]) -> usize {
        if out.is_empty() {
            0
        } else {
            out[0] = 0;
            1
        }
    }
    pub fn apic_id_by_cpu_index(index: usize) -> Option<u32> {
        if index == 0 {
            Some(0)
        } else {
            None
        }
    }
    pub fn cpu_index_by_apic(apic_id: u32) -> Option<usize> {
        if apic_id == 0 {
            Some(0)
        } else {
            None
        }
    }
    pub fn preempt_disable() {}
    pub fn preempt_enable() {}
    pub fn is_preemptible() -> bool {
        true
    }
    pub fn cpu_index_from_gs() -> usize {
        0
    }
}

// ---------------------------------------------------------------------------
// Transitional stubs for x86-only subsystems still referenced by shared code.
// Each disappears when its call-site is gated per-arch (jalons R4-R6).
// ---------------------------------------------------------------------------

pub mod tlb {
    pub fn init() {}
    pub fn local_page(_vaddr: crate::arch::xshim::VirtAddr) {}
    pub fn local_range(_start: crate::arch::xshim::VirtAddr, _end: crate::arch::xshim::VirtAddr) {}
    pub fn shootdown_range(
        _start: crate::arch::xshim::VirtAddr,
        _end: crate::arch::xshim::VirtAddr,
    ) {
    }
    pub fn shootdown_all() {}
}

pub mod apic_base {
    pub fn lapic_phys() -> u64 {
        0
    }
    pub fn lapic_id() -> u32 {
        0
    }
    pub fn is_initialized() -> bool {
        false
    }
    pub fn send_resched_ipi(_target: u32) -> bool {
        true
    }
    pub const REG_LVT_TIMER: u32 = 0x320;
    pub const REG_TIMER_INIT: u32 = 0x380;
    pub const REG_TIMER_CURRENT: u32 = 0x390;
    pub fn read_reg(_reg: u32) -> u32 {
        0
    }
}

pub mod smp {
    pub fn cpu_count() -> usize {
        1
    }
    pub fn init() -> Result<usize, &'static str> {
        Ok(1)
    }
    pub fn open_ap_scheduler_gate() {}
    pub fn broadcast_panic_halt() {}
}

pub mod pci {
    pub use super::pci_full::*;
}

pub mod gdt_selectors {
    // No segment selectors on RISC-V; iret-frame fields become arch-neutral.
    pub fn kernel_code_selector() -> u16 {
        0
    }
    pub fn kernel_data_selector() -> u16 {
        0
    }
    pub fn user_code_selector() -> u16 {
        0
    }
    pub fn user_data_selector() -> u16 {
        0
    }
}

pub mod tss {
    pub fn init() {}
    pub fn set_kernel_stack(_top: crate::arch::xshim::VirtAddr) {}
    pub fn set_kernel_stack_for(_cpu: usize, _top: crate::arch::xshim::VirtAddr) {}
    pub fn kernel_stack_for(_cpu: usize) -> Option<crate::ostd::mm::VirtAddr> {
        None
    }
}

pub mod io {
    // Port I/O does not exist on RISC-V (all MMIO). These trap loudly if
    // ever called rather than silently succeeding.
    #[inline]
    pub fn inb(_port: u16) -> u8 {
        panic!("port I/O unavailable on riscv64")
    }
    #[inline]
    pub fn outb(_port: u16, _val: u8) {
        panic!("port I/O unavailable on riscv64")
    }
    #[inline]
    pub fn inw(_port: u16) -> u16 {
        panic!("port I/O unavailable on riscv64")
    }
    #[inline]
    pub fn outw(_port: u16, _val: u16) {
        panic!("port I/O unavailable on riscv64")
    }
    #[inline]
    pub fn inl(_port: u16) -> u32 {
        panic!("port I/O unavailable on riscv64")
    }
    #[inline]
    pub fn outl(_port: u16, _val: u32) {
        panic!("port I/O unavailable on riscv64")
    }
}

pub mod mouse_ready_marker {}

pub mod keyboard {
    pub fn inject_hid_scancode(_sc: u8) {}
    pub use strat9_keymap::{KEY_DOWN, KEY_END, KEY_HOME, KEY_LEFT, KEY_RIGHT, KEY_UP};
    pub fn read_raw() -> Option<u8> {
        None
    }
    pub fn flush_raw() {}
    pub fn init() {}
    pub fn read_char() -> Option<u8> {
        crate::arch::serial::getc()
    }
    pub fn add_to_buffer(_c: char) {}
}

pub mod mouse {
    pub static MOUSE_READY: core::sync::atomic::AtomicBool =
        core::sync::atomic::AtomicBool::new(false);
    pub fn init() -> bool {
        false
    }
    pub fn handle_irq() {}
    pub struct MouseEvent {
        pub dx: i16,
        pub dy: i16,
        pub dz: i8,
        pub left: bool,
        pub right: bool,
        pub middle: bool,
    }
    pub fn read_event() -> Option<MouseEvent> {
        None
    }
    pub fn mouse_pos() -> (i32, i32) {
        (0, 0)
    }
    pub fn update_mouse_cursor(_x: usize, _y: usize) {}
    pub fn push_event_from_hid(_dx: i32, _dy: i32, _buttons: u8) {}
    pub fn inject_hid_scancode(_sc: u8) {}
}

pub mod syscall {
    pub fn init() {}
    pub fn set_kernel_rsp(_rsp: u64) {}
}

pub mod keyboard_layout {
    pub fn set_french_layout() {}
}

// VGA console macros: no-op on riscv64 (serial-only console).
#[macro_export]
macro_rules! vga_print {
    ($($arg:tt)*) => {{
        $crate::serial_print!($($arg)*)
    }};
}

#[macro_export]
macro_rules! vga_println {
    () => {
        $crate::vga_print!("\n")
    };
    ($($arg:tt)*) => {
        $crate::vga_print!("{}\n", format_args!($($arg)*))
    };
}

// Extended PCI surface used by hardware/pci_client.rs. Real ECAM driver: R5.
pub mod pci_full {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct PciAddress {
        pub bus: u8,
        pub device: u8,
        pub function: u8,
    }
    impl core::fmt::Debug for PciAddress {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "{}.{}.{}", self.bus, self.device, self.function)
        }
    }
    impl PciAddress {
        pub const fn new(bus: u8, device: u8, function: u8) -> Self {
            Self {
                bus,
                device,
                function,
            }
        }
    }
    #[derive(Clone, Copy, Debug)]
    pub struct PciDevice {
        pub address: PciAddress,
        pub vendor_id: u16,
        pub device_id: u16,
        pub class_code: u8,
        pub subclass: u8,
        pub prog_if: u8,
        pub revision: u8,
        pub header_type: u8,
        pub interrupt_line: u8,
        pub interrupt_pin: u8,
    }
    pub fn all_devices() -> alloc::vec::Vec<PciDevice> {
        alloc::vec::Vec::new()
    }

    /// RISC-V PCI hotplug is not wired yet.
    pub fn rescan() -> usize {
        0
    }
    pub fn invalidate_cache() {}
    pub fn probe_all(_crit: ProbeCriteria) -> alloc::vec::Vec<PciDevice> {
        alloc::vec::Vec::new()
    }
    pub fn probe_first(_crit: ProbeCriteria) -> Option<(PciAddress, PciDevice)> {
        None
    }
    pub fn read_u32_shim(_addr: PciAddress, _off: u8) -> u32 {
        0xFFFF_FFFF
    }
    pub fn enable_bus_master(_addr: PciAddress) {}
    pub fn read_bar(_addr: PciAddress, _idx: u8) -> Option<Bar> {
        None
    }
    pub mod vendor {
        pub const UNKNOWN: u16 = 0xFFFF;
        pub const INTEL: u16 = 0x8086;
        pub const VIRTIO: u16 = 0x1AF4;
    }
    pub mod device {
        pub const UNKNOWN: u16 = 0;
        pub const VIRTIO_NET: u16 = 0x1000;
        pub const VIRTIO_BLOCK: u16 = 0x1001;
        pub const VIRTIO_GPU: u16 = 0x1050;
        pub const VIRTIO_CONSOLE: u16 = 0x1043;
        pub const VIRTIO_RNG: u16 = 0x1044;
    }
    pub mod class {
        pub const UNCLASSIFIED: u8 = 0x00;
        pub const NETWORK: u8 = 0x02;
        pub const MASS_STORAGE: u8 = 0x01;
    }
    pub mod config {
        use super::PciAddress;
        pub const BAR0: u8 = 0x10;
        pub const COMMAND: u8 = 0x04;
        pub const INTERRUPT_LINE: u8 = 0x3C;
        pub const INTERRUPT_PIN: u8 = 0x3D;
        pub const STATUS: u8 = 0x06;
        pub const CAPABILITIES_PTR: u8 = 0x34;
        pub fn read_u32(_addr: PciAddress, _off: u8) -> u32 {
            0xFFFF_FFFF
        }
    }
    pub mod cap_id {
        pub const MSI: u8 = 0x05;
        pub const MSIX: u8 = 0x11;
    }
    pub mod command {
        pub const IO_SPACE: u16 = 0x1;
        pub const MEMORY_SPACE: u16 = 0x2;
        pub const BUS_MASTER: u16 = 0x4;
        pub const INTERRUPT_DISABLE: u16 = 0x400;
    }
    impl PciDevice {
        pub fn read_config_u8(&self, _off: u8) -> u8 {
            0xFF
        }
        pub fn read_config_u16(&self, _off: u8) -> u16 {
            0xFFFF
        }
        pub fn read_config_u32(&self, _off: u8) -> u32 {
            0xFFFF_FFFF
        }
        pub fn write_config_u8(&self, _off: u8, _v: u8) {}
        pub fn write_config_u16(&self, _off: u8, _v: u16) {}
        pub fn write_config_u32(&self, _off: u8, _v: u32) {}
        pub fn read_bar(&self, _idx: u8) -> Option<Bar> {
            None
        }
        pub fn enable_bus_master(&self) {}
    }

    pub struct Bar;
    impl Bar {
        pub fn phys_addr(&self) -> u64 {
            0
        }
        pub fn size(&self) -> u64 {
            0
        }
    }
    #[derive(Clone, Copy, Default)]
    pub struct ProbeCriteria {
        pub vendor_id: Option<u16>,
        pub device_id: Option<u16>,
        pub class_code: Option<u8>,
        pub subclass: Option<u8>,
        pub prog_if: Option<u8>,
    }
    impl ProbeCriteria {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn any() -> Self {
            Self::default()
        }
    }
    pub mod msi_cap {}

    pub fn find_virtio_device(_dev_id: u16) -> Option<(PciAddress, PciDevice)> {
        None
    }
    /// Refresh the cached PCI inventory; returns devices found (none yet:
    /// the real ECAM driver lands in R5).
    pub fn rescan_quiet() -> usize {
        0
    }
    pub mod msix_cap {}
    pub mod msix_ctrl {}
    pub mod msi_ctrl {}
    pub mod intel_eth {
        pub const E1000_82540EM: u16 = 0x100E;
        pub const E1000_82545EM: u16 = 0x100F;
        pub const E1000E_82574L: u16 = 0x10D3;
        pub const I217_LM: u16 = 0x153A;
        pub const I219_LM: u16 = 0x156F;
        pub const I219_V: u16 = 0x1570;
        pub const I225_LM: u16 = 0x15F2;
        pub const I225_V: u16 = 0x15F3;
        pub const I226_LM: u16 = 0x125B;
        pub const I226_V: u16 = 0x125C;
    }
    pub mod net_subclass {
        pub const ETHERNET: u8 = 0x00;
        pub const OTHER: u8 = 0x80;
    }
    pub mod storage_subclass {
        pub const SCSI: u8 = 0x00;
        pub const SATA: u8 = 0x01;
        pub const NVM: u8 = 0x02;
    }
    pub mod sata_progif {
        pub const AHCI: u8 = 0x01;
    }
    pub const MSI_ADDR_BASE: u32 = 0xFEE0_0000;
    pub const MSI_ADDR_DEST_SHIFT: u32 = 12;
}

// stac/clac: SMAP does not exist on RISC-V : no-ops.
pub fn stac() {}
pub fn clac() {}

// xsave/xcr0 helpers referenced by task.rs/framebuffer : always false on RISC-V.
pub mod cpuid_x86 {
    pub use crate::arch::riscv64::cpuid_x86_shim::CpuFeatures;
    pub fn host_uses_xsave() -> bool {
        false
    }
    pub fn host_default_xcr0() -> u64 {
        0
    }
    pub fn host_default_xcr0_fast() -> u64 {
        0
    }
    pub fn xsave_size_for_xcr0(_xcr0: u64) -> usize {
        512
    }
}

// pci_full re-exported as `pci` already; add missing submodules used by gfx/shell.
pub mod msi {
    pub fn enable(_dev: (), _vec: u8) {}
    pub fn probe_and_enable(_addr: crate::arch::pci::PciAddress, _vector: u8) -> bool {
        false
    }
}
pub mod vga_text {
    pub enum TextAlign {
        Left,
        Center,
        Right,
    }
    pub struct TextOptions;
    impl TextOptions {
        pub fn new() -> Self {
            TextOptions
        }
        pub fn align(self, _a: TextAlign) -> Self {
            self
        }
    }
    pub struct UiTheme;
    impl UiTheme {
        pub const DEFAULT: UiTheme = UiTheme;
    }
}

// io: MMIO-only on RISC-V; port accessors panic (see io stubs above).
pub mod io2 {
    pub use super::io::{inb, inl, inw, outb, outl, outw};
}

pub mod ring3_diag {
    pub fn validate_ring3_state(_rip: u64, _rsp: u64, _cs: u16, _ss: u16) {}
}

pub mod tss_extra {
    pub fn kernel_stack_for(_cpu: usize) -> Option<u64> {
        None
    }
}

// Wiring of the transitional stub modules into the neutral surface.

pub mod apic {
    pub use super::apic_base::*;
    pub const IPI_N3_MIGRATE_VECTOR: u8 = 0xF0;
    pub fn init(_addr: u64) {}
    pub fn eoi() {}
    pub fn is_present() -> bool {
        false
    }
    pub fn send_ipi_raw(_target: u32, _value: u32) {}
}

pub mod gdt {
    // No segment selectors on RISC-V; iret-frame fields become arch-neutral.
    #[derive(Clone, Copy)]
    pub struct SegmentSelector(pub u16);
    pub const fn kernel_code_selector() -> SegmentSelector {
        SegmentSelector(0)
    }
    pub const fn kernel_data_selector() -> SegmentSelector {
        SegmentSelector(0)
    }
    pub const fn user_code_selector() -> SegmentSelector {
        SegmentSelector(0)
    }
    pub const fn user_data_selector() -> SegmentSelector {
        SegmentSelector(0)
    }
    pub fn init() {}
}

pub mod idt {
    pub use crate::arch::riscv64::idt::*;
    pub struct InterruptReturnDecision {
        pub next_rsp: u64,
        pub old_fpu: *mut u8,
        pub new_fpu: *const u8,
        pub old_xcr0: u64,
        pub new_xcr0: u64,
        pub use_xsave: u64,
    }
}

pub mod pic {
    pub use crate::arch::riscv64::pic_stub::*;
    pub fn disable_permanently() {}
}

pub mod ioapic {
    pub fn init(_addr: u32, _gsi_base: u32) {}
    pub fn route_legacy_irq(
        _gsi: u8,
        _lapic: u32,
        _vector: u8,
        _ovr: &[Option<crate::acpi::madt::InterruptSourceOverride>; 16],
    ) {
    }
    pub fn mask_legacy_irq(
        _irq: u8,
        _ovr: &[Option<crate::acpi::madt::InterruptSourceOverride>; 16],
    ) {
    }
    pub fn store_madt_overrides(_ovr: &[Option<crate::acpi::madt::InterruptSourceOverride>; 16]) {}
    pub fn route_nic_irq(_irq: u8, _vector: u8) {}
}

pub mod timer {
    pub use crate::arch::riscv64::timer::*;
    pub const TIMER_HZ: u64 = 100;
    pub const NS_PER_TICK: u64 = 1_000_000_000 / TIMER_HZ;
    pub use crate::arch::riscv64::timer_extra::*;
    pub fn is_apic_timer_active() -> bool {
        false
    }
    pub fn apic_ticks_per_10ms() -> u32 {
        0
    }
    pub fn start_apic_timer_cached() {}
}
