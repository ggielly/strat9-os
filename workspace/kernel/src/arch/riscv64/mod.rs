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

//! RISC-V (riscv64) backend for Strat9-OS
//!
//! Minimal bring-up backend targeting QEMU `virt` (riscv64), booted by
//! OpenSBI in S-mode at 0x80200000 with a0 = hartid, a1 = DTB pointer.
//!
//! Implements the same API surface as `arch::x86_64` for the subset used
//! during early boot (jalon R1 of the port plan). Modules are added
//! incrementally as call-sites are migrated.

pub mod boot;
pub mod paging;
pub mod pci;
pub mod percpu;
pub mod plic;
pub mod rtc;
pub mod sbi;
pub mod serial;
pub mod timer;
pub mod trap;
pub mod virtio_blk;
pub mod virtio_mmio;
pub mod virtio_rng;

// ---------------------------------------------------------------------------
// Transitional stubs (x86-only subsystems). Each is scheduled to become a
// per-arch gated module or a real driver in later jalons (R4-R6).
// ---------------------------------------------------------------------------

pub mod vga {
    pub use super::{
        vga_shim::VGA_WRITER,
        vga_text::{TextAlign, TextOptions, UiTheme},
    };
    pub fn is_available() -> bool {
        false
    }
    /// Framebuffer console rendering mode (x86-shaped surface).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ConsoleMode {
        Full,
        Lite,
        Serial,
    }
    impl ConsoleMode {
        pub const fn as_str(self) -> &'static str {
            match self {
                ConsoleMode::Full => "full",
                ConsoleMode::Lite => "lite",
                ConsoleMode::Serial => "serial",
            }
        }
    }
    /// riscv64 has no framebuffer console yet: always serial-only.
    pub fn select_console_mode(_args: &strat9_abi::boot::KernelArgs) -> ConsoleMode {
        ConsoleMode::Serial
    }
    /// True when the console draws the minimal text-only surface.
    pub fn is_lite() -> bool {
        true
    }
    /// Run `f` with the VGA writer; there is no writer on a serial console.
    pub fn try_with_writer<R>(
        _f: impl FnOnce(&mut super::vga_shim::VgaWriterShim) -> R,
    ) -> Option<R> {
        None
    }
    #[allow(non_snake_case)]
    pub struct RgbColor;
    impl RgbColor {
        pub fn new(_r: u8, _g: u8, _b: u8) -> Self {
            RgbColor
        }
    }
    pub fn flush_display() {}

    // Extended surface (transitional: serial-only console, all no-ops)
    pub fn draw_pixel(_x: i32, _y: i32, _color: u32) {}
    pub fn draw_line(_x0: i32, _y0: i32, _x1: i32, _y1: i32, _color: u32) {}
    pub fn draw_rect(_x: i32, _y: i32, _w: i32, _h: i32, _color: u32) {}
    pub fn draw_text(_s: &str, _x: i32, _y: i32, _color: u32) {}
    pub fn fill_rect_alpha(_x: i32, _y: i32, _w: i32, _h: i32, _c: u32, _a: u8) {}
    #[derive(Clone, Copy)]
    pub struct FramebufferInfo {
        pub available: bool,
        pub width: usize,
        pub height: usize,
        pub pitch: usize,
        pub bpp: u16,
        pub red_size: u8,
        pub red_shift: u8,
        pub green_size: u8,
        pub green_shift: u8,
        pub blue_size: u8,
        pub blue_shift: u8,
        pub text_cols: usize,
        pub text_rows: usize,
        pub glyph_w: usize,
        pub glyph_h: usize,
    }
    pub fn framebuffer_info() -> FramebufferInfo {
        FramebufferInfo {
            available: false,
            width: 0,
            height: 0,
            pitch: 0,
            bpp: 0,
            red_size: 0,
            red_shift: 0,
            green_size: 0,
            green_shift: 0,
            blue_size: 0,
            blue_shift: 0,
            text_cols: 80,
            text_rows: 25,
            glyph_w: 8,
            glyph_h: 16,
        }
    }
    pub fn glyph_size() -> (usize, usize) {
        (8, 16)
    }
    pub fn present() {}
    pub fn set_clip_rect(_x: i32, _y: i32, _w: i32, _h: i32) {}
    pub fn reset_clip_rect() {}
    pub fn set_ui_scale(_s: UiScale) {}
    pub fn ui_draw_panel_widget(_x: i32, _y: i32, _w: i32, _h: i32) {}
    pub fn double_buffer_mode() -> bool {
        false
    }
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        fb_addr: u64,
        width: u32,
        height: u32,
        stride: u32,
        bpp: u16,
        _red_size: u8,
        _red_shift: u8,
        _green_size: u8,
        _green_shift: u8,
        _blue_size: u8,
        _blue_shift: u8,
    ) {
        let _ = (fb_addr, width, height, stride, bpp);
    }

    #[allow(dead_code)]
    pub extern "C" fn status_line_task_main() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }
    pub enum UiScale {
        Compact,
        Normal,
        Large,
    }
    impl UiScale {
        pub fn as_str(self) -> &'static str {
            "normal"
        }
        pub fn next(self) -> Self {
            self
        }
    }
    pub fn ui_scale_px(_scale: UiScale) -> u32 {
        8
    }
    pub fn width() -> usize {
        0
    }
    pub fn height() -> usize {
        0
    }
    pub fn screen_size() -> (usize, usize) {
        (0, 0)
    }
    pub fn begin_frame() -> bool {
        false
    }
    pub fn end_frame() {}
    pub fn fill_rect(_x: i32, _y: i32, _w: i32, _h: i32, _color: u32) {}
    pub fn text_rows() -> usize {
        0
    }
    pub fn text_cols() -> usize {
        0
    }
    pub fn set_double_buffer_mode(_b: bool) {}
    pub fn set_text_cursor(_col: usize, _row: usize) {}
    pub fn draw_text_cursor(_color: super::vga::RgbColor) {}
    pub fn hide_text_cursor() {}
    pub fn write_text(_s: &str) {}
    pub fn write_char(_c: char) {}
    pub fn scroll_view_up(_lines: usize) {}
    pub fn scroll_view_down(_lines: usize) {}
    pub fn scroll_to_live() {}
    pub fn start_selection(_x: usize, _y: usize) {}
    pub fn update_selection(_x: usize, _y: usize) {}
    pub fn end_selection() {}
    pub fn clear_selection() {}
    pub fn scrollbar_hit_test(_x: usize, _y: usize) -> bool {
        false
    }
    pub fn scrollbar_drag_to(_y: usize) {}
    pub fn scrollbar_click(_x: usize, _y: usize) {}
    pub fn update_mouse_cursor(_x: i32, _y: i32) {}
    pub fn panic_draw_direct(_lines: &[&str]) {}
    pub fn vga_debug_writeln(_s: &str) {}
}

pub mod vga_shim {
    // Minimal writer that discards output: on riscv64 the console is serial-only.
    pub struct VgaWriterShim;
    impl core::fmt::Write for VgaWriterShim {
        fn write_str(&mut self, _s: &str) -> core::fmt::Result {
            Ok(())
        }
    }
    impl VgaWriterShim {
        pub fn clear(&mut self) {}
        pub fn set_rgb_color(&mut self, _fg: super::vga::RgbColor, _bg: super::vga::RgbColor) {}
        pub fn write_bytes(&mut self, _s: &str) {}
        pub fn present_if_due(&mut self, _force: bool) {}
    }
    pub static VGA_WRITER: spin::Mutex<VgaWriterShim> = spin::Mutex::new(VgaWriterShim);
}

pub mod vgabuf {
    pub const VGABUF_LINE_LEN: usize = 256;
    pub fn vgabuf_write(_data: &[u8]) {}
    /// No buffered console render task exists on riscv64.
    pub fn console_task_active() -> bool {
        false
    }
    pub fn vgabuf_flush_to_framebuffer() {}
    pub fn vgabuf_flush_all() {}
}

pub mod boot_timestamp {
    static mut TSC_KHZ: u64 = 10_000; // QEMU virt timebase ~10 MHz
    pub fn init() {}
    pub fn tsc_khz() -> u64 {
        unsafe { core::ptr::addr_of!(TSC_KHZ).read() }
    }
    pub fn elapsed_ms() -> u64 {
        super::rdtsc() / 10_000
    }
    pub fn elapsed_us() -> u64 {
        super::rdtsc() / 10
    }
}

pub mod idt {
    // Trap handling arrives with jalon R2.1 (stvec).
    pub fn init() {}
    pub fn register_ahci_irq(_irq: u8) {}
    pub fn register_nvme_irq(_irq: u8) {}
    pub fn register_nvme_irq_vector(_irq: u8) {}
    pub fn register_virtio_block_irq(_irq: u8) {}
    pub fn register_xhci_irq(_irq: u8) {}
    pub fn register_xhci_irq_vector(_irq: u8) {}
    pub fn register_nic_irq(_irq: u8) {}
    pub fn register_acpi_sci_irq(_irq: u8) {}
}

use core::arch::asm;

/// Halt the CPU until the next interrupt (wfi = wait for interrupt).
#[inline]
pub fn hlt() {
    unsafe { asm!("wfi", options(nomem, nostack)) }
}

/// Disable interrupts (clear SIE in sstatus).
#[inline]
pub fn cli() {
    unsafe { asm!("csrci sstatus, 0x2", options(nomem, nostack)) }
}

/// Enable interrupts (set SIE in sstatus).
#[inline]
pub fn sti() {
    unsafe { asm!("csrsi sstatus, 0x2", options(nomem, nostack)) }
}

/// Check if interrupts (SIE) are enabled.
#[inline]
pub fn interrupts_enabled() -> bool {
    let v: usize;
    unsafe {
        asm!(
            "csrr {}, sstatus",
            out(reg) v,
            options(nomem, nostack)
        );
    }
    (v >> 1) & 1 == 1
}

/// Save interrupt state and disable interrupts.
///
/// Returns the raw sstatus value; restore with [`restore_flags`].
#[inline]
pub fn save_flags_and_cli() -> u64 {
    let v: u64;
    unsafe {
        asm!(
            "csrrc {0}, sstatus, {1}",
            out(reg) v,
            in(reg) 0x2usize,
            options(nomem, nostack)
        );
    }
    v
}

/// Restore interrupt state from a previous [`save_flags_and_cli`].
///
/// Only the SIE bit is restored; writing the full saved sstatus back would
/// clobber SPP/SPIE/FS/SUM bits changed by trap entry or FPU setup.
#[inline]
pub fn restore_flags(flags: u64) {
    if flags & 0x2 != 0 {
        unsafe {
            asm!("csrsi sstatus, 0x2", options(nomem, nostack));
        }
    } else {
        unsafe {
            asm!("csrci sstatus, 0x2", options(nomem, nostack));
        }
    }
}

/// Read the `time` CSR (rdtime equivalent) : cycle counter.
/// On QEMU virt this increments at a fixed frequency (~10 MHz via CLINT),
/// usable as an early monotonic timestamp source.
#[inline]
pub fn rdtsc() -> u64 {
    let v: u64;
    unsafe {
        asm!(
            "rdtime {0}",
            out(reg) v,
            options(nomem, nostack)
        );
    }
    v
}

/// No-op stubs for x86-only primitives kept temporarily at the facade
/// surface. These disappear as their call-sites are gated per-arch.

#[inline]
pub fn stac() {}
#[inline]
pub fn clac() {}

pub mod cpuid {
    /// Placeholder ISA-feature probe. Real implementation reads the
    /// `riscv,isa` device-tree property (jalon R1.4).
    #[derive(Default)]
    pub struct IsaFeatures {
        pub features: CpuFeatures,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct CpuFeature(pub u32);
    impl CpuFeature {
        pub const SMEP: CpuFeature = CpuFeature(1 << 0);
        pub const SMAP: CpuFeature = CpuFeature(1 << 1);
    }

    #[derive(Clone, Copy, Default, Debug)]
    pub struct CpuFeatures {
        bits: u64,
    }
    #[derive(Clone, Copy)]
    pub struct XsaveProfile {
        pub xcr0_mask: u64,
        pub area_size: usize,
    }
    pub trait FeatureMask {
        fn mask(&self) -> u64;
    }
    impl FeatureMask for CpuFeature {
        fn mask(&self) -> u64 {
            self.0 as u64
        }
    }
    impl FeatureMask for CpuFeatures {
        fn mask(&self) -> u64 {
            self.bits
        }
    }
    impl CpuFeatures {
        pub const SMEP: Self = Self {
            bits: CpuFeature::SMEP.0 as u64,
        };
        pub const SMAP: Self = Self {
            bits: CpuFeature::SMAP.0 as u64,
        };
        pub const fn from_bits_truncate(bits: u64) -> Self {
            Self { bits }
        }
        pub const fn bits(self) -> u64 {
            self.bits
        }
        pub fn contains<T: FeatureMask>(self, other: T) -> bool {
            self.bits & other.mask() == other.mask()
        }
    }

    pub fn init() {}

    pub fn host() -> IsaFeatures {
        IsaFeatures {
            features: CpuFeatures::default(),
        }
    }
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
    pub fn xcr0_for_features(_f: CpuFeatures) -> u64 {
        0
    }
    pub fn boot_xsave_profile() -> XsaveProfile {
        XsaveProfile {
            xcr0_mask: 0,
            area_size: 512,
        }
    }
    pub fn features_to_flags_string(_f: &IsaFeatures) -> alloc::string::String {
        alloc::string::String::new()
    }
}

pub mod speaker {
    /// PC speaker has no RISC-V equivalent: no-op.
    pub fn beep_phase(_n: u8) {}
    pub fn beep_startup() {}
    pub fn beep_panic() {}
}

pub mod cpuid_x86_shim {
    // Feature flags referenced by task.rs; all false on RISC-V.
    #[derive(Clone, Copy)]
    pub struct CpuFeatures;
    impl CpuFeatures {
        pub const SMEP: CpuFeatures = CpuFeatures;
        pub const SMAP: CpuFeatures = CpuFeatures;
    }
}

/// x86-only CPU extensions init : no-op on RISC-V.
pub fn init_cpu_extensions() {}

// VGA text options (serial-only console: no-ops)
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
    }
    pub struct UiTheme;
}

// Transitional extras -------------------------------------------------------

pub mod pic_stub {
    pub const PIC1_OFFSET: u8 = 0x20;
    pub const PIC2_OFFSET: u8 = 0x28;
    pub fn init(_o1: u8, _o2: u8) {}
    pub fn disable() {}
    pub fn enable_irq(_irq: u8) {}
}

pub mod timer_extra {
    pub fn init_pit(_hz: u32) {}
    pub fn stop_pit() {}
    pub fn calibrate_apic_timer() -> u32 {
        0
    }
}

pub mod vga_draw {
    use super::vga::UiScale;
    pub fn draw_pixel(_x: i32, _y: i32, _color: u32) {}
    pub fn draw_line(_x0: i32, _y0: i32, _x1: i32, _y1: i32, _color: u32) {}
    pub fn draw_rect(_x: i32, _y: i32, _w: i32, _h: i32, _color: u32) {}
    pub fn draw_text(_s: &str, _x: i32, _y: i32, _color: u32) {}
    pub fn fill_rect_alpha(_x: i32, _y: i32, _w: i32, _h: i32, _color: u32, _alpha: u8) {}
    pub fn glyph_size() -> (usize, usize) {
        (8, 16)
    }
    pub fn present() {}
    pub fn set_clip_rect(_x: i32, _y: i32, _w: i32, _h: i32) {}
    pub fn reset_clip_rect() {}
    pub fn set_ui_scale(_s: UiScale) {}
    pub fn ui_draw_panel_widget(_x: i32, _y: i32, _w: i32, _h: i32) {}
    pub fn double_buffer_mode() -> bool {
        false
    }
    pub fn status_line_task_main() {}
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        fb_addr: u64,
        width: u32,
        height: u32,
        stride: u32,
        bpp: u16,
        _red_size: u8,
        _red_shift: u8,
        _green_size: u8,
        _green_shift: u8,
        _blue_size: u8,
        _blue_shift: u8,
    ) {
        let _ = (fb_addr, width, height, stride, bpp);
    }
}

pub mod config_consts {
    pub const STATUS: u8 = 0x06;
    pub const CAPABILITIES_PTR: u8 = 0x34;
    pub const IO_SPACE: u16 = 0x1;
}

// Re-exports used by facade_riscv
pub use config_consts as pci_config_consts;
pub use timer_extra as timer_pit;
pub use vga_draw as vga_surface;

pub use timer_extra as riscv_timer_pit;

// Extended vga surface (wired from facade_riscv)
pub mod vga_canvas {
    pub struct Canvas;
    impl Canvas {
        pub fn new() -> Option<Self> {
            None
        }
        pub fn fill_rect(&mut self, _x: i32, _y: i32, _w: i32, _h: i32, _color: u32) {}
        pub fn draw_text(&mut self, _s: &str, _x: i32, _y: i32, _color: u32) {}
        pub fn draw_line(&mut self, _x0: i32, _y0: i32, _x1: i32, _y1: i32, _c: u32) {}
    }
}
