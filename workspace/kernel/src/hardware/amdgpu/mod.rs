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

//! Minimal AMDGPU driver for boot display.
//!
//! Provides basic framebuffer output on AMD GPUs (GCN/RDNA) for
//! real hardware bring-up. Supports only linear scanout (no 3D,
//! no acceleration, no display pipeline management).

pub mod regs;

use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use crate::{hardware::pci_client as pci, memory::PhysFrame};

/// ATI/AMD display controller vendor ID.
pub const AMD_VENDOR: u16 = 0x1002;

/// PCI class code for display controllers.
const CLASS_DISPLAY: u8 = 0x03;

/// MMIO register accessor.
struct Mmio {
    base: usize,
}

impl Mmio {
    /// # Safety
    /// `base` must be a valid MMIO-mapped address.
    unsafe fn new(base: usize) -> Self {
        Self { base }
    }

    fn read32(&self, off: u32) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + off as usize) as *const u32) }
    }

    fn write32(&self, off: u32, val: u32) {
        unsafe { core::ptr::write_volatile((self.base + off as usize) as *mut u32, val) }
    }
}

/// AMD GPU state.
pub struct AmdGpu {
    mmio: Mmio,
    fb_phys: u64,
    fb_virt: usize,
    fb_pitch: u32,
    fb_width: u32,
    fb_height: u32,
    #[allow(dead_code)] // Retained framebuffer geometry metadata.
    fb_bpp: u32,
    #[allow(dead_code)] // Retained framebuffer size metadata.
    fb_size: usize,
    /// Contiguous physical block backing the framebuffer.
    ///
    /// Kept so the block can be freed later (with `fb_order`) once the
    /// display is torn down. The block is never freed today.
    #[allow(dead_code)]
    fb_frame: PhysFrame,
    /// Buddy order of `fb_frame` (`2^fb_order` contiguous 4 KiB pages).
    #[allow(dead_code)]
    fb_order: u8,
}

static GPU: Mutex<Option<AmdGpu>> = Mutex::new(None);
static AVAILABLE: AtomicBool = AtomicBool::new(false);

pub fn is_available() -> bool {
    AVAILABLE.load(Ordering::Relaxed)
}

pub fn get_gpu() -> Option<spin::MutexGuard<'static, Option<AmdGpu>>> {
    if AVAILABLE.load(Ordering::Relaxed) {
        Some(GPU.lock())
    } else {
        None
    }
}

/// Probe PCI for AMD display devices and initialize.
pub fn init() {
    crate::serial_println!("[amdgpu] Probing PCI for AMD display...");

    let devs = pci::probe_all(pci::ProbeCriteria {
        vendor_id: Some(AMD_VENDOR),
        class_code: Some(CLASS_DISPLAY),
        ..pci::ProbeCriteria::any()
    });

    if devs.is_empty() {
        crate::serial_println!("[amdgpu] No AMD display device found");
        return;
    }

    let dev = &devs[0];
    crate::serial_println!(
        "[amdgpu] Found: {:04X}:{:04X} (class {:02X}:{:02X})",
        dev.vendor_id,
        dev.device_id,
        dev.class_code,
        dev.subclass
    );

    let bar0 = match dev.read_bar(0) {
        Some(pci::Bar::Memory32 { addr, .. }) => addr as u64,
        Some(pci::Bar::Memory64 { addr, .. }) => addr,
        _ => {
            crate::serial_println!("[amdgpu] BAR0 not a memory BAR");
            return;
        }
    };
    if bar0 == 0 || bar0 & 3 != 0 || bar0.checked_add(0x7000).is_none() {
        crate::serial_println!("[amdgpu] invalid BAR0 {:#x}", bar0);
        return;
    }
    dev.enable_memory_space();
    crate::memory::paging::ensure_identity_map_range(bar0, 0x7000);
    if !crate::memory::paging::is_hhdm_range_mapped_now(bar0, 0x7000) {
        crate::serial_println!("[amdgpu] BAR0 not mapped");
        return;
    }

    let hhdm = crate::memory::hhdm_offset();
    let mmio = unsafe { Mmio::new((bar0 + hhdm) as usize) };

    let chip_id = mmio.read32(regs::CHIP_ID);
    crate::serial_println!("[amdgpu] CHIP_ID={:#x}", chip_id);

    let vram_mb = match (chip_id >> 24) & 0xFF {
        0x26..=0x2D => 1024,
        0x32..=0x3D => 2048,
        0x4A..=0x4D => 4096,
        0x50..=0x56 => 8192,
        0x66..=0x6C => 8192,
        0x73..=0x7A => 16384,
        0x88..=0x8D => 16384,
        _ => 4096,
    };
    crate::serial_println!("[amdgpu] VRAM: {} MB", vram_mb);

    // Allocate the framebuffer.
    //
    // Physical contiguity is mandatory: the CRTC scans out one linear region
    // beginning at `fb_phys` and walking `pitch * height` bytes in order. A
    // block of independently allocated pages would let the CPU (writing via
    // the HHDM) and the scanout engine disagree on which bytes back a given
    // screen offset, producing a corrupted image. One contiguous buddy block
    // guarantees both views map identically.
    let (w, h, bpp) = (1024u32, 768u32, 32u32);
    let pitch = w * (bpp / 8);
    let fb_size = (pitch * h) as usize;
    let fb_pages = (fb_size + 4095) / 4096;
    let order = fb_pages.next_power_of_two().trailing_zeros() as u8;
    if order >= 63 {
        crate::serial_println!("[amdgpu] FB order {} too large", order);
        return;
    }

    let frame = match crate::sync::with_irqs_disabled(|t| {
        crate::memory::allocate_phys_contiguous(t, order)
    }) {
        Ok(f) => f,
        Err(_) => {
            crate::serial_println!("[amdgpu] FB alloc failed (order {})", order);
            return;
        }
    };

    let fb_phys = frame.start_address.as_u64();
    let fb_virt = crate::memory::phys_to_virt(fb_phys) as usize;

    // The contiguous allocator hands out raw memory, so clear the region
    // before it is handed to the display engine.
    unsafe {
        core::ptr::write_bytes(fb_virt as *mut u8, 0, fb_size);
    }

    let gpu = AmdGpu {
        mmio,
        fb_phys,
        fb_virt,
        fb_pitch: pitch,
        fb_width: w,
        fb_height: h,
        fb_bpp: bpp,
        fb_size,
        fb_frame: frame,
        fb_order: order,
    };

    gpu.configure_crtc();

    *GPU.lock() = Some(gpu);
    AVAILABLE.store(true, Ordering::Relaxed);
    crate::serial_println!("[amdgpu] Display: {}x{} @ {}bpp", w, h, bpp);
}

impl AmdGpu {
    fn configure_crtc(&self) {
        self.mmio.write32(regs::CRTC_CONTROL, 0);
        // Brief delay for CRTC disable to take effect
        for _ in 0..10000 {
            core::hint::spin_loop();
        }

        self.mmio
            .write32(regs::CRTC_FB_BASE_LO, self.fb_phys as u32);
        self.mmio
            .write32(regs::CRTC_FB_BASE_HI, (self.fb_phys >> 32) as u32);
        self.mmio.write32(regs::CRTC_FB_PITCH, self.fb_pitch / 4);
        self.mmio
            .write32(regs::CRTC_FB_SIZE, self.fb_width | (self.fb_height << 16));
        self.mmio.write32(
            regs::CRTC_DIMENSIONS,
            self.fb_width | (self.fb_height << 16),
        );
        self.mmio.write32(
            regs::CRTC_H_TOTAL,
            (self.fb_width + 160 - 1) | ((self.fb_width + 160 - 1) << 16),
        );
        self.mmio.write32(
            regs::CRTC_V_TOTAL,
            (self.fb_height + 30 - 1) | ((self.fb_height + 30 - 1) << 16),
        );
        self.mmio.write32(regs::CRTC_FORMAT, 0);
        self.mmio.write32(regs::CRTC_CONTROL, 1 << 0);
        // Brief delay for display pipeline to settle
        for _ in 0..50000 {
            core::hint::spin_loop();
        }

        crate::serial_println!("[amdgpu] CRTC configured");
    }

    pub fn present_region(&self, _x: u32, _y: u32, _w: u32, _h: u32) {}

    pub fn framebuffer_info(&self) -> (u64, u32, u32, u32) {
        (self.fb_phys, self.fb_width, self.fb_height, self.fb_pitch)
    }

    /// Virtual (HHDM) base address of the framebuffer.
    pub fn fb_virt(&self) -> usize {
        self.fb_virt
    }
}
