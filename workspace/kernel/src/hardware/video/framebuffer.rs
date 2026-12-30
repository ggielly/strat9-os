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

// Framebuffer abstraction layer
//
// Provides a unified framebuffer interface that can use:
// - UEFI bootloader framebuffer (firmware-provided, mapped write-combining)
// - VirtIO GPU framebuffer (native driver, zero-copy backing)
// - AMDGPU framebuffer (native driver, contiguous RAM buffer)
//
// Design rules:
// - One install path (`install`) publishes the lockless geometry snapshot,
//   sets the availability flag, and releases the buffers of the previous
//   source. Adding a new source cannot forget one of the three.
// - Geometry is published through a seqlock so a re-init (driver upgrade,
//   resolution change) cannot leave `width()`/`info()` stale.
// - Draw target selection lives in `CanvasBuffer` (S6), including the
//   optional cached back-buffer used when the scanout memory is uncached.
// - Presentation runs under the framebuffer lock: a concurrent draw must
//   never mutate the buffer the GPU is reading, and a re-init must never
//   free a buffer that is still being presented.
#![allow(dead_code)]

use crate::{
    framebuffer::{CanvasBuffer, DirtyRectSet, FramebufferOps, PRESENT_MIN_TICKS},
    hardware::virtio::gpu,
    memory::{self, phys_to_virt, PhysFrame},
};
use alloc::vec::Vec;
use core::{
    cell::UnsafeCell,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use spin::Mutex;

/// Maximum supported resolution
pub const MAX_WIDTH: u32 = 3840;
pub const MAX_HEIGHT: u32 = 2160;
/// Upper bound on one scanout surface (matches HeapScreen's limit).
pub const MAX_MODE_BYTES: usize = 64 * 1024 * 1024;
/// Largest physically contiguous scanout the buddy allocator can provide.
pub const MAX_CONTIGUOUS_MODE_BYTES: usize =
    (1usize << crate::memory::zone::MAX_ORDER) * 4096;

/// Scale a host-requested mode down proportionally when its backing would
/// exceed the largest contiguous allocation order.
pub fn clamp_mode_to_contiguous(width: u32, height: u32) -> (u32, u32) {
    if width == 0 || height == 0 {
        return (width, height);
    }
    let fits = |w: u32, h: u32| {
        (w as usize)
            .checked_mul(h as usize)
            .and_then(|pixels| pixels.checked_mul(4))
            .is_some_and(|bytes| bytes <= MAX_CONTIGUOUS_MODE_BYTES)
    };
    if fits(width, height) {
        return (width, height);
    }
    let scaled = |permille: u32| {
        (
            ((width as u64 * permille as u64) / 1000).max(1) as u32,
            ((height as u64 * permille as u64) / 1000).max(1) as u32,
        )
    };
    let mut low = 1u32;
    let mut high = 999u32;
    while low < high {
        let mid = (low + high + 1) / 2;
        let (w, h) = scaled(mid);
        if fits(w, h) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    scaled(low)
}
/// Modes offered in the `modes` file and shell help.
pub const SUPPORTED_MODES: [(u32, u32); 5] = [
    (640, 480),
    (800, 600),
    (1024, 768),
    (1280, 720),
    (1280, 1024),
];

/// True when `(width, height)` is one of the listed modes.
pub fn is_supported_mode(width: u32, height: u32) -> bool {
    SUPPORTED_MODES.contains(&(width, height))
}

/// Validate a runtime display mode.
pub fn validate_mode(width: u32, height: u32) -> Result<(), &'static str> {
    if width == 0 || height == 0 {
        return Err("invalid mode");
    }
    if width > MAX_WIDTH
        || height > MAX_HEIGHT
        || width > u16::MAX as u32
        || height > u16::MAX as u32
    {
        return Err("mode too large");
    }
    let stride = width.checked_mul(4).ok_or("mode stride overflow")?;
    let size = (stride as usize)
        .checked_mul(height as usize)
        .ok_or("mode size overflow")?;
    if size == 0 || size > MAX_MODE_BYTES {
        return Err("mode too large");
    }
    Ok(())
}

/// Framebuffer source
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FramebufferSource {
    Bootloader,
    VirtioGpu,
    AmdGpu,
    None,
}

/// Pixel format
#[derive(Clone, Copy, Debug)]
pub struct PixelFormat {
    pub red_mask: u32,
    pub red_shift: u8,
    pub green_mask: u32,
    pub green_shift: u8,
    pub blue_mask: u32,
    pub blue_shift: u8,
    pub bits_per_pixel: u8,
}

impl PixelFormat {
    const fn zero() -> Self {
        Self {
            red_mask: 0,
            red_shift: 0,
            green_mask: 0,
            green_shift: 0,
            blue_mask: 0,
            blue_shift: 0,
            bits_per_pixel: 0,
        }
    }

    /// True for the common XRGB layout used by UEFI GOP on x86:
    /// red in bits 16..23, green 8..15, blue 0..7 (little-endian bytes
    /// B,G,R,X). This is the layout the SIMD `convert_bgr_to_argb` produces.
    pub fn is_xrgb8888(&self) -> bool {
        self.bits_per_pixel == 32
            && self.red_shift == 16
            && self.green_shift == 8
            && self.blue_shift == 0
    }

    /// Pack an RGB888 triple (wire format) into this framebuffer's native
    /// 32-bit pixel layout. The unused/alpha byte is set opaque.
    pub fn pack_rgb(&self, r: u8, g: u8, b: u8) -> u32 {
        let mut v = ((r as u32) << self.red_shift)
            | ((g as u32) << self.green_shift)
            | ((b as u32) << self.blue_shift);
        if self.bits_per_pixel == 32 {
            v |= 0xFF00_0000;
        }
        v
    }

    /// Whether the draw paths can render this format without conversion.
    ///
    /// `blit_rect` consumes packed XRGB8888, and the pixel/fill paths use the
    /// shifts directly, so only 32/24 bpp with the canonical R-G-B order is
    /// accepted. Anything else is rejected at init instead of being displayed
    /// with swapped channels.
    pub fn is_supported(&self) -> bool {
        matches!(
            (
                self.bits_per_pixel,
                self.red_shift,
                self.green_shift,
                self.blue_shift
            ),
            (32, 16, 8, 0) | (24, 16, 8, 0)
        )
    }
}

impl Default for PixelFormat {
    /// Builds a default instance.
    fn default() -> Self {
        Self {
            red_mask: 0x00FF0000,
            red_shift: 16,
            green_mask: 0x0000FF00,
            green_shift: 8,
            blue_mask: 0x000000FF,
            blue_shift: 0,
            bits_per_pixel: 32,
        }
    }
}

/// Framebuffer information
#[derive(Clone, Copy, Debug)]
pub struct FramebufferInfo {
    pub base: u64,
    pub base_virt: usize,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub source: FramebufferSource,
}

impl FramebufferInfo {
    const fn zero() -> Self {
        Self {
            base: 0,
            base_virt: 0,
            width: 0,
            height: 0,
            stride: 0,
            format: PixelFormat::zero(),
            source: FramebufferSource::None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FramebufferRenderStats {
    pub present_pending: bool,
    pub dirty_region_count: usize,
    pub last_present_tick: u64,
}

unsafe impl Send for FramebufferInfo {}
unsafe impl Sync for FramebufferInfo {}

/// A physically contiguous buffer owned by the framebuffer subsystem.
struct OwnedBuffer {
    virt: *mut u8,
    frame: PhysFrame,
    order: u8,
}

impl OwnedBuffer {
    fn quota_bytes(&self) -> usize {
        1usize << (self.order as usize + 12)
    }
}

impl Drop for OwnedBuffer {
    fn drop(&mut self) {
        crate::sync::with_irqs_disabled(|token| {
            memory::free_phys_contiguous(token, self.frame, self.order);
        });
        crate::hardware::module::release_dma("framebuffer", self.quota_bytes());
    }
}

/// Main framebuffer structure
pub struct Framebuffer {
    info: FramebufferInfo,
    /// Shared canvas: dirty tracking, present throttling, SIMD ops, and the
    /// single implementation of draw-target selection.
    pub canvas: CanvasBuffer,
    /// Scanout buffer owned by the framebuffer (VirtIO GPU only). `None` means
    /// the hardware framebuffer belongs to firmware or another driver.
    double_buffer: Option<OwnedBuffer>,
    /// Bounded pool of previously used scanout buffers (at most one per order),
    /// kept forever so lockless readers cannot touch freed scanout memory.
    retired_buffers: Vec<OwnedBuffer>,
    /// Whether draws target `double_buffer`.
    use_double_buffer: bool,
    /// True when the VirtIO backing IS our double buffer (zero-copy present)
    zero_copy_backing: bool,
}

unsafe impl Send for Framebuffer {}
unsafe impl Sync for Framebuffer {}

static FRAMEBUFFER: Mutex<Option<Framebuffer>> = Mutex::new(None);
static FRAMEBUFFER_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Firmware framebuffer described during early boot.
///
/// Kept separately from [`FRAMEBUFFER`] because early boot runs before the
/// global allocator exists (the uncached fallback path may allocate a cached
/// back-buffer), and because a native driver must be allowed to take over
/// before the firmware buffer is published.
#[derive(Clone, Copy)]
struct BootFramebuffer {
    addr_virt: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: PixelFormat,
}
static BOOT_FRAMEBUFFER: Mutex<Option<BootFramebuffer>> = Mutex::new(None);

// ---------------------------------------------------------------------------
// Lockless geometry snapshot (seqlock)
// ---------------------------------------------------------------------------

struct InfoCell(UnsafeCell<FramebufferInfo>);
// SAFETY: all accesses go through `publish_info`/`read_info`, which implement
// the seqlock protocol (odd sequence = write in progress).
unsafe impl Sync for InfoCell {}

static FB_INFO: InfoCell = InfoCell(UnsafeCell::new(FramebufferInfo::zero()));
static FB_INFO_SEQ: AtomicU64 = AtomicU64::new(0);

/// Publish a new geometry snapshot.
///
/// The sequence counter makes the update replaceable: readers retry while a
/// write is in progress, so a driver upgrade or a future `set_mode` cannot
/// leave the lockless getters pointing at the previous source.
fn publish_info(info: FramebufferInfo) {
    let seq = FB_INFO_SEQ.load(Ordering::Relaxed);
    FB_INFO_SEQ.store(seq.wrapping_add(1), Ordering::Release);
    // SAFETY: exclusive writer by protocol (single writer under the FRAMEBUFFER
    // lock); readers only copy while the sequence is even and stable.
    unsafe { FB_INFO.0.get().write(info) };
    FB_INFO_SEQ.store(seq.wrapping_add(2), Ordering::Release);
}

fn read_info() -> Option<FramebufferInfo> {
    if !FRAMEBUFFER_INITIALIZED.load(Ordering::Acquire) {
        return None;
    }
    loop {
        let first = FB_INFO_SEQ.load(Ordering::Acquire);
        if first & 1 != 0 {
            core::hint::spin_loop();
            continue;
        }
        // SAFETY: the sequence is even, so no writer is active. A writer that
        // starts now bumps the sequence to odd and the comparison below fails.
        let info = unsafe { FB_INFO.0.get().read() };
        core::sync::atomic::fence(Ordering::Acquire);
        if FB_INFO_SEQ.load(Ordering::Acquire) == first {
            return Some(info);
        }
    }
}

/// Install a new framebuffer source atomically.
///
/// Every `init_*` goes through this helper so the availability flag, the
/// snapshot and the release of the previous source can never diverge.
fn install(fb: Framebuffer, info: FramebufferInfo) {
    let previous = {
        let mut guard = FRAMEBUFFER.lock();
        let previous = guard.replace(fb);
        publish_info(info);
        FRAMEBUFFER_INITIALIZED.store(true, Ordering::Release);
        previous
    };
    // Drop the lock before returning buffers to the allocator: the old
    // framebuffer is already unreachable, and rendering holds the lock for
    // the whole present, so no in-flight I/O can still reference it.
    if let Some(mut previous) = previous {
        previous.release_owned_buffers();
    }
}

fn validate_boot_geometry(
    addr_virt: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: &PixelFormat,
) -> Result<(), &'static str> {
    if addr_virt == 0 || width == 0 || height == 0 || stride == 0 {
        return Err("Invalid framebuffer parameters");
    }
    if width > MAX_WIDTH || height > MAX_HEIGHT {
        return Err("Framebuffer resolution exceeds MAX_WIDTH/MAX_HEIGHT");
    }
    if !format.is_supported() {
        return Err("Unsupported pixel format (expected 32/24 bpp R-G-B)");
    }
    let bytes_per_pixel = (format.bits_per_pixel as usize) / 8;
    let row_bytes = (width as usize)
        .checked_mul(bytes_per_pixel)
        .ok_or("Framebuffer row overflow")?;
    if (stride as usize) < row_bytes {
        return Err("Framebuffer stride smaller than width");
    }
    (stride as usize)
        .checked_mul(height as usize)
        .ok_or("Framebuffer size overflow")?;
    Ok(())
}

/// Record the firmware framebuffer without publishing it yet.
///
/// Called from early boot (before the allocator exists). [`init`] installs it
/// as the fallback source if no native driver takes over.
pub fn register_boot_framebuffer(
    addr_virt: usize,
    width: u32,
    height: u32,
    stride: u32,
    format: PixelFormat,
) -> Result<(), &'static str> {
    validate_boot_geometry(addr_virt, width, height, stride, &format)?;
    *BOOT_FRAMEBUFFER.lock() = Some(BootFramebuffer {
        addr_virt,
        width,
        height,
        stride,
        format,
    });
    Ok(())
}

impl Framebuffer {
    fn request_present(&mut self) {
        self.canvas.present_pending = true;
    }

    /// Present the pending dirty regions. Called with the framebuffer lock
    /// already held.
    fn present_locked(&mut self) {
        let dirty_empty = self.canvas.dirty.len == 0;
        if dirty_empty {
            self.canvas.present_pending = false;
            return;
        }

        if self.info.source == FramebufferSource::VirtioGpu {
            if let Some(db) = self.double_buffer.as_ref() {
                if self.zero_copy_backing {
                    // Coalesce the dirty rects into their bounding box, then
                    // present straight from the attached backing.
                    let mut bx0 = u32::MAX;
                    let mut by0 = u32::MAX;
                    let mut bx1 = 0u32;
                    let mut by1 = 0u32;
                    let mut idx = 0;
                    while idx < self.canvas.dirty.len {
                        let rect = self.canvas.dirty.rects[idx];
                        if rect.is_valid() {
                            bx0 = bx0.min(rect.x0);
                            by0 = by0.min(rect.y0);
                            bx1 = bx1.max(rect.x1);
                            by1 = by1.max(rect.y1);
                        }
                        idx += 1;
                    }
                    if bx1 > bx0 && by1 > by0 {
                        if let Some(gpu) = gpu::get_gpu() {
                            let _ = gpu.present_scanout_rect(bx0, by0, bx1 - bx0, by1 - by0);
                        }
                    }
                } else if let Some(gpu) = gpu::get_gpu() {
                    // Bounce path: the GPU copies from our buffer while we
                    // hold the lock, so no other core can draw into it.
                    let mut idx = 0;
                    while idx < self.canvas.dirty.len {
                        let rect = self.canvas.dirty.rects[idx];
                        if rect.is_valid() {
                            let _ = unsafe {
                                gpu.present_from_linear(
                                    db.virt,
                                    self.info.stride,
                                    rect.x0,
                                    rect.y0,
                                    rect.x1.saturating_sub(rect.x0),
                                    rect.y1.saturating_sub(rect.y0),
                                )
                            };
                        }
                        idx += 1;
                    }
                }
            }
        } else if self.canvas.draw_to_back {
            // Uncached scanout without PAT/WC support: draws land in the
            // cached canvas and are flushed here.
            self.canvas.present();
        }

        self.canvas.dirty.clear();
        self.canvas.present_pending = false;
        self.canvas.last_present_tick = crate::process::scheduler::ticks();
    }

    fn present_if_due(&mut self, force: bool) {
        if !self.canvas.present_pending {
            return;
        }
        let now = crate::process::scheduler::ticks();
        if force || now.saturating_sub(self.canvas.last_present_tick) >= PRESENT_MIN_TICKS {
            self.present_locked();
        }
    }

    /// Returns the buffers owned by this instance to the allocator and
    /// releases their module quota.
    fn release_owned_buffers(&mut self) {
        if self.zero_copy_backing && self.double_buffer.is_some() {
            if let Some(gpu) = gpu::get_gpu() {
                gpu.detach_external_backing();
            }
        }
        self.double_buffer = None;
        self.retired_buffers.clear();
        self.zero_copy_backing = false;
    }

    /// Initialize framebuffer with the bootloader-provided buffer.
    ///
    /// `addr_virt` must be the virtual address of the framebuffer (the HHDM
    /// alias or the bootloader's dedicated UC/WC alias), not the physical
    /// address.
    pub fn init_bootloader(
        addr_virt: usize,
        width: u32,
        height: u32,
        stride: u32,
        format: PixelFormat,
    ) -> Result<(), &'static str> {
        validate_boot_geometry(addr_virt, width, height, stride, &format)?;

        let info = FramebufferInfo {
            base: 0,
            base_virt: addr_virt,
            width,
            height,
            stride,
            format,
            source: FramebufferSource::Bootloader,
        };

        // The kernel maps the firmware framebuffer write-combining when PAT
        // allows it. If it does not, draw into a cached back-buffer and copy
        // dirty rects during `swap_buffers` instead of doing every pixel write
        // on uncached memory.
        let wc = crate::memory::paging::framebuffer_wc_supported();
        let mut canvas = CanvasBuffer {
            addr: addr_virt as *mut u8,
            width: width as usize,
            height: height as usize,
            pitch: stride as usize,
            bpp: format.bits_per_pixel as u16,
            back_buffer: None,
            draw_to_back: false,
            dirty: DirtyRectSet::empty(),
            track_dirty: true,
            present_pending: false,
            last_present_tick: 0,
            ops: FramebufferOps::detect(),
            wc,
            present_row_buf: None,
        };
        if !wc {
            canvas.enable_back_buffer();
        }
        let use_double_buffer = canvas.draw_to_back;

        let fb = Framebuffer {
            info,
            canvas,
            double_buffer: None,
            retired_buffers: Vec::new(),
            use_double_buffer,
            zero_copy_backing: false,
        };

        install(fb, info);

        log::info!(
            "[FB] Bootloader framebuffer: {}x{} @ {}bpp, stride={}, {}",
            width,
            height,
            format.bits_per_pixel,
            stride,
            if wc {
                "write-combining"
            } else {
                "uncached + back-buffer"
            }
        );

        Ok(())
    }

    /// Initialize framebuffer with VirtIO GPU
    ///
    /// G3: the double buffer is allocated FIRST and attached as the scanout
    /// resource backing itself, so draws land directly in what
    /// TRANSFER_TO_HOST_2D reads : presentation becomes zero-copy.
    pub fn init_virtio_gpu() -> Result<(), &'static str> {
        let gpu = crate::hardware::virtio::gpu::get_gpu().ok_or("VirtIO GPU not initialized")?;
        let gpu_info = gpu.info();
        if gpu_info.width == 0 || gpu_info.height == 0 {
            return Err("Invalid VirtIO GPU dimensions");
        }
        if gpu_info.width > MAX_WIDTH || gpu_info.height > MAX_HEIGHT {
            return Err("VirtIO GPU resolution exceeds MAX_WIDTH/MAX_HEIGHT");
        }

        let format = PixelFormat::default();

        // Allocate double buffer for VirtIO GPU (physically contiguous).
        let stride = gpu_info.stride;
        if (stride as usize) < (gpu_info.width as usize).saturating_mul(4) {
            return Err("Invalid VirtIO framebuffer stride");
        }
        let db_size = (stride as usize)
            .checked_mul(gpu_info.height as usize)
            .ok_or("Invalid VirtIO framebuffer size")?;
        if db_size == 0 {
            return Err("Invalid VirtIO framebuffer size");
        }
        let db_pages = db_size.div_ceil(4096);
        let db_order = db_pages.next_power_of_two().trailing_zeros() as u8;
        let db_frame = crate::sync::with_irqs_disabled(|token| {
            memory::allocate_phys_contiguous(token, db_order)
        })
        .map_err(|_| "Failed to allocate double buffer")?;
        if !crate::hardware::module::charge_dma("framebuffer", 1usize << (db_order as usize + 12)) {
            crate::sync::with_irqs_disabled(|token| {
                memory::free_phys_contiguous(token, db_frame, db_order);
            });
            return Err("Failed to allocate double buffer");
        }
        let db_phys = db_frame.start_address.as_u64();
        let db_virt = phys_to_virt(db_phys) as *mut u8;
        unsafe {
            // SAFETY: `db_virt` is a freshly allocated contiguous buffer of at
            // least `db_size` bytes.
            core::ptr::write_bytes(db_virt, 0, db_size);
        }

        // Attach the double buffer AS the resource backing (zero-copy path).
        // On failure we fall back to the legacy bounce-buffer behaviour.
        let zero_copy = match gpu.attach_external_backing(db_phys, db_size) {
            Ok(()) => {
                // Push the zeroed buffer to the scanout for a clean start.
                let _ = gpu.present_scanout_rect(0, 0, gpu_info.width, gpu_info.height);
                true
            }
            Err(e) => {
                log::warn!(
                    "[FB] external backing attach failed ({}): using bounce copy",
                    e
                );
                false
            }
        };

        let info = FramebufferInfo {
            base: db_phys,
            base_virt: db_virt as usize,
            width: gpu_info.width,
            height: gpu_info.height,
            stride: gpu_info.stride,
            format,
            source: FramebufferSource::VirtioGpu,
        };

        let canvas = CanvasBuffer {
            addr: db_virt,
            width: info.width as usize,
            height: info.height as usize,
            pitch: info.stride as usize,
            bpp: 32,
            back_buffer: None,
            draw_to_back: false,
            dirty: DirtyRectSet::empty(),
            track_dirty: true,
            present_pending: false,
            last_present_tick: 0,
            ops: FramebufferOps::detect(),
            // Scanout memory is cached RAM here: streaming stores would only
            // hurt subsequent reads.
            wc: false,
            present_row_buf: None,
        };

        let fb = Framebuffer {
            info,
            canvas,
            double_buffer: Some(OwnedBuffer {
                virt: db_virt,
                frame: db_frame,
                order: db_order,
            }),
            retired_buffers: Vec::new(),
            use_double_buffer: true,
            zero_copy_backing: zero_copy,
        };

        install(fb, info);

        log::info!(
            "[FB] VirtIO GPU framebuffer: {}x{} @ {}bpp, stride={} ({})",
            info.width,
            info.height,
            info.format.bits_per_pixel,
            info.stride,
            if zero_copy {
                "zero-copy backing"
            } else {
                "bounce copy"
            }
        );

        Ok(())
    }

    /// Initialize framebuffer with AMDGPU
    pub fn init_amd_gpu() -> Result<(), &'static str> {
        let (phys, width, height, pitch, base_virt) = {
            let gpu_guard = crate::hardware::amdgpu::get_gpu().ok_or("AMDGPU not available")?;
            let gpu = gpu_guard.as_ref().ok_or("AMDGPU not initialized")?;
            let (phys, width, height, pitch) = gpu.framebuffer_info();
            (phys, width, height, pitch, gpu.fb_virt())
        };

        if width == 0 || height == 0 || pitch == 0 {
            return Err("Invalid AMDGPU framebuffer geometry");
        }
        if width > MAX_WIDTH || height > MAX_HEIGHT {
            return Err("AMDGPU resolution exceeds MAX_WIDTH/MAX_HEIGHT");
        }

        let format = PixelFormat::default();

        let info = FramebufferInfo {
            base: phys,
            base_virt,
            width,
            height,
            stride: pitch,
            format,
            source: FramebufferSource::AmdGpu,
        };

        let canvas = CanvasBuffer {
            addr: base_virt as *mut u8,
            width: width as usize,
            height: height as usize,
            pitch: pitch as usize,
            bpp: 32,
            back_buffer: None,
            draw_to_back: false,
            dirty: DirtyRectSet::empty(),
            track_dirty: true,
            present_pending: false,
            last_present_tick: 0,
            ops: FramebufferOps::detect(),
            // The driver allocates the scanout from coherent RAM, mapped
            // write-back through the HHDM.
            wc: false,
            present_row_buf: None,
        };

        let fb = Framebuffer {
            info,
            canvas,
            double_buffer: None,
            retired_buffers: Vec::new(),
            use_double_buffer: false,
            zero_copy_backing: false,
        };

        install(fb, info);

        log::info!(
            "[FB] AMDGPU framebuffer: {}x{} @ {}bpp, stride={} bytes",
            info.width,
            info.height,
            info.format.bits_per_pixel,
            info.stride
        );

        Ok(())
    }

    /// Switch the VirtIO GPU scanout to a new mode at runtime.
    ///
    /// The new backing is created and committed before the old resource is
    /// released; any failure leaves the old mode working.
    pub fn set_mode(width: u32, height: u32) -> Result<(), &'static str> {
        validate_mode(width, height)?;
        let mut guard = FRAMEBUFFER.lock();
        let Some(fb) = guard.as_mut() else {
            return Err("framebuffer unavailable");
        };
        if fb.info.source != FramebufferSource::VirtioGpu {
            return Err("unsupported");
        }
        if fb.info.width == width && fb.info.height == height {
            return Ok(());
        }
        let gpu = gpu::get_gpu().ok_or("VirtIO GPU not initialized")?;
        let stride = width.checked_mul(4).ok_or("mode stride overflow")?;
        let db_size = (stride as usize)
            .checked_mul(height as usize)
            .ok_or("mode size overflow")?;

        let db_pages = db_size.div_ceil(4096);
        let db_order = db_pages.next_power_of_two().trailing_zeros() as u8;
        // Reuse a retired buffer of the same order when available; otherwise
        // allocate a fresh one.
        let (db_frame, db_virt, reused) =
            if let Some(pos) = fb.retired_buffers.iter().position(|b| b.order == db_order) {
                let buf = fb.retired_buffers.swap_remove(pos);
                let frame = buf.frame;
                let virt = buf.virt;
                // Ownership moves to the new double buffer below; do not let
                // OwnedBuffer::drop free the buffer we are reusing.
                core::mem::forget(buf);
                (frame, virt, true)
            } else {
                let frame = crate::sync::with_irqs_disabled(|token| {
                    memory::allocate_phys_contiguous(token, db_order)
                })
                .map_err(|_| "out of memory")?;
            if !crate::hardware::module::charge_dma("framebuffer", 1usize << (db_order as usize + 12)) {
                crate::sync::with_irqs_disabled(|token| {
                    memory::free_phys_contiguous(token, frame, db_order);
                });
                return Err("out of memory");
            }
                let virt = phys_to_virt(frame.start_address.as_u64()) as *mut u8;
                (frame, virt, false)
            };
        let db_phys = db_frame.start_address.as_u64();
        // SAFETY: `db_virt` is a contiguous buffer of at least `db_size` bytes
        // (freshly allocated or retired with the same order, hence same size).
        unsafe {
            core::ptr::write_bytes(db_virt, 0, db_size);
        }

        let old_resource_id = gpu.current_resource_id();
        let new_resource_id = if old_resource_id == 1 { 2 } else { 1 };
        if let Err(e) =
            gpu.create_scanout_resource(new_resource_id, width, height, db_phys, db_size)
        {
            // A reused buffer may still be referenced by a GPU resource, so
            // only a fresh allocation can be safely returned to the allocator.
            if !reused {
                crate::sync::with_irqs_disabled(|token| {
                    memory::free_phys_contiguous(token, db_frame, db_order);
                    crate::hardware::module::release_dma("framebuffer", 1usize << (db_order as usize + 12));
                });
            }
            return Err(e);
        }
        if let Err(e) = gpu.commit_scanout_resource(
            new_resource_id,
            width,
            height,
            stride,
            db_phys,
            db_virt,
            db_size,
        ) {
            let _ = gpu.unref_resource(new_resource_id);
            if !reused {
                crate::sync::with_irqs_disabled(|token| {
                    memory::free_phys_contiguous(token, db_frame, db_order);
                    crate::hardware::module::release_dma("framebuffer", 1usize << (db_order as usize + 12));
                });
            }
            return Err(e);
        }

        let format = fb.info.format;
        let new_info = FramebufferInfo {
            base: db_phys,
            base_virt: db_virt as usize,
            width,
            height,
            stride,
            format,
            source: FramebufferSource::VirtioGpu,
        };
        // Old scanout buffers are never returned to the allocator: lockless
        // SimpleDisplayAdapter::update_plane may still copy to an old
        // base_virt from a Framebuffer::info() snapshot, and taking the
        // FRAMEBUFFER lock there would hold a spinlock across GPU present or
        // sleep. Instead they stay in scanout memory in a bounded pool (at
        // most one per order) and are reused by a later mode switch.
        let old_buffer = fb.double_buffer.replace(OwnedBuffer {
            virt: db_virt,
            frame: db_frame,
            order: db_order,
        });
        fb.info = new_info;
        fb.canvas = CanvasBuffer {
            addr: db_virt,
            width: width as usize,
            height: height as usize,
            pitch: stride as usize,
            bpp: format.bits_per_pixel as u16,
            back_buffer: None,
            draw_to_back: false,
            dirty: DirtyRectSet::empty(),
            track_dirty: true,
            present_pending: false,
            last_present_tick: 0,
            ops: FramebufferOps::detect(),
            wc: false,
            present_row_buf: None,
        };
        fb.use_double_buffer = true;
        fb.zero_copy_backing = true;
        publish_info(new_info);
        if let Err(e) = gpu.present_scanout_rect(0, 0, width, height) {
            log::warn!("[FB] mode present failed: {}", e);
        }
        match gpu.unref_resource(old_resource_id) {
            Ok(()) => {
                if let Some(old) = old_buffer {
                    fb.retired_buffers.push(old);
                }
            }
            Err(e) => {
                log::warn!(
                    "[FB] old scanout resource {} unref failed ({}); old buffer leaked",
                    old_resource_id,
                    e
                );
                // The device may still DMA into this buffer: keep it allocated
                // (and its module quota charged) instead of letting Drop free it.
                if let Some(old) = old_buffer {
                    core::mem::forget(old);
                }
            }
        }
        drop(guard);
        log::info!(
            "[FB] VirtIO GPU mode set: {}x{} @ {}bpp, stride={}",
            new_info.width,
            new_info.height,
            new_info.format.bits_per_pixel,
            new_info.stride
        );
        Ok(())
    }

    /// Get framebuffer info (lockless: reads the seqlock snapshot)
    pub fn info() -> Option<FramebufferInfo> {
        read_info()
    }

    /// Get framebuffer width (lockless)
    pub fn width() -> u32 {
        read_info().map(|i| i.width).unwrap_or(0)
    }

    /// Get framebuffer height (lockless)
    pub fn height() -> u32 {
        read_info().map(|i| i.height).unwrap_or(0)
    }

    /// Get stride in bytes per row (lockless)
    pub fn stride() -> u32 {
        read_info().map(|i| i.stride).unwrap_or(0)
    }

    /// Check if framebuffer is initialized
    pub fn is_available() -> bool {
        FRAMEBUFFER_INITIALIZED.load(Ordering::Acquire)
    }

    /// Get framebuffer source (lockless)
    pub fn source() -> FramebufferSource {
        read_info()
            .map(|i| i.source)
            .unwrap_or(FramebufferSource::None)
    }

    pub fn render_stats() -> Option<FramebufferRenderStats> {
        FRAMEBUFFER
            .lock()
            .as_ref()
            .map(|fb| FramebufferRenderStats {
                present_pending: fb.canvas.present_pending,
                dirty_region_count: fb.canvas.dirty.len,
                last_present_tick: fb.canvas.last_present_tick,
            })
    }

    /// Set a pixel. Prefer [`Self::blit_rect`] for batches: this takes the
    /// framebuffer lock once per pixel.
    ///
    /// Returns `false` when the pixel is out of bounds or the framebuffer is
    /// unavailable.
    pub fn set_pixel(x: u32, y: u32, r: u8, g: u8, b: u8) -> bool {
        let mut guard = FRAMEBUFFER.lock();
        match guard.as_mut() {
            Some(fb) => fb.set_pixel_impl(x, y, r, g, b),
            None => false,
        }
    }

    /// Lock-free variant of [`Self::set_pixel`] for panic/IRQ paths.
    pub fn try_set_pixel(x: u32, y: u32, r: u8, g: u8, b: u8) -> bool {
        let Some(mut guard) = FRAMEBUFFER.try_lock() else {
            return false;
        };
        match guard.as_mut() {
            Some(fb) => fb.set_pixel_impl(x, y, r, g, b),
            None => false,
        }
    }

    fn set_pixel_impl(&mut self, x: u32, y: u32, r: u8, g: u8, b: u8) -> bool {
        if x >= self.info.width || y >= self.info.height {
            return false;
        }
        let pixel = ((r as u32) << self.info.format.red_shift)
            | ((g as u32) << self.info.format.green_shift)
            | ((b as u32) << self.info.format.blue_shift);
        self.canvas.write_pixel(x as usize, y as usize, pixel);
        self.canvas.dirty.include(x, y, 1, 1);
        self.request_present();
        true
    }

    /// Fill rectangle with color.
    ///
    /// Delegates to [`CanvasBuffer::fill_rect`] (S6: one implementation of
    /// clipping, SIMD dispatch, target selection and dirty marking). Takes
    /// the framebuffer lock once for the whole rectangle. Does NOT present;
    /// call `swap_buffers()` after a batch of draw operations.
    pub fn fill_rect(x: u32, y: u32, width: u32, height: u32, r: u8, g: u8, b: u8) {
        let mut guard = FRAMEBUFFER.lock();
        if let Some(fb) = guard.as_mut() {
            fb.fill_rect_impl(x, y, width, height, r, g, b);
        }
    }

    /// Lock-free variant of [`Self::fill_rect`] for panic/IRQ paths.
    ///
    /// Returns `false` when the framebuffer lock is held by another context:
    /// the caller must drop the frame rather than deadlock.
    pub fn try_fill_rect(x: u32, y: u32, width: u32, height: u32, r: u8, g: u8, b: u8) -> bool {
        let Some(mut guard) = FRAMEBUFFER.try_lock() else {
            return false;
        };
        match guard.as_mut() {
            Some(fb) => fb.fill_rect_impl(x, y, width, height, r, g, b),
            None => false,
        }
    }

    fn fill_rect_impl(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        r: u8,
        g: u8,
        b: u8,
    ) -> bool {
        if width == 0 || height == 0 || x >= self.info.width || y >= self.info.height {
            return false;
        }
        let width = width.min(self.info.width - x);
        let height = height.min(self.info.height - y);
        if width == 0 || height == 0 {
            return false;
        }
        let pixel = ((r as u32) << self.info.format.red_shift)
            | ((g as u32) << self.info.format.green_shift)
            | ((b as u32) << self.info.format.blue_shift);
        self.canvas.fill_rect(
            x as usize,
            y as usize,
            width as usize,
            height as usize,
            pixel,
        );
        self.request_present();
        true
    }

    /// Blit a packed 32bpp XRGB rectangle into the current draw target.
    ///
    /// `src` holds `h` rows of `w` pixels with a tight row stride of `w*4`
    /// bytes. Clipping, target selection (back buffer vs hardware), bpp
    /// conversion and dirty marking all live in [`CanvasBuffer::blit_rect`].
    pub fn blit_rect(src: &[u8], x: u32, y: u32, w: u32, h: u32) {
        let mut guard = FRAMEBUFFER.lock();
        if let Some(fb) = guard.as_mut() {
            fb.blit_rect_impl(src, x, y, w, h);
        }
    }

    /// Lock-free variant of [`Self::blit_rect`] for panic/IRQ paths.
    pub fn try_blit_rect(src: &[u8], x: u32, y: u32, w: u32, h: u32) -> bool {
        let Some(mut guard) = FRAMEBUFFER.try_lock() else {
            return false;
        };
        match guard.as_mut() {
            Some(fb) => fb.blit_rect_impl(src, x, y, w, h),
            None => false,
        }
    }

    fn blit_rect_impl(&mut self, src: &[u8], x: u32, y: u32, w: u32, h: u32) -> bool {
        if self
            .canvas
            .blit_rect(src, x as usize, y as usize, w as usize, h as usize)
            .is_none()
        {
            return false;
        }
        self.request_present();
        true
    }

    /// Draw a horizontal line
    pub fn draw_hline(x: u32, y: u32, length: u32, r: u8, g: u8, b: u8) {
        Self::fill_rect(x, y, length, 1, r, g, b);
    }

    /// Draw a vertical line
    pub fn draw_vline(x: u32, y: u32, length: u32, r: u8, g: u8, b: u8) {
        Self::fill_rect(x, y, 1, length, r, g, b);
    }

    /// Clear screen to black
    pub fn clear() {
        let mut guard = FRAMEBUFFER.lock();
        if let Some(fb) = guard.as_mut() {
            fb.clear_impl();
        }
    }

    /// Lock-free variant of [`Self::clear`] for panic/IRQ paths.
    pub fn try_clear() -> bool {
        let Some(mut guard) = FRAMEBUFFER.try_lock() else {
            return false;
        };
        match guard.as_mut() {
            Some(fb) => fb.clear_impl(),
            None => false,
        }
    }

    fn clear_impl(&mut self) -> bool {
        let (width, height) = (self.info.width, self.info.height);
        if width == 0 || height == 0 {
            return false;
        }
        self.canvas
            .fill_rect(0, 0, width as usize, height as usize, 0);
        self.request_present();
        true
    }

    /// Swap buffers (for double buffering)
    ///
    /// The framebuffer lock is held for the whole presentation, including the
    /// GPU transfer. This is what prevents a concurrent draw from mutating the
    /// buffer the GPU is reading/writing, and what makes it safe to free the
    /// previous scanout buffer during a re-init.
    pub fn swap_buffers() {
        let mut guard = FRAMEBUFFER.lock();
        let Some(fb) = guard.as_mut() else {
            return;
        };
        if !fb.use_double_buffer && !fb.canvas.draw_to_back {
            // Direct drawing: the pixels are already in the scanout buffer.
            // Reset the pending dirty state so it cannot leak into a later
            // back-buffered source.
            fb.canvas.dirty.clear();
            fb.canvas.present_pending = false;
            return;
        }
        fb.present_locked();
    }

    /// Enable/disable double buffering
    ///
    /// On VirtIO GPU the draw target is the scanout buffer itself, so
    /// disabling double buffering would silently stop presenting. The request
    /// is ignored for that source.
    pub fn set_double_buffering(enable: bool) {
        let mut guard = FRAMEBUFFER.lock();
        let Some(fb) = guard.as_mut() else {
            return;
        };
        if fb.info.source == FramebufferSource::VirtioGpu {
            log::warn!("[FB] set_double_buffering ignored on VirtIO scanout buffer");
            return;
        }
        if enable {
            fb.canvas.enable_back_buffer();
        } else {
            fb.canvas.disable_back_buffer(true);
        }
        fb.use_double_buffer = fb.canvas.draw_to_back;
    }
}

pub use crate::framebuffer::RgbColor;

/// Release all framebuffer-owned buffers and their module quota (teardown).
pub fn shutdown() {
    let previous = {
        let mut guard = FRAMEBUFFER.lock();
        let previous = guard.take();
        publish_info(FramebufferInfo::zero());
        FRAMEBUFFER_INITIALIZED.store(false, Ordering::Release);
        previous
    };
    if let Some(mut previous) = previous {
        previous.release_owned_buffers();
    }
}

/// Initialize framebuffer subsystem
///
/// The bootloader framebuffer is installed earlier (see `init_bootloader`);
/// this pass upgrades to a native driver when one initializes successfully.
/// AMDGPU is attempted even when a firmware framebuffer exists, because the
/// native path is faster and supports different modes.
pub fn init() {
    log::info!("[FB] Initializing framebuffer subsystem...");

    // Try VirtIO GPU first (native driver).
    let mut installed = None;
    if gpu::is_available() {
        match Framebuffer::init_virtio_gpu() {
            Ok(()) => installed = Some(FramebufferSource::VirtioGpu),
            Err(e) => log::warn!("[FB] VirtIO GPU init failed: {}", e),
        }
    }

    // Try AMDGPU (real hardware) when VirtIO did not take over.
    if installed.is_none() && crate::hardware::amdgpu::is_available() {
        match Framebuffer::init_amd_gpu() {
            Ok(()) => installed = Some(FramebufferSource::AmdGpu),
            Err(e) => log::warn!("[FB] AMDGPU init failed: {}", e),
        }
    }

    // Fall back to the firmware framebuffer recorded during early boot.
    if installed.is_none() && !Framebuffer::is_available() {
        let boot = BOOT_FRAMEBUFFER.lock().take();
        if let Some(boot) = boot {
            match Framebuffer::init_bootloader(
                boot.addr_virt,
                boot.width,
                boot.height,
                boot.stride,
                boot.format,
            ) {
                Ok(()) => installed = Some(FramebufferSource::Bootloader),
                Err(e) => log::warn!("[FB] Bootloader framebuffer rejected: {}", e),
            }
        }
    }

    let source = installed.unwrap_or_else(Framebuffer::source);
    match source {
        FramebufferSource::VirtioGpu => log::info!("[FB] Using VirtIO GPU framebuffer"),
        FramebufferSource::AmdGpu => log::info!("[FB] Using AMDGPU framebuffer"),
        FramebufferSource::Bootloader => {
            log::info!("[FB] Using UEFI bootloader framebuffer")
        }
        FramebufferSource::None => log::warn!("[FB] No framebuffer available"),
    }

    // Register /dev/vasistas/ scheme
    if Framebuffer::is_available() {
        if let Err(e) = super::vasistas_scheme::register_vasistas_scheme() {
            log::warn!("[FB] Failed to register display scheme: {:?}", e);
        }
    }
}
