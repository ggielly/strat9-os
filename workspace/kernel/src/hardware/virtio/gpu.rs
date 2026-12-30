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

// VirtIO GPU driver
// Reference: VirtIO spec v1.2, Section 5.4 (GPU Device)

use crate::{
    hardware::pci_client::{self as pci, Bar, ProbeCriteria},
    memory::{self, allocate_zeroed_frame, paging, phys_to_virt, PhysFrame},
};
use alloc::{sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use endian_num::Le;
use spin::{Mutex, RwLock};

const VIRTIO_RING_SIZE: usize = 64;
const PAGE_SIZE: usize = 4096;
const VIRTQ_PAYLOAD_ORDER: u8 = 6;
const FLUSH_OPS_THRESHOLD: u32 = 64;

const VIRTIO_GPU_CMD_RESOURCE_UNREF: u32 = 0x0102;
const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0107;
const VIRTIO_GPU_EVENT_DISPLAY: u32 = 1;
const MAX_DISPLAY_WIDTH: u32 = 3840;
const MAX_DISPLAY_HEIGHT: u32 = 2160;
const MAX_SCANOUT_BYTES: usize = 64 * 1024 * 1024;
const VIRTIO_GPU_MAX_SCANOUTS: usize = 16;

/// Backing-store state for the scanout resource.
///
/// Held behind a Mutex so a physically-contiguous buffer allocated after
/// device init (the video driver's double buffer) can be attached as the
/// resource backing itself, making presentation zero-copy: draw targets
/// become what TRANSFER_TO_HOST_2D reads, no bounce copy needed.
struct BackingState {
    /// HHDM-mapped segments covering the backing store, in offset order.
    segments: Vec<FramebufferSegment>,
    /// Total backing size in bytes.
    size: usize,
    /// True when the backing is an externally provided contiguous buffer
    /// (`attach_external_backing`) rather than driver-scattered pages.
    external: bool,
}

pub struct VirtioGpu {
    /// Serializes compound GPU operations (presenters vs. mode switch) so
    /// their state and command sequences cannot interleave.
    op_lock: Mutex<()>,
    ctrl_queue: Mutex<Virtqueue>,
    _cursor_queue: Mutex<Option<Virtqueue>>,
    info: RwLock<GpuInfo>,
    resource_id: AtomicU32,
    /// Mapped device-specific config window (events_read/events_clear).
    dev_cfg: Option<usize>,
    _framebuffer_pages: Vec<PhysFrame>,
    backing: Mutex<BackingState>,
    dirty: Mutex<DirtyRect>,
}

struct VirtioDevice {
    common: usize,
    notify: usize,
    notify_len: usize,
    /// `notify_off_multiplier` from the notify capability.
    notify_mult: usize,
}

struct Virtqueue {
    desc_frame: PhysFrame,
    avail_frame: PhysFrame,
    used_frame: PhysFrame,
    cmd_frame: PhysFrame,
    payload_frame: PhysFrame,
    resp_frame: PhysFrame,
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *mut VirtqUsed,
    queue_idx: u16,
    queue_size: u16,
    notify_addr: usize,
    free_stack: [u16; VIRTIO_RING_SIZE],
    free_len: usize,
    last_used_idx: u16,
    cmd_phys: u64,
    cmd_virt: *mut u8,
    payload_phys: u64,
    payload_virt: *mut u8,
    payload_capacity: usize,
    resp_phys: u64,
    resp_virt: *mut u8,
    /// Set when a command times out; the queue is never reused afterwards.
    poisoned: bool,
}
impl Drop for Virtqueue {
    fn drop(&mut self) {
        crate::sync::with_irqs_disabled(|token| {
            memory::free_frame(token, self.desc_frame);
            memory::free_frame(token, self.avail_frame);
            memory::free_frame(token, self.used_frame);
            memory::free_frame(token, self.cmd_frame);
            memory::free_frame(token, self.resp_frame);
            memory::free_phys_contiguous(token, self.payload_frame, VIRTQ_PAYLOAD_ORDER);
        });
        crate::hardware::module::release_dma(
            "virtio_gpu",
            1usize << (VIRTQ_PAYLOAD_ORDER as usize + 12),
        );
    }
}

unsafe impl Send for Virtqueue {}

#[derive(Clone, Copy)]
struct FramebufferSegment {
    virt: *mut u8,
    len: usize,
}

unsafe impl Send for FramebufferSegment {}
unsafe impl Sync for FramebufferSegment {}

#[derive(Clone, Copy)]
struct DirtyRect {
    valid: bool,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    pending_ops: u32,
}

impl DirtyRect {
    /// Performs the empty operation.
    const fn empty() -> Self {
        Self {
            valid: false,
            x0: 0,
            y0: 0,
            x1: 0,
            y1: 0,
            pending_ops: 0,
        }
    }

    /// Performs the include operation.
    fn include(&mut self, x: u32, y: u32, width: u32, height: u32) {
        if width == 0 || height == 0 {
            return;
        }
        let x1 = x.saturating_add(width);
        let y1 = y.saturating_add(height);
        if !self.valid {
            self.valid = true;
            self.x0 = x;
            self.y0 = y;
            self.x1 = x1;
            self.y1 = y1;
        } else {
            self.x0 = self.x0.min(x);
            self.y0 = self.y0.min(y);
            self.x1 = self.x1.max(x1);
            self.y1 = self.y1.max(y1);
        }
        self.pending_ops = self.pending_ops.saturating_add(1);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: Le<u64>,
    len: Le<u32>,
    flags: Le<u16>,
    next: Le<u16>,
}

#[repr(C)]
struct VirtqAvail {
    flags: Le<u16>,
    idx: Le<u16>,
    ring: [Le<u16>; VIRTIO_RING_SIZE],
}

#[repr(C)]
struct VirtqUsed {
    flags: Le<u16>,
    idx: Le<u16>,
    ring: [VirtqUsedElem; VIRTIO_RING_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: Le<u32>,
    len: Le<u32>,
}

#[derive(Clone, Copy)]
pub struct GpuInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub framebuffer_phys: u64,
    pub framebuffer_virt: *mut u8,
}

unsafe impl Send for GpuInfo {}
unsafe impl Sync for GpuInfo {}

const VIRTIO_F_VERSION_1: u64 = 1 << 32;
const VIRTIO_GPU_F_EDID: u32 = 1;

const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

const VIRTIO_GPU_CMD_GET_DISPLAY_INFO: u32 = 0x0100;
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;

const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_RESP_OK_DISPLAY_INFO: u32 = 0x1101;

const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

const VIRTIO_GPU_FORMAT_X8R8G8B8: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CtrlHeader {
    cmd_and_flags: u32,
    fence_id: u64,
    ctx_id: u32,
    _padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdGetDisplayInfo {
    hdr: CtrlHeader,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DisplayOne {
    rect: GpuRect,
    enabled: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RespDisplayInfo {
    hdr: CtrlHeader,
    pmodes: [DisplayOne; VIRTIO_GPU_MAX_SCANOUTS],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdResourceCreate2d {
    hdr: CtrlHeader,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdResourceAttachBacking {
    hdr: CtrlHeader,
    resource_id: u32,
    nr_entries: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdResourceDetachBacking {
    hdr: CtrlHeader,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdResourceUnref {
    hdr: CtrlHeader,
    resource_id: u32,
    _padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MemEntry {
    addr: Le<u64>,
    length: Le<u32>,
    _padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdSetScanout {
    hdr: CtrlHeader,
    rect: GpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdResourceFlush {
    hdr: CtrlHeader,
    rect: GpuRect,
    resource_id: u32,
    _padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdTransferToHost2d {
    hdr: CtrlHeader,
    rect: GpuRect,
    offset: u64,
    resource_id: u32,
    _padding: u32,
}

// ── Modern virtio-pci common configuration layout ─────────────────────────
// Reference: virtio 1.2, §2.3 "Common configuration structure".
//
//   0x00 device_feature_select (u32)  0x04 device_feature (u32)
//   0x08 driver_feature_select (u32)  0x0C driver_feature (u32)
//   0x10 msix_config (u16)            0x12 num_queues (u16)
//   0x14 device_status (u8)           0x15 config_generation (u8)
//   0x16 queue_select (u16)           0x18 queue_size (u16)
//   0x1A queue_msix_vector (u16)      0x1C queue_enable (u16)
//   0x1E queue_notify_off (u16)
//   0x20 queue_desc (u64)             0x28 queue_avail (u64)
//   0x30 queue_used (u64)
//   0x38 device-specific config (notify_off_multiplier is its first field)
const VIRTIO_PCI_DEV_FEAT_SEL: usize = 0x00;
const VIRTIO_PCI_DEV_FEAT: usize = 0x04;
const VIRTIO_PCI_DRV_FEAT_SEL: usize = 0x08;
const VIRTIO_PCI_DRV_FEAT: usize = 0x0C;
#[allow(dead_code)] // Retained VirtIO PCI queue-count register.
const VIRTIO_PCI_NUM_QUEUES: usize = 0x12;
const VIRTIO_PCI_STATUS: usize = 0x14;
const VIRTIO_PCI_QUEUE_SEL: usize = 0x16;
const VIRTIO_PCI_QUEUE_SIZE: usize = 0x18;
const VIRTIO_PCI_QUEUE_MSIX: usize = 0x1A;
const VIRTIO_PCI_QUEUE_ENABLE: usize = 0x1C;
const VIRTIO_PCI_QUEUE_NOTIFY_OFF: usize = 0x1E;
const VIRTIO_PCI_QUEUE_DESC: usize = 0x20;
const VIRTIO_PCI_QUEUE_AVAIL: usize = 0x28;
const VIRTIO_PCI_QUEUE_USED: usize = 0x30;
/// Bounded spin while waiting for the device to acknowledge a reset.
const RESET_POLL_LIMIT: usize = 100_000;

    /// Finds a virtio vendor capability with the given `cfg_type`, returning
    /// (bar, offset, length, notify_off_multiplier).
    fn find_virtio_cap(pci_dev: &pci::PciDevice, cfg_type: u8) -> Option<(u8, u32, u32, u32)> {
    if pci_dev.read_config_u16(pci::config::STATUS) & (1 << 4) == 0 {
    return None;
    }
    let mut ptr = pci_dev.read_config_u8(pci::config::CAPABILITIES_PTR) & 0xFC;
    for _ in 0..48 {
    if ptr < 0x40 || ptr > 0xEC || (ptr & 3) != 0 {
    return None;
    }
    let id = pci_dev.read_config_u8(ptr);
    let next = pci_dev.read_config_u8(ptr + 1) & 0xFC;
    if id == 0x09 && pci_dev.read_config_u8(ptr + 3) == cfg_type {
    let bar = pci_dev.read_config_u8(ptr + 4);
    let offset = pci_dev.read_config_u32(ptr + 8);
    let length = pci_dev.read_config_u32(ptr + 12);
    let mult = pci_dev.read_config_u32(ptr + 16);
    return Some((bar, offset, length, mult));
    }
    ptr = next;
    }
    None
    }

    /// Maps a capability window from the device's BAR and returns its base VA.
    fn map_cap_window(
    pci_dev: &pci::PciDevice,
    bar_idx: u8,
    offset: u32,
    len: u32,
    slot: usize,
    ) -> Result<usize, &'static str> {
    let base = match pci_dev.read_bar(bar_idx) {
    Some(Bar::Memory64 { addr, .. }) => addr,
    Some(Bar::Memory32 { addr, .. }) => addr as u64,
    _ => return Err("virtio-gpu capability BAR is not memory"),
    };
    let phys = base
    .checked_add(offset as u64)
    .ok_or("invalid virtio-gpu BAR address")?;
    let len = len as usize;
    if phys == 0 || len == 0 || phys.checked_add(len as u64).is_none() {
    return Err("invalid virtio-gpu BAR address");
    }
    let hhdm_va = phys_to_virt(phys);
    if hhdm_va >= 0xffff_8000_0000_0000 {
    paging::ensure_identity_map_range(phys, len as u64);
    if !paging::is_hhdm_range_mapped_now(phys, len as u64) {
    return Err("virtio-gpu BAR not mapped");
    }
    Ok(hhdm_va as usize)
    } else {
    // HHDM + BAR wraps into the low half; map into the shared high-half
    // MMIO slot instead.
    // SAFETY: phys/len were validated above and slots 1/2/3 are reserved
    // for the virtio-gpu common/notify/device-config windows.
    unsafe { paging::map_mmio_high(phys, len, slot) }
    }
    }

fn clamp_rect(width: u32, height: u32, x: u32, y: u32, w: u32, h: u32) -> Option<(u32, u32, u32, u32)> {
    if x >= width || y >= height || w == 0 || h == 0 {
        return None;
    }
    let cw = w.min(width - x);
    let ch = h.min(height - y);
    if cw == 0 || ch == 0 { None } else { Some((x, y, cw, ch)) }
}

impl VirtioGpu {
    /// Creates a new instance.
    pub unsafe fn new(pci_dev: pci::PciDevice) -> Result<Self, &'static str> {
        // Modern virtio-pci locates the common/notify windows through
        // vendor-specific capabilities (cap id 0x09, cfg_type 1 = common,
        // 2 = notify). QEMU q35 virtio-gpu-pci puts them on separate BARs.
        let (c_bar, c_off, c_len, _) =
            find_virtio_cap(&pci_dev, 1).ok_or("missing virtio common capability")?;
        let (n_bar, n_off, n_len, n_mult) =
            find_virtio_cap(&pci_dev, 2).ok_or("missing virtio notify capability")?;
        let common = map_cap_window(&pci_dev, c_bar, c_off, c_len, 1)?;
        let notify = map_cap_window(&pci_dev, n_bar, n_off, n_len, 2)?;
        let notify_mult = if n_mult == 0 { 4 } else { n_mult as usize };
        // Device-specific config carries the display-change event bits.
        // Missing/unmappable capability only disables event polling.
        let dev_cfg = match find_virtio_cap(&pci_dev, 4) {
            Some((d_bar, d_off, d_len, _)) if d_len >= 8 => {
                match map_cap_window(&pci_dev, d_bar, d_off, d_len, 3) {
                    Ok(base) => Some(base),
                    Err(e) => {
                        log::warn!("VirtIO-GPU: device config map failed: {}", e);
                        None
                    }
                }
            }
            _ => None,
        };

        let mut device = VirtioDevice {
            common,
            notify,
            notify_len: n_len as usize,
            notify_mult,
        };

        device.reset();
        device.add_status(VIRTIO_STATUS_ACKNOWLEDGE);
        device.add_status(VIRTIO_STATUS_DRIVER);

        // The driver feature set must be a subset of what the device offers,
        // otherwise the device clears FEATURES_OK. A device that does not
        // offer VIRTIO_F_VERSION_1 speaks the legacy layout, which this
        // driver does not implement.
        let features = device.read_features();
        if features & VIRTIO_F_VERSION_1 == 0 {
            return Err("device does not offer VIRTIO_F_VERSION_1 (legacy-only)");
        }

        const WANTED: u64 = VIRTIO_F_VERSION_1 | (1 << VIRTIO_GPU_F_EDID);
        let guest_features = features & WANTED;
        device.write_features(guest_features);
        device.add_status(VIRTIO_STATUS_FEATURES_OK);

        if (device.read_status() & VIRTIO_STATUS_FEATURES_OK) == 0 {
            log::warn!(
                "VirtIO-GPU: FEATURES_OK rejected (status={:#x}, guest={:#x}, dev={:#x})",
                device.read_status(),
                guest_features,
                features
            );
            return Err("Features negotiation failed");
        }

        let ctrl_queue = Virtqueue::new(&mut device, 0)?;

        device.add_status(VIRTIO_STATUS_DRIVER_OK);

        if (device.read_status() & VIRTIO_STATUS_DRIVER_OK) == 0 {
            return Err("Device rejected DRIVER_OK (bad queue layout)");
        }

        let mut gpu = Self {
            op_lock: Mutex::new(()),
            ctrl_queue: Mutex::new(ctrl_queue),
            _cursor_queue: Mutex::new(None),
            info: RwLock::new(GpuInfo {
                width: 1024,
                height: 768,
                stride: 1024 * 4,
                framebuffer_phys: 0,
                framebuffer_virt: core::ptr::null_mut(),
            }),
            resource_id: AtomicU32::new(1),
            dev_cfg,
            _framebuffer_pages: Vec::new(),
            backing: Mutex::new(BackingState {
                segments: Vec::new(),
                size: 0,
                external: false,
            }),
            dirty: Mutex::new(DirtyRect::empty()),
        };

        gpu.init_display()?;
        Ok(gpu)
    }

    /// Initializes display.
    fn init_display(&mut self) -> Result<(), &'static str> {
        self.get_display_info()?;
        let (width, height, stride) = {
            let info = self.info.read();
            (info.width, info.height, info.stride)
        };

        let framebuffer_size = (stride as usize)
            .checked_mul(height as usize)
            .ok_or("Framebuffer size overflow")?;
        if framebuffer_size == 0 {
            return Err("Display reports zero-sized framebuffer");
        }
        if stride < width.saturating_mul(4) {
            return Err("Display stride smaller than width");
        }
        let page_count = (framebuffer_size + PAGE_SIZE - 1) / PAGE_SIZE;
        let mut pages = Vec::with_capacity(page_count);
        let mut entries = Vec::with_capacity(page_count);
        let mut segments = Vec::with_capacity(page_count);

        for _ in 0..page_count {
            let frame = allocate_zeroed_frame().ok_or("Failed to allocate framebuffer page")?;
            let phys = frame.start_address.as_u64();
            pages.push(frame);
            entries.push(MemEntry {
                addr: Le::<u64>::from_ne(phys),
                length: Le::<u32>::from_ne(PAGE_SIZE as u32),
                _padding: 0,
            });
            segments.push(FramebufferSegment {
                virt: phys_to_virt(phys) as *mut u8,
                len: PAGE_SIZE,
            });
        }

        if let Some(last) = entries.last_mut() {
            let rem = framebuffer_size % PAGE_SIZE;
            if rem != 0 {
                last.length = Le::<u32>::from_ne(rem as u32);
            }
        }
        if let Some(last) = segments.last_mut() {
            let rem = framebuffer_size % PAGE_SIZE;
            if rem != 0 {
                last.len = rem;
            }
        }

        let framebuffer_phys = entries.first().map(|e| e.addr.to_ne()).unwrap_or(0);
        let framebuffer_virt = segments
            .first()
            .map(|s| s.virt)
            .unwrap_or(core::ptr::null_mut());
        {
            let mut info = self.info.write();
            info.framebuffer_phys = framebuffer_phys;
            info.framebuffer_virt = framebuffer_virt;
        }
        // Keep the page guards alive for as long as this backing is used.
        self._framebuffer_pages = pages;
        *self.backing.lock() = BackingState {
            segments,
            size: framebuffer_size,
            external: false,
        };

        let resource_id = 1;
        self.resource_create_2d(resource_id, width, height)?;
        self.resource_attach_backing(resource_id, &entries)?;
        self.set_scanout_rect(
            0,
            resource_id,
            GpuRect {
                x: 0,
                y: 0,
                width,
                height,
            },
        )?;
        self.transfer_to_host_2d(resource_id, 0, 0, width, height)?;
        self.resource_flush(resource_id, 0, 0, width, height)?;
        self.resource_id.store(resource_id, Ordering::SeqCst);

        log::info!(
            "VirtIO GPU: {}x{} @ {} bpp, framebuffer {} pages",
            width,
            height,
            32,
            page_count
        );

        Ok(())
    }

    /// Returns display info.
    fn get_display_info(&mut self) -> Result<(), &'static str> {
        if let Some((w, h)) = self.query_display_info()? {
            let mut info = self.info.write();
            info.width = w;
            info.height = h;
            info.stride = w * 4;
        }
        Ok(())
    }

    /// Query the current mode of scanout 0 without mutating driver state.
    pub fn query_display_info(&self) -> Result<Option<(u32, u32)>, &'static str> {
        let _op = self.op_lock.lock();
        let cmd = CmdGetDisplayInfo {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
        };

        let resp: RespDisplayInfo = self.send_command(&cmd)?;
        if resp.hdr.cmd_and_flags != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            return Err("GET_DISPLAY_INFO failed");
        }

        let mode = resp.pmodes[0];
        if mode.enabled == 0 {
            return Ok(None);
        }
        let (w, h) = (mode.rect.width, mode.rect.height);
        if w == 0 || h == 0 {
            return Err("GET_DISPLAY_INFO: zero dimensions");
        }
        if w > MAX_DISPLAY_WIDTH || h > MAX_DISPLAY_HEIGHT {
            return Err("GET_DISPLAY_INFO: dimensions too large");
        }
        Ok(Some((w, h)))
    }

    /// Performs the resource create 2d operation.
    fn resource_create_2d(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        let cmd = CmdResourceCreate2d {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id,
            format: VIRTIO_GPU_FORMAT_X8R8G8B8,
            width,
            height,
        };

        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("RESOURCE_CREATE_2D failed");
        }
        Ok(())
    }

    /// Performs the resource attach backing operation.
    fn resource_attach_backing(
        &self,
        resource_id: u32,
        entries: &[MemEntry],
    ) -> Result<(), &'static str> {
        if entries.is_empty() {
            return Err("No backing entries");
        }
        let cmd = CmdResourceAttachBacking {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id,
            nr_entries: entries.len() as u32,
        };

        let payload = unsafe {
            core::slice::from_raw_parts(
                entries.as_ptr() as *const u8,
                entries.len() * core::mem::size_of::<MemEntry>(),
            )
        };
        let resp: CtrlHeader = self.send_command_with_payload(&cmd, Some(payload))?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("RESOURCE_ATTACH_BACKING failed");
        }
        Ok(())
    }

    /// Sets scanout with an explicit rectangle.
    fn set_scanout_rect(
        &self,
        scanout_id: u32,
        resource_id: u32,
        rect: GpuRect,
    ) -> Result<(), &'static str> {
        let cmd = CmdSetScanout {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_SET_SCANOUT,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            rect,
            scanout_id,
            resource_id,
        };

        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("SET_SCANOUT failed");
        }
        Ok(())
    }

    /// Validate geometry and backing parameters for a scanout resource.
    fn validate_scanout_resource(
        width: u32,
        height: u32,
        stride: u32,
        phys: u64,
        len: usize,
    ) -> Result<(), &'static str> {
        if width == 0 || height == 0 {
            return Err("Invalid scanout dimensions");
        }
        if width > MAX_DISPLAY_WIDTH || height > MAX_DISPLAY_HEIGHT {
            return Err("Scanout dimensions too large");
        }
        let expected_stride = width.checked_mul(4).ok_or("Scanout stride overflow")?;
        if stride != expected_stride {
            return Err("Invalid scanout stride");
        }
        let size = (stride as usize)
            .checked_mul(height as usize)
            .ok_or("Scanout size overflow")?;
        if size == 0 || size > MAX_SCANOUT_BYTES {
            return Err("Scanout size too large");
        }
        if len < size {
            return Err("Scanout backing too small");
        }
        if len > u32::MAX as usize {
            return Err("Scanout backing too large");
        }
        if phys == 0 || phys % PAGE_SIZE as u64 != 0 || phys.checked_add(len as u64).is_none() {
            return Err("Invalid scanout backing");
        }
        Ok(())
    }

    /// Create and attach a new scanout resource without touching the current one.
    pub fn create_scanout_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
        phys: u64,
        len: usize,
    ) -> Result<(), &'static str> {
        let _op = self.op_lock.lock();
        if width == 0 || height == 0 {
            return Err("Invalid scanout dimensions");
        }
        if width > MAX_DISPLAY_WIDTH || height > MAX_DISPLAY_HEIGHT {
            return Err("Scanout dimensions too large");
        }
        let stride = width.checked_mul(4).ok_or("Scanout stride overflow")?;
        Self::validate_scanout_resource(width, height, stride, phys, len)?;
        self.resource_create_2d(resource_id, width, height)?;
        let entry = MemEntry {
            addr: Le::<u64>::from_ne(phys),
            length: Le::<u32>::from_ne(len as u32),
            _padding: 0,
        };
        if let Err(e) = self.resource_attach_backing(resource_id, &[entry]) {
            let _ = self.unref_resource_locked(resource_id);
            return Err(e);
        }
        Ok(())
    }

    /// Switch scanout 0 to a prepared resource and adopt its backing metadata.
    ///
    /// On success returns the previous resource id. Any failure leaves the
    /// current resource, backing and geometry untouched.
    pub fn commit_scanout_resource(
        &self,
        resource_id: u32,
        width: u32,
        height: u32,
        stride: u32,
        phys: u64,
        virt: *mut u8,
        len: usize,
    ) -> Result<u32, &'static str> {
        let _op = self.op_lock.lock();
        Self::validate_scanout_resource(width, height, stride, phys, len)?;
        if virt.is_null() {
            return Err("Invalid scanout framebuffer pointer");
        }
        self.set_scanout_rect(
            0,
            resource_id,
            GpuRect {
                x: 0,
                y: 0,
                width,
                height,
            },
        )?;
        let old = self.resource_id.swap(resource_id, Ordering::SeqCst);
        {
            let mut info = self.info.write();
            *info = GpuInfo {
                width,
                height,
                stride,
                framebuffer_phys: phys,
                framebuffer_virt: virt,
            };
        }
        {
            let mut st = self.backing.lock();
            *st = BackingState {
                segments: vec![FramebufferSegment { virt, len }],
                size: len,
                external: true,
            };
        }
        *self.dirty.lock() = DirtyRect::empty();
        Ok(old)
    }

    /// Release a GPU resource. Caller must hold `op_lock`.
    fn unref_resource_locked(&self, resource_id: u32) -> Result<(), &'static str> {
        let cmd = CmdResourceUnref {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_UNREF,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id,
            _padding: 0,
        };
        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("RESOURCE_UNREF failed");
        }
        Ok(())
    }

    /// Release a GPU resource.
    pub fn unref_resource(&self, resource_id: u32) -> Result<(), &'static str> {
        let _op = self.op_lock.lock();
        self.unref_resource_locked(resource_id)
    }

    /// Performs the transfer to host 2d operation.
    fn transfer_to_host_2d(
        &self,
        resource_id: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        let stride = self.info.read().stride;
        let cmd = CmdTransferToHost2d {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            rect: GpuRect {
                x,
                y,
                width,
                height,
            },
            offset: (y as u64) * (stride as u64) + (x as u64) * 4,
            resource_id,
            _padding: 0,
        };

        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("TRANSFER_TO_HOST_2D failed");
        }
        Ok(())
    }

    /// Performs the resource flush operation.
    fn resource_flush(
        &self,
        resource_id: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        let cmd = CmdResourceFlush {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            rect: GpuRect {
                x,
                y,
                width,
                height,
            },
            resource_id,
            _padding: 0,
        };

        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("RESOURCE_FLUSH failed");
        }
        Ok(())
    }

    /// Performs the send command operation.
    fn send_command<T: Copy, R: Copy>(&self, cmd: &T) -> Result<R, &'static str> {
        self.send_command_with_payload::<T, R>(cmd, None)
    }

    /// Performs the send command with payload operation.
    fn send_command_with_payload<T: Copy, R: Copy>(
        &self,
        cmd: &T,
        payload: Option<&[u8]>,
    ) -> Result<R, &'static str> {
        let cmd_size = core::mem::size_of::<T>();
        let resp_size = core::mem::size_of::<R>();
        if cmd_size > PAGE_SIZE || resp_size > PAGE_SIZE {
            return Err("Command or response too large");
        }

        let payload_len = payload.map_or(0, |p| p.len());
        let mut ctrl_queue = self.ctrl_queue.lock();
        if ctrl_queue.poisoned {
            return Err("VirtIO GPU queue poisoned");
        }
        if payload_len > ctrl_queue.payload_capacity {
            return Err("Payload too large");
        }

        let needed_desc = if payload_len > 0 { 3 } else { 2 };
        if ctrl_queue.free_len < needed_desc {
            return Err("Not enough free descriptors");
        }

        let head_idx = ctrl_queue.pop_desc().ok_or("Missing descriptor")?;
        let middle_idx = if payload_len > 0 {
            Some(ctrl_queue.pop_desc().ok_or("Missing payload descriptor")?)
        } else {
            None
        };
        let resp_idx = ctrl_queue.pop_desc().ok_or("Missing response descriptor")?;

        unsafe {
            core::ptr::write_bytes(ctrl_queue.resp_virt, 0, resp_size);
            core::ptr::copy_nonoverlapping(
                cmd as *const _ as *const u8,
                ctrl_queue.cmd_virt,
                cmd_size,
            );
            if let Some(data) = payload {
                core::ptr::copy_nonoverlapping(data.as_ptr(), ctrl_queue.payload_virt, data.len());
            }

            let head_desc = &mut *ctrl_queue.desc.add(head_idx as usize);
            core::ptr::write_volatile(&mut head_desc.addr, Le::<u64>::from_ne(ctrl_queue.cmd_phys));
            core::ptr::write_volatile(&mut head_desc.len, Le::<u32>::from_ne(cmd_size as u32));
            core::ptr::write_volatile(&mut head_desc.flags, Le::<u16>::from_ne(VIRTQ_DESC_F_NEXT));
            core::ptr::write_volatile(
                &mut head_desc.next,
                Le::<u16>::from_ne(middle_idx.unwrap_or(resp_idx)),
            );

            if let Some(mid) = middle_idx {
                let data_desc = &mut *ctrl_queue.desc.add(mid as usize);
                core::ptr::write_volatile(
                    &mut data_desc.addr,
                    Le::<u64>::from_ne(ctrl_queue.payload_phys),
                );
                core::ptr::write_volatile(
                    &mut data_desc.len,
                    Le::<u32>::from_ne(payload_len as u32),
                );
                core::ptr::write_volatile(
                    &mut data_desc.flags,
                    Le::<u16>::from_ne(VIRTQ_DESC_F_NEXT),
                );
                core::ptr::write_volatile(&mut data_desc.next, Le::<u16>::from_ne(resp_idx));
            }

            let resp_desc = &mut *ctrl_queue.desc.add(resp_idx as usize);
            core::ptr::write_volatile(
                &mut resp_desc.addr,
                Le::<u64>::from_ne(ctrl_queue.resp_phys),
            );
            core::ptr::write_volatile(&mut resp_desc.len, Le::<u32>::from_ne(resp_size as u32));
            core::ptr::write_volatile(
                &mut resp_desc.flags,
                Le::<u16>::from_ne(VIRTQ_DESC_F_WRITE),
            );
            core::ptr::write_volatile(&mut resp_desc.next, Le::<u16>::from_ne(0u16));

            let avail = &mut *ctrl_queue.avail;
            let avail_idx = core::ptr::read_volatile(&avail.idx).to_ne();
            let ring_idx = (avail_idx as usize) % (ctrl_queue.queue_size as usize);
            core::ptr::write_volatile(&mut avail.ring[ring_idx], Le::<u16>::from_ne(head_idx));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            core::ptr::write_volatile(&mut avail.idx, Le::<u16>::from_ne(avail_idx.wrapping_add(1)));
        }

        unsafe {
            (ctrl_queue.notify_addr as *mut u32).write_volatile(ctrl_queue.queue_idx as u32);
        }

        let mut spins: u32 = 0;
        let mut short_response = false;
        loop {
            unsafe {
                let used = &*ctrl_queue.used;
                let used_idx = core::ptr::read_volatile(&used.idx).to_ne();
                while ctrl_queue.last_used_idx != used_idx {
                    let idx =
                        (ctrl_queue.last_used_idx as usize) % (ctrl_queue.queue_size as usize);
                    let elem = core::ptr::read_volatile(&used.ring[idx]);
                    ctrl_queue.last_used_idx = ctrl_queue.last_used_idx.wrapping_add(1);
                    if elem.id.to_ne() as u16 == head_idx {
                        if elem.len.to_ne() < resp_size as u32 {
                            short_response = true;
                        }
                        spins = u32::MAX; // signal completion
                        break;
                    }
                }
            }
            if spins == u32::MAX {
                break;
            }

            spins = spins.wrapping_add(1);
            if spins >= 10_000_000 {
                // The device may still write into these descriptors/buffers.
                // Stop using the queue instead of recycling live memory.
                ctrl_queue.poisoned = true;
                return Err("VirtIO GPU command timeout");
            }
            // ctrl_queue is a spin::Mutex; never reschedule while it is held.
            core::hint::spin_loop();
        }

        if short_response {
            ctrl_queue.push_desc(head_idx);
            if let Some(mid) = middle_idx {
                ctrl_queue.push_desc(mid);
            }
            ctrl_queue.push_desc(resp_idx);
            return Err("VirtIO GPU short response");
        }

        let response = unsafe { core::ptr::read_volatile(ctrl_queue.resp_virt as *const R) };

        ctrl_queue.push_desc(head_idx);
        if let Some(mid) = middle_idx {
            ctrl_queue.push_desc(mid);
        }
        ctrl_queue.push_desc(resp_idx);

        Ok(response)
    }

    /// Performs the copy to backing operation.
    ///
    /// Walks backing segments by cumulative offset (works both for the
    /// legacy page-granular layout and for a single contiguous external
    /// backing).
    fn copy_to_backing(
        &self,
        mut src: *const u8,
        mut dst_offset: usize,
        mut len: usize,
    ) -> Result<(), &'static str> {
        let st = self.backing.lock();
        let end = dst_offset.checked_add(len).ok_or("Copy overflow")?;
        if end > st.size {
            return Err("Copy out of bounds");
        }
        let mut seg_start = 0usize;
        for seg in st.segments.iter() {
            let seg_end = seg_start.checked_add(seg.len).ok_or("Backing segment overflow")?;
            if len > 0 && dst_offset >= seg_start && dst_offset < seg_end {
                let seg_off = dst_offset - seg_start;
                let chunk = core::cmp::min(len, seg.len - seg_off);
                unsafe {
                    core::ptr::copy_nonoverlapping(src, seg.virt.add(seg_off), chunk);
                    src = src.add(chunk);
                }
                dst_offset += chunk;
                len -= chunk;
            }
            seg_start = seg_end;
            if len == 0 {
                break;
            }
        }
        if len != 0 {
            return Err("Copy out of bounds");
        }
        Ok(())
    }

    /// Attach an externally-owned, physically contiguous buffer as the
    /// scanout resource backing.
    ///
    /// After a successful attach, draw targets writing into `[phys,
    /// phys+len)` are directly what TRANSFER_TO_HOST_2D reads, so
    /// [`Self::present_scanout_rect`] becomes zero-copy. The caller keeps
    /// ownership of the memory (it must outlive the device or re-attach).
    pub fn attach_external_backing(&self, phys: u64, len: usize) -> Result<(), &'static str> {
        let _op = self.op_lock.lock();
        if phys == 0
            || len == 0
            || phys % PAGE_SIZE as u64 != 0
            || len > u32::MAX as usize
            || phys.checked_add(len as u64).is_none()
        {
            return Err("Invalid external backing parameters");
        }
        let info = self.info();
        let required = (info.stride as usize)
            .checked_mul(info.height as usize)
            .ok_or("Backing size overflow")?;
        if len < required {
            return Err("External backing smaller than framebuffer");
        }
        let resource_id = self.current_resource_id();

        // Best-effort detach of the current backing; ignore failures (the
        // resource may not have one attached yet in some implementations).
        let det = CmdResourceDetachBacking {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id,
        };
        let _: Result<CtrlHeader, &'static str> =
            self.send_command::<CmdResourceDetachBacking, CtrlHeader>(&det);

        let entry = MemEntry {
            addr: Le::<u64>::from_ne(phys),
            length: Le::<u32>::from_ne(len as u32),
            _padding: 0,
        };
        self.resource_attach_backing(resource_id, &[entry])?;

        let mut st = self.backing.lock();
        *st = BackingState {
            segments: vec![FramebufferSegment {
                virt: phys_to_virt(phys) as *mut u8,
                len,
            }],
            size: len,
            external: true,
        };
        drop(st);
        drop(_op);

        log::info!(
            "VirtIO GPU: external backing attached at {:#x} ({} bytes), zero-copy present enabled",
            phys,
            len
        );
        Ok(())
    }

    /// Detach the external backing before its owner frees the memory.
    pub fn detach_external_backing(&self) {
        let _op = self.op_lock.lock();
        let det = CmdResourceDetachBacking {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id: self.current_resource_id(),
        };
        let _ = self.send_command::<CmdResourceDetachBacking, CtrlHeader>(&det);
        let mut st = self.backing.lock();
        st.segments.clear();
        st.size = 0;
        st.external = false;
    }

    /// Whether an externally-provided contiguous backing is attached.
    pub fn using_external_backing(&self) -> bool {
        self.backing.lock().external
    }

    /// Zero-copy presentation: TRANSFER_TO_HOST_2D + RESOURCE_FLUSH for the
    /// given rectangle, reading straight from the attached backing.
    pub fn present_scanout_rect(
        &self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        let _op = self.op_lock.lock();
        if !self.using_external_backing() {
            return Err("No external backing attached");
        }
        if width == 0 || height == 0 {
            return Ok(());
        }
        let info = self.info();
        if x >= info.width || y >= info.height {
            return Ok(());
        }
        let width = width.min(info.width - x);
        let height = height.min(info.height - y);
        let resource_id = self.current_resource_id();
        self.transfer_to_host_2d(resource_id, x, y, width, height)?;
        self.resource_flush(resource_id, x, y, width, height)
    }

    /// Performs the present from linear operation.
    pub unsafe fn present_from_linear(
        &self,
        src: *const u8,
        src_stride: u32,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), &'static str> {
        let _op = self.op_lock.lock();
        if src.is_null() {
            return Err("Invalid source pointer");
        }
        if width == 0 || height == 0 {
            return Ok(());
        }
        let info = self.info();
        if x >= info.width || y >= info.height {
            return Ok(());
        }

        let width = width.min(info.width - x);
        let height = height.min(info.height - y);
        let src_stride = src_stride as usize;
        let dst_stride = info.stride as usize;
        let row_bytes = (width as usize).checked_mul(4).ok_or("Row overflow")?;
        if (src_stride as usize) < row_bytes {
            return Err("Source stride smaller than row");
        }

        for row in 0..height as usize {
            let src_off = (y as usize + row)
                .checked_mul(src_stride)
                .and_then(|o| o.checked_add(x as usize * 4))
                .ok_or("Source offset overflow")?;
            let dst_off = (y as usize + row)
                .checked_mul(dst_stride)
                .and_then(|o| o.checked_add(x as usize * 4))
                .ok_or("Destination offset overflow")?;
            let src_row = unsafe { src.add(src_off) };
            self.copy_to_backing(src_row, dst_off, row_bytes)?;
        }

        let resource_id = self.current_resource_id();
        self.transfer_to_host_2d(resource_id, x, y, width, height)?;
        self.resource_flush(resource_id, x, y, width, height)?;
        Ok(())
    }

    /// Current scanout resource id.
    pub fn current_resource_id(&self) -> u32 {
        self.resource_id.load(Ordering::SeqCst)
    }

    /// Read and acknowledge the device display-change event bit, if any.
    pub fn take_display_event(&self) -> bool {
        let Some(cfg) = self.dev_cfg else {
            return false;
        };
        // SAFETY: `cfg` is the mapped virtio-gpu device-config window (at
        // least 8 bytes); events_read is a little-endian u32 at offset 0.
        let events_read = unsafe { (cfg as *const u32).read_volatile() };
        if events_read & VIRTIO_GPU_EVENT_DISPLAY == 0 {
            return false;
        }
        // SAFETY: events_clear is a write-only u32 at offset 4 of the same
        // mapped device-config window; writing the bit acknowledges it.
        unsafe { ((cfg + 4) as *mut u32).write_volatile(VIRTIO_GPU_EVENT_DISPLAY) };
        true
    }

    /// Performs the info operation.
    pub fn info(&self) -> GpuInfo {
        *self.info.read()
    }

    /// Performs the flush operation.
    pub fn flush(&self, x: u32, y: u32, width: u32, height: u32) {
        if width == 0 || height == 0 {
            return;
        }
        let mut dirty = self.dirty.lock();
        dirty.include(x, y, width, height);
        if dirty.pending_ops < FLUSH_OPS_THRESHOLD {
            return;
        }
        // try_lock: the console reaches this from `log!`, possibly while this
        // CPU already holds `op_lock`. The dirty rect is kept for later.
        let Some(_op) = self.op_lock.try_lock() else {
            return;
        };
        let x0 = dirty.x0;
        let y0 = dirty.y0;
        let w = dirty.x1.saturating_sub(dirty.x0);
        let h = dirty.y1.saturating_sub(dirty.y0);
        *dirty = DirtyRect::empty();
        drop(dirty);
        let info = self.info();
        if let Some((cx, cy, cw, ch)) = clamp_rect(info.width, info.height, x0, y0, w, h) {
            let resource_id = self.current_resource_id();
            let _ = self.transfer_to_host_2d(resource_id, cx, cy, cw, ch);
            let _ = self.resource_flush(resource_id, cx, cy, cw, ch);
        }
    }

    /// Performs the flush now operation.
    pub fn flush_now(&self) {
        // try_lock: see `flush`.
        let Some(_op) = self.op_lock.try_lock() else {
            return;
        };
        let (x0, y0, w, h) = {
            let mut dirty = self.dirty.lock();
            if !dirty.valid {
                return;
            }
            let x0 = dirty.x0;
            let y0 = dirty.y0;
            let w = dirty.x1.saturating_sub(dirty.x0);
            let h = dirty.y1.saturating_sub(dirty.y0);
            *dirty = DirtyRect::empty();
            (x0, y0, w, h)
        };
        let info = self.info();
        if let Some((cx, cy, cw, ch)) = clamp_rect(info.width, info.height, x0, y0, w, h) {
            let resource_id = self.current_resource_id();
            let _ = self.transfer_to_host_2d(resource_id, cx, cy, cw, ch);
            let _ = self.resource_flush(resource_id, cx, cy, cw, ch);
        }
    }
}

impl VirtioDevice {
    fn read_u8(&self, off: usize) -> u8 {
        unsafe { ((self.common + off) as *const u8).read_volatile() }
    }

    fn write_u8(&self, off: usize, value: u8) {
        unsafe { ((self.common + off) as *mut u8).write_volatile(value) }
    }

    fn read_u16(&self, off: usize) -> u16 {
        unsafe { ((self.common + off) as *const u16).read_volatile() }
    }

    fn write_u16(&self, off: usize, value: u16) {
        unsafe { ((self.common + off) as *mut u16).write_volatile(value) }
    }

    fn read_u32(&self, off: usize) -> u32 {
        unsafe { ((self.common + off) as *const u32).read_volatile() }
    }

    fn write_u32(&self, off: usize, value: u32) {
        unsafe { ((self.common + off) as *mut u32).write_volatile(value) }
    }

    #[allow(dead_code)] // Retained VirtIO 64-bit MMIO accessor.
    fn read_u64(&self, off: usize) -> u64 {
        let lo = self.read_u32(off) as u64;
        let hi = self.read_u32(off + 4) as u64;
        (hi << 32) | lo
    }

    fn write_u64(&self, off: usize, value: u64) {
        self.write_u32(off, value as u32);
        self.write_u32(off + 4, (value >> 32) as u32);
    }

    /// Notify address for the selected queue.
    fn queue_notify(&self, queue_idx: u16) -> Option<usize> {
        self.write_u16(VIRTIO_PCI_QUEUE_SEL, queue_idx);
        let off = self.read_u16(VIRTIO_PCI_QUEUE_NOTIFY_OFF) as usize;
        let delta = off.checked_mul(self.notify_mult)?;
        if delta.checked_add(4)? > self.notify_len {
            return None;
        }
        self.notify.checked_add(delta)
    }

    /// Performs the reset operation.
    ///
    /// The device acknowledges by clearing the status byte; polling keeps a
    /// fast QEMU device and a slow one on the same path.
    fn reset(&mut self) {
        self.write_u8(VIRTIO_PCI_STATUS, 0);
        for _ in 0..RESET_POLL_LIMIT {
            if self.read_u8(VIRTIO_PCI_STATUS) == 0 {
                return;
            }
            core::hint::spin_loop();
        }
    }

    /// Performs the add status operation.
    fn add_status(&mut self, status: u8) {
        let current = self.read_u8(VIRTIO_PCI_STATUS);
        self.write_u8(VIRTIO_PCI_STATUS, current | status);
    }

    /// Reads status.
    fn read_status(&self) -> u8 {
        self.read_u8(VIRTIO_PCI_STATUS)
    }

    /// Reads a device feature word, selecting its bank first.
    fn read_features(&self) -> u64 {
        let mut features = 0u64;
        for bank in 0..2u32 {
            self.write_u32(VIRTIO_PCI_DEV_FEAT_SEL, bank);
            let word = self.read_u32(VIRTIO_PCI_DEV_FEAT) as u64;
            features |= word << (bank * 32);
        }
        self.write_u32(VIRTIO_PCI_DEV_FEAT_SEL, 0);
        features
    }

    /// Writes the driver feature words, selecting each bank first.
    fn write_features(&mut self, features: u64) {
        for bank in 0..2u32 {
            self.write_u32(VIRTIO_PCI_DRV_FEAT_SEL, bank);
            let word = (features >> (bank * 32)) as u32;
            self.write_u32(VIRTIO_PCI_DRV_FEAT, word);
        }
    }
}

impl Virtqueue {
    /// Creates a new instance.
    fn new(device: &mut VirtioDevice, queue_idx: u16) -> Result<Self, &'static str> {
        unsafe {
            device.write_u16(VIRTIO_PCI_QUEUE_SEL, queue_idx);
            let max_size = device.read_u16(VIRTIO_PCI_QUEUE_SIZE) as usize;
            if max_size == 0 {
                return Err("Queue size is zero");
            }

            let capped = core::cmp::min(max_size, VIRTIO_RING_SIZE);
            let queue_size = 1usize << (usize::BITS - 1 - capped.leading_zeros());
            if queue_size == 0 || queue_size > VIRTIO_RING_SIZE {
                return Err("Invalid queue size");
            }
            let queue_size = queue_size as u16;
            device.write_u16(VIRTIO_PCI_QUEUE_SIZE, queue_size);
            // No MSI-X vector for this queue.
            device.write_u16(VIRTIO_PCI_QUEUE_MSIX, 0xFFFF);

            let desc_frame = allocate_zeroed_frame().ok_or("Failed to allocate desc")?;
            let avail_frame = allocate_zeroed_frame().ok_or("Failed to allocate avail")?;
            let used_frame = allocate_zeroed_frame().ok_or("Failed to allocate used")?;
            let cmd_frame = allocate_zeroed_frame().ok_or("Failed to allocate command buffer")?;
            let resp_frame = allocate_zeroed_frame().ok_or("Failed to allocate response buffer")?;

            let payload_frame = crate::sync::with_irqs_disabled(|token| {
                memory::allocate_phys_contiguous(token, VIRTQ_PAYLOAD_ORDER)
            })
            .map_err(|_| "Failed to allocate payload buffer")?;
        if !crate::hardware::module::charge_dma(
            "virtio_gpu",
            1usize << (VIRTQ_PAYLOAD_ORDER as usize + 12),
        ) {
            crate::sync::with_irqs_disabled(|token| {
                memory::free_phys_contiguous(token, payload_frame, VIRTQ_PAYLOAD_ORDER);
            });
            return Err("Failed to allocate payload buffer");
        }

            let desc_phys = desc_frame.start_address.as_u64();
            let avail_phys = avail_frame.start_address.as_u64();
            let used_phys = used_frame.start_address.as_u64();
            let cmd_phys = cmd_frame.start_address.as_u64();
            let payload_phys = payload_frame.start_address.as_u64();
            let resp_phys = resp_frame.start_address.as_u64();

            let desc_virt = phys_to_virt(desc_phys) as *mut VirtqDesc;
            let avail_virt = phys_to_virt(avail_phys) as *mut VirtqAvail;
            let used_virt = phys_to_virt(used_phys) as *mut VirtqUsed;
            let cmd_virt = phys_to_virt(cmd_phys) as *mut u8;
            let payload_virt = phys_to_virt(payload_phys) as *mut u8;
            let resp_virt = phys_to_virt(resp_phys) as *mut u8;

            core::ptr::write_bytes(
                desc_virt as *mut u8,
                0,
                core::mem::size_of::<VirtqDesc>() * VIRTIO_RING_SIZE,
            );
            core::ptr::write_bytes(avail_virt as *mut u8, 0, core::mem::size_of::<VirtqAvail>());
            core::ptr::write_bytes(used_virt as *mut u8, 0, core::mem::size_of::<VirtqUsed>());
            core::ptr::write_bytes(payload_virt, 0, PAGE_SIZE << (VIRTQ_PAYLOAD_ORDER as usize));

            // Modern layout: three full 64-bit physical addresses, then enable.
            // The legacy layout only had a single page frame number, which is
            // why this used to write a truncated 32-bit address at 0x10.
            device.write_u64(VIRTIO_PCI_QUEUE_DESC, desc_phys);
            device.write_u64(VIRTIO_PCI_QUEUE_AVAIL, avail_phys);
            device.write_u64(VIRTIO_PCI_QUEUE_USED, used_phys);
            device.write_u16(VIRTIO_PCI_QUEUE_ENABLE, 1);

            let notify_addr = match device.queue_notify(queue_idx) {
                Some(addr) => addr,
                None => {
                    crate::sync::with_irqs_disabled(|token| {
                        memory::free_phys_contiguous(token, payload_frame, VIRTQ_PAYLOAD_ORDER);
                    });
                    crate::hardware::module::release_dma(
                        "virtio_gpu",
                        1usize << (VIRTQ_PAYLOAD_ORDER as usize + 12),
                    );
                    return Err("notify offset outside MMIO window");
                }
            };

            let mut free_stack = [0u16; VIRTIO_RING_SIZE];
            for i in 0..(queue_size as usize) {
                free_stack[i] = i as u16;
            }

            Ok(Self {
                desc_frame,
                avail_frame,
                used_frame,
                cmd_frame,
                payload_frame,
                resp_frame,
                desc: desc_virt,
                avail: avail_virt,
                used: used_virt,
                queue_idx,
                queue_size,
                notify_addr,
                free_stack,
                free_len: queue_size as usize,
                last_used_idx: 0,
                cmd_phys,
                cmd_virt,
                payload_phys,
                payload_virt,
                payload_capacity: PAGE_SIZE << (VIRTQ_PAYLOAD_ORDER as usize),
                resp_phys,
                resp_virt,
                poisoned: false,
            })
        }
    }

    /// Performs the pop desc operation.
    fn pop_desc(&mut self) -> Option<u16> {
        if self.free_len == 0 {
            None
        } else {
            self.free_len -= 1;
            let idx = self.free_stack[self.free_len];
            if idx < self.queue_size { Some(idx) } else { None }
        }
    }

    /// Performs the push desc operation.
    fn push_desc(&mut self, idx: u16) {
        if idx < self.queue_size && self.free_len < self.free_stack.len() {
            self.free_stack[self.free_len] = idx;
            self.free_len += 1;
        }
    }
}

static GPU_INSTANCE: Mutex<Option<Arc<VirtioGpu>>> = Mutex::new(None);
static GPU_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the init operation.
pub fn init() {
    log::info!("[VirtIO-GPU] Scanning for VirtIO GPU devices...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: Some(pci::vendor::VIRTIO),
        device_id: Some(pci::device::VIRTIO_GPU),
        class_code: None,
        subclass: None,
        prog_if: None,
    });

    for pci_dev in candidates.into_iter() {
        log::info!(
            "VirtIO-GPU: Found device at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        pci_dev.enable_bus_master();
        pci_dev.enable_memory_space();

        match unsafe { VirtioGpu::new(pci_dev) } {
            Ok(gpu) => {
                let arc = Arc::new(gpu);
                {
                    let mut slot = GPU_INSTANCE.lock();
                    if slot.is_none() {
                        *slot = Some(arc.clone());
                    }
                }
                GPU_INITIALIZED.store(true, Ordering::SeqCst);

                let info = arc.info();
                log::info!(
                    "[VirtIO-GPU] Initialized: {}x{} @ 32bpp",
                    info.width,
                    info.height
                );
                return;
            }
            Err(e) => {
                log::warn!("VirtIO-GPU: Failed to initialize device: {}", e);
            }
        }
    }

    log::info!("[VirtIO-GPU] No device found");
}

/// Returns gpu.
pub fn get_gpu() -> Option<Arc<VirtioGpu>> {
    GPU_INSTANCE.lock().clone()
}

/// Returns whether available.
pub fn is_available() -> bool {
    GPU_INITIALIZED.load(Ordering::Relaxed)
}

/// Tear down the GPU instance: its virtqueue frames are freed and the
/// `virtio_gpu` module quota is released.
pub fn shutdown() {
    let old = GPU_INSTANCE.lock().take();
    GPU_INITIALIZED.store(false, Ordering::SeqCst);
    drop(old);
}

/// Returns framebuffer info.
pub fn get_framebuffer_info() -> Option<GpuInfo> {
    get_gpu().map(|gpu| gpu.info())
}

/// Kernel task that polls the VirtIO GPU display-change event.
pub extern "C" fn display_poll_task_main() -> ! {
    // Debounce host resize: the mode switches only after the queried size has
    // stayed identical for ~500 ms, so a drag-resize does not thrash the GPU.
    let mut pending: Option<(u32, u32, u64)> = None;
    loop {
        crate::process::sleep_current_task_ticks(crate::arch::timer::TIMER_HZ / 4);
        let Some(gpu) = get_gpu() else {
            pending = None;
            continue;
        };
        let event = gpu.take_display_event();
        if !event && pending.is_none() {
            continue;
        }
        let now = crate::process::scheduler::ticks();
        match gpu.query_display_info() {
            Ok(Some((width, height))) => {
                let (width, height) =
                    crate::hardware::video::framebuffer::clamp_mode_to_contiguous(
                        width, height,
                    );
                let current = crate::hardware::video::Framebuffer::info()
                    .map(|info| (info.width, info.height));
                if current == Some((width, height)) {
                    pending = None;
                    continue;
                }
                if event {
                    pending = Some((width, height, now));
                    continue;
                }
                match pending {
                    Some((pw, ph, since)) if pw == width && ph == height => {
                        if now.saturating_sub(since) >= crate::arch::timer::TIMER_HZ / 2 {
                            match crate::hardware::video::vasistas_scheme::set_display_mode(
                                width, height,
                            ) {
                                Ok(()) => log::info!(
                                    "VirtIO-GPU: display mode changed to {}x{}",
                                    width,
                                    height
                                ),
                                Err(e) => log::warn!(
                                    "VirtIO-GPU: display mode change to {}x{} failed: {}",
                                    width,
                                    height,
                                    e
                                ),
                            }
                            pending = None;
                        }
                    }
                    _ => pending = Some((width, height, now)),
                }
            }
            Ok(None) => pending = None,
            Err(e) => log::warn!("VirtIO-GPU: display info query failed: {}", e),
        }
    }
}
