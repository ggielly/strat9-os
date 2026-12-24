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
use core::sync::atomic::{AtomicBool, Ordering};
use endian_num::Le;
use spin::{Mutex, Once};

const VIRTIO_RING_SIZE: usize = 64;
const PAGE_SIZE: usize = 4096;
const VIRTQ_PAYLOAD_ORDER: u8 = 6;
const FLUSH_OPS_THRESHOLD: u32 = 64;

const VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING: u32 = 0x0105;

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
    ctrl_queue: Mutex<Virtqueue>,
    _cursor_queue: Mutex<Option<Virtqueue>>,
    info: GpuInfo,
    _framebuffer_pages: Vec<PhysFrame>,
    backing: Mutex<BackingState>,
    dirty: Mutex<DirtyRect>,
}

struct VirtioDevice {
    mmio: usize,
    /// `notify_off_multiplier` from the device-specific config.
    notify_mult: usize,
}

struct Virtqueue {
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
    scanout_id: u32,
    _padding: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RespDisplayInfo {
    hdr: CtrlHeader,
    rect: GpuRect,
    enabled: u32,
    _padding: [u32; 3],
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
const VIRTIO_PCI_DEV_CONFIG: usize = 0x38;
const VIRTIO_PCI_NOTIFY_BASE: usize = 0x50;
/// Bounded spin while waiting for the device to acknowledge a reset.
const RESET_POLL_LIMIT: usize = 100_000;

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
        // q35 exposes virtio-gpu-pci as a transitional device: BAR0 may hold
        // the legacy I/O window while the modern MMIO registers sit on
        // another BAR. Accept whichever BAR is in memory space.
        let bar = [0u8, 1, 2, 3, 4, 5]
            .iter()
            .find_map(|i| match pci_dev.read_bar(*i) {
                Some(Bar::Memory64 { addr, .. }) => Some(addr),
                Some(Bar::Memory32 { addr, .. }) => Some(addr as u64),
                _ => None,
            })
            .ok_or("no memory BAR for virtio-gpu")?;

        if bar == 0 || bar.checked_add(0x4000).is_none() {
            return Err("invalid virtio-gpu BAR address");
        }
        // Queue registers plus the notify window are mapped in the same BAR.
        paging::ensure_identity_map_range(bar, 0x4000);
        if !paging::is_hhdm_range_mapped_now(bar, 0x4000) {
            return Err("virtio-gpu BAR not mapped");
        }
        let mmio = phys_to_virt(bar) as usize;

        let mut device = VirtioDevice {
            mmio,
            notify_mult: 4,
        };

        device.reset();
        device.add_status(VIRTIO_STATUS_ACKNOWLEDGE);
        device.add_status(VIRTIO_STATUS_DRIVER);

        // Reset re-initialises the device config, so read it afterwards.
        device.read_notify_mult();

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
            ctrl_queue: Mutex::new(ctrl_queue),
            _cursor_queue: Mutex::new(None),
            info: GpuInfo {
                width: 1024,
                height: 768,
                stride: 1024 * 4,
                framebuffer_phys: 0,
                framebuffer_virt: core::ptr::null_mut(),
            },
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

        let framebuffer_size = (self.info.stride as usize)
            .checked_mul(self.info.height as usize)
            .ok_or("Framebuffer size overflow")?;
        if framebuffer_size == 0 {
            return Err("Display reports zero-sized framebuffer");
        }
        if self.info.stride < self.info.width.saturating_mul(4) {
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

        self.info.framebuffer_phys = entries.first().map(|e| e.addr.to_ne()).unwrap_or(0);
        self.info.framebuffer_virt = segments
            .first()
            .map(|s| s.virt)
            .unwrap_or(core::ptr::null_mut());
        // Keep the page guards alive for as long as this backing is used.
        self._framebuffer_pages = pages;
        *self.backing.lock() = BackingState {
            segments,
            size: framebuffer_size,
            external: false,
        };

        let resource_id = 1;
        self.resource_create_2d(resource_id, self.info.width, self.info.height)?;
        self.resource_attach_backing(resource_id, &entries)?;
        self.set_scanout(0, resource_id)?;
        self.transfer_to_host_2d(resource_id, 0, 0, self.info.width, self.info.height)?;
        self.resource_flush(resource_id, 0, 0, self.info.width, self.info.height)?;

        log::info!(
            "VirtIO GPU: {}x{} @ {} bpp, framebuffer {} pages",
            self.info.width,
            self.info.height,
            32,
            page_count
        );

        Ok(())
    }

    /// Returns display info.
    fn get_display_info(&mut self) -> Result<(), &'static str> {
        let cmd = CmdGetDisplayInfo {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            scanout_id: 0,
            _padding: [0; 3],
        };

        let resp: RespDisplayInfo = self.send_command(&cmd)?;
        if resp.hdr.cmd_and_flags != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
            return Err("GET_DISPLAY_INFO failed");
        }

        if resp.enabled != 0 {
            // Clamp to sane limits to prevent buddy exhaustion if the GPU
            // returns garbage dimensions.  Also keep the framebuffer small
            // enough that the text console is readable on a typical monitor.
            const MAX_WIDTH: u32 = 1280;
            const MAX_HEIGHT: u32 = 720;
            let w = resp.rect.width.min(MAX_WIDTH);
            let h = resp.rect.height.min(MAX_HEIGHT);
            if w == 0 || h == 0 {
                return Err("GET_DISPLAY_INFO: zero dimensions");
            }
            self.info.width = w;
            self.info.height = h;
            self.info.stride = w * 4;
        }

        Ok(())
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

    /// Sets scanout.
    fn set_scanout(&self, scanout_id: u32, resource_id: u32) -> Result<(), &'static str> {
        let cmd = CmdSetScanout {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_SET_SCANOUT,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            rect: GpuRect {
                x: 0,
                y: 0,
                width: self.info.width,
                height: self.info.height,
            },
            scanout_id,
            resource_id,
        };

        let resp: CtrlHeader = self.send_command(&cmd)?;
        if resp.cmd_and_flags != VIRTIO_GPU_RESP_OK_NODATA {
            return Err("SET_SCANOUT failed");
        }
        Ok(())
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
            offset: 0,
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
            if (spins & 0x3ff) == 0 {
                crate::process::yield_task();
            } else {
                core::hint::spin_loop();
            }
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
        if phys == 0
            || len == 0
            || phys % PAGE_SIZE as u64 != 0
            || len > u32::MAX as usize
            || phys.checked_add(len as u64).is_none()
        {
            return Err("Invalid external backing parameters");
        }
        let required = (self.info.stride as usize)
            .checked_mul(self.info.height as usize)
            .ok_or("Backing size overflow")?;
        if len < required {
            return Err("External backing smaller than framebuffer");
        }

        // Best-effort detach of the current backing; ignore failures (the
        // resource may not have one attached yet in some implementations).
        let det = CmdResourceDetachBacking {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id: 1,
        };
        let _: Result<CtrlHeader, &'static str> =
            self.send_command::<CmdResourceDetachBacking, CtrlHeader>(&det);

        let entry = MemEntry {
            addr: Le::<u64>::from_ne(phys),
            length: Le::<u32>::from_ne(len as u32),
            _padding: 0,
        };
        self.resource_attach_backing(1, &[entry])?;

        let mut st = self.backing.lock();
        *st = BackingState {
            segments: vec![FramebufferSegment {
                virt: phys_to_virt(phys) as *mut u8,
                len,
            }],
            size: len,
            external: true,
        };

        log::info!(
            "VirtIO GPU: external backing attached at {:#x} ({} bytes), zero-copy present enabled",
            phys,
            len
        );
        Ok(())
    }

    /// Detach the external backing before its owner frees the memory.
    pub fn detach_external_backing(&self) {
        let det = CmdResourceDetachBacking {
            hdr: CtrlHeader {
                cmd_and_flags: VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING,
                fence_id: 0,
                ctx_id: 0,
                _padding: 0,
            },
            resource_id: 1,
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
        if !self.using_external_backing() {
            return Err("No external backing attached");
        }
        if width == 0 || height == 0 {
            return Ok(());
        }
        if x >= self.info.width || y >= self.info.height {
            return Ok(());
        }
        let width = width.min(self.info.width - x);
        let height = height.min(self.info.height - y);
        self.transfer_to_host_2d(1, x, y, width, height)?;
        self.resource_flush(1, x, y, width, height)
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
        if src.is_null() {
            return Err("Invalid source pointer");
        }
        if width == 0 || height == 0 {
            return Ok(());
        }
        if x >= self.info.width || y >= self.info.height {
            return Ok(());
        }

        let width = width.min(self.info.width - x);
        let height = height.min(self.info.height - y);
        let src_stride = src_stride as usize;
        let dst_stride = self.info.stride as usize;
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

        self.transfer_to_host_2d(1, x, y, width, height)?;
        self.resource_flush(1, x, y, width, height)?;
        Ok(())
    }

    /// Performs the info operation.
    pub fn info(&self) -> GpuInfo {
        self.info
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
        let x0 = dirty.x0;
        let y0 = dirty.y0;
        let w = dirty.x1.saturating_sub(dirty.x0);
        let h = dirty.y1.saturating_sub(dirty.y0);
        *dirty = DirtyRect::empty();
        drop(dirty);
        if let Some((cx, cy, cw, ch)) = clamp_rect(self.info.width, self.info.height, x0, y0, w, h) {
            let _ = self.transfer_to_host_2d(1, cx, cy, cw, ch);
            let _ = self.resource_flush(1, cx, cy, cw, ch);
        }
    }

    /// Performs the flush now operation.
    pub fn flush_now(&self) {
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
        if let Some((cx, cy, cw, ch)) = clamp_rect(self.info.width, self.info.height, x0, y0, w, h) {
            let _ = self.transfer_to_host_2d(1, cx, cy, cw, ch);
            let _ = self.resource_flush(1, cx, cy, cw, ch);
        }
    }
}

impl VirtioDevice {
    fn read_u8(&self, off: usize) -> u8 {
        unsafe { ((self.mmio + off) as *const u8).read_volatile() }
    }

    fn write_u8(&self, off: usize, value: u8) {
        unsafe { ((self.mmio + off) as *mut u8).write_volatile(value) }
    }

    fn read_u16(&self, off: usize) -> u16 {
        unsafe { ((self.mmio + off) as *const u16).read_volatile() }
    }

    fn write_u16(&self, off: usize, value: u16) {
        unsafe { ((self.mmio + off) as *mut u16).write_volatile(value) }
    }

    fn read_u32(&self, off: usize) -> u32 {
        unsafe { ((self.mmio + off) as *const u32).read_volatile() }
    }

    fn write_u32(&self, off: usize, value: u32) {
        unsafe { ((self.mmio + off) as *mut u32).write_volatile(value) }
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

    /// Read `notify_off_multiplier` from the device-specific config.
    ///
    /// Transitional devices answer with 0 here while still in legacy mode,
    /// and the spec fixes the multiplier to 4 in that case.
    fn read_notify_mult(&mut self) {
        let mult = self.read_u16(VIRTIO_PCI_DEV_CONFIG) as usize;
        self.notify_mult = if mult == 0 { 4 } else { mult };
    }

    /// Notify address for the selected queue.
    fn queue_notify(&self, queue_idx: u16) -> Option<usize> {
        self.write_u16(VIRTIO_PCI_QUEUE_SEL, queue_idx);
        let off = self.read_u16(VIRTIO_PCI_QUEUE_NOTIFY_OFF) as usize;
        let delta = VIRTIO_PCI_NOTIFY_BASE
            .checked_add(off.checked_mul(self.notify_mult)?)?;
        if delta.checked_add(4)? > 0x4000 {
            return None;
        }
        self.mmio.checked_add(delta)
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

            let notify_addr = device
                .queue_notify(queue_idx)
                .ok_or("notify offset outside MMIO window")?;

            let mut free_stack = [0u16; VIRTIO_RING_SIZE];
            for i in 0..(queue_size as usize) {
                free_stack[i] = i as u16;
            }

            Ok(Self {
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

static GPU_INSTANCE: Once<Arc<VirtioGpu>> = Once::new();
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

        match unsafe { VirtioGpu::new(pci_dev) } {
            Ok(gpu) => {
                let arc = Arc::new(gpu);
                GPU_INSTANCE.call_once(|| arc.clone());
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
    GPU_INSTANCE.get().cloned()
}

/// Returns whether available.
pub fn is_available() -> bool {
    GPU_INITIALIZED.load(Ordering::Relaxed)
}

/// Returns framebuffer info.
pub fn get_framebuffer_info() -> Option<GpuInfo> {
    GPU_INSTANCE.get().map(|gpu| gpu.info())
}
