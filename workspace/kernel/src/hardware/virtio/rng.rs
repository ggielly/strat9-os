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

// VirtIO Random Number Generator Driver
// Reference: VirtIO spec v1.2, Section 5.6 (Entropy Device)

use crate::{
    hardware::pci_client::{self as pci, Bar, ProbeCriteria},
    memory::{allocate_zeroed_frame, phys_to_virt},
};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use endian_num::Le;
use spin::Mutex;

const VIRTIO_RING_SIZE: usize = 4;

pub struct VirtioRng {
    device: VirtioDevice,
    queue: Mutex<Virtqueue>,
}

struct VirtioDevice {
    mmio: usize,
}

struct Virtqueue {
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *mut VirtqUsed,
    entropy_virt: *mut u8,
    entropy_phys: u64,
    free: Vec<u16>,
    last_used_idx: u16,
    poisoned: bool,
}

unsafe impl Send for Virtqueue {}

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

const VIRTIO_F_VERSION_1: u64 = 1 << 32;
#[allow(dead_code)]
const VIRTIO_STATUS_RESET: u8 = 0;
const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

impl VirtioRng {
    /// Creates a new instance.
    pub unsafe fn new(pci_dev: pci::PciDevice) -> Result<Self, &'static str> {
        let bar = match pci_dev.read_bar(0) {
            Some(Bar::Memory64 { addr, .. }) => addr,
            _ => return Err("Invalid BAR"),
        };

        let mmio = phys_to_virt(bar) as usize;
        let mut device = VirtioDevice { mmio };

        device.reset();
        device.add_status(VIRTIO_STATUS_ACKNOWLEDGE);
        device.add_status(VIRTIO_STATUS_DRIVER);

        let features = device.read_features();
        device.write_features(features & VIRTIO_F_VERSION_1);
        device.add_status(VIRTIO_STATUS_FEATURES_OK);

        if (device.read_status() & VIRTIO_STATUS_FEATURES_OK) == 0 {
            return Err("Features negotiation failed");
        }

        let queue = Virtqueue::new(&mut device, 0)?;
        device.add_status(VIRTIO_STATUS_DRIVER_OK);

        Ok(Self {
            device,
            queue: Mutex::new(queue),
        })
    }

    /// Reads entropy.
    pub fn read_entropy(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        if buf.is_empty() {
            return Ok(0);
        }
        // The entropy buffer is a single 4 KiB frame : a longer descriptor
        // would make the device DMA past it into adjacent physical memory.
        if buf.len() > 4096 {
            return Err("Entropy request too large");
        }
        let mut queue = self.queue.lock();
        if queue.poisoned {
            return Err("VirtIO RNG queue poisoned");
        }

        if queue.free.is_empty() {
            return Err("No free descriptors");
        }
        let desc_idx = queue.free.pop().unwrap();

        unsafe {
            let desc = &mut *queue.desc.add(desc_idx as usize);
            core::ptr::write_volatile(&mut desc.addr, Le::<u64>::from_ne(queue.entropy_phys));
            core::ptr::write_volatile(&mut desc.len, Le::<u32>::from_ne(buf.len() as u32));
            // Descriptor is device-writable (VIRTQ_DESC_F_WRITE = 2).
            core::ptr::write_volatile(&mut desc.flags, Le::<u16>::from_ne(2u16));
            core::ptr::write_volatile(&mut desc.next, Le::<u16>::from_ne(0u16));

            let avail = &mut *queue.avail;
            let idx = core::ptr::read_volatile(&avail.idx).to_ne() as usize % VIRTIO_RING_SIZE;
            core::ptr::write_volatile(&mut avail.ring[idx], Le::<u16>::from_ne(desc_idx));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            core::ptr::write_volatile(
                &mut avail.idx,
                Le::<u16>::from_ne(core::ptr::read_volatile(&avail.idx).to_ne().wrapping_add(1)),
            );
        }

        self.device.notify_queue(0);

        let mut spins = 0u32;
        loop {
            unsafe {
                let used = &*queue.used;
                if queue.last_used_idx != core::ptr::read_volatile(&used.idx).to_ne() {
                    let idx = queue.last_used_idx as usize % VIRTIO_RING_SIZE;
                    let elem = core::ptr::read_volatile(&used.ring[idx]);
                    queue.last_used_idx = queue.last_used_idx.wrapping_add(1);
                    if elem.id.to_ne() as u16 != desc_idx {
                        continue;
                    }
                    let len = elem.len.to_ne() as usize;
                    if len > buf.len() {
                        queue.poisoned = true;
                        return Err("Invalid entropy length");
                    }
                    core::ptr::copy_nonoverlapping(queue.entropy_virt, buf.as_mut_ptr(), len);
                    queue.free.push(desc_idx);
                    return Ok(len);
                }
            }
            spins += 1;
            if spins >= 10_000_000 {
                // The device may still DMA into the shared entropy frame:
                // stop reusing the queue instead of racing the device.
                queue.poisoned = true;
                return Err("VirtIO RNG timeout");
            }
            core::hint::spin_loop();
        }
    }
}

impl VirtioDevice {
    /// Performs the reset operation.
    fn reset(&mut self) {
        unsafe {
            (self.mmio as *mut u32).write_volatile(0);
        }
        core::hint::spin_loop();
    }

    /// Performs the add status operation.
    fn add_status(&mut self, status: u8) {
        unsafe {
            let current = ((self.mmio as *const u8).add(0x14)).read_volatile();
            ((self.mmio as *mut u8).add(0x14)).write_volatile(current | status);
        }
    }

    /// Reads status.
    fn read_status(&self) -> u8 {
        unsafe { ((self.mmio as *const u8).add(0x14)).read_volatile() }
    }

    /// Reads features.
    fn read_features(&self) -> u64 {
        unsafe {
            let lo = (self.mmio as *const u32).read_volatile() as u64;
            let hi = ((self.mmio as *const u32).add(1)).read_volatile() as u64;
            (hi << 32) | lo
        }
    }

    /// Writes features.
    fn write_features(&mut self, features: u64) {
        unsafe {
            (self.mmio as *mut u32).write_volatile((features & 0xFFFFFFFF) as u32);
            ((self.mmio as *mut u32).add(1)).write_volatile(((features >> 32) & 0xFFFFFFFF) as u32);
        }
    }

    /// Performs the notify queue operation.
    fn notify_queue(&self, queue: u16) {
        unsafe {
            let offset = ((self.mmio + 0x20) as *const u16).read_volatile() as usize;
            let queue_notify = (self.mmio + 0x50 + offset * 4) as *mut u32;
            queue_notify.write_volatile(queue as u32);
        }
    }
}

impl Virtqueue {
    /// Creates a new instance.
    fn new(device: &mut VirtioDevice, queue_idx: u16) -> Result<Self, &'static str> {
        unsafe {
            ((device.mmio + 0x16) as *mut u16).write_volatile(queue_idx);
            let max_size = ((device.mmio + 0x18) as *const u16).read_volatile();
            if max_size < VIRTIO_RING_SIZE as u16 {
                return Err("Queue size too small");
            }
            ((device.mmio + 0x16) as *mut u16).write_volatile(VIRTIO_RING_SIZE as u16);

            let desc_frame = allocate_zeroed_frame().ok_or("Failed to allocate desc")?;
            let avail_frame = allocate_zeroed_frame().ok_or("Failed to allocate avail")?;
            let used_frame = allocate_zeroed_frame().ok_or("Failed to allocate used")?;

            let desc_phys = desc_frame.start_address.as_u64();
            let avail_phys = avail_frame.start_address.as_u64();
            let used_phys = used_frame.start_address.as_u64();

            let desc_virt = phys_to_virt(desc_phys) as *mut VirtqDesc;
            let avail_virt = phys_to_virt(avail_phys) as *mut VirtqAvail;
            let used_virt = phys_to_virt(used_phys) as *mut VirtqUsed;

            core::ptr::write_bytes(
                desc_virt,
                0,
                VIRTIO_RING_SIZE * core::mem::size_of::<VirtqDesc>(),
            );
            core::ptr::write_bytes(avail_virt, 0, core::mem::size_of::<VirtqAvail>());
            core::ptr::write_bytes(used_virt, 0, core::mem::size_of::<VirtqUsed>());

            ((device.mmio + 0x10) as *mut u32).write_volatile((desc_phys & 0xFFFFFFFF) as u32);
            ((device.mmio + 0x1A) as *mut u16).write_volatile(0xFFFF);

            let buffer_frame =
                allocate_zeroed_frame().ok_or("Failed to allocate entropy buffer")?;
            let entropy_phys = buffer_frame.start_address.as_u64();
            let entropy_virt = phys_to_virt(entropy_phys) as *mut u8;
            core::ptr::write_bytes(entropy_virt, 0, 4096);

            let mut free = Vec::with_capacity(VIRTIO_RING_SIZE);
            for i in 0..VIRTIO_RING_SIZE {
                free.push(i as u16);
            }

            Ok(Self {
                desc: desc_virt,
                avail: avail_virt,
                used: used_virt,
                entropy_virt,
                entropy_phys,
                free,
                last_used_idx: 0,
                poisoned: false,
            })
        }
    }
}

static RNG_INSTANCE: Mutex<Option<VirtioRng>> = Mutex::new(None);
static RNG_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the init operation.
pub fn init() {
    log::info!("[VirtIO-RNG] Scanning for VirtIO RNG devices...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: Some(pci::vendor::VIRTIO),
        device_id: Some(pci::device::VIRTIO_RNG),
        class_code: None,
        subclass: None,
        prog_if: None,
    });

    for pci_dev in candidates.into_iter() {
        log::info!(
            "VirtIO-RNG: Found device at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        pci_dev.enable_bus_master();

        match unsafe { VirtioRng::new(pci_dev) } {
            Ok(rng) => {
                *RNG_INSTANCE.lock() = Some(rng);
                RNG_INITIALIZED.store(true, Ordering::SeqCst);
                log::info!("[VirtIO-RNG] Initialized");
                return;
            }
            Err(e) => {
                log::warn!("VirtIO-RNG: Failed to initialize device: {}", e);
            }
        }
    }

    log::info!("[VirtIO-RNG] No device found");
}

/// Reads entropy.
pub fn read_entropy(buf: &mut [u8]) -> Result<usize, &'static str> {
    let rng = RNG_INSTANCE.lock();
    match rng.as_ref() {
        Some(rng) => rng.read_entropy(buf),
        None => Err("RNG not initialized"),
    }
}

/// Returns whether available.
pub fn is_available() -> bool {
    RNG_INITIALIZED.load(Ordering::Relaxed)
}
