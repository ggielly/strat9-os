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

// VirtIO Console Driver
// Reference: VirtIO spec v1.2, Section 5.3 (Console Device)

use crate::{
    hardware::pci_client::{self as pci, Bar, ProbeCriteria},
    memory::{allocate_zeroed_frame, phys_to_virt},
};
use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use endian_num::Le;
use spin::{Mutex, Once};

const VIRTIO_RING_SIZE: usize = 8;
const VIRTIO_CONSOLE_PORT_SIZE: usize = 256;

pub struct VirtioConsole {
    device: VirtioDevice,
    ports: Mutex<Vec<VirtioConsolePort>>,
}

struct VirtioDevice {
    mmio: usize,
}

struct VirtioConsolePort {
    #[allow(dead_code)]
    id: u16,
    rx_queue: Virtqueue,
    tx_queue: Virtqueue,
    #[allow(dead_code)]
    open: bool,
}

struct Virtqueue {
    desc: *mut VirtqDesc,
    avail: *mut VirtqAvail,
    used: *mut VirtqUsed,
    #[allow(dead_code)]
    desc_phys: u64,
    #[allow(dead_code)]
    avail_phys: u64,
    #[allow(dead_code)]
    used_phys: u64,
    buffer_phys: u64,
    buffer_virt: *mut u8,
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
const VIRTIO_CONSOLE_F_MULTIPORT: u32 = 1;

#[allow(dead_code)]
const VIRTIO_STATUS_RESET: u8 = 0;
const VIRTIO_STATUS_ACKNOWLEDGE: u8 = 1;
const VIRTIO_STATUS_DRIVER: u8 = 2;
const VIRTIO_STATUS_DRIVER_OK: u8 = 4;
const VIRTIO_STATUS_FEATURES_OK: u8 = 8;

impl VirtioConsole {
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
        let mut guest_features = VIRTIO_F_VERSION_1;
        if (features & (1 << VIRTIO_CONSOLE_F_MULTIPORT)) != 0 {
            guest_features |= 1 << VIRTIO_CONSOLE_F_MULTIPORT;
        }
        device.write_features(guest_features);
        device.add_status(VIRTIO_STATUS_FEATURES_OK);

        if (device.read_status() & VIRTIO_STATUS_FEATURES_OK) == 0 {
            return Err("Features negotiation failed");
        }

        let mut ports = Vec::new();
        let rx_queue = Virtqueue::new(&mut device, 0)?;
        let tx_queue = Virtqueue::new(&mut device, 1)?;

        ports.push(VirtioConsolePort {
            id: 0,
            rx_queue,
            tx_queue,
            open: true,
        });

        device.add_status(VIRTIO_STATUS_DRIVER_OK);

        Ok(Self {
            device,
            ports: Mutex::new(ports),
        })
    }

    /// Performs the write operation.
    pub fn write(&self, data: &[u8]) -> Result<usize, &'static str> {
        let mut ports = self.ports.lock();
        let port = ports.first_mut().ok_or("No console port")?;

        for chunk in data.chunks(VIRTIO_CONSOLE_PORT_SIZE) {
            let desc_idx = port.tx_queue.write(chunk)?;
            self.device.notify_queue(1);

            let mut spins = 0u32;
            loop {
                if let Some(used_idx) = port.tx_queue.poll_used() {
                    if used_idx == desc_idx {
                        // Recycle the descriptor : without this, the queue
                        // shrinks by one on every write and stops after
                        // VIRTIO_RING_SIZE chunks.
                        port.tx_queue.release(desc_idx);
                        break;
                    }
                    continue;
                }
                spins += 1;
                if spins >= 10_000_000 {
                    port.tx_queue.poisoned = true;
                    return Err("VirtIO console write timeout");
                }
                core::hint::spin_loop();
            }
        }

        Ok(data.len())
    }

    /// Performs the read operation.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize, &'static str> {
        let mut ports = self.ports.lock();
        let port = ports.first_mut().ok_or("No console port")?;
        port.rx_queue.read(buf)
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
            let current = ((self.mmio + 0x14) as *const u8).read_volatile();
            ((self.mmio + 0x14) as *mut u8).write_volatile(current | status);
        }
    }

    /// Reads status.
    fn read_status(&self) -> u8 {
        unsafe { ((self.mmio + 0x14) as *const u8).read_volatile() }
    }

    /// Reads features.
    fn read_features(&self) -> u64 {
        unsafe {
            let lo = (self.mmio as *const u32).read_volatile() as u64;
            let hi = ((self.mmio + 4) as *const u32).read_volatile() as u64;
            (hi << 32) | lo
        }
    }

    /// Writes features.
    fn write_features(&mut self, features: u64) {
        unsafe {
            (self.mmio as *mut u32).write_volatile((features & 0xFFFFFFFF) as u32);
            ((self.mmio + 4) as *mut u32).write_volatile(((features >> 32) & 0xFFFFFFFF) as u32);
        }
    }

    /// Performs the notify queue operation.
    fn notify_queue(&self, queue: u16) {
        unsafe {
            let offset = ((self.mmio + 0x20) as *const u16).read_volatile() as usize;
            let queue_notify = self.mmio + 0x50 + offset * 4;
            (queue_notify as *mut u32).write_volatile(queue as u32);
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

            let buffer_frame = allocate_zeroed_frame().ok_or("Failed to allocate buffer")?;
            let buffer_phys = buffer_frame.start_address.as_u64();
            let buffer_virt = phys_to_virt(buffer_phys) as *mut u8;
            core::ptr::write_bytes(buffer_virt, 0, 4096);

            let mut free = Vec::with_capacity(VIRTIO_RING_SIZE);
            for i in 0..VIRTIO_RING_SIZE {
                free.push(i as u16);
            }

            Ok(Self {
                desc: desc_virt,
                avail: avail_virt,
                used: used_virt,
                desc_phys,
                avail_phys,
                used_phys,
                buffer_phys,
                buffer_virt,
                free,
                last_used_idx: 0,
                poisoned: false,
            })
        }
    }

    /// Performs the write operation. Returns the descriptor index used.
    fn write(&mut self, data: &[u8]) -> Result<u16, &'static str> {
        unsafe {
            if self.poisoned {
                return Err("VirtIO console queue poisoned");
            }
            if self.free.is_empty() {
                return Err("No free descriptors");
            }
            let desc_idx = self.free.pop().unwrap();

            let desc = &mut *self.desc.add(desc_idx as usize);
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.buffer_virt, data.len());
            core::ptr::write_volatile(&mut desc.addr, Le::<u64>::from_ne(self.buffer_phys));
            core::ptr::write_volatile(&mut desc.len, Le::<u32>::from_ne(data.len() as u32));
            // TX buffer is device-readable: no VIRTQ_DESC_F_WRITE flag.
            core::ptr::write_volatile(&mut desc.flags, Le::<u16>::from_ne(0u16));
            core::ptr::write_volatile(&mut desc.next, Le::<u16>::from_ne(0u16));

            let avail = &mut *self.avail;
            let idx = core::ptr::read_volatile(&avail.idx).to_ne() as usize % VIRTIO_RING_SIZE;
            core::ptr::write_volatile(&mut avail.ring[idx], Le::<u16>::from_ne(desc_idx));
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            core::ptr::write_volatile(
                &mut avail.idx,
                Le::<u16>::from_ne(core::ptr::read_volatile(&avail.idx).to_ne().wrapping_add(1)),
            );

            Ok(desc_idx)
        }
    }

    /// Return a completed descriptor to the free list.
    fn release(&mut self, desc_idx: u16) {
        self.free.push(desc_idx);
    }

    /// Performs the read operation.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, &'static str> {
        unsafe {
            if self.last_used_idx == (*self.used).idx.to_ne() {
                return Ok(0);
            }

            let idx = self.last_used_idx as usize % VIRTIO_RING_SIZE;
            let elem = (*self.used).ring[idx];

            let len = core::cmp::min(elem.len.to_ne() as usize, buf.len());
            core::ptr::copy_nonoverlapping(self.buffer_virt, buf.as_mut_ptr(), len);

            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            Ok(len)
        }
    }

    /// Performs the poll used operation: returns the completed head token.
    fn poll_used(&mut self) -> Option<u16> {
        unsafe {
            let used_idx = core::ptr::read_volatile(&(*self.used).idx).to_ne();
            if self.last_used_idx == used_idx {
                return None;
            }
            let idx = self.last_used_idx as usize % VIRTIO_RING_SIZE;
            let elem = core::ptr::read_volatile(&(*self.used).ring[idx]);
            self.last_used_idx = self.last_used_idx.wrapping_add(1);
            Some(elem.id.to_ne() as u16)
        }
    }
}

static CONSOLE_INSTANCE: Once<Arc<VirtioConsole>> = Once::new();
static CONSOLE_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the init operation.
pub fn init() {
    log::info!("[VirtIO-Console] Scanning for VirtIO Console devices...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: Some(pci::vendor::VIRTIO),
        device_id: Some(pci::device::VIRTIO_CONSOLE),
        class_code: None,
        subclass: None,
        prog_if: None,
    });

    for pci_dev in candidates.into_iter() {
        log::info!(
            "VirtIO-Console: Found device at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        pci_dev.enable_bus_master();

        match unsafe { VirtioConsole::new(pci_dev) } {
            Ok(console) => {
                let arc = Arc::new(console);
                CONSOLE_INSTANCE.call_once(|| arc.clone());
                CONSOLE_INITIALIZED.store(true, Ordering::SeqCst);
                log::info!("[VirtIO-Console] Initialized");
                return;
            }
            Err(e) => {
                log::warn!("VirtIO-Console: Failed to initialize device: {}", e);
            }
        }
    }

    log::info!("[VirtIO-Console] No device found");
}

/// Performs the write operation.
pub fn write(data: &[u8]) -> Result<usize, &'static str> {
    CONSOLE_INSTANCE
        .get()
        .ok_or("Console not initialized")?
        .write(data)
}

/// Performs the read operation.
pub fn read(buf: &mut [u8]) -> Result<usize, &'static str> {
    CONSOLE_INSTANCE
        .get()
        .ok_or("Console not initialized")?
        .read(buf)
}

/// Returns whether available.
pub fn is_available() -> bool {
    CONSOLE_INITIALIZED.load(Ordering::Relaxed)
}
