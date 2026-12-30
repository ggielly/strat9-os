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

// RTL8139 Ethernet Controller Driver
// Reference: RTL8139/RTL8100 Series Data Sheet

use crate::{
    hardware::{
        nic::NetworkDevice,
        pci_client::{self as pci, Bar, ProbeCriteria},
    },
    memory::{allocate_zeroed_frame, phys_to_virt, PhysFrame},
    sync::SpinLock,
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::hardware::nic::NetError;

const RX_BUFFER_SIZE: usize = 8192;
const RX_BUFFER_PAD: usize = 16;
const TX_BUFFER_SIZE: usize = 2048;
const TX_BUFFERS_COUNT: usize = 4;
const MTU: usize = 1536;

const CR_RST: u8 = 1 << 4;
const CR_RE: u8 = 1 << 3;
const CR_TE: u8 = 1 << 2;
const CR_BUFE: u8 = 1 << 0;

const RCR_WRAP: u32 = 1 << 7;
const RCR_AB: u32 = 1 << 3;
const RCR_AM: u32 = 1 << 2;
const RCR_APM: u32 = 1 << 1;
const RCR_AAP: u32 = 1 << 0;
const RCR_RBLEN: u32 = 0 << 11;

const TCR_IFG: u32 = 3 << 24;
const TCR_MXDMA: u32 = 7 << 8;

const ISR_ROK: u16 = 1 << 0;
const ISR_TOK: u16 = 1 << 2;

#[allow(dead_code)]
const TOK: u32 = 1 << 15;
const OWN: u32 = 1 << 13;

/// Allocate a zeroed frame below the 32-bit DMA limit.
fn alloc_frame_low() -> Option<PhysFrame> {
    for _ in 0..8 {
        let frame = allocate_zeroed_frame()?;
        if frame.start_address.as_u64() <= u32::MAX as u64 {
            return Some(frame);
        }
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, frame);
        });
    }
    None
}

/// Allocate a physically contiguous block whose end fits below 4 GiB.
fn alloc_contiguous_low(order: u8, len: usize) -> Option<PhysFrame> {
    for _ in 0..8 {
        let frame = crate::sync::with_irqs_disabled(|token| {
            crate::memory::allocate_phys_contiguous(token, order)
        })
        .ok()?;
        let base = frame.start_address.as_u64();
        if base.checked_add(len as u64).map_or(false, |end| end <= 1u64 << 32) {
            if crate::hardware::module::charge_dma("rtl8139", len) {
                return Some(frame);
            }
            crate::sync::with_irqs_disabled(|token| {
                crate::memory::free_phys_contiguous(token, frame, order);
            });
            return None;
        }
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_phys_contiguous(token, frame, order);
        });
    }
    None
}

struct Ports {
    io_base: u16,
}

impl Ports {
    /// Creates a new instance.
    fn new(io_base: u16) -> Self {
        Self { io_base }
    }

    /// Performs the read8 operation.
    #[inline]
    fn read8(&self, offset: u16) -> u8 {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).read()
        }
    }

    /// Performs the write8 operation.
    #[inline]
    fn write8(&mut self, offset: u16, value: u8) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).write(value)
        }
    }

    /// Performs the read16 operation.
    #[inline]
    #[allow(dead_code)]
    fn read16(&self, offset: u16) -> u16 {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).read()
        }
    }

    /// Performs the write16 operation.
    #[inline]
    fn write16(&mut self, offset: u16, value: u16) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).write(value)
        }
    }

    /// Performs the read32 operation.
    #[inline]
    fn read32(&self, offset: u16) -> u32 {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).read()
        }
    }

    /// Performs the write32 operation.
    #[inline]
    fn write32(&mut self, offset: u16, value: u32) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).write(value)
        }
    }

    /// Performs the mac operation.
    fn mac(&mut self) -> [u8; 6] {
        [
            self.read8(0x00),
            self.read8(0x01),
            self.read8(0x02),
            self.read8(0x03),
            self.read8(0x04),
            self.read8(0x05),
        ]
    }
}

pub struct Rtl8139Device {
    ports: SpinLock<Ports>,
    rx_buffer: *mut u8,
    rx_phys: u64,
    rx_offset: AtomicUsize,
    tx_buffers: [*mut u8; TX_BUFFERS_COUNT],
    tx_phys: [u64; TX_BUFFERS_COUNT],
    tx_id: AtomicUsize,
    mac: [u8; 6],
    name: String,
}

unsafe impl Send for Rtl8139Device {}
unsafe impl Sync for Rtl8139Device {}

impl Rtl8139Device {
    /// Creates a new instance.
    pub unsafe fn new(pci_dev: pci::PciDevice) -> Result<Self, &'static str> {
        let io_base = match pci_dev.read_bar(0) {
            Some(Bar::Io { port }) if port != 0 && (port & 3) == 0 => port,
            _ => return Err("Invalid BAR"),
        };

        let mut ports = Ports::new(io_base);
        let mac = ports.mac();
        let name = format!("rtl8139_{:02x}{:02x}{:02x}", mac[3], mac[4], mac[5]);

        let rx_total = RX_BUFFER_SIZE + RX_BUFFER_PAD + MTU;
        let rx_pages = rx_total.div_ceil(4096);
        let rx_order = rx_pages.next_power_of_two().trailing_zeros() as u8;
        let rx_frame = alloc_contiguous_low(rx_order, rx_total)
            .ok_or("Failed to allocate RX buffer")?;
        let rx_phys = rx_frame.start_address.as_u64();
        let rx_buffer = phys_to_virt(rx_phys) as *mut u8;
        // The RTL8139 RX ring needs RX_BUFFER_SIZE + 16 (wrap padding) + MTU
        // bytes of *physically contiguous* memory : one 4 KiB frame was a
        // ~5.6 KiB kernel heap overflow.
        core::ptr::write_bytes(rx_buffer, 0, rx_total);

        let mut tx_buffers = [core::ptr::null_mut(); TX_BUFFERS_COUNT];
        let mut tx_phys = [0u64; TX_BUFFERS_COUNT];
        for i in 0..TX_BUFFERS_COUNT {
            let frame = alloc_frame_low().ok_or("Failed to allocate TX buffer")?;
            tx_phys[i] = frame.start_address.as_u64();
            if tx_phys[i].checked_add(TX_BUFFER_SIZE as u64).map_or(true, |end| end > 1u64 << 32) {
                return Err("TX buffer above 32-bit DMA range");
            }
            tx_buffers[i] = phys_to_virt(tx_phys[i]) as *mut u8;
            core::ptr::write_bytes(tx_buffers[i], 0, TX_BUFFER_SIZE);
        }

        let mut device = Self {
            ports: SpinLock::new(ports),
            rx_buffer,
            rx_phys,
            rx_offset: AtomicUsize::new(0),
            tx_buffers,
            tx_phys,
            tx_id: AtomicUsize::new(TX_BUFFERS_COUNT - 1),
            mac,
            name,
        };

        device.init()?;
        Ok(device)
    }

    /// Performs the init operation.
    fn init(&mut self) -> Result<(), &'static str> {
        let mut ports = self.ports.lock();

        ports.write8(0x37, CR_RST);
        core::hint::spin_loop();

        let mut reset_ok = false;
        for _ in 0..1000 {
            if (ports.read8(0x37) & CR_RST) == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            return Err("RTL8139 reset timed out");
        }

        ports.write32(
            0x44,
            RCR_WRAP | RCR_AB | RCR_AM | RCR_APM | RCR_AAP | RCR_RBLEN,
        );
        ports.write32(0x40, TCR_IFG | TCR_MXDMA);
        ports.write32(0x30, self.rx_phys as u32);

        for i in 0..TX_BUFFERS_COUNT {
            ports.write32(0x20 + (i as u16) * 4, self.tx_phys[i] as u32);
        }

        ports.write16(0x3C, ISR_ROK | ISR_TOK);
        ports.write8(0x37, CR_RE | CR_TE | CR_BUFE);

        log::info!(
            "RTL8139: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5]
        );
        Ok(())
    }

    /// Performs the receive inner operation into `buf` without allocation.
    fn receive_inner(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        let mut ports = self.ports.lock();
        let rx_offset = self.rx_offset.load(Ordering::Relaxed);
        if rx_offset >= RX_BUFFER_SIZE || rx_offset + 4 > self.rx_total() {
            return Err(NetError::NotReady);
        }

        let status = unsafe { (self.rx_buffer.add(rx_offset) as *const u32).read_volatile() };

        if (status & OWN) != 0 {
            return Err(NetError::NoPacket);
        }

        let raw_len = ((status >> 16) & 0x1FFF) as usize;
        let advance = |ports: &mut Ports, raw_len: usize| {
            let step = raw_len.max(4);
            let new_offset = ((rx_offset + step + RX_BUFFER_PAD) & !(RX_BUFFER_PAD - 1))
                % RX_BUFFER_SIZE;
            self.rx_offset.store(new_offset, Ordering::Relaxed);
            ports.write16(0x38, new_offset.wrapping_sub(RX_BUFFER_PAD) as u16);
        };

        if (status & 0x0001) == 0 {
            // Error/empty packet: advance past it instead of re-reading it
            // forever (or resetting the whole receiver on the same entry).
            let step = if raw_len >= 4 && raw_len <= RX_BUFFER_SIZE {
                raw_len
            } else {
                RX_BUFFER_PAD
            };
            advance(&mut ports, step);
            return Err(NetError::NoPacket);
        }

        if raw_len < 4 || raw_len > MTU + 4 || rx_offset + raw_len > self.rx_total() {
            advance(&mut ports, RX_BUFFER_PAD);
            return Err(NetError::NoPacket);
        }
        let length = raw_len - 4;
        if length > buf.len() {
            // Leave the ring offset untouched so the caller can retry larger.
            return Err(NetError::BufferTooSmall);
        }
        let packet_start = unsafe { self.rx_buffer.add(rx_offset + 4) };
        unsafe {
            core::ptr::copy_nonoverlapping(packet_start, buf.as_mut_ptr(), length);
        }
        advance(&mut ports, raw_len);
        Ok(length)
    }

    fn rx_total(&self) -> usize {
        RX_BUFFER_SIZE + RX_BUFFER_PAD + MTU
    }

    /// Performs the transmit inner operation.
    fn transmit_inner(&self, data: &[u8]) -> Result<(), NetError> {
        if data.len() > MTU {
            return Err(NetError::BufferTooSmall);
        }

        let id = self.tx_id.fetch_add(1, Ordering::SeqCst) % TX_BUFFERS_COUNT;
        let mut ports = self.ports.lock();

        let tx_status = ports.read32(0x10 + (id as u16) * 4);
        if (tx_status & OWN) == 0 {
            let mut timeout = 10000;
            while (ports.read32(0x10 + (id as u16) * 4) & OWN) == 0 {
                core::hint::spin_loop();
                timeout -= 1;
                if timeout == 0 {
                    return Err(NetError::NotReady);
                }
            }
        }

        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), self.tx_buffers[id], data.len());
        }

        core::sync::atomic::fence(Ordering::Release);
        ports.write32(0x10 + (id as u16) * 4, data.len() as u32);

        Ok(())
    }
}

impl NetworkDevice for Rtl8139Device {
    /// Performs the name operation.
    fn name(&self) -> &str {
        &self.name
    }

    /// Performs the mac address operation.
    fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    /// Performs the link up operation.
    fn link_up(&self) -> bool {
        let ports = self.ports.lock();
        (ports.read8(0x58) & 0x80) != 0
    }

    /// Performs the receive operation.
    fn receive(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        self.receive_inner(buf)
    }

    /// Performs the transmit operation.
    fn transmit(&self, data: &[u8]) -> Result<(), NetError> {
        self.transmit_inner(data)
    }
}

static RTL8139_DEVICES: SpinLock<Vec<Arc<Rtl8139Device>>> = SpinLock::new(Vec::new());

/// Performs the init operation.
pub fn init() {
    log::info!("[RTL8139] Scanning for RTL8139 devices...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: Some(0x10EC),
        device_id: None,
        class_code: Some(pci::class::NETWORK),
        subclass: Some(pci::net_subclass::ETHERNET),
        prog_if: None,
    });

    for pci_dev in candidates.into_iter() {
        if pci_dev.device_id != 0x8139 {
            continue;
        }

        log::info!(
            "RTL8139: Found device at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        let handle = match pci_dev.claim("rtl8139") {
            Ok(handle) => handle,
            Err(_) => continue,
        };
        pci_dev.enable_bus_master();
        pci_dev.enable_io_space();

        match unsafe { Rtl8139Device::new(pci_dev) } {
            Ok(device) => {
                let arc = Arc::new(device);
                RTL8139_DEVICES.lock().push(arc.clone());
                let _iface = crate::hardware::nic::register_device(arc);
                let _ = handle.start();
            }
            Err(e) => {
                log::warn!("RTL8139: Failed to initialize device: {}", e);
                handle.fail();
            }
        }
    }

    log::info!("[RTL8139] Found {} device(s)", RTL8139_DEVICES.lock().len());
}
