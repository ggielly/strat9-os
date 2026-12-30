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

//! VirtIO Network Device driver
//!
//! Provides network I/O via VirtIO-net protocol for QEMU/KVM environments.
//! Implements the common [`crate::hardware::nic::NetworkDevice`] trait so
//! this driver plugs into the unified `/dev/net/` scheme.
//!
//! Reference: VirtIO spec v1.2, Section 5.1 (Network Device)
//! https://docs.oasis-open.org/virtio/virtio/v1.4/cs01/virtio-v1.4-cs01.html#x1-2700001

use crate::{
    dma::DmaMapper,
    hardware::{
        iommu::DmaProt,
        nic as net,
        pci_client::{self as pci, PciDevice},
        virtio::{
            common::{VirtioDevice, Virtqueue},
            status,
        },
    },
    memory::{self, PhysFrame},
    sync::{FixedQueue, SpinLock},
};
use alloc::sync::Arc;
use core::{mem, ptr, sync::atomic::Ordering};
use endian_num::Le;
use net_core::{NetError, NetworkDevice};
use spin::RwLock as SpinRwLock;

const RX_FRAME_TRACK_CAPACITY: usize = 128;
const TX_FRAME_TRACK_CAPACITY: usize = 128;

/// VirtIO net device features
pub mod features {
    pub const VIRTIO_NET_F_CSUM: u32 = 1 << 0;
    pub const VIRTIO_NET_F_GUEST_CSUM: u32 = 1 << 1;
    pub const VIRTIO_NET_F_MAC: u32 = 1 << 5;
    pub const VIRTIO_NET_F_GSO: u32 = 1 << 6;
    pub const VIRTIO_NET_F_GUEST_TSO4: u32 = 1 << 7;
    pub const VIRTIO_NET_F_GUEST_TSO6: u32 = 1 << 8;
    pub const VIRTIO_NET_F_GUEST_ECN: u32 = 1 << 9;
    pub const VIRTIO_NET_F_GUEST_UFO: u32 = 1 << 10;
    pub const VIRTIO_NET_F_HOST_TSO4: u32 = 1 << 11;
    pub const VIRTIO_NET_F_HOST_TSO6: u32 = 1 << 12;
    pub const VIRTIO_NET_F_HOST_ECN: u32 = 1 << 13;
    pub const VIRTIO_NET_F_HOST_UFO: u32 = 1 << 14;
    pub const VIRTIO_NET_F_MRG_RXBUF: u32 = 1 << 15;
    pub const VIRTIO_NET_F_STATUS: u32 = 1 << 16;
    pub const VIRTIO_NET_F_CTRL_VQ: u32 = 1 << 17;
    pub const VIRTIO_NET_F_CTRL_RX: u32 = 1 << 18;
    pub const VIRTIO_NET_F_CTRL_VLAN: u32 = 1 << 19;
    pub const VIRTIO_NET_F_GUEST_ANNOUNCE: u32 = 1 << 21;
    pub const VIRTIO_NET_F_MQ: u32 = 1 << 22;
}

/// Device-specific configuration offsets.
pub mod cfg {
    /// `VIRTIO_NET_CONFIG_STATUS` (16-bit).
    pub const LINK_STATUS: u16 = 6;
}

/// VirtIO net status flags
pub mod net_status {
    pub const VIRTIO_NET_S_LINK_UP: u16 = 1;
    pub const VIRTIO_NET_S_ANNOUNCE: u16 = 2;
}

/// VirtIO net header (prepended to every packet)
///
/// Fields are little-endian as mandated by the VirtIO spec
/// https://docs.oasis-open.org/virtio/virtio/v1.4/virtio-v1.4.html#x1-2810006
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VirtioNetHeader {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: Le<u16>,
    pub gso_size: Le<u16>,
    pub csum_start: Le<u16>,
    pub csum_offset: Le<u16>,
    pub num_buffers: Le<u16>,
}

/// VirtIO Network Device driver
pub struct VirtioNetDevice {
    device: VirtioDevice,
    rx_queue: SpinLock<Virtqueue>,
    tx_queue: SpinLock<Virtqueue>,
    mac_address: [u8; 6],
    /// Size in bytes of this device's `virtio_net_hdr` (12 with MRG_RXBUF,
    /// 10 without). Per device: two NICs may negotiate different features.
    hdr_size: usize,
    /// Physical -> device address translator (identity when IOMMU is off).
    dma: DmaMapper,
    pub rx_frames: SpinLock<FixedQueue<(PhysFrame, u8, u64, u16), RX_FRAME_TRACK_CAPACITY>>,
    tx_frames: SpinLock<FixedQueue<(PhysFrame, u8, u64, u16), TX_FRAME_TRACK_CAPACITY>>,
    /// Completed TX buffers, reused instead of freeing/reallocating.
    tx_pool: SpinLock<FixedQueue<(PhysFrame, u8, u64), TX_FRAME_TRACK_CAPACITY>>,
}

// Send and Sync are safe because we use SpinLocks
unsafe impl Send for VirtioNetDevice {}
unsafe impl Sync for VirtioNetDevice {}

impl VirtioNetDevice {
    /// Initialize a VirtIO network device from a PCI device
    pub unsafe fn new(pci_dev: PciDevice) -> Result<Self, &'static str> {
        log::info!("VirtIO-net: Initializing device at {:?}", pci_dev.address);
        let sbdf = crate::hardware::iommu::Sbdf::new(
            0,
            pci_dev.address.bus,
            pci_dev.address.device,
            pci_dev.address.function,
        );
        let dma = DmaMapper::for_sbdf(sbdf);

        // Create VirtIO device
        let device = VirtioDevice::new(pci_dev)?;

        // This driver is polled: keep the device from asserting INTx so it
        // cannot hold a shared legacy IRQ line asserted forever.
        let mut cmd = device.pci_dev.read_config_u16(pci::config::COMMAND);
        cmd |= pci::command::INTERRUPT_DISABLE;
        device
            .pci_dev
            .write_config_u16(pci::config::COMMAND, cmd);

        // Reset device
        device.reset();

        // Acknowledge device
        device.add_status(status::ACKNOWLEDGE as u8);

        // Indicate we know how to drive it
        device.add_status(status::DRIVER as u8);

        // Read and negotiate features
        let device_features = device.read_device_features();
        let needed = features::VIRTIO_NET_F_MAC | features::VIRTIO_NET_F_STATUS;
        // VIRTIO_NET_F_MRG_RXBUF: requested so the device uses the 12-byte
        // virtio_net_hdr_v1 layout (with num_buffers) that matches our
        // VirtioNetHeader struct. Without it the legacy 10-byte header would
        // shift every packet by 2 bytes, corrupting all data.
        let desired = needed | features::VIRTIO_NET_F_MRG_RXBUF;
        if device_features & needed != needed {
            return Err("Device lacks mandatory MAC/STATUS features");
        }
        let guest_features = device_features & desired;
        device.write_guest_features(guest_features);

        // Features OK
        device.add_status(status::FEATURES_OK as u8);

        // Double-check that FEATURES_OK stuck
        if device.get_status() & (status::FEATURES_OK as u8) == 0 {
            return Err("Device rejected our feature set");
        }

        // Read back negotiated features to determine actual header size.
        // With VIRTIO_NET_F_MRG_RXBUF the header is 12 bytes (virtio_net_hdr_v1);
        // without it the legacy 10-byte header (virtio_net_hdr) is used.
        let negotiated = device.read_device_features();
        let hdr_size = if negotiated & features::VIRTIO_NET_F_MRG_RXBUF != 0 {
            mem::size_of::<VirtioNetHeader>()
        } else {
            // Legacy 10-byte header: num_buffers field is absent.
            10
        };

        // Create virtqueues
        // Queue 0: RX (receive)
        // Queue 1: TX (transmit)
        let mut rx_queue = Virtqueue::new(128)?;
        let mut tx_queue = Virtqueue::new(128)?;

        // Map the contiguous vring of each queue into the device domain (a
        // no-op returning the physical address when IOMMU is inactive).
        for queue in [&mut rx_queue, &mut tx_queue] {
            let phys = queue.ring_phys();
            let iova = dma.translate(phys, queue.ring_size(), DmaProt::READ_WRITE);
            let delta = iova.wrapping_sub(phys);
            queue.set_device_addresses(
                queue.desc_area().wrapping_add(delta),
                queue.avail_area().wrapping_add(delta),
                queue.used_area().wrapping_add(delta),
            );
        }

        // Setup queues with device
        device.setup_queue(0, &rx_queue)?;
        device.setup_queue(1, &tx_queue)?;

        // Read MAC address from device config space
        // For legacy devices, MAC is at offset 20 + 0
        let mut mac_address = [0u8; 6];
        for i in 0..6 {
            mac_address[i] = device.read_reg_u8(20 + i as u16);
        }

        log::info!(
            "VirtIO-net: MAC address: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            mac_address[0],
            mac_address[1],
            mac_address[2],
            mac_address[3],
            mac_address[4],
            mac_address[5]
        );

        // Driver ready
        device.add_status(status::DRIVER_OK as u8);

        let net_device = Self {
            device,
            rx_queue: SpinLock::new(rx_queue),
            tx_queue: SpinLock::new(tx_queue),
            mac_address,
            hdr_size,
            dma,
            rx_frames: SpinLock::new(FixedQueue::new()),
            tx_frames: SpinLock::new(FixedQueue::new()),
            tx_pool: SpinLock::new(FixedQueue::new()),
        };

        // Fill RX queue with buffers
        net_device.refill_rx_queue()?;

        Ok(net_device)
    }

    /// Fill the RX queue with receive buffers
    fn refill_rx_queue(&self) -> Result<(), &'static str> {
        let mut rx_queue = self.rx_queue.lock();
        let mut rx_frames = self.rx_frames.lock();

        // We want to keep some buffers in the RX queue
        let current_filled = rx_frames.len();
        let target_filled = 64;
        let mut added = 0usize;

        if current_filled >= target_filled {
            return Ok(());
        }

        for _ in 0..(target_filled - current_filled) {
            // Allocate buffer for header + MTU
            let buf_size = self.hdr_size + net::MTU;
            let buf_pages = (buf_size + 4095) / 4096;
            let buf_order = buf_pages.next_power_of_two().trailing_zeros() as u8;

            let buf_frame = match crate::sync::with_irqs_disabled(|token| {
                memory::allocate_phys_contiguous(token, buf_order)
            }) {
                Ok(frame) => frame,
                Err(_) => break, // No more memory available
            };

            if !crate::hardware::module::charge_dma(
                "virtio_net",
                1usize << (buf_order as usize + 12),
            ) {
                crate::sync::with_irqs_disabled(|token| {
                    memory::free_phys_contiguous(token, buf_frame, buf_order);
                });
                break;
            }
            let buf_addr = buf_frame.start_address.as_u64();
            let virt_addr = crate::memory::phys_to_virt(buf_addr);
            let dev_addr = self.dma.translate(buf_addr, buf_size, DmaProt::READ_WRITE);

            // Zero the buffer (header needs to be zeroed mostly)
            unsafe {
                ptr::write_bytes(virt_addr as *mut u8, 0, buf_size);
            }

            // Add buffer to RX queue (device Writable)
            match rx_queue.add_buffer(&[(dev_addr, buf_size as u32, true)]) {
                Ok(token) => {
                    if rx_frames
                        .push_back((buf_frame, buf_order, dev_addr, token))
                        .is_err()
                    {
                        // The descriptor was published to the device; freeing
                        // the buffer would risk DMA into recycled memory.
                        log::warn!("[vtnet] RX tracking queue full; leaking one buffer");
                        break;
                    }
                    added += 1;
                }
                Err(_) => {
                    // Queue full, free the buffer
                    self.dma.release(dev_addr, buf_size);
                    crate::sync::with_irqs_disabled(|token| {
                        memory::free_phys_contiguous(token, buf_frame, buf_order);
                crate::hardware::module::release_dma("virtio_net", 1usize << (buf_order as usize + 12));
                    });
                    break;
                }
            }
        }

        // Notify device about new RX buffers
        if rx_queue.should_notify() {
            self.device.notify_queue(0);
        }

        if rx_frames.is_empty() && current_filled == 0 && added == 0 {
            return Err("Failed to allocate RX buffers");
        }

        Ok(())
    }

    /// Re-add an RX frame to the virtqueue and to the tracking queue.
    fn recycle_rx_frame(
        &self,
        mut rx_queue: crate::sync::SpinLockGuard<'_, Virtqueue>,
        frame: PhysFrame,
        order: u8,
        dev_addr: u64,
    ) {
        let buf_size = self.hdr_size + net::MTU;
        match rx_queue.add_buffer(&[(dev_addr, buf_size as u32, true)]) {
            Ok(token) => {
                let mut frames = self.rx_frames.lock();
                if frames.push_back((frame, order, dev_addr, token)).is_err() {
                    // The buffer is already published to the device; freeing
                    // it would let the device DMA into reused memory.  Leak
                    // it instead (unreachable with equal capacities).
                    log::warn!("[vtnet] RX tracking queue full; leaking one buffer");
                }
            }
            Err(_) => {
                self.dma.release(dev_addr, buf_size);
                crate::sync::with_irqs_disabled(|token| {
                    memory::free_phys_contiguous(token, frame, order);
                crate::hardware::module::release_dma("virtio_net", 1usize << (order as usize + 12));
                });
            }
        }
        if rx_queue.should_notify() {
            self.device.notify_queue(0);
        }
    }

    /// Return a TX frame to the reuse pool, or free it if the pool is full.
    fn release_tx_frame(&self, frame: PhysFrame, order: u8, dev_addr: u64) {
        let buf_size = self.hdr_size + net::MTU;
        if self
            .tx_pool
            .lock()
            .push_back((frame, order, dev_addr))
            .is_err()
        {
            self.dma.release(dev_addr, buf_size);
            crate::sync::with_irqs_disabled(|token| {
                memory::free_phys_contiguous(token, frame, order);
                crate::hardware::module::release_dma("virtio_net", 1usize << (order as usize + 12));
            });
        }
    }

    /// Read link status from device
    fn read_link_status(&self) -> u16 {
        // Read through the probed device-config window instead of a
        // hardcoded `io_base + 26`.
        self.device.read_cfg_u16(cfg::LINK_STATUS)
    }
}

impl NetworkDevice for VirtioNetDevice {
    /// Performs the name operation.
    fn name(&self) -> &str {
        "virtio-net"
    }

    /// Performs the receive operation.
    fn receive(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        let mut rx_queue = self.rx_queue.lock();

        // Check if there's a used buffer
        if !rx_queue.has_used() {
            return Err(NetError::NoPacket);
        }

        let hdr_size = self.hdr_size;
        let (token, len) = rx_queue.get_used().ok_or(NetError::NoPacket)?;

        let (frame, order, dev_addr, _) = {
            let mut frames = self.rx_frames.lock();
            match frames.remove_first_where(|entry| entry.3 == token) {
                Some(entry) => entry,
                None => {
                    log::error!("[vtnet] RX completion for unknown token {}", token);
                    return Err(NetError::NotReady);
                }
            }
        };

        let buf_addr = frame.start_address.as_u64();
        let virt_addr = crate::memory::phys_to_virt(buf_addr);

        let max_packet = self.hdr_size + net::MTU;
        if (len as usize) > max_packet || (len as usize) < hdr_size {
            log::warn!("[vtnet] RX length {} outside [{}..={}]", len, hdr_size, max_packet);
            self.recycle_rx_frame(rx_queue, frame, order, dev_addr);
            return Err(NetError::NotReady);
        }

        let data_ptr = (virt_addr + hdr_size as u64) as *const u8;
        let header = unsafe { ptr::read_volatile(virt_addr as *const VirtioNetHeader) };

        let packet_len = (len as usize) - hdr_size;

        log::trace!(
            "[vtnet] rx: token={} len={} pkt={} flags={}",
            token,
            len,
            packet_len,
            header.flags,
        );

        if buf.len() < packet_len {
            // Recycle the buffer instead of freeing it; the packet is
            // dropped but the ring keeps its full complement of buffers.
            self.recycle_rx_frame(rx_queue, frame, order, dev_addr);
            return Err(NetError::BufferTooSmall);
        }

        // Copy packet data
        if packet_len > 0 {
            unsafe {
                ptr::copy_nonoverlapping(data_ptr, buf.as_mut_ptr(), packet_len);
            }
        }

        // Re-publish the same frame: no allocation, no free in steady state.
        self.recycle_rx_frame(rx_queue, frame, order, dev_addr);

        Ok(packet_len)
    }

    /// Performs the transmit operation.
    fn transmit(&self, buf: &[u8]) -> Result<(), NetError> {
        if buf.len() > net::MTU {
            return Err(NetError::BufferTooSmall);
        }

        // Allocate TX buffer (header + data), reusing a completed buffer when
        // available.  Steady state does no allocation at all.
        let buf_size = self.hdr_size + buf.len();
        // Allocate the full MTU capacity so the mapping length is stable when
        // a smaller frame reuses a pooled buffer.
        let alloc_size = self.hdr_size + net::MTU;
        let buf_pages = (alloc_size + 4095) / 4096;
        let buf_order = buf_pages.next_power_of_two().trailing_zeros() as u8;

        let pooled = self.tx_pool.lock().pop_front();
        let (buf_frame, buf_order, dev_addr) = match pooled {
            Some(entry) => entry,
            None => {
                let frame = crate::sync::with_irqs_disabled(|token| {
                    memory::allocate_phys_contiguous(token, buf_order)
                })
                .map_err(|_| NetError::NotReady)?;
                if !crate::hardware::module::charge_dma(
                    "virtio_net",
                    1usize << (buf_order as usize + 12),
                ) {
                    crate::sync::with_irqs_disabled(|token| {
                        memory::free_phys_contiguous(token, frame, buf_order);
                    });
                    return Err(NetError::NotReady);
                }
                let phys = frame.start_address.as_u64();
                let mapped =
                    self.dma
                        .translate(phys, self.hdr_size + net::MTU, DmaProt::READ_WRITE);
                (frame, buf_order, mapped)
            }
        };

        let buf_addr = buf_frame.start_address.as_u64();
        let virt_addr = crate::memory::phys_to_virt(buf_addr);

        let header_ptr = virt_addr as *mut VirtioNetHeader;
        let data_ptr = (virt_addr + self.hdr_size as u64) as *mut u8;

        // Write header
        unsafe {
            ptr::write_volatile(header_ptr, VirtioNetHeader::default());
            ptr::copy_nonoverlapping(buf.as_ptr(), data_ptr, buf.len());
            core::sync::atomic::fence(Ordering::Release);
        }

        // Submit to TX queue
        let mut tx_queue = self.tx_queue.lock();

        // Reclaim completed TX buffers before submitting. Match by the used
        // descriptor head token: completions may be out of order.
        while let Some((token, _)) = tx_queue.get_used() {
            let frame = self
                .tx_frames
                .lock()
                .remove_first_where(|entry| entry.3 == token);
            if let Some((frame, order, mapped, _)) = frame {
                if self
                    .tx_pool
                    .lock()
                    .push_back((frame, order, mapped))
                    .is_err()
                {
                    self.dma.release(mapped, self.hdr_size + net::MTU);
                    crate::sync::with_irqs_disabled(|token| {
                        memory::free_phys_contiguous(token, frame, order);
                crate::hardware::module::release_dma("virtio_net", 1usize << (order as usize + 12));
                    });
                }
            } else {
                log::warn!("[vtnet] TX completion for unknown token {}", token);
            }
        }

        let head = match tx_queue.add_buffer(&[(dev_addr, buf_size as u32, false)]) {
            Ok(head) => head,
            Err(_) => {
                self.release_tx_frame(buf_frame, buf_order, dev_addr);
                return Err(NetError::TxQueueFull);
            }
        };

        if self
            .tx_frames
            .lock()
            .push_back((buf_frame, buf_order, dev_addr, head))
            .is_err()
        {
            // Should be unreachable: `tx_frames` has the same capacity as the
            // virtqueue, so `add_buffer` fails first.  Do not recycle the
            // buffer while the device may still DMA into it.
            log::warn!("[vtnet] TX tracking queue full; leaking one buffer");
        }

        if tx_queue.should_notify() {
            self.device.notify_queue(1);
        }
        drop(tx_queue);

        Ok(())
    }

    /// Performs the mac address operation.
    fn mac_address(&self) -> [u8; 6] {
        self.mac_address
    }

    /// Performs the link up operation.
    fn link_up(&self) -> bool {
        let status = self.read_link_status();
        status & net_status::VIRTIO_NET_S_LINK_UP != 0
    }

    fn features(&self) -> u64 {
        // Checked/TSO negotiation is not wired yet; smoltcp computes
        // checksums in software and the driver keeps the legacy header.
        0
    }

    fn mtu(&self) -> usize {
        1500
    }

    fn queue_count(&self) -> u16 {
        2
    }
}

/// Global VirtIO network device
static VIRTIO_NET: SpinRwLock<Option<Arc<VirtioNetDevice>>> = SpinRwLock::new(None);

/// Initialize VirtIO network device and register it in the global net registry.
pub fn init() {
    log::info!("VirtIO-net: Scanning for devices...");

    // Prefer strict class-based probe (network/ethernet), with fallback to
    // vendor+device for odd firmware/virtual setups.
    let pci_dev = match pci::probe_first(pci::ProbeCriteria {
        vendor_id: Some(pci::vendor::VIRTIO),
        device_id: Some(pci::device::VIRTIO_NET),
        class_code: Some(pci::class::NETWORK),
        subclass: Some(pci::net_subclass::ETHERNET),
        prog_if: None,
    })
    .or_else(|| pci::find_virtio_device(pci::device::VIRTIO_NET))
    {
        Some(dev) => dev,
        None => {
            log::warn!("VirtIO-net: No network device found");
            return;
        }
    };

    let handle = match pci_dev.claim("virtio_net") {
        Ok(handle) => handle,
        Err(_) => return,
    };
    match unsafe { VirtioNetDevice::new(pci_dev) } {
        Ok(device) => {
            let arc = Arc::new(device);
            *VIRTIO_NET.write() = Some(arc.clone());
            net::register_device(arc);
            let _ = handle.start();
        }
        Err(e) => {
            log::error!("VirtIO-net: Failed to initialize device: {}", e);
            handle.fail();
        }
    }
}

/// Get the VirtIO network device instance (if present).
pub fn get_device() -> Option<Arc<VirtioNetDevice>> {
    VIRTIO_NET.read().clone()
}
