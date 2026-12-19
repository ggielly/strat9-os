// PCnet-PCI II Ethernet Controller Driver (AMD AM79C970/AM79C972)
// Reference: AMD PCnet-PCI II Data Sheet

use crate::{
    hardware::{
        nic::NetworkDevice,
        pci_client::{self as pci, Bar, ProbeCriteria},
    },
    memory::{allocate_zeroed_frame, frame::PhysFrame, phys_to_virt},
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{fence, Ordering};
use spin::Mutex;

use crate::hardware::nic::NetError;

const MTU: usize = 1536;
const RX_BUFFERS_COUNT: usize = 32;
const TX_BUFFERS_COUNT: usize = 8;
const DESC_LEN: usize = 16;
const INIT_BLOCK_LEN: usize = 28;
const FRAME_SIZE: usize = 4096;

/// The controller programs 32-bit physical addresses into its descriptor,
/// init-block and CSR1/CSR2 registers: nothing above 4 GiB is reachable.
const DMA_ADDR_LIMIT: u64 = u32::MAX as u64;

/// Bounded number of frames to try when looking for 32-bit addressable DMA
/// memory.
const DMA_ALLOC_RETRIES: usize = 8;

/// Bounded spin budgets for hardware handshakes.
const INIT_MAX_POLLS: u32 = 100_000;
const TX_OWN_MAX_POLLS: u32 = 100_000;

const CSR0_INIT: u32 = 0;
const CSR0_STRT: u32 = 1;
const CSR0_TDMD: u32 = 3;
const CSR0_IDON: u32 = 8;
const CSR0_ERR: u32 = 31;

const DE_ENP: usize = 0;
const DE_STP: usize = 1;
const DE_OWN: usize = 7;

/// Performs the log2 operation.
fn log2(x: u8) -> u8 {
    8 - 1 - x.leading_zeros() as u8
}

/// Returns whether a DMA region starting at `phys` and spanning `size` bytes
/// can be represented in the controller's 32-bit address registers.
fn dma_addr_fits(phys: u64, size: usize) -> bool {
    match phys.checked_add(size as u64) {
        Some(end) => end <= DMA_ADDR_LIMIT,
        None => false,
    }
}

/// Truncates an already validated DMA address to the controller's 32-bit
/// register width.
fn dma_u32(phys: u64) -> u32 {
    debug_assert!(dma_addr_fits(phys, 1));
    phys as u32
}

/// Allocates one zeroed 4 KiB frame whose physical address is reachable by
/// the controller, retrying a bounded number of times on unusable frames.
fn allocate_dma_frame() -> Option<PhysFrame> {
    for _ in 0..DMA_ALLOC_RETRIES {
        let frame = allocate_zeroed_frame()?;
        if dma_addr_fits(frame.start_address.as_u64(), FRAME_SIZE) {
            return Some(frame);
        }
        // The controller cannot address this frame: give it back and retry
        // instead of programming a truncated address.
        log::warn!(
            "PCnet: discarding DMA frame at {:#x} (above 32-bit limit)",
            frame.start_address.as_u64()
        );
        crate::sync::with_irqs_disabled(|token| crate::memory::free_frame(token, frame));
    }
    log::error!(
        "PCnet: no 32-bit addressable DMA frame after {} attempts",
        DMA_ALLOC_RETRIES
    );
    None
}

pub struct PcnetDevice {
    ports: Mutex<Ports>,
    rx_buffers: [*mut u8; RX_BUFFERS_COUNT],
    rx_phys: [u64; RX_BUFFERS_COUNT],
    tx_buffers: [*mut u8; TX_BUFFERS_COUNT],
    tx_phys: [u64; TX_BUFFERS_COUNT],
    rx_des: *mut u8,
    rx_des_phys: u64,
    tx_des: *mut u8,
    tx_des_phys: u64,
    /// Serialises RX descriptor processing so two receivers cannot claim the
    /// same descriptor.
    rx_id: Mutex<usize>,
    /// Serialises TX descriptor processing so two senders cannot reuse the
    /// same descriptor.
    tx_id: Mutex<usize>,
    mac: [u8; 6],
    name: String,
}

// SAFETY: all mutable hardware state is either behind `ports`/`rx_id`/`tx_id`
// locks or inside DMA memory that is only touched while holding them.
unsafe impl Send for PcnetDevice {}
// SAFETY: the DMA descriptor rings and buffer arrays are protected by the
// `rx_id`/`tx_id` mutexes, register access by `ports`; `mac`/`name` are
// immutable after construction.
unsafe impl Sync for PcnetDevice {}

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
    #[allow(dead_code)]
    fn write8(&mut self, offset: u16, value: u8) {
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
    #[allow(dead_code)]
    fn write32(&mut self, offset: u16, value: u32) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset).write(value)
        }
    }

    /// Writes rap.
    fn write_rap(&mut self, val: u32) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + 0x14).write(val)
        }
    }

    /// Reads rdp.
    fn read_rdp(&self) -> u32 {
        unsafe { crate::x86_crate_shim::instructions::port::Port::new(self.io_base + 0x10).read() }
    }

    /// Writes rdp.
    fn write_rdp(&mut self, val: u32) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + 0x10).write(val)
        }
    }

    /// Reads bdp.
    fn read_bdp(&self) -> u32 {
        unsafe { crate::x86_crate_shim::instructions::port::Port::new(self.io_base + 0x1C).read() }
    }

    /// Writes bdp.
    fn write_bdp(&mut self, val: u32) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + 0x1C).write(val)
        }
    }

    /// Reads csr.
    fn read_csr(&mut self, csr: u32) -> u32 {
        self.write_rap(csr);
        self.read_rdp()
    }

    /// Writes csr.
    fn write_csr(&mut self, csr: u32, val: u32) {
        self.write_rap(csr);
        self.write_rdp(val);
    }

    /// Reads bcr.
    fn read_bcr(&mut self, bcr: u32) -> u32 {
        self.write_rap(bcr);
        self.read_bdp()
    }

    /// Writes bcr.
    fn write_bcr(&mut self, bcr: u32, val: u32) {
        self.write_rap(bcr);
        self.write_bdp(val);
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

impl PcnetDevice {
    /// Creates a new instance.
    pub unsafe fn new(pci_dev: pci::PciDevice) -> Result<Self, &'static str> {
        let io_base = match pci_dev.read_bar(0) {
            Some(Bar::Io { port }) => port as u16,
            _ => return Err("Invalid BAR"),
        };

        let mut ports = Ports::new(io_base);
        let mac = ports.mac();
        let name = format!("pcnet_{:02x}{:02x}{:02x}", mac[3], mac[4], mac[5]);

        let mut rx_buffers = [core::ptr::null_mut(); RX_BUFFERS_COUNT];
        let mut rx_phys = [0u64; RX_BUFFERS_COUNT];
        for i in 0..RX_BUFFERS_COUNT {
            let frame = allocate_dma_frame().ok_or("Failed to allocate RX buffer")?;
            rx_phys[i] = frame.start_address.as_u64();
            rx_buffers[i] = phys_to_virt(rx_phys[i]) as *mut u8;
        }

        let mut tx_buffers = [core::ptr::null_mut(); TX_BUFFERS_COUNT];
        let mut tx_phys = [0u64; TX_BUFFERS_COUNT];
        for i in 0..TX_BUFFERS_COUNT {
            let frame = allocate_dma_frame().ok_or("Failed to allocate TX buffer")?;
            tx_phys[i] = frame.start_address.as_u64();
            tx_buffers[i] = phys_to_virt(tx_phys[i]) as *mut u8;
        }

        let rx_des_frame = allocate_dma_frame().ok_or("Failed to allocate RX descriptors")?;
        let rx_des_phys = rx_des_frame.start_address.as_u64();
        let rx_des = phys_to_virt(rx_des_phys) as *mut u8;
        unsafe {
            core::ptr::write_bytes(rx_des, 0, RX_BUFFERS_COUNT * DESC_LEN);
        }

        let tx_des_frame = allocate_dma_frame().ok_or("Failed to allocate TX descriptors")?;
        let tx_des_phys = tx_des_frame.start_address.as_u64();
        let tx_des = phys_to_virt(tx_des_phys) as *mut u8;
        unsafe {
            core::ptr::write_bytes(tx_des, 0, TX_BUFFERS_COUNT * DESC_LEN);
        }

        let mut device = Self {
            ports: Mutex::new(ports),
            rx_buffers,
            rx_phys,
            tx_buffers,
            tx_phys,
            rx_des,
            rx_des_phys,
            tx_des,
            tx_des_phys,
            rx_id: Mutex::new(0),
            tx_id: Mutex::new(0),
            mac,
            name,
        };

        if let Err(e) = device.init() {
            log::error!("PCnet: initialization failed: {}", e);
            return Err(e);
        }
        Ok(device)
    }

    /// Verifies that every address handed to the controller fits its 32-bit
    /// DMA registers.
    fn validate_dma_layout(&self) -> Result<(), &'static str> {
        for (i, phys) in self.rx_phys.iter().enumerate() {
            if !dma_addr_fits(*phys, FRAME_SIZE) {
                log::error!(
                    "PCnet: RX buffer {} at {:#x} is not 32-bit DMA addressable",
                    i,
                    phys
                );
                return Err("RX buffer above 32-bit DMA limit");
            }
        }
        for (i, phys) in self.tx_phys.iter().enumerate() {
            if !dma_addr_fits(*phys, FRAME_SIZE) {
                log::error!(
                    "PCnet: TX buffer {} at {:#x} is not 32-bit DMA addressable",
                    i,
                    phys
                );
                return Err("TX buffer above 32-bit DMA limit");
            }
        }
        if !dma_addr_fits(self.rx_des_phys, RX_BUFFERS_COUNT * DESC_LEN) {
            log::error!(
                "PCnet: RX descriptor ring at {:#x} is not 32-bit DMA addressable",
                self.rx_des_phys
            );
            return Err("RX descriptor ring above 32-bit DMA limit");
        }
        if !dma_addr_fits(self.tx_des_phys, TX_BUFFERS_COUNT * DESC_LEN) {
            log::error!(
                "PCnet: TX descriptor ring at {:#x} is not 32-bit DMA addressable",
                self.tx_des_phys
            );
            return Err("TX descriptor ring above 32-bit DMA limit");
        }
        Ok(())
    }

    /// Performs the init operation.
    fn init(&mut self) -> Result<(), &'static str> {
        self.validate_dma_layout()?;

        let init_struct_frame = allocate_dma_frame().ok_or("Failed to allocate init block")?;
        let init_phys = init_struct_frame.start_address.as_u64();
        if !dma_addr_fits(init_phys, INIT_BLOCK_LEN) {
            log::error!(
                "PCnet: init block at {:#x} is not 32-bit DMA addressable",
                init_phys
            );
            return Err("Init block above 32-bit DMA limit");
        }
        let init_virt = phys_to_virt(init_phys) as *mut u8;

        let mut init_block = [0u8; INIT_BLOCK_LEN];
        init_block[2] = log2(RX_BUFFERS_COUNT as u8) << 4;
        init_block[3] = log2(TX_BUFFERS_COUNT as u8) << 4;
        init_block[4..10].copy_from_slice(&self.mac);
        init_block[20..24].copy_from_slice(&dma_u32(self.rx_des_phys).to_le_bytes());
        init_block[24..28].copy_from_slice(&dma_u32(self.tx_des_phys).to_le_bytes());
        unsafe {
            core::ptr::copy_nonoverlapping(init_block.as_ptr(), init_virt, INIT_BLOCK_LEN);
        }

        let mut ports = self.ports.lock();

        ports.read8(0x18);
        let _ = ports.read32(0x18);

        let mut csr_58 = ports.read_csr(58);
        csr_58 &= 0xFF00;
        csr_58 |= 2;
        ports.write_csr(58, csr_58);

        let mut bcr_2 = ports.read_bcr(2);
        bcr_2 |= 2;
        ports.write_bcr(2, bcr_2);

        for i in 0..RX_BUFFERS_COUNT {
            self.init_rx_descriptor(i);
        }
        for i in 0..TX_BUFFERS_COUNT {
            self.init_tx_descriptor(i);
        }

        // Make the init block and descriptors visible before the chip is
        // told to fetch them.
        fence(Ordering::Release);

        let init_addr = dma_u32(init_phys);
        ports.write_csr(1, init_addr & 0xFFFF);
        ports.write_csr(2, init_addr >> 16);

        let mut csr_0 = ports.read_csr(0);
        csr_0 |= 1 << CSR0_INIT;
        ports.write_csr(0, csr_0);

        // Wait (bounded) for the controller to finish reading the init block.
        let mut init_done = false;
        for _ in 0..INIT_MAX_POLLS {
            let csr_0 = ports.read_csr(0);
            if (csr_0 & (1 << CSR0_ERR)) != 0 {
                log::error!("PCnet: controller reported an init error (CSR0={:#x})", csr_0);
                return Err("PCnet init error");
            }
            if (csr_0 & (1 << CSR0_IDON)) != 0 {
                init_done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !init_done {
            log::error!("PCnet: init timeout waiting for IDON");
            return Err("PCnet init timeout");
        }

        let mut csr_0 = ports.read_csr(0);
        csr_0 |= 1 << CSR0_STRT;
        ports.write_csr(0, csr_0);

        log::info!(
            "PCnet: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.mac[0],
            self.mac[1],
            self.mac[2],
            self.mac[3],
            self.mac[4],
            self.mac[5]
        );
        Ok(())
    }

    /// Initializes rx descriptor.
    fn init_rx_descriptor(&self, i: usize) {
        unsafe {
            let desc = self.rx_des.add(i * DESC_LEN);
            desc.write_bytes(0, DESC_LEN);

            let buf_addr = dma_u32(self.rx_phys[i]);
            desc.add(0).write_volatile((buf_addr & 0xFF) as u8);
            desc.add(1).write_volatile(((buf_addr >> 8) & 0xFF) as u8);
            desc.add(2).write_volatile(((buf_addr >> 16) & 0xFF) as u8);
            desc.add(3).write_volatile(((buf_addr >> 24) & 0xFF) as u8);
            let bcnt = (!(MTU as u16)).wrapping_add(1) & 0x0FFF;
            desc.add(4).write_volatile((bcnt & 0xFF) as u8);
            desc.add(5).write_volatile(((bcnt >> 8) as u8) | 0xF0);
            // Owned by the controller.
            desc.add(7).write_volatile(0x80);
        }
    }

    /// Initializes tx descriptor.
    fn init_tx_descriptor(&self, i: usize) {
        unsafe {
            let desc = self.tx_des.add(i * DESC_LEN);
            desc.write_bytes(0, DESC_LEN);

            let buf_addr = dma_u32(self.tx_phys[i]);
            desc.add(0).write_volatile((buf_addr & 0xFF) as u8);
            desc.add(1).write_volatile(((buf_addr >> 8) & 0xFF) as u8);
            desc.add(2).write_volatile(((buf_addr >> 16) & 0xFF) as u8);
            desc.add(3).write_volatile(((buf_addr >> 24) & 0xFF) as u8);
        }
    }

    /// Performs the receive inner operation.
    fn receive_inner(&self) -> Option<Vec<u8>> {
        let mut rx_id = self.rx_id.lock();
        let id = *rx_id;

        unsafe {
            let status_ptr = self.rx_des.add(id * DESC_LEN + 7);
            let status = status_ptr.read_volatile();

            if (status & (1 << DE_OWN)) != 0 {
                return None;
            }
            // The controller cleared OWN after writing the length and the
            // payload: order those reads after observing it.
            fence(Ordering::Acquire);

            let stp = (status & (1 << DE_STP)) != 0;
            let enp = (status & (1 << DE_ENP)) != 0;

            if stp && enp {
                let len_offset = id * DESC_LEN + 8;
                let len_lo = self.rx_des.add(len_offset).read_volatile() as usize;
                let len_hi =
                    self.rx_des.add(len_offset + 1).read_volatile() as usize & 0xF;
                let len = ((len_hi << 8) | len_lo) & 0xFFF;

                if len <= MTU {
                    let mut buf = Vec::with_capacity(len);
                    core::ptr::copy_nonoverlapping(self.rx_buffers[id], buf.as_mut_ptr(), len);
                    buf.set_len(len);

                    // Hand the descriptor back to the controller only after
                    // the payload has been copied out.
                    fence(Ordering::Release);
                    status_ptr.write_volatile(0x80);

                    *rx_id = (id + 1) % RX_BUFFERS_COUNT;
                    return Some(buf);
                }
                log::warn!("PCnet: dropping oversized RX frame ({} bytes)", len);
            }

            // Incomplete or oversized frame: drop it and give the
            // descriptor back to the controller.
            fence(Ordering::Release);
            status_ptr.write_volatile(0x80);
            *rx_id = (id + 1) % RX_BUFFERS_COUNT;
        }

        None
    }

    /// Performs the transmit inner operation.
    fn transmit_inner(&self, data: &[u8]) -> Result<(), NetError> {
        if data.len() > MTU {
            return Err(NetError::BufferTooSmall);
        }

        let mut tx_id = self.tx_id.lock();
        let id = *tx_id;

        unsafe {
            let status_ptr = self.tx_des.add(id * DESC_LEN + 7);
            if (status_ptr.read_volatile() & (1 << DE_OWN)) != 0 {
                let mut ready = false;
                for _ in 0..TX_OWN_MAX_POLLS {
                    if (status_ptr.read_volatile() & (1 << DE_OWN)) == 0 {
                        ready = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if !ready {
                    log::warn!("PCnet: TX descriptor {} still owned by device", id);
                    return Err(NetError::NotReady);
                }
            }
            // Observe the descriptor contents written by the controller.
            fence(Ordering::Acquire);

            core::ptr::copy_nonoverlapping(data.as_ptr(), self.tx_buffers[id], data.len());

            let desc = self.tx_des.add(id * DESC_LEN);
            let bcnt = (!(data.len() as u16)).wrapping_add(1) & 0x0FFF;
            desc.add(4).write_volatile((bcnt & 0xFF) as u8);
            desc.add(5).write_volatile(((bcnt >> 8) as u8) | 0xF0);
            desc.add(6).write_volatile(0);
            // Publish the buffer and length before handing ownership over.
            fence(Ordering::Release);
            desc.add(7).write_volatile(0x83);

            *tx_id = (id + 1) % TX_BUFFERS_COUNT;
        }
        drop(tx_id);

        let mut ports = self.ports.lock();
        let mut csr_0 = ports.read_csr(0);
        csr_0 |= 1 << CSR0_TDMD;
        ports.write_csr(0, csr_0);

        Ok(())
    }
}

impl NetworkDevice for PcnetDevice {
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
        let mut ports = self.ports.lock();
        let csr_4 = ports.read_csr(4);
        (csr_4 & 0x20) != 0
    }

    /// Performs the receive operation.
    fn receive(&self, buf: &mut [u8]) -> Result<usize, NetError> {
        if let Some(packet) = self.receive_inner() {
            let len = core::cmp::min(packet.len(), buf.len());
            buf[..len].copy_from_slice(&packet[..len]);
            Ok(len)
        } else {
            Err(NetError::NoPacket)
        }
    }

    /// Performs the transmit operation.
    fn transmit(&self, data: &[u8]) -> Result<(), NetError> {
        self.transmit_inner(data)
    }
}

static PCNET_DEVICES: Mutex<Vec<Arc<PcnetDevice>>> = Mutex::new(Vec::new());

/// Performs the init operation.
pub fn init() {
    log::info!("[PCnet] Scanning for PCnet devices...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: Some(0x1022),
        device_id: None,
        class_code: Some(pci::class::NETWORK),
        subclass: Some(pci::net_subclass::ETHERNET),
        prog_if: None,
    });

    for pci_dev in candidates.into_iter() {
        if pci_dev.device_id != 0x2000 && pci_dev.device_id != 0x2001 {
            continue;
        }

        log::info!(
            "PCnet: Found device at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        pci_dev.enable_bus_master();

        match unsafe { PcnetDevice::new(pci_dev) } {
            Ok(device) => {
                let arc = Arc::new(device);
                PCNET_DEVICES.lock().push(arc.clone());
                let _iface = crate::hardware::nic::register_device(arc);
            }
            Err(e) => {
                log::warn!("PCnet: Failed to initialize device: {}", e);
            }
        }
    }

    log::info!("[PCnet] Found {} device(s)", PCNET_DEVICES.lock().len());
}

#[cfg(test)]
mod tests {
    use super::dma_addr_fits;

    #[test]
    fn dma_address_must_fit_32_bits() {
        assert!(dma_addr_fits(0x1000, 4096));
        assert!(dma_addr_fits(0xFFFF_E000, 4096));
        assert!(dma_addr_fits(0xFFFF_FFFE, 1));
        assert!(!dma_addr_fits(0xFFFF_F000, 4096));
        assert!(!dma_addr_fits(0xFFFF_FFFF, 1));
        assert!(!dma_addr_fits(0x1_0000_0000, 16));
        assert!(!dma_addr_fits(u64::MAX, 1));
    }
}
