//! Minimal VirtIO block driver over the MMIO transport.
//!
//! Only synchronous, single-request I/O is implemented: one descriptor
//! chain (request header, data, status) is submitted at a time and the
//! used ring is polled until completion. When the device tree provides an
//! IRQ, it is routed through the PLIC and acknowledged by the handler so
//! completion interrupts do not storm; completion itself is observed on
//! the used ring, which works with or without interrupts.
//!
//! Reference: VirtIO 1.2, section 5.2 (Block Device).

use core::ptr::{read_volatile, write_volatile};

use crate::dma::DmaBuffer;

use super::virtio_mmio::{
    self, driver_ok, enable_irq, initialize, notify, read_config_u32, setup_queue, wait_used,
    MmioDeviceInfo, SplitVirtqueue, VIRTQ_MAX_SIZE,
};

/// VirtIO block sector size.
pub const SECTOR_SIZE: usize = 512;

/// VirtIO device ID of a block device.
pub const VIRTIO_BLK_DEVICE_ID: u32 = 2;
const VIRTIO_BLK_CONFIG_CAPACITY: u64 = 0x100;
const QUEUE_INDEX: u16 = 0;

/// Request types (VirtIO 1.2, 5.2.6).
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;

/// Request header size: type (u32), reserved (u32), sector (u64).
const REQUEST_HEADER_LEN: u32 = 16;
/// Status byte lives right after the header in the scratch buffer.
const STATUS_OFFSET: u64 = 16;
const STATUS_OK: u8 = 0;
const STATUS_PENDING: u8 = 0xff;

const SCRATCH_SIZE: usize = 4096;

/// VirtIO block request header (VirtIO 1.2, 5.2.6).
#[repr(C)]
struct BlkRequestHeader {
    request_type: u32,
    reserved: u32,
    sector: u64,
}

/// A VirtIO block device on the MMIO transport.
pub struct VirtioBlk {
    base: u64,
    queue: SplitVirtqueue,
    /// Header + status scratch page shared by all requests.
    scratch: DmaBuffer,
    capacity_sectors: u64,
    irq: Option<u32>,
    /// Set when a request timed out: the device was reset and the
    /// in-flight DMA buffers must not be reused.
    broken: bool,
}

impl VirtioBlk {
    /// Initialize queue 0 of a virtio-blk MMIO device.
    pub fn new(info: &MmioDeviceInfo) -> Result<Self, &'static str> {
        if info.version < 1 || info.version > 2 {
            return Err("virtio-blk: unsupported MMIO transport version");
        }
        if info.device_id != VIRTIO_BLK_DEVICE_ID {
            return Err("virtio-blk: not a block device");
        }
        initialize(info)?;
        if info.queue_num_max == 0 {
            return Err("virtio-blk: queue unavailable");
        }
        let queue = SplitVirtqueue::new(info.queue_num_max.min(VIRTQ_MAX_SIZE as u32) as u16)?;
        setup_queue(info.base, QUEUE_INDEX, &queue, info.version)?;
        let scratch = DmaBuffer::alloc(SCRATCH_SIZE)
            .map_err(|_| "virtio-blk: request buffer allocation failed")?;
        let capacity_sectors = read_config_u32(info.base, VIRTIO_BLK_CONFIG_CAPACITY) as u64
            | ((read_config_u32(info.base, VIRTIO_BLK_CONFIG_CAPACITY + 4) as u64) << 32);
        driver_ok(info.base);
        // Polling still works if the IRQ cannot be routed; the source is
        // only enabled once the handler is registered.
        let _ = enable_irq(info.base, info.irq);
        Ok(Self {
            base: info.base,
            queue,
            scratch,
            capacity_sectors,
            irq: info.irq,
            broken: false,
        })
    }

    /// Total number of 512-byte sectors reported by the device.
    pub fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    /// PLIC source routed for this device, if any.
    pub fn irq(&self) -> Option<u32> {
        self.irq
    }

    /// Read whole 512-byte sectors starting at `lba`.
    ///
    /// `buf` must be a non-zero multiple of [`SECTOR_SIZE`] bytes and
    /// physically contiguous (kernel direct-mapped memory is).
    pub fn read_sectors(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let address = crate::memory::virt_to_phys(buf.as_mut_ptr() as u64);
        self.request(VIRTIO_BLK_T_IN, lba, address, buf.len(), true)
    }

    /// Write whole 512-byte sectors starting at `lba`.
    ///
    /// `buf` must be a non-zero multiple of [`SECTOR_SIZE`] bytes and
    /// physically contiguous (kernel direct-mapped memory is).
    pub fn write_sectors(&mut self, lba: u64, buf: &[u8]) -> Result<(), &'static str> {
        let address = crate::memory::virt_to_phys(buf.as_ptr() as u64);
        self.request(VIRTIO_BLK_T_OUT, lba, address, buf.len(), false)
    }

    fn request(
        &mut self,
        request_type: u32,
        lba: u64,
        data_address: u64,
        data_len: usize,
        device_writes: bool,
    ) -> Result<(), &'static str> {
        if data_len == 0 || data_len % SECTOR_SIZE != 0 {
            return Err("virtio-blk: length must be a non-zero multiple of 512");
        }
        if self.broken {
            return Err("virtio-blk: device unusable after a failed request");
        }
        let sectors = (data_len / SECTOR_SIZE) as u64;
        if lba
            .checked_add(sectors)
            .map_or(true, |end| end > self.capacity_sectors)
        {
            return Err("virtio-blk: request beyond device capacity");
        }
        let data_len = u32::try_from(data_len).map_err(|_| "virtio-blk: request too large")?;

        let scratch_virt = self.scratch.virt_addr();
        let header = scratch_virt as *mut BlkRequestHeader;
        let status = (scratch_virt + STATUS_OFFSET) as *mut u8;
        // SAFETY: the scratch page is DMA-owned by this driver and is only
        // reused after the previous request completed.
        unsafe {
            write_volatile(
                core::ptr::addr_of_mut!((*header).request_type),
                request_type,
            );
            write_volatile(core::ptr::addr_of_mut!((*header).reserved), 0);
            write_volatile(core::ptr::addr_of_mut!((*header).sector), lba);
            write_volatile(status, STATUS_PENDING);
        }

        let scratch_phys = self.scratch.dma_addr().as_u64();
        let buffers = [
            (scratch_phys, REQUEST_HEADER_LEN, false),
            (data_address, data_len, device_writes),
            (scratch_phys + STATUS_OFFSET, 1, true),
        ];
        self.queue.submit(&buffers)?;
        notify(self.base, QUEUE_INDEX);
        if let Err(error) = wait_used(&mut self.queue, self.base) {
            // The device may still DMA into the scratch page or the
            // caller buffer: reset it and refuse further requests.
            self.broken = true;
            virtio_mmio::reset_device(self.base);
            return Err(error);
        }

        let status = unsafe { read_volatile(status) };
        match status {
            STATUS_OK => Ok(()),
            1 => Err("virtio-blk: I/O error"),
            2 => Err("virtio-blk: unsupported request"),
            _ => Err("virtio-blk: request failed"),
        }
    }
}

impl Drop for VirtioBlk {
    fn drop(&mut self) {
        // Stop the device before the queue page is freed, and detach its
        // IRQ so the PLIC cannot dispatch into released state.
        virtio_mmio::reset_device(self.base);
        if let Some(irq) = self.irq {
            super::plic::disable(irq);
            super::plic::unregister_handler(irq);
        }
    }
}
