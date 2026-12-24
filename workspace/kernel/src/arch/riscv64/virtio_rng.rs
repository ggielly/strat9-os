//! Minimal VirtIO entropy driver over the MMIO transport.
//!
//! Requests up to one page of entropy per descriptor chain and copies the
//! device-written bytes back to the caller. This is the natural entropy
//! source on RISC-V (there is no `rdrand`-style instruction in the base
//! ISA), complementing the kernel entropy subsystem.
//!
//! Reference: VirtIO 1.2, section 5.4 (Entropy Device).

use crate::dma::DmaBuffer;

use super::virtio_mmio::{
    self, driver_ok, enable_irq, initialize, notify, setup_queue, wait_used, MmioDeviceInfo,
    SplitVirtqueue, VIRTQ_MAX_SIZE,
};

/// VirtIO device ID of an entropy device.
pub const VIRTIO_RNG_DEVICE_ID: u32 = 4;
const VIRTIO_RNG_CONFIG_MAX_BYTES: u64 = 0x100;
const QUEUE_INDEX: u16 = 0;
const ENTROPY_BUFFER_SIZE: usize = 4096;

/// A VirtIO entropy device on the MMIO transport.
pub struct VirtioRng {
    base: u64,
    queue: SplitVirtqueue,
    /// DMA buffer the device fills with entropy.
    buffer: DmaBuffer,
    /// Device-advertised maximum request size (0 = no limit).
    max_bytes: u32,
    irq: Option<u32>,
    /// Set when a request timed out: the device was reset and the
    /// in-flight DMA buffer must not be reused.
    broken: bool,
}

impl VirtioRng {
    /// Initialize queue 0 of a virtio-rng MMIO device.
    pub fn new(info: &MmioDeviceInfo) -> Result<Self, &'static str> {
        if info.version < 1 || info.version > 2 {
            return Err("virtio-rng: unsupported MMIO transport version");
        }
        if info.device_id != VIRTIO_RNG_DEVICE_ID {
            return Err("virtio-rng: not an entropy device");
        }
        initialize(info)?;
        if info.queue_num_max == 0 {
            return Err("virtio-rng: queue unavailable");
        }
        let queue = SplitVirtqueue::new(info.queue_num_max.min(VIRTQ_MAX_SIZE as u32) as u16)?;
        setup_queue(info.base, QUEUE_INDEX, &queue, info.version)?;
        let buffer = DmaBuffer::alloc(ENTROPY_BUFFER_SIZE)
            .map_err(|_| "virtio-rng: entropy buffer allocation failed")?;
        let max_bytes = super::virtio_mmio::read_config_u32(info.base, VIRTIO_RNG_CONFIG_MAX_BYTES);
        driver_ok(info.base);
        let _ = enable_irq(info.base, info.irq);
        Ok(Self {
            base: info.base,
            queue,
            buffer,
            max_bytes,
            irq: info.irq,
            broken: false,
        })
    }

    /// PLIC source routed for this device, if any.
    pub fn irq(&self) -> Option<u32> {
        self.irq
    }

    /// Fill `out` with entropy from the device.
    ///
    /// The device may return fewer bytes than requested per request; the
    /// driver loops until the buffer is filled.
    pub fn fill_bytes(&mut self, out: &mut [u8]) -> Result<(), &'static str> {
        if self.broken {
            return Err("virtio-rng: device unusable after a failed request");
        }
        let limit = if self.max_bytes == 0 {
            ENTROPY_BUFFER_SIZE
        } else {
            (self.max_bytes as usize).min(ENTROPY_BUFFER_SIZE)
        };
        let mut offset = 0usize;
        while offset < out.len() {
            let chunk = (out.len() - offset).min(limit);
            if chunk == 0 {
                return Err("virtio-rng: device reports a zero request limit");
            }
            let buffers = [(self.buffer.dma_addr().as_u64(), chunk as u32, true)];
            self.queue.submit(&buffers)?;
            notify(self.base, QUEUE_INDEX);
            let written = match wait_used(&mut self.queue, self.base) {
                Ok((_, written)) => written,
                Err(error) => {
                    // The device may still DMA into the entropy buffer:
                    // reset it and refuse further requests.
                    self.broken = true;
                    virtio_mmio::reset_device(self.base);
                    return Err(error);
                }
            };
            let written = written as usize;
            if written > chunk {
                // The device overran its descriptor: reset it and refuse
                // further requests so a corrupted queue is never reused.
                self.broken = true;
                virtio_mmio::reset_device(self.base);
                return Err("virtio-rng: response exceeds submitted buffer");
            }
            if written == 0 {
                return Err("virtio-rng: empty response");
            }
            // SAFETY: the device wrote `written` bytes into the DMA buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    self.buffer.virt_addr() as *const u8,
                    out.as_mut_ptr().add(offset),
                    written,
                );
            }
            offset += written;
        }
        Ok(())
    }
}

impl Drop for VirtioRng {
    fn drop(&mut self) {
        virtio_mmio::reset_device(self.base);
        if let Some(irq) = self.irq {
            super::plic::disable(irq);
            super::plic::unregister_handler(irq);
        }
    }
}
