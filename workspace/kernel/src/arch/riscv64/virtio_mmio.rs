//! VirtIO over MMIO transport for QEMU `virt`.
//!
//! Both transport generations are supported:
//!
//! - **version 1 (legacy)**: contiguous vring configured through
//!   `QueueAlign`/`QueuePFN`, no `FEATURES_OK` state. QEMU's virtio-mmio
//!   defaults to this generation unless `force-legacy` is disabled.
//! - **version 2 (modern)**: separate descriptor/available/used
//!   addresses through `QueueDesc`/`QueueDriver`/`QueueDevice`, plus
//!   `QueueReady` and the `FEATURES_OK` handshake.
//!
//! The transport version is read from the `Version` register at offset
//! 0x004 at discovery time and stored in [`MmioDeviceInfo::version`].
//!
//! Reference: VirtIO 1.2, section 4.2 (MMIO transport), 2.6 (split
//! virtqueue) and 2.7 (used ring); VirtIO 0.9.5 for the legacy layout.
//!
//! Register window (4 KiB per device, little endian):
//!
//! | Offset | Register               |
//! |--------|------------------------|
//! | 0x000  | MagicValue ("virt")    |
//! | 0x004  | Version                |
//! | 0x008  | DeviceID               |
//! | 0x00c  | VendorID               |
//! | 0x010  | DeviceFeatures         |
//! | 0x014  | DeviceFeaturesSel      |
//! | 0x020  | DriverFeatures         |
//! | 0x024  | DriverFeaturesSel      |
//! | 0x030  | QueueSel               |
//! | 0x034  | QueueNumMax            |
//! | 0x038  | QueueNum               |
//! | 0x03c  | QueueAlign (legacy)    |
//! | 0x040  | QueuePFN (legacy)      |
//! | 0x044  | QueueReady (modern)    |
//! | 0x050  | QueueNotify            |
//! | 0x060  | InterruptStatus        |
//! | 0x064  | InterruptACK           |
//! | 0x070  | Status                 |
//! | 0x080  | QueueDescLow/High      |
//! | 0x090  | QueueDriverLow/High    |
//! | 0x0a0  | QueueDeviceLow/High    |
//! | 0x0fc  | ConfigGeneration       |
//! | 0x100+ | Device-specific config |
//!
//! This module provides the transport and a split virtqueue backed by a
//! DMA allocation. Device drivers (virtio-blk, virtio-rng) live in
//! sibling modules.

use core::{
    mem::size_of,
    ptr::{read_volatile, write_volatile},
    sync::atomic::{fence, Ordering},
};

use crate::dma::DmaBuffer;

use super::{boot::RiscvVirtioMmioDevice, plic};

// ---------------------------------------------------------------------------
// MMIO register offsets
// ---------------------------------------------------------------------------

const VIRTIO_MMIO_MAGIC_VALUE: u64 = 0x000;
const VIRTIO_MMIO_VERSION: u64 = 0x004;
const VIRTIO_MMIO_DEVICE_ID: u64 = 0x008;
const VIRTIO_MMIO_VENDOR_ID: u64 = 0x00c;
const VIRTIO_MMIO_DEVICE_FEATURES: u64 = 0x010;
const VIRTIO_MMIO_DEVICE_FEATURES_SEL: u64 = 0x014;
const VIRTIO_MMIO_DRIVER_FEATURES: u64 = 0x020;
const VIRTIO_MMIO_DRIVER_FEATURES_SEL: u64 = 0x024;
/// Legacy-only: page size used to interpret `QueuePFN`.
const VIRTIO_MMIO_GUEST_PAGE_SIZE: u64 = 0x028;
const VIRTIO_MMIO_QUEUE_SEL: u64 = 0x030;
const VIRTIO_MMIO_QUEUE_NUM_MAX: u64 = 0x034;
const VIRTIO_MMIO_QUEUE_NUM: u64 = 0x038;
const VIRTIO_MMIO_QUEUE_ALIGN: u64 = 0x03c;
const VIRTIO_MMIO_QUEUE_PFN: u64 = 0x040;
const VIRTIO_MMIO_QUEUE_READY: u64 = 0x044;
const VIRTIO_MMIO_QUEUE_NOTIFY: u64 = 0x050;
const VIRTIO_MMIO_INTERRUPT_STATUS: u64 = 0x060;
const VIRTIO_MMIO_INTERRUPT_ACK: u64 = 0x064;
const VIRTIO_MMIO_STATUS: u64 = 0x070;
const VIRTIO_MMIO_QUEUE_DESC_LOW: u64 = 0x080;
const VIRTIO_MMIO_QUEUE_DRIVER_LOW: u64 = 0x090;
const VIRTIO_MMIO_QUEUE_DEVICE_LOW: u64 = 0x0a0;

/// "virt" in ASCII, little endian.
pub const VIRTIO_MMIO_MAGIC: u32 = 0x7472_6976;

// ---------------------------------------------------------------------------
// Status bits and features
// ---------------------------------------------------------------------------

pub const VIRTIO_STATUS_ACKNOWLEDGE: u32 = 1;
pub const VIRTIO_STATUS_DRIVER: u32 = 2;
pub const VIRTIO_STATUS_DRIVER_OK: u32 = 4;
pub const VIRTIO_STATUS_FEATURES_OK: u32 = 8;

/// Transport feature: the device understands the modern (v1) layout.
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// Interrupt status bit: the used ring was updated.
pub const VIRTIO_MMIO_INT_VRING: u32 = 1;
/// Interrupt status bit: device configuration changed.
pub const VIRTIO_MMIO_INT_CONFIG: u32 = 2;

// ---------------------------------------------------------------------------
// Device discovery
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MmioDeviceInfo {
    pub base: u64,
    pub version: u32,
    pub device_id: u32,
    pub vendor_id: u32,
    /// Low 32 bits of the device feature word (page 0).
    pub device_features: u32,
    pub queue_num_max: u32,
    /// PLIC source number from the device-tree `interrupts` property.
    pub irq: Option<u32>,
}

impl MmioDeviceInfo {
    pub const EMPTY: Self = Self {
        base: 0,
        version: 0,
        device_id: 0,
        vendor_id: 0,
        device_features: 0,
        queue_num_max: 0,
        irq: None,
    };
}

/// Probe each DTB virtio-mmio node and record the live transports.
pub fn discover(devices: &[RiscvVirtioMmioDevice], out: &mut [MmioDeviceInfo]) -> usize {
    let mut count = 0usize;
    for device in devices {
        if count >= out.len()
            || device.size < 0x108
            || device.base == 0
            || device.base % 4 != 0
        {
            continue;
        }
        if read32(device.base, VIRTIO_MMIO_MAGIC_VALUE) != VIRTIO_MMIO_MAGIC {
            continue;
        }
        let version = read32(device.base, VIRTIO_MMIO_VERSION);
        if !(1..=2).contains(&version) {
            continue;
        }
        let device_id = read32(device.base, VIRTIO_MMIO_DEVICE_ID);
        if device_id == 0 {
            continue;
        }
        // Queue 0 is the default queue; read its size for diagnostics.
        write32(device.base, VIRTIO_MMIO_QUEUE_SEL, 0);
        if version >= 2 {
            write32(device.base, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0);
        }
        out[count] = MmioDeviceInfo {
            base: device.base,
            version,
            device_id,
            vendor_id: read32(device.base, VIRTIO_MMIO_VENDOR_ID),
            device_features: read32(device.base, VIRTIO_MMIO_DEVICE_FEATURES),
            queue_num_max: read32(device.base, VIRTIO_MMIO_QUEUE_NUM_MAX),
            irq: device.interrupt,
        };
        count += 1;
    }
    count
}

/// Reset the device and negotiate the driver feature set.
///
/// Only `VIRTIO_F_VERSION_1` is requested (and only on the modern
/// transport); every optional feature is declined so the drivers can
/// rely on the baseline split-virtqueue behaviour.
pub fn initialize(info: &MmioDeviceInfo) -> Result<(), &'static str> {
    if info.base == 0 || info.base % 4 != 0 {
        return Err("virtio: invalid MMIO base");
    }
    if !(1..=2).contains(&info.version) {
        return Err("virtio: unsupported MMIO transport version");
    }
    if !reset_device(info.base) {
        return Err("virtio: reset timeout");
    }
    add_status(info.base, VIRTIO_STATUS_ACKNOWLEDGE);
    add_status(info.base, VIRTIO_STATUS_DRIVER);

    let device_features = read_device_features(info.base, info.version);
    if info.version >= 2 && device_features & VIRTIO_F_VERSION_1 == 0 {
        return Err("virtio: device does not offer VIRTIO_F_VERSION_1");
    }
    let mut driver_features = 0u64;
    if info.version >= 2 {
        driver_features |= VIRTIO_F_VERSION_1;
    }
    // Never negotiate a feature the device did not offer.
    driver_features &= device_features;
    write_driver_features(info.base, driver_features, info.version);

    if info.version >= 2 {
        // FEATURES_OK only exists on the modern transport; legacy devices
        // go straight from feature negotiation to queue setup.
        add_status(info.base, VIRTIO_STATUS_FEATURES_OK);
        if read32(info.base, VIRTIO_MMIO_STATUS) & VIRTIO_STATUS_FEATURES_OK == 0 {
            return Err("virtio features rejected");
        }
    }
    Ok(())
}

/// Reset a device: writing 0 to Status must bring it back to the
/// initial state (VirtIO 1.2, 4.2.3.1).
pub(crate) fn reset_device(base: u64) -> bool {
    write32(base, VIRTIO_MMIO_STATUS, 0);
    for _ in 0..10_000 {
        if read32(base, VIRTIO_MMIO_STATUS) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

pub(crate) fn driver_ok(base: u64) {
    add_status(base, VIRTIO_STATUS_DRIVER_OK);
}

fn add_status(base: u64, status: u32) {
    let current = read32(base, VIRTIO_MMIO_STATUS);
    write32(base, VIRTIO_MMIO_STATUS, current | status);
}

fn read_device_features(base: u64, version: u32) -> u64 {
    if version < 2 {
        // Legacy: a single 32-bit feature word, no selector register.
        return read32(base, VIRTIO_MMIO_DEVICE_FEATURES) as u64;
    }
    write32(base, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0);
    let low = read32(base, VIRTIO_MMIO_DEVICE_FEATURES) as u64;
    write32(base, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 1);
    let high = read32(base, VIRTIO_MMIO_DEVICE_FEATURES) as u64;
    write32(base, VIRTIO_MMIO_DEVICE_FEATURES_SEL, 0);
    (high << 32) | low
}

fn write_driver_features(base: u64, features: u64, version: u32) {
    if version < 2 {
        // Legacy: GuestFeatures is a single 32-bit register at 0x020.
        write32(base, VIRTIO_MMIO_DRIVER_FEATURES, features as u32);
        return;
    }
    write32(base, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 0);
    write32(base, VIRTIO_MMIO_DRIVER_FEATURES, features as u32);
    write32(base, VIRTIO_MMIO_DRIVER_FEATURES_SEL, 1);
    write32(base, VIRTIO_MMIO_DRIVER_FEATURES, (features >> 32) as u32);
}

// ---------------------------------------------------------------------------
// Split virtqueue (VirtIO 1.2, 2.6)
// ---------------------------------------------------------------------------

/// Default number of descriptors requested (power of two). The actual
/// size is clamped to the device's QueueNumMax.
pub(crate) const VIRTQ_MAX_SIZE: u16 = 8;

const VIRTQ_PAGE_SIZE: usize = 4096;
/// Upper bound for the ring allocation: descriptors + available ring in
/// the first page, used ring in the second.
const VIRTQ_MAX_RING_SIZE: usize = 2 * VIRTQ_PAGE_SIZE;
const VIRTQ_DESC_F_NEXT: u16 = 1;
const VIRTQ_DESC_F_WRITE: u16 = 2;

/// Descriptor table entry (VirtIO 1.2, 2.6.4).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

/// Available ring header; `ring` (u16 entries) follows in memory.
#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
}

/// Used ring element (VirtIO 1.2, 2.6.8).
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

/// Used ring header; `ring` (VirtqUsedElem entries) follows in memory.
#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
}

/// Split virtqueue backed by one contiguous DMA allocation holding the
/// descriptor table, the available ring and the used ring.
///
/// Layout inside the allocation:
/// - descriptors at offset 0 (16-byte aligned),
/// - available ring right after (2-byte aligned),
/// - used ring at the next page boundary (4-byte aligned), which is
///   exactly where the legacy transport expects it.
pub(crate) struct SplitVirtqueue {
    /// Keeps the backing DMA allocation alive and pinned for the device.
    _ring: DmaBuffer,
    desc: *mut VirtqDesc,
    avail_idx: *mut u16,
    avail_ring: *mut u16,
    used_idx: *mut u16,
    used_ring: *mut VirtqUsedElem,
    desc_phys: u64,
    avail_phys: u64,
    used_phys: u64,
    size: u16,
    free_head: u16,
    free_count: u16,
    last_used_idx: u16,
}

// SAFETY: the queue owns its DMA page and all mutable access goes
// through `&mut self`; the device only touches the shared ring memory.
unsafe impl Send for SplitVirtqueue {}

impl SplitVirtqueue {
    /// Allocate and initialize one queue with `queue_size` descriptors.
    ///
    /// `queue_size` must be a power of two that fits, together with both
    /// rings, in one 4 KiB page (`VIRTQ_MAX_SIZE` is a safe maximum).
    pub(crate) fn new(queue_size: u16) -> Result<Self, &'static str> {
        if !queue_size.is_power_of_two() || queue_size < 2 {
            return Err("virtqueue: size must be a power of two >= 2");
        }
        let desc_size = queue_size as usize * size_of::<VirtqDesc>();
        let avail_offset = align_up(desc_size, 2);
        let avail_size = size_of::<VirtqAvail>() + 2 * queue_size as usize;
        // The legacy transport derives the used ring position from the
        // descriptor PFN as ALIGN(avail_end, PAGE_SIZE), so the layout must
        // keep the used ring page-aligned for both transport versions.
        let used_offset = align_up(avail_offset + avail_size, VIRTQ_PAGE_SIZE);
        let used_size = size_of::<VirtqUsed>() + size_of::<VirtqUsedElem>() * queue_size as usize;
        let total_size = used_offset + used_size;
        if total_size > VIRTQ_MAX_RING_SIZE {
            return Err("virtqueue: rings do not fit in the ring allocation");
        }
        let ring_bytes = align_up(total_size, VIRTQ_PAGE_SIZE);

        let ring = DmaBuffer::alloc(ring_bytes).map_err(|_| "virtqueue: ring allocation failed")?;
        let virt = ring.virt_addr();
        let phys = ring.dma_addr().as_u64();
        // The DMA buffer is not zeroed: clear descriptors and ring indices.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, ring_bytes) };

        let desc = virt as *mut VirtqDesc;
        let avail = (virt + avail_offset as u64) as *mut VirtqAvail;
        let used = (virt + used_offset as u64) as *mut VirtqUsed;

        // Descriptor free list threaded through `next`.
        for index in 0..queue_size as usize {
            let next = if index + 1 < queue_size as usize {
                (index + 1) as u16
            } else {
                0
            };
            unsafe { (*desc.add(index)).next = next };
        }

        Ok(Self {
            _ring: ring,
            desc,
            avail_idx: unsafe { (avail as *mut u8).add(2) } as *mut u16,
            avail_ring: unsafe { (avail as *mut u8).add(size_of::<VirtqAvail>()) } as *mut u16,
            used_idx: unsafe { (used as *mut u8).add(2) } as *mut u16,
            used_ring: unsafe { (used as *mut u8).add(size_of::<VirtqUsed>()) }
                as *mut VirtqUsedElem,
            desc_phys: phys,
            avail_phys: phys + avail_offset as u64,
            used_phys: phys + used_offset as u64,
            size: queue_size,
            free_head: 0,
            free_count: queue_size,
            last_used_idx: 0,
        })
    }

    pub(crate) fn size(&self) -> u16 {
        self.size
    }

    pub(crate) fn desc_phys(&self) -> u64 {
        self.desc_phys
    }

    pub(crate) fn avail_phys(&self) -> u64 {
        self.avail_phys
    }

    pub(crate) fn used_phys(&self) -> u64 {
        self.used_phys
    }

    /// Submit a descriptor chain for `(address, length, device_writes)`
    /// buffers and publish it in the available ring.
    ///
    /// Returns the head descriptor index. The caller must notify the
    /// device afterwards.
    pub(crate) fn submit(&mut self, buffers: &[(u64, u32, bool)]) -> Result<u16, &'static str> {
        if buffers.is_empty() || buffers.len() > self.free_count as usize {
            return Err("virtqueue: invalid buffer list");
        }
        let head = self
            .alloc_descriptor()
            .ok_or("virtqueue: no free descriptor")?;
        let mut current = head;
        for (index, &(address, length, device_writes)) in buffers.iter().enumerate() {
            // SAFETY: `current` comes from the free list of this queue.
            let desc = unsafe { &mut *self.desc.add(current as usize) };
            desc.addr = address;
            desc.len = length;
            let mut flags = if device_writes { VIRTQ_DESC_F_WRITE } else { 0 };
            if index + 1 < buffers.len() {
                let next = self
                    .alloc_descriptor()
                    .ok_or("virtqueue: no free descriptor")?;
                flags |= VIRTQ_DESC_F_NEXT;
                desc.next = next;
            } else {
                desc.next = 0;
            }
            desc.flags = flags;
            current = desc.next;
        }

        // SAFETY: the available ring has `size` entries and the index is
        // free-running, so the modulo is always in bounds.
        let avail_index = unsafe { read_volatile(self.avail_idx) };
        unsafe {
            write_volatile(
                self.avail_ring.add((avail_index % self.size) as usize),
                head,
            );
        }
        // Make descriptor and ring writes visible to the device before
        // publishing the new index (VirtIO 1.2, 2.6.13).
        fence(Ordering::SeqCst);
        unsafe { write_volatile(self.avail_idx, avail_index.wrapping_add(1)) };
        Ok(head)
    }

    /// Pop a completed descriptor chain from the used ring, if any.
    ///
    /// Returns `(head descriptor, bytes written by the device)` and
    /// recycles the chain into the free list.
    pub(crate) fn poll_used(&mut self) -> Option<(u16, u32)> {
        // SAFETY: `used_idx` points into the owned DMA page.
        let used_index = unsafe { read_volatile(self.used_idx) };
        if used_index == self.last_used_idx {
            return None;
        }
        // Order the used-ring element read after the device's index update.
        fence(Ordering::SeqCst);
        let element = unsafe {
            read_volatile(
                self.used_ring
                    .add((self.last_used_idx % self.size) as usize),
            )
        };
        // The device controls `element.id`: validate it before indexing the
        // descriptor table (a malformed ID must not corrupt host memory).
        if element.id as usize >= self.size as usize {
            return None;
        }
        self.last_used_idx = self.last_used_idx.wrapping_add(1);
        if !self.free_chain(element.id as u16) {
            return None;
        }
        Some((element.id as u16, element.len))
    }

    fn alloc_descriptor(&mut self) -> Option<u16> {
        if self.free_count == 0 {
            return None;
        }
        let index = self.free_head;
        if index as usize >= self.size as usize {
            return None;
        }
        // SAFETY: `index` is a valid descriptor owned by this queue.
        self.free_head = unsafe { (*self.desc.add(index as usize)).next };
        self.free_count -= 1;
        Some(index)
    }

    fn free_chain(&mut self, head: u16) -> bool {
        let mut current = head as usize;
        let limit = self.size as usize;
        let mut visited = 0usize;
        loop {
            if current >= limit || visited >= limit {
                return false;
            }
            // SAFETY: chain nodes come from this queue's descriptor table.
            let desc = unsafe { &mut *self.desc.add(current) };
            let has_next = desc.flags & VIRTQ_DESC_F_NEXT != 0;
            let next = desc.next as usize;
            desc.next = self.free_head;
            self.free_head = current as u16;
            self.free_count = self.free_count.saturating_add(1).min(self.size);
            visited += 1;
            if !has_next {
                return true;
            }
            current = next;
        }
    }
}

// ---------------------------------------------------------------------------
// Queue setup and completion helpers
// ---------------------------------------------------------------------------

/// Program queue `index` with the addresses of `queue`.
///
/// Modern transports receive the three ring addresses separately;
/// legacy transports receive the page frame number of the descriptor
/// table plus the ring alignment, from which the device derives the
/// available and used rings (VirtIO 0.9.5, 2.4.2).
pub(crate) fn setup_queue(
    base: u64,
    index: u16,
    queue: &SplitVirtqueue,
    version: u32,
) -> Result<(), &'static str> {
    write32(base, VIRTIO_MMIO_QUEUE_SEL, index as u32);
    let max = read32(base, VIRTIO_MMIO_QUEUE_NUM_MAX);
    if max == 0 {
        return Err("virtio: queue not available");
    }
    if queue.size() as u32 > max {
        return Err("virtio: queue too large for device");
    }
    write32(base, VIRTIO_MMIO_QUEUE_NUM, queue.size() as u32);
    if version >= 2 {
        write64(base, VIRTIO_MMIO_QUEUE_DESC_LOW, queue.desc_phys());
        write64(base, VIRTIO_MMIO_QUEUE_DRIVER_LOW, queue.avail_phys());
        write64(base, VIRTIO_MMIO_QUEUE_DEVICE_LOW, queue.used_phys());
        write32(base, VIRTIO_MMIO_QUEUE_READY, 1);
    } else {
        if queue.desc_phys() & 0xFFF != 0 {
            return Err("virtio: legacy queue is not page aligned");
        }
        let pfn = queue.desc_phys() >> 12;
        if pfn > u32::MAX as u64 {
            return Err("virtio: legacy queue address above 4 GiB");
        }
        // Legacy QueuePFN is a page number scaled by GuestPageSize
        // (QEMU: value << guest_page_shift), so the page size must be
        // programmed before the PFN or the device reads the wrong ring.
        write32(base, VIRTIO_MMIO_GUEST_PAGE_SIZE, VIRTQ_PAGE_SIZE as u32);
        write32(base, VIRTIO_MMIO_QUEUE_ALIGN, VIRTQ_PAGE_SIZE as u32);
        write32(base, VIRTIO_MMIO_QUEUE_PFN, pfn as u32);
    }
    Ok(())
}

/// Notify the device that queue `index` has new buffers.
pub(crate) fn notify(base: u64, index: u16) {
    // Order the doorbell after the available-ring publication: the
    // device may read the ring as soon as it sees the notification.
    fence(Ordering::SeqCst);
    write32(base, VIRTIO_MMIO_QUEUE_NOTIFY, index as u32);
}

/// Read the device-specific configuration space.
pub(crate) fn read_config_u32(base: u64, offset: u64) -> u32 {
    read32(base, offset)
}

/// Acknowledge every pending device interrupt.
pub(crate) fn ack_interrupt(base: u64) {
    let status = read32(base, VIRTIO_MMIO_INTERRUPT_STATUS);
    if status != 0 {
        write32(base, VIRTIO_MMIO_INTERRUPT_ACK, status);
    }
}

fn irq_ack_handler(_irq: u32, context: usize) {
    ack_interrupt(context as u64);
}

/// Route a device IRQ through the PLIC.
///
/// The handler is registered before the source is enabled, so the PLIC
/// can never dispatch to an empty slot. Errors are returned so drivers
/// can decide whether to degrade to polling (which always works).
pub(crate) fn enable_irq(base: u64, irq: Option<u32>) -> Result<(), &'static str> {
    let Some(irq) = irq else {
        return Ok(());
    };
    plic::register_handler(irq, irq_ack_handler, base as usize)?;
    if let Err(error) = plic::enable(irq, 1) {
        plic::unregister_handler(irq);
        return Err(error);
    }
    Ok(())
}

/// Maximum number of poll iterations when no timer is available.
const MAX_WAIT_SPINS: u64 = 5_000_000;
/// Acknowledge the device interrupt every N spins while polling (MMIO
/// reads are expensive, especially under emulation).
const ACK_INTERVAL_SPINS: u64 = 256;

/// Poll the used ring until the submitted chain completes.
///
/// Uses the timer frequency (when initialized) for a one-second
/// deadline, and a bounded spin count otherwise.
pub(crate) fn wait_used(queue: &mut SplitVirtqueue, base: u64) -> Result<(u16, u32), &'static str> {
    let frequency = super::timer::frequency();
    let deadline = if frequency != 0 {
        Some(super::rdtsc().saturating_add(frequency))
    } else {
        None
    };
    let mut spins = 0u64;
    loop {
        if let Some(completion) = queue.poll_used() {
            ack_interrupt(base);
            return Ok(completion);
        }
        // Acknowledge in polling mode too: if the IRQ is not routed yet
        // this prevents a pending interrupt from storming later.
        if spins % ACK_INTERVAL_SPINS == 0 {
            ack_interrupt(base);
        }
        if let Some(deadline) = deadline {
            if super::rdtsc() >= deadline {
                return Err("virtio: request timeout");
            }
        }
        spins += 1;
        if spins >= MAX_WAIT_SPINS {
            return Err("virtio: request timeout");
        }
        core::hint::spin_loop();
    }
}

// ---------------------------------------------------------------------------
// MMIO accessors
// ---------------------------------------------------------------------------

fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

fn write32(base: u64, offset: u64, value: u32) {
    unsafe { write_volatile((base + offset) as *mut u32, value) }
}

fn read32(base: u64, offset: u64) -> u32 {
    unsafe { read_volatile((base + offset) as *const u32) }
}

fn write64(base: u64, offset: u64, value: u64) {
    write32(base, offset, value as u32);
    write32(base, offset + 4, (value >> 32) as u32);
}
