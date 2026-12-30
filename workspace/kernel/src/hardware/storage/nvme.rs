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

// NVMe block device driver
// Reference: NVM Express Base Specification 2.0
//
// Features:
// - Controller initialization and admin queue
// - I/O queue pair with IRQ-driven completion
// - NVMe read (opcode 0x02) and write (opcode 0x01) commands
// - WaitQueue-based synchronous I/O
// - Namespace identification

#![allow(dead_code)]

use crate::{
    arch::boot_timestamp,
    hardware::pci_client::{self as pci, Bar, ProbeCriteria},
    memory::{allocate_zeroed_frame, paging, phys_to_virt},
    sync::{BlockingMutex, waitqueue::WaitQueue, SpinLock},
};
use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
};

const NVME_PAGE_SIZE: usize = 4096;
const IO_QUEUE_SIZE: usize = 64;
const MAX_IO_COMMANDS: usize = IO_QUEUE_SIZE;
/// Upper bound on blocks per I/O command, bounding the contiguous DMA
/// allocation (128 blocks = 64 KiB at 512 B, 512 KiB at 4 KiB).
const MAX_TRANSFER_BLOCKS: usize = 128;
const MAX_PRP_ENTRIES: usize = NVME_PAGE_SIZE / 8; // 512 entries per PRP list page

const ADMIN_CQE_ERROR: u16 = (0x1 << 14) | (0x1 << 10);

// =========================================================================
// TSC-based timeout helpers
// =========================================================================

/// Read the TSC (Time Stamp Counter).
#[inline]
fn rdtsc() -> u64 {
    crate::arch::rdtsc()
}

/// Return the calibrated TSC frequency in KHz, or a fallback (3 GHz).
fn tsc_khz() -> u64 {
    let khz = boot_timestamp::tsc_khz();
    if khz > 0 {
        khz
    } else {
        3_000_000
    }
}

/// Convert TSC ticks to approximate milliseconds using calibrated frequency.
fn tsc_to_ms(ticks: u64) -> u64 {
    ticks / tsc_khz()
}

/// Get a TSC deadline for `ms` milliseconds from now.
fn tsc_deadline_ms(ms: u32) -> u64 {
    rdtsc().wrapping_add((ms as u64) * tsc_khz())
}

/// Check if a TSC deadline has expired.
fn tsc_expired(deadline: u64) -> bool {
    rdtsc() >= deadline
}

/// Read a 64-bit register from the NVMe controller.
unsafe fn regs_read64(base: usize, offset: u64) -> u64 {
    let low = core::ptr::read_volatile((base + offset as usize) as *const u32) as u64;
    let high = core::ptr::read_volatile((base + offset as usize + 4) as *const u32) as u64;
    low | (high << 32)
}

/// Build PRP (Physical Region Page) list for a physically contiguous buffer.
///
/// Returns `(prp1, prp2, owned)`:
/// - If the buffer fits in a single page: `prp1 = buf_phys, prp2 = 0`, `owned = None`
/// - If the buffer spans multiple pages: `prp2 = PRP list phys`, and `owned`
///   carries the PRP list frame + its device address so the caller can free
///   and unmap it once the command has completed.
///
/// The caller must ensure `buf_phys` is page-aligned and the buffer is physically
/// contiguous for multi-page transfers.
unsafe fn build_prp_list(
    dma: &crate::dma::DmaMapper,
    buf_device: u64,
    byte_count: usize,
) -> Result<(u64, u64, Option<(crate::memory::PhysFrame, u64)>), NvmeError> {
    let first_page_remaining = NVME_PAGE_SIZE - (buf_device as usize % NVME_PAGE_SIZE);
    if byte_count <= first_page_remaining {
        return Ok((buf_device, 0, None));
    }
    let entries_needed = (byte_count - first_page_remaining).div_ceil(NVME_PAGE_SIZE);
    if entries_needed > MAX_PRP_ENTRIES {
        return Err(NvmeError::InvalidParameter);
    }

    // Allocate a PRP list page
    let prp_frame = allocate_zeroed_frame().ok_or(NvmeError::OutOfMemory)?;
    let prp_phys = prp_frame.start_address.as_u64();
    let prp_device = dma.translate(
        prp_phys,
        NVME_PAGE_SIZE,
        crate::hardware::iommu::DmaProt::READ_WRITE,
    );
    paging::ensure_identity_map_range(prp_phys, NVME_PAGE_SIZE as u64);
    let prp_virt = phys_to_virt(prp_phys) as *mut u64;
    core::ptr::write_bytes(prp_virt as *mut u8, 0, NVME_PAGE_SIZE);

    // First page covers buf_device..end_of_first_page
    let mut remaining = byte_count - first_page_remaining;
    let mut next_phys = (buf_device & !0xFFF) + NVME_PAGE_SIZE as u64;
    let mut idx = 0;

    while remaining > 0 && idx < MAX_PRP_ENTRIES {
        core::ptr::write_volatile(prp_virt.add(idx), next_phys);
        idx += 1;
        next_phys += NVME_PAGE_SIZE as u64;
        remaining = remaining.saturating_sub(NVME_PAGE_SIZE);
    }
    if remaining > 0 {
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, prp_frame);
        });
        return Err(NvmeError::InvalidParameter);
    }

    Ok((buf_device, prp_device, Some((prp_frame, prp_device))))
}

#[repr(transparent)]
struct VolatileCell<T> {
    value: T,
}

impl<T> VolatileCell<T> {
    fn read(&self) -> T
    where
        T: Copy,
    {
        unsafe { ptr::read_volatile(&self.value) }
    }
    fn write(&self, val: T) {
        unsafe { ptr::write_volatile(core::ptr::addr_of!(self.value) as *mut T, val) }
    }
}

unsafe impl<T: Send> Send for VolatileCell<T> {}
unsafe impl<T: Sync> Sync for VolatileCell<T> {}

#[repr(C)]
struct Capability {
    value: VolatileCell<u64>,
}

impl Capability {
    fn max_queue_entries(&self) -> u16 {
        (self.value.read() & 0xFFFF) as u16
    }
    fn doorbell_stride(&self) -> u64 {
        (self.value.read() >> 32) & 0xF
    }
}

#[repr(transparent)]
struct Version {
    value: VolatileCell<u32>,
}

#[repr(C)]
struct ControllerConfig {
    value: VolatileCell<u32>,
}

impl ControllerConfig {
    fn clear_io_fields(&self) {
        let mut val = self.value.read();
        val &= !(((0xF) << 16) | ((0xF) << 20) | ((0x7) << 4));
        self.value.write(val);
    }
    fn set_iosqes(&self, size: u32) {
        let mut val = self.value.read();
        val |= (size & 0xF) << 16;
        self.value.write(val);
    }
    fn set_iocqes(&self, size: u32) {
        let mut val = self.value.read();
        val |= (size & 0xF) << 20;
        self.value.write(val);
    }
    fn set_css(&self, css: u32) {
        let mut val = self.value.read();
        val |= (css & 0x7) << 4;
        self.value.write(val);
    }
    fn set_enable(&self, enable: bool) {
        let mut val = self.value.read();
        if enable {
            val |= 1;
        } else {
            val &= !1;
        }
        self.value.write(val);
    }
    fn is_enabled(&self) -> bool {
        (self.value.read() & 1) != 0
    }
}

#[repr(transparent)]
struct ControllerStatus {
    value: VolatileCell<u32>,
}

impl ControllerStatus {
    fn is_ready(&self) -> bool {
        (self.value.read() & 1) != 0
    }
    fn is_fatal(&self) -> bool {
        (self.value.read() >> 1) & 1 != 0
    }
}

#[repr(C)]
struct Registers {
    capability: Capability,
    version: Version,
    _intms: VolatileCell<u32>,
    _intmc: VolatileCell<u32>,
    cc: ControllerConfig,
    _reserved1: VolatileCell<u32>,
    csts: ControllerStatus,
    _reserved2: VolatileCell<u32>,
    aqa: VolatileCell<u32>,
    asq_low: VolatileCell<u32>,
    asq_high: VolatileCell<u32>,
    acq_low: VolatileCell<u32>,
    acq_high: VolatileCell<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NvmeError {
    ControllerFatal,
    Timeout,
    InvalidNamespace,
    /// Offset/length does not describe a whole number of namespace blocks.
    InvalidParameter,
    OutOfMemory,
    IoError,
}

#[derive(Debug, Clone)]
pub struct NvmeNamespace {
    pub nsid: u32,
    pub size: u64,
    pub block_size: u32,
}

/// LBA Format descriptor (4 bytes each, starting at byte 128 of Identify Namespace).
#[repr(C)]
#[derive(Copy, Clone)]
struct LbaFormat {
    _metadata_size: u16,
    lbads: u8,
    _relative_perf: u8,
}

/// Identify Namespace data (first 384 bytes needed).
/// Layout per NVMe spec: bytes 0-73 are explicit fields, 74-127 reserved, 128-383 LBAF[0..64].
#[repr(C)]
#[derive(Copy, Clone)]
struct IdentifyNamespaceData {
    nsze: u64,
    _ncap: u64,
    _nuse: u64,
    _nsfeat: u8,
    _nlbaf: u8,
    flbas: u8,
    _mc: u8,
    _dpc: u8,
    _dps: u8,
    _nmic: u8,
    _rescap: u8,
    _fpi: u8,
    _dlfeat: u8,
    _nawun: u16,
    _nawupf: u16,
    _nacwu: u16,
    _nabsn: u16,
    _nabo: u16,
    _nabspf: u16,
    _noiob: u16,
    _nvmcap: [u64; 2],
    _npwg: u16,
    _npwa: u16,
    _npdg: u16,
    _npda: u16,
    _nows: u16,
    _reserved: [u8; 54], // bytes 74-127
    /// LBA Format Support : 64 entries × 4 bytes at offset 128
    lbaf: [LbaFormat; 64],
}

/// Identify Controller data (partial : fields we need).
#[repr(C)]
#[derive(Copy, Clone)]
struct IdentifyControllerData {
    _vid: u16,
    _ssvid: u16,
    _sn: [u8; 20],
    _mn: [u8; 40],
    _fr: [u8; 8],
    _rab: u8,
    _ieee: [u8; 3],
    _cmic: u8,
    mdts: u8,
    _cntlid: u16,
    _ver: u32,
    _rtd3r: u32,
    _rtd3e: u32,
    _oaes: u32,
    _ctratt: u32,
    _reserved0: [u8; 100],
    _oacs: u16,
    _acl: u8,
    _aerl: u8,
    _frmw: u8,
    _lpa: u8,
    _elpe: u8,
    _npss: u8,
    _avscc: u8,
    _apsta: u8,
    _wctemp: u16,
    _cctemp: u16,
    _reserved1: [u8; 242],
    sqes: u8,
    cqes: u8,
    _maxcmd: u16,
    nn: u32,
    _oncs: u16,
    _fuses: u16,
    _fna: u8,
    _vwc: u8,
    _awun: u16,
    _awupf: u16,
    _icsvscc: u8,
    _nwpc: u8,
    _acwu: u16,
    _cdfs: u16,
    _sgls: u32,
    _reserved2: [u8; 228],
    _subnqn: [u8; 256],
    _reserved3: [u8; 1024],
    _psd: [[u8; 32]; 32],
    _vs: [u8; 1024],
}

struct IoQueuePair {
    submission: IoQueue<Submission>,
    completion: IoQueue<Completion>,
    command_id: u16,
    size: usize,
}

struct IoQueue<T: QueueType> {
    doorbell: *const VolatileCell<u32>,
    entries: *mut T::EntryType,
    size: usize,
    index: usize,
    phase: bool,
    phys_addr: u64,
}

unsafe impl<T: QueueType> Send for IoQueue<T> {}
unsafe impl<T: QueueType> Sync for IoQueue<T> {}

impl<T: QueueType> IoQueue<T> {
    fn new(
        registers_base: usize,
        size: usize,
        queue_id: u16,
        dstrd: usize,
        dma: &crate::dma::DmaMapper,
    ) -> Result<Self, NvmeError> {
        let entry_bytes = core::mem::size_of::<T::EntryType>();
        if size == 0 || size.checked_mul(entry_bytes).map_or(true, |b| b > NVME_PAGE_SIZE) {
            return Err(NvmeError::InvalidParameter);
        }
        let stride = 4usize
            .checked_shl(dstrd as u32)
            .ok_or(NvmeError::InvalidParameter)?;
        let doorbell_offset = 0x1000usize
            .checked_add(
                ((queue_id as usize)
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(T::DOORBELL_OFFSET))
                    .ok_or(NvmeError::InvalidParameter)?)
                    .checked_mul(stride)
                    .ok_or(NvmeError::InvalidParameter)?,
            )
            .ok_or(NvmeError::InvalidParameter)?;
        if doorbell_offset.checked_add(4).map_or(true, |e| e > 0x10000) {
            return Err(NvmeError::InvalidParameter);
        }
        let doorbell =
            unsafe { &*((registers_base + doorbell_offset) as *const VolatileCell<u32>) };

        let frame = allocate_zeroed_frame().ok_or(NvmeError::OutOfMemory)?;
        let phys_phys = frame.start_address.as_u64();
        paging::ensure_identity_map_range(phys_phys, NVME_PAGE_SIZE as u64);
        let virt_addr = phys_to_virt(phys_phys);

        unsafe {
            ptr::write_bytes(
                virt_addr as *mut u8,
                0,
                size * entry_bytes,
            );
        }

        let phys_addr = dma.translate(
            phys_phys,
            NVME_PAGE_SIZE,
            crate::hardware::iommu::DmaProt::READ_WRITE,
        );

        Ok(Self {
            doorbell,
            entries: virt_addr as *mut T::EntryType,
            size,
            index: 0,
            phase: true,
            phys_addr,
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct NvmeCompletionResult {
    pub command_id: u16,
    pub status: u16,
}

pub struct NvmeController {
    registers: usize,
    admin_queue: SpinLock<QueuePair>,
    io_queue: SpinLock<IoQueuePair>,
    namespaces: Vec<NvmeNamespace>,
    pub name: String,
    irq_line: u8,
    io_done: Box<[AtomicBool]>,
    io_error: Box<[AtomicBool]>,
    io_wq: WaitQueue,
    dma: crate::dma::DmaMapper,
    /// Serialises I/O commands so slots/flags cannot be reused while in flight.
    io_gate: BlockingMutex,
    /// Set when an I/O timed out and the controller is no longer safe to use.
    io_poisoned: AtomicBool,
}

unsafe impl Send for NvmeController {}
unsafe impl Sync for NvmeController {}

impl NvmeController {
    unsafe fn new(
        registers: usize,
        name: String,
        sbdf: crate::hardware::iommu::Sbdf,
    ) -> Result<Self, NvmeError> {
        let regs = &*(registers as *const Registers);
        let dstrd = regs.capability.doorbell_stride() as usize;
        let max_entries = regs.capability.max_queue_entries();
        // A queue frame is one 4 KiB page; cap at 64 entries (64-byte
        // submission entries) and keep the size a valid power of two.
        if max_entries < 2 {
            return Err(NvmeError::InvalidParameter);
        }
        let queue_size = core::cmp::min(max_entries as usize, 64);
        if dstrd > 12 || 0x1000usize
            .checked_add(3usize * (4usize << dstrd))
            .map_or(true, |end| end + 4 > 0x10000)
        {
            return Err(NvmeError::InvalidParameter);
        }

        let dma = crate::dma::DmaMapper::for_sbdf(sbdf);
        let admin_queue = QueuePair::new(registers, queue_size, dstrd, &dma)?;

        let io_sub = IoQueue::new(registers, IO_QUEUE_SIZE, 1, dstrd, &dma)?;
        let io_comp = IoQueue::new(registers, IO_QUEUE_SIZE, 1, dstrd, &dma)?;
        let io_queue = IoQueuePair {
            submission: io_sub,
            completion: io_comp,
            command_id: 0,
            size: IO_QUEUE_SIZE,
        };

        let io_done: Box<[AtomicBool]> = (0..MAX_IO_COMMANDS)
            .map(|_| AtomicBool::new(false))
            .collect();
        let io_error: Box<[AtomicBool]> = (0..MAX_IO_COMMANDS)
            .map(|_| AtomicBool::new(false))
            .collect();

        let mut controller = Self {
            registers,
            admin_queue: SpinLock::new(admin_queue),
            io_queue: SpinLock::new(io_queue),
            namespaces: Vec::new(),
            name,
            irq_line: 0,
            io_done,
            io_error,
            io_wq: WaitQueue::new(),
            dma,
            io_gate: BlockingMutex::new(),
            io_poisoned: AtomicBool::new(false),
        };

        controller.init_admin_queue()?;
        controller.create_io_queues()?;
        controller.identify_namespaces()?;
        Ok(controller)
    }

    fn submit_admin_command(&self, command: Command) -> Result<CompletionEntry, NvmeError> {
        let mut admin = self.admin_queue.lock();
        admin.submit_command(command).ok_or(NvmeError::IoError)
    }

    fn init_admin_queue(&mut self) -> Result<(), NvmeError> {
        let regs = unsafe { &*(self.registers as *const Registers) };
        let (admin_sq_phys, admin_cq_phys, queue_size) = {
            let q = self.admin_queue.lock();
            (q.submission_phys(), q.completion_phys(), q.size)
        };

        if queue_size == 0 {
            return Err(NvmeError::IoError);
        }
        let qsz = ((queue_size as u32).saturating_sub(1)) & 0x0FFF;

        log::info!("NVMe init: queue_size={} qsz={}", queue_size, qsz);
        log::info!(
            "NVMe init: ASQ phys={:#x} ACQ phys={:#x}",
            admin_sq_phys,
            admin_cq_phys
        );

        // Step 1: Disable controller if it's already enabled
        let cc_val = regs.cc.value.read();
        let csts_val = regs.csts.value.read();
        log::info!("NVMe init: CC={:#010x} CSTS={:#010x}", cc_val, csts_val);

        if cc_val & 1 != 0 {
            log::info!("NVMe init: controller enabled, disabling...");

            // Some AMD NVMe controllers (e.g. on Lenovo X13) hang if we send
            // SHN (shutdown notification) before clearing CC.EN.  The safe
            // approach for re-initialisation is to skip SHN and just write
            // CC.EN=0 directly.  This matches Linux's nvme_disable_ctrl().
            regs.cc.set_enable(false);
            log::info!("NVMe init: wrote CC.EN=0 (no SHN), waiting for CSTS.RDY...");

            // Wait for CSTS.RDY (bit 0) to clear : up to 5.5 s per NVMe spec.
            // Use a generous timeout; some AMD controllers are slow to respond.
            let deadline = tsc_deadline_ms(5500);
            let mut log_count = 0u32;
            loop {
                let csts = regs.csts.value.read();
                if csts & 1 == 0 {
                    log::info!("NVMe init: controller disabled, CSTS={:#x}", csts);
                    break;
                }
                if tsc_expired(deadline) {
                    log::warn!("NVMe init: RDY timeout, CSTS={:#x} : forcing CC=0", csts);

                    // Last resort: write CC=0x00000000
                    regs.cc.value.write(0x0000_0000);
                    log::info!("NVMe init: wrote CC=0x00000000 (full reset)");
                    let force_deadline = tsc_deadline_ms(3000);
                    while !tsc_expired(force_deadline) {
                        let c = regs.csts.value.read();
                        if c & 1 == 0 {
                            log::info!("NVMe init: forced disable OK, CSTS={:#x}", c);
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    break;
                }
                core::hint::spin_loop();
                log_count += 1;
                if log_count % 2_000_000 == 0 {
                    log::info!(
                        "NVMe init: still waiting... CSTS={:#x}",
                        regs.csts.value.read()
                    );
                }
            }
        } else {
            log::info!("NVMe init: controller already disabled");
        }

        // Small delay after disable ; some AMD controllers need this before
        // admin queue registers become writable.
        let settle = tsc_deadline_ms(2);
        while !tsc_expired(settle) {
            core::hint::spin_loop();
        }

        // Step 2: Verify CSTS
        let csts = regs.csts.value.read();
        log::info!("NVMe init: CSTS={:#x}", csts);
        if csts & 2 != 0 {
            log::error!("NVMe init: CSTS.CFS (fatal) set!");
            return Err(NvmeError::ControllerFatal);
        }

        // Step 3: Write admin queue registers (32-bit writes, like Redox/MaestroOS)
        log::info!("NVMe init: writing AQA={:#x}...", qsz | (qsz << 16));
        regs.aqa.write(qsz | (qsz << 16));
        log::info!("NVMe init: writing ASQ={:#x}...", admin_sq_phys);
        regs.asq_low.write(admin_sq_phys as u32);
        regs.asq_high.write((admin_sq_phys >> 32) as u32);
        log::info!("NVMe init: writing ACQ={:#x}...", admin_cq_phys);
        regs.acq_low.write(admin_cq_phys as u32);
        regs.acq_high.write((admin_cq_phys >> 32) as u32);

        // Step 4: Configure CC
        log::info!("NVMe init: configuring CC...");
        regs.cc.clear_io_fields();
        regs.cc.set_css(0); // NVM Command Set
        regs.cc.set_iosqes(6); // 2^6 = 64 byte submission queue entries
        regs.cc.set_iocqes(6); // 2^6 = 64 byte completion queue entries
        log::info!("NVMe init: CC={:#010x} (configured)", regs.cc.value.read());

        // Step 5: Enable controller
        log::info!("NVMe init: enabling controller...");
        regs.cc.set_enable(true);
        log::info!("NVMe init: CC={:#010x} (EN=1)", regs.cc.value.read());

        // Step 6: Wait for CSTS.RDY (up to 5.5s per NVMe spec)
        let deadline = tsc_deadline_ms(5500);
        let mut log_interval = 0u32;
        loop {
            let csts = regs.csts.value.read();
            if csts & 1 != 0 {
                log::info!("NVMe init: controller ready, CSTS={:#x}", csts);
                break;
            }
            if tsc_expired(deadline) {
                log::error!("NVMe init: enable timeout! CSTS={:#x}", csts);
                return Err(NvmeError::Timeout);
            }
            core::hint::spin_loop();
            log_interval += 1;
            if log_interval % 500_000 == 0 {
                log::info!("NVMe init: waiting for ready... CSTS={:#x}", csts);
            }
        }

        let csts = regs.csts.value.read();
        log::info!("NVMe init: final CSTS={:#x}", csts);

        if csts & 2 != 0 {
            log::error!("NVMe init: controller fatal error!");
            return Err(NvmeError::ControllerFatal);
        }

        log::info!(
            "NVMe: Controller v{}.{}.{} ready",
            regs.version.value.read() >> 16,
            (regs.version.value.read() >> 8) & 0xFF,
            regs.version.value.read() & 0xFF
        );
        Ok(())
    }

    fn create_io_queues(&mut self) -> Result<(), NvmeError> {
        let (io_sq_phys, io_cq_phys, queue_size) = {
            let q = self.io_queue.lock();
            (q.submission.phys_addr, q.completion.phys_addr, q.size)
        };

        let qsz = ((queue_size as u32).saturating_sub(1)) & 0xFFF;

        log::info!(
            "NVMe I/O queues: size={} qsz={} SQ={:#x} CQ={:#x}",
            queue_size,
            qsz,
            io_sq_phys,
            io_cq_phys
        );

        log::info!("NVMe I/O: sending Set Features (IRQ coalescing)...");
        let set_feature_cmd = Command {
            opcode: 0x09,
            cdw10: 0x07,
            cdw11: 0x0100_0000,
            ..Default::default()
        };
        self.submit_admin_command(set_feature_cmd).ok();

        log::info!("NVMe I/O: creating I/O CQ...");
        // NVMe spec CDW10: bits 15:0=QID, bits 31:16=QSIZE(0-based)
        // NVMe spec CDW11: bit 0=PCIE, bit 1=IEN, bits 31:16=IV
        let cq_cmd = Command {
            opcode: 0x05,
            cdw10: (qsz << 16) | 1, // QID=1 in bits 15:0, QSIZE in bits 31:16
            cdw11: 0x0000_0003,     // PCIE=1, IEN=1
            prp1: io_cq_phys,
            ..Default::default()
        };
        match self.submit_admin_command(cq_cmd) {
            Ok(c) => {
                if c.status_code() != 0 {
                    log::warn!("NVMe: Create I/O CQ failed: status={}", c.status_code());
                    return Err(NvmeError::IoError);
                }
                log::info!("NVMe I/O: CQ created OK");
            }
            Err(e) => {
                log::warn!("NVMe: Create I/O CQ error: {:?}", e);
                return Err(e);
            }
        }

        log::info!("NVMe I/O: creating I/O SQ...");
        // NVMe spec CDW10: bits 15:0=QID, bits 31:16=QSIZE(0-based)
        // NVMe spec CDW11: bit 0=PCIE, bits 31:16=CQID
        let sq_cmd = Command {
            opcode: 0x01,
            cdw10: (qsz << 16) | 1, // QID=1 in bits 15:0, QSIZE in bits 31:16
            cdw11: (1 << 16) | 0x0000_0001, // CQID=1 in bits 31:16, PCIE=1
            prp1: io_sq_phys,
            ..Default::default()
        };
        match self.submit_admin_command(sq_cmd) {
            Ok(c) => {
                if c.status_code() != 0 {
                    log::warn!("NVMe: Create I/O SQ failed: status={}", c.status_code());
                    return Err(NvmeError::IoError);
                }
                log::info!("NVMe I/O: SQ created OK");
            }
            Err(e) => {
                log::warn!("NVMe: Create I/O SQ error: {:?}", e);
                return Err(e);
            }
        }

        log::info!("NVMe: I/O queues created (size={})", queue_size);
        Ok(())
    }

    fn identify(&self, cns: u8, nsid: u32) -> Result<Vec<u8>, NvmeError> {
        let frame = allocate_zeroed_frame().ok_or(NvmeError::IoError)?;
        let phys = frame.start_address.as_u64();
        paging::ensure_identity_map_range(phys, NVME_PAGE_SIZE as u64);
        let virt = phys_to_virt(phys) as *mut u8;
        unsafe {
            ptr::write_bytes(virt, 0, NVME_PAGE_SIZE);
        }
        let device = self.dma.translate(
            phys,
            NVME_PAGE_SIZE,
            crate::hardware::iommu::DmaProt::READ_WRITE,
        );

        let cmd = Command {
            opcode: 0x06,
            nsid,
            prp1: device,
            cdw10: cns as u32,
            ..Default::default()
        };

        let completion = self.submit_admin_command(cmd)?;
        if completion.status_code() != 0 {
            return Err(NvmeError::IoError);
        }

        // Copy data to owned Vec before the DMA frame is freed.
        let mut data = Vec::with_capacity(NVME_PAGE_SIZE);
        unsafe {
            for i in 0..NVME_PAGE_SIZE {
                data.push(ptr::read_volatile(virt.add(i)));
            }
        }
        // PhysFrame is Copy (no Drop): return the identify frame explicitly.
        crate::sync::with_irqs_disabled(|token| {
            crate::memory::free_frame(token, frame);
        });
        Ok(data)
    }

    fn identify_namespaces(&mut self) -> Result<(), NvmeError> {
        // Step 1: Identify Controller : get NN, MDTS, SQES, CQES, and info
        let ctrl_data = self.identify(0x01, 0)?;
        if core::mem::size_of::<IdentifyControllerData>() > ctrl_data.len() {
            return Err(NvmeError::IoError);
        }
        let ctrl = unsafe {
            core::ptr::read_unaligned(ctrl_data.as_ptr() as *const IdentifyControllerData)
        };
        let nn = ctrl.nn;
        let mdts = ctrl.mdts;

        // Validate SQES/CQES (like MaestroOS)
        let min_sqes = ctrl.sqes & 0xF;
        let max_sqes = (ctrl.sqes >> 4) & 0xF;
        let min_cqes = ctrl.cqes & 0xF;
        let max_cqes = (ctrl.cqes >> 4) & 0xF;
        let our_sqes = 6u8; // 2^6 = 64 bytes
        let our_cqes = 4u8; // 2^4 = 16 bytes

        if our_sqes < min_sqes || our_sqes > max_sqes {
            log::warn!(
                "NVMe: SQES {} not in range [{}..{}] : controller may reject commands",
                our_sqes,
                min_sqes,
                max_sqes
            );
        }
        if our_cqes < min_cqes || our_cqes > max_cqes {
            log::warn!(
                "NVMe: CQES {} not in range [{}..{}] : controller may reject completions",
                our_cqes,
                min_cqes,
                max_cqes
            );
        }

        // Validate page size against CAP (like MaestroOS)
        let cap = unsafe { regs_read64(self.registers, 0x00) };
        let mpsmin = ((cap >> 48) & 0xF) as u32 + 12; // log2 of min page size
        let mpsmax = ((cap >> 52) & 0xF) as u32 + 12; // log2 of max page size
        let our_mps = 12u32; // 4096 bytes
        if our_mps < mpsmin || our_mps > mpsmax {
            log::warn!(
                "NVMe: Page size {} not in range [{}..{}] bytes",
                1 << our_mps,
                1 << mpsmin,
                1 << mpsmax
            );
        }

        log::info!(
            "NVMe: Controller NN={} MDTS={} SQES={:#x} CQES={:#x} MPS=[{}..{}]",
            nn,
            mdts,
            ctrl.sqes,
            ctrl.cqes,
            1 << mpsmin,
            1 << mpsmax
        );

        if nn == 0 {
            return Err(NvmeError::InvalidNamespace);
        }

        // Step 2: Identify Active Namespace ID List (CNS=2)
        let ns_list = self.identify(0x02, 0)?;
        let ns_list_words = unsafe {
            core::slice::from_raw_parts(ns_list.as_ptr() as *const u32, ns_list.len() / 4)
        };
        let mut active_nsids: Vec<u32> = Vec::new();
        for &word in ns_list_words.iter() {
            if word == 0 {
                break;
            }
            active_nsids.push(word);
        }
        log::info!("NVMe: {} active namespace(s)", active_nsids.len());

        // Step 3: Identify each active namespace
        for nsid in &active_nsids {
            if let Ok(ns_data) = self.identify(0x00, *nsid) {
                if core::mem::size_of::<IdentifyNamespaceData>() > ns_data.len() {
                    continue;
                }
                let ns =
                    unsafe { core::ptr::read_unaligned(ns_data.as_ptr() as *const IdentifyNamespaceData) };

                let flbas = ns.flbas as usize;
                let lbaf_idx = flbas & 0xF;
                if lbaf_idx >= ns.lbaf.len() {
                    continue;
                }
                let lbads = ns.lbaf[lbaf_idx].lbads;
                // Accept 512..4096-byte blocks; reject malformed shift sizes.
                if !(9..=12).contains(&lbads) {
                    log::warn!("NVMe: NSID {} unsupported LBADS={}", nsid, lbads);
                    continue;
                }
                let block_size = 1u32 << lbads;

                self.namespaces.push(NvmeNamespace {
                    nsid: *nsid,
                    size: ns.nsze,
                    block_size,
                });
                log::info!(
                    "NVMe: NSID {} - {} blocks @ {} bytes (LBADS={}, FLBAS={:#x})",
                    nsid,
                    ns.nsze,
                    block_size,
                    lbads,
                    flbas
                );
            }
        }
        Ok(())
    }

    fn submit_io_command(&self, command: &mut Command) -> Result<u16, NvmeError> {
        let mut io = self.io_queue.lock();
        let cmd_id = io.command_id;
        command.command_id = cmd_id;
        io.command_id = io.command_id.wrapping_add(1);

        let slot = cmd_id as usize % io.size;

        let idx = cmd_id as usize % MAX_IO_COMMANDS;
        self.io_done[idx].store(false, Ordering::SeqCst);
        self.io_error[idx].store(false, Ordering::SeqCst);

        unsafe {
            if io.size == 0 {
                return Err(NvmeError::IoError);
            }
            ptr::write_volatile(io.submission.entries.add(slot), *command);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            (*io.submission.doorbell).write(((slot + 1) % io.size) as u32);
        }

        Ok(cmd_id)
    }

    /// Reads `block_count` namespace blocks of `block_size` bytes.
    ///
    /// `buf_device` is the device address of a physically contiguous buffer;
    /// use [`Self::read_bytes`] for the safe CPU-buffer wrapper.
    pub fn read_blocks(
        &self,
        nsid: u32,
        lba: u64,
        block_count: u32,
        block_size: u32,
        buf_device: u64,
    ) -> Result<(), NvmeError> {
        self.submit_data_command(0x02, nsid, lba, block_count, block_size, buf_device)
    }

    /// Writes `block_count` namespace blocks of `block_size` bytes.
    ///
    /// `buf_device` is the device address of a physically contiguous buffer;
    /// use [`Self::write_bytes`] for the safe CPU-buffer wrapper.
    pub fn write_blocks(
        &self,
        nsid: u32,
        lba: u64,
        block_count: u32,
        block_size: u32,
        buf_device: u64,
    ) -> Result<(), NvmeError> {
        self.submit_data_command(0x01, nsid, lba, block_count, block_size, buf_device)
    }

    fn submit_data_command(
        &self,
        opcode: u8,
        nsid: u32,
        lba: u64,
        block_count: u32,
        block_size: u32,
        buf_device: u64,
    ) -> Result<(), NvmeError> {
        if block_count == 0 || block_size == 0 {
            return Err(NvmeError::InvalidParameter);
        }
        if block_count > 0x1_0000 {
            return Err(NvmeError::InvalidParameter);
        }
        let byte_count = (block_count as usize)
            .checked_mul(block_size as usize)
            .ok_or(NvmeError::InvalidParameter)?;
        if byte_count > (MAX_PRP_ENTRIES + 1) * NVME_PAGE_SIZE {
            return Err(NvmeError::InvalidParameter);
        }
        if let Some(ns) = self.namespaces.iter().find(|ns| ns.nsid == nsid) {
            if block_size != ns.block_size
                || lba
                    .checked_add(block_count as u64)
                    .map_or(true, |end| end > ns.size)
            {
                return Err(NvmeError::InvalidParameter);
            }
        }
        let _gate = self.io_gate.lock();
        if self.io_poisoned.load(Ordering::Acquire) {
            return Err(NvmeError::IoError);
        }
        let (prp1, prp2, prp_owned) = unsafe { build_prp_list(&self.dma, buf_device, byte_count)? };

        let result = (|| {
            let cmd_id = {
                let mut cmd = Command {
                    opcode,
                    nsid,
                    prp1,
                    prp2,
                    cdw10: (lba & 0xFFFF_FFFF) as u32,
                    cdw11: ((lba >> 32) & 0xFFFF_FFFF) as u32,
                    cdw12: (block_count - 1) & 0xFFFF,
                    ..Default::default()
                };
                self.submit_io_command(&mut cmd)?
            };

            let idx = cmd_id as usize % MAX_IO_COMMANDS;
            self.wait_io(idx)?;

            if self.io_error[idx].load(Ordering::Acquire) {
                return Err(NvmeError::IoError);
            }
            Ok(())
        })();

        // On timeout the controller may still DMA from the PRP list; leak it
        // rather than returning live memory to the allocator.
        if !matches!(result, Err(NvmeError::Timeout)) {
            if let Some((frame, device)) = prp_owned {
                self.dma.release(device, NVME_PAGE_SIZE);
                crate::sync::with_irqs_disabled(|token| {
                    crate::memory::free_frame(token, frame);
                });
            }
        }

        result
    }

    /// Waits for the completion of command slot `idx`.
    ///
    /// In task context this blocks on the completion WaitQueue (IRQ driven);
    /// before the scheduler exists it falls back to a bounded poll so that
    /// probing/mount paths cannot panic on `wait_until` without a task.
    fn wait_io(&self, idx: usize) -> Result<(), NvmeError> {
        if crate::process::current_task_id().is_some() {
            let deadline = crate::sync::waitqueue::deadline_after_ns(5_000_000_000);
            let woke = self.io_wq.wait_until_deadline(deadline, || {
                if self.io_done[idx].load(Ordering::Acquire) {
                    Some(())
                } else {
                    None
                }
            });
            if woke.is_none() {
                self.io_poisoned.store(true, Ordering::Release);
                return Err(NvmeError::Timeout);
            }
            return Ok(());
        }

        let deadline = tsc_deadline_ms(5_000);
        while !self.io_done[idx].load(Ordering::Acquire) {
            if tsc_expired(deadline) {
                self.io_poisoned.store(true, Ordering::Release);
                return Err(NvmeError::Timeout);
            }
            core::hint::spin_loop();
        }
        Ok(())
    }

    /// Flushes the namespace's volatile write cache (`NVMe Flush`, opcode 0x00).
    ///
    /// The command transfers no data (PRPs stay zero) and completion is only
    /// reported once the controller posts a completion queue entry, so a
    /// successful return means the namespace cache was actually flushed.
    pub fn flush(&self, nsid: u32) -> Result<(), NvmeError> {
        let _gate = self.io_gate.lock();
        if self.io_poisoned.load(Ordering::Acquire) {
            return Err(NvmeError::IoError);
        }
        let cmd_id = {
            let mut cmd = Command {
                opcode: 0x00,
                nsid,
                ..Default::default()
            };
            self.submit_io_command(&mut cmd)?
        };

        let idx = cmd_id as usize % MAX_IO_COMMANDS;
        self.wait_io(idx)?;

        if self.io_error[idx].load(Ordering::Acquire) {
            return Err(NvmeError::IoError);
        }
        Ok(())
    }

    /// Reads `buf.len()` bytes at `offset` through a DMA bounce buffer.
    ///
    /// The namespace block size is honoured: unaligned ranges are handled with
    /// a block-granular read, so a 512-byte sector read works on both 512-byte
    /// and 4 KiB native namespaces.
    pub fn read_bytes(&self, nsid: u32, offset: u64, buf: &mut [u8]) -> Result<(), NvmeError> {
        self.transfer_bytes(nsid, offset, buf.as_mut_ptr(), buf.len(), false)
    }

    /// Writes `data` at `offset` through a DMA bounce buffer.
    ///
    /// Like [`Self::read_bytes`], partial namespace blocks are completed with
    /// a read-modify-write so the surrounding bytes are preserved.
    pub fn write_bytes(&self, nsid: u32, offset: u64, data: &[u8]) -> Result<(), NvmeError> {
        self.transfer_bytes(nsid, offset, data.as_ptr() as *mut u8, data.len(), true)
    }

    /// Returns `(block_count, block_size)` for a namespace.
    pub fn namespace_layout(&self, nsid: u32) -> Result<(u64, u32), NvmeError> {
        let namespace = self
            .namespaces
            .iter()
            .find(|namespace| namespace.nsid == nsid)
            .ok_or(NvmeError::InvalidNamespace)?;
        if namespace.block_size == 0 {
            return Err(NvmeError::InvalidNamespace);
        }
        Ok((namespace.size, namespace.block_size))
    }

    /// Shared byte-range engine for [`Self::read_bytes`]/[`Self::write_bytes`].
    ///
    /// # Safety
    /// `cpu` must be valid for `len` bytes of read access (and write access
    /// when `write == false`); every modification of the buffer only happens
    /// through this function.
    fn transfer_bytes(
        &self,
        nsid: u32,
        offset: u64,
        cpu: *mut u8,
        len: usize,
        write: bool,
    ) -> Result<(), NvmeError> {
        if len == 0 {
            return Ok(());
        }
        let (blocks, block_size) = self.namespace_layout(nsid)?;
        let bs = block_size as usize;
        let capacity = blocks
            .checked_mul(block_size as u64)
            .ok_or(NvmeError::InvalidParameter)?;
        let end = offset
            .checked_add(len as u64)
            .ok_or(NvmeError::InvalidParameter)?;
        if end > capacity {
            return Err(NvmeError::InvalidParameter);
        }

        let mut pos = 0usize;
        let mut scratch = Vec::new();
        while pos < len {
            let byte_offset = offset + pos as u64;
            let lba = byte_offset / block_size as u64;
            let in_block = (byte_offset % block_size as u64) as usize;
            let remaining = len - pos;

            if in_block == 0 && remaining >= bs {
                // Full blocks: one command up to MAX_TRANSFER_BLOCKS.
                let count = (remaining / bs).min(MAX_TRANSFER_BLOCKS as usize);
                let bytes = count * bs;
                self.dma_transfer(nsid, lba, count as u32, block_size, cpu, pos, bytes, write)?;
                pos += bytes;
            } else {
                // Partial block on either edge: block-granular read-modify-write.
                let n = (bs - in_block).min(remaining);
                if scratch.len() < bs {
                    scratch.resize(bs, 0);
                }
                let scratch_ptr = scratch.as_mut_ptr();
                if write {
                    self.dma_transfer(nsid, lba, 1, block_size, scratch_ptr, 0, bs, false)?;
                    // SAFETY: `cpu` is readable for `len` bytes and `pos + n <= len`.
                    unsafe {
                        ptr::copy_nonoverlapping(cpu.add(pos), scratch_ptr.add(in_block), n);
                    }
                    self.dma_transfer(nsid, lba, 1, block_size, scratch_ptr, 0, bs, true)?;
                } else {
                    self.dma_transfer(nsid, lba, 1, block_size, scratch_ptr, 0, bs, false)?;
                    // SAFETY: `cpu` is writable for `len` bytes and `pos + n <= len`.
                    unsafe {
                        ptr::copy_nonoverlapping(scratch_ptr.add(in_block), cpu.add(pos), n);
                    }
                }
                pos += n;
            }
        }
        Ok(())
    }

    /// Copies `len` bytes between `cpu + cpu_offset` and a DMA bounce buffer and
    /// issues a single NVMe I/O command.
    #[allow(clippy::too_many_arguments)]
    fn dma_transfer(
        &self,
        nsid: u32,
        lba: u64,
        block_count: u32,
        block_size: u32,
        cpu: *mut u8,
        cpu_offset: usize,
        len: usize,
        write: bool,
    ) -> Result<(), NvmeError> {
        let pages = len.div_ceil(4096);
        let order = pages.next_power_of_two().trailing_zeros() as u8;
        let frame = crate::sync::with_irqs_disabled(|token| {
            crate::memory::allocate_phys_contiguous(token, order)
        })
        .map_err(|_| NvmeError::OutOfMemory)?;
        let charge = 1usize << (order as usize + 12);
        if !crate::hardware::module::charge_dma("nvme", charge) {
            crate::sync::with_irqs_disabled(|token| {
                crate::memory::free_phys_contiguous(token, frame, order);
            });
            return Err(NvmeError::OutOfMemory);
        }
        let phys = frame.start_address.as_u64();
        let virt = crate::memory::phys_to_virt(phys);
        let device = self
            .dma
            .translate(phys, len, crate::hardware::iommu::DmaProt::READ_WRITE);

        // SAFETY: the bounce frame was allocated with `len` bytes of capacity
        // and `cpu + cpu_offset` is valid for `len` bytes from the caller.
        let result = unsafe {
            if write {
                ptr::copy_nonoverlapping(cpu.add(cpu_offset), virt as *mut u8, len);
                self.write_blocks(nsid, lba, block_count, block_size, device)
            } else {
                self.read_blocks(nsid, lba, block_count, block_size, device)
                    .map(|()| {
                        ptr::copy_nonoverlapping(virt as *const u8, cpu.add(cpu_offset), len);
                    })
            }
        };

        if !matches!(result, Err(NvmeError::Timeout)) {
            self.dma.release(device, len);
            crate::sync::with_irqs_disabled(|token| {
                crate::memory::free_phys_contiguous(token, frame, order);
            });
            crate::hardware::module::release_dma("nvme", 1usize << (order as usize + 12));
        }
        result
    }

    pub fn handle_interrupt(&self) {
        let mut io = self.io_queue.lock();

        loop {
            if io.completion.size == 0 {
                break;
            }
            let entry = unsafe {
                ptr::read_volatile(io.completion.entries.add(io.completion.index))
            };
            let status = entry.status;
            if ((status & 0x1) != 0) == io.completion.phase {
                let cmd_id = entry.command_id;
                let sc = (entry.status >> 1) & 0xFF;
                let dnr = (entry.status >> 14) & 1;

                io.completion.index = (io.completion.index + 1) % io.completion.size;
                if io.completion.index == 0 {
                    io.completion.phase = !io.completion.phase;
                }
                unsafe {
                    (*io.completion.doorbell).write(io.completion.index as u32);
                }

                let expected = io.command_id.wrapping_sub(1);
                if cmd_id != expected {
                    log::warn!(
                        "NVMe: completion cmd_id mismatch got={} expected={}",
                        cmd_id,
                        expected
                    );
                    continue;
                }
                let idx = cmd_id as usize % MAX_IO_COMMANDS;
                if sc != 0 && dnr == 0 {
                    log::warn!("NVMe: I/O error cmd_id={} sc={}", cmd_id, sc);
                }
                self.io_error[idx].store(sc != 0, Ordering::Release);
                self.io_done[idx].store(true, Ordering::Release);
                self.io_wq.wake_all();
            } else {
                break;
            }
        }
    }

    pub fn namespace_count(&self) -> usize {
        self.namespaces.len()
    }

    pub fn get_namespace(&self, index: usize) -> Option<&NvmeNamespace> {
        self.namespaces.get(index)
    }

    pub fn set_irq_line(&mut self, irq: u8) {
        self.irq_line = irq;
    }

    pub fn irq_line(&self) -> u8 {
        self.irq_line
    }
}

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct Command {
    opcode: u8,
    flags: u8,
    command_id: u16,
    nsid: u32,
    cdw2: u32,
    cdw3: u32,
    prp1: u64,
    prp2: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct CompletionEntry {
    dw0: u32,
    dw1: u32,
    sq_head: u16,
    sq_id: u16,
    command_id: u16,
    status: u16,
}

impl CompletionEntry {
    fn status_code(&self) -> u8 {
        ((self.status >> 1) & 0xFF) as u8
    }
}

struct QueuePair {
    #[allow(dead_code)]
    id: u16,
    size: usize,
    command_id: u16,
    submission: Queue<Submission>,
    completion: Queue<Completion>,
}

struct Submission;
struct Completion;

trait QueueType {
    type EntryType;
    const DOORBELL_OFFSET: usize;
}

impl QueueType for Submission {
    type EntryType = Command;
    const DOORBELL_OFFSET: usize = 0;
}

impl QueueType for Completion {
    type EntryType = CompletionEntry;
    const DOORBELL_OFFSET: usize = 1;
}

struct Queue<T: QueueType> {
    doorbell: *const VolatileCell<u32>,
    entries: *mut T::EntryType,
    size: usize,
    index: usize,
    phase: bool,
    phys_addr: u64,
}

impl<T: QueueType> Queue<T> {
    fn new(
        registers_base: usize,
        size: usize,
        queue_id: u16,
        dstrd: usize,
        dma: &crate::dma::DmaMapper,
    ) -> Result<Self, NvmeError> {
        let entry_bytes = core::mem::size_of::<T::EntryType>();
        if size == 0 || size.checked_mul(entry_bytes).map_or(true, |b| b > NVME_PAGE_SIZE) {
            return Err(NvmeError::InvalidParameter);
        }
        let stride = 4usize
            .checked_shl(dstrd as u32)
            .ok_or(NvmeError::InvalidParameter)?;
        let doorbell_offset = 0x1000usize
            .checked_add(
                ((queue_id as usize)
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(T::DOORBELL_OFFSET))
                    .ok_or(NvmeError::InvalidParameter)?)
                    .checked_mul(stride)
                    .ok_or(NvmeError::InvalidParameter)?,
            )
            .ok_or(NvmeError::InvalidParameter)?;
        if doorbell_offset.checked_add(4).map_or(true, |e| e > 0x10000) {
            return Err(NvmeError::InvalidParameter);
        }
        let doorbell =
            unsafe { &*((registers_base + doorbell_offset) as *const VolatileCell<u32>) };

        let frame = allocate_zeroed_frame().ok_or(NvmeError::OutOfMemory)?;
        let phys_phys = frame.start_address.as_u64();
        paging::ensure_identity_map_range(phys_phys, NVME_PAGE_SIZE as u64);
        let virt_addr = phys_to_virt(phys_phys);

        unsafe {
            ptr::write_bytes(
                virt_addr as *mut u8,
                0,
                size * entry_bytes,
            );
        }

        // Program the device-visible address (identity when IOMMU is off).
        let phys_addr = dma.translate(
            phys_phys,
            NVME_PAGE_SIZE,
            crate::hardware::iommu::DmaProt::READ_WRITE,
        );

        Ok(Self {
            doorbell,
            entries: virt_addr as *mut T::EntryType,
            size,
            index: 0,
            phase: true,
            phys_addr,
        })
    }

    fn phys_addr(&self) -> u64 {
        self.phys_addr
    }
}

impl Queue<Completion> {
    fn poll_completion(&mut self) -> Option<CompletionEntry> {
        if self.size == 0 {
            return None;
        }
        unsafe {
            let completion = ptr::read_volatile(self.entries.add(self.index));
            let status = completion.status;
            if ((status & 0x1) != 0) == self.phase {
                self.index = (self.index + 1) % self.size;
                if self.index == 0 {
                    self.phase = !self.phase;
                }
                (*self.doorbell).write(self.index as u32);
                Some(completion)
            } else {
                None
            }
        }
    }
}

impl Queue<Submission> {
    fn submit_command(&mut self, command: Command, idx: usize) {
        if self.size == 0 {
            return;
        }
        unsafe {
            ptr::write_volatile(self.entries.add(idx), command);
            core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
            (*self.doorbell).write(((idx + 1) % self.size) as u32);
        }
    }
}

impl QueuePair {
    fn new(
        registers_base: usize,
        size: usize,
        dstrd: usize,
        dma: &crate::dma::DmaMapper,
    ) -> Result<Self, NvmeError> {
        // Administrative queues always use QID 0 on every controller.
        let id = 0u16;
        Ok(Self {
            id,
            size,
            command_id: 0,
            submission: Queue::new(registers_base, size, id, dstrd, dma)?,
            completion: Queue::new(registers_base, size, id, dstrd, dma)?,
        })
    }

    fn submission_phys(&self) -> u64 {
        self.submission.phys_addr()
    }
    fn completion_phys(&self) -> u64 {
        self.completion.phys_addr()
    }

    fn submit_command(&mut self, command: Command) -> Option<CompletionEntry> {
        if self.size == 0 {
            return None;
        }
        let slot = self.command_id as usize % self.size;
        let mut cmd = command;
        unsafe {
            ptr::write(&mut cmd.command_id as *mut u16, self.command_id);
        }
        self.command_id = self.command_id.wrapping_add(1);
        self.submission.submit_command(cmd, slot);
        let deadline = tsc_deadline_ms(5500); // NVMe spec: up to 5.5s for admin commands
        loop {
            if let Some(c) = self.completion.poll_completion() {
                return Some(c);
            }
            if tsc_expired(deadline) {
                log::error!("NVMe: admin command timeout");
                return None;
            }
            core::hint::spin_loop();
        }
    }
}

static NVME_CONTROLLERS: SpinLock<Vec<Arc<SpinLock<NvmeController>>>> = SpinLock::new(Vec::new());
static NVME_INITIALIZED: AtomicBool = AtomicBool::new(false);

pub static NVME_IRQ_LINE: AtomicU8 = AtomicU8::new(0);

pub fn init() {
    if NVME_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }
    log::info!("[NVMe] Scanning for NVMe controllers...");

    let candidates = pci::probe_all(ProbeCriteria {
        vendor_id: None,
        device_id: None,
        class_code: Some(pci::class::MASS_STORAGE),
        subclass: Some(pci::storage_subclass::NVM),
        prog_if: None,
    });

    for (i, pci_dev) in candidates.into_iter().enumerate() {
        log::info!(
            "NVMe: Found controller at {:?} (VEN:{:04x} DEV:{:04x})",
            pci_dev.address,
            pci_dev.vendor_id,
            pci_dev.device_id
        );

        let handle = match pci_dev.claim("nvme") {
            Ok(handle) => handle,
            Err(_) => continue,
        };
        pci_dev.enable_bus_master();
        pci_dev.enable_memory_space();

        // Try MSI/MSI-X first; fall back to INTx line.
        #[cfg(target_arch = "x86_64")]
        let (irq, vector) = crate::arch::x86_64::msi::probe_and_enable(&pci_dev, true);
        #[cfg(target_arch = "riscv64")]
        let (irq, vector) = (0, 0);

        let bar = match pci_dev.read_bar(0) {
            Some(Bar::Memory64 { addr, .. }) => addr,
            Some(Bar::Memory32 { addr, .. }) => addr as u64,
            _ => {
                log::warn!("NVMe: Invalid BAR0");
                continue;
            }
        };
        if bar == 0 || bar & 0xFFF != 0 || bar.checked_add(0x10000).is_none() {
            log::warn!("NVMe: Invalid BAR0 address {:#x}", bar);
            handle.fail();
            continue;
        }
        let bar_kind = match pci_dev.read_bar(0) {
            Some(Bar::Memory64 { .. }) => crate::hardware::device::BarKind::Memory64,
            _ => crate::hardware::device::BarKind::Memory32,
        };
        if handle.claim_bar(0, bar, 0x10000, bar_kind).is_err() {
            log::warn!("NVMe: BAR0 resource conflict");
            handle.fail();
            continue;
        }

        paging::ensure_identity_map_range(bar, 0x10000);
        if !paging::is_hhdm_range_mapped_now(bar, 0x10000) {
            log::warn!("NVMe: BAR0 not mapped");
            continue;
        }
        let registers = phys_to_virt(bar) as usize;
        let name = format!("nvme{}", i);

        match unsafe {
            NvmeController::new(
                registers,
                name.clone(),
                crate::hardware::iommu::Sbdf::new(
                    0,
                    pci_dev.address.bus,
                    pci_dev.address.device,
                    pci_dev.address.function,
                ),
            )
        } {
            Ok(mut controller) => {
                controller.set_irq_line(irq);
                NVME_IRQ_LINE.store(vector, Ordering::Relaxed);
                log::info!(
                    "NVMe: {} initialized, IRQ={} vector={:#x}",
                    name,
                    irq,
                    vector
                );
                NVME_CONTROLLERS
                    .lock()
                    .push(Arc::new(SpinLock::new(controller)));
                #[cfg(target_arch = "x86_64")]
                crate::arch::x86_64::idt::register_nvme_irq_vector(vector);
                let _ = handle.start();
            }
            Err(e) => {
                log::warn!("NVMe: Failed to initialize controller: {:?}", e);
                handle.fail();
            }
        }
    }

    NVME_INITIALIZED.store(true, Ordering::SeqCst);
    log::info!(
        "[NVMe] Found {} controller(s)",
        NVME_CONTROLLERS.lock().len()
    );
}

pub fn get_first_controller() -> Option<Arc<SpinLock<NvmeController>>> {
    NVME_CONTROLLERS.lock().first().cloned()
}

pub fn is_available() -> bool {
    NVME_INITIALIZED.load(Ordering::Relaxed) && !NVME_CONTROLLERS.lock().is_empty()
}

pub fn handle_interrupt() {
    if let Some(ctrl) = get_first_controller() {
        let controller = ctrl.lock();
        controller.handle_interrupt();
    }
}

pub fn list_controllers() -> Vec<String> {
    NVME_CONTROLLERS
        .lock()
        .iter()
        .map(|c| c.lock().name.clone())
        .collect()
}
