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

// Legacy ATA/IDE Driver (PIOS and DMA)
// Reference: ATA/ATAPI-7 Specification

use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};
use spin::Mutex;

use super::virtio_block::{BlockDevice, BlockError, SECTOR_SIZE};

const ATA_PRIMARY_IO: u16 = 0x1F0;
const ATA_SECONDARY_IO: u16 = 0x170;

#[allow(dead_code)]
const ATA_REG_DATA: usize = 0;
#[allow(dead_code)]
const ATA_REG_ERROR: usize = 1;
const ATA_REG_SECCOUNT: usize = 2;
const ATA_REG_LBA_LOW: usize = 3;
const ATA_REG_LBA_MID: usize = 4;
const ATA_REG_LBA_HIGH: usize = 5;
const ATA_REG_DEVICE: usize = 6;
const ATA_REG_STATUS: usize = 7;
const ATA_REG_COMMAND: usize = 7;

const ATA_SR_BSY: u8 = 0x80;
#[allow(dead_code)]
const ATA_SR_DRDY: u8 = 0x40;
const ATA_SR_DRQ: u8 = 0x08;
const ATA_SR_ERR: u8 = 0x01;

const ATA_CMD_IDENTIFY: u8 = 0xEC;
const ATA_CMD_FLUSH_CACHE: u8 = 0xE7;

const ATA_DEVICE_MASTER: u8 = 0xA0;
const ATA_DEVICE_SLAVE: u8 = 0xB0;
const ATA_DEVICE_LBA: u8 = 0x40;

/// Budget for one status poll, in TSC ticks (~1 ms at 1 GHz).
///
/// Probing an empty channel reads 0xFF forever, so this bounds the wasted
/// wall-clock time rather than the iteration count.
const POLL_TIMEOUT_TSC: u64 = 2_000_000;

#[derive(Clone)]
pub struct AtaChannel {
    io_base: u16,
    #[allow(dead_code)]
    control_base: u16,
    bus: u8,
    /// Serialises PIO register sequences shared by master/slave on one bus.
    io_lock: Arc<crate::sync::BlockingMutex>,
}

impl AtaChannel {
    /// Creates a new instance.
    fn new(io_base: u16, bus: u8) -> Self {
        Self {
            io_base,
            control_base: io_base + 0x206,
            bus,
            io_lock: Arc::new(crate::sync::BlockingMutex::new()),
        }
    }

    /// Performs the read8 operation.
    fn read8(&self, offset: usize) -> u8 {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset as u16)
                .read()
        }
    }

    /// Performs the write8 operation.
    fn write8(&self, offset: usize, value: u8) {
        unsafe {
            crate::x86_crate_shim::instructions::port::Port::new(self.io_base + offset as u16)
                .write(value)
        }
    }

    /// Performs the read16 operation.
    fn read16(&self) -> u16 {
        unsafe { crate::x86_crate_shim::instructions::port::Port::new(self.io_base).read() }
    }

    /// Performs the write16 operation.
    fn write16(&self, value: u16) {
        unsafe { crate::x86_crate_shim::instructions::port::Port::new(self.io_base).write(value) }
    }

    /// Performs the wait ready operation.
    fn wait_ready(&self) -> Result<(), &'static str> {
        let deadline = self.poll_deadline();
        loop {
            let status = self.read8(ATA_REG_STATUS);
            if (status & ATA_SR_BSY) == 0 {
                return Ok(());
            }
            if crate::arch::rdtsc() >= deadline {
                return Err("ATA timeout");
            }
            core::hint::spin_loop();
        }
    }

    /// Performs the wait drq operation.
    fn wait_drq(&self) -> Result<(), &'static str> {
        let deadline = self.poll_deadline();
        loop {
            let status = self.read8(ATA_REG_STATUS);
            if (status & ATA_SR_DRQ) != 0 {
                return Ok(());
            }
            if (status & ATA_SR_ERR) != 0 {
                return Err("ATA error");
            }
            if crate::arch::rdtsc() >= deadline {
                return Err("ATA timeout");
            }
            core::hint::spin_loop();
        }
    }

    /// Deadline for one status poll, in TSC ticks.
    ///
    /// A fixed iteration count cannot work here: the probe runs on ports with
    /// no device behind them, so every wait burns its whole budget. A cycle
    /// budget keeps the wall-clock cost constant across CPU speeds.
    fn poll_deadline(&self) -> u64 {
        crate::arch::rdtsc().wrapping_add(POLL_TIMEOUT_TSC)
    }

    /// Performs the select device operation.
    fn select_device(&self, device: u8, lba: u64) {
        // Bit 4 selects master (0) / slave (1); low nibble is LBA[27:24].
        let device_reg = (device & 0xF0) | ATA_DEVICE_LBA | ((lba >> 24) & 0x0F) as u8;
        self.write8(ATA_REG_DEVICE, device_reg);
        self.read8(ATA_REG_STATUS);
        for _ in 0..4 {
            core::hint::spin_loop();
        }
    }

    /// Performs the identify operation.
    fn identify(&self, device: u8) -> Option<AtaDriveInfo> {
        let _guard = self.io_lock.lock();
        self.select_device(device, 0);
        self.write8(ATA_REG_SECCOUNT, 0);
        self.write8(ATA_REG_LBA_LOW, 0);
        self.write8(ATA_REG_LBA_MID, 0);
        self.write8(ATA_REG_LBA_HIGH, 0);
        self.write8(ATA_REG_COMMAND, ATA_CMD_IDENTIFY);

        let status = self.read8(ATA_REG_STATUS);
        if status == 0 {
            return None;
        }

        if let Err(_) = self.wait_ready() {
            return None;
        }

        if let Err(_) = self.wait_drq() {
            return None;
        }

        let mut buffer = [0u16; 256];
        for i in 0..256 {
            buffer[i] = self.read16();
        }

        let serial = Self::decode_identify_string(&buffer, 10, 20);
        let model = Self::decode_identify_string(&buffer, 27, 54);
        let capacity = (buffer[60] as u64) | ((buffer[61] as u64) << 16);
        // LBA28 commands address at most 2^28 sectors.
        let capacity = capacity.min(1u64 << 28);

        Some(AtaDriveInfo {
            model,
            serial,
            capacity,
        })
    }

    /// Performs the decode identify string operation.
    fn decode_identify_string(buffer: &[u16], start: usize, end: usize) -> String {
        use alloc::string::String;
        let mut s = String::new();
        for i in start..end {
            if i < buffer.len() {
                let c = buffer[i];
                let hi = (c >> 8) as u8;
                let lo = (c & 0xFF) as u8;
                if hi != 0 {
                    s.push(hi as char);
                }
                if lo != 0 {
                    s.push(lo as char);
                }
            }
        }
        s
    }

    /// Reads sector pio.
    fn read_sector_pio(&self, device: u8, lba: u64, buffer: &mut [u8]) -> Result<(), &'static str> {
        if buffer.len() < SECTOR_SIZE {
            return Err("Buffer too small");
        }
        if lba > 0x0FFF_FFFF {
            return Err("LBA out of LBA28 range");
        }
        let _guard = self.io_lock.lock();

        self.wait_ready()?;
        self.select_device(device, lba);

        self.write8(ATA_REG_SECCOUNT, 1);
        self.write8(ATA_REG_LBA_LOW, (lba & 0xFF) as u8);
        self.write8(ATA_REG_LBA_MID, ((lba >> 8) & 0xFF) as u8);
        self.write8(ATA_REG_LBA_HIGH, ((lba >> 16) & 0xFF) as u8);

        // 0x20 = READ SECTORS (LBA28 PIO).
        self.write8(ATA_REG_COMMAND, 0x20);
        self.wait_drq()?;

        let buf_ptr = buffer.as_mut_ptr() as *mut u16;
        for i in 0..256 {
            unsafe {
                let word = self.read16();
                core::ptr::write_unaligned(buf_ptr.add(i), word);
            }
        }

        self.wait_ready()?;
        if self.read8(ATA_REG_STATUS) & ATA_SR_ERR != 0 {
            return Err("ATA read error");
        }
        Ok(())
    }

    /// Writes sector pio.
    fn write_sector_pio(&self, device: u8, lba: u64, buffer: &[u8]) -> Result<(), &'static str> {
        if buffer.len() < SECTOR_SIZE {
            return Err("Buffer too small");
        }
        if lba > 0x0FFF_FFFF {
            return Err("LBA out of LBA28 range");
        }
        let _guard = self.io_lock.lock();

        self.wait_ready()?;
        self.select_device(device, lba);

        self.write8(ATA_REG_SECCOUNT, 1);
        self.write8(ATA_REG_LBA_LOW, (lba & 0xFF) as u8);
        self.write8(ATA_REG_LBA_MID, ((lba >> 8) & 0xFF) as u8);
        self.write8(ATA_REG_LBA_HIGH, ((lba >> 16) & 0xFF) as u8);

        // 0x30 = WRITE SECTORS (LBA28 PIO).
        self.write8(ATA_REG_COMMAND, 0x30);
        self.wait_drq()?;

        let buf_ptr = buffer.as_ptr() as *const u16;
        for i in 0..256 {
            unsafe {
                let word = core::ptr::read_unaligned(buf_ptr.add(i));
                self.write16(word);
            }
        }

        self.wait_ready()?;
        if self.read8(ATA_REG_STATUS) & ATA_SR_ERR != 0 {
            return Err("ATA write error");
        }
        Ok(())
    }

    /// Flushes the drive's volatile write cache (`FLUSH CACHE`, 0xE7).
    ///
    /// Commands are only accepted when the drive is not busy, and completion
    /// is not reported until the status register clears BSY without ERR.
    fn flush_cache(&self, device: u8) -> Result<(), &'static str> {
        let _guard = self.io_lock.lock();
        self.wait_ready()?;
        self.select_device(device, 0);
        self.write8(ATA_REG_COMMAND, ATA_CMD_FLUSH_CACHE);
        self.wait_ready()?;
        if (self.read8(ATA_REG_STATUS) & ATA_SR_ERR) != 0 {
            return Err("ATA flush error");
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct AtaDriveInfo {
    pub model: String,
    pub serial: String,
    pub capacity: u64,
}

pub struct AtaDrive {
    channel: AtaChannel,
    device: u8,
    info: AtaDriveInfo,
    #[allow(dead_code)]
    name: String,
}

unsafe impl Send for AtaDrive {}
unsafe impl Sync for AtaDrive {}

impl AtaDrive {
    /// Creates a new instance.
    pub fn new(channel: AtaChannel, device: u8) -> Option<Self> {
        let info = channel.identify(device)?;
        let name = format!(
            "ata{}_{}",
            channel.bus,
            if device == ATA_DEVICE_MASTER {
                "master"
            } else {
                "slave"
            }
        );
        Some(Self {
            channel,
            device,
            info,
            name,
        })
    }

    /// Performs the info operation.
    pub fn info(&self) -> &AtaDriveInfo {
        &self.info
    }
}

impl BlockDevice for AtaDrive {
    /// Reads sector.
    fn read_sector(&self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if sector >= self.info.capacity {
            return Err(BlockError::InvalidSector);
        }
        self.channel
            .read_sector_pio(self.device, sector, buf)
            .map_err(|_| BlockError::IoError)
    }

    /// Writes sector.
    fn write_sector(&self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if sector >= self.info.capacity {
            return Err(BlockError::InvalidSector);
        }
        self.channel
            .write_sector_pio(self.device, sector, buf)
            .map_err(|_| BlockError::IoError)
    }

    /// Performs the sector count operation.
    fn sector_count(&self) -> u64 {
        self.info.capacity
    }

    /// Flushes the drive's volatile write cache (`FLUSH CACHE`, 0xE7).
    fn flush(&self) -> Result<(), BlockError> {
        self.channel
            .flush_cache(self.device)
            .map_err(|_| BlockError::IoError)
    }
}

static ATA_DRIVES: Mutex<Vec<Arc<AtaDrive>>> = Mutex::new(Vec::new());
static ATA_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the init operation.
///
/// Idempotent: `hardware::init()` and the component graph both call this, and
/// a second probe would re-pay the full timeout cost on empty channels.
pub fn init() {
    if ATA_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }
    log::info!("[ATA] Scanning for legacy ATA/IDE devices...");

    let channels = [
        AtaChannel::new(ATA_PRIMARY_IO, 0),
        AtaChannel::new(ATA_SECONDARY_IO, 1),
    ];

    for channel in &channels {
        for device in [ATA_DEVICE_MASTER, ATA_DEVICE_SLAVE] {
            if let Some(drive) = AtaDrive::new(channel.clone(), device) {
                log::info!(
                    "ATA: Found drive on bus{} device{}: {} ({} sectors)",
                    channel.bus,
                    if device == ATA_DEVICE_MASTER {
                        "master"
                    } else {
                        "slave"
                    },
                    drive.info().model,
                    drive.info().capacity
                );
                ATA_DRIVES.lock().push(Arc::new(drive));
            }
        }
    }

    ATA_INITIALIZED.store(true, Ordering::SeqCst);
    log::info!("[ATA] Found {} drive(s)", ATA_DRIVES.lock().len());
}

/// Returns drive.
pub fn get_drive(index: usize) -> Option<Arc<AtaDrive>> {
    ATA_DRIVES.lock().get(index).cloned()
}

/// Returns first drive.
pub fn get_first_drive() -> Option<Arc<AtaDrive>> {
    ATA_DRIVES.lock().first().cloned()
}

/// Returns whether available.
pub fn is_available() -> bool {
    ATA_INITIALIZED.load(Ordering::Relaxed)
}
