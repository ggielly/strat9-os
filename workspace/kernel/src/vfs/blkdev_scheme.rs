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

//! Block-device scheme : exposes raw disk devices under `/dev`.
//!
//! ## Namespace layout
//!
//! ```text
//! /dev/          : directory listing (this scheme root)
//! /dev/sda       : first SATA disk (AHCI port 0), raw byte-addressable
//! ```
//!
//! ## I/O model
//!
//! The AHCI driver operates on 512-byte sectors.  This scheme accepts
//! arbitrary byte offsets and lengths and performs the necessary
//! sector-aligned read/modify/write internally using a stack-allocated
//! 512-byte bounce buffer.
//!
//! ## VFS wiring
//!
//! `BlkDevScheme` implements the kernel `Scheme` trait so it can be mounted
//! with `vfs::mount::mount("/dev", Arc::new(BlkDevScheme))` during `vfs::init()`.
//!
//! ## Hardware-polled I/O
//!
//! `/dev/sda` implements the `Scheme` polled hooks on top of the AHCI polled
//! submit/poll path for sector-aligned Linux io_uring `IORING_SETUP_IOPOLL`
//! transfers with `O_DIRECT`. Other block devices (`/dev/vda`, `/dev/nvme0n1`)
//! keep the default `NotImplemented` and fail closed.

use alloc::{string::String, vec::Vec};

use crate::{
    hardware::storage::{
        ahci,
        virtio_block::{BlockDevice, BlockError, SECTOR_SIZE},
    },
    memory::{UserSliceRead, UserSliceWrite},
    syscall::error::SyscallError,
    vfs::scheme::{
        finalize_pseudo_stat, AsyncSubmitResult, DirEntry, FileFlags, FileStat, OpenFlags,
        OpenResult, PolledIoOutcome, Scheme, DEV_DEVFS, DT_BLK, DT_CHR,
    },
};

// ========== File-ID constants ==========

const FID_ROOT: u64 = 0;
const FID_SDA: u64 = 1;
const FID_VDA: u64 = 2;
const FID_NULL: u64 = 3;
const FID_ZERO: u64 = 4;
const FID_RANDOM: u64 = 5;
const FID_URANDOM: u64 = 6;
const FID_NVME0: u64 = 7;

const RDEV_NULL: u64 = (1u64 << 8) | 3;
const RDEV_ZERO: u64 = (1u64 << 8) | 5;
const RDEV_RANDOM: u64 = (1u64 << 8) | 8;
const RDEV_URANDOM: u64 = (1u64 << 8) | 9;
const RDEV_SDA: u64 = (8u64 << 8) | 0;
const RDEV_VDA: u64 = (254u64 << 8) | 0;
const RDEV_NVME0: u64 = (259u64 << 8) | 0;

// ========== xorshift64 fallback PRNG ====================================

/// Fill a device read buffer from the kernel entropy DRBG.
fn prng_fill(buf: &mut [u8]) {
    crate::entropy::fill_random(buf);
}

/// Byte size of a block device, saturating instead of wrapping.
fn device_bytes(sectors: u64) -> u64 {
    sectors
        .checked_mul(SECTOR_SIZE as u64)
        .unwrap_or(u64::MAX)
}

// ========== BlkDevScheme ==============================

/// Kernel scheme that serves raw block devices as files under `/dev`.
pub struct BlkDevScheme;

fn try_direct_async_request(offset: u64, len: usize) -> Option<(u64, u32)> {
    if len == 0 {
        return Some((offset / SECTOR_SIZE as u64, 0));
    }
    if offset % SECTOR_SIZE as u64 != 0 || len % SECTOR_SIZE != 0 {
        return None;
    }
    let lba = offset / SECTOR_SIZE as u64;
    let byte_count = u32::try_from(len).ok()?;
    Some((lba, byte_count))
}

/// Hardware-polled I/O is implemented for `/dev/sda` (AHCI) only.
/// Other block devices stay fail-closed via the default `NotImplemented`.
fn polled_sda_io(
    file_id: u64,
    offset: u64,
    user_buf_vaddr: u64,
    len: usize,
    write: bool,
) -> Result<PolledIoOutcome, SyscallError> {
    if file_id != FID_SDA {
        return Err(SyscallError::NotImplemented);
    }
    let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
    if len == 0 {
        return Ok(PolledIoOutcome::Completed(0));
    }
    let (lba, byte_count) =
        try_direct_async_request(offset, len).ok_or(SyscallError::InvalidArgument)?;
    let sectors = byte_count as u64 / SECTOR_SIZE as u64;
    if lba
        .checked_add(sectors)
        .map_or(true, |end| end > dev.sector_count())
    {
        return Err(SyscallError::InvalidArgument);
    }
    let port_idx = dev.first_port_num().ok_or(SyscallError::BadHandle)?;
    match ahci::submit_polled_storage_op(
        port_idx,
        lba,
        byte_count,
        user_buf_vaddr,
        write,
    ) {
        Ok(()) => Ok(PolledIoOutcome::InFlight(port_idx as u64)),
        Err(ahci::AhciError::Busy) => Err(SyscallError::Again),
        Err(ahci::AhciError::InvalidUserBuffer) => Err(SyscallError::Fault),
        Err(ahci::AhciError::InvalidSector) => Err(SyscallError::InvalidArgument),
        Err(_) => Err(SyscallError::IoError),
    }
}

impl BlkDevScheme {
    /// Creates a new instance.
    pub fn new() -> Self {
        BlkDevScheme
    }
}

impl Scheme for BlkDevScheme {
    //  open ========================================

    /// Performs the open operation.
    fn open(&self, path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        match path.trim_start_matches('/') {
            "" => {
                // Root directory
                Ok(OpenResult {
                    file_id: FID_ROOT,
                    size: None,
                    flags: FileFlags::DIRECTORY,
                })
            }
            "sda" => {
                let dev = ahci::get_device().ok_or(SyscallError::NotFound)?;
                Ok(OpenResult {
                    file_id: FID_SDA,
                    size: Some(device_bytes(dev.sector_count())),
                    flags: FileFlags::DEVICE,
                })
            }
            "vda" => {
                let dev = crate::hardware::storage::virtio_block::get_device()
                    .ok_or(SyscallError::NotFound)?;
                Ok(OpenResult {
                    file_id: FID_VDA,
                    size: Some(device_bytes(dev.sector_count())),
                    flags: FileFlags::DEVICE,
                })
            }
            "nvme0n1" => {
                let dev = NvmeBlockDevice::first().ok_or(SyscallError::NotFound)?;
                Ok(OpenResult {
                    file_id: FID_NVME0,
                    size: Some(dev.bytes()),
                    flags: FileFlags::DEVICE,
                })
            }
            "null" => Ok(OpenResult {
                file_id: FID_NULL,
                size: Some(0),
                flags: FileFlags::DEVICE,
            }),
            "zero" => Ok(OpenResult {
                file_id: FID_ZERO,
                size: None,
                flags: FileFlags::DEVICE,
            }),
            "random" => Ok(OpenResult {
                file_id: FID_RANDOM,
                size: None,
                flags: FileFlags::DEVICE,
            }),
            "urandom" => Ok(OpenResult {
                file_id: FID_URANDOM,
                size: None,
                flags: FileFlags::DEVICE,
            }),
            _ => Err(SyscallError::NotFound),
        }
    }

    //  read ========================================

    /// Performs the read operation.
    fn read(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        match file_id {
            FID_ROOT => {
                let mut listing = String::new();
                listing.push_str("null\nurandom\nzero\nrandom\n");
                if ahci::get_device().is_some() {
                    listing.push_str("sda\n");
                }
                if crate::hardware::storage::virtio_block::get_device().is_some() {
                    listing.push_str("vda\n");
                }
                let bytes = listing.as_bytes();
                let start = offset as usize;
                if start >= bytes.len() {
                    return Ok(0);
                }
                let n = (bytes.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&bytes[start..start + n]);
                Ok(n)
            }
            FID_NULL => Ok(0),
            FID_ZERO => {
                buf.fill(0);
                Ok(buf.len())
            }
            FID_RANDOM | FID_URANDOM => {
                prng_fill(buf);
                Ok(buf.len())
            }
            FID_SDA => {
                let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
                sector_read(dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            FID_VDA => {
                let dev = crate::hardware::storage::virtio_block::get_device()
                    .ok_or(SyscallError::BadHandle)?;
                sector_read(dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            FID_NVME0 => {
                let dev = nvme_device()?;
                sector_read(&dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            _ => Err(SyscallError::BadHandle),
        }
    }

    //  write ========================================

    /// Performs the write operation.
    fn write(&self, file_id: u64, offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        match file_id {
            FID_NULL => Ok(buf.len()),
            FID_ZERO | FID_RANDOM | FID_URANDOM => Err(SyscallError::PermissionDenied),
            FID_SDA => {
                let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
                sector_write(dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            FID_VDA => {
                let dev = crate::hardware::storage::virtio_block::get_device()
                    .ok_or(SyscallError::BadHandle)?;
                sector_write(dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            FID_NVME0 => {
                let dev = nvme_device()?;
                sector_write(&dev, offset, buf).map_err(|_| SyscallError::IoError)
            }
            _ => Err(SyscallError::PermissionDenied),
        }
    }

    //  close ========================================

    /// Performs the close operation.
    fn close(&self, _file_id: u64) -> Result<(), SyscallError> {
        Ok(()) // stateless: nothing to clean up
    }

    /// AHCI direct async path for the native `async_io` ring. Linux io_uring
    /// IOPOLL hardware polling uses `polled_read`/`polled_write` below (AHCI
    /// only); other schemes fail closed via the trait defaults.
    fn async_read(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
        ring_id: u64,
        user_data: u64,
    ) -> Result<AsyncSubmitResult, SyscallError> {
        if file_id == FID_SDA {
            let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
            if let Some((lba, byte_count)) = try_direct_async_request(offset, len) {
                let sectors = byte_count as u64 / SECTOR_SIZE as u64;
                if lba
                    .checked_add(sectors)
                    .is_some_and(|end| end <= dev.sector_count())
                {
                    let port_idx = dev.first_port_num().ok_or(SyscallError::BadHandle)?;
                    ahci::submit_async_storage_op(
                        port_idx,
                        lba,
                        byte_count,
                        user_buf_vaddr,
                        false,
                        ring_id,
                        user_data,
                    )
                    .map_err(|_| SyscallError::IoError)?;
                    return Ok(AsyncSubmitResult::InFlight);
                }
            }
        }

        // Guard against userspace-controlled sizes causing kernel OOM.
        const MAX_SYNC_FALLBACK_LEN: usize = 4 * 1024 * 1024; // 4 MiB
        if len > MAX_SYNC_FALLBACK_LEN {
            return Err(SyscallError::InvalidArgument);
        }
        let user_buf = UserSliceWrite::new(user_buf_vaddr, len)?;
        let mut kernel_buf = alloc::vec::Vec::new();
        kernel_buf
            .try_reserve_exact(len)
            .map_err(|_| SyscallError::OutOfMemory)?;
        kernel_buf.resize(len, 0);
        let n = self.read(file_id, offset, &mut kernel_buf)?;
        user_buf.copy_from(&kernel_buf[..n]);
        Ok(AsyncSubmitResult::Completed(n as i32))
    }

    fn async_write(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
        ring_id: u64,
        user_data: u64,
    ) -> Result<AsyncSubmitResult, SyscallError> {
        if file_id == FID_SDA {
            let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
            if let Some((lba, byte_count)) = try_direct_async_request(offset, len) {
                let sectors = byte_count as u64 / SECTOR_SIZE as u64;
                if lba
                    .checked_add(sectors)
                    .is_some_and(|end| end <= dev.sector_count())
                {
                    let port_idx = dev.first_port_num().ok_or(SyscallError::BadHandle)?;
                    ahci::submit_async_storage_op(
                        port_idx,
                        lba,
                        byte_count,
                        user_buf_vaddr,
                        true,
                        ring_id,
                        user_data,
                    )
                    .map_err(|_| SyscallError::IoError)?;
                    return Ok(AsyncSubmitResult::InFlight);
                }
            }
        }

        // Guard against userspace-controlled sizes causing kernel OOM.
        const MAX_SYNC_FALLBACK_LEN: usize = 4 * 1024 * 1024; // 4 MiB
        if len > MAX_SYNC_FALLBACK_LEN {
            return Err(SyscallError::InvalidArgument);
        }
        let user_buf = UserSliceRead::new(user_buf_vaddr, len)?;
        let kernel_buf = user_buf.read_to_vec()?;
        let n = self.write(file_id, offset, &kernel_buf)?;
        Ok(AsyncSubmitResult::Completed(n as i32))
    }

    //  hardware-polled I/O (Linux io_uring IORING_SETUP_IOPOLL) ============

    fn polled_read(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
    ) -> Result<PolledIoOutcome, SyscallError> {
        polled_sda_io(file_id, offset, user_buf_vaddr, len, false)
    }

    fn polled_write(
        &self,
        file_id: u64,
        offset: u64,
        user_buf_vaddr: u64,
        len: usize,
    ) -> Result<PolledIoOutcome, SyscallError> {
        polled_sda_io(file_id, offset, user_buf_vaddr, len, true)
    }

    fn poll_polled_io(&self, token: u64) -> Result<Option<i32>, SyscallError> {
        let port = u8::try_from(token).map_err(|_| SyscallError::InvalidArgument)?;
        ahci::poll_polled_storage_op(port).map_err(|e| match e {
            ahci::AhciError::NoPolledOp | ahci::AhciError::NoPort => SyscallError::BadHandle,
            _ => SyscallError::IoError,
        })
    }

    //  size ========================================

    /// Performs the size operation.
    fn size(&self, file_id: u64) -> Result<u64, SyscallError> {
        if file_id == FID_SDA {
            let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
            return Ok(device_bytes(dev.sector_count()));
        }
        if file_id == FID_VDA {
            let dev = crate::hardware::storage::virtio_block::get_device()
                .ok_or(SyscallError::BadHandle)?;
            return Ok(device_bytes(dev.sector_count()));
        }
        if file_id == FID_NVME0 {
            return Ok(nvme_device()?.bytes());
        }
        Err(SyscallError::BadHandle)
    }

    //  sync ========================================

    /// Flushes the underlying device's volatile write cache.
    ///
    /// Character devices (`null`, `zero`, `random`, `urandom`) have no cache
    /// and succeed immediately. Block devices forward to the driver's real
    /// flush command and propagate failures, so `fsync(/dev/sda)` is now
    /// meaningful.
    fn sync(&self, file_id: u64) -> Result<(), SyscallError> {
        match file_id {
            FID_SDA => ahci::get_device()
                .ok_or(SyscallError::BadHandle)?
                .flush()
                .map_err(|_| SyscallError::IoError),
            FID_VDA => crate::hardware::storage::virtio_block::get_device()
                .ok_or(SyscallError::BadHandle)?
                .flush()
                .map_err(|_| SyscallError::IoError),
            FID_NVME0 => {
                let dev = nvme_device()?;
                dev.flush().map_err(|_| SyscallError::IoError)
            }
            FID_NULL | FID_ZERO | FID_RANDOM | FID_URANDOM | FID_ROOT => Ok(()),
            _ => Err(SyscallError::BadHandle),
        }
    }

    //  stat ========================================

    /// Performs the stat operation.
    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        match file_id {
            FID_ROOT => Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: FID_ROOT,
                    st_mode: 0o040_755,
                    st_nlink: 2,
                    st_size: 0,
                    st_blksize: SECTOR_SIZE as u64,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_DEVFS,
                0,
            )),
            FID_NULL => Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: FID_NULL,
                    st_mode: 0o020_666,
                    st_nlink: 1,
                    st_size: 0,
                    st_blksize: 1,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_DEVFS,
                RDEV_NULL,
            )),
            FID_ZERO => Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: FID_ZERO,
                    st_mode: 0o020_444,
                    st_nlink: 1,
                    st_size: 0,
                    st_blksize: 1,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_DEVFS,
                RDEV_ZERO,
            )),
            FID_RANDOM => Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: FID_RANDOM,
                    st_mode: 0o020_444,
                    st_nlink: 1,
                    st_size: 0,
                    st_blksize: 1,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_DEVFS,
                RDEV_RANDOM,
            )),
            FID_URANDOM => Ok(finalize_pseudo_stat(
                FileStat {
                    st_ino: FID_URANDOM,
                    st_mode: 0o020_444,
                    st_nlink: 1,
                    st_size: 0,
                    st_blksize: 1,
                    st_blocks: 0,
                    ..FileStat::zeroed()
                },
                DEV_DEVFS,
                RDEV_URANDOM,
            )),
            FID_SDA => {
                let dev = ahci::get_device().ok_or(SyscallError::BadHandle)?;
                let size = device_bytes(dev.sector_count());
                Ok(finalize_pseudo_stat(
                    FileStat {
                        st_ino: FID_SDA,
                        st_mode: 0o060_660, // brw-rw---- (block device)
                        st_nlink: 1,
                        st_size: size,
                        st_blksize: SECTOR_SIZE as u64,
                        st_blocks: dev.sector_count(),
                        ..FileStat::zeroed()
                    },
                    DEV_DEVFS,
                    RDEV_SDA,
                ))
            }
            FID_VDA => {
                let dev = crate::hardware::storage::virtio_block::get_device()
                    .ok_or(SyscallError::BadHandle)?;
                let size = device_bytes(dev.sector_count());
                Ok(finalize_pseudo_stat(
                    FileStat {
                        st_ino: FID_VDA,
                        st_mode: 0o060_660,
                        st_nlink: 1,
                        st_size: size,
                        st_blksize: SECTOR_SIZE as u64,
                        st_blocks: dev.sector_count(),
                        ..FileStat::zeroed()
                    },
                    DEV_DEVFS,
                    RDEV_VDA,
                ))
            }
            FID_NVME0 => {
                let dev = nvme_device()?;
                let size = dev.bytes();
                Ok(finalize_pseudo_stat(
                    FileStat {
                        st_ino: FID_NVME0,
                        st_mode: 0o060_660,
                        st_nlink: 1,
                        st_size: size,
                        st_blksize: SECTOR_SIZE as u64,
                        st_blocks: dev.sector_count(),
                        ..FileStat::zeroed()
                    },
                    DEV_DEVFS,
                    RDEV_NVME0,
                ))
            }
            _ => Err(SyscallError::BadHandle),
        }
    }

    //  readdir ==============================

    /// Performs the readdir operation.
    fn readdir(&self, file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        if file_id != FID_ROOT {
            return Err(SyscallError::InvalidArgument);
        }
        let mut entries = Vec::new();
        entries.push(DirEntry {
            ino: FID_NULL,
            file_type: DT_CHR,
            name: String::from("null"),
        });
        entries.push(DirEntry {
            ino: FID_ZERO,
            file_type: DT_CHR,
            name: String::from("zero"),
        });
        entries.push(DirEntry {
            ino: FID_RANDOM,
            file_type: DT_CHR,
            name: String::from("random"),
        });
        entries.push(DirEntry {
            ino: FID_URANDOM,
            file_type: DT_CHR,
            name: String::from("urandom"),
        });
        if ahci::get_device().is_some() {
            entries.push(DirEntry {
                ino: FID_SDA,
                file_type: DT_BLK,
                name: String::from("sda"),
            });
        }
        if crate::hardware::storage::virtio_block::get_device().is_some() {
            entries.push(DirEntry {
                ino: FID_VDA,
                file_type: DT_BLK,
                name: String::from("vda"),
            });
        }
        if NvmeBlockDevice::first().is_some() {
            entries.push(DirEntry {
                ino: FID_NVME0,
                file_type: DT_BLK,
                name: String::from("nvme0n1"),
            });
        }
        Ok(entries)
    }
}

// ========== NVMe adapter ==============================================

/// Exposes the first NVMe namespace through the kernel [`BlockDevice`] trait,
/// so `/dev/nvme0n1` reuses the exact same byte-offset/partial-sector helpers
/// as AHCI and virtio-blk instead of duplicating a second I/O path.
struct NvmeBlockDevice {
    controller:
        alloc::sync::Arc<crate::sync::SpinLock<crate::hardware::storage::nvme::NvmeController>>,
    nsid: u32,
    /// Size in 512-byte sectors, independent of the namespace LBA size.
    sectors: u64,
}

impl NvmeBlockDevice {
    /// Builds the adapter for namespace 0 of the first controller, if any.
    fn first() -> Option<Self> {
        let controller = crate::hardware::storage::nvme::get_first_controller()?;
        let (nsid, block_size, blocks) = {
            let guard = controller.lock();
            let namespace = guard.get_namespace(0)?;
            (namespace.nsid, namespace.block_size, namespace.size)
        };
        if block_size == 0 {
            return None;
        }
        let bytes = blocks.checked_mul(block_size as u64)?;
        Some(Self {
            controller,
            nsid,
            sectors: bytes / SECTOR_SIZE as u64,
        })
    }

    fn bytes(&self) -> u64 {
        self.sectors * SECTOR_SIZE as u64
    }

    fn read_bytes(&self, offset: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(BlockError::InvalidSector)?;
        if end > self.bytes() {
            return Err(BlockError::InvalidSector);
        }
        self.controller
            .lock()
            .read_bytes(self.nsid, offset, buf)
            .map_err(|_| BlockError::IoError)
    }

    fn write_bytes(&self, offset: u64, data: &[u8]) -> Result<(), BlockError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(BlockError::InvalidSector)?;
        if end > self.bytes() {
            return Err(BlockError::InvalidSector);
        }
        self.controller
            .lock()
            .write_bytes(self.nsid, offset, data)
            .map_err(|_| BlockError::IoError)
    }
}

impl BlockDevice for NvmeBlockDevice {
    fn read_sector(&self, sector: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        if buf.len() < SECTOR_SIZE {
            return Err(BlockError::BufferTooSmall);
        }
        let offset = sector
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(BlockError::InvalidSector)?;
        self.read_bytes(offset, &mut buf[..SECTOR_SIZE])
    }

    fn write_sector(&self, sector: u64, buf: &[u8]) -> Result<(), BlockError> {
        if buf.len() < SECTOR_SIZE {
            return Err(BlockError::BufferTooSmall);
        }
        let offset = sector
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(BlockError::InvalidSector)?;
        self.write_bytes(offset, &buf[..SECTOR_SIZE])
    }

    fn read_sectors(&self, sector: u64, count: u16, buf: &mut [u8]) -> Result<(), BlockError> {
        let nbytes = (count as usize) * SECTOR_SIZE;
        if buf.len() < nbytes {
            return Err(BlockError::BufferTooSmall);
        }
        let offset = sector
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(BlockError::InvalidSector)?;
        self.read_bytes(offset, &mut buf[..nbytes])
    }

    fn write_sectors(&self, sector: u64, count: u16, buf: &[u8]) -> Result<(), BlockError> {
        let nbytes = (count as usize) * SECTOR_SIZE;
        if buf.len() < nbytes {
            return Err(BlockError::BufferTooSmall);
        }
        let offset = sector
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(BlockError::InvalidSector)?;
        self.write_bytes(offset, &buf[..nbytes])
    }

    fn sector_count(&self) -> u64 {
        self.sectors
    }

    fn flush(&self) -> Result<(), BlockError> {
        self.controller
            .lock()
            .flush(self.nsid)
            .map_err(|_| BlockError::IoError)
    }
}

fn nvme_device() -> Result<NvmeBlockDevice, SyscallError> {
    NvmeBlockDevice::first().ok_or(SyscallError::BadHandle)
}

// ========== Byte-offset <-> sector I/O helpers ======================================================

/// Read `buf.len()` bytes from the block device starting at byte `offset`.
///
/// For aligned multi-sector ranges, uses the bulk `read_sectors` method to
/// submit a single I/O command.  Partial starts/ends fall back to per-sector
/// reads with a 512-byte bounce buffer.
fn sector_read<D: BlockDevice>(dev: &D, offset: u64, buf: &mut [u8]) -> Result<usize, BlockError> {
    let total = buf.len();
    if total == 0 {
        return Ok(0);
    }

    let disk_size = device_bytes(BlockDevice::sector_count(dev));
    if offset >= disk_size {
        return Ok(0); // EOF
    }

    let end = offset.saturating_add(total as u64).min(disk_size);
    let mut buf_pos: usize = 0;
    let mut byte_off: u64 = offset;

    while byte_off < end {
        let sector = byte_off / SECTOR_SIZE as u64;
        let sector_off = (byte_off % SECTOR_SIZE as u64) as usize;
        let remaining = (end - byte_off) as usize;

        // If this is a full-sector-aligned chunk of 2+ sectors, use the bulk path.
        if sector_off == 0 && remaining >= SECTOR_SIZE * 2 {
            let count = (remaining / SECTOR_SIZE).min(u16::MAX as usize) as u16;
            let nbytes = (count as usize) * SECTOR_SIZE;
            dev.read_sectors(sector, count, &mut buf[buf_pos..buf_pos + nbytes])?;
            buf_pos += nbytes;
            byte_off += nbytes as u64;
        } else {
            // Partial or single-sector: fall back to the 512-byte bounce path.
            let available = (SECTOR_SIZE - sector_off).min(remaining);

            let mut tmp = [0u8; SECTOR_SIZE];
            dev.read_sector(sector, &mut tmp)?;

            buf[buf_pos..buf_pos + available]
                .copy_from_slice(&tmp[sector_off..sector_off + available]);

            buf_pos += available;
            byte_off += available as u64;
        }
    }

    Ok(buf_pos)
}

/// Write `data` bytes to the block device starting at byte `offset`.
///
/// For aligned multi-sector ranges, uses the bulk `write_sectors` method.
/// Partial-sector writes fall back to read-modify-write.
fn sector_write<D: BlockDevice>(dev: &D, offset: u64, data: &[u8]) -> Result<usize, BlockError> {
    let total = data.len();
    if total == 0 {
        return Ok(0);
    }

    let disk_size = device_bytes(BlockDevice::sector_count(dev));
    if offset >= disk_size {
        return Err(BlockError::InvalidSector);
    }
    let end = offset.saturating_add(total as u64).min(disk_size);

    let mut data_pos: usize = 0;
    let mut byte_off: u64 = offset;

    while data_pos < total && byte_off < end {
        let sector = byte_off / SECTOR_SIZE as u64;
        let sector_off = (byte_off % SECTOR_SIZE as u64) as usize;
        let remaining = (end - byte_off) as usize;

        // Bulk path: full-sector-aligned chunk of 2+ sectors. `remaining`
        // must be used here (not a single-sector slice) or large aligned
        // writes degrade to one I/O per 512 bytes.
        if sector_off == 0 && remaining >= SECTOR_SIZE * 2 {
            let count = (remaining / SECTOR_SIZE).min(u16::MAX as usize) as u16;
            let nbytes = count as usize * SECTOR_SIZE;
            if data_pos + nbytes > total {
                break;
            }
            dev.write_sectors(sector, count, &data[data_pos..data_pos + nbytes])?;
            data_pos += nbytes;
            byte_off += nbytes as u64;
        } else {
            // Partial / single-sector: read-modify-write with a 512-byte bounce.
            let to_write = (SECTOR_SIZE - sector_off).min(remaining);
            let mut tmp = [0u8; SECTOR_SIZE];
            if sector_off != 0 || to_write != SECTOR_SIZE {
                dev.read_sector(sector, &mut tmp)?;
            }

            tmp[sector_off..sector_off + to_write]
                .copy_from_slice(&data[data_pos..data_pos + to_write]);
            dev.write_sector(sector, &tmp)?;

            data_pos += to_write;
            byte_off += to_write as u64;
        }
    }

    Ok(data_pos)
}

#[cfg(test)]
mod tests {
    use super::try_direct_async_request;

    #[test]
    fn direct_async_request_requires_sector_alignment() {
        assert_eq!(try_direct_async_request(0, 512), Some((0, 512)));
        assert_eq!(try_direct_async_request(512, 1024), Some((1, 1024)));
        assert_eq!(try_direct_async_request(1, 512), None);
        assert_eq!(try_direct_async_request(0, 513), None);
    }
}
