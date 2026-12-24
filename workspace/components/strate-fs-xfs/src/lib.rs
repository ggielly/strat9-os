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

#![no_std]

extern crate alloc;

use alloc::sync::Arc;
use strate_fs_abstraction::{VfsDirEntry, VfsFileInfo, VfsFileSystem};
use strat9_components_api::{
    BlockDevice, FileHandle, FileStat, FileSystem, FileType, FsError, FsResult,
};
use xfs_rs::{
    extent::Extent,
    Inode, Superblock,
};

pub struct XfsDriver {
    device: Arc<dyn BlockDevice>,
    superblock: Superblock,
    root_inode: u64,
}

impl XfsDriver {
    /// Creates a new instance.
    pub fn new(device: Arc<dyn BlockDevice>) -> FsResult<Self> {
        let mut sb_buf = [0u8; 512];
        let read = device
            .read_at(0, &mut sb_buf)
            .map_err(|_| FsError::DiskError)?;
        if read != sb_buf.len() {
            return Err(FsError::DiskError);
        }

        if &sb_buf[0..4] != b"XFSB" {
            return Err(FsError::InvalidMagic);
        }

        let superblock = Superblock::parse(&sb_buf).map_err(|_| FsError::Corrupted)?;

        Ok(Self {
            device,
            superblock,
            root_inode: superblock.root_inode,
        })
    }

    /// Reads inode.
    fn read_inode(&self, ino: u64) -> FsResult<Inode> {
        let inode_size = self.superblock.inode_size as usize;
        let inode_offset = self.calculate_inode_offset(ino)?;

        let mut buf = alloc::vec![0u8; inode_size];
        let read = self
            .device
            .read_at(inode_offset, &mut buf)
            .map_err(|_| FsError::DiskError)?;
        if read != inode_size {
            return Err(FsError::DiskError);
        }

        Inode::parse(&buf, inode_size).map_err(|_| FsError::Corrupted)
    }

    /// Implements calculate inode offset.
    fn calculate_inode_offset(&self, ino: u64) -> FsResult<u64> {
        xfs_rs::address::inode_to_byte_offset(&self.superblock, ino)
            .map_err(|_| FsError::Corrupted)
    }

    /// Reads file data.
    fn read_file_data(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        match &inode.data_fork {
            xfs_rs::DataFork::Local(data) => {
                let start = usize::try_from(offset).map_err(|_| FsError::InvalidBlockAddress)?;
                if start >= data.len() {
                    return Ok(0);
                }

                let end = start
                    .checked_add(buf.len())
                    .ok_or(FsError::ArithmeticOverflow)?
                    .min(data.len());
                let read_len = end - start;

                buf[..read_len].copy_from_slice(&data[start..end]);
                Ok(read_len)
            }
            xfs_rs::DataFork::Extents(extents) => {
                self.read_from_extents(inode, extents, offset, buf)
            }
            xfs_rs::DataFork::Btree { .. } => {
                // TODO: implement B+tree extent reading for large files
                Err(FsError::NotImplemented)
            }
            xfs_rs::DataFork::Device { .. } | xfs_rs::DataFork::Empty => Ok(0),
        }
    }

    /// Reads from extents.
    fn read_from_extents(
        &self,
        _inode: &Inode,
        extents: &alloc::vec::Vec<Extent>,
        offset: u64,
        buf: &mut [u8],
    ) -> FsResult<usize> {
        let block_size = self.superblock.block_size as u64;
        if block_size == 0 {
            return Err(FsError::Corrupted);
        }
        let start_block = offset / block_size;
        let start_block_offset = offset % block_size;

        let mut bytes_read = 0;

        for extent in extents {
            if extent.contains_file_block(start_block) {
                let physical_block = extent
                    .translate(start_block)
                    .map_err(|_| FsError::InvalidBlockAddress)?;
                let block_offset = physical_block
                    .checked_mul(block_size)
                    .ok_or(FsError::ArithmeticOverflow)?;

                let mut block_buf = alloc::vec![0u8; block_size as usize];
                let read = self
                    .device
                    .read_at(block_offset, &mut block_buf)
                    .map_err(|_| FsError::DiskError)?;
                if read < block_buf.len() {
                    return Err(FsError::DiskError);
                }

                let copy_start = start_block_offset as usize;
                let copy_len = (block_size - start_block_offset).min(buf.len() as u64) as usize;

                if copy_len > 0 {
                    buf[0..copy_len]
                        .copy_from_slice(&block_buf[copy_start..copy_start + copy_len]);
                    bytes_read += copy_len;
                }

                // TODO: read across multiple extents for large reads
                break;
            }
        }

        Ok(bytes_read)
    }
}

impl FileSystem for XfsDriver {
    /// Implements mount.
    fn mount(&mut self, _device: Arc<dyn BlockDevice>) -> FsResult<()> {
        Ok(())
    }

    /// Implements unmount.
    fn unmount(&mut self) -> FsResult<()> {
        Ok(())
    }

    /// Implements lookup.
    fn lookup(&self, _path: &str) -> FsResult<u64> {
        // TODO: implement path lookup traversing directory structure
        Err(FsError::NotImplemented)
    }

    /// Implements read.
    fn read(&self, ino: u64, offset: u64, buf: &mut [u8]) -> FsResult<usize> {
        let inode = self.read_inode(ino)?;

        if inode.core.is_dir() {
            return Err(FsError::IsADirectory);
        }

        self.read_file_data(&inode, offset, buf)
    }

    /// Implements write.
    fn write(&mut self, _ino: u64, _offset: u64, _buf: &[u8]) -> FsResult<usize> {
        // TODO: implement write (requires XFS journaling)
        Err(FsError::NotImplemented)
    }

    /// Implements create.
    fn create(&mut self, _parent: u64, _name: &str, _file_type: FileType) -> FsResult<u64> {
        // TODO: implement create (requires XFS journaling)
        Err(FsError::NotImplemented)
    }

    /// Implements remove.
    fn remove(&mut self, _parent: u64, _name: &str) -> FsResult<()> {
        // TODO: implement remove (requires XFS journaling)
        Err(FsError::NotImplemented)
    }

    /// Implements stat.
    fn stat(&self, ino: u64) -> FsResult<FileStat> {
        let inode = self.read_inode(ino)?;

        Ok(FileStat {
            size: inode.core.size,
            file_type: if inode.core.is_dir() {
                FileType::Directory
            } else if inode.core.is_file() {
                FileType::Regular
            } else if inode.core.is_symlink() {
                FileType::Symlink
            } else {
                FileType::Other
            },
            permissions: inode.core.permissions() as u8,
            modified: inode.core.mtime_sec as u64,
        })
    }

    /// Implements readdir.
    fn readdir(&self, ino: u64) -> FsResult<alloc::vec::Vec<(alloc::string::String, u64)>> {
        let inode = self.read_inode(ino)?;

        if !inode.core.is_dir() {
            return Err(FsError::NotADirectory);
        }

        match inode.core.format {
            xfs_rs::InodeFormat::Local => {
                let data = inode.inline_data().ok_or(FsError::Corrupted)?;
                self.parse_directory_entries(ino, data)
            }
            xfs_rs::InodeFormat::Extents | xfs_rs::InodeFormat::Btree => {
                self.read_large_directory(ino, &inode)
            }
            // TODO: handle other inode formats
            _ => Err(FsError::NotSupported),
        }
    }

    /// Parses directory entries.
    fn parse_directory_entries(
        &self,
        parent_ino: u64,
        data: &[u8],
    ) -> FsResult<alloc::vec::Vec<(alloc::string::String, u64)>> {
        // TODO: properly parse XFS short-form directory entries
        let mut entries = alloc::vec::Vec::new();

        if data.len() >= 2 {
            entries.push((alloc::string::String::from("."), parent_ino));
        }

        Ok(entries)
    }

    /// Reads large directory.
    fn read_large_directory(
        &self,
        ino: u64,
        inode: &Inode,
    ) -> FsResult<alloc::vec::Vec<(alloc::string::String, u64)>> {
        // TODO: properly parse XFS block/leaf/node directory formats
        let mut entries = alloc::vec::Vec::new();

        match &inode.data_fork {
            xfs_rs::DataFork::Extents(extents) => {
                for extent in extents {
                    let block_size = self.superblock.block_size as u64;
                    if block_size == 0 || entries.len() > 65536 {
                        return Err(FsError::Corrupted);
                    }

                    for block_offset in 0..extent.block_count {
                        let disk_block = extent
                            .start_block
                            .checked_add(block_offset as u64)
                            .ok_or(FsError::ArithmeticOverflow)?;

                        let block_offset_bytes = disk_block
                            .checked_mul(block_size)
                            .ok_or(FsError::ArithmeticOverflow)?;
                        let mut block_data = alloc::vec![0u8; block_size as usize];

                        let read = self
                            .device
                            .read_at(block_offset_bytes, &mut block_data)
                            .map_err(|_| FsError::DiskError)?;
                        if read < block_data.len() {
                            return Err(FsError::DiskError);
                        }

                        entries.push((alloc::string::String::from("placeholder"), ino));
                    }
                }
            }
            // TODO: handle btree directories
            _ => return Err(FsError::NotSupported),
        }

        Ok(entries)
    }
}
