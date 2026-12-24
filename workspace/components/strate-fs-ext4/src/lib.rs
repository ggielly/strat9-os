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

//! EXT4 filesystem component for Strat9-OS
//!
//! Thin re-export of the `ext4_rs` implementation used by the EXT4 strate.
//! The Strat9 block-device adapter (backed by `SYS_VOLUME_*`) lives in the
//! strate binary, next to the IPC protocol it serves.

#![no_std]

pub use ext4_rs::{BlockDevice, Errno, Ext4, Ext4Error, InodeFileType};

/// Byte offset of the primary ext4 superblock inside the volume.
pub const SUPERBLOCK_OFFSET: usize = 1024;
/// Size of the ext4 superblock region passed to [`validate_superblock`].
pub const SUPERBLOCK_LEN: usize = 1024;
/// ext4 superblock magic at offset 0x38.
pub const SUPERBLOCK_MAGIC: u16 = 0xEF53;

fn le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Validate the essential ext4 superblock geometry before handing it to
/// `ext4_rs`, whose `Ext4::open()` trusts block/group counts and inode sizes
/// without bounds checks (a corrupt volume could otherwise loop or divide by
/// zero inside the third-party parser).
///
/// `device_bytes` is the byte capacity of the backing volume; the filesystem
/// block count must fit inside it.
pub fn validate_superblock(sb: &[u8], device_bytes: u64) -> Result<(), &'static str> {
    if sb.len() < SUPERBLOCK_LEN {
        return Err("superblock buffer too small");
    }
    if le_u16(sb, 56) != SUPERBLOCK_MAGIC {
        return Err("bad ext4 magic");
    }

    let log_block_size = le_u32(sb, 24);
    if log_block_size > 6 {
        return Err("invalid block size exponent");
    }
    let block_size = 1024u32 << log_block_size;
    if !block_size.is_power_of_two() || block_size < 1024 || block_size > 65536 {
        return Err("invalid block size");
    }

    let blocks_count_lo = le_u32(sb, 4);
    let blocks_per_group = le_u32(sb, 32);
    let inodes_count = le_u32(sb, 0);
    let inodes_per_group = le_u32(sb, 40);
    let feature_incompat = le_u32(sb, 96);
    let blocks_count_hi = if feature_incompat & 0x80 != 0 {
        le_u32(sb, 0x150)
    } else {
        0
    };
    let blocks_count = (blocks_count_lo as u64) | ((blocks_count_hi as u64) << 32);
    if blocks_count == 0 || blocks_per_group == 0 || inodes_count == 0 || inodes_per_group == 0 {
        return Err("zero geometry field");
    }
    let total_bytes = blocks_count
        .checked_mul(block_size as u64)
        .ok_or("filesystem size overflow")?;
    if total_bytes > device_bytes {
        return Err("filesystem larger than backing volume");
    }

    let group_count = blocks_count.div_ceil(blocks_per_group as u64);
    if group_count == 0 || group_count > 1_048_576 {
        return Err("implausible block group count");
    }

    let rev_level = le_u32(sb, 76);
    let inode_size = if rev_level >= 1 {
        let raw = le_u16(sb, 88) as u32;
        if raw == 0 {
            128
        } else {
            raw
        }
    } else {
        128
    };
    if inode_size < 128
        || inode_size > block_size
        || !inode_size.is_power_of_two()
        || block_size % inode_size != 0
    {
        return Err("invalid inode size");
    }

    if feature_incompat & 0x80 != 0 {
        let desc_size = le_u16(sb, 254) as u32;
        if desc_size != 0
            && (desc_size < 32 || desc_size > block_size || !desc_size.is_power_of_two())
        {
            return Err("invalid group descriptor size");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_superblock() -> [u8; SUPERBLOCK_LEN] {
        let mut sb = [0u8; SUPERBLOCK_LEN];
        sb[0..4].copy_from_slice(&1024u32.to_le_bytes()); // inodes_count
        sb[4..8].copy_from_slice(&1024u32.to_le_bytes()); // blocks_count_lo
        sb[24..28].copy_from_slice(&0u32.to_le_bytes()); // 1 KiB blocks
        sb[32..36].copy_from_slice(&8192u32.to_le_bytes()); // blocks_per_group
        sb[40..44].copy_from_slice(&128u32.to_le_bytes()); // inodes_per_group
        sb[56..58].copy_from_slice(&SUPERBLOCK_MAGIC.to_le_bytes());
        sb[76..80].copy_from_slice(&1u32.to_le_bytes()); // rev_level
        sb[88..90].copy_from_slice(&128u16.to_le_bytes()); // inode_size
        sb
    }

    #[test]
    fn accepts_minimal_valid_geometry() {
        let sb = valid_superblock();
        assert_eq!(validate_superblock(&sb, 1024 * 1024), Ok(()));
    }

    #[test]
    fn rejects_bad_magic_and_short_buffer() {
        let mut sb = valid_superblock();
        sb[56..58].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(validate_superblock(&sb, 1024 * 1024), Err("bad ext4 magic"));
        assert!(validate_superblock(&sb[..128], 1024 * 1024).is_err());
    }

    #[test]
    fn rejects_zero_geometry_and_oversized_volume() {
        let mut sb = valid_superblock();
        sb[32..36].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(validate_superblock(&sb, 1024 * 1024), Err("zero geometry field"));

        let mut sb = valid_superblock();
        sb[24..28].copy_from_slice(&6u32.to_le_bytes()); // 64 KiB blocks
        assert_eq!(
            validate_superblock(&sb, 1024 * 1024),
            Err("filesystem larger than backing volume")
        );
    }

    #[test]
    fn rejects_bad_inode_size_and_group_count() {
        let mut sb = valid_superblock();
        sb[88..90].copy_from_slice(&300u16.to_le_bytes());
        assert_eq!(validate_superblock(&sb, 1024 * 1024), Err("invalid inode size"));

        let mut sb = valid_superblock();
        sb[4..8].copy_from_slice(&(64u32 * 1024 * 1024).to_le_bytes());
        sb[32..36].copy_from_slice(&1u32.to_le_bytes());
        let device_bytes = u64::MAX / 2;
        assert_eq!(
            validate_superblock(&sb, device_bytes),
            Err("implausible block group count")
        );
    }
}
