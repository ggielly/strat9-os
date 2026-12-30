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
//! Silo checkpoints and ABI versions.
//!
//! A [`SiloCheckpoint`] is a self-describing byte blob capturing the state
//! of a silo's restored entries together with the ABI version it was
//! produced under. Encoding is deterministic and protected by a checksum,
//! so a truncated or corrupted checkpoint is rejected instead of being
//! half-restored.
//!
//! [`AbiVersion::compatible_with`] defines whether a checkpoint may be
//! restored on a host: the major version must match exactly, while a newer
//! minor version of the same major can restore older checkpoints.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};

/// Magic bytes at the start of an encoded checkpoint.
pub const CHECKPOINT_MAGIC: u32 = 0x4348_4B50;
/// Format version of the encoding itself.
pub const CHECKPOINT_FORMAT: u16 = 1;

/// Syscall/ABI version of the silo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct AbiVersion {
    /// Incompatible ABI generation.
    pub major: u16,
    /// Backward-compatible revision within a major generation.
    pub minor: u16,
}

impl AbiVersion {
    /// Current host ABI version.
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

    /// Builds an ABI version.
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Returns `true` when a checkpoint produced under `self` can be
    /// restored on a host with `host` ABI.
    pub const fn compatible_with(self, host: Self) -> bool {
        self.major == host.major && self.minor <= host.minor
    }
}

/// Errors returned by checkpoint decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    /// Header magic does not match [`CHECKPOINT_MAGIC`].
    #[error("bad checkpoint magic")]
    BadMagic,
    /// Encoding format is not supported.
    #[error("unsupported checkpoint format")]
    UnsupportedFormat,
    /// The input ended before the declared fields.
    #[error("truncated checkpoint")]
    Truncated,
    /// Checksum verification failed.
    #[error("checkpoint checksum mismatch")]
    BadChecksum,
    /// A key is not valid UTF-8.
    #[error("invalid checkpoint key")]
    InvalidKey,
    /// The checkpoint ABI cannot run on the target host.
    #[error("incompatible silo ABI")]
    IncompatibleAbi,
    /// Entry count or length fields overflow.
    #[error("checkpoint too large")]
    TooLarge,
}

/// Serializable silo state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiloCheckpoint {
    /// Silo identifier.
    pub sid: u32,
    /// ABI version the checkpoint was produced under.
    pub abi: AbiVersion,
    /// Named state blobs, sorted by key for deterministic encoding.
    pub entries: BTreeMap<String, Vec<u8>>,
}

impl SiloCheckpoint {
    /// Creates an empty checkpoint.
    pub fn new(sid: u32, abi: AbiVersion) -> Self {
        Self {
            sid,
            abi,
            entries: BTreeMap::new(),
        }
    }

    /// Adds or replaces a named entry.
    pub fn put(&mut self, key: &str, value: Vec<u8>) {
        self.entries.insert(key.to_string(), value);
    }

    /// Reads a named entry.
    pub fn get(&self, key: &str) -> Option<&[u8]> {
        self.entries.get(key).map(Vec::as_slice)
    }

    /// Encodes the checkpoint.
    pub fn encode(&self) -> Result<Vec<u8>, CheckpointError> {
        if self.entries.len() > u16::MAX as usize {
            return Err(CheckpointError::TooLarge);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&CHECKPOINT_MAGIC.to_le_bytes());
        out.extend_from_slice(&CHECKPOINT_FORMAT.to_le_bytes());
        out.extend_from_slice(&self.abi.major.to_le_bytes());
        out.extend_from_slice(&self.abi.minor.to_le_bytes());
        out.extend_from_slice(&self.sid.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u16).to_le_bytes());
        for (key, value) in &self.entries {
            if key.len() > u16::MAX as usize || value.len() > u32::MAX as usize {
                return Err(CheckpointError::TooLarge);
            }
            out.extend_from_slice(&(key.len() as u16).to_le_bytes());
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(key.as_bytes());
            out.extend_from_slice(value);
        }
        let checksum = fnv1a(&out);
        out.extend_from_slice(&checksum.to_le_bytes());
        Ok(out)
    }

    /// Decodes and verifies a checkpoint.
    pub fn decode(bytes: &[u8]) -> Result<Self, CheckpointError> {
        if bytes.len() < 20 {
            return Err(CheckpointError::Truncated);
        }
        let payload_len = bytes.len() - 4;
        let stored = u32::from_le_bytes([
            bytes[payload_len],
            bytes[payload_len + 1],
            bytes[payload_len + 2],
            bytes[payload_len + 3],
        ]);
        if fnv1a(&bytes[..payload_len]) != stored {
            return Err(CheckpointError::BadChecksum);
        }
        let body = &bytes[..payload_len];
        let mut cursor = 0usize;

        let magic = read_u32(body, &mut cursor)?;
        if magic != CHECKPOINT_MAGIC {
            return Err(CheckpointError::BadMagic);
        }
        let format = read_u16(body, &mut cursor)?;
        if format != CHECKPOINT_FORMAT {
            return Err(CheckpointError::UnsupportedFormat);
        }
        let major = read_u16(body, &mut cursor)?;
        let minor = read_u16(body, &mut cursor)?;
        let sid = read_u32(body, &mut cursor)?;
        let count = read_u16(body, &mut cursor)? as usize;

        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let key_len = read_u16(body, &mut cursor)? as usize;
            let value_len = read_u32(body, &mut cursor)? as usize;
            let key_end = cursor
                .checked_add(key_len)
                .ok_or(CheckpointError::TooLarge)?;
            if key_end > body.len() {
                return Err(CheckpointError::Truncated);
            }
            let key = core::str::from_utf8(&body[cursor..key_end])
                .map_err(|_| CheckpointError::InvalidKey)?
                .to_string();
            cursor = key_end;
            let value_end = cursor
                .checked_add(value_len)
                .ok_or(CheckpointError::TooLarge)?;
            if value_end > body.len() {
                return Err(CheckpointError::Truncated);
            }
            entries.insert(key, body[cursor..value_end].to_vec());
            cursor = value_end;
        }
        if cursor != body.len() {
            return Err(CheckpointError::Truncated);
        }
        Ok(Self {
            sid,
            abi: AbiVersion::new(major, minor),
            entries,
        })
    }

    /// Checks whether this checkpoint can be restored on a host with `host`
    /// ABI.
    pub fn validate_for_host(&self, host: AbiVersion) -> Result<(), CheckpointError> {
        if self.abi.compatible_with(host) {
            Ok(())
        } else {
            Err(CheckpointError::IncompatibleAbi)
        }
    }
}

fn fnv1a(bytes: &[u8]) -> u32 {
    let mut hash = 0x811C_9DC5u32;
    for byte in bytes {
        hash ^= *byte as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, CheckpointError> {
    let end = cursor.checked_add(2).ok_or(CheckpointError::TooLarge)?;
    let slice = bytes.get(*cursor..end).ok_or(CheckpointError::Truncated)?;
    *cursor = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, CheckpointError> {
    let end = cursor.checked_add(4).ok_or(CheckpointError::TooLarge)?;
    let slice = bytes.get(*cursor..end).ok_or(CheckpointError::Truncated)?;
    *cursor = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> SiloCheckpoint {
        let mut c = SiloCheckpoint::new(7, AbiVersion::new(2, 3));
        c.put("regs", vec![1, 2, 3, 4]);
        c.put("maps", vec![0xAA; 32]);
        c.put("empty", Vec::new());
        c
    }

    #[test]
    fn encode_decode_round_trip_is_deterministic() {
        let c = sample();
        let bytes = c.encode().unwrap();
        assert_eq!(c.encode().unwrap(), bytes);
        let decoded = SiloCheckpoint::decode(&bytes).unwrap();
        assert_eq!(decoded, c);
        assert_eq!(decoded.sid, 7);
        assert_eq!(decoded.abi, AbiVersion::new(2, 3));
        assert_eq!(decoded.get("regs"), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(decoded.get("missing"), None);
        assert_eq!(decoded.entries.len(), 3);
        assert_eq!(
            SiloCheckpoint::decode(
                &SiloCheckpoint::new(1, AbiVersion::CURRENT)
                    .encode()
                    .unwrap()
            )
            .unwrap()
            .entries
            .len(),
            0
        );
    }

    #[test]
    fn truncated_or_corrupted_payloads_are_rejected() {
        let bytes = sample().encode().unwrap();
        assert_eq!(
            SiloCheckpoint::decode(&bytes[..4]),
            Err(CheckpointError::Truncated)
        );
        // Flipping any byte must fail the checksum or a field check.
        for index in 0..bytes.len() {
            let mut corrupted = bytes.clone();
            corrupted[index] ^= 0x01;
            assert!(
                SiloCheckpoint::decode(&corrupted).is_err(),
                "byte {index} flip accepted"
            );
        }
        // Valid checksum over a bad magic is still rejected.
        let mut bad = bytes.clone();
        bad[0] ^= 0xFF;
        let payload_len = bad.len() - 4;
        let checksum = fnv1a(&bad[..payload_len]).to_le_bytes();
        bad[payload_len..].copy_from_slice(&checksum);
        assert_eq!(SiloCheckpoint::decode(&bad), Err(CheckpointError::BadMagic));
    }

    #[test]
    fn abi_compatibility_rules() {
        let host = AbiVersion::new(2, 4);
        assert!(AbiVersion::new(2, 4).compatible_with(host));
        assert!(AbiVersion::new(2, 3).compatible_with(host));
        assert!(!AbiVersion::new(2, 5).compatible_with(host));
        assert!(!AbiVersion::new(1, 0).compatible_with(host));
        assert!(!AbiVersion::new(3, 0).compatible_with(host));
        let checkpoint = sample();
        assert!(checkpoint.validate_for_host(AbiVersion::new(2, 3)).is_ok());
        assert_eq!(
            checkpoint.validate_for_host(AbiVersion::new(1, 9)),
            Err(CheckpointError::IncompatibleAbi)
        );
    }

    #[test]
    fn empty_and_maximal_counts_work() {
        let mut c = SiloCheckpoint::new(u32::MAX, AbiVersion::new(u16::MAX, u16::MAX));
        c.put("k", vec![0; 64]);
        let bytes = c.encode().unwrap();
        let decoded = SiloCheckpoint::decode(&bytes).unwrap();
        assert_eq!(decoded.sid, u32::MAX);
        assert_eq!(decoded.abi, AbiVersion::new(u16::MAX, u16::MAX));
        assert_eq!(decoded.get("k"), Some(&[0u8; 64][..]));
    }
}
