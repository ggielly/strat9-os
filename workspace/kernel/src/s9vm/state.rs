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

//! s9vm : versioned device-state section codec (pure, no_std).

use alloc::vec::Vec;

/// Version of the section payloads emitted by this codec.
pub const VERSION: u16 = 1;

/// State stream decoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateError {
    Truncated,
    BadId,
    UnsupportedVersion,
    LimitExceeded,
    InvalidValue,
    TrailingBytes,
}

/// Header of one encoded device-state section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateHeader {
    /// Stable section identifier.
    pub id: u32,
    /// Payload format version written by the encoder.
    pub version: u16,
    /// Oldest reader version able to decode the payload.
    pub min_version: u16,
    /// Section flags (reserved, must be zero for now).
    pub flags: u32,
}

/// Bytes in one section header.
pub const HEADER_SIZE: usize = 12;

/// Little-endian state encoder and decoder.
pub struct StateIo<'a> {
    input: Option<&'a [u8]>,
    pos: usize,
    out: Vec<u8>,
}

impl<'a> StateIo<'a> {
    /// Creates an encoder appending into a fresh buffer.
    pub fn writer(capacity: usize) -> Self {
        Self {
            input: None,
            pos: 0,
            out: Vec::with_capacity(capacity),
        }
    }

    /// Creates a decoder over `input`.
    pub fn reader(input: &'a [u8]) -> Self {
        Self {
            input: Some(input),
            pos: 0,
            out: Vec::new(),
        }
    }

    /// Consumes the encoder and returns the encoded bytes.
    pub fn finish(self) -> Vec<u8> {
        self.out
    }

    /// Number of unread bytes (decoder only).
    pub fn remaining(&self) -> usize {
        self.input
            .map(|data| data.len().saturating_sub(self.pos))
            .unwrap_or(0)
    }

    /// Rejects trailing bytes after a decoded section.
    pub fn ensure_end(&self) -> Result<(), StateError> {
        if self.remaining() != 0 {
            return Err(StateError::TrailingBytes);
        }
        Ok(())
    }

    fn put(&mut self, bytes: &[u8]) -> Result<(), StateError> {
        if self.input.is_some() {
            return Err(StateError::InvalidValue);
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], StateError> {
        let data = self.input.ok_or(StateError::InvalidValue)?;
        let end = self.pos.checked_add(len).ok_or(StateError::Truncated)?;
        if end > data.len() {
            return Err(StateError::Truncated);
        }
        let slice = &data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn write_u8(&mut self, value: u8) -> Result<(), StateError> {
        self.put(&[value])
    }

    pub fn write_u16(&mut self, value: u16) -> Result<(), StateError> {
        self.put(&value.to_le_bytes())
    }

    pub fn write_u32(&mut self, value: u32) -> Result<(), StateError> {
        self.put(&value.to_le_bytes())
    }

    pub fn write_u64(&mut self, value: u64) -> Result<(), StateError> {
        self.put(&value.to_le_bytes())
    }

    pub fn write_bool(&mut self, value: bool) -> Result<(), StateError> {
        self.write_u8(u8::from(value))
    }

    /// Writes a `u32` length followed by the bytes, rejecting `len > max`.
    pub fn write_blob(&mut self, bytes: &[u8], max: usize) -> Result<(), StateError> {
        if bytes.len() > max || bytes.len() > u32::MAX as usize {
            return Err(StateError::LimitExceeded);
        }
        self.write_u32(bytes.len() as u32)?;
        self.put(bytes)
    }

    pub fn read_u8(&mut self) -> Result<u8, StateError> {
        Ok(self.take(1)?[0])
    }

    pub fn read_u16(&mut self) -> Result<u16, StateError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().map_err(|_| StateError::Truncated)?;
        Ok(u16::from_le_bytes(bytes))
    }

    pub fn read_u32(&mut self) -> Result<u32, StateError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().map_err(|_| StateError::Truncated)?;
        Ok(u32::from_le_bytes(bytes))
    }

    pub fn read_u64(&mut self) -> Result<u64, StateError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| StateError::Truncated)?;
        Ok(u64::from_le_bytes(bytes))
    }

    pub fn read_bool(&mut self) -> Result<bool, StateError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(StateError::InvalidValue),
        }
    }

    /// Reads a bounded blob (`len <= max`).
    pub fn read_blob(&mut self, max: usize) -> Result<&'a [u8], StateError> {
        let len = self.read_u32()? as usize;
        if len > max {
            return Err(StateError::LimitExceeded);
        }
        self.take(len)
    }

    /// Writes a section header.
    pub fn write_header(&mut self, header: StateHeader) -> Result<(), StateError> {
        if header.min_version == 0 || header.min_version > header.version {
            return Err(StateError::InvalidValue);
        }
        self.write_u32(header.id)?;
        self.write_u16(header.version)?;
        self.write_u16(header.min_version)?;
        self.write_u32(header.flags)
    }

    /// Reads and validates a section header against `expected_id`.
    pub fn read_header(
        &mut self,
        expected_id: u32,
        reader_version: u16,
    ) -> Result<StateHeader, StateError> {
        let id = self.read_u32()?;
        if id != expected_id {
            return Err(StateError::BadId);
        }
        let version = self.read_u16()?;
        let min_version = self.read_u16()?;
        let flags = self.read_u32()?;
        if min_version == 0 || min_version > version || flags != 0 {
            return Err(StateError::InvalidValue);
        }
        if reader_version < min_version || reader_version < version {
            return Err(StateError::UnsupportedVersion);
        }
        Ok(StateHeader {
            id,
            version,
            min_version,
            flags,
        })
    }
}

/// Writes the canonical header of section `id`.
pub fn write_section(io: &mut StateIo<'_>, id: u32) -> Result<(), StateError> {
    io.write_header(StateHeader {
        id,
        version: VERSION,
        min_version: VERSION,
        flags: 0,
    })
}

/// Reads and validates the canonical header of section `id`.
pub fn read_section(io: &mut StateIo<'_>, id: u32) -> Result<StateHeader, StateError> {
    io.read_header(id, VERSION)
}
