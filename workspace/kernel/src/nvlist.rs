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
//! Self-describing name/value lists (TLV wire format).
//!
//! A [`NvList`] is an ordered list of named, typed values. The encoding is
//! little-endian and self-describing: a decoder skips entries whose name it
//! does not know and skips values whose type it does not know, which keeps
//! the ABI forward-compatible across kernel and userspace versions.
//!
//! Wire layout of one entry: `name_len: u16 | name | type: u8 |
//! value_len: u32 | value`. Lists nest recursively.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

/// Maximum nesting depth accepted by the decoder.
pub const MAX_NV_DEPTH: usize = 8;

/// Type tags of encoded values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ValueType {
    /// Boolean stored as one byte.
    Bool = 1,
    /// Unsigned 8-bit integer.
    U8 = 2,
    /// Unsigned 16-bit integer.
    U16 = 3,
    /// Unsigned 32-bit integer.
    U32 = 4,
    /// Unsigned 64-bit integer.
    U64 = 5,
    /// Signed 32-bit integer.
    I32 = 6,
    /// Signed 64-bit integer.
    I64 = 7,
    /// UTF-8 string.
    Str = 8,
    /// Raw bytes.
    Bytes = 9,
    /// Nested name/value list.
    List = 10,
}

impl ValueType {
    fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Bool),
            2 => Some(Self::U8),
            3 => Some(Self::U16),
            4 => Some(Self::U32),
            5 => Some(Self::U64),
            6 => Some(Self::I32),
            7 => Some(Self::I64),
            8 => Some(Self::Str),
            9 => Some(Self::Bytes),
            10 => Some(Self::List),
            _ => None,
        }
    }
}

/// Typed value of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NvValue {
    /// Boolean.
    Bool(bool),
    /// Unsigned 8-bit integer.
    U8(u8),
    /// Unsigned 16-bit integer.
    U16(u16),
    /// Unsigned 32-bit integer.
    U32(u32),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Signed 32-bit integer.
    I32(i32),
    /// Signed 64-bit integer.
    I64(i64),
    /// UTF-8 string.
    Str(String),
    /// Raw bytes.
    Bytes(Vec<u8>),
    /// Nested list.
    List(NvList),
}

/// Encoding/decoding error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NvError {
    /// Input ended inside an entry.
    #[error("truncated nvlist")]
    Truncated,
    /// A string or key is not valid UTF-8.
    #[error("invalid UTF-8 in nvlist")]
    InvalidUtf8,
    /// A list is nested deeper than [`MAX_NV_DEPTH`].
    #[error("nvlist nesting too deep")]
    TooDeep,
    /// A name or value length does not fit the wire format.
    #[error("nvlist entry too large")]
    TooLarge,
    /// A value has the wrong size for its declared type.
    #[error("invalid nvlist value")]
    InvalidValue,
}

/// Self-describing name/value list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NvList {
    entries: Vec<(String, NvValue)>,
}

impl NvList {
    /// Creates an empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a typed entry.
    pub fn put(&mut self, name: &str, value: NvValue) -> &mut Self {
        if let Some(entry) = self.entries.iter_mut().find(|(key, _)| key == name) {
            entry.1 = value;
        } else {
            self.entries.push((name.to_string(), value));
        }
        self
    }

    /// Convenience: stores a boolean.
    pub fn put_bool(&mut self, name: &str, value: bool) -> &mut Self {
        self.put(name, NvValue::Bool(value))
    }

    /// Convenience: stores an unsigned 32-bit value.
    pub fn put_u32(&mut self, name: &str, value: u32) -> &mut Self {
        self.put(name, NvValue::U32(value))
    }

    /// Convenience: stores an unsigned 64-bit value.
    pub fn put_u64(&mut self, name: &str, value: u64) -> &mut Self {
        self.put(name, NvValue::U64(value))
    }

    /// Convenience: stores a string.
    pub fn put_str(&mut self, name: &str, value: &str) -> &mut Self {
        self.put(name, NvValue::Str(value.to_string()))
    }

    /// Convenience: stores raw bytes.
    pub fn put_bytes(&mut self, name: &str, value: Vec<u8>) -> &mut Self {
        self.put(name, NvValue::Bytes(value))
    }

    /// Convenience: stores a nested list.
    pub fn put_list(&mut self, name: &str, value: NvList) -> &mut Self {
        self.put(name, NvValue::List(value))
    }

    /// Looks up a raw value.
    pub fn get(&self, name: &str) -> Option<&NvValue> {
        self.entries
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }

    /// Reads a boolean.
    pub fn get_bool(&self, name: &str) -> Option<bool> {
        match self.get(name) {
            Some(NvValue::Bool(value)) => Some(*value),
            _ => None,
        }
    }

    /// Reads an unsigned 32-bit value.
    pub fn get_u32(&self, name: &str) -> Option<u32> {
        match self.get(name) {
            Some(NvValue::U32(value)) => Some(*value),
            _ => None,
        }
    }

    /// Reads an unsigned 64-bit value.
    pub fn get_u64(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(NvValue::U64(value)) => Some(*value),
            _ => None,
        }
    }

    /// Reads a string.
    pub fn get_str(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(NvValue::Str(value)) => Some(value.as_str()),
            _ => None,
        }
    }

    /// Reads raw bytes.
    pub fn get_bytes(&self, name: &str) -> Option<&[u8]> {
        match self.get(name) {
            Some(NvValue::Bytes(value)) => Some(value.as_slice()),
            _ => None,
        }
    }

    /// Reads a nested list.
    pub fn get_list(&self, name: &str) -> Option<&NvList> {
        match self.get(name) {
            Some(NvValue::List(list)) => Some(list),
            _ => None,
        }
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over the entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &NvValue)> {
        self.entries
            .iter()
            .map(|(key, value)| (key.as_str(), value))
    }

    /// Encodes the list to its wire format.
    pub fn encode(&self) -> Result<Vec<u8>, NvError> {
        let mut out = Vec::new();
        for (name, value) in &self.entries {
            if name.len() > u16::MAX as usize {
                return Err(NvError::TooLarge);
            }
            let mut encoded = Vec::new();
            let tag = match value {
                NvValue::Bool(v) => {
                    encoded.push(u8::from(*v));
                    ValueType::Bool
                }
                NvValue::U8(v) => {
                    encoded.push(*v);
                    ValueType::U8
                }
                NvValue::U16(v) => {
                    encoded.extend_from_slice(&v.to_le_bytes());
                    ValueType::U16
                }
                NvValue::U32(v) => {
                    encoded.extend_from_slice(&v.to_le_bytes());
                    ValueType::U32
                }
                NvValue::U64(v) => {
                    encoded.extend_from_slice(&v.to_le_bytes());
                    ValueType::U64
                }
                NvValue::I32(v) => {
                    encoded.extend_from_slice(&v.to_le_bytes());
                    ValueType::I32
                }
                NvValue::I64(v) => {
                    encoded.extend_from_slice(&v.to_le_bytes());
                    ValueType::I64
                }
                NvValue::Str(v) => {
                    encoded.extend_from_slice(v.as_bytes());
                    ValueType::Str
                }
                NvValue::Bytes(v) => {
                    encoded.extend_from_slice(v);
                    ValueType::Bytes
                }
                NvValue::List(list) => {
                    encoded = list.encode()?;
                    ValueType::List
                }
            };
            if encoded.len() > u32::MAX as usize {
                return Err(NvError::TooLarge);
            }
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.push(tag as u8);
            out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
            out.extend_from_slice(&encoded);
        }
        Ok(out)
    }

    /// Decodes a list, skipping unknown names and unknown value types.
    pub fn decode(bytes: &[u8]) -> Result<Self, NvError> {
        Self::decode_at_depth(bytes, 0)
    }

    fn decode_at_depth(bytes: &[u8], depth: usize) -> Result<Self, NvError> {
        if depth > MAX_NV_DEPTH {
            return Err(NvError::TooDeep);
        }
        let mut list = Self::new();
        let mut cursor = 0usize;
        while cursor < bytes.len() {
            let (name, tag, value) = decode_entry(bytes, &mut cursor, depth)?;
            if let Some(tag) = ValueType::from_u8(tag) {
                if let Some(value) = decode_value(tag, value, depth)? {
                    list.put(&name, value);
                }
            }
        }
        Ok(list)
    }
}

fn decode_entry(
    bytes: &[u8],
    cursor: &mut usize,
    _depth: usize,
) -> Result<(String, u8, Vec<u8>), NvError> {
    let name_len = read_u16(bytes, cursor)? as usize;
    let name_end = cursor.checked_add(name_len).ok_or(NvError::TooLarge)?;
    let name_bytes = bytes.get(*cursor..name_end).ok_or(NvError::Truncated)?;
    let name = core::str::from_utf8(name_bytes)
        .map_err(|_| NvError::InvalidUtf8)?
        .to_string();
    *cursor = name_end;
    let tag = *bytes.get(*cursor).ok_or(NvError::Truncated)?;
    *cursor += 1;
    let len = read_u32(bytes, cursor)? as usize;
    let end = cursor.checked_add(len).ok_or(NvError::TooLarge)?;
    let value = bytes.get(*cursor..end).ok_or(NvError::Truncated)?.to_vec();
    *cursor = end;
    Ok((name, tag, value))
}

fn decode_value(tag: ValueType, bytes: Vec<u8>, depth: usize) -> Result<Option<NvValue>, NvError> {
    let fixed = |expected: usize| -> Result<(), NvError> {
        if bytes.len() == expected {
            Ok(())
        } else {
            Err(NvError::InvalidValue)
        }
    };
    let value = match tag {
        ValueType::Bool => {
            fixed(1)?;
            NvValue::Bool(bytes[0] != 0)
        }
        ValueType::U8 => {
            fixed(1)?;
            NvValue::U8(bytes[0])
        }
        ValueType::U16 => {
            fixed(2)?;
            NvValue::U16(u16::from_le_bytes([bytes[0], bytes[1]]))
        }
        ValueType::U32 => {
            fixed(4)?;
            NvValue::U32(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        ValueType::U64 => {
            fixed(8)?;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes);
            NvValue::U64(u64::from_le_bytes(raw))
        }
        ValueType::I32 => {
            fixed(4)?;
            NvValue::I32(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }
        ValueType::I64 => {
            fixed(8)?;
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes);
            NvValue::I64(i64::from_le_bytes(raw))
        }
        ValueType::Str => {
            let text = String::from_utf8(bytes).map_err(|_| NvError::InvalidUtf8)?;
            NvValue::Str(text)
        }
        ValueType::Bytes => NvValue::Bytes(bytes),
        ValueType::List => NvValue::List(NvList::decode_at_depth(&bytes, depth + 1)?),
    };
    Ok(Some(value))
}

fn read_u16(bytes: &[u8], cursor: &mut usize) -> Result<u16, NvError> {
    let end = cursor.checked_add(2).ok_or(NvError::TooLarge)?;
    let slice = bytes.get(*cursor..end).ok_or(NvError::Truncated)?;
    *cursor = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], cursor: &mut usize) -> Result<u32, NvError> {
    let end = cursor.checked_add(4).ok_or(NvError::TooLarge)?;
    let slice = bytes.get(*cursor..end).ok_or(NvError::Truncated)?;
    *cursor = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> NvList {
        let mut nested = NvList::new();
        nested.put_str("role", "worker");
        nested.put_u32("count", 3);
        let mut list = NvList::new();
        list.put_bool("enabled", true);
        list.put("u8", NvValue::U8(7))
            .put("u16", NvValue::U16(500))
            .put_u32("u32", 0xDEAD_BEEF)
            .put_u64("u64", 0x0123_4567_89AB_CDEF)
            .put("i32", NvValue::I32(-7))
            .put("i64", NvValue::I64(-1_000_000_000_000))
            .put_str("name", "strat9")
            .put_bytes("blob", vec![1, 2, 3])
            .put_list("nested", nested);
        list
    }

    #[test]
    fn round_trip_preserves_types_and_nesting() {
        let list = sample();
        let bytes = list.encode().unwrap();
        let decoded = NvList::decode(&bytes).unwrap();
        assert_eq!(decoded, list);
        assert_eq!(decoded.len(), 10);
        assert_eq!(decoded.get_bool("enabled"), Some(true));
        assert_eq!(decoded.get_u32("u32"), Some(0xDEAD_BEEF));
        assert_eq!(decoded.get_u64("u64"), Some(0x0123_4567_89AB_CDEF));
        assert_eq!(decoded.get_str("name"), Some("strat9"));
        assert_eq!(decoded.get_bytes("blob"), Some(&[1u8, 2, 3][..]));
        assert_eq!(
            decoded.get_list("nested").and_then(|n| n.get_str("role")),
            Some("worker")
        );
        assert_eq!(
            decoded.get_list("nested").and_then(|n| n.get_u32("count")),
            Some(3)
        );
        assert_eq!(decoded.get_u32("name"), None);
        assert_eq!(decoded.get_str("missing"), None);
        assert_eq!(decoded.get("i32"), Some(&NvValue::I32(-7)));
    }

    #[test]
    fn unknown_names_and_types_are_skipped() {
        let mut list = NvList::new();
        list.put_u32("a", 1).put_str("b", "two");
        let mut bytes = list.encode().unwrap();
        // Append an entry with an unknown type tag (200) and a known name.
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.push(b'x');
        bytes.push(200);
        bytes.extend_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&[9, 9, 9]);
        let decoded = NvList::decode(&bytes).unwrap();
        assert_eq!(decoded.get_u32("a"), Some(1));
        assert_eq!(decoded.get_str("b"), Some("two"));
        assert_eq!(decoded.get("x"), None);
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn put_replaces_existing_name_in_place() {
        let mut list = NvList::new();
        list.put_u32("a", 1).put_u32("b", 2).put_u32("a", 3);
        assert_eq!(list.len(), 2);
        assert_eq!(list.get_u32("a"), Some(3));
        let keys: Vec<&str> = list.iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec!["a", "b"]);
    }

    #[test]
    fn malformed_inputs_fail_cleanly() {
        let mut single = NvList::new();
        single.put_str("k", "value");
        let bytes = single.encode().unwrap();
        for cut in 1..bytes.len() {
            assert!(NvList::decode(&bytes[..cut]).is_err(), "cut {cut} accepted");
        }
        let mut bad_utf8 = NvList::new();
        bad_utf8.put_str("k", "ok");
        let mut raw = bad_utf8.encode().unwrap();
        let pos = raw.len() - 2;
        raw[pos] = 0xFF;
        raw[pos + 1] = 0xFE;
        assert_eq!(NvList::decode(&raw), Err(NvError::InvalidUtf8));

        // Deep nesting is rejected instead of overflowing the stack.
        let mut deep = bytes.clone();
        for _ in 0..(MAX_NV_DEPTH + 2) {
            let mut outer = Vec::new();
            outer.extend_from_slice(&1u16.to_le_bytes());
            outer.push(b'l');
            outer.push(ValueType::List as u8);
            outer.extend_from_slice(&(deep.len() as u32).to_le_bytes());
            outer.extend_from_slice(&deep);
            deep = outer;
        }
        assert_eq!(NvList::decode(&deep), Err(NvError::TooDeep));
    }

    #[test]
    fn empty_list_encodes_to_empty_bytes() {
        let empty = NvList::new();
        assert!(empty.is_empty());
        assert_eq!(empty.encode().unwrap(), Vec::<u8>::new());
        assert_eq!(NvList::decode(&[]).unwrap(), empty);
    }
}
