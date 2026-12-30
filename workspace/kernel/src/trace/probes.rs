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
//! Published trace event format and static probe registry.
//!
//! [`TraceHeader`] is the fixed-size header of every trace record written
//! by the kernel. It carries a magic, a format version, the event kind and
//! length, and the timestamp, so a userspace decoder can skip unknown event
//! kinds without knowing their payload.
//!
//! [`ProbeRegistry`] names probes with the dotted-quad form
//! `provider:module:function:name`. Probes are registered statically by
//! kernel subsystems; the registry maps names to stable numeric ids used in
//! event records.

use alloc::{
    collections::BTreeMap,
    string::{String, ToString},
    vec::Vec,
};
use core::fmt;

/// Magic of the trace header (ASCII `TRCH`).
pub const TRACE_MAGIC: u32 = 0x5452_4348;
/// Version of the trace event format.
pub const TRACE_VERSION: u16 = 1;
/// Encoded size of [`TraceHeader`].
pub const TRACE_HEADER_SIZE: usize = 32;

/// Fixed header of one trace event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TraceHeader {
    /// Magic, always [`TRACE_MAGIC`].
    pub magic: u32,
    /// Format version.
    pub version: u16,
    /// Event kind (stable identifier owned by the producer).
    pub kind: u16,
    /// Payload length in bytes following the header.
    pub payload_len: u16,
    /// Event flags.
    pub flags: u16,
    /// CPU that emitted the event.
    pub cpu: u16,
    /// Reserved, must be zero.
    pub reserved: u16,
    /// Monotonic sequence number.
    pub seq: u64,
    /// Timestamp in nanoseconds.
    pub timestamp_ns: u64,
}

impl TraceHeader {
    /// Builds a header with current magic and version.
    pub fn new(kind: u16, payload_len: u16, cpu: u16, seq: u64, timestamp_ns: u64) -> Self {
        Self {
            magic: TRACE_MAGIC,
            version: TRACE_VERSION,
            kind,
            payload_len,
            flags: 0,
            cpu,
            reserved: 0,
            seq,
            timestamp_ns,
        }
    }

    /// Encodes the header into a fixed 32-byte array.
    pub fn encode(&self) -> [u8; TRACE_HEADER_SIZE] {
        let mut out = [0u8; TRACE_HEADER_SIZE];
        out[0..4].copy_from_slice(&self.magic.to_le_bytes());
        out[4..6].copy_from_slice(&self.version.to_le_bytes());
        out[6..8].copy_from_slice(&self.kind.to_le_bytes());
        out[8..10].copy_from_slice(&self.payload_len.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..14].copy_from_slice(&self.cpu.to_le_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..24].copy_from_slice(&self.seq.to_le_bytes());
        out[24..32].copy_from_slice(&self.timestamp_ns.to_le_bytes());
        out
    }

    /// Decodes and validates a header.
    pub fn decode(bytes: &[u8]) -> Result<Self, TraceHeaderError> {
        if bytes.len() < TRACE_HEADER_SIZE {
            return Err(TraceHeaderError::Truncated);
        }
        let read_u16 = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let read_u32 = |offset: usize| {
            u32::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ])
        };
        let read_u64 = |offset: usize| {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(raw)
        };
        let header = Self {
            magic: read_u32(0),
            version: read_u16(4),
            kind: read_u16(6),
            payload_len: read_u16(8),
            flags: read_u16(10),
            cpu: read_u16(12),
            reserved: read_u16(14),
            seq: read_u64(16),
            timestamp_ns: read_u64(24),
        };
        if header.magic != TRACE_MAGIC {
            return Err(TraceHeaderError::BadMagic);
        }
        if header.version != TRACE_VERSION {
            return Err(TraceHeaderError::UnsupportedVersion);
        }
        Ok(header)
    }
}

/// Errors returned by header decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TraceHeaderError {
    /// Fewer than 32 bytes were provided.
    #[error("truncated trace header")]
    Truncated,
    /// Magic does not match.
    #[error("bad trace magic")]
    BadMagic,
    /// Version is not supported.
    #[error("unsupported trace version")]
    UnsupportedVersion,
}

/// Probe name in `provider:module:function:name` form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProbeName {
    /// Provider (subsystem) name.
    pub provider: String,
    /// Module name.
    pub module: String,
    /// Function name.
    pub function: String,
    /// Probe name inside the function.
    pub name: String,
}

impl ProbeName {
    /// Parses a probe name; every component must be non-empty.
    pub fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split(':').collect();
        if parts.len() != 4 || parts.iter().any(|part| part.is_empty()) {
            return None;
        }
        Some(Self {
            provider: parts[0].to_string(),
            module: parts[1].to_string(),
            function: parts[2].to_string(),
            name: parts[3].to_string(),
        })
    }
}

impl fmt::Display for ProbeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            self.provider, self.module, self.function, self.name
        )
    }
}

/// Errors returned by the probe registry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// Name is not in `provider:module:function:name` form.
    #[error("invalid probe name")]
    InvalidName,
    /// The probe is already registered.
    #[error("probe already registered")]
    Duplicate,
}

/// Static probe id assigned by registration order.
pub type ProbeId = u32;

/// Registry mapping probe names to stable ids.
#[derive(Debug, Default)]
pub struct ProbeRegistry {
    by_name: BTreeMap<String, ProbeId>,
    by_id: BTreeMap<ProbeId, ProbeName>,
    next_id: ProbeId,
}

impl ProbeRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            by_name: BTreeMap::new(),
            by_id: BTreeMap::new(),
            next_id: 1,
        }
    }

    /// Registers a probe, returning its id.
    pub fn register(&mut self, text: &str) -> Result<ProbeId, ProbeError> {
        let name = ProbeName::parse(text).ok_or(ProbeError::InvalidName)?;
        if self.by_name.contains_key(text) {
            return Err(ProbeError::Duplicate);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.by_name.insert(text.to_string(), id);
        self.by_id.insert(id, name);
        Ok(id)
    }

    /// Looks up a probe id by name.
    pub fn id(&self, text: &str) -> Option<ProbeId> {
        self.by_name.get(text).copied()
    }

    /// Looks up a probe name by id.
    pub fn name(&self, id: ProbeId) -> Option<&ProbeName> {
        self.by_id.get(&id)
    }

    /// Number of registered probes.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Returns `true` when no probe is registered.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }

    /// All registered probe names, sorted.
    pub fn names(&self) -> Vec<&str> {
        self.by_name.keys().map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip_and_validation() {
        let header = TraceHeader::new(42, 16, 3, 0x0102_0304_0506_0708, 9_000_000);
        let bytes = header.encode();
        assert_eq!(bytes.len(), TRACE_HEADER_SIZE);
        assert_eq!(TraceHeader::decode(&bytes).unwrap(), header);
        assert_eq!(
            TraceHeader::decode(&bytes[..TRACE_HEADER_SIZE - 1]),
            Err(TraceHeaderError::Truncated)
        );

        let mut bad_magic = bytes;
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            TraceHeader::decode(&bad_magic),
            Err(TraceHeaderError::BadMagic)
        );

        let mut bad_version = bytes;
        bad_version[4] = 2;
        assert_eq!(
            TraceHeader::decode(&bad_version),
            Err(TraceHeaderError::UnsupportedVersion)
        );
    }

    #[test]
    fn probe_names_parse_four_components() {
        let name = ProbeName::parse("vm:memory:fault:page").unwrap();
        assert_eq!(name.provider, "vm");
        assert_eq!(name.module, "memory");
        assert_eq!(name.function, "fault");
        assert_eq!(name.name, "page");
        assert_eq!(alloc::format!("{name}"), "vm:memory:fault:page");
        for invalid in [
            "",
            "vm:memory:fault",
            "a:b:c:d:e",
            ":b:c:d",
            "a::c:d",
            "a:b:c:",
        ] {
            assert_eq!(ProbeName::parse(invalid), None, "{invalid} accepted");
        }
    }

    #[test]
    fn registry_assigns_stable_ids_and_rejects_duplicates() {
        let mut reg = ProbeRegistry::new();
        assert!(reg.is_empty());
        let a = reg.register("vm:memory:fault:page").unwrap();
        let b = reg.register("sched:core:dispatch:pick").unwrap();
        assert_ne!(a, b);
        assert_eq!(reg.id("vm:memory:fault:page"), Some(a));
        assert_eq!(reg.id("missing:x:y:z"), None);
        assert_eq!(reg.name(0), None);
        assert_eq!(
            reg.register("vm:memory:fault:page"),
            Err(ProbeError::Duplicate)
        );
        assert_eq!(reg.register("bad"), Err(ProbeError::InvalidName));
        assert_eq!(reg.len(), 2);
        assert_eq!(
            reg.names(),
            alloc::vec!["sched:core:dispatch:pick", "vm:memory:fault:page"]
        );
    }
}
