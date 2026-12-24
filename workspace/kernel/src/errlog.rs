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
//! Structured error log.
//!
//! Kernel subsystems record compact [`ErrorRecord`] values with a stable
//! numeric identifier and an opaque detail payload. Decoding happens later,
//! in diagnostics or userspace tools, through a [`ErrorTemplate`] table:
//! the producer pays a fixed-size copy and never formats strings.
//!
//! ```text
//! producer ──▶ ErrorRecord { id, timestamp, resource, task, detail[32] }
//!                          │
//!                          ▼
//!             ErrorLog<N> ring (lock-protected)
//!                          │ snapshot
//!                          ▼
//!             format_record(record, templates, writer)
//! ```
//!
//! [`KERNEL_ERRORS`] is the shared ring for kernel events and
//! [`KERNEL_ERROR_TEMPLATES`] describes the events the core emits.

use crate::sync::SpinLock;
use alloc::vec::Vec;
use core::fmt::{self, Write};

/// Maximum size of the opaque per-record detail payload.
pub const MAX_DETAIL_BYTES: usize = 32;

/// Severity of an error record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Severity {
    /// Informational event.
    Info = 0,
    /// Recoverable, transient error.
    Temporary = 1,
    /// Error whose effects are still pending.
    Pending = 2,
    /// Permanent error.
    Permanent = 3,
    /// Severity not declared by the template.
    Unknown = 4,
}

impl Severity {
    /// Short printable label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Temporary => "TEMP",
            Self::Pending => "PEND",
            Self::Permanent => "PERM",
            Self::Unknown => "UNKN",
        }
    }
}

/// Interpretation of a value inside the detail payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FieldKind {
    /// Unsigned 8-bit integer.
    U8,
    /// Unsigned 16-bit integer.
    U16,
    /// Unsigned 32-bit integer.
    U32,
    /// Unsigned 64-bit integer.
    U64,
    /// Signed 32-bit integer.
    I32,
    /// Signed 64-bit integer.
    I64,
    /// Unsigned 32-bit integer printed in hexadecimal.
    Hex,
    /// Non-zero means true.
    Bool,
}

/// Describes one value in an error record detail payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorField {
    /// Field name used when formatting.
    pub name: &'static str,
    /// Byte offset of the value inside `ErrorRecord::detail`.
    pub offset: u8,
    /// How to read and print the value.
    pub kind: FieldKind,
}

impl ErrorField {
    /// Builds a field descriptor.
    pub const fn new(name: &'static str, offset: u8, kind: FieldKind) -> Self {
        Self { name, offset, kind }
    }

    fn size(self) -> usize {
        match self.kind {
            FieldKind::U8 | FieldKind::Bool => 1,
            FieldKind::U16 => 2,
            FieldKind::U32 | FieldKind::I32 | FieldKind::Hex => 4,
            FieldKind::U64 | FieldKind::I64 => 8,
        }
    }
}

/// Static description of an error identifier.
#[derive(Debug, Clone, Copy)]
pub struct ErrorTemplate {
    /// Stable numeric identifier shared by producers and decoders.
    pub id: u32,
    /// Short symbolic name.
    pub name: &'static str,
    /// Severity used when the template is displayed.
    pub severity: Severity,
    /// Fields carried in the detail payload, in display order.
    pub fields: &'static [ErrorField],
}

/// One entry of the error log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorRecord {
    /// Identifier of the event, matched against [`ErrorTemplate::id`].
    pub id: u32,
    /// Monotonic timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Identifier of the resource involved (device, address, silo...).
    pub resource: u64,
    /// Task identifier, or zero when not applicable.
    pub task: u64,
    /// Opaque payload decoded through the template.
    pub detail: [u8; MAX_DETAIL_BYTES],
}

impl ErrorRecord {
    /// Builds a record from a complete detail payload.
    pub const fn new(
        id: u32,
        timestamp_ns: u64,
        resource: u64,
        task: u64,
        detail: [u8; MAX_DETAIL_BYTES],
    ) -> Self {
        Self {
            id,
            timestamp_ns,
            resource,
            task,
            detail,
        }
    }

    /// Builds a record from a byte slice, zero-padding or truncating it to
    /// [`MAX_DETAIL_BYTES`].
    pub fn with_detail(
        id: u32,
        timestamp_ns: u64,
        resource: u64,
        task: u64,
        detail: &[u8],
    ) -> Self {
        let mut payload = [0u8; MAX_DETAIL_BYTES];
        let len = detail.len().min(MAX_DETAIL_BYTES);
        payload[..len].copy_from_slice(&detail[..len]);
        Self::new(id, timestamp_ns, resource, task, payload)
    }
}

/// Built-in event identifiers.
pub mod events {
    /// Page fault taken by a user task.
    pub const PAGE_FAULT: u32 = 0xE000_0001;
    /// Device operation timed out.
    pub const DEVICE_TIMEOUT: u32 = 0xE000_0002;
    /// Allocation failed because memory is exhausted.
    pub const OUT_OF_MEMORY: u32 = 0xE000_0003;
    /// Filesystem backend reported an I/O error.
    pub const FILESYSTEM_IO: u32 = 0xE000_0004;
    /// Operation denied by capability or privilege checks.
    pub const ACCESS_DENIED: u32 = 0xE000_0005;
}

/// Templates for the [`events`] identifiers.
pub static KERNEL_ERROR_TEMPLATES: &[ErrorTemplate] = &[
    ErrorTemplate {
        id: events::PAGE_FAULT,
        name: "page-fault",
        severity: Severity::Temporary,
        fields: &[
            ErrorField::new("address", 0, FieldKind::U64),
            ErrorField::new("error-code", 8, FieldKind::Hex),
            ErrorField::new("task", 16, FieldKind::U64),
        ],
    },
    ErrorTemplate {
        id: events::DEVICE_TIMEOUT,
        name: "device-timeout",
        severity: Severity::Temporary,
        fields: &[
            ErrorField::new("device", 0, FieldKind::U64),
            ErrorField::new("opcode", 8, FieldKind::U32),
            ErrorField::new("timeout-ms", 12, FieldKind::U32),
        ],
    },
    ErrorTemplate {
        id: events::OUT_OF_MEMORY,
        name: "out-of-memory",
        severity: Severity::Permanent,
        fields: &[
            ErrorField::new("requested", 0, FieldKind::U64),
            ErrorField::new("task", 8, FieldKind::U64),
        ],
    },
    ErrorTemplate {
        id: events::FILESYSTEM_IO,
        name: "filesystem-io",
        severity: Severity::Temporary,
        fields: &[
            ErrorField::new("scheme", 0, FieldKind::U32),
            ErrorField::new("block", 4, FieldKind::U64),
            ErrorField::new("error", 12, FieldKind::I32),
        ],
    },
    ErrorTemplate {
        id: events::ACCESS_DENIED,
        name: "access-denied",
        severity: Severity::Info,
        fields: &[
            ErrorField::new("task", 0, FieldKind::U64),
            ErrorField::new("operation", 8, FieldKind::U32),
        ],
    },
];

/// Finds the template matching `id`.
pub fn find_template(templates: &[ErrorTemplate], id: u32) -> Option<&ErrorTemplate> {
    templates.iter().find(|template| template.id == id)
}

fn read_unsigned(detail: &[u8], offset: usize, size: usize) -> Option<u64> {
    let end = offset.checked_add(size)?;
    let bytes = detail.get(offset..end)?;
    let mut value = 0u64;
    for (index, byte) in bytes.iter().enumerate() {
        value |= (*byte as u64) << (index * 8);
    }
    Some(value)
}

fn write_field(out: &mut dyn Write, field: &ErrorField, detail: &[u8]) -> fmt::Result {
    let size = field.size();
    let raw = read_unsigned(detail, field.offset as usize, size);
    write!(out, " {}=", field.name)?;
    let Some(raw) = raw else {
        return out.write_str("?");
    };
    match field.kind {
        FieldKind::U8 | FieldKind::U16 | FieldKind::U32 | FieldKind::U64 => write!(out, "{raw}"),
        FieldKind::I32 => write!(out, "{}", raw as u32 as i32),
        FieldKind::I64 => write!(out, "{}", raw as i64),
        FieldKind::Hex => write!(out, "0x{:x}", raw as u32),
        FieldKind::Bool => out.write_str(if raw != 0 { "true" } else { "false" }),
    }
}

/// Formats a record using the matching template, or prints the raw
/// identifier when no template is registered for it.
pub fn format_record(
    record: &ErrorRecord,
    templates: &[ErrorTemplate],
    out: &mut dyn Write,
) -> fmt::Result {
    match find_template(templates, record.id) {
        Some(template) => {
            write!(
                out,
                "{} [{}] id=0x{:08x} resource=0x{:x} task={} ts={}",
                template.name,
                template.severity.as_str(),
                record.id,
                record.resource,
                record.task,
                record.timestamp_ns,
            )?;
            for field in template.fields {
                write_field(out, field, &record.detail)?;
            }
            Ok(())
        }
        None => write!(
            out,
            "unknown [{}] id=0x{:08x} resource=0x{:x} task={} ts={}",
            Severity::Unknown.as_str(),
            record.id,
            record.resource,
            record.task,
            record.timestamp_ns,
        ),
    }
}

/// Fixed-capacity ring of error records.
pub struct ErrorLog<const N: usize> {
    templates: &'static [ErrorTemplate],
    ring: SpinLock<Ring<N>>,
}

struct Ring<const N: usize> {
    records: [Option<ErrorRecord>; N],
    next: usize,
    total: u64,
    dropped: u64,
}

impl<const N: usize> Ring<N> {
    const fn new() -> Self {
        Self {
            records: [None; N],
            next: 0,
            total: 0,
            dropped: 0,
        }
    }

    fn stored(&self) -> usize {
        if N == 0 {
            0
        } else if self.total < N as u64 {
            self.total as usize
        } else {
            N
        }
    }
}

impl<const N: usize> ErrorLog<N> {
    /// Creates an error log using `templates` for decoding.
    pub const fn new(templates: &'static [ErrorTemplate]) -> Self {
        Self {
            templates,
            ring: SpinLock::new(Ring::new()),
        }
    }

    /// Templates used by this log.
    pub fn templates(&self) -> &'static [ErrorTemplate] {
        self.templates
    }

    /// Records an event. When the ring is full, the oldest record is
    /// overwritten. A zero-capacity log counts the record as dropped.
    pub fn record(&self, record: ErrorRecord) {
        let mut ring = self.ring.lock();
        ring.total = ring.total.saturating_add(1);
        if N == 0 {
            ring.dropped = ring.dropped.saturating_add(1);
            return;
        }
        let next = ring.next;
        ring.records[next] = Some(record);
        ring.next = (next + 1) % N;
    }

    /// Number of records currently retained.
    pub fn len(&self) -> usize {
        self.ring.lock().stored()
    }

    /// Returns `true` when no record is retained.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Ring capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Total number of records submitted since creation.
    pub fn total(&self) -> u64 {
        self.ring.lock().total
    }

    /// Number of records refused because the log had no capacity.
    pub fn dropped(&self) -> u64 {
        self.ring.lock().dropped
    }

    /// Snapshot of the retained records, oldest first.
    pub fn snapshot(&self) -> Vec<ErrorRecord> {
        let ring = self.ring.lock();
        let count = ring.stored();
        let mut out = Vec::with_capacity(count);
        if count == 0 {
            return out;
        }
        let start = if ring.total < N as u64 { 0 } else { ring.next };
        for step in 0..count {
            if let Some(record) = ring.records[(start + step) % N] {
                out.push(record);
            }
        }
        out
    }

    /// Snapshot limited to the `max` most recent records, oldest first.
    pub fn latest(&self, max: usize) -> Vec<ErrorRecord> {
        let mut all = self.snapshot();
        if all.len() > max {
            all.drain(..all.len() - max);
        }
        all
    }

    /// Formats the retained records, one per line.
    pub fn format_all(&self, out: &mut dyn Write) -> fmt::Result {
        for record in self.snapshot() {
            format_record(&record, self.templates, out)?;
            out.write_char('\n')?;
        }
        Ok(())
    }
}

/// Shared kernel error log.
pub static KERNEL_ERRORS: ErrorLog<64> = ErrorLog::new(KERNEL_ERROR_TEMPLATES);

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn sample(id: u32, timestamp_ns: u64) -> ErrorRecord {
        ErrorRecord::with_detail(id, timestamp_ns, 0x10, 7, &[1, 2, 3, 4])
    }

    #[test]
    fn ring_keeps_the_newest_records_in_order() {
        let log: ErrorLog<3> = ErrorLog::new(KERNEL_ERROR_TEMPLATES);
        assert!(log.is_empty());
        assert_eq!(log.capacity(), 3);
        for index in 0..5 {
            log.record(sample(events::PAGE_FAULT, index));
        }
        assert_eq!(log.len(), 3);
        assert_eq!(log.total(), 5);
        assert_eq!(log.dropped(), 0);
        let ids: Vec<u64> = log.snapshot().iter().map(|r| r.timestamp_ns).collect();
        assert_eq!(ids, alloc::vec![2, 3, 4]);

        let latest = log.latest(2);
        assert_eq!(
            latest.iter().map(|r| r.timestamp_ns).collect::<Vec<_>>(),
            alloc::vec![3, 4]
        );
        assert_eq!(log.latest(99).len(), 3);
    }

    #[test]
    fn zero_capacity_log_counts_dropped() {
        let log: ErrorLog<0> = ErrorLog::new(&[]);
        log.record(sample(1, 0));
        log.record(sample(2, 0));
        assert_eq!(log.len(), 0);
        assert!(log.is_empty());
        assert_eq!(log.total(), 2);
        assert_eq!(log.dropped(), 2);
        assert!(log.snapshot().is_empty());
    }

    #[test]
    fn templates_are_unique() {
        for (i, template) in KERNEL_ERROR_TEMPLATES.iter().enumerate() {
            for other in &KERNEL_ERROR_TEMPLATES[i + 1..] {
                assert_ne!(template.id, other.id);
            }
            assert!(!template.name.is_empty());
        }
        assert_eq!(
            find_template(KERNEL_ERROR_TEMPLATES, events::OUT_OF_MEMORY).map(|t| t.name),
            Some("out-of-memory")
        );
        assert!(find_template(KERNEL_ERROR_TEMPLATES, 0xDEAD_BEEF).is_none());
    }

    #[test]
    fn known_template_decodes_fields() {
        let mut detail = [0u8; MAX_DETAIL_BYTES];
        detail[0..8].copy_from_slice(&0x1234_5678_9ABC_DEF0u64.to_le_bytes());
        detail[8..12].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        detail[16..24].copy_from_slice(&42u64.to_le_bytes());
        let record = ErrorRecord::new(events::PAGE_FAULT, 1000, 0xABC, 9, detail);
        let mut out = String::new();
        format_record(&record, KERNEL_ERROR_TEMPLATES, &mut out).unwrap();
        assert!(out.starts_with("page-fault [TEMP] id=0xe0000001"));
        assert!(out.contains(" address=1311768467463790320"));
        assert!(out.contains(" error-code=0xdeadbeef"));
        assert!(out.contains(" task=42"));
        assert!(out.contains(" resource=0xabc"));
        assert!(out.contains(" ts=1000"));
    }

    #[test]
    fn signed_hex_bool_and_short_detail_fields() {
        static FIELDS: &[ErrorField] = &[
            ErrorField::new("neg", 0, FieldKind::I32),
            ErrorField::new("big", 4, FieldKind::I64),
            ErrorField::new("hex", 12, FieldKind::Hex),
            ErrorField::new("flag", 16, FieldKind::Bool),
            ErrorField::new("small", 17, FieldKind::U8),
            ErrorField::new("wide", 18, FieldKind::U16),
            ErrorField::new("missing", 30, FieldKind::U64),
        ];
        static TEMPLATES: &[ErrorTemplate] = &[ErrorTemplate {
            id: 7,
            name: "mixed",
            severity: Severity::Pending,
            fields: FIELDS,
        }];
        let mut detail = [0u8; MAX_DETAIL_BYTES];
        detail[0..4].copy_from_slice(&(-5i32).to_le_bytes());
        detail[4..12].copy_from_slice(&(-0x1_0000_0000i64).to_le_bytes());
        detail[12..16].copy_from_slice(&0x00c0_ffeeu32.to_le_bytes());
        detail[16] = 1;
        detail[17] = 250;
        detail[18..20].copy_from_slice(&65000u16.to_le_bytes());
        let record = ErrorRecord::new(7, 3, 4, 5, detail);
        let mut out = String::new();
        format_record(&record, TEMPLATES, &mut out).unwrap();
        assert!(out.contains("mixed [PEND] id=0x00000007"));
        assert!(out.contains(" neg=-5"));
        assert!(out.contains(" big=-4294967296"));
        assert!(out.contains(" hex=0xc0ffee"));
        assert!(out.contains(" flag=true"));
        assert!(out.contains(" small=250"));
        assert!(out.contains(" wide=65000"));
        assert!(out.contains(" missing=?"));
    }

    #[test]
    fn unknown_template_keeps_identifier() {
        let record = sample(0xDEAD_BEEF, 77);
        let mut out = String::new();
        format_record(&record, KERNEL_ERROR_TEMPLATES, &mut out).unwrap();
        assert_eq!(
            out,
            "unknown [UNKN] id=0xdeadbeef resource=0x10 task=7 ts=77"
        );
    }

    #[test]
    fn with_detail_pads_and_truncates() {
        let short = ErrorRecord::with_detail(1, 2, 3, 4, &[9, 8]);
        assert_eq!(&short.detail[..3], &[9, 8, 0]);
        assert!(short.detail[2..].iter().all(|b| *b == 0));

        let long: [u8; MAX_DETAIL_BYTES + 4] = [0xAA; MAX_DETAIL_BYTES + 4];
        let full = ErrorRecord::with_detail(1, 2, 3, 4, &long);
        assert!(full.detail.iter().all(|b| *b == 0xAA));
    }

    #[test]
    fn format_all_writes_one_record_per_line() {
        let log: ErrorLog<4> = ErrorLog::new(KERNEL_ERROR_TEMPLATES);
        log.record(ErrorRecord::with_detail(
            events::OUT_OF_MEMORY,
            10,
            0,
            1,
            &0u64.to_le_bytes(),
        ));
        log.record(ErrorRecord::with_detail(
            events::ACCESS_DENIED,
            20,
            0,
            2,
            &[],
        ));
        let mut out = String::new();
        log.format_all(&mut out).unwrap();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("out-of-memory [PERM]"));
        assert!(lines[1].starts_with("access-denied [INFO]"));
        assert_eq!(log.templates().len(), KERNEL_ERROR_TEMPLATES.len());
    }

    #[test]
    fn kernel_log_accepts_events() {
        KERNEL_ERRORS.record(ErrorRecord::with_detail(
            events::DEVICE_TIMEOUT,
            42,
            0xBEEF,
            3,
            &[0xEF, 0xBE, 0xAD, 0xDE],
        ));
        let mut out = String::new();
        let snapshot = KERNEL_ERRORS.snapshot();
        assert!(!snapshot.is_empty());
        let last = snapshot.last().unwrap();
        format_record(last, KERNEL_ERRORS.templates(), &mut out).unwrap();
        assert!(out.contains("device-timeout [TEMP]"));
        assert!(out.contains(" device=3735928559"));
        assert!(out.contains(" timeout-ms=0"));
    }
}
