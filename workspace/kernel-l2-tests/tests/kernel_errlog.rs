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
//! L2 : structured error log, verbatim kernel module.
#![allow(dead_code)]
extern crate alloc;

mod sync {
    pub use kernel_l2_tests::sync::*;
}

#[path = "../../kernel/src/errlog.rs"]
mod errlog;

use alloc::string::String;
use errlog::{
    events, format_record, ErrorLog, ErrorRecord, Severity, KERNEL_ERROR_TEMPLATES,
    MAX_DETAIL_BYTES,
};

#[test]
fn events_round_trip_through_the_log() {
    let log: ErrorLog<8> = ErrorLog::new(KERNEL_ERROR_TEMPLATES);
    let mut detail = [0u8; MAX_DETAIL_BYTES];
    detail[0..8].copy_from_slice(&0x4000u64.to_le_bytes());
    detail[8..16].copy_from_slice(&0x2000u64.to_le_bytes());
    log.record(ErrorRecord::new(
        events::OUT_OF_MEMORY,
        123,
        0x55,
        9,
        detail,
    ));
    log.record(ErrorRecord::with_detail(
        events::ACCESS_DENIED,
        456,
        0x66,
        10,
        &[],
    ));

    let snapshot = log.snapshot();
    assert_eq!(snapshot.len(), 2);
    assert_eq!(snapshot[0].id, events::OUT_OF_MEMORY);
    assert_eq!(snapshot[1].id, events::ACCESS_DENIED);
    assert_eq!(log.total(), 2);
    assert_eq!(log.dropped(), 0);

    let mut out = String::new();
    format_record(&snapshot[0], log.templates(), &mut out).unwrap();
    assert!(out.starts_with("out-of-memory [PERM] id=0xe0000003"));
    assert!(out.contains(" requested=16384"));
    assert!(out.contains(" task=8192"));
    assert!(out.contains(" resource=0x55"));

    let mut text = String::new();
    log.format_all(&mut text).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(text.lines().next().unwrap().starts_with("out-of-memory"));
}

#[test]
fn wrapping_ring_reports_latest_records() {
    let log: ErrorLog<2> = ErrorLog::new(KERNEL_ERROR_TEMPLATES);
    for step in 1..=5u64 {
        log.record(ErrorRecord::with_detail(
            events::DEVICE_TIMEOUT,
            step,
            step,
            step,
            &[],
        ));
    }
    assert_eq!(log.len(), 2);
    assert_eq!(log.total(), 5);
    assert_eq!(log.snapshot().len(), 2);
    let stamps: alloc::vec::Vec<u64> = log.snapshot().iter().map(|r| r.timestamp_ns).collect();
    assert_eq!(stamps, alloc::vec![4, 5]);
    assert_eq!(log.latest(1)[0].timestamp_ns, 5);
}

#[test]
fn unknown_event_formats_with_unknown_severity() {
    let record = ErrorRecord::with_detail(0x1234_5678, 9, 10, 11, &[]);
    let mut out = String::new();
    format_record(&record, KERNEL_ERROR_TEMPLATES, &mut out).unwrap();
    assert_eq!(
        out,
        "unknown [UNKN] id=0x12345678 resource=0xa task=11 ts=9"
    );
    assert_eq!(Severity::Unknown.as_str(), "UNKN");
}

#[test]
fn templates_cover_builtin_events() {
    for id in [
        events::PAGE_FAULT,
        events::DEVICE_TIMEOUT,
        events::OUT_OF_MEMORY,
        events::FILESYSTEM_IO,
        events::ACCESS_DENIED,
    ] {
        assert!(errlog::find_template(KERNEL_ERROR_TEMPLATES, id).is_some());
    }
    assert_eq!(errlog::KERNEL_ERRORS.capacity(), 64);
}
