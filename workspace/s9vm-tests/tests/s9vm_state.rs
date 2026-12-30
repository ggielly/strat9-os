//! L2: versioned device-state section codec.

extern crate alloc;

#[path = "../../kernel/src/s9vm/state.rs"]
mod state;

use state::{
    read_section, write_section, StateError, StateHeader, StateIo, HEADER_SIZE, VERSION,
};

#[test]
fn primitives_and_bounded_blobs_roundtrip() {
    let mut io = StateIo::writer(64);
    io.write_u8(0xA5).unwrap();
    io.write_u16(0xBEEF).unwrap();
    io.write_u32(0x1234_5678).unwrap();
    io.write_u64(0x0123_4567_89AB_CDEF).unwrap();
    io.write_bool(true).unwrap();
    io.write_bool(false).unwrap();
    io.write_blob(b"blob", 4).unwrap();
    io.write_blob(&[], 0).unwrap();
    let bytes = io.finish();
    let mut reader = StateIo::reader(&bytes);
    assert_eq!(reader.read_u8().unwrap(), 0xA5);
    assert_eq!(reader.read_u16().unwrap(), 0xBEEF);
    assert_eq!(reader.read_u32().unwrap(), 0x1234_5678);
    assert_eq!(reader.read_u64().unwrap(), 0x0123_4567_89AB_CDEF);
    assert!(reader.read_bool().unwrap());
    assert!(!reader.read_bool().unwrap());
    assert_eq!(reader.read_blob(4).unwrap(), b"blob");
    assert_eq!(reader.read_blob(0).unwrap(), b"");
    assert!(reader.ensure_end().is_ok());
}

#[test]
fn reader_rejects_truncation_overflow_and_bad_values() {
    let mut io = StateIo::writer(16);
    io.write_u32(7).unwrap();
    io.write_blob(b"abc", 3).unwrap();
    let bytes = io.finish();
    for cut in 0..bytes.len() {
        let mut reader = StateIo::reader(&bytes[..cut]);
        let result = reader.read_u32().and_then(|value| {
            assert_eq!(value, 7);
            reader.read_blob(3)
        });
        assert!(result.is_err(), "cut {cut}");
    }
    let mut reader = StateIo::reader(&bytes);
    assert_eq!(reader.read_u32().unwrap(), 7);
    assert_eq!(reader.read_blob(2), Err(StateError::LimitExceeded));
    let mut bad_bool = StateIo::writer(1);
    bad_bool.write_u8(2).unwrap();
    let bad = bad_bool.finish();
    assert_eq!(
        StateIo::reader(&bad).read_bool(),
        Err(StateError::InvalidValue)
    );
    let mut long = StateIo::writer(8);
    assert_eq!(long.write_blob(&[0; 5], 4), Err(StateError::LimitExceeded));
    let trailing = {
        let mut io = StateIo::writer(2);
        io.write_u8(1).unwrap();
        io.finish()
    };
    let mut reader = StateIo::reader(&trailing);
    assert_eq!(reader.read_u8().unwrap(), 1);
    assert_eq!(reader.ensure_end(), Ok(()));
    let mut reader = StateIo::reader(&[1, 2]);
    assert_eq!(reader.read_u8().unwrap(), 1);
    assert_eq!(reader.ensure_end(), Err(StateError::TrailingBytes));
    assert_eq!(
        StateIo::reader(&[]).read_u32(),
        Err(StateError::Truncated)
    );
}

#[test]
fn section_header_is_versioned_and_validated() {
    let mut io = StateIo::writer(32);
    write_section(&mut io, 0x1234).unwrap();
    io.write_u32(9).unwrap();
    let bytes = io.finish();
    assert_eq!(bytes.len(), HEADER_SIZE + 4);
    let mut reader = StateIo::reader(&bytes);
    let header = read_section(&mut reader, 0x1234).unwrap();
    assert_eq!(
        header,
        StateHeader {
            id: 0x1234,
            version: VERSION,
            min_version: VERSION,
            flags: 0,
        }
    );
    assert_eq!(reader.read_u32().unwrap(), 9);
    assert!(reader.ensure_end().is_ok());

    let mut bad_id = StateIo::reader(&bytes);
    assert_eq!(read_section(&mut bad_id, 0x9999), Err(StateError::BadId));

    let mut future = bytes.clone();
    future[4..6].copy_from_slice(&(VERSION + 1).to_le_bytes());
    future[6..8].copy_from_slice(&(VERSION + 1).to_le_bytes());
    assert_eq!(
        read_section(&mut StateIo::reader(&future), 0x1234),
        Err(StateError::UnsupportedVersion)
    );

    // A newer payload format that stays readable by older readers
    // (min_version <= reader_version) is accepted.
    let mut compatible = bytes.clone();
    compatible[4..6].copy_from_slice(&(VERSION + 1).to_le_bytes());
    let header = state::StateIo::reader(&compatible)
        .read_header(0x1234, VERSION)
        .expect("compatible newer version accepted");
    assert_eq!(header.version, VERSION + 1);
    assert_eq!(header.min_version, VERSION);
    assert_eq!(
        state::StateIo::reader(&compatible).read_header(0x1234, VERSION - 1),
        Err(StateError::UnsupportedVersion)
    );

    let mut too_new_min = bytes.clone();
    too_new_min[6..8].copy_from_slice(&(VERSION + 1).to_le_bytes());
    assert_eq!(
        read_section(&mut StateIo::reader(&too_new_min), 0x1234),
        Err(StateError::InvalidValue)
    );

    let mut bad_order = bytes.clone();
    bad_order[6..8].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        read_section(&mut StateIo::reader(&bad_order), 0x1234),
        Err(StateError::InvalidValue)
    );

    let mut bad_flags = bytes.clone();
    bad_flags[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        read_section(&mut StateIo::reader(&bad_flags), 0x1234),
        Err(StateError::InvalidValue)
    );

    let mut writer = StateIo::writer(12);
    assert_eq!(
        writer.write_header(StateHeader {
            id: 1,
            version: 1,
            min_version: 2,
            flags: 0,
        }),
        Err(StateError::InvalidValue)
    );
    assert_eq!(
        writer.write_header(StateHeader {
            id: 1,
            version: 1,
            min_version: 0,
            flags: 0,
        }),
        Err(StateError::InvalidValue)
    );
    assert_eq!(
        writer.write_u8(1).and_then(|_| StateIo::reader(&[]).write_u8(1)),
        Err(StateError::InvalidValue)
    );
}

#[test]
fn writer_rejects_reads_and_reader_rejects_writes() {
    let mut writer = StateIo::writer(4);
    assert_eq!(writer.read_u8(), Err(StateError::InvalidValue));
    let mut reader = StateIo::reader(&[0]);
    assert_eq!(reader.write_u8(1), Err(StateError::InvalidValue));
}
