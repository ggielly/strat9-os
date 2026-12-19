//! Encoding of READDIR replies.
//!
//! Reply layout (parsed by `workspace/kernel/src/vfs/scheme.rs`):
//! `[status u32][next_cursor u16][entry_count u8][used_bytes u8]`
//! followed by `entry_count` entries
//! `[ino u64][file_type u8][name_len u8][name bytes]`.
//! `next_cursor == END_CURSOR` means end of directory.

use strat9_abi::data::DT_REG;

/// Size of the reply header before the first entry.
pub const REPLY_HEADER_LEN: usize = 8;
/// Size of one entry header before the name bytes.
pub const ENTRY_HEADER_LEN: usize = 10;
/// Cursor value meaning "no more entries".
pub const END_CURSOR: u16 = u16::MAX;

/// Encode entries starting at `cursor` into `payload`.
///
/// Returns `(next_cursor, entry_count, used_bytes)`. Entries that do not
/// fit are left for the next call. An entry too large for an empty page is
/// skipped so the cursor always makes progress (never a busy loop).
///
/// A payload shorter than [`REPLY_HEADER_LEN`] encodes nothing and reports
/// [`END_CURSOR`]. Names longer than `u8::MAX` can never be represented on
/// the wire and are skipped the same way. `used_bytes` and each `name_len`
/// are `u8` fields, so the encoded page is capped at
/// `REPLY_HEADER_LEN + u8::MAX` bytes even when `payload` is larger.
pub fn encode_readdir(entries: &[&str], cursor: u16, payload: &mut [u8]) -> (u16, u8, u8) {
    if payload.len() < REPLY_HEADER_LEN {
        return (END_CURSOR, 0, 0);
    }
    let encoded_len = payload.len().min(REPLY_HEADER_LEN + u8::MAX as usize);
    let payload = &mut payload[..encoded_len];
    let mut idx = cursor as usize;
    let mut used = 0usize;
    let mut count = 0u8;

    while idx < entries.len() {
        let name = entries[idx];
        // The wire field is one byte: such a name can never fit any page.
        if name.len() > u8::MAX as usize {
            if count == 0 {
                idx += 1;
            }
            break;
        }
        let need = ENTRY_HEADER_LEN + name.len();
        let off = REPLY_HEADER_LEN + used;
        if off + need > payload.len() {
            if count == 0 {
                // Nothing fits even on an empty page: skip to guarantee
                // that a client retrying with the returned cursor advances.
                idx += 1;
            }
            break;
        }
        payload[off..off + 8].copy_from_slice(&((idx as u64) + 1).to_le_bytes());
        payload[off + 8] = DT_REG;
        payload[off + 9] = name.len() as u8;
        payload[off + 10..off + 10 + name.len()].copy_from_slice(name.as_bytes());
        used += need;
        count += 1;
        idx += 1;
    }

    // `END_CURSOR` is the sentinel for "done": a real cursor must stay
    // below it, so a directory with more than u16::MAX entries ends
    // early rather than returning a non-monotonic cursor.
    let next = if idx >= entries.len() || idx >= END_CURSOR as usize {
        END_CURSOR
    } else {
        idx as u16
    };
    payload[0..4].fill(0);
    payload[4..6].copy_from_slice(&next.to_le_bytes());
    payload[6] = count;
    payload[7] = used as u8;
    (next, count, used as u8)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;
    use alloc::{string::String, vec, vec::Vec};

    fn entries(payload: &[u8], count: u8) -> Vec<(u64, u8, String)> {
        let mut out = Vec::new();
        let mut off = REPLY_HEADER_LEN;
        for _ in 0..count {
            let ino = u64::from_le_bytes(payload[off..off + 8].try_into().unwrap());
            let file_type = payload[off + 8];
            let name_len = payload[off + 9] as usize;
            let name = core::str::from_utf8(&payload[off + 10..off + 10 + name_len])
                .unwrap()
                .into();
            out.push((ino, file_type, name));
            off += ENTRY_HEADER_LEN + name_len;
        }
        out
    }

    fn random_name(rng: &mut Rng) -> String {
        // Bias towards realistic short names, sometimes over the u8 limit.
        let len = match rng.below(10) {
            0 => 255 + rng.below(40),
            _ => rng.below(24),
        };
        let mut name = String::new();
        for _ in 0..len {
            name.push((b'a' + (rng.next_u64() % 26) as u8) as char);
        }
        name
    }

    #[test]
    fn encodes_all_entries_when_they_fit() {
        let mut payload = vec![0u8; 240];
        let names = ["ip", "address", "tcp"];
        let (next, count, used) = encode_readdir(&names, 0, &mut payload);
        assert_eq!(next, END_CURSOR);
        assert_eq!(count, 3);
        assert_eq!(
            used as usize,
            names.iter().map(|n| ENTRY_HEADER_LEN + n.len()).sum::<usize>()
        );
        assert_eq!(
            entries(&payload, count),
            alloc::vec![
                (1, DT_REG, "ip".into()),
                (2, DT_REG, "address".into()),
                (3, DT_REG, "tcp".into())
            ]
        );
    }

    #[test]
    fn pages_when_payload_is_small() {
        // Header + two entries of 10 + 2 bytes each = 32 bytes.
        let mut payload = vec![0u8; REPLY_HEADER_LEN + 2 * (ENTRY_HEADER_LEN + 2)];
        let names = ["aa", "bb", "cc"];
        let (next, count, _) = encode_readdir(&names, 0, &mut payload);
        assert_eq!(count, 2);
        assert_eq!(next, 2);
        assert_eq!(
            entries(&payload, count),
            alloc::vec![(1, DT_REG, "aa".into()), (2, DT_REG, "bb".into())]
        );

        // Continue from the returned cursor.
        let (next, count, _) = encode_readdir(&names, next, &mut payload);
        assert_eq!(count, 1);
        assert_eq!(next, END_CURSOR);
        assert_eq!(entries(&payload, count), alloc::vec![(3, DT_REG, "cc".into())]);
    }

    #[test]
    fn cursor_past_the_end_reports_end() {
        let mut payload = vec![0u8; 240];
        let (next, count, used) = encode_readdir(&["a"], 7, &mut payload);
        assert_eq!(next, END_CURSOR);
        assert_eq!(count, 0);
        assert_eq!(used, 0);
    }

    #[test]
    fn oversize_entry_is_skipped_to_guarantee_progress() {
        let mut payload = vec![0u8; REPLY_HEADER_LEN + 4];
        let names = ["way-too-long", "ok"];
        let (next, count, _) = encode_readdir(&names, 0, &mut payload);
        // First entry cannot ever fit: skip it rather than looping forever.
        assert_eq!(next, 1);
        assert_eq!(count, 0);
    }

    #[test]
    fn payload_shorter_than_header_encodes_nothing() {
        for len in 0..REPLY_HEADER_LEN {
            let mut payload = vec![0xAAu8; len];
            assert_eq!(encode_readdir(&["a"], 0, &mut payload), (END_CURSOR, 0, 0));
        }
    }

    #[test]
    fn name_longer_than_wire_field_is_skipped() {
        let long = "x".repeat(256);
        let mut payload = vec![0u8; 240];
        let (next, count, _) = encode_readdir(&[long.as_str(), "ok"], 0, &mut payload);
        assert_eq!(count, 0);
        assert_eq!(next, 1);
        let (next, count, _) = encode_readdir(&[long.as_str(), "ok"], next, &mut payload);
        assert_eq!(next, END_CURSOR);
        assert_eq!(entries(&payload, count), alloc::vec![(2, DT_REG, "ok".into())]);
    }

    #[test]
    fn fuzz_encoding_keeps_the_wire_consistent() {
        let mut rng = Rng::new(0x5eed);
        for _ in 0..2000 {
            let names: Vec<String> = (0..rng.below(40)).map(|_| random_name(&mut rng)).collect();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let cursor = rng.next_u64() as u16;
            let payload_len = rng.below(400);
            let mut payload = vec![0xFFu8; payload_len];

            let (next, count, used) = encode_readdir(&refs, cursor, &mut payload);
            if payload_len < REPLY_HEADER_LEN {
                assert_eq!((next, count, used), (END_CURSOR, 0, 0));
                continue;
            }

            // The header always mirrors the returned tuple.
            assert_eq!(payload[0..4], [0u8; 4]);
            assert_eq!(u16::from_le_bytes([payload[4], payload[5]]), next);
            assert_eq!(payload[6], count);
            assert_eq!(payload[7], used);

            // Encoded entries are exactly the next input entries.
            let decoded = entries(&payload, count);
            assert_eq!(decoded.len(), count as usize);
            for (i, (ino, file_type, name)) in decoded.iter().enumerate() {
                let idx = cursor as usize + i;
                assert_eq!(*ino, idx as u64 + 1);
                assert_eq!(*file_type, DT_REG);
                assert_eq!(name.as_str(), refs[idx]);
            }

            // A non-final cursor always advances.
            if next != END_CURSOR {
                assert!(next > cursor);
                let (next2, ..) = encode_readdir(&refs, next, &mut payload);
                assert!(next2 == END_CURSOR || next2 > next);
            }
        }
    }

    #[test]
    fn paging_terminates_and_visits_entries_in_order() {
        let names: Vec<String> = (0..1000).map(|i| format!("entry-{i}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut payload = vec![0u8; 240];
        let mut cursor = 0u16;
        let mut seen = Vec::new();
        for _ in 0..=refs.len() {
            let (next, count, _) = encode_readdir(&refs, cursor, &mut payload);
            for (_, _, name) in entries(&payload, count) {
                seen.push(name);
            }
            if next == END_CURSOR {
                break;
            }
            assert!(next > cursor);
            cursor = next;
        }
        assert_eq!(seen, names);
    }

    #[test]
    fn cursor_never_wraps_past_the_u16_sentinel() {
        // The wire cursor is a u16 with u16::MAX as the end sentinel: past
        // that point the encoder must report the end, not wrap to 0.
        let names = vec![""; 70_000];
        let mut payload = vec![0u8; 240];
        let (next, count, _) = encode_readdir(&names, 65_534, &mut payload);
        assert!(count > 0);
        assert_eq!(next, END_CURSOR);
    }

    #[test]
    fn root_entries_page_through_completely() {
        let mut payload = vec![0u8; 240];
        let mut cursor = 0u16;
        let mut seen = Vec::new();
        loop {
            let (next, count, _) =
                encode_readdir(crate::paths::ROOT_ENTRIES, cursor, &mut payload);
            for (_, _, name) in entries(&payload, count) {
                seen.push(name);
            }
            if next == END_CURSOR {
                break;
            }
            assert!(next > cursor);
            cursor = next;
        }
        let expected: Vec<String> = crate::paths::ROOT_ENTRIES
            .iter()
            .map(|name| String::from(*name))
            .collect();
        assert_eq!(seen, expected);
    }
}
