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

//! Host-testable parsing/sanitisation helpers for the strate-wasm runtime.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::string::String;

/// Decode a LEB128-encoded `u32` at `idx`. Rejects overlong (>5 byte) and
/// out-of-range 5th bytes.
pub fn read_leb_u32(bytes: &[u8], mut idx: usize) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut shift = 0u32;
    for i in 0..5 {
        let b = *bytes.get(idx)?;
        idx += 1;
        // The 5th byte may only contribute the low 4 bits of a u32.
        if i == 4 && (b & 0xf0) != 0 {
            return None;
        }
        result |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some((result, idx));
        }
        shift += 7;
    }
    None
}

/// Walk the wasm section table and return the end of the last valid section.
pub fn wasm_effective_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 8 {
        return None;
    }
    if bytes[0] != 0x00
        || bytes[1] != b'a'
        || bytes[2] != b's'
        || bytes[3] != b'm'
        || bytes[4] != 0x01
        || bytes[5] != 0x00
        || bytes[6] != 0x00
        || bytes[7] != 0x00
    {
        return None;
    }
    let mut i = 8usize;
    while i < bytes.len() {
        let id = bytes[i];
        if id > 12 {
            return Some(i);
        }
        i += 1;
        let (section_len, next) = read_leb_u32(bytes, i)?;
        i = next;
        let end = i.checked_add(section_len as usize)?;
        if end > bytes.len() {
            return None;
        }
        i = end;
    }
    Some(i)
}

/// Decode a bounded length-prefixed UTF-8-ish IPC string. Non-ASCII and
/// control bytes are neutralised so labels/paths cannot smuggle escapes.
pub fn extract_string(payload: &[u8], offset: usize, len: usize) -> String {
    let Some(end) = offset.checked_add(len) else {
        return String::from("invalid");
    };
    if len == 0 || end > payload.len() {
        return String::from("invalid");
    }
    let slice = &payload[offset..end];
    let mut s = String::with_capacity(len);
    for &b in slice {
        if b.is_ascii() && !b.is_ascii_control() {
            s.push(b as char);
        } else {
            s.push('?');
        }
    }
    s
}

/// Sanitize an alias label so an IPC bootstrap message cannot inject path
/// separators or `..` segments into `/srv/strate-wasm/<label>`.
pub fn sanitize_label(raw: &str) -> String {
    let mut out = String::new();
    for &b in raw.as_bytes() {
        if out.len() >= 64 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(b as char);
        }
    }
    if out.is_empty() || out == "." || out == ".." {
        String::from("default")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leb128_bounds_and_overflow() {
        assert_eq!(read_leb_u32(&[0x00], 0), Some((0, 1)));
        assert_eq!(read_leb_u32(&[0xe5, 0x8e, 0x26], 0), Some((624_485, 3)));
        assert_eq!(read_leb_u32(&[0xff, 0xff, 0xff, 0xff, 0x0f], 0), Some((u32::MAX, 5)));
        assert_eq!(read_leb_u32(&[0xff, 0xff, 0xff, 0xff, 0x10], 0), None);
        assert_eq!(read_leb_u32(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], 0), None);
        assert_eq!(read_leb_u32(&[0x80], 0), None);
    }

    #[test]
    fn effective_len_validates_header_and_sections() {
        assert_eq!(wasm_effective_len(b""), None);
        assert_eq!(wasm_effective_len(b"\0asm\x01\0\0\0"), Some(8));
        let mut m = alloc::vec![0x00, b'a', b's', b'm', 1, 0, 0, 0];
        m.extend_from_slice(&[1, 4, 0, 0, 0, 0]); // type section, len 4
        m.extend_from_slice(&[0xff, 0xff]); // trailing non-section bytes
        assert_eq!(wasm_effective_len(&m), Some(m.len() - 2));
        // Truncated section length must be rejected.
        let mut bad = alloc::vec![0x00, b'a', b's', b'm', 1, 0, 0, 0];
        bad.extend_from_slice(&[1, 4, 0]);
        assert_eq!(wasm_effective_len(&bad), None);
        let mut bad_magic = alloc::vec![0x01, b'a', b's', b'm', 1, 0, 0, 0];
        assert_eq!(wasm_effective_len(&bad_magic), None);
        bad_magic.clear();
    }

    #[test]
    fn label_sanitisation_blocks_path_injection() {
        assert_eq!(sanitize_label(""), "default");
        assert_eq!(sanitize_label("."), "default");
        assert_eq!(sanitize_label(".."), "default");
        assert_eq!(sanitize_label("../../net"), "....net");
        assert_eq!(sanitize_label("a/b"), "ab");
        assert_eq!(sanitize_label("silo-1_obj.x"), "silo-1_obj.x");
        assert_eq!(sanitize_label(&"x".repeat(100)).len(), 64);
    }

    #[test]
    fn extract_string_is_bounded_and_escaped() {
        let payload = b"\x03a\x01\xffb";
        assert_eq!(extract_string(payload, 1, 4), "a??b");
        assert_eq!(extract_string(payload, 1, 0), "invalid");
        assert_eq!(extract_string(payload, 1, 100), "invalid");
        assert_eq!(extract_string(payload, usize::MAX, 2), "invalid");
    }
}
