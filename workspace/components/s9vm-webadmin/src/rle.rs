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

//! PackBits-style RLE used by the pixel console stream.
//!
//! Control byte `0..=127` is a literal run of `n + 1` bytes, `129..=255` is a
//! repeat of the next byte `257 - n` times, and `128` is ignored. The encoder
//! never emits a repeat for runs shorter than 3 bytes; the server only picks
//! the RLE encoding when it is strictly shorter than the raw chunk.

use alloc::vec::Vec;

/// Encodes `input` using PackBits and appends to `out`.
pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    let len = input.len();
    let mut i = 0usize;
    while i < len {
        let mut run = 1usize;
        while i + run < len && run < 128 && input[i + run] == input[i] {
            run += 1;
        }
        if run >= 3 {
            out.push((257 - run) as u8);
            out.push(input[i]);
            i += run;
            continue;
        }
        let start = i;
        let mut lit = 0usize;
        while i < len && lit < 128 {
            if i + 2 < len && input[i] == input[i + 1] && input[i] == input[i + 2] {
                break;
            }
            i += 1;
            lit += 1;
        }
        out.push((lit - 1) as u8);
        out.extend_from_slice(&input[start..start + lit]);
    }
}

/// Decodes PackBits input, refusing output larger than `max_out`.
pub fn decode(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < input.len() {
        let header = input[i];
        i += 1;
        match header {
            0..=127 => {
                let n = header as usize + 1;
                if i + n > input.len() || out.len() + n > max_out {
                    return None;
                }
                out.extend_from_slice(&input[i..i + n]);
                i += n;
            }
            128 => {}
            _ => {
                let n = (257 - header as usize) as usize;
                if i >= input.len() || out.len() + n > max_out {
                    return None;
                }
                let value = input[i];
                i += 1;
                out.resize(out.len() + n, value);
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(data: &[u8]) {
        let mut enc = Vec::new();
        encode(data, &mut enc);
        let dec = decode(&enc, data.len()).unwrap();
        assert_eq!(dec, data, "len {}", data.len());
    }

    #[test]
    fn roundtrips_common_patterns() {
        roundtrip(b"");
        roundtrip(b"a");
        roundtrip(b"ab");
        roundtrip(b"aaa");
        roundtrip(b"aaaa");
        roundtrip(b"abcabcabc");
        roundtrip(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let mut mixed = Vec::new();
        mixed.extend_from_slice(&[7u8; 300]);
        mixed.extend_from_slice(b"hello world");
        mixed.extend_from_slice(&[0u8; 1]);
        mixed.extend_from_slice(&[9u8; 128]);
        mixed.extend_from_slice(&[1, 2, 3, 1, 2, 3, 1, 2, 3]);
        roundtrip(&mixed);
        let all = (0..=255u8).cycle().take(1024).collect::<Vec<u8>>();
        roundtrip(&all);
        let noise: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 24) as u8)
            .collect();
        roundtrip(&noise);
    }

    #[test]
    fn encode_compresses_runs_and_caps_lengths() {
        let mut out = Vec::new();
        encode(&[0xAAu8; 128], &mut out);
        assert_eq!(out, alloc::vec![129, 0xAA]);
        let mut out = Vec::new();
        encode(&[0xAAu8; 129], &mut out);
        assert_eq!(out, alloc::vec![129, 0xAA, 0, 0xAA]);
        let mut out = Vec::new();
        let literal = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        encode(literal, &mut out);
        assert_eq!(out[0], (literal.len() - 1) as u8);
        assert_eq!(&out[1..], literal);
    }

    #[test]
    fn decode_rejects_truncated_and_oversized() {
        assert_eq!(decode(&[0], 10), None);
        assert_eq!(decode(&[3, 1, 2], 10), None);
        assert_eq!(decode(&[129, 5], 128).unwrap(), alloc::vec![5u8; 128]);
        assert_eq!(decode(&[129, 5], 10), None);
        assert_eq!(decode(&[129, 5], 100), None);
        assert_eq!(decode(&[255], 10), None);
        // 128 is a no-op.
        assert_eq!(decode(&[128, 0, 7], 10), Some(alloc::vec![7]));
    }
}
