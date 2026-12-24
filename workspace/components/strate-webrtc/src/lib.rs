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

//! Host-testable parsing helpers for the WebRTC broker.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

use alloc::{format, string::String};
use strat9_abi::ip::parse_ipv4_literal;

/// Constant-time comparison of two tokens.
pub fn ct_eq_u64(a: u64, b: u64) -> bool {
    let x = a ^ b;
    // Zero if and only if x == 0, without data-dependent branches.
    (x | x.wrapping_neg()) >> 63 == 0
}

pub fn parse_u16(payload: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    if end > payload.len() {
        return None;
    }
    Some(u16::from_le_bytes([payload[off], payload[off + 1]]))
}

pub fn parse_u32(payload: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > payload.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
    ]))
}

pub fn parse_u64(payload: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > payload.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        payload[off],
        payload[off + 1],
        payload[off + 2],
        payload[off + 3],
        payload[off + 4],
        payload[off + 5],
        payload[off + 6],
        payload[off + 7],
    ]))
}

pub fn parse_endpoint_candidate(raw: &[u8]) -> Option<([u8; 4], u16)> {
    let s = core::str::from_utf8(raw).ok()?.trim();
    let s = if let Some(rest) = s.strip_prefix("udp4:") {
        rest
    } else {
        s
    };
    let (ip_s, port_s) = s.rsplit_once(':')?;
    let ip = parse_ipv4_literal(ip_s.trim())?;
    let port = port_s.trim().parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((ip, port))
}

pub fn encode_endpoint_candidate(ip: [u8; 4], port: u16, out: &mut [u8; 38]) -> usize {
    let s = format!("udp4:{}.{}.{}.{}:{}", ip[0], ip[1], ip[2], ip[3], port);
    let b = s.as_bytes();
    let n = core::cmp::min(b.len(), out.len());
    out[..n].copy_from_slice(&b[..n]);
    n
}

/// Extract a bounded alias label; path separators and traversal labels are
/// rejected so bootstrap IPC cannot bind outside `/srv/strate-webrtc/`.
pub fn extract_label(payload: &[u8]) -> String {
    let Some(&len) = payload.first() else {
        return String::from("default");
    };
    let len = len as usize;
    if len == 0 {
        return String::from("default");
    }
    let end = core::cmp::min(1 + len, payload.len());
    let raw = &payload[1..end];
    let mut out = String::new();
    for &b in raw {
        let c = b as char;
        if c.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' {
            out.push(c);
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
    fn token_compare_matches_equality() {
        for &(a, b) in &[(0u64, 0u64), (1, 1), (u64::MAX, u64::MAX), (0, 1), (1, u64::MAX)] {
            assert_eq!(ct_eq_u64(a, b), a == b);
        }
    }

    #[test]
    fn integer_parsers_are_bounded() {
        let p = [1u8, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(parse_u16(&p, 0), Some(0x0201));
        assert_eq!(parse_u16(&p, 7), None);
        assert_eq!(parse_u32(&p, 4), Some(0x0807_0605));
        assert_eq!(parse_u32(&p, 5), None);
        assert_eq!(parse_u64(&p, 0), Some(0x0807_0605_0403_0201));
        assert_eq!(parse_u64(&p, 1), None);
        assert_eq!(parse_u64(&[], 0), None);
        assert_eq!(parse_u64(&p, usize::MAX), None);
    }

    #[test]
    fn endpoint_candidate_roundtrip_and_validation() {
        let mut buf = [0u8; 38];
        let n = encode_endpoint_candidate([192, 0, 2, 1], 40000, &mut buf);
        assert_eq!(parse_endpoint_candidate(&buf[..n]), Some(([192, 0, 2, 1], 40000)));
        assert_eq!(parse_endpoint_candidate(b"10.0.0.1:53"), Some(([10, 0, 0, 1], 53)));
        assert_eq!(parse_endpoint_candidate(b"udp4:1.2.3.4:0"), None);
        assert_eq!(parse_endpoint_candidate(b"udp4:1.2.3.4:99999"), None);
        assert_eq!(parse_endpoint_candidate(b"nobody"), None);
        assert_eq!(parse_endpoint_candidate(&[0xff, 0xfe]), None);
    }

    #[test]
    fn labels_cannot_escape_the_alias_namespace() {
        assert_eq!(extract_label(&[]), "default");
        assert_eq!(extract_label(&[0]), "default");
        assert_eq!(extract_label(b"\x01/"), "default");
        assert_eq!(extract_label(b"\x01."), "default");
        assert_eq!(extract_label(b"\x02.."), "default");
        let mut p = alloc::vec![5];
        p.extend_from_slice(b"../x/");
        assert_eq!(extract_label(&p), "..x");
    }
}
