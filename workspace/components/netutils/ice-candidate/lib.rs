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

//! Host-testable STUN/ICE parsing helpers.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

/// Parse a decimal STUN port, rejecting empty/overflowing/non-digit input.
pub fn parse_u16_decimal(s: &[u8]) -> Option<u16> {
    if s.is_empty() {
        return None;
    }
    let mut v: u32 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + (b - b'0') as u32;
        if v > 65535 {
            return None;
        }
    }
    Some(v as u16)
}

/// Parse a STUN Binding success response and extract the mapped address.
///
/// Accepts XOR-MAPPED-ADDRESS (0x0020) and legacy MAPPED-ADDRESS (0x0001);
/// all attribute lengths and padding are bounds-checked.
pub fn parse_stun_binding(resp: &[u8], txid: &[u8; 12]) -> Option<([u8; 4], u16)> {
    if resp.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([resp[0], resp[1]]);
    if msg_type != 0x0101 {
        return None;
    }
    let msg_len = u16::from_be_bytes([resp[2], resp[3]]) as usize;
    if msg_len + 20 > resp.len() {
        return None;
    }
    if resp[4..8] != [0x21, 0x12, 0xA4, 0x42] {
        return None;
    }
    if resp[8..20] != txid[..] {
        return None;
    }
    let mut off = 20usize;
    let end = 20 + msg_len;
    while off + 4 <= end && off + 4 <= resp.len() {
        let attr_ty = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let attr_len = u16::from_be_bytes([resp[off + 2], resp[off + 3]]) as usize;
        let val_off = off + 4;
        let val_end = val_off + attr_len;
        if val_end > end || val_end > resp.len() {
            return None;
        }
        if attr_ty == 0x0020 && attr_len >= 8 {
            if resp[val_off + 1] != 0x01 {
                return None;
            }
            let xport = u16::from_be_bytes([resp[val_off + 2], resp[val_off + 3]]);
            let port = xport ^ 0x2112;
            let ip = [
                resp[val_off + 4] ^ 0x21,
                resp[val_off + 5] ^ 0x12,
                resp[val_off + 6] ^ 0xA4,
                resp[val_off + 7] ^ 0x42,
            ];
            return Some((ip, port));
        }
        if attr_ty == 0x0001 && attr_len >= 8 {
            if resp[val_off + 1] != 0x01 {
                return None;
            }
            let port = u16::from_be_bytes([resp[val_off + 2], resp[val_off + 3]]);
            let ip = [
                resp[val_off + 4],
                resp[val_off + 5],
                resp[val_off + 6],
                resp[val_off + 7],
            ];
            return Some((ip, port));
        }
        let pad = (4 - (attr_len % 4)) % 4;
        off = val_end + pad;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding(txid: &[u8; 12], attrs: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec![0u8; 20];
        out[0..2].copy_from_slice(&0x0101u16.to_be_bytes());
        out[2..4].copy_from_slice(&(attrs.len() as u16).to_be_bytes());
        out[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        out[8..20].copy_from_slice(txid);
        out.extend_from_slice(attrs);
        out
    }

    #[test]
    fn parse_stun_binding_xor_and_mapped_addresses() {
        let txid = [7u8; 12];
        // XOR-MAPPED-ADDRESS: 203.0.113.5:54321 -> port ^ 0x2112.
        let ip = [203u8, 0, 113, 5];
        let port = 54321u16;
        let xport = port ^ 0x2112;
        let mut attr = alloc::vec![0x00, 0x20, 0x00, 0x08, 0x00, 0x01];
        attr.extend_from_slice(&xport.to_be_bytes());
        attr.extend_from_slice(&[ip[0] ^ 0x21, ip[1] ^ 0x12, ip[2] ^ 0xA4, ip[3] ^ 0x42]);
        let wire = binding(&txid, &attr);
        assert_eq!(parse_stun_binding(&wire, &txid), Some((ip, port)));

        let mut addr_attr = alloc::vec![0x00, 0x01, 0x00, 0x08, 0x00, 0x01];
        addr_attr.extend_from_slice(&port.to_be_bytes());
        addr_attr.extend_from_slice(&ip);
        let wire = binding(&txid, &addr_attr);
        assert_eq!(parse_stun_binding(&wire, &txid), Some((ip, port)));
    }

    #[test]
    fn parse_stun_binding_rejects_malformed_packets() {
        let txid = [7u8; 12];
        let other = [8u8; 12];
        assert_eq!(parse_stun_binding(&[], &txid), None);
        assert_eq!(parse_stun_binding(&[0u8; 19], &txid), None);

        let mut wire = binding(&txid, &[]);
        assert_eq!(parse_stun_binding(&wire, &txid), None);
        assert_eq!(parse_stun_binding(&wire, &other), None);
        wire[0] = 0x01; // wrong type
        assert_eq!(parse_stun_binding(&wire, &txid), None);

        // Attribute length pointing past the message end.
        let mut bad_attr = alloc::vec![0x00, 0x20, 0x00, 0x20, 0x00, 0x01];
        bad_attr.extend_from_slice(&[0u8; 8]);
        let wire = binding(&txid, &bad_attr);
        assert_eq!(parse_stun_binding(&wire, &txid), None);

        // Header length extending beyond the received bytes.
        let mut truncated = binding(&txid, &[]);
        truncated[3] = 8;
        assert_eq!(parse_stun_binding(&truncated, &txid), None);

        // Wrong address family byte.
        let mut family = alloc::vec![0x00, 0x01, 0x00, 0x08, 0x00, 0x02];
        family.extend_from_slice(&[0u8; 8]);
        let wire = binding(&txid, &family);
        assert_eq!(parse_stun_binding(&wire, &txid), None);
    }

    #[test]
    fn decimal_port_parsing_is_bounded() {
        assert_eq!(parse_u16_decimal(b"19302"), Some(19302));
        assert_eq!(parse_u16_decimal(b"65535"), Some(65535));
        assert_eq!(parse_u16_decimal(b"65536"), None);
        assert_eq!(parse_u16_decimal(b""), None);
        assert_eq!(parse_u16_decimal(b"12x"), None);
        assert_eq!(parse_u16_decimal(&[b'9'; 40]), None);
    }
}
