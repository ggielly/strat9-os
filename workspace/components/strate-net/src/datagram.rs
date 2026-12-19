//! UDP datagram header used by reads on `/net/udp/bind/<port>` handles.
//!
//! Wire layout (19-byte header followed by the datagram payload):
//!
//! | offset | size | field |
//! |--------|------|-------|
//! | 0 | 1 | address family: 4 or 6 |
//! | 1 | 16 | source address (IPv4 in the first 4 bytes, rest zero) |
//! | 17 | 2 | source port, big-endian |
//! | 19 | .. | datagram payload |

use alloc::vec::Vec;

use smoltcp::wire::{IpAddress, Ipv4Address, Ipv6Address};

/// Size of the header preceding the datagram payload.
pub const HEADER_LEN: usize = 19;

/// Family byte for an IPv4 source.
pub const FAMILY_IPV4: u8 = 4;
/// Family byte for an IPv6 source.
pub const FAMILY_IPV6: u8 = 6;

/// Build `[family][address][port BE][payload]` for one received datagram.
pub fn encode(source: IpAddress, port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![0u8; HEADER_LEN + payload.len()];
    match source {
        IpAddress::Ipv4(ip) => {
            out[0] = FAMILY_IPV4;
            out[1..5].copy_from_slice(&ip.octets());
        }
        IpAddress::Ipv6(ip) => {
            out[0] = FAMILY_IPV6;
            out[1..17].copy_from_slice(&ip.octets());
        }
    }
    out[17..19].copy_from_slice(&port.to_be_bytes());
    out[HEADER_LEN..].copy_from_slice(payload);
    out
}

/// Parse a datagram returned by [`encode`].
///
/// Returns `None` for a truncated header, an unknown family, or an IPv4
/// header whose address field has non-zero bytes past the fourth (the
/// encoder always zeroes them).
pub fn decode(buf: &[u8]) -> Option<(IpAddress, u16, &[u8])> {
    if buf.len() < HEADER_LEN {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&buf[1..17]);
    let addr = match buf[0] {
        FAMILY_IPV4 => {
            if octets[4..].iter().any(|byte| *byte != 0) {
                return None;
            }
            IpAddress::Ipv4(Ipv4Address::new(octets[0], octets[1], octets[2], octets[3]))
        }
        FAMILY_IPV6 => IpAddress::Ipv6(Ipv6Address::from_octets(octets)),
        _ => return None,
    };
    let port = u16::from_be_bytes([buf[17], buf[18]]);
    Some((addr, port, &buf[HEADER_LEN..]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzz::Rng;

    fn random_ip(rng: &mut Rng) -> IpAddress {
        if rng.below(2) == 0 {
            IpAddress::Ipv4(Ipv4Address::new(
                rng.next_u64() as u8,
                rng.next_u64() as u8,
                rng.next_u64() as u8,
                rng.next_u64() as u8,
            ))
        } else {
            let mut octets = [0u8; 16];
            for byte in octets.iter_mut() {
                *byte = rng.next_u64() as u8;
            }
            IpAddress::Ipv6(Ipv6Address::from_octets(octets))
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let mut rng = Rng::new(1);
        for _ in 0..2000 {
            let ip = random_ip(&mut rng);
            let port = rng.next_u64() as u16;
            let payload = rng.bytes(64);
            let wire = encode(ip, port, &payload);
            assert_eq!(wire.len(), HEADER_LEN + payload.len());
            assert_eq!(decode(&wire), Some((ip, port, payload.as_slice())));
        }
    }

    #[test]
    fn ipv4_address_field_is_padded_with_zeroes() {
        let wire = encode(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 53, b"x");
        assert_eq!(wire[0], FAMILY_IPV4);
        assert_eq!(&wire[1..5], &[1, 2, 3, 4]);
        assert!(wire[5..17].iter().all(|byte| *byte == 0));
        assert_eq!(&wire[17..19], &53u16.to_be_bytes());
        assert_eq!(&wire[19..], b"x");
    }

    #[test]
    fn decode_never_panics_on_arbitrary_bytes() {
        let mut rng = Rng::new(2);
        for _ in 0..10_000 {
            let bytes = rng.bytes(64);
            if let Some((addr, port, payload)) = decode(&bytes) {
                // Anything the parser accepts must be re-encodable.
                let reencoded = encode(addr, port, payload);
                assert_eq!(reencoded, bytes);
            }
        }
    }

    #[test]
    fn decode_rejects_truncated_and_bad_family() {
        assert_eq!(decode(&[]), None);
        assert_eq!(decode(&[4; HEADER_LEN - 1]), None);
        let mut wire = encode(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 1, b"");
        wire[0] = 5;
        assert_eq!(decode(&wire), None);
        // Non-canonical IPv4 padding is rejected.
        let mut wire = encode(IpAddress::Ipv4(Ipv4Address::new(1, 2, 3, 4)), 1, b"");
        wire[5] = 1;
        assert_eq!(decode(&wire), None);
    }
}
