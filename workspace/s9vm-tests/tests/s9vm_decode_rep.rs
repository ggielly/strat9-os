//! L2: s9vm decoder string instructions and REP prefixes (`decode.rs`).
extern crate alloc;
#[path = "../../kernel/src/s9vm/decode.rs"]
mod decode;
use decode::{
    decode, decode_cr8, decode_with_default_16bit, DecodeError, Decoded, StringAccess, StringOp,
};

fn string(decoded: Decoded) -> StringAccess {
    match decoded {
        Decoded::String(access) => access,
        other => panic!("expected string access, got {other:?}"),
    }
}

fn decode64(bytes: &[u8], rip: u64) -> Result<Decoded, DecodeError> {
    decode(bytes, rip, |_| 0)
}

fn decode16(bytes: &[u8], rip: u64) -> Result<Decoded, DecodeError> {
    decode_with_default_16bit(bytes, rip, |_| 0, true)
}

#[test]
fn decodes_rep_movsb_and_movsd() {
    let access = string(decode64(&[0xF3, 0xA4], 0x1000).unwrap());
    assert_eq!(access.op, StringOp::Movs);
    assert_eq!(access.size, 1);
    assert!(access.repeat);
    assert!(!access.address_size_override);
    assert_eq!(access.next_rip, 0x1002);

    let decoded = decode64(&[0xF3, 0xA5], 0x1000).unwrap();
    assert_eq!(decoded.next_rip(), 0x1002);
    assert_eq!(decoded.instruction_length(0x1000), 2);
    let access = string(decoded);
    assert_eq!(access.op, StringOp::Movs);
    assert_eq!(access.size, 4);
    assert!(access.repeat);
    assert_eq!(access.next_rip, 0x1002);
}

#[test]
fn operand_size_prefix_and_rex_w_select_movs_width() {
    let access = string(decode64(&[0x66, 0xF3, 0xA5], 0x2000).unwrap());
    assert_eq!(access.size, 2);
    assert!(access.repeat);
    assert_eq!(access.next_rip, 0x2003);

    for bytes in [
        &[0x48, 0xF3, 0xA5][..],
        &[0xF3, 0x48, 0xA5][..],
        &[0x48, 0xA5][..],
    ] {
        let access = string(decode64(bytes, 0x3000).unwrap());
        assert_eq!(access.op, StringOp::Movs);
        assert_eq!(access.size, 8, "bytes {bytes:02x?}");
        assert_eq!(access.next_rip, 0x3000 + bytes.len() as u64);
    }
    // MOVSB is always one byte even with 0x66 or REX.W.
    assert_eq!(string(decode64(&[0x66, 0xF3, 0xA4], 0).unwrap()).size, 1);
    assert_eq!(string(decode64(&[0x48, 0xF3, 0xA4], 0).unwrap()).size, 1);
}

#[test]
fn decodes_stos_variants_and_repne_alias() {
    let access = string(decode64(&[0xF3, 0xAA], 0x4000).unwrap());
    assert_eq!(access.op, StringOp::Stos);
    assert_eq!(access.size, 1);
    assert!(access.repeat);

    let access = string(decode64(&[0xF3, 0xAB], 0x4000).unwrap());
    assert_eq!(access.op, StringOp::Stos);
    assert_eq!(access.size, 4);
    assert!(access.repeat);

    assert_eq!(
        string(decode64(&[0x66, 0xF3, 0xAB], 0).unwrap()).size,
        2
    );
    assert_eq!(
        string(decode64(&[0x48, 0xF3, 0xAB], 0).unwrap()).size,
        8
    );
    assert_eq!(
        string(decode64(&[0x48, 0xF3, 0xAB], 0).unwrap()).op,
        StringOp::Stos
    );

    // REPNE (0xF2) behaves like REP for movs/stos.
    let access = string(decode64(&[0xF2, 0xA5], 0).unwrap());
    assert!(access.repeat);
    assert_eq!(access.op, StringOp::Movs);
    assert_eq!(access.size, 4);
    // Back-to-back repeat prefixes keep the instruction repeated.
    let access = string(decode64(&[0xF3, 0xF2, 0xAA], 0).unwrap());
    assert!(access.repeat);
    assert_eq!(access.op, StringOp::Stos);
}

#[test]
fn decodes_string_instructions_without_repeat() {
    let access = string(decode64(&[0xA4], 0x5000).unwrap());
    assert_eq!(access.op, StringOp::Movs);
    assert_eq!(access.size, 1);
    assert!(!access.repeat);
    assert_eq!(access.next_rip, 0x5001);

    let access = string(decode64(&[0xA5], 0x5000).unwrap());
    assert_eq!(access.op, StringOp::Movs);
    assert_eq!(access.size, 4);
    assert!(!access.repeat);

    let access = string(decode64(&[0xAA], 0).unwrap());
    assert_eq!(access.op, StringOp::Stos);
    assert_eq!(access.size, 1);
    assert!(!access.repeat);

    let access = string(decode64(&[0xAB], 0).unwrap());
    assert_eq!(access.op, StringOp::Stos);
    assert_eq!(access.size, 4);
    assert!(!access.repeat);
}

#[test]
fn default_16bit_mode_uses_word_default_with_66_selecting_dword() {
    assert_eq!(string(decode16(&[0xA5], 0).unwrap()).size, 2);
    assert_eq!(string(decode16(&[0xAB], 0).unwrap()).size, 2);
    assert_eq!(string(decode16(&[0x66, 0xA5], 0).unwrap()).size, 4);
    assert_eq!(string(decode16(&[0x66, 0xAB], 0).unwrap()).size, 4);
    assert_eq!(string(decode16(&[0xA4], 0).unwrap()).size, 1);
    assert_eq!(string(decode16(&[0x66, 0xAA], 0).unwrap()).size, 1);
}

#[test]
fn address_size_override_is_recorded() {
    let access = string(decode64(&[0x67, 0xF3, 0xA5], 0x6000).unwrap());
    assert!(access.address_size_override);
    assert!(access.repeat);
    assert_eq!(access.size, 4);
    assert_eq!(access.next_rip, 0x6003);
    assert_eq!(
        string(decode64(&[0x67, 0xAA], 0).unwrap()).address_size_override,
        true
    );
    assert!(!string(decode64(&[0xAA], 0).unwrap()).address_size_override);
}

#[test]
fn rejects_repeat_prefix_on_non_string_instructions() {
    assert_eq!(
        decode64(&[0xF3, 0x8B, 0x43, 0x10], 0),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode64(&[0xF2, 0x89, 0x43, 0x10], 0),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode64(&[0xF3, 0xE4, 0x60], 0),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode64(&[0xF3, 0xB0, 0x01], 0),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode64(&[0xF3, 0x0F, 0x30], 0),
        Err(DecodeError::Unsupported)
    );
    // LOCK is still rejected, including on a string instruction.
    assert_eq!(
        decode64(&[0xF0, 0xA4], 0),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode64(&[0xF0, 0x8B, 0x43, 0x10], 0),
        Err(DecodeError::Unsupported)
    );
    // CR8 moves do not accept a repeat prefix.
    assert!(decode_cr8(&[0xF3, 0x44, 0x0F, 0x20, 0xC1], 0).is_none());
    assert!(decode_cr8(&[0x44, 0x0F, 0x20, 0xC1], 0).is_some());
}

#[test]
fn rejects_truncated_string_and_prefix_sequences() {
    assert_eq!(decode64(&[], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0xF3], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0xF2], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0xF3, 0x66], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0xF3, 0x48], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0x67], 0), Err(DecodeError::Truncated));
    assert_eq!(decode64(&[0x48], 0), Err(DecodeError::Truncated));
}
