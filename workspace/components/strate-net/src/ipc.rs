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

//! Typed helpers to build and parse the VFS scheme wire protocol.
//!
//! Every function here delegates to the typed ABI layer
//! (`strat9_abi::ipc_payload`) instead of hand-rolled payload offsets,
//! so the wire contract has a single source of truth.

use strat9_abi::ipc_payload::{
    OpenReply, OpenRequest, ReadReply, ReadRequest, WriteReply, WriteRequest,
};
use strat9_syscall::data::{
    IpcMessage, IPC_FILE_FLAG_CHUNK_READ, IPC_FILE_FLAG_CHUNK_WRITE, IPC_FILE_FLAG_PIPE,
};

pub const HANDLE_FLAG_INFO: u32 = IPC_FILE_FLAG_CHUNK_READ;
pub const HANDLE_FLAG_CONTROL: u32 = 0;
pub const HANDLE_FLAG_STREAM: u32 =
    IPC_FILE_FLAG_PIPE | IPC_FILE_FLAG_CHUNK_READ | IPC_FILE_FLAG_CHUNK_WRITE;
pub const HANDLE_FLAG_DATAGRAM: u32 = IPC_FILE_FLAG_CHUNK_READ;

/// Errno value returned for malformed requests (`EINVAL`).
const EINVAL: i32 = -22;

pub fn reply_open(sender: u64, file_id: u64, size: u64, flags: u32) -> IpcMessage {
    let mut msg = IpcMessage::new(IpcMessage::REPLY_MSG_TYPE);
    msg.sender = sender;
    OpenReply {
        status: 0,
        file_id,
        size,
        file_flags: flags,
    }
    .encode_into(&mut msg.payload);
    msg
}

pub fn reply_read(sender: u64, data: &[u8]) -> IpcMessage {
    let (msg, _n) = ReadReply::encode_ok(sender, data);
    msg
}

/// Reply carrying only a byte count, used by the bulk-ring path.
pub fn reply_read_count(sender: u64, count: usize) -> IpcMessage {
    let mut msg = IpcMessage::new(IpcMessage::REPLY_MSG_TYPE);
    msg.sender = sender;
    msg.payload[0..4].copy_from_slice(&0u32.to_le_bytes());
    msg.payload[4..8].copy_from_slice(&(count as u32).to_le_bytes());
    msg
}

pub fn reply_write(sender: u64, n: usize) -> IpcMessage {
    WriteReply::encode_ok(sender, n)
}

pub fn reply_write_data_len(sender: u64, msg: &IpcMessage) -> IpcMessage {
    match WriteRequest::parse_prefix(&msg.payload) {
        Some(req) => reply_write(sender, req.data_len as usize),
        None => reply_write(sender, 0),
    }
}

pub fn reply_ok(sender: u64) -> IpcMessage {
    IpcMessage::status_reply(sender, 0)
}

/// Extract the path from an OPEN request, with any leading `/` trimmed.
pub fn open_path(msg: &IpcMessage) -> Result<&str, i32> {
    let (_flags, path) = OpenRequest::parse(&msg.payload).ok_or(EINVAL)?;
    if path.len() > IpcMessage::OPEN_INLINE_CAPACITY {
        return Err(EINVAL);
    }
    Ok(path.trim_start_matches('/'))
}

pub fn message_file_id(msg: &IpcMessage) -> u64 {
    // Used for CLOSE-style requests whose payload is a single `ino: u64`.
    u64::from_le_bytes(msg.payload[0..8].try_into().unwrap_or([0u8; 8]))
}

/// Wire size of the connection-fid payload returned by a read on an
/// accept handle.
pub const FID_PAYLOAD_LEN: usize = 8;

/// Encode a connection fid as the little-endian payload of an accept read.
pub fn encode_fid(fid: u64) -> [u8; FID_PAYLOAD_LEN] {
    fid.to_le_bytes()
}

/// Decode an accept-read payload. Fid 0 is never allocated, so it is
/// rejected along with any payload that is not exactly 8 bytes.
pub fn decode_fid(payload: &[u8]) -> Option<u64> {
    if payload.len() != FID_PAYLOAD_LEN {
        return None;
    }
    let fid = u64::from_le_bytes(payload.try_into().ok()?);
    if fid == 0 {
        None
    } else {
        Some(fid)
    }
}

/// Parse a READ request payload into `(file_id, offset, requested_count)`.
pub fn read_request(msg: &IpcMessage) -> (u64, u64, usize) {
    match ReadRequest::parse(&msg.payload) {
        Some(req) => (req.ino, req.offset, req.count_usize()),
        None => (0, 0, 0),
    }
}

pub fn write_data(msg: &IpcMessage) -> &[u8] {
    WriteRequest::parse_prefix(&msg.payload)
        .and_then(|req| req.data(&msg.payload))
        .unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use strat9_abi::ipc_payload::{CloseRequest, OpenRequest, ReadRequest, WriteRequest};

    #[test]
    fn open_path_trims_leading_slash() {
        let msg = OpenRequest::encode(crate::OPCODE_OPEN, 0, "/tcp/listen/80").unwrap();
        assert_eq!(open_path(&msg), Ok("tcp/listen/80"));
    }

    #[test]
    fn open_path_rejects_malformed_payload() {
        let mut msg = IpcMessage::new(crate::OPCODE_OPEN);
        // Path length larger than the inline capacity.
        let too_long = (IpcMessage::OPEN_INLINE_CAPACITY + 1) as u16;
        msg.payload[4..6].copy_from_slice(&too_long.to_le_bytes());
        assert_eq!(open_path(&msg), Err(-22));
    }

    #[test]
    fn read_request_decodes_ino_offset_and_count() {
        let msg = ReadRequest::encode(crate::OPCODE_READ, 7, 42, 128);
        assert_eq!(read_request(&msg), (7, 42, 128));
    }

    #[test]
    fn write_data_is_bounded_by_data_len() {
        let (msg, n) = WriteRequest::encode(crate::OPCODE_WRITE, 9, 0, b"hello").unwrap();
        assert_eq!(n, 5);
        assert_eq!(write_data(&msg), b"hello");
    }

    #[test]
    fn message_file_id_decodes_close_ino() {
        let msg = CloseRequest::encode(crate::OPCODE_CLOSE, 0xfeed);
        assert_eq!(message_file_id(&msg), 0xfeed);
    }

    #[test]
    fn fid_payload_roundtrip() {
        let mut rng = crate::fuzz::Rng::new(0xf1d);
        for _ in 0..1000 {
            let fid = rng.next_u64();
            if fid == 0 {
                continue;
            }
            assert_eq!(decode_fid(&encode_fid(fid)), Some(fid));
        }
        assert_eq!(decode_fid(&[0u8; 8]), None);
        assert_eq!(decode_fid(&[1u8; 7]), None);
        assert_eq!(decode_fid(&[1u8; 9]), None);
    }

    #[test]
    fn fuzz_decoders_never_panic_on_arbitrary_payloads() {
        let mut rng = crate::fuzz::Rng::new(0xdec0de);
        for _ in 0..5000 {
            let mut msg = IpcMessage::new(rng.next_u64() as u32);
            for byte in msg.payload.iter_mut() {
                *byte = rng.next_u64() as u8;
            }
            let _ = open_path(&msg);
            let _ = read_request(&msg);
            let _ = message_file_id(&msg);
            let _ = write_data(&msg);
            let _ = reply_write_data_len(msg.sender, &msg);
            let _ = decode_fid(&msg.payload[..rng.below(msg.payload.len() + 1)]);
        }
    }

    #[test]
    fn fuzz_open_roundtrip_trims_leading_slashes() {
        let mut rng = crate::fuzz::Rng::new(0x0beb);
        for _ in 0..2000 {
            let mut path = alloc::string::String::new();
            for _ in 0..rng.below(40) {
                path.push(match rng.below(6) {
                    0 => '/',
                    1 => 'a',
                    2 => '0',
                    3 => '.',
                    4 => ':',
                    _ => 'é',
                });
            }
            if path.len() > IpcMessage::OPEN_INLINE_CAPACITY {
                continue;
            }
            let Some(msg) = OpenRequest::encode(crate::OPCODE_OPEN, rng.next_u64() as u32, &path)
            else {
                continue;
            };
            assert_eq!(open_path(&msg), Ok(path.trim_start_matches('/')));
        }
    }

    #[test]
    fn fuzz_read_and_write_roundtrip() {
        let mut rng = crate::fuzz::Rng::new(0x1234);
        for _ in 0..2000 {
            let ino = rng.next_u64();
            let offset = rng.next_u64();
            let count = rng.next_u64() as u32;
            let msg = ReadRequest::encode(crate::OPCODE_READ, ino, offset, count);
            assert_eq!(read_request(&msg), (ino, offset, count as usize));

            let data: alloc::vec::Vec<u8> = (0..rng.below(IpcMessage::WRITE_INLINE_CAPACITY + 1))
                .map(|_| rng.next_u64() as u8)
                .collect();
            let (msg, n) = WriteRequest::encode(crate::OPCODE_WRITE, ino, offset, &data).unwrap();
            assert_eq!(n, data.len());
            assert_eq!(write_data(&msg), data.as_slice());
        }
    }
}
