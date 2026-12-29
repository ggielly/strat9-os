// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Wire protocol between the `s9vm-vmm` daemon (`/srv/s9vm/vmm`) and clients.
//!
//! Every message is a 12-byte little-endian header followed by a payload:
//!
//! ```text
//! offset size field
//! 0      4    magic = b"S9VM"
//! 4      2    version = 1 (u16 LE)
//! 6      1    opcode
//! 7      1    status (0 = success on responses; error code on Error)
//! 8      2    payload_len (u16 LE)
//! 10     2    reserved = 0 (u16 LE)
//! ```
//!
//! Total encoded size (header + payload) never exceeds [`MAX_PAYLOAD`] (1008).
//!
//! Request opcodes: LIST 0x01, CREATE 0x02, DESTROY 0x03, START 0x04,
//! PAUSE 0x05, RESUME 0x06, CONSOLE_READ 0x07, CONSOLE_WRITE 0x08. Request
//! status must be 0.
//!
//! START payload: `id: u64` followed by an optional guest image name
//! (`0..=[`IMAGE_NAME_MAX`]` bytes). An empty image name keeps the built-in
//! demo guest, so the old 8-byte START payload stays valid. A non-empty image
//! name is ASCII `[A-Za-z0-9._-]`, at most [`IMAGE_NAME_MAX`] bytes, must not
//! start with `.`, and must not contain `..`.
//!
//! CONSOLE_READ payload: `id: u64` (8 bytes). CONSOLE_WRITE payload:
//! `id: u64` followed by `0..=[`MAX_CONSOLE_WRITE`]` arbitrary bytes.
//!
//! Response opcodes: LIST 0x81, CREATED 0x82, OK 0x83, ERROR 0x84,
//! CONSOLE_DATA 0x85, CONSOLE_WRITTEN 0x86.
//! - LIST payload: `count: u8` (0..=8) followed by `count` entries of
//!   [`ENTRY_LEN`] bytes: id u64, state u32, vcpu_count u32, mapped_pages u64,
//!   name_len u8, name[32] zero-padded UTF-8.
//! - CREATED payload: id u64.
//! - OK payload: empty, status 0.
//! - ERROR payload: empty, header status carries the error code
//!   (`1..=STATUS_MAX`). [`STATUS_INVALID_IMAGE`] reports a rejected or
//!   malformed guest image.
//! - CONSOLE_DATA payload: `0..=[`MAX_CONSOLE_READ`]` arbitrary bytes.
//! - CONSOLE_WRITTEN payload: `accepted: u16` little-endian (2 bytes).
//!
//! Create name: non-empty UTF-8, at most [`VMM_NAME_MAX`] bytes.
//!
//! All fields are encoded/decoded explicitly, little-endian, one at a time.
//! No pointer casts, no `transmute`, no `usize` in wire formats, no allocation,
//! no `unsafe`.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub const MAGIC: [u8; 4] = *b"S9VM";
pub const VERSION: u16 = 1;
pub const HEADER_LEN: usize = 12;
/// Maximum IPC payload (header + body) accepted by strat9 IPC.
pub const MAX_PAYLOAD: usize = 1008;
/// Maximum body length after the header.
pub const MAX_BODY_LEN: usize = MAX_PAYLOAD - HEADER_LEN;
/// Maximum console bytes returned in one CONSOLE_DATA response.
pub const MAX_CONSOLE_READ: usize = MAX_BODY_LEN;
/// Maximum console bytes carried by one CONSOLE_WRITE request.
pub const MAX_CONSOLE_WRITE: usize = MAX_BODY_LEN - 8;
pub const VMM_NAME_MAX: usize = 32;
/// Maximum length of a guest image name (empty means the built-in demo).
pub const IMAGE_NAME_MAX: usize = 32;
pub const MAX_LIST_ENTRIES: usize = 8;

pub const STATUS_OK: u8 = 0;
pub const STATUS_NOT_FOUND: u8 = 1;
pub const STATUS_ALREADY_EXISTS: u8 = 2;
pub const STATUS_INVALID_NAME: u8 = 3;
pub const STATUS_BAD_STATE: u8 = 4;
pub const STATUS_LIMIT: u8 = 5;
pub const STATUS_INTERNAL: u8 = 6;
pub const STATUS_INVALID_IMAGE: u8 = 7;
pub const STATUS_MAX: u8 = STATUS_INVALID_IMAGE;

pub const OP_LIST: u8 = 0x01;
pub const OP_CREATE: u8 = 0x02;
pub const OP_DESTROY: u8 = 0x03;
pub const OP_START: u8 = 0x04;
pub const OP_PAUSE: u8 = 0x05;
pub const OP_RESUME: u8 = 0x06;
pub const OP_CONSOLE_READ: u8 = 0x07;
pub const OP_CONSOLE_WRITE: u8 = 0x08;

pub const RSP_LIST: u8 = 0x81;
pub const RSP_CREATED: u8 = 0x82;
pub const RSP_OK: u8 = 0x83;
pub const RSP_ERROR: u8 = 0x84;
pub const RSP_CONSOLE_DATA: u8 = 0x85;
pub const RSP_CONSOLE_WRITTEN: u8 = 0x86;

/// Encoded size of one list entry.
pub const ENTRY_LEN: usize = 8 + 4 + 4 + 8 + 1 + VMM_NAME_MAX;
/// Largest possible LIST body (count byte + 8 entries).
pub const LIST_MAX_BODY: usize = 1 + MAX_LIST_ENTRIES * ENTRY_LEN;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    UnknownOpcode,
    BadStatus,
    ReservedNonZero,
    SizeMismatch,
    TooManyEntries,
    InvalidName,
    BufferTooSmall,
}

const _: () = assert!(HEADER_LEN + 8 <= MAX_BODY_LEN);
const _: () = assert!(1 + LIST_MAX_BODY <= MAX_PAYLOAD);
const _: () = assert!(IMAGE_NAME_MAX <= VMM_NAME_MAX);

fn read_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

fn write_u16(out: &mut [u8], at: usize, v: u16) {
    out[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn write_u32(out: &mut [u8], at: usize, v: u32) {
    out[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn write_u64(out: &mut [u8], at: usize, v: u64) {
    out[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty() && name.len() <= VMM_NAME_MAX && core::str::from_utf8(name).is_ok()
}

/// Validates an optional guest image name.
///
/// The empty name selects the built-in demo. A non-empty name is at most
/// [`IMAGE_NAME_MAX`] bytes, uses only ASCII `[A-Za-z0-9._-]`, does not start
/// with `.`, and contains no `..`.
pub fn valid_image_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return true;
    }
    if name.len() > IMAGE_NAME_MAX || name[0] == b'.' {
        return false;
    }
    if !name
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    !name.windows(2).any(|window| window == b"..")
}

/// Explicit request/response header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub opcode: u8,
    pub status: u8,
    pub payload_len: u16,
}

impl Header {
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) -> Result<(), DecodeError> {
        if self.payload_len as usize > MAX_BODY_LEN {
            return Err(DecodeError::SizeMismatch);
        }
        out[..4].copy_from_slice(&MAGIC);
        write_u16(out, 4, VERSION);
        out[6] = self.opcode;
        out[7] = self.status;
        write_u16(out, 8, self.payload_len);
        write_u16(out, 10, 0);
        Ok(())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::Truncated);
        }
        if bytes[..4] != MAGIC {
            return Err(DecodeError::BadMagic);
        }
        if read_u16(bytes, 4) != VERSION {
            return Err(DecodeError::UnsupportedVersion);
        }
        if read_u16(bytes, 10) != 0 {
            return Err(DecodeError::ReservedNonZero);
        }
        let payload_len = read_u16(bytes, 8);
        if payload_len as usize > MAX_BODY_LEN {
            return Err(DecodeError::SizeMismatch);
        }
        Ok(Header {
            opcode: bytes[6],
            status: bytes[7],
            payload_len,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Request<'a> {
    List,
    Create { name: &'a [u8] },
    Destroy { id: u64 },
    Start { id: u64, image: &'a [u8] },
    Pause { id: u64 },
    Resume { id: u64 },
    ConsoleRead { id: u64 },
    ConsoleWrite { id: u64, bytes: &'a [u8] },
}

impl<'a> Request<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, DecodeError> {
        let (opcode, body_len) = match self {
            Request::List => (OP_LIST, 0usize),
            Request::Create { name } => {
                if !valid_name(name) {
                    return Err(DecodeError::InvalidName);
                }
                (OP_CREATE, name.len())
            }
            Request::Destroy { .. } => (OP_DESTROY, 8),
            Request::Start { image, .. } => {
                if !valid_image_name(image) {
                    return Err(DecodeError::InvalidName);
                }
                (OP_START, 8 + image.len())
            }
            Request::Pause { .. } => (OP_PAUSE, 8),
            Request::Resume { .. } => (OP_RESUME, 8),
            Request::ConsoleRead { .. } => (OP_CONSOLE_READ, 8),
            Request::ConsoleWrite { bytes, .. } => {
                if bytes.len() > MAX_CONSOLE_WRITE {
                    return Err(DecodeError::SizeMismatch);
                }
                (OP_CONSOLE_WRITE, 8 + bytes.len())
            }
        };
        let total = HEADER_LEN + body_len;
        if out.len() < total {
            return Err(DecodeError::BufferTooSmall);
        }
        let header = Header {
            opcode,
            status: STATUS_OK,
            payload_len: body_len as u16,
        };
        let mut hdr = [0u8; HEADER_LEN];
        header.encode(&mut hdr)?;
        out[..HEADER_LEN].copy_from_slice(&hdr);
        match self {
            Request::List => {}
            Request::Create { name } => out[HEADER_LEN..total].copy_from_slice(name),
            Request::Destroy { id }
            | Request::Pause { id }
            | Request::Resume { id }
            | Request::ConsoleRead { id } => write_u64(out, HEADER_LEN, *id),
            Request::Start { id, image } => {
                write_u64(out, HEADER_LEN, *id);
                out[HEADER_LEN + 8..total].copy_from_slice(image);
            }
            Request::ConsoleWrite { id, bytes } => {
                write_u64(out, HEADER_LEN, *id);
                out[HEADER_LEN + 8..total].copy_from_slice(bytes);
            }
        }
        Ok(total)
    }

    pub fn decode(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        let header = Header::decode(bytes)?;
        if header.status != STATUS_OK {
            return Err(DecodeError::BadStatus);
        }
        let expected = HEADER_LEN + header.payload_len as usize;
        if bytes.len() != expected {
            return Err(DecodeError::SizeMismatch);
        }
        let body = &bytes[HEADER_LEN..];
        match header.opcode {
            OP_LIST => {
                if !body.is_empty() {
                    return Err(DecodeError::SizeMismatch);
                }
                Ok(Request::List)
            }
            OP_CREATE => {
                if !valid_name(body) {
                    return Err(DecodeError::InvalidName);
                }
                Ok(Request::Create { name: body })
            }
            OP_START => {
                if body.len() < 8 {
                    return Err(DecodeError::SizeMismatch);
                }
                let id = read_u64(body, 0);
                let image = &body[8..];
                if !valid_image_name(image) {
                    return Err(DecodeError::InvalidName);
                }
                Ok(Request::Start { id, image })
            }
            OP_DESTROY | OP_PAUSE | OP_RESUME | OP_CONSOLE_READ => {
                if body.len() != 8 {
                    return Err(DecodeError::SizeMismatch);
                }
                let id = read_u64(body, 0);
                Ok(match header.opcode {
                    OP_DESTROY => Request::Destroy { id },
                    OP_PAUSE => Request::Pause { id },
                    OP_RESUME => Request::Resume { id },
                    _ => Request::ConsoleRead { id },
                })
            }
            OP_CONSOLE_WRITE => {
                if body.len() < 8 {
                    return Err(DecodeError::SizeMismatch);
                }
                let id = read_u64(body, 0);
                Ok(Request::ConsoleWrite {
                    id,
                    bytes: &body[8..],
                })
            }
            _ => Err(DecodeError::UnknownOpcode),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VmEntry {
    pub id: u64,
    pub state: u32,
    pub vcpu_count: u32,
    pub mapped_pages: u64,
    name: [u8; VMM_NAME_MAX],
    name_len: u8,
}

impl VmEntry {
    pub fn new(
        id: u64,
        state: u32,
        vcpu_count: u32,
        mapped_pages: u64,
        name: &[u8],
    ) -> Option<Self> {
        if !valid_name(name) {
            return None;
        }
        let mut padded = [0u8; VMM_NAME_MAX];
        padded[..name.len()].copy_from_slice(name);
        Some(VmEntry {
            id,
            state,
            vcpu_count,
            mapped_pages,
            name: padded,
            name_len: name.len() as u8,
        })
    }

    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len as usize]
    }

    fn encode(&self, out: &mut [u8]) {
        write_u64(out, 0, self.id);
        write_u32(out, 8, self.state);
        write_u32(out, 12, self.vcpu_count);
        write_u64(out, 16, self.mapped_pages);
        out[24] = self.name_len;
        out[25..25 + VMM_NAME_MAX].copy_from_slice(&self.name);
    }

    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() != ENTRY_LEN {
            return Err(DecodeError::Truncated);
        }
        let name_len = bytes[24];
        if name_len as usize > VMM_NAME_MAX {
            return Err(DecodeError::InvalidName);
        }
        let len = name_len as usize;
        let name_bytes = &bytes[25..25 + VMM_NAME_MAX];
        if name_bytes[len..].iter().any(|&b| b != 0) {
            return Err(DecodeError::InvalidName);
        }
        let name = &name_bytes[..len];
        if !valid_name(name) {
            return Err(DecodeError::InvalidName);
        }
        let mut padded = [0u8; VMM_NAME_MAX];
        padded[..len].copy_from_slice(name);
        Ok(VmEntry {
            id: read_u64(bytes, 0),
            state: read_u32(bytes, 8),
            vcpu_count: read_u32(bytes, 12),
            mapped_pages: read_u64(bytes, 16),
            name: padded,
            name_len,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VmList {
    pub entries: [VmEntry; MAX_LIST_ENTRIES],
    pub count: u8,
}

impl VmList {
    pub fn new(entries: &[VmEntry]) -> Option<Self> {
        if entries.len() > MAX_LIST_ENTRIES {
            return None;
        }
        let mut list = VmList {
            entries: [VmEntry::new(0, 0, 0, 0, b"x").unwrap(); MAX_LIST_ENTRIES],
            count: entries.len() as u8,
        };
        list.entries[..entries.len()].copy_from_slice(entries);
        Some(list)
    }

    pub fn entries(&self) -> &[VmEntry] {
        &self.entries[..self.count as usize]
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Response {
    List(VmList),
    Created { id: u64 },
    Ok,
    Error { code: u8 },
    ConsoleData { len: u16, bytes: [u8; MAX_CONSOLE_READ] },
    ConsoleWritten { accepted: u16 },
}

impl Response {
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, DecodeError> {
        let (opcode, status, body_len) = match self {
            Response::List(list) => {
                if list.count as usize > MAX_LIST_ENTRIES {
                    return Err(DecodeError::TooManyEntries);
                }
                (RSP_LIST, STATUS_OK, 1 + list.count as usize * ENTRY_LEN)
            }
            Response::Created { .. } => (RSP_CREATED, STATUS_OK, 8),
            Response::Ok => (RSP_OK, STATUS_OK, 0),
            Response::Error { code } => {
                if *code == STATUS_OK || *code > STATUS_MAX {
                    return Err(DecodeError::BadStatus);
                }
                (RSP_ERROR, *code, 0)
            }
            Response::ConsoleData { len, .. } => {
                let len = *len as usize;
                if len > MAX_CONSOLE_READ {
                    return Err(DecodeError::SizeMismatch);
                }
                (RSP_CONSOLE_DATA, STATUS_OK, len)
            }
            Response::ConsoleWritten { .. } => (RSP_CONSOLE_WRITTEN, STATUS_OK, 2),
        };
        let total = HEADER_LEN + body_len;
        if out.len() < total {
            return Err(DecodeError::BufferTooSmall);
        }
        let header = Header {
            opcode,
            status,
            payload_len: body_len as u16,
        };
        let mut hdr = [0u8; HEADER_LEN];
        header.encode(&mut hdr)?;
        out[..HEADER_LEN].copy_from_slice(&hdr);
        match self {
            Response::List(list) => {
                out[HEADER_LEN] = list.count;
                let mut at = HEADER_LEN + 1;
                for entry in list.entries() {
                    entry.encode(&mut out[at..at + ENTRY_LEN]);
                    at += ENTRY_LEN;
                }
            }
            Response::Created { id } => write_u64(out, HEADER_LEN, *id),
            Response::Ok | Response::Error { .. } => {}
            Response::ConsoleData { len, bytes } => {
                out[HEADER_LEN..total].copy_from_slice(&bytes[..*len as usize]);
            }
            Response::ConsoleWritten { accepted } => write_u16(out, HEADER_LEN, *accepted),
        }
        Ok(total)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let header = Header::decode(bytes)?;
        let expected = HEADER_LEN + header.payload_len as usize;
        if bytes.len() != expected {
            return Err(DecodeError::SizeMismatch);
        }
        let body = &bytes[HEADER_LEN..];
        match header.opcode {
            RSP_LIST => {
                if header.status != STATUS_OK {
                    return Err(DecodeError::BadStatus);
                }
                if body.is_empty() {
                    return Err(DecodeError::SizeMismatch);
                }
                let count = body[0] as usize;
                if count > MAX_LIST_ENTRIES {
                    return Err(DecodeError::TooManyEntries);
                }
                if body.len() != 1 + count * ENTRY_LEN {
                    return Err(DecodeError::SizeMismatch);
                }
                let mut entries =
                    [VmEntry::new(0, 0, 0, 0, b"x").unwrap(); MAX_LIST_ENTRIES];
                for (i, slot) in entries.iter_mut().take(count).enumerate() {
                    let at = 1 + i * ENTRY_LEN;
                    *slot = VmEntry::decode(&body[at..at + ENTRY_LEN])?;
                }
                Ok(Response::List(VmList {
                    entries,
                    count: count as u8,
                }))
            }
            RSP_CREATED => {
                if header.status != STATUS_OK {
                    return Err(DecodeError::BadStatus);
                }
                if body.len() != 8 {
                    return Err(DecodeError::SizeMismatch);
                }
                Ok(Response::Created {
                    id: read_u64(body, 0),
                })
            }
            RSP_OK => {
                if header.status != STATUS_OK {
                    return Err(DecodeError::BadStatus);
                }
                if !body.is_empty() {
                    return Err(DecodeError::SizeMismatch);
                }
                Ok(Response::Ok)
            }
            RSP_ERROR => {
                if header.status == STATUS_OK || header.status > STATUS_MAX {
                    return Err(DecodeError::BadStatus);
                }
                if !body.is_empty() {
                    return Err(DecodeError::SizeMismatch);
                }
                Ok(Response::Error {
                    code: header.status,
                })
            }
            RSP_CONSOLE_DATA => {
                if header.status != STATUS_OK {
                    return Err(DecodeError::BadStatus);
                }
                if body.len() > MAX_CONSOLE_READ {
                    return Err(DecodeError::SizeMismatch);
                }
                let mut bytes = [0u8; MAX_CONSOLE_READ];
                bytes[..body.len()].copy_from_slice(body);
                Ok(Response::ConsoleData {
                    len: body.len() as u16,
                    bytes,
                })
            }
            RSP_CONSOLE_WRITTEN => {
                if header.status != STATUS_OK {
                    return Err(DecodeError::BadStatus);
                }
                if body.len() != 2 {
                    return Err(DecodeError::SizeMismatch);
                }
                Ok(Response::ConsoleWritten {
                    accepted: read_u16(body, 0),
                })
            }
            _ => Err(DecodeError::UnknownOpcode),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Golden LIST request: header only.
    const GOLDEN_LIST: [u8; HEADER_LEN] = [
        b'S', b'9', b'V', b'M', // magic
        0x01, 0x00, // version 1
        OP_LIST, // opcode
        0x00, // status
        0x00, 0x00, // payload len 0
        0x00, 0x00, // reserved
    ];

    fn entry(id: u64, name: &[u8]) -> VmEntry {
        VmEntry::new(id, 2, 4, 1024, name).unwrap()
    }

    fn list_response(count: usize) -> Response {
        let entries: [VmEntry; MAX_LIST_ENTRIES] = core::array::from_fn(|i| {
            let mut name = [0u8; 8];
            name[0] = b'v';
            name[1] = b'm';
            name[2] = b'0' + (i as u8);
            VmEntry::new(
                i as u64 + 1,
                i as u32,
                (i as u32) + 1,
                (i as u64 + 1) * 4096,
                &name[..3],
            )
            .unwrap()
        });
        Response::List(VmList::new(&entries[..count]).unwrap())
    }

    fn encode_req(req: Request<'_>) -> ([u8; MAX_PAYLOAD], usize) {
        let mut buf = [0u8; MAX_PAYLOAD];
        let len = req.encode(&mut buf).unwrap();
        (buf, len)
    }

    fn encode_rsp(rsp: Response) -> ([u8; MAX_PAYLOAD], usize) {
        let mut buf = [0u8; MAX_PAYLOAD];
        let len = rsp.encode(&mut buf).unwrap();
        (buf, len)
    }

    #[test]
    fn golden_list_header_bytes() {
        let mut buf = [0u8; HEADER_LEN];
        let len = Request::List.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN);
        assert_eq!(buf, GOLDEN_LIST);
        assert_eq!(Request::decode(&GOLDEN_LIST), Ok(Request::List));
        assert_eq!(MAGIC, *b"S9VM");
        assert_eq!(VERSION, 1);
        assert_eq!(MAX_PAYLOAD, 1008);
        assert_eq!(HEADER_LEN, 12);
        assert_eq!(VMM_NAME_MAX, 32);
        assert_eq!(MAX_LIST_ENTRIES, 8);
    }

    #[test]
    fn request_roundtrips_and_layout() {
        let mut buf = [0u8; MAX_PAYLOAD];
        let len = Request::List.encode(&mut buf).unwrap();
        assert_eq!(Request::decode(&buf[..len]), Ok(Request::List));

        let req = Request::Create { name: b"guest-1" };
        let len = req.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 7);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(OP_CREATE, 0, 7)[..]);
        assert_eq!(&buf[HEADER_LEN..len], b"guest-1");
        assert_eq!(Request::decode(&buf[..len]), Ok(req));

        for (opcode, req) in [
            (OP_DESTROY, Request::Destroy { id: 0x0102_0304_0506_0708 }),
            (OP_START, Request::Start { id: 42, image: b"" }),
            (OP_PAUSE, Request::Pause { id: 7 }),
            (OP_RESUME, Request::Resume { id: u64::MAX }),
        ] {
            let len = req.encode(&mut buf).unwrap();
            assert_eq!(len, HEADER_LEN + 8);
            assert_eq!(buf[6], opcode);
            assert_eq!(buf[7], 0);
            assert_eq!(u16::from_le_bytes([buf[8], buf[9]]), 8);
            assert_eq!(Request::decode(&buf[..len]), Ok(req));
        }
        // Exact id layout, little-endian.
        let req = Request::Destroy {
            id: 0x0102_0304_0506_0708,
        };
        let len = req.encode(&mut buf).unwrap();
        assert_eq!(
            &buf[HEADER_LEN..len],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
    }

    fn golden_list_with(opcode: u8, status: u8, payload_len: u16) -> [u8; HEADER_LEN] {
        let mut h = GOLDEN_LIST;
        h[6] = opcode;
        h[7] = status;
        h[8..10].copy_from_slice(&payload_len.to_le_bytes());
        h
    }

    #[test]
    fn response_roundtrips_and_layout() {
        let mut buf = [0u8; MAX_PAYLOAD];
        let rsp = Response::Created {
            id: 0x1122_3344_5566_7788,
        };
        let len = rsp.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 8);
        assert_eq!(buf[6], RSP_CREATED);
        assert_eq!(buf[7], STATUS_OK);
        assert_eq!(u16::from_le_bytes([buf[8], buf[9]]), 8);
        assert_eq!(&buf[HEADER_LEN..len], &0x1122_3344_5566_7788u64.to_le_bytes());
        assert_eq!(Response::decode(&buf[..len]), Ok(rsp));

        let len = Response::Ok.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN);
        assert_eq!(buf[6], RSP_OK);
        assert_eq!(buf[7], STATUS_OK);
        assert_eq!(Response::decode(&buf[..len]), Ok(Response::Ok));

        for code in 1..=STATUS_MAX {
            let rsp = Response::Error { code };
            let len = rsp.encode(&mut buf).unwrap();
            assert_eq!(len, HEADER_LEN);
            assert_eq!(buf[6], RSP_ERROR);
            assert_eq!(buf[7], code);
            assert_eq!(Response::decode(&buf[..len]), Ok(rsp));
        }
    }

    #[test]
    fn list_roundtrip_zero_one_and_max_entries_and_layout() {
        for count in [0usize, 1, MAX_LIST_ENTRIES] {
            let rsp = list_response(count);
            let (buf, len) = encode_rsp(rsp);
            assert_eq!(len, HEADER_LEN + 1 + count * ENTRY_LEN);
            assert_eq!(buf[6], RSP_LIST);
            assert_eq!(buf[HEADER_LEN], count as u8);
            let decoded = Response::decode(&buf[..len]).unwrap();
            assert_eq!(decoded, rsp);
            if let Response::List(list) = decoded {
                assert_eq!(list.entries().len(), count);
                if count > 0 {
                    assert_eq!(list.entries()[0].name(), b"vm0");
                    assert_eq!(list.entries()[0].id, 1);
                    assert_eq!(list.entries()[0].state, 0);
                    assert_eq!(list.entries()[0].vcpu_count, 1);
                    assert_eq!(list.entries()[0].mapped_pages, 4096);
                }
            } else {
                panic!("expected list");
            }
        }
        // Exact entry layout for one entry with a 3-byte name.
        let rsp = Response::List(VmList::new(&[entry(0x0102_0304_0506_0708, b"abc")]).unwrap());
        let (buf, len) = encode_rsp(rsp);
        let e = &buf[HEADER_LEN + 1..len];
        assert_eq!(e.len(), ENTRY_LEN);
        assert_eq!(&e[0..8], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&e[8..12], &2u32.to_le_bytes());
        assert_eq!(&e[12..16], &4u32.to_le_bytes());
        assert_eq!(&e[16..24], &1024u64.to_le_bytes());
        assert_eq!(e[24], 3);
        assert_eq!(&e[25..28], b"abc");
        assert!(e[28..].iter().all(|&b| b == 0));
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        let mut bad = GOLDEN_LIST;
        bad[0] = b'X';
        assert_eq!(Request::decode(&bad), Err(DecodeError::BadMagic));
        assert_eq!(Response::decode(&bad), Err(DecodeError::BadMagic));

        let mut bad = GOLDEN_LIST;
        bad[4] = 2;
        assert_eq!(Request::decode(&bad), Err(DecodeError::UnsupportedVersion));
        assert_eq!(Response::decode(&bad), Err(DecodeError::UnsupportedVersion));

        let mut bad = GOLDEN_LIST;
        bad[5] = 1;
        assert_eq!(Request::decode(&bad), Err(DecodeError::UnsupportedVersion));
    }

    #[test]
    fn rejects_bad_reserved_and_oversized_payload_len() {
        let mut bad = GOLDEN_LIST;
        bad[10] = 1;
        assert_eq!(Request::decode(&bad), Err(DecodeError::ReservedNonZero));

        let mut bad = GOLDEN_LIST;
        bad[8..10].copy_from_slice(&((MAX_BODY_LEN + 1) as u16).to_le_bytes());
        assert_eq!(Request::decode(&bad), Err(DecodeError::SizeMismatch));

        let mut out = [0u8; HEADER_LEN];
        let h = Header {
            opcode: OP_LIST,
            status: 0,
            payload_len: (MAX_BODY_LEN + 1) as u16,
        };
        assert_eq!(h.encode(&mut out), Err(DecodeError::SizeMismatch));
        let h = Header {
            opcode: OP_LIST,
            status: 0,
            payload_len: MAX_BODY_LEN as u16,
        };
        assert_eq!(h.encode(&mut out), Ok(()));
        assert_eq!(Header::decode(&out).unwrap().payload_len as usize, MAX_BODY_LEN);
    }

    #[test]
    fn rejects_unknown_opcodes() {
        for op in [0u8, 0x09, 0x80, 0xFF] {
            let mut bad = GOLDEN_LIST;
            bad[6] = op;
            assert_eq!(Request::decode(&bad), Err(DecodeError::UnknownOpcode));
        }
        for op in [0u8, 0x01, 0x80, 0x87, 0xFF] {
            let mut bad = GOLDEN_LIST;
            bad[6] = op;
            assert_eq!(Response::decode(&bad), Err(DecodeError::UnknownOpcode));
        }
        // The new opcodes are no longer rejected as unknown.
        for (op, expected) in [(OP_CONSOLE_READ, Request::ConsoleRead { id: 0 })] {
            let mut msg = GOLDEN_LIST;
            msg[6] = op;
            msg[8..10].copy_from_slice(&8u16.to_le_bytes());
            let mut full = [0u8; HEADER_LEN + 8];
            full[..HEADER_LEN].copy_from_slice(&msg);
            assert_eq!(Request::decode(&full), Ok(expected));
        }
        let mut data = GOLDEN_LIST;
        data[6] = RSP_CONSOLE_DATA;
        assert_eq!(
            Response::decode(&data),
            Ok(Response::ConsoleData {
                len: 0,
                bytes: [0u8; MAX_CONSOLE_READ],
            })
        );
        let mut written = GOLDEN_LIST;
        written[6] = RSP_CONSOLE_WRITTEN;
        written[8..10].copy_from_slice(&2u16.to_le_bytes());
        let mut full = [0u8; HEADER_LEN + 2];
        full[..HEADER_LEN].copy_from_slice(&written);
        assert_eq!(
            Response::decode(&full),
            Ok(Response::ConsoleWritten { accepted: 0 })
        );
    }

    #[test]
    fn rejects_bad_statuses() {
        // Requests must have status 0.
        let mut bad = GOLDEN_LIST;
        bad[7] = STATUS_NOT_FOUND;
        assert_eq!(Request::decode(&bad), Err(DecodeError::BadStatus));

        // Success responses must have status 0; values above max rejected.
        for op in [
            RSP_LIST,
            RSP_CREATED,
            RSP_OK,
            RSP_CONSOLE_DATA,
            RSP_CONSOLE_WRITTEN,
        ] {
            let mut bad = GOLDEN_LIST;
            bad[6] = op;
            bad[7] = STATUS_INTERNAL;
            assert_eq!(Response::decode(&bad), Err(DecodeError::BadStatus));
            let mut bad = GOLDEN_LIST;
            bad[6] = op;
            bad[7] = STATUS_MAX + 1;
            assert_eq!(Response::decode(&bad), Err(DecodeError::BadStatus));
        }

        // Error requires a nonzero in-range code.
        for code in [0u8, STATUS_MAX + 1, 0xFF] {
            let mut bad = GOLDEN_LIST;
            bad[6] = RSP_ERROR;
            bad[7] = code;
            assert_eq!(Response::decode(&bad), Err(DecodeError::BadStatus));
        }
        let mut bad = GOLDEN_LIST;
        bad[6] = RSP_ERROR;
        bad[7] = STATUS_INTERNAL;
        assert_eq!(
            Response::decode(&bad),
            Ok(Response::Error {
                code: STATUS_INTERNAL
            })
        );

        // Encode rejects out-of-range error code.
        let mut buf = [0u8; MAX_PAYLOAD];
        assert_eq!(
            Response::Error { code: 0 }.encode(&mut buf),
            Err(DecodeError::BadStatus)
        );
        assert_eq!(
            Response::Error {
                code: STATUS_MAX + 1
            }
            .encode(&mut buf),
            Err(DecodeError::BadStatus)
        );
    }

    #[test]
    fn rejects_bad_lengths_and_trailing_bytes() {
        // Create claims 5 bytes but body has 4.
        let mut buf = [0u8; MAX_PAYLOAD];
        let len = Request::Create { name: b"abcde" }.encode(&mut buf).unwrap();
        assert_eq!(Request::decode(&buf[..len - 1]), Err(DecodeError::SizeMismatch));

        // Trailing byte after complete message.
        buf[len] = 0;
        assert_eq!(Request::decode(&buf[..len + 1]), Err(DecodeError::SizeMismatch));

        // Id request with wrong payload lengths (0 and 7).
        for body_len in [0usize, 7] {
            for op in [OP_START, OP_DESTROY, OP_PAUSE, OP_RESUME, OP_CONSOLE_READ] {
                let mut msg = [0u8; HEADER_LEN + 9];
                msg[..HEADER_LEN].copy_from_slice(&golden_list_with(op, 0, body_len as u16));
                let slice = &msg[..HEADER_LEN + body_len];
                assert_eq!(Request::decode(slice), Err(DecodeError::SizeMismatch));
            }
        }
        // Non-START id requests reject a 9-byte payload; START accepts one
        // optional image-name byte.
        for op in [OP_DESTROY, OP_PAUSE, OP_RESUME, OP_CONSOLE_READ] {
            let mut msg = [0u8; HEADER_LEN + 9];
            msg[..HEADER_LEN].copy_from_slice(&golden_list_with(op, 0, 9));
            assert_eq!(Request::decode(&msg), Err(DecodeError::SizeMismatch));
        }
        let mut msg = [0u8; HEADER_LEN + 9];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(OP_START, 0, 9));
        msg[HEADER_LEN + 8] = b'x';
        assert_eq!(
            Request::decode(&msg),
            Ok(Request::Start {
                id: 0,
                image: b"x"
            })
        );
        msg[HEADER_LEN + 8] = 0;
        assert_eq!(Request::decode(&msg), Err(DecodeError::InvalidName));

        // List request cannot carry a body.
        let mut msg = [0u8; HEADER_LEN + 1];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(OP_LIST, 0, 1));
        assert_eq!(Request::decode(&msg), Err(DecodeError::SizeMismatch));

        // Ok response cannot carry a body.
        let mut msg = [0u8; HEADER_LEN + 1];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(RSP_OK, 0, 1));
        assert_eq!(Response::decode(&msg), Err(DecodeError::SizeMismatch));

        // Truncated LIST body (empty payload).
        let mut msg = [0u8; HEADER_LEN];
        msg.copy_from_slice(&golden_list_with(RSP_LIST, 0, 0));
        assert_eq!(Response::decode(&msg), Err(DecodeError::SizeMismatch));
    }

    #[test]
    fn rejects_truncated_inputs_at_every_boundary() {
        let req = Request::Create { name: b"abc" };
        let (buf, len) = encode_req(req);
        for prefix in 0..len {
            let expected = if prefix < HEADER_LEN {
                DecodeError::Truncated
            } else {
                DecodeError::SizeMismatch
            };
            assert_eq!(
                Request::decode(&buf[..prefix]),
                Err(expected),
                "req prefix={prefix}"
            );
        }

        let rsp = list_response(2);
        let (buf, len) = encode_rsp(rsp);
        for prefix in 0..len {
            let err = Response::decode(&buf[..prefix]);
            if prefix < HEADER_LEN {
                assert_eq!(err, Err(DecodeError::Truncated), "rsp prefix={prefix}");
            } else {
                assert_eq!(err, Err(DecodeError::SizeMismatch), "rsp prefix={prefix}");
            }
        }

        // Header alone truncates at every length below 12.
        for prefix in 0..HEADER_LEN {
            assert_eq!(Header::decode(&GOLDEN_LIST[..prefix]), Err(DecodeError::Truncated));
        }
    }

    #[test]
    fn rejects_bad_names() {
        let long = [b'a'; VMM_NAME_MAX + 1];
        let max = [b'a'; VMM_NAME_MAX];
        let mut buf = [0u8; MAX_PAYLOAD];

        // Encode rejects empty, oversized and non-UTF8 names.
        assert_eq!(
            Request::Create { name: b"" }.encode(&mut buf),
            Err(DecodeError::InvalidName)
        );
        assert_eq!(
            Request::Create { name: &long }.encode(&mut buf),
            Err(DecodeError::InvalidName)
        );
        assert_eq!(
            Request::Create { name: &[0xFF, 0xFE] }.encode(&mut buf),
            Err(DecodeError::InvalidName)
        );
        // Max-sized UTF-8 name fits exactly.
        let len = Request::Create { name: &max }.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + VMM_NAME_MAX);
        assert_eq!(
            Request::decode(&buf[..len]),
            Ok(Request::Create { name: &max })
        );

        // Decode rejects empty and non-UTF8 names.
        let mut msg = [0u8; HEADER_LEN];
        msg.copy_from_slice(&golden_list_with(OP_CREATE, 0, 0));
        assert_eq!(Request::decode(&msg), Err(DecodeError::InvalidName));

        let mut msg = [0u8; HEADER_LEN + 2];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(OP_CREATE, 0, 2));
        msg[HEADER_LEN] = 0xFF;
        msg[HEADER_LEN + 1] = 0xFE;
        assert_eq!(Request::decode(&msg), Err(DecodeError::InvalidName));

        // Oversized name on the wire exceeds MAX_BODY_LEN only at >996 bytes,
        // but VMM_NAME_MAX check still trips first for a payload within range.
        let mut msg = [0u8; HEADER_LEN + 33];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(OP_CREATE, 0, 33));
        msg[HEADER_LEN..].copy_from_slice(&[b'a'; 33]);
        assert_eq!(Request::decode(&msg), Err(DecodeError::InvalidName));

        // VmEntry constructor validates the same way.
        assert!(VmEntry::new(1, 0, 1, 0, b"").is_none());
        assert!(VmEntry::new(1, 0, 1, 0, &long).is_none());
        assert!(VmEntry::new(1, 0, 1, 0, &[0xFF]).is_none());
        assert!(VmEntry::new(1, 0, 1, 0, &max).is_some());
    }

    #[test]
    fn rejects_list_count_mismatch_too_many_and_bad_entry_names() {
        // Count says 2 but only one entry present.
        let rsp = list_response(1);
        let (buf, len) = encode_rsp(rsp);
        let mut bad = buf;
        bad[HEADER_LEN] = 2;
        assert_eq!(
            Response::decode(&bad[..len]),
            Err(DecodeError::SizeMismatch)
        );

        // Count says 0 but one entry present.
        let rsp = list_response(1);
        let (buf, len) = encode_rsp(rsp);
        let mut bad = buf;
        bad[HEADER_LEN] = 0;
        assert_eq!(
            Response::decode(&bad[..len]),
            Err(DecodeError::SizeMismatch)
        );

        // Count above MAX_LIST_ENTRIES rejected.
        let mut msg = [0u8; HEADER_LEN + 1];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(RSP_LIST, 0, 1));
        msg[HEADER_LEN] = MAX_LIST_ENTRIES as u8 + 1;
        assert_eq!(Response::decode(&msg), Err(DecodeError::TooManyEntries));

        // Encode rejects too many entries.
        let mut list = VmList::new(&[entry(1, b"a")]).unwrap();
        list.count = MAX_LIST_ENTRIES as u8 + 1;
        let mut buf = [0u8; MAX_PAYLOAD];
        assert_eq!(
            Response::List(list).encode(&mut buf),
            Err(DecodeError::TooManyEntries)
        );

        // Entry with name_len > 32 or non-zero padding rejected.
        let rsp = list_response(1);
        let (buf, len) = encode_rsp(rsp);
        let mut bad = buf;
        bad[HEADER_LEN + 1 + 24] = 33;
        assert_eq!(
            Response::decode(&bad[..len]),
            Err(DecodeError::InvalidName)
        );
        let mut bad = buf;
        bad[HEADER_LEN + 1 + 25 + 5] = b'z';
        assert_eq!(
            Response::decode(&bad[..len]),
            Err(DecodeError::InvalidName)
        );
        // Entry with non-UTF8 name rejected.
        let mut bad = buf;
        bad[HEADER_LEN + 1 + 25] = 0xFF;
        assert_eq!(
            Response::decode(&bad[..len]),
            Err(DecodeError::InvalidName)
        );
    }

    #[test]
    fn encode_rejects_too_small_buffers() {
        let mut buf = [0u8; MAX_PAYLOAD];
        for req in [
            Request::List,
            Request::Create { name: b"abc" },
            Request::Destroy { id: 1 },
            Request::Start { id: 1, image: b"" },
            Request::Start { id: 1, image: b"longrun" },
            Request::Pause { id: 1 },
            Request::Resume { id: 1 },
            Request::ConsoleRead { id: 1 },
            Request::ConsoleWrite { id: 1, bytes: b"abc" },
        ] {
            let full = req.encode(&mut buf).unwrap();
            for cap in 0..full {
                let mut small = [0u8; MAX_PAYLOAD];
                assert_eq!(
                    req.encode(&mut small[..cap]),
                    Err(DecodeError::BufferTooSmall),
                    "cap={cap}"
                );
            }
        }
        let mut console_bytes = [0u8; MAX_CONSOLE_READ];
        console_bytes[..3].copy_from_slice(b"abc");
        for rsp in [
            Response::List(VmList::new(&[entry(1, b"a"), entry(2, b"bb")]).unwrap()),
            Response::Created { id: 3 },
            Response::Ok,
            Response::Error { code: STATUS_BAD_STATE },
            Response::ConsoleData {
                len: 3,
                bytes: console_bytes,
            },
            Response::ConsoleWritten { accepted: 3 },
        ] {
            let full = rsp.encode(&mut buf).unwrap();
            for cap in 0..full {
                let mut small = [0u8; MAX_PAYLOAD];
                assert_eq!(
                    rsp.encode(&mut small[..cap]),
                    Err(DecodeError::BufferTooSmall),
                    "cap={cap}"
                );
            }
        }
    }

    #[test]
    fn max_encoded_sizes_fit_ipc_payload_limit() {
        let rsp = list_response(MAX_LIST_ENTRIES);
        let (_, len) = encode_rsp(rsp);
        assert_eq!(len, HEADER_LEN + 1 + MAX_LIST_ENTRIES * ENTRY_LEN);
        assert!(len <= MAX_PAYLOAD);

        let name = [b'a'; VMM_NAME_MAX];
        let (_, len) = encode_req(Request::Create { name: &name });
        assert_eq!(len, HEADER_LEN + VMM_NAME_MAX);
        assert!(len <= MAX_PAYLOAD);

        let write = [b'w'; MAX_CONSOLE_WRITE];
        let (_, len) = encode_req(Request::ConsoleWrite {
            id: 1,
            bytes: &write,
        });
        assert_eq!(len, HEADER_LEN + 8 + MAX_CONSOLE_WRITE);
        assert_eq!(len, MAX_PAYLOAD);
        let mut data = [0u8; MAX_CONSOLE_READ];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        let (_, len) = encode_rsp(Response::ConsoleData {
            len: MAX_CONSOLE_READ as u16,
            bytes: data,
        });
        assert_eq!(len, HEADER_LEN + MAX_CONSOLE_READ);
        assert_eq!(len, MAX_PAYLOAD);
        assert_eq!(MAX_CONSOLE_READ, 996);
        assert_eq!(MAX_CONSOLE_WRITE, 988);
    }

    #[test]
    fn console_requests_roundtrip_layout_and_limits() {
        let mut buf = [0u8; MAX_PAYLOAD];
        let read = Request::ConsoleRead {
            id: 0x0102_0304_0506_0708,
        };
        let len = read.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 8);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(OP_CONSOLE_READ, 0, 8)[..]);
        assert_eq!(
            &buf[HEADER_LEN..len],
            &0x0102_0304_0506_0708u64.to_le_bytes()
        );
        assert_eq!(Request::decode(&buf[..len]), Ok(read));

        let empty = Request::ConsoleWrite { id: 7, bytes: b"" };
        let len = empty.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 8);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(OP_CONSOLE_WRITE, 0, 8)[..]);
        assert_eq!(&buf[HEADER_LEN..len], &7u64.to_le_bytes());
        assert_eq!(Request::decode(&buf[..len]), Ok(empty));

        // Binary payload covering every byte value, then the maximum size.
        let mut all = [0u8; MAX_CONSOLE_WRITE];
        for (i, b) in all.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        for size in [1usize, 256, MAX_CONSOLE_WRITE] {
            let req = Request::ConsoleWrite {
                id: 0x1122_3344_5566_7788,
                bytes: &all[..size],
            };
            let len = req.encode(&mut buf).unwrap();
            assert_eq!(len, HEADER_LEN + 8 + size);
            assert_eq!(
                &buf[..HEADER_LEN],
                &golden_list_with(OP_CONSOLE_WRITE, 0, (8 + size) as u16)[..]
            );
            assert_eq!(
                &buf[HEADER_LEN..HEADER_LEN + 8],
                &0x1122_3344_5566_7788u64.to_le_bytes()
            );
            assert_eq!(&buf[HEADER_LEN + 8..len], &all[..size]);
            assert_eq!(Request::decode(&buf[..len]), Ok(req));
        }

        // Oversized write is rejected before touching the output buffer.
        let too_long = [0xAAu8; MAX_CONSOLE_WRITE + 1];
        assert_eq!(
            Request::ConsoleWrite {
                id: 1,
                bytes: &too_long
            }
            .encode(&mut buf),
            Err(DecodeError::SizeMismatch)
        );
        // Oversized wire input exceeds the header payload limit.
        let mut msg = [0u8; HEADER_LEN];
        msg.copy_from_slice(&golden_list_with(
            OP_CONSOLE_WRITE,
            0,
            (MAX_CONSOLE_WRITE + 9) as u16,
        ));
        assert_eq!(Request::decode(&msg), Err(DecodeError::SizeMismatch));

        // Body length boundaries: read requires exactly 8, write at least 8.
        for body_len in [0usize, 7, 9] {
            let mut msg = [0u8; HEADER_LEN + 9];
            msg[..HEADER_LEN].copy_from_slice(&golden_list_with(
                OP_CONSOLE_READ,
                0,
                body_len as u16,
            ));
            assert_eq!(
                Request::decode(&msg[..HEADER_LEN + body_len]),
                Err(DecodeError::SizeMismatch)
            );
        }
        for body_len in [0usize, 7] {
            let mut msg = [0u8; HEADER_LEN + 7];
            msg[..HEADER_LEN].copy_from_slice(&golden_list_with(
                OP_CONSOLE_WRITE,
                0,
                body_len as u16,
            ));
            assert_eq!(
                Request::decode(&msg[..HEADER_LEN + body_len]),
                Err(DecodeError::SizeMismatch)
            );
        }

        // Truncated inputs at header and body boundaries.
        let req = Request::ConsoleWrite {
            id: 9,
            bytes: &all[..16],
        };
        let (encoded, len) = encode_req(req);
        for prefix in 0..len {
            let expected = if prefix < HEADER_LEN {
                DecodeError::Truncated
            } else {
                DecodeError::SizeMismatch
            };
            assert_eq!(Request::decode(&encoded[..prefix]), Err(expected));
        }
    }

    #[test]
    fn console_responses_roundtrip_layout_and_limits() {
        let mut buf = [0u8; MAX_PAYLOAD];
        let empty = Response::ConsoleData {
            len: 0,
            bytes: [0u8; MAX_CONSOLE_READ],
        };
        let len = empty.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(RSP_CONSOLE_DATA, 0, 0)[..]);
        assert_eq!(Response::decode(&buf[..len]), Ok(empty));

        let mut data = [0u8; MAX_CONSOLE_READ];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i % 256) as u8;
        }
        for size in [1usize, 256, MAX_CONSOLE_READ] {
            let rsp = Response::ConsoleData {
                len: size as u16,
                bytes: data,
            };
            let len = rsp.encode(&mut buf).unwrap();
            assert_eq!(len, HEADER_LEN + size);
            assert_eq!(
                &buf[..HEADER_LEN],
                &golden_list_with(RSP_CONSOLE_DATA, 0, size as u16)[..]
            );
            assert_eq!(&buf[HEADER_LEN..len], &data[..size]);
            let mut decoded = [0u8; MAX_CONSOLE_READ];
            decoded[..size].copy_from_slice(&data[..size]);
            assert_eq!(
                Response::decode(&buf[..len]),
                Ok(Response::ConsoleData {
                    len: size as u16,
                    bytes: decoded,
                })
            );
        }
        // Encode rejects len beyond the array.
        assert_eq!(
            Response::ConsoleData {
                len: MAX_CONSOLE_READ as u16 + 1,
                bytes: data,
            }
            .encode(&mut buf),
            Err(DecodeError::SizeMismatch)
        );

        for accepted in [0u16, 1, 0x1234, u16::MAX] {
            let rsp = Response::ConsoleWritten { accepted };
            let len = rsp.encode(&mut buf).unwrap();
            assert_eq!(len, HEADER_LEN + 2);
            assert_eq!(
                &buf[..HEADER_LEN],
                &golden_list_with(RSP_CONSOLE_WRITTEN, 0, 2)[..]
            );
            assert_eq!(&buf[HEADER_LEN..len], &accepted.to_le_bytes());
            assert_eq!(Response::decode(&buf[..len]), Ok(rsp));
        }
        // Written requires exactly 2 body bytes.
        for body_len in [0usize, 1, 3] {
            let mut msg = [0u8; HEADER_LEN + 3];
            msg[..HEADER_LEN].copy_from_slice(&golden_list_with(
                RSP_CONSOLE_WRITTEN,
                0,
                body_len as u16,
            ));
            assert_eq!(
                Response::decode(&msg[..HEADER_LEN + body_len]),
                Err(DecodeError::SizeMismatch)
            );
        }
        // Truncated response inputs at header and body boundaries.
        let rsp = Response::ConsoleData {
            len: 4,
            bytes: data,
        };
        let (encoded, len) = encode_rsp(rsp);
        for prefix in 0..len {
            let expected = if prefix < HEADER_LEN {
                DecodeError::Truncated
            } else {
                DecodeError::SizeMismatch
            };
            assert_eq!(Response::decode(&encoded[..prefix]), Err(expected));
        }
        let rsp = Response::ConsoleWritten { accepted: 5 };
        let (encoded, len) = encode_rsp(rsp);
        for prefix in 0..len {
            let expected = if prefix < HEADER_LEN {
                DecodeError::Truncated
            } else {
                DecodeError::SizeMismatch
            };
            assert_eq!(Response::decode(&encoded[..prefix]), Err(expected));
        }
    }

    #[test]
    fn image_names_reject_hostile_inputs_and_accept_safe_ones() {
        for bad in [
            &b"../x"[..],
            b"/etc/passwd",
            b"a/b",
            b".hidden",
            b"..",
            b"a..b",
            b"a\\b",
            b"a b",
            b"a\0b",
            b"%2e%2e",
            b"\xff",
            b"a\nb",
        ] {
            assert!(!valid_image_name(bad), "{bad:?}");
        }
        let too_long = [b'a'; IMAGE_NAME_MAX + 1];
        assert!(!valid_image_name(&too_long));
        assert!(valid_image_name(b""));
        assert!(valid_image_name(b"longrun"));
        assert!(valid_image_name(b"A-z_0.9"));
        let max = [b'a'; IMAGE_NAME_MAX];
        assert!(valid_image_name(&max));
    }

    #[test]
    fn start_payload_keeps_old_client_compatibility_and_encodes_image() {
        let mut buf = [0u8; MAX_PAYLOAD];
        let old = Request::Start {
            id: 0x0102_0304_0506_0708,
            image: b"",
        };
        let len = old.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 8);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(OP_START, 0, 8)[..]);
        assert_eq!(
            &buf[HEADER_LEN..len],
            &[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert_eq!(Request::decode(&buf[..len]), Ok(old));

        let req = Request::Start {
            id: 7,
            image: b"longrun",
        };
        let len = req.encode(&mut buf).unwrap();
        assert_eq!(len, HEADER_LEN + 8 + 7);
        assert_eq!(&buf[..HEADER_LEN], &golden_list_with(OP_START, 0, 15)[..]);
        assert_eq!(&buf[HEADER_LEN..HEADER_LEN + 8], &7u64.to_le_bytes());
        assert_eq!(&buf[HEADER_LEN + 8..len], b"longrun");
        assert_eq!(Request::decode(&buf[..len]), Ok(req));

        assert_eq!(
            Request::Start {
                id: 1,
                image: b"../x"
            }
            .encode(&mut buf),
            Err(DecodeError::InvalidName)
        );
        let long = [b'a'; IMAGE_NAME_MAX + 1];
        assert_eq!(
            Request::Start {
                id: 1,
                image: &long
            }
            .encode(&mut buf),
            Err(DecodeError::InvalidName)
        );

        let mut msg = [0u8; HEADER_LEN + 8 + IMAGE_NAME_MAX + 1];
        msg[..HEADER_LEN].copy_from_slice(&golden_list_with(
            OP_START,
            0,
            (8 + IMAGE_NAME_MAX + 1) as u16,
        ));
        msg[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&1u64.to_le_bytes());
        msg[HEADER_LEN + 8..].copy_from_slice(&long);
        assert_eq!(Request::decode(&msg), Err(DecodeError::InvalidName));
    }

    #[test]
    fn pseudo_random_decodes_never_panic() {
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        let mut buf = [0u8; 256];
        for len in 0..=buf.len() {
            for byte in buf[..len].iter_mut() {
                *byte = next() as u8;
            }
            let _ = Header::decode(&buf[..len]);
            let _ = Request::decode(&buf[..len]);
            let _ = Response::decode(&buf[..len]);
        }
    }
}
