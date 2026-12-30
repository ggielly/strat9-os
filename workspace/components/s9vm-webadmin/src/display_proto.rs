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

//! Local codec for the s9vm display control messages and shared region.
//!
//! v1 targets x86 16/32-bit BIOS guests: text mode (80x25 cells) then VBE
//! pixels (XRGB8888). Windows, UEFI/OVMF, virtio-input and absolute pointers
//! are out of scope for v1 (they arrive with the Linux guest in phase 4).
//!
//! Wire opcodes, modes, flags and region constants are taken from
//! `s9vm-control` (display opcodes `0x09..=0x0E`, responses `0x87..=0x8B`,
//! close replies with generic `OK`); this module only provides bounded
//! request/response helpers and parsers around the same little-endian layouts
//! (including the padding bytes of `DisplayInfo` and `DisplayOpened`).

use alloc::vec::Vec;
use s9vm_control::{
    Header, DISPLAY_MODE_OFF, DISPLAY_MODE_PIXELS, DISPLAY_MODE_TEXT, HEADER_LEN,
    MAX_BODY_LEN, MAX_DISPLAY_EVENTS, MAX_DISPLAY_READ, MAX_PAYLOAD,
};

pub const OP_DISPLAY_INFO: u8 = s9vm_control::OP_DISPLAY_INFO;
pub const OP_DISPLAY_READ: u8 = s9vm_control::OP_DISPLAY_READ;
pub const OP_DISPLAY_INPUT: u8 = s9vm_control::OP_DISPLAY_INPUT;
pub const OP_DISPLAY_OPEN: u8 = s9vm_control::OP_DISPLAY_OPEN;
pub const OP_DISPLAY_SYNC: u8 = s9vm_control::OP_DISPLAY_SYNC;
pub const OP_DISPLAY_CLOSE: u8 = s9vm_control::OP_DISPLAY_CLOSE;

pub const RSP_DISPLAY_INFO: u8 = s9vm_control::RSP_DISPLAY_INFO;
pub const RSP_DISPLAY_DATA: u8 = s9vm_control::RSP_DISPLAY_DATA;
pub const RSP_DISPLAY_ACCEPTED: u8 = s9vm_control::RSP_DISPLAY_WRITTEN;
pub const RSP_DISPLAY_OPENED: u8 = s9vm_control::RSP_DISPLAY_OPENED;
pub const RSP_DISPLAY_SYNCED: u8 = s9vm_control::RSP_DISPLAY_SYNCED;
pub const RSP_DISPLAY_CLOSED: u8 = s9vm_control::RSP_OK;

pub const MODE_OFF: u8 = DISPLAY_MODE_OFF;
pub const MODE_TEXT: u8 = DISPLAY_MODE_TEXT;
pub const MODE_PIXELS: u8 = DISPLAY_MODE_PIXELS;

pub const FORMAT_TEXT: u8 = s9vm_control::DISPLAY_FORMAT_TEXT_CELLS;
pub const FORMAT_XRGB8888: u8 = s9vm_control::DISPLAY_FORMAT_XRGB8888;

pub const FLAG_CURSOR_VISIBLE: u8 = s9vm_control::DISPLAY_FLAG_CURSOR;
pub const FLAG_FULL: u8 = s9vm_control::DISPLAY_FLAG_FULL;
/// Absolute pointer (virtio tablet) ready; mirrors the vmm ABI bit 2.
pub const FLAG_ABSOLUTE: u8 = s9vm_control::DISPLAY_FLAG_ABSOLUTE;

pub const MAX_RECTS: usize = s9vm_control::DISPLAY_MAX_RECTS;
pub const MAX_DISPLAY_WIDTH: u32 = s9vm_control::DISPLAY_MAX_WIDTH;
pub const MAX_DISPLAY_HEIGHT: u32 = s9vm_control::DISPLAY_MAX_HEIGHT;
pub const MAX_READ_BYTES: usize = MAX_DISPLAY_READ;
pub const MAX_INPUT_EVENTS: usize = MAX_DISPLAY_EVENTS;

pub const EVENT_KEY: u8 = 0;
pub const EVENT_POINTER: u8 = 1;
pub const EVENT_RELEASE_ALL: u8 = 2;

pub const SHARED_PAGE_LEN: usize = s9vm_control::DISPLAY_REGION_HEADER as usize;
pub const SHARED_MAGIC: [u8; 8] = s9vm_control::DISPLAY_REGION_MAGIC;
pub const SHARED_VERSION: u32 = s9vm_control::DISPLAY_REGION_VERSION;
pub const SHARED_HEADER_PARSE_LEN: usize = 48 + MAX_RECTS * 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayRect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayInfo {
    pub mode: u8,
    pub format: u8,
    pub flags: u8,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub rect_count: u8,
    pub rects: [DisplayRect; MAX_RECTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncInfo {
    pub mode: u8,
    pub format: u8,
    pub flags: u8,
    pub rect_count: u8,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub rects: [DisplayRect; MAX_RECTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenInfo {
    pub session: u32,
    pub region_handle: u64,
    pub region_len: u32,
    pub mode: u8,
    pub format: u8,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedHeader {
    pub mode: u8,
    pub format: u8,
    pub flags: u16,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub rect_count: u32,
    pub rects: [DisplayRect; MAX_RECTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayEvent {
    pub kind: u8,
    pub flags: u8,
    pub code: u16,
    pub x: i32,
    pub y: i32,
    pub data: i32,
}

impl DisplayEvent {
    pub fn key(code: u16, down: bool) -> Self {
        Self {
            kind: EVENT_KEY,
            flags: if down { 1 } else { 0 },
            code,
            x: 0,
            y: 0,
            data: 0,
        }
    }

    fn pointer_flags(buttons: u8, absolute: bool) -> u8 {
        let mut flags = if absolute { 1 << 0 } else { 0 };
        if buttons & 1 != 0 {
            flags |= 1 << 1;
        }
        if buttons & 2 != 0 {
            flags |= 1 << 2;
        }
        if buttons & 4 != 0 {
            flags |= 1 << 3;
        }
        flags
    }

    pub fn pointer(dx: i32, dy: i32, buttons: u8) -> Self {
        Self {
            kind: EVENT_POINTER,
            flags: Self::pointer_flags(buttons, false),
            code: 0,
            x: dx,
            y: dy,
            data: 0,
        }
    }

    /// Absolute pointer event: `x`/`y` in the 0..=65535 guest convention.
    pub fn pointer_absolute(x: i32, y: i32, buttons: u8) -> Self {
        Self {
            kind: EVENT_POINTER,
            flags: Self::pointer_flags(buttons, true),
            code: 0,
            x: x.clamp(0, 65535),
            y: y.clamp(0, 65535),
            data: 0,
        }
    }

    pub fn release_all() -> Self {
        Self {
            kind: EVENT_RELEASE_ALL,
            flags: 0,
            code: 0,
            x: 0,
            y: 0,
            data: 0,
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.kind);
        out.push(self.flags);
        out.extend_from_slice(&self.code.to_le_bytes());
        out.extend_from_slice(&self.x.to_le_bytes());
        out.extend_from_slice(&self.y.to_le_bytes());
        out.extend_from_slice(&self.data.to_le_bytes());
    }
}

/// A decoded client JSON input message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientInput {
    Key { code: u16, down: bool },
    Pointer { dx: i32, dy: i32, buttons: u8 },
    PointerAbsolute { x: i32, y: i32, buttons: u8 },
    Release,
}

fn read_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn read_u64(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes([
        b[at],
        b[at + 1],
        b[at + 2],
        b[at + 3],
        b[at + 4],
        b[at + 5],
        b[at + 6],
        b[at + 7],
    ])
}

fn read_rect(b: &[u8], at: usize) -> DisplayRect {
    DisplayRect {
        x: read_u32(b, at),
        y: read_u32(b, at + 4),
        w: read_u32(b, at + 8),
        h: read_u32(b, at + 12),
    }
}

fn write_rect(b: &mut [u8], at: usize, r: DisplayRect) {
    b[at..at + 4].copy_from_slice(&r.x.to_le_bytes());
    b[at + 4..at + 8].copy_from_slice(&r.y.to_le_bytes());
    b[at + 8..at + 12].copy_from_slice(&r.w.to_le_bytes());
    b[at + 12..at + 16].copy_from_slice(&r.h.to_le_bytes());
}

fn empty_rects() -> [DisplayRect; MAX_RECTS] {
    [DisplayRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; MAX_RECTS]
}

fn decode_info_rects(
    body: &[u8],
    count_index: usize,
    base: usize,
    fixed_len: usize,
) -> Option<([DisplayRect; MAX_RECTS], u8)> {
    if body.len() <= count_index {
        return None;
    }
    let count = body[count_index];
    if count as usize > MAX_RECTS {
        return None;
    }
    let mut rects = empty_rects();
    let n = if body.len() >= fixed_len {
        MAX_RECTS
    } else {
        count as usize
    };
    if body.len() < base + n * 16 {
        return None;
    }
    for (i, rect) in rects.iter_mut().take(n).enumerate() {
        *rect = read_rect(body, base + i * 16);
    }
    Some((rects, count))
}

/// Builds a request payload for `DISPLAY_INFO`.
pub fn info_payload(id: u64) -> Vec<u8> {
    id.to_le_bytes().to_vec()
}

/// Decodes a `DISPLAY_INFO` response body.
pub fn decode_info(body: &[u8]) -> Option<DisplayInfo> {
    // mode, format, flags, reserved (4), seq..cursor_y (24), rect_count (1)
    // and 3 padding bytes before the 16 fixed rects (base offset 32).
    let fixed = 32 + MAX_RECTS * 16;
    if body.len() < 32 {
        return None;
    }
    let mode = body[0];
    let format = body[1];
    let flags = body[2];
    if mode > MODE_PIXELS || format > FORMAT_XRGB8888 {
        return None;
    }
    let seq = read_u32(body, 4);
    let width = read_u32(body, 8);
    let height = read_u32(body, 12);
    let stride = read_u32(body, 16);
    let cursor_x = read_u32(body, 20);
    let cursor_y = read_u32(body, 24);
    let (rects, rect_count) = decode_info_rects(body, 28, 32, fixed)?;
    Some(DisplayInfo {
        mode,
        format,
        flags,
        seq,
        width,
        height,
        stride,
        cursor_x,
        cursor_y,
        rect_count,
        rects,
    })
}

/// Builds a request payload for `DISPLAY_READ`.
pub fn read_payload(
    id: u64,
    seq: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    offset: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&x.to_le_bytes());
    out.extend_from_slice(&y.to_le_bytes());
    out.extend_from_slice(&width.to_le_bytes());
    out.extend_from_slice(&height.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out
}

/// Decodes a `DISPLAY_READ` response body into `(seq, bytes)`.
pub fn decode_read(body: &[u8]) -> Option<(u32, &[u8])> {
    if body.len() < 6 {
        return None;
    }
    let seq = read_u32(body, 0);
    let len = read_u16(body, 4) as usize;
    if len > MAX_READ_BYTES || body.len() < 6 + len {
        return None;
    }
    Some((seq, &body[6..6 + len]))
}

/// Builds a `DISPLAY_INPUT` request payload. Returns `None` when there are too
/// many events for one message.
pub fn input_payload(id: u64, events: &[DisplayEvent]) -> Option<Vec<u8>> {
    if events.len() > MAX_INPUT_EVENTS {
        return None;
    }
    let mut out = Vec::with_capacity(8 + events.len() * 16);
    out.extend_from_slice(&id.to_le_bytes());
    for event in events {
        event.encode(&mut out);
    }
    Some(out)
}

/// Decodes a `DISPLAY_INPUT` response body.
pub fn decode_accepted(body: &[u8]) -> Option<u16> {
    if body.len() < 2 {
        return None;
    }
    Some(read_u16(body, 0))
}

/// Builds request payload for `DISPLAY_OPEN`: `id` then the printable ASCII
/// port path bytes (0..=`DISPLAY_PATH_MAX`, no length prefix).
pub fn open_payload(id: u64, path: &[u8]) -> Option<Vec<u8>> {
    if !s9vm_control::valid_port_path(path) {
        return None;
    }
    let mut out = Vec::with_capacity(8 + path.len());
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(path);
    Some(out)
}

/// Decodes a `DISPLAY_OPEN` response body.
pub fn decode_open(body: &[u8]) -> Option<OpenInfo> {
    if body.len() < 44 {
        return None;
    }
    let info = OpenInfo {
        session: read_u32(body, 0),
        region_handle: read_u64(body, 4),
        region_len: read_u32(body, 12),
        mode: body[16],
        format: body[17],
        seq: read_u32(body, 20),
        width: read_u32(body, 24),
        height: read_u32(body, 28),
        stride: read_u32(body, 32),
        cursor_x: read_u32(body, 36),
        cursor_y: read_u32(body, 40),
    };
    Some(info)
}

/// Builds request payload for `DISPLAY_SYNC`.
pub fn sync_payload(id: u64, session: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&session.to_le_bytes());
    out
}

/// Decodes a `DISPLAY_SYNC` response body.
pub fn decode_sync(body: &[u8]) -> Option<SyncInfo> {
    let fixed = 28 + MAX_RECTS * 16;
    if body.len() < 28 {
        return None;
    }
    let mode = body[0];
    let format = body[1];
    let flags = body[2];
    if mode > MODE_PIXELS || format > FORMAT_XRGB8888 {
        return None;
    }
    let (rects, rect_count) = decode_info_rects(body, 3, 28, fixed)?;
    Some(SyncInfo {
        mode,
        format,
        flags,
        rect_count,
        seq: read_u32(body, 4),
        width: read_u32(body, 8),
        height: read_u32(body, 12),
        stride: read_u32(body, 16),
        cursor_x: read_u32(body, 20),
        cursor_y: read_u32(body, 24),
        rects,
    })
}

/// Builds request payload for `DISPLAY_CLOSE`.
pub fn close_payload(id: u64, session: u32) -> Vec<u8> {
    sync_payload(id, session)
}

/// Wraps `opcode` + `body` in the 12-byte `S9VM` header.
pub fn build_frame(opcode: u8, body: &[u8]) -> Option<Vec<u8>> {
    if body.len() > MAX_BODY_LEN {
        return None;
    }
    let mut frame = alloc::vec![0u8; HEADER_LEN + body.len()];
    let header = Header {
        opcode,
        status: 0,
        payload_len: body.len() as u16,
    };
    let mut hdr = [0u8; HEADER_LEN];
    header.encode(&mut hdr).ok()?;
    frame[..HEADER_LEN].copy_from_slice(&hdr);
    frame[HEADER_LEN..].copy_from_slice(body);
    Some(frame)
}

/// Decodes a daemon reply payload into `(opcode, status, body)`.
pub fn parse_response(reply: &[u8]) -> Option<(u8, u8, &[u8])> {
    let header = Header::decode(&reply[..HEADER_LEN.min(reply.len())]).ok()?;
    let total = HEADER_LEN + header.payload_len as usize;
    if total > MAX_PAYLOAD || total > reply.len() {
        return None;
    }
    Some((
        header.opcode,
        header.status,
        &reply[HEADER_LEN..total],
    ))
}

/// Encodes an `DISPLAY_INFO` response body (fixed 16 rect slots); used by
/// tests and available to loopback helpers.
pub fn encode_info_body(info: &DisplayInfo) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 32 + MAX_RECTS * 16];
    out[0] = info.mode;
    out[1] = info.format;
    out[2] = info.flags;
    out[3] = 0;
    out[4..8].copy_from_slice(&info.seq.to_le_bytes());
    out[8..12].copy_from_slice(&info.width.to_le_bytes());
    out[12..16].copy_from_slice(&info.height.to_le_bytes());
    out[16..20].copy_from_slice(&info.stride.to_le_bytes());
    out[20..24].copy_from_slice(&info.cursor_x.to_le_bytes());
    out[24..28].copy_from_slice(&info.cursor_y.to_le_bytes());
    out[28] = info.rect_count;
    for (i, rect) in info.rects.iter().enumerate() {
        write_rect(&mut out, 32 + i * 16, *rect);
    }
    out
}

/// Encodes a `DISPLAY_SYNC` response body (fixed 16 rect slots).
pub fn encode_sync_body(sync: &SyncInfo) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 28 + MAX_RECTS * 16];
    out[0] = sync.mode;
    out[1] = sync.format;
    out[2] = sync.flags;
    out[3] = sync.rect_count;
    out[4..8].copy_from_slice(&sync.seq.to_le_bytes());
    out[8..12].copy_from_slice(&sync.width.to_le_bytes());
    out[12..16].copy_from_slice(&sync.height.to_le_bytes());
    out[16..20].copy_from_slice(&sync.stride.to_le_bytes());
    out[20..24].copy_from_slice(&sync.cursor_x.to_le_bytes());
    out[24..28].copy_from_slice(&sync.cursor_y.to_le_bytes());
    for (i, rect) in sync.rects.iter().enumerate() {
        write_rect(&mut out, 28 + i * 16, *rect);
    }
    out
}

/// Builds a `DISPLAY_OPEN` response body.
pub fn encode_open_body(info: &OpenInfo) -> Vec<u8> {
    let mut out = alloc::vec![0u8; 44];
    out[..4].copy_from_slice(&info.session.to_le_bytes());
    out[4..12].copy_from_slice(&info.region_handle.to_le_bytes());
    out[12..16].copy_from_slice(&info.region_len.to_le_bytes());
    out[16] = info.mode;
    out[17] = info.format;
    out[20..24].copy_from_slice(&info.seq.to_le_bytes());
    out[24..28].copy_from_slice(&info.width.to_le_bytes());
    out[28..32].copy_from_slice(&info.height.to_le_bytes());
    out[32..36].copy_from_slice(&info.stride.to_le_bytes());
    out[36..40].copy_from_slice(&info.cursor_x.to_le_bytes());
    out[40..44].copy_from_slice(&info.cursor_y.to_le_bytes());
    out
}

/// Parses the shared region header page (first [`SHARED_HEADER_PARSE_LEN`]
/// bytes are enough).
pub fn parse_shared_header(bytes: &[u8]) -> Option<SharedHeader> {
    if bytes.len() < SHARED_HEADER_PARSE_LEN {
        return None;
    }
    if bytes[..8] != SHARED_MAGIC {
        return None;
    }
    if read_u32(bytes, 8) != SHARED_VERSION {
        return None;
    }
    let mode = bytes[12];
    let format = bytes[13];
    if mode > MODE_PIXELS || format > FORMAT_XRGB8888 {
        return None;
    }
    let flags = read_u16(bytes, 14);
    let rect_count = read_u32(bytes, 40);
    if rect_count as usize > MAX_RECTS {
        return None;
    }
    let mut rects = empty_rects();
    for (i, rect) in rects
        .iter_mut()
        .enumerate()
        .take(rect_count as usize)
    {
        *rect = read_rect(bytes, 48 + i * 16);
    }
    Some(SharedHeader {
        mode,
        format,
        flags,
        seq: read_u32(bytes, 16),
        width: read_u32(bytes, 20),
        height: read_u32(bytes, 24),
        stride: read_u32(bytes, 28),
        cursor_x: read_u32(bytes, 32),
        cursor_y: read_u32(bytes, 36),
        rect_count,
        rects,
    })
}

/// Encodes a shared region header page (4096 bytes) for tests/loopback.
pub fn encode_shared_header(header: &SharedHeader) -> Vec<u8> {
    let mut out = alloc::vec![0u8; SHARED_PAGE_LEN];
    out[..8].copy_from_slice(&SHARED_MAGIC);
    out[8..12].copy_from_slice(&SHARED_VERSION.to_le_bytes());
    out[12] = header.mode;
    out[13] = header.format;
    out[14..16].copy_from_slice(&header.flags.to_le_bytes());
    out[16..20].copy_from_slice(&header.seq.to_le_bytes());
    out[20..24].copy_from_slice(&header.width.to_le_bytes());
    out[24..28].copy_from_slice(&header.height.to_le_bytes());
    out[28..32].copy_from_slice(&header.stride.to_le_bytes());
    out[32..36].copy_from_slice(&header.cursor_x.to_le_bytes());
    out[36..40].copy_from_slice(&header.cursor_y.to_le_bytes());
    out[40..44].copy_from_slice(&header.rect_count.to_le_bytes());
    for (i, rect) in header.rects.iter().enumerate() {
        write_rect(&mut out, 48 + i * 16, *rect);
    }
    out
}

struct JsonScan<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScan<'a> {
    fn skip_ws(&mut self) {
        while matches!(
            self.bytes.get(self.pos),
            Some(b' ' | b'\t' | b'\n' | b'\r')
        ) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, b: u8) -> Option<()> {
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Some(())
        } else {
            None
        }
    }

    fn string(&mut self) -> Option<&'a str> {
        self.expect(b'"')?;
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b == b'"' {
                let s = core::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
                self.pos += 1;
                return Some(s);
            }
            if b < 0x20 || b == b'\\' {
                return None;
            }
            self.pos += 1;
        }
        None
    }

    fn integer(&mut self) -> Option<i32> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return None;
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<i32>().ok()
    }

    fn boolean(&mut self) -> Option<bool> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Some(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Some(false)
        } else {
            None
        }
    }
}

/// Parses one bounded client input JSON message:
/// `{"type":"key","code":N,"down":bool}`,
/// `{"type":"pointer","dx":N,"dy":N,"buttons":N}`,
/// `{"type":"pointer","abs":true,"x":N,"y":N,"buttons":N}` or
/// `{"type":"release"}`.
pub fn parse_client_input(text: &str) -> Option<ClientInput> {
    let mut s = JsonScan {
        bytes: text.as_bytes(),
        pos: 0,
    };
    s.skip_ws();
    s.expect(b'{')?;
    let mut kind: Option<&str> = None;
    let mut code: Option<i32> = None;
    let mut down: Option<bool> = None;
    let mut dx: Option<i32> = None;
    let mut dy: Option<i32> = None;
    let mut buttons: Option<i32> = None;
    let mut abs: Option<bool> = None;
    let mut x: Option<i32> = None;
    let mut y: Option<i32> = None;
    let mut seen = 0u8;
    loop {
        s.skip_ws();
        if s.bytes.get(s.pos) == Some(&b'}') {
            s.pos += 1;
            break;
        }
        if seen != 0 {
            s.expect(b',')?;
            s.skip_ws();
        }
        let key = s.string()?;
        s.skip_ws();
        s.expect(b':')?;
        s.skip_ws();
        match key {
            "type" => kind = Some(s.string()?),
            "code" => code = Some(s.integer()?),
            "down" => down = Some(s.boolean()?),
            "dx" => dx = Some(s.integer()?),
            "dy" => dy = Some(s.integer()?),
            "buttons" => buttons = Some(s.integer()?),
            "abs" => abs = Some(s.boolean()?),
            "x" => x = Some(s.integer()?),
            "y" => y = Some(s.integer()?),
            _ => return None,
        }
        seen = seen.saturating_add(1);
        if seen > 9 {
            return None;
        }
    }
    s.skip_ws();
    if s.pos != s.bytes.len() {
        return None;
    }
    match kind? {
        "key" => {
            if abs.is_some() || x.is_some() || y.is_some() {
                return None;
            }
            let code = code?;
            if !(0..=u16::MAX as i32).contains(&code) {
                return None;
            }
            Some(ClientInput::Key {
                code: code as u16,
                down: down?,
            })
        }
        "pointer" => {
            let buttons = buttons?;
            if !(0..=255).contains(&buttons) {
                return None;
            }
            if abs == Some(true) {
                Some(ClientInput::PointerAbsolute {
                    x: x?.clamp(0, 65535),
                    y: y?.clamp(0, 65535),
                    buttons: buttons as u8,
                })
            } else {
                if x.is_some() || y.is_some() {
                    return None;
                }
                Some(ClientInput::Pointer {
                    dx: dx?,
                    dy: dy?,
                    buttons: buttons as u8,
                })
            }
        }
        "release" => {
            if abs.is_some() || x.is_some() || y.is_some() {
                return None;
            }
            Some(ClientInput::Release)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn sample_info() -> DisplayInfo {
        let mut rects = empty_rects();
        rects[0] = DisplayRect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
        };
        DisplayInfo {
            mode: MODE_TEXT,
            format: FORMAT_TEXT,
            flags: FLAG_CURSOR_VISIBLE,
            seq: 0x1122_3344,
            width: 80,
            height: 25,
            stride: 160,
            cursor_x: 7,
            cursor_y: 9,
            rect_count: 1,
            rects,
        }
    }

    #[test]
    fn info_roundtrip_fixed_and_trimmed() {
        let info = sample_info();
        let body = encode_info_body(&info);
        assert_eq!(decode_info(&body), Some(info));
        let trimmed = &body[..32 + 16];
        let decoded = decode_info(trimmed).unwrap();
        assert_eq!(decoded.rects[0], info.rects[0]);
        assert_eq!(decoded.rect_count, 1);
        // Reject bad mode/format and truncated content.
        let mut bad = body.clone();
        bad[0] = 3;
        assert_eq!(decode_info(&bad), None);
        assert_eq!(decode_info(&body[..31]), None);
        let mut bad = body.clone();
        bad[28] = 17;
        assert_eq!(decode_info(&bad), None);
    }

    #[test]
    fn info_request_and_read_roundtrip() {
        let payload = info_payload(0x0102_0304_0506_0708);
        assert_eq!(
            payload,
            [8, 7, 6, 5, 4, 3, 2, 1]
        );
        let body = read_payload(9, 0xAABB_CCDD, 1, 2, 3, 4, 960);
        assert_eq!(body.len(), 32);
        assert_eq!(read_u32(&body, 8), 0xAABB_CCDD);
        assert_eq!(read_u32(&body, 12), 1);
        assert_eq!(read_u32(&body, 16), 2);
        assert_eq!(read_u32(&body, 20), 3);
        assert_eq!(read_u32(&body, 24), 4);
        assert_eq!(read_u32(&body, 28), 960);
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x55AA_1234u32.to_le_bytes());
        resp.extend_from_slice(&3u16.to_le_bytes());
        resp.extend_from_slice(b"abc");
        assert_eq!(decode_read(&resp), Some((0x55AA_1234, b"abc".as_slice())));
        resp[4] = 0xFF;
        resp[5] = 0xFF;
        assert_eq!(decode_read(&resp), None);
        let big = {
            let mut v = Vec::new();
            v.extend_from_slice(&1u32.to_le_bytes());
            v.extend_from_slice(&(MAX_READ_BYTES as u16 + 1).to_le_bytes());
            v
        };
        assert_eq!(decode_read(&big), None);
    }

    #[test]
    fn open_sync_close_roundtrip() {
        let path = b"/srv/s9vm/display/42";
        let body = open_payload(7, path).unwrap();
        assert_eq!(&body[..8], &7u64.to_le_bytes());
        assert_eq!(&body[8..], path);
        assert_eq!(open_payload(7, b""), None);
        assert_eq!(open_payload(7, b"/\xff"), None);
        assert_eq!(open_payload(7, &[b'a'; 97]), None);
        let info = OpenInfo {
            session: 5,
            region_handle: 0x1122_3344_5566_7788,
            region_len: 4096 + 640 * 480 * 4,
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            seq: 9,
            width: 640,
            height: 480,
            stride: 2560,
            cursor_x: 10,
            cursor_y: 20,
        };
        let body = encode_open_body(&info);
        assert_eq!(decode_open(&body), Some(info));
        assert_eq!(decode_open(&body[..43]), None);
        let payload = sync_payload(7, 5);
        assert_eq!(payload, close_payload(7, 5));
        assert_eq!(payload.len(), 12);
        let mut rects = empty_rects();
        rects[1] = DisplayRect {
            x: 4,
            y: 5,
            w: 6,
            h: 7,
        };
        let sync = SyncInfo {
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            flags: FLAG_FULL,
            rect_count: 2,
            seq: 12,
            width: 640,
            height: 480,
            stride: 2560,
            cursor_x: 0,
            cursor_y: 0,
            rects,
        };
        let body = encode_sync_body(&sync);
        assert_eq!(decode_sync(&body), Some(sync));
        let trimmed = &body[..28 + 32];
        let decoded = decode_sync(trimmed).unwrap();
        assert_eq!(decoded.rects[1], rects[1]);
        assert_eq!(decoded.rect_count, 2);
    }

    #[test]
    fn input_events_and_payload() {
        let key = DisplayEvent::key(0x1E, true);
        let up = DisplayEvent::key(0x1E, false);
        let ptr = DisplayEvent::pointer(-5, 9, 0b101);
        assert_eq!(key.flags, 1);
        assert_eq!(up.flags, 0);
        // buttons bit0 left -> flag1, bit2 middle -> flag3, right absent.
        assert_eq!(ptr.flags, (1 << 1) | (1 << 3));
        assert_eq!(ptr.x, -5);
        assert_eq!(ptr.y, 9);
        let abs = DisplayEvent::pointer_absolute(-5, 70_000, 0b111);
        assert_eq!(abs.kind, EVENT_POINTER);
        assert_eq!(abs.flags, 1 | (1 << 1) | (1 << 2) | (1 << 3));
        assert_eq!(abs.x, 0);
        assert_eq!(abs.y, 65_535);
        let rel = DisplayEvent::release_all();
        assert_eq!(rel.kind, EVENT_RELEASE_ALL);
        let body = input_payload(3, &[key, up, ptr, rel]).unwrap();
        assert_eq!(body.len(), 8 + 4 * 16);
        assert_eq!(body[8], EVENT_KEY);
        assert_eq!(body[10..12], 0x1Eu16.to_le_bytes());
        assert_eq!(body[8 + 16], EVENT_KEY);
        let too_many = alloc::vec![rel; MAX_INPUT_EVENTS + 1];
        assert_eq!(input_payload(3, &too_many), None);
        assert_eq!(decode_accepted(&[0x34, 0x12]), Some(0x1234));
        assert_eq!(decode_accepted(&[0x01]), None);
    }

    #[test]
    fn client_input_json_parser() {
        assert_eq!(
            parse_client_input(r#"{"type":"key","code":30,"down":true}"#),
            Some(ClientInput::Key { code: 30, down: true })
        );
        assert_eq!(
            parse_client_input(r#" { "down" : false , "code" : 0 , "type" : "key" } "#),
            Some(ClientInput::Key { code: 0, down: false })
        );
        assert_eq!(
            parse_client_input(r#"{"type":"pointer","dx":-120,"dy":45,"buttons":5}"#),
            Some(ClientInput::Pointer {
                dx: -120,
                dy: 45,
                buttons: 5
            })
        );
        assert_eq!(
            parse_client_input(
                r#"{"type":"pointer","abs":true,"x":65535,"y":-3,"buttons":7}"#
            ),
            Some(ClientInput::PointerAbsolute {
                x: 65535,
                y: 0,
                buttons: 7
            })
        );
        assert_eq!(
            parse_client_input(r#"{"type":"pointer","abs":false,"dx":1,"dy":2,"buttons":0}"#),
            Some(ClientInput::Pointer {
                dx: 1,
                dy: 2,
                buttons: 0
            })
        );
        assert_eq!(
            parse_client_input(r#"{"type":"release"}"#),
            Some(ClientInput::Release)
        );
        for bad in [
            "",
            "{}",
            r#"{"type":"key"}"#,
            r#"{"type":"key","code":-1,"down":true}"#,
            r#"{"type":"key","code":65536,"down":true}"#,
            r#"{"type":"key","code":1,"down":1}"#,
            r#"{"type":"pointer","dx":1,"dy":2,"buttons":256}"#,
            r#"{"type":"pointer","dx":1,"dy":2}"#,
            r#"{"type":"pointer","abs":true,"x":1,"buttons":0}"#,
            r#"{"type":"pointer","abs":true,"x":1,"y":2}"#,
            r#"{"type":"pointer","abs":true,"x":"1","y":2,"buttons":0}"#,
            r#"{"type":"release","x":1}"#,
            r#"{"type":"nope"}"#,
            r#"{"type":"key","code":1,"down":true} x"#,
            r#"{"type":"key","code":1,"down":true,}"#,
            r#"{"type":"key","code":1,"down":true"#,
            r#"{"type": "key", "code": 1, "down": true, "x": 1}"#,
            r#"{"type":"ke\u0079","code":1,"down":true}"#,
        ] {
            assert_eq!(parse_client_input(bad), None, "{bad}");
        }
    }

    #[test]
    fn shared_header_roundtrip() {
        let mut rects = empty_rects();
        rects[0] = DisplayRect {
            x: 1,
            y: 2,
            w: 3,
            h: 4,
        };
        rects[1] = DisplayRect {
            x: 10,
            y: 20,
            w: 30,
            h: 40,
        };
        let header = SharedHeader {
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            flags: 3,
            seq: 77,
            width: 640,
            height: 480,
            stride: 2560,
            cursor_x: 5,
            cursor_y: 6,
            rect_count: 2,
            rects,
        };
        let page = encode_shared_header(&header);
        assert_eq!(page.len(), SHARED_PAGE_LEN);
        assert_eq!(&page[..8], b"S9DISP1\0");
        assert_eq!(parse_shared_header(&page), Some(header));
        let mut bad = page.clone();
        bad[0] = b'X';
        assert_eq!(parse_shared_header(&bad), None);
        let mut bad = page.clone();
        bad[8] = 2;
        assert_eq!(parse_shared_header(&bad), None);
        let mut bad = page.clone();
        bad[40] = 17;
        assert_eq!(parse_shared_header(&bad), None);
        assert_eq!(parse_shared_header(&page[..303]), None);
        let compact = &page[..SHARED_HEADER_PARSE_LEN];
        assert_eq!(parse_shared_header(compact), Some(header));
    }

    #[test]
    fn matches_s9vm_control_wire_layouts() {
        use s9vm_control::{Request as CtlReq, Response as CtlRsp, DISPLAY_MAX_RECTS};
        let ctl_rect = s9vm_control::DisplayRect {
            x: 4,
            y: 5,
            width: 6,
            height: 7,
        };
        let mut rects = [s9vm_control::DisplayRect::ZERO; DISPLAY_MAX_RECTS];
        rects[0] = ctl_rect;
        // Response::DisplayInfo (288 bytes body, rects start at offset 32).
        let rsp = CtlRsp::DisplayInfo {
            mode: MODE_TEXT,
            format: FORMAT_TEXT,
            flags: FLAG_CURSOR_VISIBLE,
            reserved: 0,
            seq: 9,
            width: 80,
            height: 25,
            stride: 160,
            cursor_x: 2,
            cursor_y: 3,
            rect_count: 1,
            rects,
        };
        let mut buf = [0u8; MAX_PAYLOAD];
        let n = rsp.encode(&mut buf).unwrap();
        let (op, status, body) = parse_response(&buf[..n]).unwrap();
        assert_eq!(op, RSP_DISPLAY_INFO);
        assert_eq!(status, 0);
        let info = decode_info(body).unwrap();
        assert_eq!(info.mode, MODE_TEXT);
        assert_eq!(info.seq, 9);
        assert_eq!(info.width, 80);
        assert_eq!(info.rect_count, 1);
        assert_eq!(
            info.rects[0],
            DisplayRect {
                x: 4,
                y: 5,
                w: 6,
                h: 7
            }
        );
        // Response::DisplayOpened (44 bytes body, seq at offset 20).
        let rsp = CtlRsp::DisplayOpened {
            session: 3,
            region_handle: 0x1122_3344_5566_7788,
            region_len: 4096 + 640 * 480 * 4,
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            seq: 11,
            width: 640,
            height: 480,
            stride: 2560,
            cursor_x: 1,
            cursor_y: 2,
        };
        let n = rsp.encode(&mut buf).unwrap();
        let (_op, _st, body) = parse_response(&buf[..n]).unwrap();
        let open = decode_open(body).unwrap();
        assert_eq!(open.session, 3);
        assert_eq!(open.seq, 11);
        assert_eq!(open.width, 640);
        assert_eq!(open.stride, 2560);
        assert_eq!(open.cursor_y, 2);
        // Response::DisplaySynced (284 bytes body).
        let rsp = CtlRsp::DisplaySynced {
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            flags: FLAG_FULL,
            rect_count: 1,
            seq: 12,
            width: 640,
            height: 480,
            stride: 2560,
            cursor_x: 0,
            cursor_y: 0,
            rects,
        };
        let n = rsp.encode(&mut buf).unwrap();
        let (_op, _st, body) = parse_response(&buf[..n]).unwrap();
        let sync = decode_sync(body).unwrap();
        assert_eq!(sync.seq, 12);
        assert_eq!(sync.rect_count, 1);
        assert_eq!(sync.rects[0], DisplayRect { x: 4, y: 5, w: 6, h: 7 });
        // Response::DisplayData.
        let mut data = [0u8; MAX_DISPLAY_READ];
        data[..3].copy_from_slice(b"xyz");
        let rsp = CtlRsp::DisplayData {
            seq: 12,
            len: 3,
            bytes: data,
        };
        let n = rsp.encode(&mut buf).unwrap();
        let (_op, _st, body) = parse_response(&buf[..n]).unwrap();
        assert_eq!(decode_read(body), Some((12, b"xyz".as_slice())));
        // Request payloads match the control encoder for display ops.
        let mut req_buf = [0u8; MAX_PAYLOAD];
        let n = CtlReq::DisplayInfo { id: 7 }.encode(&mut req_buf).unwrap();
        assert_eq!(&req_buf[HEADER_LEN..n], info_payload(7).as_slice());
        let n = CtlReq::DisplayRead {
            id: 7,
            seq: 1,
            x: 2,
            y: 3,
            width: 4,
            height: 5,
            offset: 6,
        }
        .encode(&mut req_buf)
        .unwrap();
        assert_eq!(
            &req_buf[HEADER_LEN..n],
            read_payload(7, 1, 2, 3, 4, 5, 6).as_slice()
        );
        let path = "/srv/s9vm/display/42";
        let n = CtlReq::DisplayOpen { id: 7, port_path: path }
            .encode(&mut req_buf)
            .unwrap();
        assert_eq!(
            &req_buf[HEADER_LEN..n],
            open_payload(7, path.as_bytes()).unwrap().as_slice()
        );
        let n = CtlReq::DisplaySync { id: 7, session: 3 }
            .encode(&mut req_buf)
            .unwrap();
        assert_eq!(&req_buf[HEADER_LEN..n], sync_payload(7, 3).as_slice());
        let n = CtlReq::DisplayClose { id: 7, session: 3 }
            .encode(&mut req_buf)
            .unwrap();
        assert_eq!(&req_buf[HEADER_LEN..n], close_payload(7, 3).as_slice());
        let ev = [DisplayEvent::key(0x1E, true)];
        let mut ev_bytes = Vec::new();
        ev[0].encode(&mut ev_bytes);
        let n = CtlReq::DisplayInput { id: 7, events: &ev_bytes }
            .encode(&mut req_buf)
            .unwrap();
        assert_eq!(
            &req_buf[HEADER_LEN..n],
            input_payload(7, &ev).unwrap().as_slice()
        );
    }

    #[test]
    fn frame_and_response_codec() {
        let body = alloc::vec![0xAB; 200];
        let frame = build_frame(OP_DISPLAY_INFO, &body).unwrap();
        assert_eq!(&frame[..4], b"S9VM");
        assert_eq!(frame[6], OP_DISPLAY_INFO);
        assert_eq!(frame.len(), HEADER_LEN + 200);
        let (op, status, parsed) = parse_response(&frame).unwrap();
        assert_eq!(op, OP_DISPLAY_INFO);
        assert_eq!(status, 0);
        assert_eq!(parsed, body.as_slice());
        assert_eq!(build_frame(OP_DISPLAY_INFO, &alloc::vec![0u8; MAX_BODY_LEN + 1]), None);
        assert!(parse_response(&frame[..5]).is_none());
        // Fixed error status is preserved for the session to map to 1011.
        let mut err = frame.clone();
        err[7] = 1;
        let (_, status, _) = parse_response(&err).unwrap();
        assert_eq!(status, 1);
        // Open response body roundtrip through parse path.
        let open = OpenInfo {
            session: 1,
            region_handle: 2,
            region_len: 3,
            mode: MODE_PIXELS,
            format: FORMAT_XRGB8888,
            seq: 4,
            width: 80,
            height: 25,
            stride: 320,
            cursor_x: 0,
            cursor_y: 0,
        };
        let body = encode_open_body(&open);
        let frame = build_frame(RSP_DISPLAY_OPENED, &body).unwrap();
        let (op, _, parsed) = parse_response(&frame).unwrap();
        assert_eq!(op, RSP_DISPLAY_OPENED);
        assert_eq!(decode_open(parsed), Some(open));
        // Debug formatting sanity for test failure messages.
        let _ = format!("{:?}", sample_info());
    }
}
