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

//! Pure WebSocket helpers (RFC 6455) for the VM console endpoint.
//!
//! Handshake parsing, frame header codec, first-frame authentication and
//! per-VM console slot accounting. No I/O and no syscalls.

use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use strate_web_admin::{AuthFailure, RateLimiter};

/// Maximum accepted client frame payload.
pub const MAX_WS_FRAME: usize = 1024;
/// Maximum assembled data message size.
pub const MAX_WS_MESSAGE: usize = 1024;
/// RFC 6455 control frame payload cap.
pub const MAX_WS_CONTROL: usize = 125;
/// Maximum client frame header size including the 4-byte mask.
pub const MAX_WS_FRAME_HEADER: usize = 14;
/// Normal closure status code.
pub const CLOSE_NORMAL: u16 = 1000;
/// Protocol error closure status code.
pub const CLOSE_PROTOCOL: u16 = 1002;
/// Invalid payload closure status code.
pub const CLOSE_INVALID_PAYLOAD: u16 = 1007;
/// Policy violation closure status code.
pub const CLOSE_POLICY: u16 = 1008;
/// Message too big closure status code.
pub const CLOSE_TOO_BIG: u16 = 1009;
/// Internal error closure status code.
pub const CLOSE_INTERNAL: u16 = 1011;

/// WebSocket handshake rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    BadRequestLine,
    BadRequest,
    MissingUpgrade,
    InvalidVersion,
    MissingKey,
    InvalidKey,
    UnsupportedVersion,
}

/// Extracts the VM id from an exact `GET /api/vms/<id>/console/ws HTTP/1.1`.
///
/// The id is strict decimal like other route ids: non-empty ASCII digits that
/// fit in `u64` (leading zeros accepted). Queries, extra segments and trailing
/// slashes are rejected.
pub fn ws_console_id(first_line: &str) -> Option<u64> {
    ws_id_for_suffix(first_line, "/console/ws")
}

/// Extracts the VM id from an exact `GET /api/vms/<id>/display/ws HTTP/1.1`.
///
/// The id follows the same strict decimal rules as [`ws_console_id`].
pub fn ws_display_id(first_line: &str) -> Option<u64> {
    ws_id_for_suffix(first_line, "/display/ws")
}

fn ws_id_for_suffix(first_line: &str, suffix: &str) -> Option<u64> {
    let mut parts = first_line.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || method != "GET" || version != "HTTP/1.1" {
        return None;
    }
    let middle = target.strip_prefix("/api/vms/")?.strip_suffix(suffix)?;
    if middle.is_empty() || !middle.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    middle.parse::<u64>().ok()
}

/// Validates a `Sec-WebSocket-Key` value: canonical standard base64 of exactly
/// 16 bytes (24 characters, ending in `==`, zero unused trailing bits).
pub fn valid_ws_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    let mut ok = true;
    for &b in &bytes[..22] {
        ok &= b64_val(b).is_some();
    }
    if !ok {
        return false;
    }
    match b64_val(bytes[21]) {
        Some(v) => v & 0x0f == 0,
        None => false,
    }
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn sha1_block(state: &mut [u32; 5], block: &[u8; 64]) {
    let mut w = [0u32; 80];
    let mut i = 0;
    while i < 16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
        i += 1;
    }
    while i < 80 {
        w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        i += 1;
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    for (i, &wi) in w.iter().enumerate() {
        let (f, k) = match i {
            0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let temp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(wi);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = temp;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut state = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut offset = 0;
    while offset + 64 <= data.len() {
        let mut block = [0u8; 64];
        block.copy_from_slice(&data[offset..offset + 64]);
        sha1_block(&mut state, &block);
        offset += 64;
    }
    let rem = &data[offset..];
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    if rem.len() >= 56 {
        sha1_block(&mut state, &tail);
        tail = [0u8; 64];
    }
    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha1_block(&mut state, &tail);
    let mut out = [0u8; 20];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn is_token(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
            | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
    )
}

fn trim_ows(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn connection_has_upgrade(value: &str) -> bool {
    value
        .split(',')
        .any(|token| trim_ows(token).eq_ignore_ascii_case("upgrade"))
}

/// Validates a full HTTP/1.1 WebSocket upgrade request head and computes the
/// `Sec-WebSocket-Accept` header value.
///
/// The head must include the first line and every header line terminated by
/// CRLF, followed by a final empty CRLF line, with no NUL bytes. Required
/// headers are matched case-insensitively; duplicates of required headers
/// (`Connection`, `Upgrade`, `Sec-WebSocket-Version`, `Sec-WebSocket-Key`) are
/// rejected with [`HandshakeError::BadRequest`]. Missing or invalid
/// `Upgrade`/`Connection` maps to `MissingUpgrade`; missing `Sec-WebSocket-Key`
/// to `MissingKey` and a malformed key to `InvalidKey`; a missing or
/// non-numeric `Sec-WebSocket-Version` to `InvalidVersion` and a numeric value
/// other than `13` to `UnsupportedVersion`.
pub fn websocket_accept(request_head: &[u8]) -> Result<String, HandshakeError> {
    if request_head.is_empty() || request_head.contains(&0) {
        return Err(HandshakeError::BadRequest);
    }
    let mut pos = 0;
    let mut line_index = 0usize;
    let mut first_line: Option<&str> = None;
    let mut connection: Option<&str> = None;
    let mut upgrade: Option<&str> = None;
    let mut version: Option<&str> = None;
    let mut key: Option<&str> = None;
    let mut terminated = false;
    while pos < request_head.len() {
        let rest = &request_head[pos..];
        let mut crlf = None;
        let mut i = 0;
        while i < rest.len() {
            match rest[i] {
                b'\r' => {
                    if rest.get(i + 1) == Some(&b'\n') {
                        crlf = Some(i);
                        break;
                    }
                    return Err(HandshakeError::BadRequest);
                }
                b'\n' => return Err(HandshakeError::BadRequest),
                _ => i += 1,
            }
        }
        let Some(end) = crlf else {
            return Err(HandshakeError::BadRequest);
        };
        let line = &rest[..end];
        pos += end + 2;
        if line.is_empty() {
            if pos != request_head.len() {
                return Err(HandshakeError::BadRequest);
            }
            terminated = true;
            break;
        }
        if line_index == 0 {
            let text = core::str::from_utf8(line).map_err(|_| HandshakeError::BadRequestLine)?;
            first_line = Some(text);
        } else {
            let text = core::str::from_utf8(line).map_err(|_| HandshakeError::BadRequest)?;
            let Some((name, value)) = text.split_once(':') else {
                return Err(HandshakeError::BadRequest);
            };
            if name.is_empty() || !name.bytes().all(is_token) {
                return Err(HandshakeError::BadRequest);
            }
            if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err(HandshakeError::BadRequest);
            }
            let value = trim_ows(value);
            let slot = if name.eq_ignore_ascii_case("connection") {
                &mut connection
            } else if name.eq_ignore_ascii_case("upgrade") {
                &mut upgrade
            } else if name.eq_ignore_ascii_case("sec-websocket-version") {
                &mut version
            } else if name.eq_ignore_ascii_case("sec-websocket-key") {
                &mut key
            } else {
                line_index += 1;
                continue;
            };
            if slot.is_some() {
                return Err(HandshakeError::BadRequest);
            }
            *slot = Some(value);
        }
        line_index += 1;
    }
    if !terminated || line_index == 0 {
        return Err(HandshakeError::BadRequest);
    }
    let line = first_line.ok_or(HandshakeError::BadRequestLine)?;
    let mut parts = line.split(' ');
    let method = parts.next().unwrap_or("");
    let _target = parts.next().unwrap_or("");
    let http_version = parts.next().unwrap_or("");
    if parts.next().is_some() || method != "GET" || http_version != "HTTP/1.1" {
        return Err(HandshakeError::BadRequestLine);
    }
    if ws_console_id(line).is_none() && ws_display_id(line).is_none() {
        return Err(HandshakeError::BadRequest);
    }
    match connection {
        Some(value) if connection_has_upgrade(value) => {}
        _ => return Err(HandshakeError::MissingUpgrade),
    }
    match upgrade {
        Some(value) if value.eq_ignore_ascii_case("websocket") => {}
        _ => return Err(HandshakeError::MissingUpgrade),
    }
    match version {
        None => return Err(HandshakeError::InvalidVersion),
        Some(value) => {
            if value != "13" {
                return if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    Err(HandshakeError::UnsupportedVersion)
                } else {
                    Err(HandshakeError::InvalidVersion)
                };
            }
        }
    }
    let key = match key {
        None => return Err(HandshakeError::MissingKey),
        Some(value) => {
            if !valid_ws_key(value) {
                return Err(HandshakeError::InvalidKey);
            }
            value
        }
    };
    let mut input = String::with_capacity(key.len() + 36);
    input.push_str(key);
    input.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1(input.as_bytes());
    Ok(base64_encode(&digest))
}

/// Parsed client frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub fin: bool,
    pub opcode: u8,
    pub payload_len: usize,
    pub mask: [u8; 4],
    pub header_len: usize,
}

/// Frame header rejection reasons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    Unmasked,
    ReservedBits,
    ReservedOpcode,
    BadControl,
    TooBig,
    MalformedLength,
}

/// Parses a client frame header from the front of `buf`.
///
/// Returns `Ok(None)` until the complete header (including the 4-byte mask) is
/// present, `Err` on protocol violations, and `Ok(Some(header))` otherwise.
/// `max_payload` caps the frame payload (pass [`MAX_WS_FRAME`]).
pub fn parse_client_frame_header(
    buf: &[u8],
    max_payload: usize,
) -> Result<Option<FrameHeader>, FrameError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let b0 = buf[0];
    if b0 & 0x70 != 0 {
        return Err(FrameError::ReservedBits);
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0f;
    if !matches!(opcode, 0 | 1 | 2 | 8 | 9 | 10) {
        return Err(FrameError::ReservedOpcode);
    }
    if buf.len() < 2 {
        return Ok(None);
    }
    let b1 = buf[1];
    if b1 & 0x80 == 0 {
        return Err(FrameError::Unmasked);
    }
    let len7 = b1 & 0x7f;
    let control = opcode >= 8;
    if control && !fin {
        return Err(FrameError::BadControl);
    }
    let (payload_len, ext) = match len7 {
        0..=125 => (len7 as u64, 0usize),
        126 => {
            if control {
                return Err(FrameError::BadControl);
            }
            if buf.len() < 4 {
                return Ok(None);
            }
            let value = u16::from_be_bytes([buf[2], buf[3]]) as u64;
            if value < 126 {
                return Err(FrameError::MalformedLength);
            }
            (value, 2)
        }
        _ => {
            if control {
                return Err(FrameError::BadControl);
            }
            if buf.len() < 10 {
                return Ok(None);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&buf[2..10]);
            let value = u64::from_be_bytes(raw);
            if value & (1 << 63) != 0 {
                return Err(FrameError::MalformedLength);
            }
            if value <= 65535 {
                return Err(FrameError::MalformedLength);
            }
            if value > usize::MAX as u64 {
                return Err(FrameError::MalformedLength);
            }
            (value, 8)
        }
    };
    let header_len = 2 + ext + 4;
    if buf.len() < header_len {
        return Ok(None);
    }
    if control && payload_len > MAX_WS_CONTROL as u64 {
        return Err(FrameError::BadControl);
    }
    let payload_len = payload_len as usize;
    if payload_len > max_payload {
        return Err(FrameError::TooBig);
    }
    let mask_at = 2 + ext;
    let mask = [
        buf[mask_at],
        buf[mask_at + 1],
        buf[mask_at + 2],
        buf[mask_at + 3],
    ];
    Ok(Some(FrameHeader {
        fin,
        opcode,
        payload_len,
        mask,
        header_len,
    }))
}

/// XOR-unmasks payload in place with `mask` (`mask[i % 4]`).
pub fn unmask(payload: &mut [u8], mask: &[u8; 4]) {
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[i & 3];
    }
}

/// Encodes an unmasked server frame header into `out` (at least 10 bytes).
///
/// Uses minimal 7/16/64-bit length encoding and returns the byte count.
pub fn encode_server_frame_header(
    fin: bool,
    opcode: u8,
    payload_len: usize,
    out: &mut [u8; 10],
) -> usize {
    out[0] = (if fin { 0x80 } else { 0 }) | (opcode & 0x0f);
    if payload_len <= 125 {
        out[1] = payload_len as u8;
        2
    } else if payload_len <= 65535 {
        out[1] = 126;
        out[2..4].copy_from_slice(&(payload_len as u16).to_be_bytes());
        4
    } else {
        out[1] = 127;
        out[2..10].copy_from_slice(&(payload_len as u64).to_be_bytes());
        10
    }
}

/// Encodes a Close payload (big-endian code plus optional reason) into `out`.
///
/// The reason is truncated to the remaining space without splitting a UTF-8
/// character. Returns 0 when `out` cannot hold the 2-byte code.
pub fn encode_close_payload(code: u16, reason: &str, out: &mut [u8]) -> usize {
    if out.len() < 2 {
        return 0;
    }
    out[..2].copy_from_slice(&code.to_be_bytes());
    let max = out.len() - 2;
    let mut n = reason.len().min(max);
    while n > 0 && !reason.is_char_boundary(n) {
        n -= 1;
    }
    out[2..2 + n].copy_from_slice(&reason.as_bytes()[..n]);
    2 + n
}

/// Verifies the first WebSocket data frame payload as the raw access token.
///
/// A valid UTF-8 payload is checked as `Bearer <payload>` through the shared
/// [`RateLimiter`], so failures count toward the REST lockout. Invalid UTF-8
/// counts as a failed attempt (empty credential) and returns the limiter error
/// (`Unauthorized`, or `TooManyRequests` while locked out).
pub fn authorize_first_frame(
    limiter: &RateLimiter,
    token: &str,
    payload: &[u8],
    now_ns: u64,
) -> Result<(), AuthFailure> {
    match core::str::from_utf8(payload) {
        Ok(text) => {
            let mut provided = String::with_capacity(7 + text.len());
            provided.push_str("Bearer ");
            provided.push_str(text);
            limiter.authorize(token, &provided, now_ns)
        }
        Err(_) => limiter.authorize(token, "", now_ns),
    }
}

/// Fixed atomic table allowing at most one active console per VM id.
pub struct ConsoleSlots<const N: usize> {
    lock: AtomicBool,
    used: [AtomicBool; N],
    ids: [AtomicU64; N],
}

/// RAII guard for one acquired console slot; releases on drop.
pub struct ConsoleSlot<'a, const N: usize> {
    table: &'a ConsoleSlots<N>,
    index: usize,
}

impl<const N: usize> ConsoleSlots<N> {
    /// Creates an empty slot table (usable in a `static`).
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            used: [const { AtomicBool::new(false) }; N],
            ids: [const { AtomicU64::new(0) }; N],
        }
    }

    fn lock(&self) {
        while self
            .lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn unlock(&self) {
        self.lock.store(false, Ordering::Release);
    }

    /// Acquires the slot for `id`, or returns `None` if `id` already has an
    /// active slot or the table is full.
    pub fn try_acquire(&self, id: u64) -> Option<ConsoleSlot<'_, N>> {
        self.lock();
        let mut free = None;
        for i in 0..N {
            if self.used[i].load(Ordering::Relaxed) {
                if self.ids[i].load(Ordering::Relaxed) == id {
                    self.unlock();
                    return None;
                }
            } else if free.is_none() {
                free = Some(i);
            }
        }
        let Some(index) = free else {
            self.unlock();
            return None;
        };
        self.ids[index].store(id, Ordering::Relaxed);
        self.used[index].store(true, Ordering::Relaxed);
        self.unlock();
        Some(ConsoleSlot {
            table: self,
            index,
        })
    }
}

impl<const N: usize> Default for ConsoleSlots<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Drop for ConsoleSlot<'_, N> {
    fn drop(&mut self) {
        self.table.lock();
        self.table.used[self.index].store(false, Ordering::Relaxed);
        self.table.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    fn request(lines: &[&str]) -> String {
        let mut out = String::new();
        for line in lines {
            out.push_str(line);
            out.push_str("\r\n");
        }
        out.push_str("\r\n");
        out
    }

    fn valid_request() -> String {
        request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Host: 10.0.0.1:8081",
            "Upgrade: websocket",
            "Connection: keep-alive, Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ])
    }

    #[test]
    fn sha1_known_vectors() {
        assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(
            hex(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // 56-byte input exercises the two-block padding path.
        assert_eq!(
            hex(&sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn base64_encoding() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn handshake_rfc_vector() {
        assert_eq!(
            websocket_accept(valid_request().as_bytes()),
            Ok(String::from("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        );
    }

    #[test]
    fn key_validation() {
        assert!(valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(valid_ws_key("AAAAAAAAAAAAAAAAAAAAAA=="));
        for key in [
            "",
            "dGhlIHNhbXBsZSBub25jZQ=",
            "dGhlIHNhbXBsZSBub25jZQ===",
            "dGhlIHNhbXBsZSBub25jZR==", // non-zero trailing bits
            "dGhlIHNhbXBsZSBub25j_==",
            "!!!!IHNhbXBsZSBub25jZQ==",
            "dGhlIHNhbXBsZSBub25jZQ",
        ] {
            assert!(!valid_ws_key(key), "{key}");
        }
    }

    #[test]
    fn handshake_header_case_and_connection_list() {
        let req = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "host: x",
            "UPGRADE: WebSocket",
            "cOnNeCtIoN:\tkeep-alive , upGRade",
            "sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==",
            "SEC-WEBSOCKET-VERSION: 13",
        ]);
        assert_eq!(
            websocket_accept(req.as_bytes()),
            Ok(String::from("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        );
    }

    #[test]
    fn handshake_rejections() {
        let missing_connection = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(missing_connection.as_bytes()),
            Err(HandshakeError::MissingUpgrade)
        );
        let missing_upgrade = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(missing_upgrade.as_bytes()),
            Err(HandshakeError::MissingUpgrade)
        );
        let wrong_connection = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: keep-alive, upgraded",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(wrong_connection.as_bytes()),
            Err(HandshakeError::MissingUpgrade)
        );
        let wrong_upgrade = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: h2c",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(wrong_upgrade.as_bytes()),
            Err(HandshakeError::MissingUpgrade)
        );
        let missing_version = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        ]);
        assert_eq!(
            websocket_accept(missing_version.as_bytes()),
            Err(HandshakeError::InvalidVersion)
        );
        let bad_version = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: thirteen",
        ]);
        assert_eq!(
            websocket_accept(bad_version.as_bytes()),
            Err(HandshakeError::InvalidVersion)
        );
        let old_version = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 8",
        ]);
        assert_eq!(
            websocket_accept(old_version.as_bytes()),
            Err(HandshakeError::UnsupportedVersion)
        );
        let missing_key = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(missing_key.as_bytes()),
            Err(HandshakeError::MissingKey)
        );
        let bad_key = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: short",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(bad_key.as_bytes()),
            Err(HandshakeError::InvalidKey)
        );
        let dup_key = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(dup_key.as_bytes()),
            Err(HandshakeError::BadRequest)
        );
        let dup_upgrade = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(dup_upgrade.as_bytes()),
            Err(HandshakeError::BadRequest)
        );
    }

    #[test]
    fn handshake_request_line_and_structure() {
        for line in [
            "POST /api/vms/7/console/ws HTTP/1.1",
            "GET /api/vms/7/console/ws HTTP/1.0",
            "GET /api/vms/7/console/ws",
            "GET  /api/vms/7/console/ws HTTP/1.1",
        ] {
            let req = request(&[
                line,
                "Connection: Upgrade",
                "Upgrade: websocket",
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                "Sec-WebSocket-Version: 13",
            ]);
            assert_eq!(
                websocket_accept(req.as_bytes()),
                Err(HandshakeError::BadRequestLine),
                "{line}"
            );
        }
        let other_path = request(&[
            "GET /api/vms/7/console HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(other_path.as_bytes()),
            Err(HandshakeError::BadRequest)
        );
        let with_query = request(&[
            "GET /api/vms/7/console/ws?x=1 HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(with_query.as_bytes()),
            Err(HandshakeError::BadRequest)
        );
        // Missing terminating blank line.
        assert_eq!(
            websocket_accept(
                b"GET /api/vms/7/console/ws HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
            ),
            Err(HandshakeError::BadRequest)
        );
        // Bare LF line ending.
        assert_eq!(
            websocket_accept(
                b"GET /api/vms/7/console/ws HTTP/1.1\nUpgrade: websocket\r\n\r\n"
            ),
            Err(HandshakeError::BadRequest)
        );
        // NUL byte.
        let mut nul = valid_request().into_bytes();
        nul[10] = 0;
        assert_eq!(
            websocket_accept(&nul),
            Err(HandshakeError::BadRequest)
        );
        // Trailing data after final blank line.
        let mut extra = valid_request().into_bytes();
        extra.extend_from_slice(b"junk");
        assert_eq!(websocket_accept(&extra), Err(HandshakeError::BadRequest));
        // Malformed header line.
        let malformed = request(&[
            "GET /api/vms/7/console/ws HTTP/1.1",
            "NoColonHeader",
            "Upgrade: websocket",
        ]);
        assert_eq!(
            websocket_accept(malformed.as_bytes()),
            Err(HandshakeError::BadRequest)
        );
    }

    #[test]
    fn ws_console_id_strict() {
        assert_eq!(
            ws_console_id("GET /api/vms/7/console/ws HTTP/1.1"),
            Some(7)
        );
        assert_eq!(
            ws_console_id("GET /api/vms/007/console/ws HTTP/1.1"),
            Some(7)
        );
        assert_eq!(ws_console_id("GET /api/vms/0/console/ws HTTP/1.1"), Some(0));
        assert_eq!(
            ws_console_id("GET /api/vms/18446744073709551615/console/ws HTTP/1.1"),
            Some(u64::MAX)
        );
        for bad in [
            "GET /api/vms/18446744073709551616/console/ws HTTP/1.1",
            "GET /api/vms//console/ws HTTP/1.1",
            "GET /api/vms/abc/console/ws HTTP/1.1",
            "GET /api/vms/+1/console/ws HTTP/1.1",
            "GET /api/vms/-1/console/ws HTTP/1.1",
            "GET /api/vms/1.0/console/ws HTTP/1.1",
            "GET /api/vms/%31/console/ws HTTP/1.1",
            "GET /api/vms/1/console/ws?x=1 HTTP/1.1",
            "GET /api/vms/1/console/ws/ HTTP/1.1",
            "GET /api/vms/1/console HTTP/1.1",
            "GET /api/vms/1/console/ws/extra HTTP/1.1",
            "POST /api/vms/1/console/ws HTTP/1.1",
            "GET /api/vms/1/console/ws HTTP/1.0",
            "GET /api/vms/1/console/ws",
            "GET  /api/vms/1/console/ws HTTP/1.1",
            "GET /api/vms/1/Console/ws HTTP/1.1",
        ] {
            assert_eq!(ws_console_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn ws_display_id_strict_and_handshake() {
        assert_eq!(
            ws_display_id("GET /api/vms/7/display/ws HTTP/1.1"),
            Some(7)
        );
        assert_eq!(
            ws_display_id("GET /api/vms/007/display/ws HTTP/1.1"),
            Some(7)
        );
        for bad in [
            "GET /api/vms/18446744073709551616/display/ws HTTP/1.1",
            "GET /api/vms//display/ws HTTP/1.1",
            "GET /api/vms/abc/display/ws HTTP/1.1",
            "GET /api/vms/+1/display/ws HTTP/1.1",
            "GET /api/vms/-1/display/ws HTTP/1.1",
            "GET /api/vms/%31/display/ws HTTP/1.1",
            "GET /api/vms/1/display/ws?x=1 HTTP/1.1",
            "GET /api/vms/1/display/ws/ HTTP/1.1",
            "GET /api/vms/1/display HTTP/1.1",
            "GET /api/vms/1/display/ws/extra HTTP/1.1",
            "POST /api/vms/1/display/ws HTTP/1.1",
            "GET /api/vms/1/display/ws HTTP/1.0",
            "GET /api/vms/1/Display/ws HTTP/1.1",
        ] {
            assert_eq!(ws_display_id(bad), None, "{bad}");
        }
        let display = request(&[
            "GET /api/vms/7/display/ws HTTP/1.1",
            "Host: 10.0.0.1:8081",
            "Upgrade: websocket",
            "Connection: keep-alive, Upgrade",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(
            websocket_accept(display.as_bytes()),
            Ok(String::from("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        );
        assert_eq!(
            websocket_accept(valid_request().as_bytes()),
            Ok(String::from("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="))
        );
        let other = request(&[
            "GET /api/vms/7/display/ws/x HTTP/1.1",
            "Connection: Upgrade",
            "Upgrade: websocket",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
        ]);
        assert_eq!(websocket_accept(other.as_bytes()), Err(HandshakeError::BadRequest));
    }

    #[test]
    fn frame_header_valid_short_and_incomplete() {
        // FIN + text, masked, len 5, mask aabbccdd.
        let bytes = [0x81, 0x85, 0xaa, 0xbb, 0xcc, 0xdd];
        for prefix in 0..bytes.len() {
            assert_eq!(
                parse_client_frame_header(&bytes[..prefix], MAX_WS_FRAME),
                Ok(None),
                "prefix {prefix}"
            );
        }
        let h = parse_client_frame_header(&bytes, MAX_WS_FRAME)
            .unwrap()
            .unwrap();
        assert_eq!(
            h,
            FrameHeader {
                fin: true,
                opcode: 1,
                payload_len: 5,
                mask: [0xaa, 0xbb, 0xcc, 0xdd],
                header_len: 6,
            }
        );
        assert_eq!(MAX_WS_FRAME_HEADER, 14);
    }

    #[test]
    fn frame_header_extended_lengths() {
        // 126 path: payload 126, mask.
        let mut bytes = alloc::vec![0x82, 0x80 | 126, 0x00, 126, 1, 2, 3, 4];
        for prefix in 0..bytes.len() {
            assert_eq!(
                parse_client_frame_header(&bytes[..prefix], MAX_WS_FRAME),
                Ok(None),
                "126 prefix {prefix}"
            );
        }
        let h = parse_client_frame_header(&bytes, MAX_WS_FRAME)
            .unwrap()
            .unwrap();
        assert_eq!(h.payload_len, 126);
        assert_eq!(h.header_len, 8);
        assert_eq!(h.mask, [1, 2, 3, 4]);
        assert_eq!(h.opcode, 2);

        // 126 non-minimal (125) rejected.
        bytes = alloc::vec![0x82, 0x80 | 126, 0x00, 125, 1, 2, 3, 4];
        assert_eq!(
            parse_client_frame_header(&bytes, MAX_WS_FRAME),
            Err(FrameError::MalformedLength)
        );

        // 127 path with 65536 and a large cap.
        let mut big = alloc::vec![0x82, 0x80 | 127];
        big.extend_from_slice(&(65536u64).to_be_bytes());
        big.extend_from_slice(&[9, 8, 7, 6]);
        for prefix in 0..big.len() {
            assert_eq!(
                parse_client_frame_header(&big[..prefix], 100_000),
                Ok(None),
                "127 prefix {prefix}"
            );
        }
        let h = parse_client_frame_header(&big, 100_000).unwrap().unwrap();
        assert_eq!(h.payload_len, 65536);
        assert_eq!(h.header_len, 14);
        assert_eq!(h.mask, [9, 8, 7, 6]);
        assert_eq!(
            parse_client_frame_header(&big, MAX_WS_FRAME),
            Err(FrameError::TooBig)
        );

        // 127 non-minimal: 65535 encoded in 64 bits rejected.
        let mut short = alloc::vec![0x82, 0x80 | 127];
        short.extend_from_slice(&(65535u64).to_be_bytes());
        short.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            parse_client_frame_header(&short, 100_000),
            Err(FrameError::MalformedLength)
        );

        // 127 high bit set rejected.
        let mut high = alloc::vec![0x82, 0x80 | 127];
        high.extend_from_slice(&(1u64 << 63).to_be_bytes());
        high.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            parse_client_frame_header(&high, 100_000),
            Err(FrameError::MalformedLength)
        );

        // Payload over MAX_WS_FRAME rejected for 126 encoding.
        let over = alloc::vec![0x82, 0x80 | 126, 0x04, 0x01, 0, 0, 0, 0]; // 1025
        assert_eq!(
            parse_client_frame_header(&over, MAX_WS_FRAME),
            Err(FrameError::TooBig)
        );
    }

    #[test]
    fn frame_header_protocol_rejections() {
        // Unmasked.
        assert_eq!(
            parse_client_frame_header(&[0x81, 0x05], MAX_WS_FRAME),
            Err(FrameError::Unmasked)
        );
        // RSV bits.
        for rsv in [0x40, 0x20, 0x10] {
            assert_eq!(
                parse_client_frame_header(&[0x80 | rsv | 1, 0x80], MAX_WS_FRAME),
                Err(FrameError::ReservedBits)
            );
        }
        // Reserved opcodes.
        for opcode in [3, 4, 5, 6, 7, 11, 12, 13, 14, 15] {
            assert_eq!(
                parse_client_frame_header(&[0x80 | opcode, 0x80], MAX_WS_FRAME),
                Err(FrameError::ReservedOpcode),
                "opcode {opcode}"
            );
        }
        // Control frames: non-FIN and length > 125.
        let ctrl_non_fin = [0x09, 0x80, 0, 0, 0, 0]; // ping fin=0
        assert_eq!(
            parse_client_frame_header(&ctrl_non_fin, MAX_WS_FRAME),
            Err(FrameError::BadControl)
        );
        let ctrl_big_126 = [0x89, 0x80 | 126, 0x00, 126, 0, 0, 0, 0];
        assert_eq!(
            parse_client_frame_header(&ctrl_big_126, MAX_WS_FRAME),
            Err(FrameError::BadControl)
        );
        let ctrl_127 = [0x89, 0x80 | 127, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_client_frame_header(&ctrl_127, MAX_WS_FRAME),
            Err(FrameError::BadControl)
        );
        // Valid control frames: close, ping, pong, len 125.
        for opcode in [8, 9, 10] {
            let mut buf = alloc::vec![0x80 | opcode, 0x80 | 125];
            buf.extend_from_slice(&[1, 2, 3, 4]);
            let h = parse_client_frame_header(&buf, MAX_WS_FRAME).unwrap().unwrap();
            assert_eq!(h.opcode, opcode);
            assert_eq!(h.payload_len, 125);
        }
        // Empty header is incomplete, one byte with bad rsv already errors.
        assert_eq!(parse_client_frame_header(&[], MAX_WS_FRAME), Ok(None));
        assert_eq!(parse_client_frame_header(&[0x81], MAX_WS_FRAME), Ok(None));
        assert_eq!(
            parse_client_frame_header(&[0xc1], MAX_WS_FRAME),
            Err(FrameError::ReservedBits)
        );
    }

    #[test]
    fn unmask_roundtrip_rfc_vector() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let original = b"Hello";
        let mut masked = [0x7f, 0x9f, 0x4d, 0x51, 0x58];
        unmask(&mut masked, &mask);
        assert_eq!(&masked, original);
        unmask(&mut masked, &mask);
        assert_eq!(&masked, &[0x7f, 0x9f, 0x4d, 0x51, 0x58]);
        let mut data = *original;
        unmask(&mut data, &mask);
        assert_eq!(data, [0x7f, 0x9f, 0x4d, 0x51, 0x58]);
    }

    #[test]
    fn server_frame_header_encoding() {
        let mut out = [0u8; 10];
        assert_eq!(encode_server_frame_header(true, 1, 0, &mut out), 2);
        assert_eq!(out[..2], [0x81, 0x00]);
        assert_eq!(encode_server_frame_header(false, 2, 125, &mut out), 2);
        assert_eq!(out[..2], [0x02, 125]);
        assert_eq!(encode_server_frame_header(true, 2, 126, &mut out), 4);
        assert_eq!(out[..4], [0x82, 126, 0x00, 126]);
        assert_eq!(encode_server_frame_header(true, 2, 65535, &mut out), 4);
        assert_eq!(out[..4], [0x82, 126, 0xff, 0xff]);
        assert_eq!(encode_server_frame_header(true, 2, 65536, &mut out), 10);
        assert_eq!(
            out[..10],
            [0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0]
        );
        assert_eq!(encode_server_frame_header(true, 8, 0, &mut out), 2);
        assert_eq!(out[..2], [0x88, 0x00]);
    }

    #[test]
    fn close_payload_encoding() {
        let mut out = [0u8; MAX_WS_CONTROL];
        let n = encode_close_payload(CLOSE_NORMAL, "", &mut out);
        assert_eq!(n, 2);
        assert_eq!(&out[..n], &1000u16.to_be_bytes());
        let n = encode_close_payload(CLOSE_POLICY, "bye", &mut out);
        assert_eq!(n, 5);
        assert_eq!(&out[..n], b"\x03\xf0bye");
        let n = encode_close_payload(CLOSE_TOO_BIG, "x", &mut out);
        assert_eq!(&out[..n], b"\x03\xf1x");
        // Truncation to remaining space.
        let mut small = [0u8; 4];
        let n = encode_close_payload(CLOSE_PROTOCOL, "hello", &mut small);
        assert_eq!(n, 4);
        assert_eq!(&small[..n], b"\x03\xeahe");
        // No split inside a multi-byte UTF-8 char.
        let mut small = [0u8; 5];
        let n = encode_close_payload(CLOSE_INTERNAL, "éé", &mut small);
        assert_eq!(n, 4);
        assert_eq!(&small[..n], b"\x03\xf3\xc3\xa9");
        // Too small for the code.
        let mut tiny = [0u8; 1];
        assert_eq!(encode_close_payload(CLOSE_NORMAL, "", &mut tiny), 0);
    }

    #[test]
    fn auth_first_frame_matches_rest_limiter() {
        let limiter = RateLimiter::new();
        let base = 1_000_000_000_000u64;
        assert_eq!(authorize_first_frame(&limiter, "secret", b"secret", base), Ok(()));
        assert_eq!(
            authorize_first_frame(&limiter, "secret", b"wrong", base),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            authorize_first_frame(&limiter, "secret", b"Bearer secret", base),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            authorize_first_frame(&limiter, "secret", b"", base),
            Err(AuthFailure::Unauthorized)
        );
        // Invalid UTF-8 is rejected.
        assert_eq!(
            authorize_first_frame(&limiter, "secret", b"\xff\xfe", base),
            Err(AuthFailure::Unauthorized)
        );
        // Success does not reset failures.
        assert_eq!(authorize_first_frame(&limiter, "secret", b"secret", base), Ok(()));
    }

    #[test]
    fn auth_invalid_utf8_counts_and_lockout_applies() {
        let limiter = RateLimiter::new();
        let base = 2_000_000_000_000u64;
        for i in 0..8 {
            assert_eq!(
                authorize_first_frame(&limiter, "tok", b"\xff", base + i),
                Err(AuthFailure::Unauthorized),
                "attempt {i}"
            );
        }
        assert_eq!(
            authorize_first_frame(&limiter, "tok", b"tok", base + 8),
            Err(AuthFailure::TooManyRequests)
        );
        assert_eq!(
            authorize_first_frame(&limiter, "tok", b"\xff", base + 9),
            Err(AuthFailure::TooManyRequests)
        );
        // Past the 10 s window everything resets.
        assert_eq!(
            authorize_first_frame(&limiter, "tok", b"tok", base + 10_000_000_001),
            Ok(())
        );
        // Eight mixed failures (wrong token + invalid UTF-8) also lock out.
        let mixed = RateLimiter::new();
        for i in 0..8 {
            let payload: &[u8] = if i % 2 == 0 { b"nope" } else { b"\x80" };
            assert_eq!(
                authorize_first_frame(&mixed, "tok", payload, base + i),
                Err(AuthFailure::Unauthorized)
            );
        }
        assert_eq!(
            authorize_first_frame(&mixed, "tok", b"tok", base + 8),
            Err(AuthFailure::TooManyRequests)
        );
    }

    #[test]
    fn console_slots_single_per_id_and_capacity() {
        static STATIC_SLOTS: ConsoleSlots<2> = ConsoleSlots::new();
        let g = STATIC_SLOTS.try_acquire(99);
        assert!(g.is_some());
        drop(g);

        let slots: ConsoleSlots<3> = ConsoleSlots::new();
        let a = slots.try_acquire(1).unwrap();
        // Same id refused while active.
        assert!(slots.try_acquire(1).is_none());
        // id 0 is a valid id.
        let zero = slots.try_acquire(0).unwrap();
        // Same id 0 refused.
        assert!(slots.try_acquire(0).is_none());
        let c = slots.try_acquire(u64::MAX).unwrap();
        // Table full.
        assert!(slots.try_acquire(2).is_none());
        drop(a);
        // Freed slot allows re-acquire of any id.
        let again = slots.try_acquire(1).unwrap();
        assert!(slots.try_acquire(1).is_none());
        drop(zero);
        let zero2 = slots.try_acquire(0).unwrap();
        assert!(slots.try_acquire(0).is_none());
        drop(c);
        drop(again);
        drop(zero2);
        // All slots released: can acquire N distinct ids again.
        let x = slots.try_acquire(10).unwrap();
        let y = slots.try_acquire(11).unwrap();
        let z = slots.try_acquire(12).unwrap();
        assert!(slots.try_acquire(13).is_none());
        drop(x);
        drop(y);
        drop(z);

        // Zero-sized table never grants.
        let empty: ConsoleSlots<0> = ConsoleSlots::new();
        assert!(empty.try_acquire(1).is_none());
    }

    #[test]
    fn close_codes_match_rfc() {
        assert_eq!(CLOSE_NORMAL, 1000);
        assert_eq!(CLOSE_PROTOCOL, 1002);
        assert_eq!(CLOSE_INVALID_PAYLOAD, 1007);
        assert_eq!(CLOSE_POLICY, 1008);
        assert_eq!(CLOSE_TOO_BIG, 1009);
        assert_eq!(CLOSE_INTERNAL, 1011);
        assert_eq!(MAX_WS_FRAME, 1024);
        assert_eq!(MAX_WS_MESSAGE, 1024);
        assert_eq!(MAX_WS_CONTROL, 125);
    }
}
