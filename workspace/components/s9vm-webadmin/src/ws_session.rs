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

//! Cooperative WebSocket guest console session.

use s9vm_control::{
    Request as ControlRequest, Response as ControlResponse, MAX_CONSOLE_READ, MAX_CONSOLE_WRITE,
};
use s9vm_webadmin::{ws, ApiError};
use strat9_syscall::call;
use strate_web_admin::{net, AuthFailure};

use crate::routes::{daemon_request, AUTH};
use crate::{yield_once, EAGAIN};

const AUTH_TIMEOUT_NS: u64 = 2_000_000_000;
const CONSOLE_POLL_NS: u64 = 20_000_000;

// One fewer than the client capacity: open consoles must never starve REST.
static CONSOLE_SLOTS: ws::ConsoleSlots<{ crate::MAX_CONCURRENT_CLIENTS - 1 }> =
    ws::ConsoleSlots::new();

pub(crate) enum PollFrame {
    Ready,
    WouldBlock,
    Closed,
    Protocol(ws::FrameError),
}

enum ReadStep {
    Data(usize),
    WouldBlock,
    Closed,
}

pub(crate) enum WriteOutcome {
    Ok,
    Gone,
    Error,
}

pub(crate) struct FrameReader {
    hdr: [u8; ws::MAX_WS_FRAME_HEADER],
    hdr_len: usize,
    header: Option<ws::FrameHeader>,
    payload: [u8; ws::MAX_WS_FRAME],
    payload_len: usize,
}

impl FrameReader {
    pub(crate) fn new() -> Self {
        Self {
            hdr: [0u8; ws::MAX_WS_FRAME_HEADER],
            hdr_len: 0,
            header: None,
            payload: [0u8; ws::MAX_WS_FRAME],
            payload_len: 0,
        }
    }

    pub(crate) fn poll(&mut self, fd: usize, pre: &[u8], pre_pos: &mut usize) -> PollFrame {
        loop {
            if self.header.is_none() {
                match ws::parse_client_frame_header(&self.hdr[..self.hdr_len], ws::MAX_WS_FRAME)
                {
                    Ok(Some(header)) => {
                        self.header = Some(header);
                        self.payload_len = 0;
                    }
                    Err(error) => return PollFrame::Protocol(error),
                    Ok(None) => {
                        let target = if self.hdr_len < 2 {
                            2
                        } else {
                            let len7 = self.hdr[1] & 0x7f;
                            let ext = if len7 == 126 {
                                2
                            } else if len7 == 127 {
                                8
                            } else {
                                0
                            };
                            2 + ext + 4
                        };
                        if target > ws::MAX_WS_FRAME_HEADER || self.hdr_len >= target {
                            return PollFrame::Protocol(ws::FrameError::MalformedLength);
                        }
                        match read_some(fd, pre, pre_pos, &mut self.hdr[self.hdr_len..target]) {
                            ReadStep::Data(n) => {
                                self.hdr_len += n;
                                continue;
                            }
                            ReadStep::WouldBlock => return PollFrame::WouldBlock,
                            ReadStep::Closed => return PollFrame::Closed,
                        }
                    }
                }
            }
            let header = match self.header {
                Some(header) => header,
                None => continue,
            };
            if self.payload_len < header.payload_len {
                match read_some(
                    fd,
                    pre,
                    pre_pos,
                    &mut self.payload[self.payload_len..header.payload_len],
                ) {
                    ReadStep::Data(n) => {
                        self.payload_len += n;
                        continue;
                    }
                    ReadStep::WouldBlock => return PollFrame::WouldBlock,
                    ReadStep::Closed => return PollFrame::Closed,
                }
            }
            ws::unmask(&mut self.payload[..header.payload_len], &header.mask);
            return PollFrame::Ready;
        }
    }

    pub(crate) fn header(&self) -> ws::FrameHeader {
        match self.header {
            Some(header) => header,
            None => ws::FrameHeader {
                fin: false,
                opcode: 0,
                payload_len: 0,
                mask: [0; 4],
                header_len: 0,
            },
        }
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.payload[..self.header.map_or(0, |header| header.payload_len)]
    }

    pub(crate) fn clear(&mut self) {
        self.hdr_len = 0;
        self.header = None;
        self.payload_len = 0;
    }
}

fn read_some(fd: usize, pre: &[u8], pre_pos: &mut usize, dst: &mut [u8]) -> ReadStep {
    if dst.is_empty() {
        return ReadStep::WouldBlock;
    }
    if *pre_pos < pre.len() {
        let n = (pre.len() - *pre_pos).min(dst.len());
        dst[..n].copy_from_slice(&pre[*pre_pos..*pre_pos + n]);
        *pre_pos += n;
        return ReadStep::Data(n);
    }
    match call::read(fd, dst) {
        Ok(0) => ReadStep::Closed,
        Ok(n) if n <= dst.len() => ReadStep::Data(n),
        Ok(_) => ReadStep::Closed,
        Err(error) if error.to_errno() == EAGAIN => ReadStep::WouldBlock,
        Err(_) => ReadStep::Closed,
    }
}

pub(crate) fn protocol_code(error: ws::FrameError) -> u16 {
    match error {
        ws::FrameError::TooBig => ws::CLOSE_TOO_BIG,
        _ => ws::CLOSE_PROTOCOL,
    }
}

fn valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014) || (3000..=4999).contains(&code)
}

pub(crate) async fn send_frame(fd: usize, opcode: u8, payload: &[u8]) -> bool {
    let mut hdr = [0u8; 10];
    let hdr_len = ws::encode_server_frame_header(true, opcode, payload.len(), &mut hdr);
    if !crate::write_all(fd, &hdr[..hdr_len]).await {
        return false;
    }
    if payload.is_empty() {
        true
    } else {
        crate::write_all(fd, payload).await
    }
}

pub(crate) async fn send_close(fd: usize, code: u16, reason: &str) -> bool {
    let mut payload = [0u8; ws::MAX_WS_CONTROL];
    let len = ws::encode_close_payload(code, reason, &mut payload);
    if len == 0 {
        return false;
    }
    send_frame(fd, 8, &payload[..len]).await
}

pub(crate) async fn handle_client_close(fd: usize, payload: &[u8]) {
    if payload.is_empty() {
        let _ = send_close(fd, ws::CLOSE_NORMAL, "").await;
    } else if payload.len() == 1 {
        let _ = send_close(fd, ws::CLOSE_PROTOCOL, "").await;
    } else {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = &payload[2..];
        if !valid_close_code(code) {
            let _ = send_close(fd, ws::CLOSE_PROTOCOL, "").await;
        } else if core::str::from_utf8(reason).is_err() {
            let _ = send_close(fd, ws::CLOSE_INVALID_PAYLOAD, "").await;
        } else {
            let _ = send_close(fd, code, "").await;
        }
    }
}

async fn console_write(id: u64, message: &[u8]) -> WriteOutcome {
    let mut offset = 0usize;
    while offset < message.len() {
        let end = core::cmp::min(offset.saturating_add(MAX_CONSOLE_WRITE), message.len());
        let mut remaining = &message[offset..end];
        let max_attempts = remaining.len().saturating_add(16);
        let mut attempts = 0usize;
        let mut zero_streak = 0usize;
        while !remaining.is_empty() {
            if attempts >= max_attempts {
                return WriteOutcome::Error;
            }
            attempts += 1;
            match daemon_request(ControlRequest::ConsoleWrite {
                id,
                bytes: remaining,
            }) {
                Ok(ControlResponse::ConsoleWritten { accepted }) => {
                    let accepted = accepted as usize;
                    if accepted > remaining.len() {
                        return WriteOutcome::Error;
                    }
                    if accepted == 0 {
                        zero_streak += 1;
                        if zero_streak >= 16 {
                            return WriteOutcome::Error;
                        }
                        yield_once().await;
                    } else {
                        zero_streak = 0;
                        remaining = &remaining[accepted..];
                    }
                }
                Ok(_) => return WriteOutcome::Error,
                Err(ApiError::NotFound) => return WriteOutcome::Gone,
                Err(_) => return WriteOutcome::Error,
            }
        }
        offset = end;
    }
    WriteOutcome::Ok
}

async fn console_poll(fd: usize, id: u64) -> Option<()> {
    match daemon_request(ControlRequest::ConsoleRead { id }) {
        Ok(ControlResponse::ConsoleData { len, bytes }) => {
            let len = len as usize;
            if len > MAX_CONSOLE_READ || len > bytes.len() {
                let _ = send_close(fd, ws::CLOSE_INTERNAL, "").await;
                return None;
            }
            if len > 0 && !send_frame(fd, 2, &bytes[..len]).await {
                return None;
            }
            Some(())
        }
        Ok(_) => {
            let _ = send_close(fd, ws::CLOSE_INTERNAL, "").await;
            None
        }
        Err(ApiError::NotFound) => {
            let _ = send_close(fd, ws::CLOSE_NORMAL, "").await;
            None
        }
        Err(_) => {
            let _ = send_close(fd, ws::CLOSE_INTERNAL, "").await;
            None
        }
    }
}

pub(crate) fn copy_payload(src: &[u8], dst: &mut [u8; ws::MAX_WS_CONTROL]) -> usize {
    let len = src.len().min(ws::MAX_WS_CONTROL);
    dst[..len].copy_from_slice(&src[..len]);
    len
}

pub(crate) async fn run(fd: usize, id: u64, token: &str, pre: &[u8]) {
    let mut pre_pos = 0usize;
    let mut reader = FrameReader::new();
    let auth_deadline = net::clock_gettime_ns().saturating_add(AUTH_TIMEOUT_NS);

    loop {
        if net::clock_gettime_ns() >= auth_deadline {
            let _ = send_close(fd, ws::CLOSE_POLICY, "auth timeout").await;
            return;
        }
        match reader.poll(fd, pre, &mut pre_pos) {
            PollFrame::WouldBlock => {
                yield_once().await;
                continue;
            }
            PollFrame::Closed => return,
            PollFrame::Protocol(error) => {
                let _ = send_close(fd, protocol_code(error), "").await;
                return;
            }
            PollFrame::Ready => {
                let header = reader.header();
                match header.opcode {
                    8 => {
                        let mut payload = [0u8; ws::MAX_WS_CONTROL];
                        let len = copy_payload(reader.payload(), &mut payload);
                        reader.clear();
                        handle_client_close(fd, &payload[..len]).await;
                        return;
                    }
                    9 => {
                        let mut payload = [0u8; ws::MAX_WS_CONTROL];
                        let len = copy_payload(reader.payload(), &mut payload);
                        reader.clear();
                        if !send_frame(fd, 10, &payload[..len]).await {
                            return;
                        }
                    }
                    10 => {
                        reader.clear();
                    }
                    1 | 2 => {
                        if !header.fin {
                            let _ = send_close(fd, ws::CLOSE_PROTOCOL, "").await;
                            return;
                        }
                        let result = ws::authorize_first_frame(
                            &AUTH,
                            token,
                            reader.payload(),
                            net::clock_gettime_ns(),
                        );
                        reader.clear();
                        match result {
                            Ok(()) => break,
                            Err(AuthFailure::TooManyRequests) | Err(AuthFailure::Unauthorized) => {
                                let _ = send_close(fd, ws::CLOSE_POLICY, "unauthorized").await;
                                return;
                            }
                        }
                    }
                    _ => {
                        let _ = send_close(fd, ws::CLOSE_PROTOCOL, "").await;
                        return;
                    }
                }
                yield_once().await;
            }
        }
    }

    let _slot = match CONSOLE_SLOTS.try_acquire(id) {
        Some(slot) => slot,
        None => {
            let _ = send_close(fd, ws::CLOSE_POLICY, "console busy").await;
            return;
        }
    };
    yield_once().await;

    let mut frag_opcode: Option<u8> = None;
    let mut frag_len = 0usize;
    let mut frag_buf = [0u8; ws::MAX_WS_MESSAGE];
    let mut next_poll = net::clock_gettime_ns().saturating_add(CONSOLE_POLL_NS);

    loop {
        match reader.poll(fd, pre, &mut pre_pos) {
            PollFrame::WouldBlock => {}
            PollFrame::Closed => return,
            PollFrame::Protocol(error) => {
                let _ = send_close(fd, protocol_code(error), "").await;
                return;
            }
            PollFrame::Ready => {
                let header = reader.header();
                match header.opcode {
                    8 => {
                        let mut payload = [0u8; ws::MAX_WS_CONTROL];
                        let len = copy_payload(reader.payload(), &mut payload);
                        reader.clear();
                        handle_client_close(fd, &payload[..len]).await;
                        return;
                    }
                    9 => {
                        let mut payload = [0u8; ws::MAX_WS_CONTROL];
                        let len = copy_payload(reader.payload(), &mut payload);
                        reader.clear();
                        if !send_frame(fd, 10, &payload[..len]).await {
                            return;
                        }
                    }
                    10 => {
                        reader.clear();
                    }
                    0 | 1 | 2 => {
                        let mut error_code: Option<u16> = None;
                        let mut message_opcode = 0u8;
                        let mut message_ready = false;
                        match header.opcode {
                            0 => {
                                if frag_opcode.is_none() {
                                    error_code = Some(ws::CLOSE_PROTOCOL);
                                } else {
                                    let end = frag_len.saturating_add(header.payload_len);
                                    if end > ws::MAX_WS_MESSAGE {
                                        error_code = Some(ws::CLOSE_TOO_BIG);
                                    } else {
                                        frag_buf[frag_len..end]
                                            .copy_from_slice(reader.payload());
                                        frag_len = end;
                                        if header.fin {
                                            message_opcode = frag_opcode.unwrap_or(0);
                                            message_ready = true;
                                        }
                                    }
                                }
                            }
                            _ => {
                                if frag_opcode.is_some() {
                                    error_code = Some(ws::CLOSE_PROTOCOL);
                                } else if header.payload_len > ws::MAX_WS_MESSAGE {
                                    error_code = Some(ws::CLOSE_TOO_BIG);
                                } else {
                                    frag_buf[..header.payload_len]
                                        .copy_from_slice(reader.payload());
                                    frag_len = header.payload_len;
                                    if header.fin {
                                        message_opcode = header.opcode;
                                        message_ready = true;
                                    } else {
                                        frag_opcode = Some(header.opcode);
                                    }
                                }
                            }
                        }
                        reader.clear();
                        if let Some(code) = error_code {
                            let _ = send_close(fd, code, "").await;
                            return;
                        }
                        if message_ready {
                            frag_opcode = None;
                            if message_opcode == 1
                                && core::str::from_utf8(&frag_buf[..frag_len]).is_err()
                            {
                                let _ = send_close(fd, ws::CLOSE_INVALID_PAYLOAD, "").await;
                                return;
                            }
                            let outcome = console_write(id, &frag_buf[..frag_len]).await;
                            frag_len = 0;
                            match outcome {
                                WriteOutcome::Ok => {}
                                WriteOutcome::Gone => {
                                    let _ = send_close(fd, ws::CLOSE_NORMAL, "").await;
                                    return;
                                }
                                WriteOutcome::Error => {
                                    let _ = send_close(fd, ws::CLOSE_INTERNAL, "").await;
                                    return;
                                }
                            }
                        }
                    }
                    _ => {
                        reader.clear();
                        let _ = send_close(fd, ws::CLOSE_PROTOCOL, "").await;
                        return;
                    }
                }
            }
        }

        let now = net::clock_gettime_ns();
        if now >= next_poll {
            next_poll = now.saturating_add(CONSOLE_POLL_NS);
            if console_poll(fd, id).await.is_none() {
                return;
            }
        }
        yield_once().await;
    }
}
