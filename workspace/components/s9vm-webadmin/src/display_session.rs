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

//! Cooperative WebSocket graphical display session for `s9vm-webadmin`.
//!
//! v1 targets x86 16/32-bit BIOS guests: text mode via `DISPLAY_INFO` +
//! `DISPLAY_READ`, pixels (VBE) via `DISPLAY_OPEN` shared region +
//! `DISPLAY_SYNC`. Windows, UEFI and OVMF are out of scope for v1; Linux
//! virtio-input/absolute pointer support is phase 4.

use alloc::{format, string::String, vec::Vec};
use s9vm_webadmin::display_proto::{
    self, DisplayEvent, DisplayInfo, DisplayRect, MODE_PIXELS, MODE_TEXT, MAX_INPUT_EVENTS,
    MAX_RECTS, OP_DISPLAY_CLOSE, OP_DISPLAY_INFO, OP_DISPLAY_INPUT, OP_DISPLAY_READ,
    OP_DISPLAY_OPEN, OP_DISPLAY_SYNC, SHARED_HEADER_PARSE_LEN, SHARED_PAGE_LEN,
};
use s9vm_webadmin::rle;
use s9vm_webadmin::ws;
use strat9_syscall::call;
use strate_web_admin::{net, AuthFailure};

use crate::routes::{daemon_call_raw, AUTH};
use crate::ws_session::{
    copy_payload, handle_client_close, protocol_code, send_close, send_frame, FrameReader,
    PollFrame,
};
use crate::yield_once;

const AUTH_TIMEOUT_NS: u64 = 2_000_000_000;
const DISPLAY_TICK_NS: u64 = 50_000_000;
const MAX_TEXT_RECT_BYTES: usize = 4000;
const PIXEL_CHUNK: usize = 65536;
const MAX_PENDING_EVENTS: usize = MAX_INPUT_EVENTS * 4;

// One global display slot is reserved out of MAX_CONCURRENT_CLIENTS (4),
// leaving the three console slots untouched.
static DISPLAY_SLOTS: ws::ConsoleSlots<1> = ws::ConsoleSlots::new();

enum CallError {
    NotFound,
    Failed,
}

fn display_call(opcode: u8, body: &[u8]) -> Result<Vec<u8>, CallError> {
    let frame = display_proto::build_frame(opcode, body).ok_or(CallError::Failed)?;
    let reply = daemon_call_raw(&frame).ok_or(CallError::Failed)?;
    let (_op, status, body) = display_proto::parse_response(&reply).ok_or(CallError::Failed)?;
    if status != 0 {
        return Err(if status == 1 {
            CallError::NotFound
        } else {
            CallError::Failed
        });
    }
    Ok(body.to_vec())
}

struct MappedRegion {
    addr: usize,
    len: usize,
    handle: u64,
}

struct DisplayLease {
    id: u64,
    port: Option<usize>,
    path: String,
    mapped: Option<MappedRegion>,
    session: Option<u32>,
}

impl DisplayLease {
    fn new(id: u64) -> Self {
        Self {
            id,
            port: None,
            path: String::new(),
            mapped: None,
            session: None,
        }
    }

    fn close_shared(&mut self) {
        if let Some(session) = self.session.take() {
            let body = display_proto::close_payload(self.id, session);
            let _ = display_call(OP_DISPLAY_CLOSE, &body);
        }
        if let Some(mapped) = self.mapped.take() {
            let _ = unsafe { call::funmap(mapped.addr, mapped.len) };
            let _ = call::handle_close(mapped.handle as usize);
        }
        if let Some(port) = self.port.take() {
            if !self.path.is_empty() {
                let _ = call::ipc_unbind_port(self.path.as_bytes());
            }
            let _ = call::handle_close(port);
        }
    }

    fn open_shared(&mut self) -> Result<(), CallError> {
        let port = call::ipc_create_port(0).map_err(|_| CallError::Failed)?;
        let pid = call::getpid().map_err(|_| CallError::Failed)? as u32;
        let path = format!("/srv/s9vm/display/{}", pid);
        if call::ipc_bind_port(port, path.as_bytes()).is_err() {
            let _ = call::handle_close(port);
            return Err(CallError::Failed);
        }
        self.port = Some(port);
        self.path = path;
        let payload = display_proto::open_payload(self.id, self.path.as_bytes())
            .ok_or(CallError::Failed)?;
        let response = match display_call(OP_DISPLAY_OPEN, &payload) {
            Ok(response) => response,
            Err(error) => {
                self.close_shared();
                return Err(error);
            }
        };
        let open = match display_proto::decode_open(&response) {
            Some(open) => open,
            None => {
                self.close_shared();
                return Err(CallError::Failed);
            }
        };
        if open.region_handle == 0
            || !valid_pixel_geometry(open.width, open.height, open.stride, open.region_len)
            || open.mode != MODE_PIXELS
        {
            let _ = call::handle_close(open.region_handle as usize);
            self.close_shared();
            return Err(CallError::Failed);
        }
        self.session = Some(open.session);
        let mut addr = 0usize;
        match call::mem_region_map(open.region_handle as usize, 0, &mut addr) {
            Ok(mapped_len) if addr != 0 && mapped_len >= open.region_len as usize => {
                self.mapped = Some(MappedRegion {
                    addr,
                    len: mapped_len,
                    handle: open.region_handle,
                });
                Ok(())
            }
            _ => {
                let _ = call::handle_close(open.region_handle as usize);
                self.close_shared();
                Err(CallError::Failed)
            }
        }
    }
}

impl Drop for DisplayLease {
    fn drop(&mut self) {
        let release = [DisplayEvent::release_all()];
        if let Some(body) = display_proto::input_payload(self.id, &release) {
            let _ = display_call(OP_DISPLAY_INPUT, &body);
        }
        self.close_shared();
    }
}

fn valid_pixel_bounds(width: u32, height: u32, stride: u32) -> bool {
    if width == 0
        || height == 0
        || width > display_proto::MAX_DISPLAY_WIDTH
        || height > display_proto::MAX_DISPLAY_HEIGHT
    {
        return false;
    }
    match width.checked_mul(4) {
        Some(row_min) => stride >= row_min,
        None => false,
    }
}

fn valid_pixel_geometry(width: u32, height: u32, stride: u32, region_len: u32) -> bool {
    if !valid_pixel_bounds(width, height, stride) {
        return false;
    }
    let need = SHARED_PAGE_LEN as u64 + stride as u64 * height as u64;
    need <= region_len as u64
}

fn rect_fits(rect: DisplayRect, width: u32, height: u32) -> bool {
    let x1 = rect.x as u64 + rect.w as u64;
    let y1 = rect.y as u64 + rect.h as u64;
    rect.w > 0 && rect.h > 0 && x1 <= width as u64 && y1 <= height as u64
}

fn read_shared_header(addr: usize, len: usize) -> Option<display_proto::SharedHeader> {
    if len < SHARED_HEADER_PARSE_LEN {
        return None;
    }
    let mut buf = [0u8; SHARED_HEADER_PARSE_LEN];
    let src = addr as *const u8;
    for (i, byte) in buf.iter_mut().enumerate() {
        // SAFETY: `addr..addr+len` is the mapping returned by mem_region_map.
        *byte = unsafe { core::ptr::read_volatile(src.add(i)) };
    }
    display_proto::parse_shared_header(&buf)
}

fn read_shared_seq(addr: usize) -> u32 {
    let src = addr as *const u8;
    let mut raw = [0u8; 4];
    for (i, byte) in raw.iter_mut().enumerate() {
        // SAFETY: offset 16 lies inside the validated shared header page.
        *byte = unsafe { core::ptr::read_volatile(src.add(16 + i)) };
    }
    u32::from_le_bytes(raw)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct InfoKey {
    mode: u8,
    format: u8,
    width: u32,
    height: u32,
    stride: u32,
    absolute: bool,
}

struct SessionState {
    lease: DisplayLease,
    last_info: Option<InfoKey>,
    last_text_seq: Option<u32>,
    last_pixel_seq: Option<u32>,
}

impl SessionState {
    fn new(id: u64) -> Self {
        Self {
            lease: DisplayLease::new(id),
            last_info: None,
            last_text_seq: None,
            last_pixel_seq: None,
        }
    }
}

enum TickError {
    Closed,
    Gone,
    OpenFailed,
    Internal,
}

fn bool_str(value: bool) -> &'static str {
    if value {
        "true"
    } else {
        "false"
    }
}

fn mode_str(mode: u8) -> &'static str {
    match mode {
        MODE_TEXT => "text",
        MODE_PIXELS => "pixels",
        _ => "off",
    }
}

fn json_info(mode: u8, info: &DisplayInfo) -> String {
    format!(
        r#"{{"type":"info","mode":"{}","width":{},"height":{},"stride":{},"format":{},"seq":{},"cursorCol":{},"cursorRow":{},"cursorVisible":{},"absolute":{}}}"#,
        mode_str(mode),
        info.width,
        info.height,
        info.stride,
        info.format,
        info.seq,
        info.cursor_x,
        info.cursor_y,
        bool_str(info.flags & display_proto::FLAG_CURSOR_VISIBLE != 0),
        bool_str(info.flags & display_proto::FLAG_ABSOLUTE != 0)
    )
}

fn json_text(
    seq: u32,
    rect: DisplayRect,
    cursor_col: u32,
    cursor_row: u32,
    cursor_visible: bool,
) -> String {
    format!(
        r#"{{"type":"text","seq":{},"x":{},"y":{},"w":{},"h":{},"cursorCol":{},"cursorRow":{},"cursorVisible":{}}}"#,
        seq,
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        cursor_col,
        cursor_row,
        bool_str(cursor_visible)
    )
}

fn json_pixels(
    seq: u32,
    rect: DisplayRect,
    encoding: &str,
    chunk: usize,
    chunks: usize,
    stride: u32,
) -> String {
    format!(
        r#"{{"type":"pixels","seq":{},"x":{},"y":{},"w":{},"h":{},"encoding":"{}","chunk":{},"chunks":{},"stride":{}}}"#,
        seq,
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        encoding,
        chunk,
        chunks,
        stride
    )
}

struct TextUpdate {
    rect: DisplayRect,
    bytes: Vec<u8>,
}

async fn send_json(fd: usize, text: &str) -> Result<(), TickError> {
    if send_frame(fd, 1, text.as_bytes()).await {
        Ok(())
    } else {
        Err(TickError::Closed)
    }
}

async fn tick_text(
    fd: usize,
    state: &mut SessionState,
    info: &DisplayInfo,
) -> Result<(), TickError> {
    let key = InfoKey {
        mode: info.mode,
        format: info.format,
        width: info.width,
        height: info.height,
        stride: info.stride,
        absolute: info.flags & display_proto::FLAG_ABSOLUTE != 0,
    };
    let info_changed = state.last_info != Some(key);
    if info_changed {
        send_json(fd, &json_info(MODE_TEXT, info)).await?;
        state.last_info = Some(key);
        state.last_text_seq = None;
    }
    if info.width == 0 || info.height == 0 {
        return Ok(());
    }
    let need = info_changed
        || state.last_text_seq != Some(info.seq)
        || info.rect_count > 0;
    if !need {
        return Ok(());
    }
    let mut rects = [DisplayRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; MAX_RECTS];
    let count = if info.rect_count > 0 {
        info.rect_count as usize
    } else {
        rects[0] = DisplayRect {
            x: 0,
            y: 0,
            w: info.width,
            h: info.height,
        };
        1
    };
    for (i, rect) in rects.iter_mut().take(count.min(MAX_RECTS)).enumerate() {
        *rect = if info.rect_count > 0 {
            info.rects[i]
        } else {
            *rect
        };
    }
    let mut updates: Vec<TextUpdate> = Vec::new();
    for rect in rects.iter().take(count.min(MAX_RECTS)) {
        if !rect_fits(*rect, info.width, info.height) {
            return Err(TickError::Internal);
        }
        let total = match (rect.w as usize)
            .checked_mul(rect.h as usize)
            .and_then(|cells| cells.checked_mul(2))
        {
            Some(total) if total > 0 && total <= MAX_TEXT_RECT_BYTES => total,
            _ => return Err(TickError::Internal),
        };
        let mut buf = Vec::with_capacity(total);
        let mut offset = 0usize;
        while offset < total {
            let body = display_proto::read_payload(
                state.lease.id,
                info.seq,
                rect.x,
                rect.y,
                rect.w,
                rect.h,
                offset as u32,
            );
            let response = match display_call(OP_DISPLAY_READ, &body) {
                Ok(response) => response,
                Err(CallError::NotFound) => return Err(TickError::Gone),
                Err(CallError::Failed) => return Err(TickError::Internal),
            };
            let (seq, bytes) =
                display_proto::decode_read(&response).ok_or(TickError::Internal)?;
            if seq != info.seq {
                return Ok(());
            }
            let remaining = total - offset;
            if bytes.is_empty() || bytes.len() > remaining || bytes.len() > display_proto::MAX_READ_BYTES
            {
                return Err(TickError::Internal);
            }
            buf.extend_from_slice(bytes);
            offset += bytes.len();
        }
        updates.push(TextUpdate {
            rect: *rect,
            bytes: buf,
        });
    }
    // Verify the sequence did not change while reading; otherwise drop this
    // update and resynchronize on the next tick.
    let body = display_proto::info_payload(state.lease.id);
    let response = match display_call(OP_DISPLAY_INFO, &body) {
        Ok(response) => response,
        Err(CallError::NotFound) => return Err(TickError::Gone),
        Err(CallError::Failed) => return Err(TickError::Internal),
    };
    let latest = display_proto::decode_info(&response).ok_or(TickError::Internal)?;
    if latest.seq != info.seq || latest.mode != MODE_TEXT {
        return Ok(());
    }
    let cursor_visible = info.flags & display_proto::FLAG_CURSOR_VISIBLE != 0;
    for update in updates {
        let text = json_text(
            info.seq,
            update.rect,
            info.cursor_x,
            info.cursor_y,
            cursor_visible,
        );
        send_json(fd, &text).await?;
        if !send_frame(fd, 2, &update.bytes).await {
            return Err(TickError::Closed);
        }
    }
    state.last_text_seq = Some(info.seq);
    Ok(())
}

async fn tick_pixels(
    fd: usize,
    state: &mut SessionState,
    sync: &display_proto::SyncInfo,
) -> Result<(), TickError> {
    let (addr, len) = match &state.lease.mapped {
        Some(mapped) => (mapped.addr, mapped.len),
        None => return Err(TickError::Internal),
    };
    if !valid_pixel_bounds(sync.width, sync.height, sync.stride)
        && (sync.width != 0 || sync.height != 0)
    {
        return Err(TickError::Internal);
    }
    // Re-read the shared header on every SYNC: the absolute-pointer flag is
    // dynamic and may flip without a new sequence number.
    let header = read_shared_header(addr, len).ok_or(TickError::Internal)?;
    if header.seq != sync.seq
        || header.mode != sync.mode
        || header.format != sync.format
        || header.width != sync.width
        || header.height != sync.height
        || header.stride != sync.stride
    {
        return Ok(());
    }
    let flags = header.flags as u8;
    let key = InfoKey {
        mode: sync.mode,
        format: sync.format,
        width: sync.width,
        height: sync.height,
        stride: sync.stride,
        absolute: flags & display_proto::FLAG_ABSOLUTE != 0,
    };
    let info_changed = state.last_info != Some(key);
    if info_changed {
        let info = DisplayInfo {
            mode: MODE_PIXELS,
            format: sync.format,
            flags,
            seq: sync.seq,
            width: sync.width,
            height: sync.height,
            stride: sync.stride,
            cursor_x: sync.cursor_x,
            cursor_y: sync.cursor_y,
            rect_count: sync.rect_count,
            rects: sync.rects,
        };
        send_json(fd, &json_info(MODE_PIXELS, &info)).await?;
        state.last_info = Some(key);
        state.last_pixel_seq = None;
    }
    if state.last_pixel_seq == Some(sync.seq) && !info_changed {
        return Ok(());
    }
    if sync.width == 0 || sync.height == 0 {
        state.last_pixel_seq = Some(sync.seq);
        return Ok(());
    }
    let mut rects = [DisplayRect {
        x: 0,
        y: 0,
        w: 0,
        h: 0,
    }; MAX_RECTS];
    let count = if sync.rect_count > 0 {
        sync.rect_count as usize
    } else {
        rects[0] = DisplayRect {
            x: 0,
            y: 0,
            w: sync.width,
            h: sync.height,
        };
        1
    };
    for (i, rect) in rects.iter_mut().take(count.min(MAX_RECTS)).enumerate() {
        *rect = if sync.rect_count > 0 {
            sync.rects[i]
        } else {
            *rect
        };
    }
    let row_bytes = sync.stride as usize;
    for rect in rects.iter().take(count.min(MAX_RECTS)) {
        if !rect_fits(*rect, sync.width, sync.height) {
            return Err(TickError::Internal);
        }
        let total = match (rect.w as usize)
            .checked_mul(rect.h as usize)
            .and_then(|pixels| pixels.checked_mul(4))
        {
            Some(total) if total > 0 => total,
            _ => return Err(TickError::Internal),
        };
        let chunks = (total + PIXEL_CHUNK - 1) / PIXEL_CHUNK;
        let rect_row_bytes = rect.w as usize * 4;
        for chunk in 0..chunks {
            if read_shared_seq(addr) != sync.seq {
                return Ok(());
            }
            let start = chunk * PIXEL_CHUNK;
            let end = core::cmp::min(start + PIXEL_CHUNK, total);
            let mut raw = Vec::with_capacity(end - start);
            let mut pos = start;
            while pos < end {
                let row = pos / rect_row_bytes;
                let col_byte = pos % rect_row_bytes;
                let take = core::cmp::min(rect_row_bytes - col_byte, end - pos);
                let src = addr
                    + SHARED_PAGE_LEN
                    + (rect.y as usize + row) * row_bytes
                    + rect.x as usize * 4
                    + col_byte;
                for i in 0..take {
                    // SAFETY: rect validated against geometry and region size.
                    raw.push(unsafe { core::ptr::read_volatile((src + i) as *const u8) });
                }
                pos += take;
            }
            if read_shared_seq(addr) != sync.seq {
                return Ok(());
            }
            let mut encoded = Vec::new();
            rle::encode(&raw, &mut encoded);
            let (encoding, bytes): (&str, &[u8]) = if encoded.len() < raw.len() {
                ("rle", &encoded)
            } else {
                ("raw", &raw)
            };
            let text = json_pixels(sync.seq, *rect, encoding, chunk, chunks, sync.stride);
            send_json(fd, &text).await?;
            if !send_frame(fd, 2, bytes).await {
                return Err(TickError::Closed);
            }
        }
    }
    state.last_pixel_seq = Some(sync.seq);
    Ok(())
}

async fn tick_pixels_mode(fd: usize, state: &mut SessionState) -> Result<(), TickError> {
    let session = state.lease.session.ok_or(TickError::Internal)?;
    let body = display_proto::sync_payload(state.lease.id, session);
    let response = match display_call(OP_DISPLAY_SYNC, &body) {
        Ok(response) => response,
        Err(CallError::NotFound) => return Err(TickError::Gone),
        Err(CallError::Failed) => return Err(TickError::Internal),
    };
    let sync = display_proto::decode_sync(&response).ok_or(TickError::Internal)?;
    if sync.mode != MODE_PIXELS {
        state.lease.close_shared();
        state.last_info = None;
        state.last_text_seq = None;
        state.last_pixel_seq = None;
        return Ok(());
    }
    tick_pixels(fd, state, &sync).await
}

async fn tick(fd: usize, state: &mut SessionState) -> Result<(), TickError> {
    if state.lease.session.is_some() {
        return tick_pixels_mode(fd, state).await;
    }
    let body = display_proto::info_payload(state.lease.id);
    let response = match display_call(OP_DISPLAY_INFO, &body) {
        Ok(response) => response,
        Err(CallError::NotFound) => return Err(TickError::Gone),
        Err(CallError::Failed) => return Err(TickError::Internal),
    };
    let info = display_proto::decode_info(&response).ok_or(TickError::Internal)?;
    match info.mode {
        MODE_TEXT => tick_text(fd, state, &info).await,
        MODE_PIXELS => {
            match state.lease.open_shared() {
                Ok(()) => {}
                Err(CallError::NotFound) => return Err(TickError::Gone),
                Err(CallError::Failed) => return Err(TickError::OpenFailed),
            }
            tick_pixels_mode(fd, state).await
        }
        _ => {
            let key = InfoKey {
                mode: 0,
                format: info.format,
                width: info.width,
                height: info.height,
                stride: info.stride,
                absolute: info.flags & display_proto::FLAG_ABSOLUTE != 0,
            };
            if state.last_info != Some(key) {
                send_json(fd, &json_info(0, &info)).await?;
                state.last_info = Some(key);
                state.last_text_seq = None;
                state.last_pixel_seq = None;
            }
            Ok(())
        }
    }
}

async fn flush_input(id: u64, pending: &mut Vec<DisplayEvent>) -> Result<(), TickError> {
    while !pending.is_empty() {
        let n = pending.len().min(MAX_INPUT_EVENTS);
        let batch: Vec<DisplayEvent> = pending[..n].to_vec();
        let body = display_proto::input_payload(id, &batch).ok_or(TickError::Internal)?;
        let response = match display_call(OP_DISPLAY_INPUT, &body) {
            Ok(response) => response,
            Err(CallError::NotFound) => return Err(TickError::Gone),
            Err(CallError::Failed) => return Err(TickError::Internal),
        };
        let accepted = display_proto::decode_accepted(&response).ok_or(TickError::Internal)? as usize;
        if accepted == 0 || accepted > n {
            return Err(TickError::Internal);
        }
        pending.drain(..accepted);
        yield_once().await;
    }
    Ok(())
}

async fn close_error(fd: usize, error: TickError) -> bool {
    match error {
        TickError::Closed => false,
        TickError::Gone => {
            send_close(fd, ws::CLOSE_NORMAL, "").await;
            false
        }
        TickError::OpenFailed => {
            send_close(fd, ws::CLOSE_INTERNAL, "display open failed").await;
            false
        }
        TickError::Internal => {
            send_close(fd, ws::CLOSE_INTERNAL, "").await;
            false
        }
    }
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

    let _slot = match DISPLAY_SLOTS.try_acquire(id) {
        Some(slot) => slot,
        None => {
            let _ = send_close(fd, ws::CLOSE_POLICY, "display busy").await;
            return;
        }
    };
    yield_once().await;

    let mut state = SessionState::new(id);
    let mut pending: Vec<DisplayEvent> = Vec::new();
    let mut frag_opcode: Option<u8> = None;
    let mut frag_len = 0usize;
    let mut frag_buf = [0u8; ws::MAX_WS_MESSAGE];
    let mut next_tick = net::clock_gettime_ns();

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
                            if message_opcode != 1 {
                                let _ = send_close(fd, ws::CLOSE_INVALID_PAYLOAD, "").await;
                                return;
                            }
                            let text = match core::str::from_utf8(&frag_buf[..frag_len]) {
                                Ok(text) => text,
                                Err(_) => {
                                    let _ =
                                        send_close(fd, ws::CLOSE_INVALID_PAYLOAD, "").await;
                                    return;
                                }
                            };
                            let input = match display_proto::parse_client_input(text) {
                                Some(input) => input,
                                None => {
                                    let _ =
                                        send_close(fd, ws::CLOSE_INVALID_PAYLOAD, "").await;
                                    return;
                                }
                            };
                            frag_len = 0;
                            if pending.len() >= MAX_PENDING_EVENTS {
                                let _ = send_close(fd, ws::CLOSE_POLICY, "input backlog").await;
                                return;
                            }
                            let event = match input {
                                display_proto::ClientInput::Key { code, down } => {
                                    DisplayEvent::key(code, down)
                                }
                                display_proto::ClientInput::Pointer { dx, dy, buttons } => {
                                    DisplayEvent::pointer(dx, dy, buttons)
                                }
                                display_proto::ClientInput::PointerAbsolute {
                                    x,
                                    y,
                                    buttons,
                                } => DisplayEvent::pointer_absolute(x, y, buttons),
                                display_proto::ClientInput::Release => {
                                    DisplayEvent::release_all()
                                }
                            };
                            pending.push(event);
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

        if !pending.is_empty() {
            if let Err(error) = flush_input(id, &mut pending).await {
                close_error(fd, error).await;
                return;
            }
        }

        let now = net::clock_gettime_ns();
        if now >= next_tick {
            next_tick = now.saturating_add(DISPLAY_TICK_NS);
            if let Err(error) = tick(fd, &mut state).await {
                close_error(fd, error).await;
                return;
            }
        }
        yield_once().await;
    }
}
