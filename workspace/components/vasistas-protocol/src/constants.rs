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

//! Numeric constants from `docs/GUI_AUDIT_2026-11.md` Annexe A.3.1.
//!
//! Everything here is copied verbatim from the specification; no value is
//! inferred.

/// `XRGB8888`: logical value `0x00RRGGBB`, little-endian bytes `B,G,R,X`.
pub const FORMAT_XRGB8888: u32 = 0;

/// `REQUEST_WINDOW_ACTION` action: minimize.
pub const WINDOW_ACTION_MINIMIZE: u32 = 1;
/// `REQUEST_WINDOW_ACTION` action: restore.
pub const WINDOW_ACTION_RESTORE: u32 = 2;
/// `REQUEST_WINDOW_ACTION` action: maximize.
pub const WINDOW_ACTION_MAXIMIZE: u32 = 3;
/// `REQUEST_WINDOW_ACTION` action: raise.
pub const WINDOW_ACTION_RAISE: u32 = 4;
/// `REQUEST_WINDOW_ACTION` action: lower.
pub const WINDOW_ACTION_LOWER: u32 = 5;

/// `SET_CURSOR_SHAPE` shape: default arrow.
pub const CURSOR_SHAPE_DEFAULT: u32 = 0;
/// `SET_CURSOR_SHAPE` shape: text caret.
pub const CURSOR_SHAPE_TEXT: u32 = 1;
/// `SET_CURSOR_SHAPE` shape: pointer hand.
pub const CURSOR_SHAPE_POINTER: u32 = 2;
/// `SET_CURSOR_SHAPE` shape: horizontal resize (left-right double arrow).
pub const CURSOR_SHAPE_RESIZE_H: u32 = 3;
/// `SET_CURSOR_SHAPE` shape: vertical resize (up-down double arrow).
pub const CURSOR_SHAPE_RESIZE_V: u32 = 4;
/// `SET_CURSOR_SHAPE` shape: diagonal resize (NW-SE double arrow).
pub const CURSOR_SHAPE_RESIZE_NWSE: u32 = 5;
/// `SET_CURSOR_SHAPE` shape: diagonal resize (NE-SW double arrow).
pub const CURSOR_SHAPE_RESIZE_NESW: u32 = 6;
/// `SET_CURSOR_SHAPE` shape: wait/busy hourglass.
pub const CURSOR_SHAPE_WAIT: u32 = 7;
/// `SET_CURSOR_SHAPE` shape: move (four-way arrow).
pub const CURSOR_SHAPE_MOVE: u32 = 8;
/// `SET_CURSOR_SHAPE` shape: crosshair (precision).
pub const CURSOR_SHAPE_CROSSHAIR: u32 = 9;
/// `SET_CURSOR_SHAPE` shape: not-allowed (circle with slash).
pub const CURSOR_SHAPE_NOT_ALLOWED: u32 = 10;
/// `SET_CURSOR_SHAPE` shape: help (arrow with question mark).
pub const CURSOR_SHAPE_HELP: u32 = 11;
/// `SET_CURSOR_SHAPE` shape: grab (open hand).
pub const CURSOR_SHAPE_GRAB: u32 = 12;
/// `SET_CURSOR_SHAPE` shape: grabbing (closed hand).
pub const CURSOR_SHAPE_GRABBING: u32 = 13;
/// Highest valid `SET_CURSOR_SHAPE` shape.
pub const CURSOR_SHAPE_MAX: u32 = CURSOR_SHAPE_GRABBING;

/// `IMPORT_RESULT` status: the buffer was imported.
pub const IMPORT_OK: u32 = 0;
/// `IMPORT_RESULT` status: the buffer import failed.
pub const IMPORT_FAILED: u32 = 1;

/// `CLOSE_REQUEST` reason: the client requested the close.
pub const CLOSE_REASON_REQUESTED: u32 = 1;
/// `CLOSE_REQUEST` reason: the surface was destroyed.
pub const CLOSE_REASON_DESTROYED: u32 = 2;
/// `CLOSE_REQUEST` reason: the server is shutting down.
pub const CLOSE_REASON_SHUTDOWN: u32 = 3;

/// `INPUT_RESET` reason: input state must be resynchronised.
pub const INPUT_RESET_RESYNC: u32 = 1;
/// `INPUT_RESET` reason: the input service changed.
pub const INPUT_RESET_SERVICE_CHANGED: u32 = 2;

/// `ERROR` code: unknown flag or non-zero reserved field.
pub const ERROR_BAD_FLAGS: u32 = 1;
/// `ERROR` code: declared length is inconsistent.
pub const ERROR_BAD_LENGTH: u32 = 2;
/// `ERROR` code: unknown or foreign object.
pub const ERROR_BAD_OBJECT: u32 = 3;
/// `ERROR` code: the object is not in a valid state.
pub const ERROR_BAD_STATE: u32 = 4;
/// `ERROR` code: no commit credit available.
pub const ERROR_NO_CREDIT: u32 = 5;
/// `ERROR` code: pixel quota exceeded.
pub const ERROR_QUOTA: u32 = 6;
/// `ERROR` code: unsupported operation or version.
pub const ERROR_UNSUPPORTED: u32 = 7;
/// `ERROR` code: unsupported pixel format.
pub const ERROR_BAD_FORMAT: u32 = 8;
/// `ERROR` code: internal server failure.
pub const ERROR_INTERNAL: u32 = 9;

/// Input record event type: pointer entered the surface.
pub const INPUT_EVENT_POINTER_ENTER: u16 = 1;
/// Input record event type: pointer left the surface.
pub const INPUT_EVENT_POINTER_LEAVE: u16 = 2;
/// Input record event type: pointer moved.
pub const INPUT_EVENT_POINTER_MOTION: u16 = 3;
/// Input record event type: pointer button changed.
pub const INPUT_EVENT_POINTER_BUTTON: u16 = 4;
/// Input record event type: pointer axis (wheel) moved.
pub const INPUT_EVENT_POINTER_AXIS: u16 = 5;
/// Input record event type: physical key changed.
pub const INPUT_EVENT_KEY: u16 = 6;
/// Input record event type: composed text.
pub const INPUT_EVENT_TEXT: u16 = 7;
/// Input record event type: focus gained.
pub const INPUT_EVENT_FOCUS_GAINED: u16 = 8;
/// Input record event type: focus lost.
pub const INPUT_EVENT_FOCUS_LOST: u16 = 9;

/// `INPUT_BATCH` record flag bit 0: motion coordinates are absolute.
pub const INPUT_FLAG_ABSOLUTE: u32 = 1 << 0;

/// Maximum client name length in bytes (`HELLO`).
pub const MAX_NAME: usize = 64;
/// Maximum client path length in bytes (`HELLO`).
pub const MAX_PATH: usize = 64;

/// Namespace prefix of the per-client display event ports (`HELLO.path`).
pub const EVENT_PATH_PREFIX: &[u8] = b"/srv/vasistas/c/";

/// True when `path` is a well-formed per-client event port path.
///
/// A `HELLO` path selects which IPC port the server connects to and grants
/// pixel regions to, so only the dedicated client namespace (a decimal PID
/// under [`EVENT_PATH_PREFIX`]) is accepted; arbitrary service paths are
/// rejected instead of being injected with server replies.
pub fn is_valid_event_path(path: &[u8]) -> bool {
    if path.len() <= EVENT_PATH_PREFIX.len() || path.len() > MAX_PATH {
        return false;
    }
    if !path.starts_with(EVENT_PATH_PREFIX) {
        return false;
    }
    let suffix = &path[EVENT_PATH_PREFIX.len()..];
    if suffix.len() > 10 {
        return false;
    }
    suffix.iter().all(u8::is_ascii_digit)
}
/// Maximum surface title length in bytes.
pub const MAX_TITLE: usize = 128;
/// Maximum `ERROR` detail length in bytes.
pub const MAX_ERROR_DETAIL: usize = 128;
/// Maximum number of `INPUT_BATCH` records.
pub const MAX_INPUT_RECORDS: usize = 16;
/// Encoded size of one `INPUT_BATCH` record.
pub const INPUT_RECORD_LEN: usize = 48;
/// Fixed `INPUT_BATCH` body size, records excluded.
pub const INPUT_BATCH_FIXED_LEN: usize = 8;
/// Maximum protocol message size, header included.
pub const MAX_MESSAGE_BYTES: u32 = 1008;

/// `FRAME_DONE.flags` bit 0: presentation was submitted (only when
/// `PRESENT_FEEDBACK` was negotiated). Other bits are reserved.
pub const FRAME_DONE_PRESENT_SUBMITTED: u32 = 1;
/// Maximum surface dimension accepted by `CREATE_SURFACE`.
pub const MAX_SURFACE_DIM: u32 = 4096;

/// Size of the `INPUT_BATCH` record text area.
pub const INPUT_TEXT_LEN: usize = 16;

/// Client-reported `HELLO` name used by the Lucarne desktop shell.
///
/// This is self-declared, not an authenticated identity; the server only uses
/// it to gate the output-mode request to the desktop shell session.
pub const LUCARNE_CLIENT_NAME: &[u8] = b"lucarne";
