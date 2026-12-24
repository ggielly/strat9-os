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

//! Bounded key/value environment text assembly for the kernel handoff.
//!
//! `limit` always excludes the trailing NUL byte, which the caller writes with
//! [`write_nul`] after all lines are appended. A line is accepted only when it
//! fits completely, so a truncated write can never split a UTF-8 sequence or a
//! `key=value` line.

pub const CAPACITY: usize = 4096;

/// Append `line` plus `\n` when the complete line fits under `limit`.
pub fn push_line(buf: &mut [u8], len: &mut usize, limit: usize, line: &str) -> bool {
    if line.bytes().any(|byte| byte == b'\n' || byte == 0) {
        return false;
    }
    let limit = limit.min(buf.len().saturating_sub(1));
    if *len > limit {
        return false;
    }
    let bytes = line.as_bytes();
    let Some(end) = len
        .checked_add(bytes.len())
        .and_then(|value| value.checked_add(1))
    else {
        return false;
    };
    if end > limit {
        return false;
    }
    let text_end = *len + bytes.len();
    buf[*len..text_end].copy_from_slice(bytes);
    buf[text_end] = b'\n';
    *len = end;
    true
}

/// Append already-terminated text (for example loader-owned defaults) when it
/// fits completely under `limit`.
pub fn push_raw(buf: &mut [u8], len: &mut usize, limit: usize, bytes: &[u8]) -> bool {
    let limit = limit.min(buf.len().saturating_sub(1));
    if *len > limit {
        return false;
    }
    let Some(end) = len.checked_add(bytes.len()) else {
        return false;
    };
    if end > limit {
        return false;
    }
    buf[*len..end].copy_from_slice(bytes);
    *len = end;
    true
}

/// Write the terminating NUL after the accepted text.
pub fn write_nul(buf: &mut [u8], len: usize) {
    if len < buf.len() {
        buf[len] = 0;
    }
}
