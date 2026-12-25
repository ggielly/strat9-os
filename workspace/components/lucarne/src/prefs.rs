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
//! Bounded binary persistence for table column widths.
//!
//! Widths live in `/ram/.lucarne/columns.conf` as one `key=w1,w2,...` line
//! per table. The file is capped at 16 KiB, at 64 keys and at 32 widths per
//! key. Read/write errors are silently ignored; an unreadable existing file
//! is never overwritten so unknown contents cannot be truncated.

use alloc::{string::String, vec::Vec};
use lucarne_core::columns;

const DIR: &str = "/ram/.lucarne";
const PATH: &str = "/ram/.lucarne/columns.conf";
const MAX_FILE: usize = 16 * 1024;
const MAX_KEYS: usize = 64;
const MAX_WIDTHS: usize = 32;
const MAX_KEY_LEN: usize = 32;

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Load the persisted widths for `key`, bounded and malformed-safe.
pub fn load_columns(key: &'static str) -> Option<Vec<u32>> {
    if !valid_key(key) {
        return None;
    }
    let bytes = crate::vfs::read_file(PATH, MAX_FILE).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    for (index, line) in text.lines().enumerate() {
        if index >= MAX_KEYS {
            break;
        }
        let Some((name, value)) = line.split_once('=') else {
            continue;
        };
        if name.trim() != key {
            continue;
        }
        let mut buf = [0u32; MAX_WIDTHS];
        let n = columns::parse_widths(value.trim(), &mut buf);
        if n == 0 {
            return None;
        }
        return Some(buf[..n].to_vec());
    }
    None
}

/// Persist `widths` for `key`, replacing only its line and preserving all
/// other lines. Bounded; failures are ignored.
pub fn save_columns(key: &'static str, widths: &[u32]) {
    if !valid_key(key) || widths.is_empty() || widths.len() > MAX_WIDTHS {
        return;
    }
    let mut out = String::new();
    let mut replaced = false;
    if crate::vfs::exists(PATH) {
        let Ok(bytes) = crate::vfs::read_file(PATH, MAX_FILE) else {
            return;
        };
        let text = String::from_utf8_lossy(&bytes);
        for (index, line) in text.lines().enumerate() {
            if index >= MAX_KEYS {
                break;
            }
            if let Some((name, _)) = line.split_once('=') {
                if name.trim() == key {
                    if !replaced {
                        out.push_str(key);
                        out.push('=');
                        columns::format_widths(widths, &mut out);
                        out.push('\n');
                        replaced = true;
                    }
                    continue;
                }
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(key);
        out.push('=');
        columns::format_widths(widths, &mut out);
        out.push('\n');
    }
    if out.len() > MAX_FILE {
        return;
    }
    let _ = crate::vfs::mkdir(DIR, 0o755);
    let _ = crate::vfs::write_file(PATH, out.as_bytes());
}
