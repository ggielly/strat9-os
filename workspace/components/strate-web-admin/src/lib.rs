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

//! Host-testable helpers for the web admin server.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod executor;
pub mod io;
pub mod net;

use alloc::string::String;
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

/// Failed logins allowed per window before every attempt is refused.
const AUTH_WINDOW_NS: u64 = 10_000_000_000;
const AUTH_MAX_FAILURES: u32 = 8;

/// Why an authentication attempt was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthFailure {
    Unauthorized,
    TooManyRequests,
}

/// Fixed-window authentication throttle shared by the admin servers.
pub struct RateLimiter {
    window_start: AtomicU64,
    failures: AtomicU32,
}

impl RateLimiter {
    /// Creates a throttle with no recorded failures.
    pub const fn new() -> Self {
        Self {
            window_start: AtomicU64::new(0),
            failures: AtomicU32::new(0),
        }
    }

    /// Checks `Authorization: Bearer <token>` against `token` and enforces the
    /// 8-failures-per-10-seconds lockout. Every attempt after 8 failures in the
    /// window is refused until the window expires, including valid tokens.
    pub fn authorize(&self, token: &str, provided: &str, now_ns: u64) -> Result<(), AuthFailure> {
        let window_start = self.window_start.load(Ordering::Relaxed);
        if now_ns.saturating_sub(window_start) > AUTH_WINDOW_NS {
            self.window_start.store(now_ns, Ordering::Relaxed);
            self.failures.store(0, Ordering::Relaxed);
        }
        if self.failures.load(Ordering::Relaxed) >= AUTH_MAX_FAILURES {
            return Err(AuthFailure::TooManyRequests);
        }
        let candidate = provided.strip_prefix("Bearer ").unwrap_or("");
        if !token.is_empty() && ct_eq(candidate.as_bytes(), token.as_bytes()) {
            return Ok(());
        }
        self.failures.fetch_add(1, Ordering::Relaxed);
        Err(AuthFailure::Unauthorized)
    }
}

/// Constant-time byte comparison (length is not secret).
pub fn ct_eq(provided: &[u8], expected: &[u8]) -> bool {
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..provided.len() {
        diff |= provided[i] ^ expected[i];
    }
    diff == 0
}

/// JSON string escaping matching the original admin output.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + s.len() / 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Percent-decoded value of `key` in a URL query string. `None` when the key
/// is absent or its value is not valid percent-encoded UTF-8.
pub fn query_param(query: &str, key: &str) -> Option<String> {
    let raw = query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| *k == key)?
        .1
        .as_bytes();
    let mut out = alloc::vec::Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            let hex = core::str::from_utf8(raw.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_matches_equality() {
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secreT"));
        assert!(!ct_eq(b"secret", b"secre"));
        assert!(!ct_eq(b"", b"x"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn json_escape_neutralises_quotes_and_controls() {
        assert_eq!(json_escape("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(json_escape("a\nb\rc\td"), "a\\nb\\rc\\td");
        assert_eq!(json_escape("\u{0001}\u{007f}"), "\\u0001\\u007f");
        assert_eq!(json_escape("héllo"), "héllo");
    }

    #[test]
    fn query_param_decodes_paths() {
        let q = "path=%2Ftmp%2Fa%20%C3%A9&offset=4";
        assert_eq!(query_param(q, "path").as_deref(), Some("/tmp/a é"));
        assert_eq!(query_param(q, "offset").as_deref(), Some("4"));
        assert_eq!(query_param(q, "pat"), None);
        assert_eq!(query_param("path=%2", "path"), None);
        assert_eq!(query_param("path=%ff", "path"), None);
    }
}
