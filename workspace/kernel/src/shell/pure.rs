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

//! Pure, host-testable validation and formatting helpers used by the shell.
//!
//! Kept free of `crate::` dependencies so the L2 host harness can include this
//! file verbatim and exercise the security-sensitive edge cases directly.

use alloc::string::String;

/// Names `env` reports from live kernel state.
pub const COMPUTED_KEYS: [&str; 3] = ["UPTIME_SECS", "SILO_COUNT", "MOUNT_COUNT"];

/// Why `setenv` refused its argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetenvError {
    /// Empty argument or `=value`: there is no variable name.
    EmptyName,
    /// A computed name from [`COMPUTED_KEYS`].
    ComputedName,
}

/// The operation a `setenv` argument denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvOp<'a> {
    /// `NAME=VALUE`: store `VALUE` (empty values are legal).
    Set { key: &'a str, value: &'a str },
    /// `NAME` with no `=`: POSIX `setenv NAME` unsets.
    Unset { key: &'a str },
    /// The argument was refused.
    Invalid(SetenvError),
}

/// Whether `key` names a computed read-only value.
pub fn is_computed_key(key: &str) -> bool {
    COMPUTED_KEYS.contains(&key)
}

/// Decides what a `setenv` argument does without touching the environment.
pub fn setenv_action(arg: &str) -> EnvOp<'_> {
    let (key, value) = match arg.split_once('=') {
        Some((key, value)) => (key, Some(value)),
        None => (arg, None),
    };
    if key.is_empty() {
        return EnvOp::Invalid(SetenvError::EmptyName);
    }
    if is_computed_key(key) {
        return EnvOp::Invalid(SetenvError::ComputedName);
    }
    match value {
        Some(value) => EnvOp::Set { key, value },
        None => EnvOp::Unset { key },
    }
}

/// Parses a strict positive decimal count (`dmesg`, `audit`).
pub fn parse_positive_count(arg: &str) -> Option<usize> {
    if arg.is_empty() || !arg.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: usize = arg.parse().ok()?;
    if value == 0 {
        None
    } else {
        Some(value)
    }
}

/// Ticks between two `watch` runs; saturates instead of overflowing.
pub fn interval_ticks(interval_secs: u64, hz: u64) -> u64 {
    interval_secs.saturating_mul(hz).max(1)
}

/// Longest common prefix of `strings`, on UTF-8 character boundaries.
pub fn longest_common_prefix(strings: &[&str]) -> String {
    if strings.is_empty() {
        return String::new();
    }
    let first = strings[0];
    let mut end = first.len();
    for s in &strings[1..] {
        let mut common = 0usize;
        for (a, b) in first.chars().zip(s.chars()) {
            if a != b {
                break;
            }
            common += a.len_utf8();
        }
        end = end.min(common);
        if end == 0 {
            break;
        }
    }
    String::from(&first[..end])
}

/// Prefix of `text` no longer than `max_bytes`, never splitting a character.
pub fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Bounds how many bytes a capture/pipe buffer accepts from `incoming`.
pub fn bounded_append_len(current: usize, incoming: usize, max: usize) -> usize {
    incoming.min(max.saturating_sub(current))
}

/// Parses an optional `0x`-prefixed hexadecimal `u64`.
pub fn parse_hex_u64(raw: &str) -> Option<u64> {
    let digits = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// Whether `name` is a safe DNS-style host name (no path separators).
pub fn valid_host_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let mut label_len = 0usize;
    for b in name.bytes() {
        if b == b'.' {
            if label_len == 0 || label_len > 63 {
                return false;
            }
            label_len = 0;
        } else if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            label_len += 1;
            if label_len > 63 {
                return false;
            }
        } else {
            return false;
        }
    }
    label_len > 0 && label_len <= 63
}

// ============================================================================
// NTP reply validation
// ============================================================================

/// Size of the NTP header (RFC 5905 section 7.3).
pub const NTP_HEADER_LEN: usize = 48;
/// Seconds from 1900-01-01 to the Unix epoch.
pub const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;
/// Largest root dispersion still considered usable (1.0 s in 16.16).
pub const NTP_MAX_ROOT_DISPERSION: u32 = 0x0001_0000;

/// Why a received datagram is not a usable NTP reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NtpError {
    /// Fewer bytes than the fixed NTP header.
    Short,
    /// Mode is not server (4).
    NotServer,
    /// Version is not 3 or 4.
    Version,
    /// Leap indicator 3: server reports itself unsynchronised.
    Unsynchronised,
    /// Stratum 0 (kiss-of-death) or reserved (>15).
    Stratum,
    /// Stated root dispersion is too large to trust.
    RootDispersion,
    /// Transmit timestamp is not after the Unix epoch.
    Timestamp,
}

impl NtpError {
    /// One-line explanation for the shell.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Short => "response shorter than the 48-byte NTP header",
            Self::NotServer => "not a server reply (mode != 4)",
            Self::Version => "unexpected NTP version",
            Self::Unsynchronised => "server reports itself unsynchronised (leap indicator 3)",
            Self::Stratum => "stratum out of range (1..=15 required)",
            Self::RootDispersion => "root dispersion too large to trust",
            Self::Timestamp => "transmit timestamp not after the unix epoch",
        }
    }
}

/// Leap indicator: top two bits of byte 0.
pub const fn leap_indicator(b0: u8) -> u8 {
    b0 >> 6
}

/// Mode: low three bits of byte 0.
pub const fn ntp_mode(b0: u8) -> u8 {
    b0 & 0x07
}

/// Version: bits 3..6 of byte 0.
pub const fn ntp_version(b0: u8) -> u8 {
    (b0 >> 3) & 0x07
}

/// A synchronised server is stratum 1..=15.
pub fn is_valid_stratum(stratum: u8) -> bool {
    (1..=15).contains(&stratum)
}

/// Root dispersion in 16.16 fixed-point seconds (bytes 4..8).
pub fn root_dispersion(resp: &[u8]) -> u32 {
    if resp.len() < 8 {
        return 0;
    }
    u32::from_be_bytes([resp[4], resp[5], resp[6], resp[7]])
}

/// Validates a reply and extracts `(unix_secs, unix_nanos)`.
pub fn validate_ntp_response(resp: &[u8]) -> Result<(u64, u32), NtpError> {
    if resp.len() < NTP_HEADER_LEN {
        return Err(NtpError::Short);
    }
    if ntp_mode(resp[0]) != 4 {
        return Err(NtpError::NotServer);
    }
    if !matches!(ntp_version(resp[0]), 3 | 4) {
        return Err(NtpError::Version);
    }
    if leap_indicator(resp[0]) == 3 {
        return Err(NtpError::Unsynchronised);
    }
    if !is_valid_stratum(resp[1]) {
        return Err(NtpError::Stratum);
    }
    if root_dispersion(resp) > NTP_MAX_ROOT_DISPERSION {
        return Err(NtpError::RootDispersion);
    }
    let ntp_secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as u64;
    if ntp_secs <= NTP_UNIX_EPOCH_DELTA {
        return Err(NtpError::Timestamp);
    }
    let ntp_frac = u32::from_be_bytes([resp[44], resp[45], resp[46], resp[47]]);
    let unix_secs = ntp_secs - NTP_UNIX_EPOCH_DELTA;
    let unix_nanos = (((ntp_frac as u128) * 1_000_000_000u128) >> 32) as u32;
    Ok((unix_secs, unix_nanos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_grammar_is_posix_and_protects_computed_keys() {
        assert_eq!(
            setenv_action("URL=http://h/?a=b"),
            EnvOp::Set {
                key: "URL",
                value: "http://h/?a=b"
            }
        );
        assert_eq!(
            setenv_action("EMPTY="),
            EnvOp::Set {
                key: "EMPTY",
                value: ""
            }
        );
        assert_eq!(setenv_action("BARE"), EnvOp::Unset { key: "BARE" });
        assert_eq!(
            setenv_action(""),
            EnvOp::Invalid(SetenvError::EmptyName)
        );
        assert_eq!(
            setenv_action("=value"),
            EnvOp::Invalid(SetenvError::EmptyName)
        );
        for key in COMPUTED_KEYS {
            assert!(is_computed_key(key));
            assert_eq!(
                setenv_action(&alloc::format!("{key}=1")),
                EnvOp::Invalid(SetenvError::ComputedName)
            );
        }
    }

    #[test]
    fn counts_and_ticks_reject_bad_values_without_overflow() {
        assert_eq!(parse_positive_count("50"), Some(50));
        assert_eq!(parse_positive_count("0"), None);
        assert_eq!(parse_positive_count("-1"), None);
        assert_eq!(parse_positive_count("12x"), None);
        assert_eq!(parse_positive_count(""), None);
        assert_eq!(interval_ticks(1, 100), 100);
        assert_eq!(interval_ticks(u64::MAX, 100), u64::MAX);
        assert_eq!(interval_ticks(0, 0), 1);
    }

    #[test]
    fn common_prefix_is_unicode_safe_and_handles_short_strings() {
        assert_eq!(longest_common_prefix(&["abc", "ab"]), "ab");
        assert_eq!(longest_common_prefix(&["ab", "abc"]), "ab");
        assert_eq!(longest_common_prefix(&["éclair", "être"]), "");
        assert_eq!(longest_common_prefix(&["été", "étage"]), "ét");
        assert_eq!(longest_common_prefix(&[]), "");
    }

    #[test]
    fn truncate_utf8_never_splits_a_character() {
        assert_eq!(truncate_utf8("abc", 2), "ab");
        assert_eq!(truncate_utf8("éé", 3), "é");
        assert_eq!(truncate_utf8("éé", 4), "éé");
        assert_eq!(truncate_utf8("abc", 0), "");
    }

    #[test]
    fn append_is_bounded() {
        assert_eq!(bounded_append_len(0, 10, 8), 8);
        assert_eq!(bounded_append_len(6, 10, 8), 2);
        assert_eq!(bounded_append_len(8, 10, 8), 0);
        assert_eq!(bounded_append_len(10, 10, 8), 0);
    }

    #[test]
    fn hex_and_host_name_validation() {
        assert_eq!(parse_hex_u64("0x10"), Some(16));
        assert_eq!(parse_hex_u64("FF"), Some(255));
        assert_eq!(parse_hex_u64(""), None);
        assert_eq!(parse_hex_u64("0x"), None);
        assert_eq!(parse_hex_u64("-1"), None);
        assert_eq!(parse_hex_u64("xyz"), None);

        assert!(valid_host_name("pool.ntp.org"));
        assert!(valid_host_name("localhost"));
        assert!(valid_host_name("my_host-1.example"));
        let too_long = "a".repeat(64);
        for bad in ["", ".", "..", "a/b", "a b", "a..b", "a.", ".a", too_long.as_str()] {
            assert!(!valid_host_name(bad), "{bad:?}");
        }
    }

    fn ntp_reply() -> [u8; NTP_HEADER_LEN] {
        let mut r = [0u8; NTP_HEADER_LEN];
        r[0] = (0 << 6) | (4 << 3) | 4; // LI=0, VN=4, mode=server
        r[1] = 2; // stratum
        r[4..8].copy_from_slice(&0x0000_0100u32.to_be_bytes());
        let secs = (NTP_UNIX_EPOCH_DELTA + 1_700_000_000) as u32;
        r[40..44].copy_from_slice(&secs.to_be_bytes());
        r[44..48].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        r
    }

    #[test]
    fn ntp_validator_rejects_unusable_replies() {
        let good = ntp_reply();
        assert_eq!(validate_ntp_response(&good), Ok((1_700_000_000, 500_000_000)));

        assert_eq!(validate_ntp_response(&good[..47]), Err(NtpError::Short));

        let mut not_server = good;
        not_server[0] = (4 << 3) | 3;
        assert_eq!(validate_ntp_response(&not_server), Err(NtpError::NotServer));

        let mut bad_version = good;
        bad_version[0] = (5 << 3) | 4;
        assert_eq!(validate_ntp_response(&bad_version), Err(NtpError::Version));

        let mut unsync = good;
        unsync[0] |= 3 << 6;
        assert_eq!(validate_ntp_response(&unsync), Err(NtpError::Unsynchronised));

        for stratum in [0u8, 16, 255] {
            let mut bad = good;
            bad[1] = stratum;
            assert_eq!(validate_ntp_response(&bad), Err(NtpError::Stratum));
        }

        let mut bad_disp = good;
        bad_disp[4..8].copy_from_slice(&(NTP_MAX_ROOT_DISPERSION + 1).to_be_bytes());
        assert_eq!(validate_ntp_response(&bad_disp), Err(NtpError::RootDispersion));

        let mut old = good;
        old[40..44].copy_from_slice(&(NTP_UNIX_EPOCH_DELTA as u32).to_be_bytes());
        assert_eq!(validate_ntp_response(&old), Err(NtpError::Timestamp));
    }
}
