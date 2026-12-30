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

//! Host-testable routing and request parsing for `s9vm-webadmin`.
//!
//! The binary serves plain HTTP and WebSocket console upgrades on TCP port
//! 8081 from a NET-family silo and speaks the `s9vm-control` wire protocol to
//! the daemon at `/srv/s9vm/vmm`. The silo's only grant is the read-only
//! `/srv/s9vm/vmm` path.
//!
//! # HTTP API
//!
//! | Method | Path | Result |
//! |--------|------|--------|
//! | `GET` | `/` | public VM management dashboard page, no authentication |
//! | `GET` | `/api/health` | `200 {"status":"ok"}`, no authentication |
//! | `GET` | `/api/vms` | `200 {"vms":[{"id":N,"name":"...","state":N,"vcpus":N,"pages":N},...]}` |
//! | `POST` | `/api/vms` | create from query `?name=...` or body `{"name":"..."}`, `201 {"id":N}` |
//! | `POST` | `/api/vms/<id>/start` | optional query `?image=<name>`, `200 {"ok":true}` |
//! | `POST` | `/api/vms/<id>/pause` | `200 {"ok":true}` |
//! | `POST` | `/api/vms/<id>/resume` | `200 {"ok":true}` |
//! | `POST` | `/api/vms/<id>/destroy` | `200 {"ok":true}` |
//! | `DELETE` | `/api/vms/<id>` | destroy, `200 {"ok":true}` |
//! | `GET` | `/api/vms/<id>/console` | drained console output, `200 application/octet-stream` (may be empty) |
//! | `POST` | `/api/vms/<id>/console` | request body is console input, `200 {"written":N}` |
//! | `GET` | `/api/vms/<id>/console/ws` | WebSocket upgrade for the interactive console |
//! | `GET` | `/api/vms/<id>/display/ws` | WebSocket upgrade for the graphical display console |
//!
//! Every endpoint except `GET /` and `GET /api/health` requires
//! `Authorization: Bearer <token>`. The token is read from
//! `/initfs/s9vm-webadmin.token`, or generated at boot (16 random bytes as 32
//! hex characters) and logged. Authentication failures reuse the shared
//! 8-failures-per-10-seconds lockout (`429` while locked out).
//!
//! Request bodies are capped at [`MAX_REQUEST_BODY`] bytes (`413`) before they
//! are read, and VM names are non-empty, control-free UTF-8 of at most
//! [`VMM_NAME_MAX`] bytes. START accepts an optional percent-encoded `image`
//! query parameter: empty or absent selects the built-in demo, otherwise the
//! name must pass [`s9vm_control::valid_image_name`] (`[A-Za-z0-9._-]`, at most
//! [`s9vm_control::IMAGE_NAME_MAX`] bytes, no leading `.`, no `..`). Invalid
//! image names return `400`, unknown images return `404`, and rejected images
//! return `400`. Daemon status codes map to HTTP statuses through
//! [`status_error`].
//!
//! # Console relay
//!
//! `GET /api/vms/<id>/console` drains pending guest console output through the
//! daemon's `CONSOLE_READ` request and replies `200` with
//! `application/octet-stream` (the body may be empty).
//! `POST /api/vms/<id>/console` forwards the request body as console input
//! through `CONSOLE_WRITE` and replies `200 {"written":N}` with the accepted
//! byte count. The body is still capped at [`MAX_REQUEST_BODY`] bytes, replies
//! carry `Cache-Control: no-store`, and the same bearer authentication, rate
//! limiter and read-only `/srv/s9vm/vmm` grant apply.
//!
//! `GET /api/vms/<id>/console/ws` upgrades to a WebSocket console. The first
//! client data frame must be a single masked text or binary frame carrying the
//! raw access token (never taken from the URL query); it must arrive within
//! 2 s of the `101` response and is checked through the same rate limiter.
//! Only one socket may be open per VM at a time (policy close `1008`
//! otherwise), and the server serves at most four client connections
//! concurrently on its cooperative loop. Afterwards, data frames (including
//! fragmented messages) are forwarded as console input and console output is
//! polled every 20 ms and sent as binary frames. Invalid frames close with
//! `1002`/`1009`, invalid text with `1007`, an unknown VM with `1000`, and
//! daemon failures or short-write exhaustion with `1011`; the server still
//! talks only to the daemon and needs no new grant or capability.
//!
//! # Display console relay
//!
//! `GET /api/vms/<id>/display/ws` upgrades to a WebSocket display session with
//! the same first-frame token authentication, rate limiter and single-session
//! policy (`1008` when another display is active for the VM). v1 targets x86
//! 16/32-bit BIOS guests: text mode (cells via `DISPLAY_INFO`/`DISPLAY_READ`)
//! then VBE pixels (`DISPLAY_OPEN` shared region + `DISPLAY_SYNC`); Windows,
//! UEFI/OVMF and absolute/virtio-input pointers are out of scope for v1. One
//! global display slot is reserved so three console slots remain available.
//! JSON control messages use the first-frame token in the first data frame
//! (never the URL), and client input is forwarded through `DISPLAY_INPUT`.

#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use s9vm_control::{
    VMM_NAME_MAX, STATUS_ALREADY_EXISTS, STATUS_BAD_STATE, STATUS_INVALID_IMAGE, STATUS_INVALID_NAME,
    STATUS_LIMIT, STATUS_NOT_FOUND,
};
use strate_web_admin::query_param;

pub mod display_proto;
pub mod rle;
pub mod ws;

/// Public management dashboard served on `GET /`.
pub const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");

/// Maximum accepted HTTP request body size in bytes.
pub const MAX_REQUEST_BODY: usize = 256;
/// Maximum accepted query string length for START.
const MAX_START_QUERY: usize = 256;

/// Route-level action selected from the HTTP method and path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Health,
    List,
    Create,
    Start(u64),
    Pause(u64),
    Resume(u64),
    Destroy(u64),
    ConsoleRead(u64),
    ConsoleWrite(u64),
    DisplayWs(u64),
}

/// Why an HTTP method/path pair did not select an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    NotFound,
    MethodNotAllowed,
    BadId,
}

/// Why a create request did not yield a usable VM name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    TooLarge,
    Invalid,
}

/// HTTP-facing error class derived from daemon or protocol failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiError {
    BadRequest,
    NotFound,
    Conflict,
    Limit,
    BadGateway,
}

impl ApiError {
    /// HTTP status code corresponding to this error.
    pub const fn status(self) -> u16 {
        match self {
            Self::BadRequest => 400,
            Self::NotFound => 404,
            Self::Conflict => 409,
            Self::Limit => 507,
            Self::BadGateway => 502,
        }
    }

    /// Short plain-text message used in error replies.
    pub const fn message(self) -> &'static str {
        match self {
            Self::BadRequest => "bad request",
            Self::NotFound => "not found",
            Self::Conflict => "conflict",
            Self::Limit => "vm limit reached",
            Self::BadGateway => "daemon unavailable",
        }
    }
}

/// Maps a daemon protocol status code to an HTTP-facing error class.
///
/// `STATUS_INTERNAL` and unknown codes map to `502 Bad Gateway`.
pub const fn status_error(code: u8) -> ApiError {
    match code {
        STATUS_NOT_FOUND => ApiError::NotFound,
        STATUS_ALREADY_EXISTS | STATUS_BAD_STATE => ApiError::Conflict,
        STATUS_INVALID_NAME | STATUS_INVALID_IMAGE => ApiError::BadRequest,
        STATUS_LIMIT => ApiError::Limit,
        _ => ApiError::BadGateway,
    }
}

/// Selects the API action for `method` and the raw (undecoded) request `path`.
///
/// IDs must be non-empty ASCII digits that fit in `u64`; signs, percent
/// escapes, traversal and extra path segments are rejected.
pub fn route(method: &str, path: &str) -> Result<Action, RouteError> {
    if path == "/api/health" {
        return if method == "GET" {
            Ok(Action::Health)
        } else {
            Err(RouteError::MethodNotAllowed)
        };
    }
    if path == "/api/vms" {
        return match method {
            "GET" => Ok(Action::List),
            "POST" => Ok(Action::Create),
            _ => Err(RouteError::MethodNotAllowed),
        };
    }
    if let Some(rest) = path.strip_prefix("/api/vms/") {
        let mut segments = rest.split('/');
        let id = parse_id(segments.next().unwrap_or(""))?;
        match segments.next() {
            None => {
                return if method == "DELETE" {
                    Ok(Action::Destroy(id))
                } else {
                    Err(RouteError::MethodNotAllowed)
                };
            }
            Some(action) => {
                if action == "display" {
                    if segments.next() != Some("ws") || segments.next().is_some() {
                        return Err(RouteError::NotFound);
                    }
                    return if method == "GET" {
                        Ok(Action::DisplayWs(id))
                    } else {
                        Err(RouteError::MethodNotAllowed)
                    };
                }
                if segments.next().is_some() {
                    return Err(RouteError::NotFound);
                }
                if action == "console" {
                    return match method {
                        "GET" => Ok(Action::ConsoleRead(id)),
                        "POST" => Ok(Action::ConsoleWrite(id)),
                        _ => Err(RouteError::MethodNotAllowed),
                    };
                }
                let action = match action {
                    "start" => Action::Start(id),
                    "pause" => Action::Pause(id),
                    "resume" => Action::Resume(id),
                    "destroy" => Action::Destroy(id),
                    _ => return Err(RouteError::NotFound),
                };
                return if method == "POST" {
                    Ok(action)
                } else {
                    Err(RouteError::MethodNotAllowed)
                };
            }
        }
    }
    Err(RouteError::NotFound)
}

fn parse_id(segment: &str) -> Result<u64, RouteError> {
    if segment.is_empty() || !segment.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RouteError::BadId);
    }
    segment.parse::<u64>().map_err(|_| RouteError::BadId)
}

fn query_has_name(query: &str) -> bool {
    query
        .split('&')
        .any(|pair| matches!(pair.split_once('='), Some(("name", _))))
}

/// Extracts and validates a VM name from the query string or JSON body.
///
/// A `name` query parameter takes precedence and is percent-decoded with the
/// shared [`query_param`] helper. Otherwise the body must be a strict JSON
/// object with the single string key `"name"`.
pub fn parse_create_name(query: &str, body: &[u8]) -> Result<String, NameError> {
    if body.len() > MAX_REQUEST_BODY {
        return Err(NameError::TooLarge);
    }
    if query_has_name(query) {
        let name = query_param(query, "name").ok_or(NameError::Invalid)?;
        return validate_name(&name);
    }
    let name = parse_json_name(body)?;
    validate_name(&name)
}

fn validate_name(name: &str) -> Result<String, NameError> {
    if name.is_empty() || name.len() > VMM_NAME_MAX || name.chars().any(char::is_control) {
        return Err(NameError::Invalid);
    }
    Ok(String::from(name))
}

/// Extracts and validates the optional START `image` query parameter.
///
/// A missing or empty `image` parameter selects the built-in demo. Otherwise
/// the value is percent-decoded with [`query_param`] and checked with
/// [`s9vm_control::valid_image_name`]; malformed, duplicate or invalid values
/// are rejected.
pub fn parse_start_image(query: &str) -> Result<String, NameError> {
    if query.len() > MAX_START_QUERY {
        return Err(NameError::Invalid);
    }
    let mut found = false;
    for pair in query.split('&') {
        let Some((key, _)) = pair.split_once('=') else {
            if pair == "image" {
                return Err(NameError::Invalid);
            }
            continue;
        };
        if key != "image" {
            continue;
        }
        if found {
            return Err(NameError::Invalid);
        }
        found = true;
    }
    if !found {
        return Ok(String::new());
    }
    let image = query_param(query, "image").ok_or(NameError::Invalid)?;
    if image.is_empty() {
        return Ok(String::new());
    }
    if !s9vm_control::valid_image_name(image.as_bytes()) {
        return Err(NameError::Invalid);
    }
    Ok(image)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<(), NameError> {
        if self.bytes.get(self.pos) == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(NameError::Invalid)
        }
    }

    fn parse_string(&mut self) -> Result<String, NameError> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or(NameError::Invalid)?;
            self.pos += 1;
            match b {
                b'"' => return String::from_utf8(out).map_err(|_| NameError::Invalid),
                b'\\' => self.parse_escape(&mut out)?,
                b if b < 0x20 => return Err(NameError::Invalid),
                b => out.push(b),
            }
        }
    }

    fn parse_escape(&mut self, out: &mut Vec<u8>) -> Result<(), NameError> {
        let b = *self.bytes.get(self.pos).ok_or(NameError::Invalid)?;
        self.pos += 1;
        match b {
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'/' => out.push(b'/'),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let code = self.parse_hex4()?;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if self.bytes.get(self.pos) != Some(&b'\\')
                        || self.bytes.get(self.pos + 1) != Some(&b'u')
                    {
                        return Err(NameError::Invalid);
                    }
                    self.pos += 2;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return Err(NameError::Invalid);
                    }
                    let cp =
                        0x1_0000 + (((code as u32) - 0xD800) << 10) + ((low as u32) - 0xDC00);
                    char::from_u32(cp).ok_or(NameError::Invalid)?
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return Err(NameError::Invalid);
                } else {
                    char::from_u32(code as u32).ok_or(NameError::Invalid)?
                };
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
            _ => return Err(NameError::Invalid),
        }
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, NameError> {
        let mut value = 0u16;
        for _ in 0..4 {
            let b = *self.bytes.get(self.pos).ok_or(NameError::Invalid)?;
            self.pos += 1;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(NameError::Invalid),
            };
            value = (value << 4) | digit;
        }
        Ok(value)
    }
}

fn parse_json_name(body: &[u8]) -> Result<String, NameError> {
    if core::str::from_utf8(body).is_err() {
        return Err(NameError::Invalid);
    }
    let mut parser = JsonParser { bytes: body, pos: 0 };
    parser.skip_ws();
    parser.expect(b'{')?;
    parser.skip_ws();
    let key = parser.parse_string()?;
    if key != "name" {
        return Err(NameError::Invalid);
    }
    parser.skip_ws();
    parser.expect(b':')?;
    parser.skip_ws();
    let value = parser.parse_string()?;
    parser.skip_ws();
    parser.expect(b'}')?;
    parser.skip_ws();
    if parser.pos != body.len() {
        return Err(NameError::Invalid);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use strate_web_admin::{AuthFailure, RateLimiter};

    #[test]
    fn routes_every_method_and_action() {
        assert_eq!(route("GET", "/api/health"), Ok(Action::Health));
        assert_eq!(route("POST", "/api/health"), Err(RouteError::MethodNotAllowed));
        assert_eq!(route("HEAD", "/api/health"), Err(RouteError::MethodNotAllowed));
        assert_eq!(route("GET", "/api/vms"), Ok(Action::List));
        assert_eq!(route("POST", "/api/vms"), Ok(Action::Create));
        assert_eq!(route("PUT", "/api/vms"), Err(RouteError::MethodNotAllowed));
        assert_eq!(route("DELETE", "/api/vms"), Err(RouteError::MethodNotAllowed));
        assert_eq!(route("DELETE", "/api/vms/7"), Ok(Action::Destroy(7)));
        assert_eq!(route("GET", "/api/vms/7"), Err(RouteError::MethodNotAllowed));
        assert_eq!(
            route("POST", "/api/vms/42/start"),
            Ok(Action::Start(42))
        );
        assert_eq!(
            route("POST", "/api/vms/42/pause"),
            Ok(Action::Pause(42))
        );
        assert_eq!(
            route("POST", "/api/vms/42/resume"),
            Ok(Action::Resume(42))
        );
        assert_eq!(
            route("POST", "/api/vms/42/destroy"),
            Ok(Action::Destroy(42))
        );
        for path in [
            "/api/vms/42/start",
            "/api/vms/42/pause",
            "/api/vms/42/resume",
            "/api/vms/42/destroy",
        ] {
            assert_eq!(route("GET", path), Err(RouteError::MethodNotAllowed), "{path}");
            assert_eq!(route("DELETE", path), Err(RouteError::MethodNotAllowed), "{path}");
        }
        assert_eq!(
            route("GET", "/api/vms/42/console"),
            Ok(Action::ConsoleRead(42))
        );
        assert_eq!(
            route("POST", "/api/vms/42/console"),
            Ok(Action::ConsoleWrite(42))
        );
        for method in ["PUT", "DELETE", "PATCH", "HEAD"] {
            assert_eq!(
                route(method, "/api/vms/42/console"),
                Err(RouteError::MethodNotAllowed),
                "{method}"
            );
        }
        assert_eq!(route("POST", "/api/vms/42/explode"), Err(RouteError::NotFound));
        assert_eq!(
            route("GET", "/api/vms/42/display/ws"),
            Ok(Action::DisplayWs(42))
        );
        for method in ["POST", "PUT", "DELETE", "HEAD"] {
            assert_eq!(
                route(method, "/api/vms/42/display/ws"),
                Err(RouteError::MethodNotAllowed),
                "{method}"
            );
        }
        for bad in [
            "/api/vms//display/ws",
            "/api/vms/+1/display/ws",
            "/api/vms/abc/display/ws",
            "/api/vms/18446744073709551616/display/ws",
        ] {
            assert_eq!(route("GET", bad), Err(RouteError::BadId), "{bad}");
        }
        for missing in [
            "/api/vms/1/display",
            "/api/vms/1/display/",
            "/api/vms/1/display/ws/",
            "/api/vms/1/display/ws/extra",
            "/api/vms/1/Display/ws",
            "/api/vms/1/display/ws%20",
        ] {
            assert_eq!(route("GET", missing), Err(RouteError::NotFound), "{missing}");
        }
    }

    #[test]
    fn console_routes_keep_strict_ids_and_segment_handling() {
        assert_eq!(
            route("GET", "/api/vms/18446744073709551615/console"),
            Ok(Action::ConsoleRead(u64::MAX))
        );
        assert_eq!(
            route("POST", "/api/vms/007/console"),
            Ok(Action::ConsoleWrite(7))
        );
        for bad in [
            "/api/vms//console",
            "/api/vms/abc/console",
            "/api/vms/+1/console",
            "/api/vms/-1/console",
            "/api/vms/1.0/console",
            "/api/vms/%31/console",
            "/api/vms/18446744073709551616/console",
        ] {
            for method in ["GET", "POST"] {
                assert_eq!(route(method, bad), Err(RouteError::BadId), "{method} {bad}");
            }
        }
        for not_found in [
            "/api/vms/1/console/",
            "/api/vms/1/console/extra",
            "/api/vms/1/console%20",
            "/api/vms/1/Console",
        ] {
            for method in ["GET", "POST"] {
                assert_eq!(
                    route(method, not_found),
                    Err(RouteError::NotFound),
                    "{method} {not_found}"
                );
            }
        }
    }

    #[test]
    fn routes_strict_ids_and_rejects_bad_paths() {
        assert_eq!(
            route("POST", "/api/vms/18446744073709551615/start"),
            Ok(Action::Start(u64::MAX))
        );
        assert_eq!(route("POST", "/api/vms/007/start"), Ok(Action::Start(7)));
        for bad in [
            "/api/vms//start",
            "/api/vms/abc/start",
            "/api/vms/+1/start",
            "/api/vms/-1/start",
            "/api/vms/1.0/start",
            "/api/vms/0x1/start",
            "/api/vms/%31/start",
            "/api/vms/1%2F2/start",
            "/api/vms/18446744073709551616/start",
            "/api/vms/..%2Fstart",
        ] {
            assert_eq!(route("POST", bad), Err(RouteError::BadId), "{bad}");
        }
        for not_found in [
            "/",
            "/api",
            "/api/",
            "/api/health/",
            "/api/health/extra",
            "/api/vms/1/",
            "/api/vms/1/start/",
            "/api/vms/1/start/extra",
            "/api/vms/1/../start",
            "/api/vms/1/start%20",
            "/api/%76ms",
            "/API/VMS",
            "/api/vmsx",
        ] {
            assert_eq!(route("POST", not_found), Err(RouteError::NotFound), "{not_found}");
        }
        assert_eq!(route("DELETE", "/api/vms/"), Err(RouteError::BadId));
        assert_eq!(route("POST", "/api/vms/"), Err(RouteError::BadId));
        assert_eq!(route("DELETE", "/api/vms/.."), Err(RouteError::BadId));
        assert_eq!(route("DELETE", "/api/vms/1/2"), Err(RouteError::NotFound));
    }

    #[test]
    fn query_names_decode_and_validate() {
        assert_eq!(parse_create_name("name=foo", b""), Ok(String::from("foo")));
        assert_eq!(
            parse_create_name("name=vm%201", b""),
            Ok(String::from("vm 1"))
        );
        assert_eq!(
            parse_create_name("name=%C3%A9", b""),
            Ok(String::from("é"))
        );
        assert_eq!(
            parse_create_name("other=x&name=q&z=1", b""),
            Ok(String::from("q"))
        );
        let max = "a".repeat(VMM_NAME_MAX);
        assert_eq!(
            parse_create_name(&format!("name={max}"), b""),
            Ok(max)
        );
        let too_long = "a".repeat(VMM_NAME_MAX + 1);
        assert_eq!(
            parse_create_name(&format!("name={too_long}"), b""),
            Err(NameError::Invalid)
        );
        assert_eq!(parse_create_name("name=", b""), Err(NameError::Invalid));
        assert_eq!(parse_create_name("name", b""), Err(NameError::Invalid));
        for bad in [
            "name=%2",
            "name=%zz",
            "name=%ff",
            "name=a%00b",
            "name=a%0Ab",
            "name=a%7Fb",
            "name=a%01b",
        ] {
            assert_eq!(parse_create_name(bad, b""), Err(NameError::Invalid), "{bad}");
        }
        // Raw control characters in the query are rejected by validation.
        assert_eq!(parse_create_name("name=a\x01b", b""), Err(NameError::Invalid));
    }

    #[test]
    fn query_name_takes_precedence_and_malformed_query_is_rejected() {
        assert_eq!(
            parse_create_name("name=from-query", br#"{"name":"from-body"}"#),
            Ok(String::from("from-query"))
        );
        assert_eq!(
            parse_create_name("other=x", br#"{"name":"from-body"}"#),
            Ok(String::from("from-body"))
        );
        assert_eq!(
            parse_create_name("name=%2", br#"{"name":"from-body"}"#),
            Err(NameError::Invalid)
        );
        assert_eq!(
            parse_create_name("name=bogus", br#"{"name":"from-body"}"#),
            Ok(String::from("bogus"))
        );
    }

    #[test]
    fn json_names_parse_with_whitespace_and_escapes() {
        for body in [
            br#"{"name":"foo"}"#.as_slice(),
            b" \t\r\n{ \"name\" : \"foo\" } \n",
        ] {
            assert_eq!(parse_create_name("", body), Ok(String::from("foo")));
        }
        assert_eq!(
            parse_create_name("", br#"{"name":"a\"b\\c\/d"}"#),
            Ok(String::from("a\"b\\c/d"))
        );
        assert_eq!(
            parse_create_name("", br#"{"name":"\u0041\u00e9"}"#),
            Ok(String::from("Aé"))
        );
        assert_eq!(
            parse_create_name("", br#"{"name":"\uD83D\uDE00"}"#),
            Ok(String::from("😀"))
        );
        // Escaped key is still the single "name" key.
        assert_eq!(
            parse_create_name("", br#"{"na\u006de":"ok"}"#),
            Ok(String::from("ok"))
        );
        // Escape sequences that decode to control characters are rejected.
        for body in [
            br#"{"name":"a\nb"}"#.as_slice(),
            br#"{"name":"a\tb"}"#,
            br#"{"name":"a\rb"}"#,
            br#"{"name":"a\bb"}"#,
            br#"{"name":"a\fb"}"#,
            br#"{"name":"a\u0000b"}"#,
            br#"{"name":"a\u001fb"}"#,
            b"{\"name\":\"a\x01b\"}",
            b"{\"name\":\"a\x7fb\"}",
        ] {
            assert_eq!(
                parse_create_name("", body),
                Err(NameError::Invalid),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn json_rejects_malformed_truncated_trailing_extra_and_types() {
        for body in [
            b"".as_slice(),
            b"   ",
            b"{",
            b"{}",
            br#"{"name""#,
            br#"{"name":"#,
            br#"{"name":"a"#,
            b"{\"name\":\"a\"",
            br#"{"name" "a"}"#,
            br#"{"name":"a","b":"c"}"#,
            br#"{"name":"a","name":"b"}"#,
            br#"{"b":"c","name":"a"}"#,
            br#"{"name":123}"#,
            br#"{"name":null}"#,
            br#"{"name":["a"]}"#,
            br#"{"other":"a"}"#,
            br#"[{"name":"a"}]"#,
            br#""a""#,
            b"null",
            b"123",
            br#"{1:"a"}"#,
            br#"{"name":"a"}x"#,
            br#"{"name":"a"}   x"#,
            br#"{"name":"a"} {}"#,
        ] {
            assert_eq!(
                parse_create_name("", body),
                Err(NameError::Invalid),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            parse_create_name("", br#"{"name":"a"} "#),
            Ok(String::from("a"))
        );
    }

    #[test]
    fn json_rejects_bad_escapes_surrogates_utf8_and_nul() {
        for body in [
            br#"{"name":"a\xb"}"#.as_slice(),
            br#"{"name":"a\""#,
            br#"{"name":"\u12"}"#,
            br#"{"name":"\u12G4"}"#,
            br#"{"name":"\uD800"}"#,
            br#"{"name":"\uDC00"}"#,
            br#"{"name":"\uD800\u0041"}"#,
            br#"{"name":"\uD800"#,
            b"{\"name\":\"a\xffb\"}",
            b"{\"name\":\"a\x00b\"}",
            b"{\"name\":\"\xc3\x28\"}",
        ] {
            assert_eq!(
                parse_create_name("", body),
                Err(NameError::Invalid),
                "{:?}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(parse_create_name("", br#"{"name":""}"#), Err(NameError::Invalid));
        let max = "a".repeat(VMM_NAME_MAX);
        let max_json = format!(r#"{{"name":"{max}"}}"#);
        assert_eq!(parse_create_name("", max_json.as_bytes()), Ok(max));
        let long = "a".repeat(VMM_NAME_MAX + 1);
        let long_json = format!(r#"{{"name":"{long}"}}"#);
        assert_eq!(parse_create_name("", long_json.as_bytes()), Err(NameError::Invalid));
    }

    #[test]
    fn rejects_oversized_body() {
        // Construct a valid JSON object padded with whitespace to exactly the cap.
        let prefix = br#"{"name":"a""#;
        let suffix = br#"}"#;
        let pad = MAX_REQUEST_BODY - prefix.len() - suffix.len();
        let mut padded = Vec::new();
        padded.extend_from_slice(prefix);
        padded.extend(core::iter::repeat(b' ').take(pad));
        padded.extend_from_slice(suffix);
        assert_eq!(padded.len(), MAX_REQUEST_BODY);
        assert_eq!(parse_create_name("", &padded), Ok(String::from("a")));
        let mut too_big = padded.clone();
        too_big.push(b' ');
        assert_eq!(parse_create_name("", &too_big), Err(NameError::TooLarge));
        // Oversized body is rejected even when the query supplies the name.
        assert_eq!(
            parse_create_name("name=ok", &too_big),
            Err(NameError::TooLarge)
        );
    }

    #[test]
    fn maps_daemon_status_codes_to_http_errors() {
        let cases = [
            (STATUS_NOT_FOUND, ApiError::NotFound, 404),
            (STATUS_ALREADY_EXISTS, ApiError::Conflict, 409),
            (STATUS_INVALID_NAME, ApiError::BadRequest, 400),
            (STATUS_INVALID_IMAGE, ApiError::BadRequest, 400),
            (STATUS_BAD_STATE, ApiError::Conflict, 409),
            (STATUS_LIMIT, ApiError::Limit, 507),
            (s9vm_control::STATUS_INTERNAL, ApiError::BadGateway, 502),
            (0, ApiError::BadGateway, 502),
            (255, ApiError::BadGateway, 502),
        ];
        for (code, expected, status) in cases {
            assert_eq!(status_error(code), expected, "code {code}");
            assert_eq!(expected.status(), status, "code {code}");
        }
    }

    #[test]
    fn start_image_query_decodes_and_validates() {
        assert_eq!(parse_start_image(""), Ok(String::new()));
        assert_eq!(parse_start_image("other=x"), Ok(String::new()));
        assert_eq!(parse_start_image("image="), Ok(String::new()));
        assert_eq!(parse_start_image("image=longrun"), Ok(String::from("longrun")));
        assert_eq!(
            parse_start_image("other=x&image=longrun&z=1"),
            Ok(String::from("longrun"))
        );
        assert_eq!(
            parse_start_image("image=long%72un"),
            Ok(String::from("longrun"))
        );
        let max = "a".repeat(s9vm_control::IMAGE_NAME_MAX);
        assert_eq!(parse_start_image(&format!("image={max}")), Ok(max));
        let too_long = "a".repeat(s9vm_control::IMAGE_NAME_MAX + 1);
        assert_eq!(
            parse_start_image(&format!("image={too_long}")),
            Err(NameError::Invalid)
        );
        for bad in [
            "image",
            "image=../x",
            "image=%2e%2e%2fx",
            "image=/etc/passwd",
            "image=a%2Fb",
            "image=.hidden",
            "image=..",
            "image=a..b",
            "image=a%5Cb",
            "image=a%20b",
            "image=a%00b",
            "image=%ff",
            "image=%2",
            "image=%zz",
            "image=longrun&image=other",
            "image=&image=longrun",
            "image=longrun&image",
        ] {
            assert_eq!(
                parse_start_image(bad),
                Err(NameError::Invalid),
                "{bad}"
            );
        }
        let long_query = format!("image=longrun&{}", "x=1&".repeat(100));
        assert_eq!(parse_start_image(&long_query), Err(NameError::Invalid));
    }

    #[test]
    fn rate_limiter_and_auth_failures() {
        let limiter = RateLimiter::new();
        let now = 1_000_000_000_000u64;
        assert_eq!(limiter.authorize("secret", "Bearer secret", now), Ok(()));
        assert_eq!(
            limiter.authorize("secret", "Bearer wrong", now),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            limiter.authorize("secret", "secret", now),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            limiter.authorize("secret", "bearer secret", now),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            limiter.authorize("secret", "", now),
            Err(AuthFailure::Unauthorized)
        );
        assert_eq!(
            limiter.authorize("", "Bearer ", now),
            Err(AuthFailure::Unauthorized)
        );
        // Success does not reset the failure counter.
        assert_eq!(limiter.authorize("secret", "Bearer secret", now), Ok(()));

        let lock = RateLimiter::new();
        let base = 2_000_000_000_000u64;
        for i in 0..8 {
            assert_eq!(
                lock.authorize("tok", "Bearer bad", base + i),
                Err(AuthFailure::Unauthorized),
                "failure {i}"
            );
        }
        assert_eq!(
            lock.authorize("tok", "Bearer tok", base + 8),
            Err(AuthFailure::TooManyRequests)
        );
        // Exactly at the window boundary the lockout is still active.
        assert_eq!(
            lock.authorize("tok", "Bearer tok", base + 10_000_000_000),
            Err(AuthFailure::TooManyRequests)
        );
        // Past the window it resets and accepts the token again.
        assert_eq!(
            lock.authorize("tok", "Bearer tok", base + 10_000_000_001),
            Ok(())
        );
        // Failed request count restarts after the window expires.
        let reset = RateLimiter::new();
        for i in 0..8 {
            assert_eq!(
                reset.authorize("tok", "Bearer bad", base + i),
                Err(AuthFailure::Unauthorized)
            );
        }
        assert_eq!(
            reset.authorize("tok", "Bearer bad", base + 10_000_000_001),
            Err(AuthFailure::Unauthorized)
        );
    }

    #[test]
    fn max_name_constant_matches_wire_protocol() {
        assert_eq!(VMM_NAME_MAX, 32);
        assert_eq!(s9vm_control::IMAGE_NAME_MAX, 32);
        assert_eq!(MAX_REQUEST_BODY, 256);
    }

    #[test]
    fn dashboard_asset_is_embedded_and_safe() {
        assert!(DASHBOARD_HTML.contains("<!DOCTYPE html>"));
        assert!(DASHBOARD_HTML.contains("/api/vms"));
        assert!(!DASHBOARD_HTML.contains("innerHTML"));
    }
}
