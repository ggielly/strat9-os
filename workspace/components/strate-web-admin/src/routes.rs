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

//! HTTP API. Everything except the page itself and `/api/health` requires the
//! admin token: the API reads and writes the whole VFS.

use alloc::{string::String, vec::Vec};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use picoserve::{
    io::Read,
    request::{Path, Request},
    response::{Content, IntoResponse, Response, ResponseWriter, StatusCode},
    routing::PathRouterService,
    ResponseSent,
};

use crate::{files, net, sysinfo};
use strate_web_admin::{ct_eq, query_param};

const DASHBOARD_HTML: &str = include_str!("../assets/dashboard.html");

/// Failed logins allowed per window before every attempt is refused.
const AUTH_WINDOW_NS: u64 = 10_000_000_000;
const AUTH_MAX_FAILURES: u32 = 8;
static AUTH_WINDOW_START: AtomicU64 = AtomicU64::new(0);
static AUTH_FAILURES: AtomicU32 = AtomicU32::new(0);

pub struct Reply {
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Reply {
    pub fn new(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
        }
    }
    pub fn json(body: String) -> Self {
        Self::new(StatusCode::OK, "application/json", body.into_bytes())
    }
    pub fn error(status: StatusCode, message: &str) -> Self {
        Self::new(
            status,
            "text/plain; charset=utf-8",
            message.as_bytes().to_vec(),
        )
    }
}

struct Body(&'static str, Vec<u8>);

impl Content for Body {
    fn content_type(&self) -> &'static str {
        self.0
    }
    fn content_length(&self) -> usize {
        self.1.len()
    }
    async fn write_content<W: picoserve::io::Write>(self, mut writer: W) -> Result<(), W::Error> {
        writer.write_all(&self.1).await
    }
}

fn authorize(token: &str, provided: &str) -> Result<(), Reply> {
    let now = net::clock_gettime_ns();
    if now.saturating_sub(AUTH_WINDOW_START.load(Ordering::Relaxed)) > AUTH_WINDOW_NS {
        AUTH_WINDOW_START.store(now, Ordering::Relaxed);
        AUTH_FAILURES.store(0, Ordering::Relaxed);
    }
    if AUTH_FAILURES.load(Ordering::Relaxed) >= AUTH_MAX_FAILURES {
        return Err(Reply::error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins, retry in 10 s",
        ));
    }
    let candidate = provided.strip_prefix("Bearer ").unwrap_or("");
    if !token.is_empty() && ct_eq(candidate.as_bytes(), token.as_bytes()) {
        return Ok(());
    }
    AUTH_FAILURES.fetch_add(1, Ordering::Relaxed);
    Err(Reply::error(StatusCode::UNAUTHORIZED, "unauthorized"))
}

/// Route an authenticated request.
fn dispatch(method: &str, path: &str, query: &str, body: &[u8]) -> Reply {
    let param = |key: &str| query_param(query, key).unwrap_or_default();
    let number = |key: &str| query_param(query, key).and_then(|v| v.parse::<u64>().ok());
    let bad_request = |what: &str| Reply::error(StatusCode::BAD_REQUEST, what);
    match (method, path) {
        ("GET", "/api/status") => Reply::json(sysinfo::json_status()),
        ("GET", "/api/log") => files::kernel_log(),
        ("GET", "/api/fs") => files::read(&param("path"), number("offset").unwrap_or(0)),
        ("POST", "/api/fs") => files::write(&param("path"), number("offset").unwrap_or(0), body),
        ("POST", "/api/fsop") => files::operate(&param("op"), &param("path"), &param("to")),
        ("POST", "/api/shell") => files::shell(&param("cwd"), body),
        ("POST", "/api/kill") => {
            let signal = number("sig").unwrap_or(15) as u32;
            match number("pid").and_then(|p| u32::try_from(p).ok()) {
                Some(pid) if signal == 9 || signal == 15 => {
                    match sysinfo::kill_process(pid, signal) {
                        Ok(()) => Reply::json(String::from(r#"{"ok":true}"#)),
                        Err(errno) => Reply::error(
                            StatusCode::FORBIDDEN,
                            &alloc::format!("kill failed (errno {})", errno),
                        ),
                    }
                }
                _ => bad_request("bad pid or signal"),
            }
        }
        ("POST", "/api/graphics/open") => match number("id").and_then(|i| u32::try_from(i).ok()) {
            Some(sid) => Reply::json(sysinfo::json_graphics_open(sid)),
            None => bad_request("bad id"),
        },
        ("POST", "/api/graphics/close") => match number("id") {
            Some(id) => Reply::json(sysinfo::json_graphics_close(id)),
            None => bad_request("bad id"),
        },
        ("GET", "/api/graphics/info") => match number("id") {
            Some(id) => Reply::json(sysinfo::json_graphics_info(id)),
            None => bad_request("bad id"),
        },
        _ => Reply::error(StatusCode::NOT_FOUND, "not found"),
    }
}

struct Api {
    token: String,
}

impl PathRouterService for Api {
    async fn call_path_router_service<R: Read, W: ResponseWriter<Error = R::Error>>(
        &self,
        _state: &(),
        _parameters: (),
        path: Path<'_>,
        mut request: Request<'_, R>,
        response_writer: W,
    ) -> Result<ResponseSent, W::Error> {
        let method = request.parts.method();
        let path = path.encoded();
        let query = request.parts.query().map_or("", |q| q.0);

        let reply = if method == "GET" && path == "/" {
            Reply::new(
                StatusCode::OK,
                "text/html; charset=utf-8",
                DASHBOARD_HTML.as_bytes().to_vec(),
            )
        } else if method == "GET" && path == "/api/health" {
            Reply::json(String::from(r#"{"status":"ok"}"#))
        } else {
            let provided = request
                .parts
                .headers()
                .get("authorization")
                .and_then(|v| v.as_str().ok())
                .unwrap_or("");
            match authorize(&self.token, provided) {
                Err(reply) => reply,
                Ok(()) => match request.body_connection.body().read_all().await {
                    Ok(body) => dispatch(method, path, query, body),
                    Err(_) => Reply::error(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
                },
            }
        };

        let connection = request.body_connection.finalize().await?;
        Response::new(reply.status, Body(reply.content_type, reply.body))
            .with_headers([
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ])
            .write_to(connection, response_writer)
            .await
    }
}

pub fn build_router(token: String) -> picoserve::Router<impl picoserve::routing::PathRouter> {
    picoserve::Router::from_service(Api { token })
}
