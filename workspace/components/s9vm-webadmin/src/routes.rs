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

//! HTTP API and daemon client for `s9vm-webadmin`.
//!
//! The routes are documented in the crate root; this module bridges picoserve
//! to the pure helpers in `s9vm_webadmin` and to the daemon at
//! `/srv/s9vm/vmm`.

use alloc::{format, string::String, vec::Vec};
use core::fmt::Write;
use picoserve::{
    io::Read,
    request::{Path, Request},
    response::{Content, IntoResponse, Response, ResponseWriter, StatusCode},
    routing::PathRouterService,
    ResponseSent,
};
use s9vm_control::{Header, Request as ControlRequest, Response as ControlResponse, VmList, HEADER_LEN, MAX_PAYLOAD};
use s9vm_webadmin::{
    parse_create_name, parse_start_image, route, status_error, Action, ApiError, DASHBOARD_HTML,
    NameError, RouteError, MAX_REQUEST_BODY,
};
use strate_web_admin::{json_escape, net, AuthFailure, RateLimiter};

const DAEMON_PATH: &str = "/srv/s9vm/vmm";
const DAEMON_MSG_TYPE: u32 = 0;
pub(crate) static AUTH: RateLimiter = RateLimiter::new();

pub struct Reply {
    status: StatusCode,
    content_type: &'static str,
    body: Vec<u8>,
}

impl Reply {
    /// Creates a reply with an explicit status, content type and body.
    pub fn new(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
        }
    }

    /// Creates a `200 application/json` reply.
    pub fn json(body: String) -> Self {
        Self::new(StatusCode::OK, "application/json", body.into_bytes())
    }

    /// Creates a plain-text error reply.
    pub fn error(status: StatusCode, message: &str) -> Self {
        Self::new(
            status,
            "text/plain; charset=utf-8",
            message.as_bytes().to_vec(),
        )
    }

    fn api_error(error: ApiError) -> Self {
        Self::error(StatusCode::new(error.status()), error.message())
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
    match AUTH.authorize(token, provided, net::clock_gettime_ns()) {
        Ok(()) => Ok(()),
        Err(AuthFailure::TooManyRequests) => Err(Reply::error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins, retry in 10 s",
        )),
        Err(AuthFailure::Unauthorized) => {
            Err(Reply::error(StatusCode::UNAUTHORIZED, "unauthorized"))
        }
    }
}

pub(crate) fn daemon_request(request: ControlRequest<'_>) -> Result<ControlResponse, ApiError> {
    let mut buf = [0u8; MAX_PAYLOAD];
    let len = request
        .encode(&mut buf)
        .map_err(|_| ApiError::BadGateway)?;
    let reply = net::ipc_call_path(DAEMON_PATH, DAEMON_MSG_TYPE, &buf[..len])
        .ok_or(ApiError::BadGateway)?;
    if reply.payload.len() < HEADER_LEN {
        return Err(ApiError::BadGateway);
    }
    let header =
        Header::decode(&reply.payload[..HEADER_LEN]).map_err(|_| ApiError::BadGateway)?;
    let total = HEADER_LEN + header.payload_len as usize;
    if total > MAX_PAYLOAD || total > reply.payload.len() {
        return Err(ApiError::BadGateway);
    }
    match ControlResponse::decode(&reply.payload[..total]).map_err(|_| ApiError::BadGateway)? {
        ControlResponse::Error { code } => Err(status_error(code)),
        response => Ok(response),
    }
}

/// Sends a raw control frame to the daemon and returns its full reply payload.
///
/// Used by the display relay for the display opcodes not yet exposed by the
/// `s9vm-control` crate. Bounded by the same 2 s IPC timeout as
/// [`daemon_request`].
pub(crate) fn daemon_call_raw(payload: &[u8]) -> Option<Vec<u8>> {
    let reply = net::ipc_call_path(DAEMON_PATH, DAEMON_MSG_TYPE, payload)?;
    Some(reply.payload.to_vec())
}

fn json_vms(list: &VmList) -> String {
    let mut out = String::from(r#"{"vms":["#);
    for (i, entry) in list.entries().iter().enumerate() {
        if i != 0 {
            out.push(',');
        }
        let name = core::str::from_utf8(entry.name()).unwrap_or("");
        let _ = write!(
            out,
            r#"{{"id":{},"name":"{}","state":{},"vcpus":{},"pages":{}}}"#,
            entry.id,
            json_escape(name),
            entry.state,
            entry.vcpu_count,
            entry.mapped_pages
        );
    }
    out.push_str("]}");
    out
}

fn control_reply(result: Result<(), ApiError>) -> Reply {
    match result {
        Ok(()) => Reply::json(String::from(r#"{"ok":true}"#)),
        Err(error) => Reply::api_error(error),
    }
}

fn create_vm(name: &str) -> Result<u64, ApiError> {
    match daemon_request(ControlRequest::Create {
        name: name.as_bytes(),
    })? {
        ControlResponse::Created { id } => Ok(id),
        _ => Err(ApiError::BadGateway),
    }
}

fn control_vm(request: ControlRequest<'_>) -> Result<(), ApiError> {
    match daemon_request(request)? {
        ControlResponse::Ok => Ok(()),
        _ => Err(ApiError::BadGateway),
    }
}

fn dispatch(method: &str, path: &str, query: &str, body: &[u8]) -> Reply {
    let action = match route(method, path) {
        Ok(action) => action,
        Err(RouteError::NotFound) => return Reply::error(StatusCode::NOT_FOUND, "not found"),
        Err(RouteError::MethodNotAllowed) => {
            return Reply::error(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        Err(RouteError::BadId) => return Reply::error(StatusCode::BAD_REQUEST, "bad id"),
    };
    match action {
        Action::Health => Reply::json(String::from(r#"{"status":"ok"}"#)),
        Action::List => match daemon_request(ControlRequest::List) {
            Ok(ControlResponse::List(list)) => Reply::json(json_vms(&list)),
            Ok(_) => Reply::api_error(ApiError::BadGateway),
            Err(error) => Reply::api_error(error),
        },
        Action::Create => {
            let name = match parse_create_name(query, body) {
                Ok(name) => name,
                Err(NameError::TooLarge) => {
                    return Reply::error(StatusCode::PAYLOAD_TOO_LARGE, "body too large")
                }
                Err(NameError::Invalid) => {
                    return Reply::error(StatusCode::BAD_REQUEST, "invalid name")
                }
            };
            match create_vm(&name) {
                Ok(id) => Reply::new(
                    StatusCode::CREATED,
                    "application/json",
                    format!(r#"{{"id":{}}}"#, id).into_bytes(),
                ),
                Err(error) => Reply::api_error(error),
            }
        }
        Action::Start(id) => {
            let image = match parse_start_image(query) {
                Ok(image) => image,
                Err(NameError::TooLarge) | Err(NameError::Invalid) => {
                    return Reply::error(StatusCode::BAD_REQUEST, "invalid image")
                }
            };
            control_reply(control_vm(ControlRequest::Start {
                id,
                image: image.as_bytes(),
            }))
        }
        Action::Pause(id) => control_reply(control_vm(ControlRequest::Pause { id })),
        Action::Resume(id) => control_reply(control_vm(ControlRequest::Resume { id })),
        Action::Destroy(id) => control_reply(control_vm(ControlRequest::Destroy { id })),
        Action::ConsoleRead(id) => match daemon_request(ControlRequest::ConsoleRead { id }) {
            Ok(ControlResponse::ConsoleData { len, bytes }) => Reply::new(
                StatusCode::OK,
                "application/octet-stream",
                bytes[..len as usize].to_vec(),
            ),
            Ok(_) => Reply::api_error(ApiError::BadGateway),
            Err(error) => Reply::api_error(error),
        },
        Action::DisplayWs(_) => {
            Reply::error(StatusCode::new(426), "websocket upgrade required")
        }
        Action::ConsoleWrite(id) => match daemon_request(ControlRequest::ConsoleWrite {
            id,
            bytes: body,
        }) {
            Ok(ControlResponse::ConsoleWritten { accepted }) => {
                Reply::json(format!(r#"{{"written":{}}}"#, accepted))
            }
            Ok(_) => Reply::api_error(ApiError::BadGateway),
            Err(error) => Reply::api_error(error),
        },
    }
}

struct Api {
    token: &'static str,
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
                Ok(()) => {
                    if request.body_connection.content_length() > MAX_REQUEST_BODY {
                        Reply::error(StatusCode::PAYLOAD_TOO_LARGE, "body too large")
                    } else {
                        match request.body_connection.body().read_all().await {
                            Ok(body) => dispatch(method, path, query, body),
                            Err(_) => {
                                Reply::error(StatusCode::PAYLOAD_TOO_LARGE, "body too large")
                            }
                        }
                    }
                }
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

/// Builds the HTTP router with the given access token.
pub fn build_router(token: &'static str) -> picoserve::Router<impl picoserve::routing::PathRouter> {
    picoserve::Router::from_service(Api { token })
}
