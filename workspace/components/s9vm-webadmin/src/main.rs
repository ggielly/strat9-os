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

#![no_std]
#![no_main]
#![feature(alloc_error_handler)]
#![recursion_limit = "512"]

//! s9vm-webadmin: HTTP REST and WebSocket console front-end for the s9vm
//! daemon (port 8081).
//!
//! Up to [`MAX_CONCURRENT_CLIENTS`] connections are served cooperatively
//! without threads. `GET /` serves the public VM management dashboard page,
//! and REST routes and authentication are documented on the `s9vm_webadmin`
//! crate root; `GET /api/vms/<id>/console/ws` upgrades to a WebSocket whose
//! first data frame carries the raw access token, allows one socket per VM,
//! and polls console output every 20 ms. `GET /api/vms/<id>/display/ws` uses
//! the same first-frame auth for the graphical text/VBE display (v1: x86 BIOS
//! guests only; Windows/UEFI/OVMF out of scope).
//!
//! Transport security: this server speaks plain HTTP and WebSocket without
//! TLS, so the access token travels in clear text: only expose it on a
//! trusted management network or behind a TLS-terminating proxy. The token is
//! read from `/initfs/s9vm-webadmin.token`, or generated at boot and printed
//! on the console.

extern crate alloc;

mod display_session;
mod routes;
mod ws_session;

use alloc::{boxed::Box, string::String};
use core::{
    alloc::Layout,
    fmt::Write,
    future::Future,
    panic::PanicInfo,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use s9vm_webadmin::ws;
use strat9_syscall::{call, flag::OpenFlags};
use strate_web_admin::{io, net};

const LISTEN_PORT: u16 = 8081;
/// Holds the request head plus the 256-byte body cap.
const HTTP_BUF_SIZE: usize = 16 * 1024;
const TOKEN_PATH: &str = "/initfs/s9vm-webadmin.token";
/// Fixed cooperative client capacity.
pub(crate) const MAX_CONCURRENT_CLIENTS: usize = 4;
/// Heap buffer for request-line/header sniffing and WebSocket leftovers.
const REQUEST_BUF_SIZE: usize = 4096;
const REQUEST_READ_TIMEOUT_NS: u64 = 2_000_000_000;
const WS_HEADER_TIMEOUT_NS: u64 = 3_000_000_000;
const WRITE_TIMEOUT_NS: u64 = 5_000_000_000;
pub(crate) const EAGAIN: usize = 11;

const HTTP_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HTTP_426: &[u8] =
    b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

alloc_freelist::define_freelist_brk_allocator!(
    pub struct S9vmWebAdminAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 4 * 1024 * 1024;
);

#[global_allocator]
static ALLOCATOR: S9vmWebAdminAllocator = S9vmWebAdminAllocator;

#[alloc_error_handler]
/// Logs an allocation failure and exits.
fn alloc_error(layout: Layout) -> ! {
    let mut buf = [0u8; 80];
    let n = {
        let mut w = BufWriter::new(&mut buf);
        let _ = write!(
            w,
            "[s9vm-webadmin] OOM: {} bytes align {}\n",
            layout.size(),
            layout.align()
        );
        w.len()
    };
    let _ = call::debug_log(&buf[..n]);
    call::exit(12)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("s9vm-webadmin", info);
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn len(&self) -> usize {
        self.pos
    }
}

impl core::fmt::Write for BufWriter<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

static CONFIG: picoserve::Config = picoserve::Config::new(picoserve::Timeouts {
    // Browsers open spare connections that never send anything; do not let
    // one hold a slot for long.
    start_read_request: picoserve::time::Duration::from_secs(2),
    ..picoserve::Timeouts::const_default()
})
.close_connection_after_response();

/// Reads the configured token, else generates a random one printed on the console.
fn access_token() -> String {
    let configured = net::read_file_text(TOKEN_PATH);
    if !configured.trim().is_empty() {
        return String::from(configured.trim());
    }
    let mut raw = [0u8; 16];
    if !matches!(call::getrandom(&mut raw, 0), Ok(16)) {
        log("[s9vm-webadmin] no entropy: logins disabled\n");
        return String::new();
    }
    let mut token = String::new();
    for b in raw {
        let _ = write!(token, "{:02x}", b);
    }
    log(&alloc::format!("[s9vm-webadmin] access token: {}\n", token));
    token
}

/// One-shot yield returning `Poll::Pending` to the cooperative master loop.
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

pub(crate) async fn yield_once() {
    YieldOnce(false).await;
}

/// Writes all bytes, yielding on EAGAIN; fails after [`WRITE_TIMEOUT_NS`]
/// without progress.
pub(crate) async fn write_all(fd: usize, mut data: &[u8]) -> bool {
    let mut deadline = net::clock_gettime_ns().saturating_add(WRITE_TIMEOUT_NS);
    while !data.is_empty() {
        match call::write(fd, data) {
            Ok(0) => return false,
            Ok(n) if n <= data.len() => {
                data = &data[n..];
                deadline = net::clock_gettime_ns().saturating_add(WRITE_TIMEOUT_NS);
            }
            Ok(_) => return false,
            Err(error) if error.to_errno() == EAGAIN => {
                if net::clock_gettime_ns() >= deadline {
                    return false;
                }
                yield_once().await;
            }
            Err(_) => return false,
        }
    }
    true
}

/// Non-blocking picoserve timer that yields instead of spinning or sleeping.
struct S9vmTimer;

fn duration_ns(duration: picoserve::time::Duration) -> u64 {
    duration.as_millis().saturating_mul(1_000_000)
}

impl picoserve::time::Timer<io::Strat9Runtime> for S9vmTimer {
    async fn delay(&self, duration: picoserve::time::Duration) {
        let deadline = net::clock_gettime_ns().saturating_add(duration_ns(duration));
        while net::clock_gettime_ns() < deadline {
            yield_once().await;
        }
    }

    async fn run_with_timeout<F: Future>(
        &self,
        duration: picoserve::time::Duration,
        future: F,
    ) -> Result<F::Output, picoserve::time::TimeoutError> {
        let deadline = net::clock_gettime_ns().saturating_add(duration_ns(duration));
        let mut future = core::pin::pin!(future);
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            match future.as_mut().poll(&mut cx) {
                Poll::Ready(output) => return Ok(output),
                Poll::Pending => {
                    if net::clock_gettime_ns() >= deadline {
                        return Err(picoserve::time::TimeoutError);
                    }
                    yield_once().await;
                }
            }
        }
    }
}

/// Replays sniffed bytes before delegating to the real TCP read half.
struct ReplaySocket<'a> {
    fd: usize,
    prefix: &'a [u8],
}

struct ReplayReadHalf<'a> {
    prefix: &'a [u8],
    pos: usize,
    inner: io::TcpReadHalf,
}

impl embedded_io_async::ErrorType for ReplayReadHalf<'_> {
    type Error = io::IoError;
}

impl embedded_io_async::Read for ReplayReadHalf<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, io::IoError> {
        if self.pos < self.prefix.len() {
            let n = core::cmp::min(self.prefix.len() - self.pos, buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        embedded_io_async::Read::read(&mut self.inner, buf).await
    }
}

impl<'p> picoserve::io::Socket<io::Strat9Runtime> for ReplaySocket<'p> {
    type Error = io::IoError;
    type ReadHalf<'a>
        = ReplayReadHalf<'a>
    where
        Self: 'a;
    type WriteHalf<'a>
        = io::TcpWriteHalf
    where
        Self: 'a;

    fn split(&mut self) -> (Self::ReadHalf<'_>, Self::WriteHalf<'_>) {
        let mut inner = io::TcpSocket::new(self.fd);
        let (read_half, write_half) =
            <io::TcpSocket as picoserve::io::Socket<io::Strat9Runtime>>::split(&mut inner);
        (
            ReplayReadHalf {
                prefix: self.prefix,
                pos: 0,
                inner: read_half,
            },
            write_half,
        )
    }

    // The connection task's CloseFd owns the descriptor.
    async fn abort<T: picoserve::time::Timer<io::Strat9Runtime>>(
        self,
        _timeouts: &picoserve::Timeouts,
        _timer: &mut T,
    ) -> Result<(), picoserve::Error<io::IoError>> {
        Ok(())
    }

    async fn shutdown<T: picoserve::time::Timer<io::Strat9Runtime>>(
        self,
        _timeouts: &picoserve::Timeouts,
        _timer: &mut T,
    ) -> Result<(), picoserve::Error<io::IoError>> {
        Ok(())
    }
}

enum SniffError {
    Closed,
    Oversize,
    Timeout,
}

enum Fill {
    Progress,
    WouldBlock,
    Closed,
}

fn read_into(fd: usize, buf: &mut [u8], len: &mut usize) -> Fill {
    if *len >= buf.len() {
        return Fill::Closed;
    }
    match call::read(fd, &mut buf[*len..]) {
        Ok(0) => Fill::Closed,
        Ok(n) if n <= buf.len() - *len => {
            *len += n;
            if n == 0 {
                Fill::Closed
            } else {
                Fill::Progress
            }
        }
        Ok(_) => Fill::Closed,
        Err(error) if error.to_errno() == EAGAIN => Fill::WouldBlock,
        Err(_) => Fill::Closed,
    }
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn read_until(
    fd: usize,
    buf: &mut [u8],
    len: &mut usize,
    deadline: u64,
    double_crlf: bool,
) -> Result<usize, SniffError> {
    loop {
        let found = if double_crlf {
            find_header_end(&buf[..*len])
        } else {
            find_crlf(&buf[..*len])
        };
        if let Some(pos) = found {
            return Ok(pos);
        }
        if *len >= buf.len() {
            return Err(SniffError::Oversize);
        }
        if net::clock_gettime_ns() >= deadline {
            return Err(SniffError::Timeout);
        }
        match read_into(fd, buf, len) {
            Fill::Progress => {}
            Fill::WouldBlock => {
                if net::clock_gettime_ns() >= deadline {
                    return Err(SniffError::Timeout);
                }
                yield_once().await;
            }
            Fill::Closed => return Err(SniffError::Closed),
        }
    }
}

struct CloseFd(usize);

impl Drop for CloseFd {
    fn drop(&mut self) {
        let _ = call::close(self.0);
    }
}

async fn handle_connection(fd: usize, token: &'static str) {
    let _close = CloseFd(fd);
    let mut buf = alloc::vec![0u8; REQUEST_BUF_SIZE];
    let mut len = 0usize;
    let started = net::clock_gettime_ns();
    let deadline = started.saturating_add(REQUEST_READ_TIMEOUT_NS);
    let first_line_end = match read_until(fd, &mut buf, &mut len, deadline, false).await {
        Ok(pos) => pos,
        Err(_) => return,
    };
    let line = core::str::from_utf8(&buf[..first_line_end]).unwrap_or("");
    let ws_target = if let Some(id) = ws::ws_console_id(line) {
        Some((id, false))
    } else {
        ws::ws_display_id(line).map(|id| (id, true))
    };
    let Some((id, is_display)) = ws_target else {
        let app = routes::build_router(token);
        let mut http_buf = alloc::vec![0u8; HTTP_BUF_SIZE];
        let socket = ReplaySocket {
            fd,
            prefix: &buf[..len],
        };
        let server = picoserve::Server::custom(&app, S9vmTimer, &CONFIG, &mut http_buf);
        if server.serve(socket).await.is_err() {
            log("[s9vm-webadmin] connection error\n");
        }
        return;
    };

    let header_deadline = started.saturating_add(WS_HEADER_TIMEOUT_NS);
    let header_end = match read_until(fd, &mut buf, &mut len, header_deadline, true).await {
        Ok(pos) => pos,
        Err(SniffError::Closed) => return,
        Err(_) => {
            let _ = write_all(fd, HTTP_400).await;
            return;
        }
    };
    let accept = match ws::websocket_accept(&buf[..header_end]) {
        Ok(accept) => accept,
        Err(ws::HandshakeError::UnsupportedVersion) => {
            let _ = write_all(fd, HTTP_426).await;
            return;
        }
        Err(_) => {
            let _ = write_all(fd, HTTP_400).await;
            return;
        }
    };
    let response = alloc::format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
        accept
    );
    if !write_all(fd, response.as_bytes()).await {
        return;
    }
    if is_display {
        display_session::run(fd, id, token, &buf[header_end..len]).await;
    } else {
        ws_session::run(fd, id, token, &buf[header_end..len]).await;
    }
}

/// Non-blocking single accept attempt; excess clients stay in the backlog.
fn try_accept(listener: usize) -> Option<usize> {
    let mut fid = [0u8; 8];
    if !matches!(call::read(listener, &mut fid), Ok(8)) {
        return None;
    }
    let path = alloc::format!("/net/tcp/adopt/{}", u64::from_le_bytes(fid));
    match call::openat(0, &path, OpenFlags::RDWR.bits() as usize, 0) {
        Ok(fd) => Some(fd as usize),
        Err(_) => None,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    log("[s9vm-webadmin] Strat9 s9vm Web Admin starting on port 8081\n");

    // Before the listener: opening it blocks until the network is up, and the
    // token must be on the console regardless.
    let token: &'static str = Box::leak(access_token().into_boxed_str());
    let listener = net::open_listener(LISTEN_PORT);

    let mut slots: [Option<Pin<Box<dyn Future<Output = ()>>>>; MAX_CONCURRENT_CLIENTS] =
        core::array::from_fn(|_| None);
    loop {
        let mut progressed = false;
        for slot in slots.iter_mut() {
            if let Some(future) = slot {
                let mut cx = Context::from_waker(Waker::noop());
                if future.as_mut().poll(&mut cx).is_ready() {
                    *slot = None;
                    progressed = true;
                }
            }
        }
        if let Some(index) = slots.iter().position(|slot| slot.is_none()) {
            if let Some(fd) = try_accept(listener) {
                slots[index] = Some(Box::pin(handle_connection(fd, token)));
                progressed = true;
            }
        }
        if !progressed {
            net::sleep_ms(1);
        }
    }
}
