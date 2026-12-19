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

//! strate-web-admin : plaintext HTTP administration server (port 8080).
//!
//! Transport security: this server speaks plain HTTP and the tree ships no
//! TLS stack.  The admin bearer token and every JSON response travel in
//! clear text, so the service must only be reachable on a trusted management
//! network, or behind a TLS-terminating proxy.  Known gap, documented rather
//! than hidden.
//!
//! Authorization: read-only data endpoints are unauthenticated (they expose
//! no secrets beyond host telemetry) and no longer emit a wildcard CORS
//! header, so browsers on other origins cannot read them.  Mutating
//! endpoints require the admin token, compare it in constant time and share
//! a rate limit.

extern crate alloc;

mod executor;
mod io;
mod net;
mod routes;
mod sysinfo;

use core::{alloc::Layout, fmt::Write, panic::PanicInfo};
use strat9_syscall::call;

const LISTEN_PORT: u16 = 8080;
const HTTP_BUF_SIZE: usize = 8192;

alloc_freelist::define_freelist_brk_allocator!(
    pub struct WebAdminAllocator;
    brk = strat9_syscall::call::brk;
    heap_max = 4 * 1024 * 1024;
);

#[global_allocator]
static ALLOCATOR: WebAdminAllocator = WebAdminAllocator;

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(layout: Layout) -> ! {
    let mut buf = [0u8; 80];
    let n = {
        let mut w = BufWriter::new(&mut buf);
        let _ = write!(
            w,
            "[web-admin] OOM: {} bytes align {}\n",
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
    call::handle_panic("web-admin", info);
}

struct BufWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> BufWriter<'a> {
    /// Creates a new instance.
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    /// Implements len.
    fn len(&self) -> usize {
        self.pos
    }
}

impl core::fmt::Write for BufWriter<'_> {
    /// Writes str.
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

/// Implements log.
pub fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

static CONFIG: picoserve::Config =
    picoserve::Config::const_default().close_connection_after_response();

#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start() -> ! {
    log("[web-admin] Strat9 Web Admin starting on port 8080\n");

    let app = routes::build_router();
    let mut conn_count: u64 = 0;

    loop {
        let fd = net::open_listener(LISTEN_PORT);
        conn_count += 1;

        executor::block_on(async {
            let socket = io::TcpSocket::new(fd);
            let timer = io::Strat9Timer;
            let mut http_buf = [0u8; HTTP_BUF_SIZE];

            let server = picoserve::Server::custom(&app, timer, &CONFIG, &mut http_buf);

            match server.serve(socket).await {
                Ok(info) => {
                    let msg = alloc::format!(
                        "[web-admin] conn #{}: {} reqs\n",
                        conn_count,
                        info.handled_requests_count
                    );
                    log(&msg);
                }
                Err(_) => {
                    log("[web-admin] connection error\n");
                }
            }
        });
    }
}
