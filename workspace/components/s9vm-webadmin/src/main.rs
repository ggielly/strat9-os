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

//! s9vm-webadmin: plaintext HTTP REST front-end for the s9vm daemon (port 8081).
//!
//! The API, authentication, request limits and the REST guest console relay
//! are documented on the `s9vm_webadmin` crate root.
//!
//! Transport security: this server speaks plain HTTP and the tree ships no
//! TLS stack, so the access token travels in clear text: only expose it on a
//! trusted management network or behind a TLS-terminating proxy. The token is
//! read from `/initfs/s9vm-webadmin.token`, or generated at boot and printed
//! on the console.

extern crate alloc;

mod routes;

use alloc::string::String;
use core::{alloc::Layout, fmt::Write, panic::PanicInfo};
use strat9_syscall::{call, flag::OpenFlags};
use strate_web_admin::{executor, io, net};

const LISTEN_PORT: u16 = 8081;
/// Holds the request head plus the 256-byte body cap.
const HTTP_BUF_SIZE: usize = 16 * 1024;
const TOKEN_PATH: &str = "/initfs/s9vm-webadmin.token";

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
    // one hold the single server for long.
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

/// Blocks until a TCP client is accepted and returns its descriptor.
fn accept(listener: usize) -> usize {
    loop {
        let mut fid = [0u8; 8];
        if matches!(call::read(listener, &mut fid), Ok(8)) {
            let path = alloc::format!("/net/tcp/adopt/{}", u64::from_le_bytes(fid));
            if let Ok(fd) = call::openat(0, &path, OpenFlags::RDWR.bits() as usize, 0) {
                return fd as usize;
            }
        }
        net::sleep_ms(10);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    log("[s9vm-webadmin] Strat9 s9vm Web Admin starting on port 8081\n");

    // Before the listener: opening it blocks until the network is up, and the
    // token must be on the console regardless.
    let app = routes::build_router(access_token());

    // An accept handle keeps listening while a request is served, so the
    // browser's next connection is queued instead of refused.
    let listener = net::open_listener(LISTEN_PORT);
    let mut http_buf = alloc::vec![0u8; HTTP_BUF_SIZE];

    loop {
        let fd = accept(listener);
        executor::block_on(async {
            let socket = io::TcpSocket::new(fd);
            let server = picoserve::Server::custom(&app, io::Strat9Timer, &CONFIG, &mut http_buf);
            if server.serve(socket).await.is_err() {
                log("[s9vm-webadmin] connection error\n");
            }
        });
    }
}
