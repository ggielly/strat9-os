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

//! s9vm-console: userspace front-end of the s9vm virtualization subsystem.
//!
//! The component lists worlds and controls them through the `/srv/s9vm/vmm`
//! daemon, reads the `/dev/vmm` diagnostic scheme, mirrors the guest console
//! and exposes one management action:
//!
//! 1. connect to the `/srv/s9vm/vmm` daemon and send a `LIST` request (the
//!    daemon is the authoritative source for world listing and control);
//! 2. print the snapshot of the first world found: `/dev/vmm/<id>/info`,
//!    `/dev/vmm/<id>/stats`, `/dev/vmm/<id>/timing` (exit counters and
//!    latencies in TSC cycles), `/dev/vmm/<id>/vcpus` (per-vCPU state) and
//!    `/dev/vmm/<id>/exits`; `/dev/vmm-net/<id>/info` (device, MAC, link
//!    status) is shown when the network mirror exposes that world. A missing
//!    snapshot file is reported as `not available` instead of being fatal,
//!    because those files are produced by the kernel side and may lag behind
//!    this component;
//! 3. attach to `/dev/vmm/<id>/console` and relay bytes in both directions:
//!    guest output to stdout (file descriptor 1, backed by `/dev/console`),
//!    keyboard input to the console file. The console descriptor is opened
//!    with `O_NONBLOCK`: `EAGAIN` means "nothing to do right now", so the loop
//!    yields and retries instead of blocking;
//! 4. on demand, send `PAUSE` then `RESUME` requests to the daemon (see
//!    "Key bindings" below).
//!
//! # Key bindings
//!
//! While the console is attached, the keyboard byte `p` (0x70) or Ctrl-P
//! (0x10) is **not** forwarded to the guest: it sends a `PAUSE` request
//! immediately followed by a `RESUME` request to the daemon. This short
//! management pulse lets an operator observe the world suspended and running
//! again without stopping the relay. The mapping is deliberately a single
//! byte so it works on the decoded `inputd` text stream. If the daemon is
//! unavailable or refuses the command, the failure is reported on stdout and
//! the relay continues: it is never fatal and never changes the exit code.
//!
//! Every other byte is forwarded unchanged to the guest console. Ctrl-D in the
//! decoded text stream detaches and exits with code 0.
//!
//! # Control protocol
//!
//! Requests and responses use the `s9vm-control` wire protocol over IPC:
//! a 12-byte header followed by the payload. The console only uses `LIST`,
//! `PAUSE` and `RESUME`; lifecycle operations stay with the daemon API.
//!
//! # Input
//!
//! Input comes from `inputd` via `input-client`: only `INPUT_EVENT_TEXT`
//! records are consumed (control bytes such as `p`, Ctrl-P and Ctrl-D arrive
//! inside the decoded text). The client is opened with a retry loop because
//! `inputd` may start after this component. The component no longer opens any
//! `/dev/input/*` device. No extra syscall is added.
//!
//! Focus: this component deliberately does **not** call `request_focus()`,
//! neither at startup nor on attach. It must never steal focus from the rescue
//! console; it keeps receiving text only while the server focuses it (i.e.
//! while it is the default first subscriber). There is no separate
//! "VM console active" point that would justify taking focus.
//!
//! # Exit codes
//!
//! | Code | Meaning                                                      |
//! |------|--------------------------------------------------------------|
//! | 0    | clean shutdown: Ctrl-D detached from the console               |
//! | 1    | `/srv/s9vm/vmm` daemon unavailable or listing failed           |
//! | 2    | no world listed by the daemon                                  |
//! | 3    | console attachment failed, or the world disappeared           |
//! | 4    | fatal console I/O error                                       |
//!
//! Control-pulse failures are reported on stdout only; they do not change the
//! exit code of an otherwise healthy relay.

#![no_std]
#![no_main]

use core::{
    fmt::{self, Write as _},
    panic::PanicInfo,
};
use input_client::{Client, Poll};
use input_protocol::{INPUT_EVENT_TEXT, INPUT_TEXT_LEN};
use s9vm_control::{Header, Request, Response, HEADER_LEN, MAX_PAYLOAD};
use strat9_syscall::{
    call,
    data::{IpcMessage, TimeSpec},
    error::Error,
    flag,
};

/// IPC path served by the s9vm control daemon.
const DAEMON_PATH: &[u8] = b"/srv/s9vm/vmm";
/// Keyboard byte that triggers the pause/resume management pulse.
const KEY_CONTROL_PULSE: u8 = b'p';
/// Ctrl-P alternative for the management pulse.
const KEY_CONTROL_PULSE_CTRL: u8 = 0x10;
/// Ctrl-D: detach from the guest console and exit cleanly.
const KEY_DETACH: u8 = 0x04;

/// File descriptor of the component stdout (bound to `/dev/console`).
const STDOUT_FD: usize = 1;

/// Clean shutdown (detached with Ctrl-D).
const EXIT_OK: usize = 0;
/// `/dev/vmm` scheme or its base files are unavailable.
const EXIT_VMM_UNAVAILABLE: usize = 1;
/// No world is listed by the scheme.
const EXIT_NO_WORLD: usize = 2;
/// Console file cannot be opened, or the world vanished while attached.
const EXIT_CONSOLE_UNAVAILABLE: usize = 3;
/// Non-recoverable console I/O error.
const EXIT_IO_ERROR: usize = 4;

/// Maximum size of a scheme snapshot read into memory (stack buffer).
const SNAPSHOT_MAX: usize = 4096;
/// Size of one console-output chunk.
const IO_CHUNK: usize = 512;
/// Idle sleep between two polling rounds, in milliseconds.
const IDLE_SLEEP_MS: u64 = 10;
/// Bound on consecutive retryable errors before a read/write gives up.
const MAX_RETRIES: u32 = 4096;
/// Bound on connection attempts while the daemon finishes its self-test.
const DAEMON_CONNECT_RETRIES: u32 = 512;

// ---------------------------------------------------------------------------
// Small formatting helpers (no allocation)
// ---------------------------------------------------------------------------

/// Writes raw bytes to `fd`, retrying on `EAGAIN`/`EINTR`.
///
/// The retry budget is bounded so a stalled peer cannot wedge the component.
fn write_all(fd: usize, mut data: &[u8]) -> Result<(), Error> {
    let mut retries = 0u32;
    while !data.is_empty() {
        match call::write(fd, data) {
            Ok(0) => return Err(Error::IoError),
            Ok(written) => {
                data = &data[written..];
                retries = 0;
            }
            Err(error) if error.is_retryable() => {
                retries += 1;
                if retries > MAX_RETRIES {
                    return Err(error);
                }
                let _ = call::sched_yield();
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Fixed-size UTF-8 text buffer used to build dynamic paths and labels.
struct TextBuf {
    buf: [u8; 128],
    len: usize,
}

impl TextBuf {
    /// Creates an empty buffer.
    fn new() -> Self {
        Self {
            buf: [0u8; 128],
            len: 0,
        }
    }

    /// Returns the valid content as a string slice.
    fn as_str(&self) -> &str {
        // SAFETY: only complete `str` slices are appended through `write_str`
        // of `core::fmt::Write`, so the bytes are valid UTF-8.
        unsafe { core::str::from_utf8_unchecked(&self.buf[..self.len]) }
    }
}

impl fmt::Write for TextBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

/// Stdout writer: every formatted fragment is forwarded to file descriptor 1.
struct Stdout;

impl fmt::Write for Stdout {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_all(STDOUT_FD, s.as_bytes()).map_err(|_| fmt::Error)
    }
}

/// Returns a stdout writer.
fn out() -> Stdout {
    Stdout
}

/// Sleeps for `milliseconds` without requiring an allocator.
fn sleep_ms(milliseconds: u64) {
    let request = TimeSpec {
        tv_sec: (milliseconds / 1000) as i64,
        tv_nsec: ((milliseconds % 1000) * 1_000_000) as i64,
    };
    let mut remaining = TimeSpec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if call::nanosleep(&request, &mut remaining).is_err() {
        let _ = call::sched_yield();
    }
}

// ---------------------------------------------------------------------------
// Scheme access
// ---------------------------------------------------------------------------

/// Reads a whole scheme snapshot into `buf`.
///
/// Returns the number of bytes read. `EAGAIN`/`EINTR` are retried a bounded
/// number of times because scheme files are snapshots, not blocking streams.
fn read_snapshot(path: &str, buf: &mut [u8]) -> Result<usize, Error> {
    let fd = call::open(path, flag::O_RDONLY)?;
    let mut total = 0usize;
    let mut retries = 0u32;
    let result = loop {
        if total == buf.len() {
            break Ok(total);
        }
        match call::read(fd, &mut buf[total..]) {
            Ok(0) => break Ok(total),
            Ok(count) => {
                total += count;
                retries = 0;
            }
            Err(error) if error.is_retryable() => {
                retries += 1;
                if retries > MAX_RETRIES {
                    break Err(Error::TimedOut);
                }
                let _ = call::sched_yield();
            }
            Err(error) => break Err(error),
        }
    };
    let _ = call::close(fd);
    result
}

/// Prints a scheme snapshot under a readable title.
///
/// A missing file is not an error: the kernel side may expose it later, so the
/// component reports `not available` and keeps going.
///
/// Returns `true` when the snapshot existed and was printed.
fn dump_snapshot(title: &str, path: &str) -> bool {
    let mut output = out();
    let mut buf = [0u8; SNAPSHOT_MAX];
    match read_snapshot(path, &mut buf) {
        Ok(count) => {
            let text = core::str::from_utf8(&buf[..count]).unwrap_or("<non-utf8>");
            let _ = writeln!(output, "--- {title}: {path} ---");
            let _ = output.write_str(text);
            if count == 0 || !text.ends_with('\n') {
                let _ = output.write_str("\n");
            }
            true
        }
        Err(Error::NotFound) => {
            let _ = writeln!(output, "--- {title}: {path} -> not available ---");
            false
        }
        Err(error) => {
            let _ = writeln!(
                output,
                "--- {title}: {path} -> unavailable ({}) ---",
                error.name()
            );
            false
        }
    }
}

/// Failure while talking to the s9vm control daemon.
enum DaemonError {
    /// Transport or syscall error.
    Ipc(Error),
    /// The daemon answered with an explicit protocol error.
    Status,
    /// Malformed request or response.
    Protocol,
}

impl DaemonError {
    /// Short reason used in logs.
    fn name(&self) -> &'static str {
        match self {
            Self::Ipc(error) => error.name(),
            Self::Status => "daemon error",
            Self::Protocol => "protocol error",
        }
    }
}

/// Connects to the s9vm control daemon, retrying while it finishes its self-test.
///
/// The daemon binds `/srv/s9vm/vmm` only after its self-test, so `NotFound`
/// (and a vanishing port) are retried for a bounded time with a yield. Other
/// errors, or an exhausted budget, are reported to the caller.
fn open_daemon() -> Result<usize, DaemonError> {
    let mut logged = false;
    let mut retries = 0u32;
    loop {
        match call::ipc_connect(DAEMON_PATH) {
            Ok(port) => return Ok(port),
            Err(error)
                if matches!(
                    error,
                    Error::NotFound | Error::BadHandle | Error::Interrupted | Error::Again
                ) =>
            {
                if retries >= DAEMON_CONNECT_RETRIES {
                    return Err(DaemonError::Ipc(error));
                }
                if !logged {
                    let _ = writeln!(
                        out(),
                        "[s9vm-console] waiting for s9vm daemon (/srv/s9vm/vmm)..."
                    );
                    logged = true;
                }
                retries += 1;
                sleep_ms(IDLE_SLEEP_MS);
            }
            Err(error) => return Err(DaemonError::Ipc(error)),
        }
    }
}

/// Sends one protocol request to the daemon and decodes its response.
fn daemon_request(port: usize, request: Request<'_>) -> Result<Response, DaemonError> {
    let mut msg = IpcMessage::new(0);
    request
        .encode(&mut msg.payload)
        .map_err(|_| DaemonError::Protocol)?;
    call::ipc_call(port, &mut msg).map_err(DaemonError::Ipc)?;
    if msg.msg_type != IpcMessage::REPLY_MSG_TYPE {
        return Err(DaemonError::Protocol);
    }
    let header = Header::decode(&msg.payload[..HEADER_LEN]).map_err(|_| DaemonError::Protocol)?;
    let total = HEADER_LEN + header.payload_len as usize;
    if total > MAX_PAYLOAD || total > msg.payload.len() {
        return Err(DaemonError::Protocol);
    }
    Response::decode(&msg.payload[..total]).map_err(|_| DaemonError::Protocol)
}

/// Requests the world list from the daemon.
fn daemon_list(port: usize) -> Result<s9vm_control::VmList, DaemonError> {
    match daemon_request(port, Request::List)? {
        Response::List(list) => Ok(list),
        Response::Error { .. } => Err(DaemonError::Status),
        _ => Err(DaemonError::Protocol),
    }
}

/// Sends one control request expected to return `Response::Ok`.
fn daemon_control(port: usize, request: Request<'_>) -> Result<(), DaemonError> {
    match daemon_request(port, request)? {
        Response::Ok => Ok(()),
        Response::Error { .. } => Err(DaemonError::Status),
        _ => Err(DaemonError::Protocol),
    }
}

/// Builds `/dev/vmm/<id>/console` into `buffer`.
fn console_path(id: u64, buffer: &mut TextBuf) -> bool {
    write!(buffer, "/dev/vmm/{id}/console").is_ok()
}

/// Prints one `/dev/vmm/<id>/<leaf>` snapshot.
///
/// Building the path cannot realistically fail (the buffer is larger than any
/// `<id>`); a failure is silently ignored as "nothing to display".
fn dump_world_file(world_id: u64, leaf: &str, title: &str) {
    let mut path = TextBuf::new();
    if write!(&mut path, "/dev/vmm/{world_id}/{leaf}").is_ok() {
        dump_snapshot(title, path.as_str());
    }
}

/// Sends one `PAUSE` + `RESUME` pulse to the control daemon.
///
/// The action is best-effort: a daemon refusal or transport failure is
/// reported on stdout and never aborts the console relay.
fn control_pulse(port: usize, world_id: u64) {
    let mut output = out();
    let paused = daemon_control(port, Request::Pause { id: world_id });
    if let Err(error) = paused {
        let _ = writeln!(
            output,
            "[s9vm-console] control: pause failed ({})",
            error.name()
        );
        return;
    }
    match daemon_control(port, Request::Resume { id: world_id }) {
        Ok(()) => {
            let _ = writeln!(output, "[s9vm-console] control: pause/resume pulse sent");
        }
        Err(error) => {
            let _ = writeln!(
                output,
                "[s9vm-console] control: resume failed ({})",
                error.name()
            );
        }
    }
}

/// Subscribes to `inputd`, retrying until it is up.
///
/// `inputd` may be started after this component; the retry is unbounded but
/// yields the CPU between attempts so it never spins. No focus is requested:
/// see the module docs.
fn open_input() -> Client {
    let mut logged = false;
    loop {
        if let Some(client) = Client::open(1) {
            return client;
        }
        if !logged {
            let _ = writeln!(out(), "[s9vm-console] waiting for inputd (/srv/input)...");
            logged = true;
        }
        sleep_ms(IDLE_SLEEP_MS);
    }
}

// ---------------------------------------------------------------------------
// Main logic
// ---------------------------------------------------------------------------

/// Prints the static banner with the exit-code contract.
fn print_banner() {
    let mut output = out();
    let _ = writeln!(
        output,
        "============================================================"
    );
    let _ = writeln!(output, "[s9vm-console] strat9-os: s9vm world console");
    let _ = writeln!(
        output,
        "[s9vm-console] keys: 'p' or Ctrl-P = pause/resume pulse (daemon); \
         Ctrl-D = detach"
    );
    let _ = writeln!(
        output,
        "[s9vm-console] snapshots: info, stats, timing, vcpus, exits, vmm-net info"
    );
    let _ = writeln!(
        output,
        "[s9vm-console] exit codes: 0=stdin EOF, 1=daemon unavailable, \
         2=no world, 3=console unavailable, 4=console I/O error"
    );
    let _ = writeln!(
        output,
        "============================================================"
    );
}

/// Runs the component and returns its documented exit code.
fn run() -> usize {
    print_banner();

    let mut output = out();

    // 1. Connect to the daemon and list worlds. The daemon is the source of
    //    truth for the world list.
    let port = match open_daemon() {
        Ok(port) => port,
        Err(error) => {
            let _ = writeln!(
                output,
                "[s9vm-console] /srv/s9vm/vmm unavailable ({})",
                error.name()
            );
            return EXIT_VMM_UNAVAILABLE;
        }
    };
    let worlds = match daemon_list(port) {
        Ok(list) => list,
        Err(error) => {
            let _ = writeln!(
                output,
                "[s9vm-console] cannot list worlds ({})",
                error.name()
            );
            return EXIT_VMM_UNAVAILABLE;
        }
    };
    let _ = writeln!(output, "--- worlds: /srv/s9vm/vmm ---");
    for entry in worlds.entries() {
        let name = core::str::from_utf8(entry.name()).unwrap_or("<non-utf8>");
        let _ = writeln!(
            output,
            "world {} name={} state={} vcpus={} pages={}",
            entry.id, name, entry.state, entry.vcpu_count, entry.mapped_pages
        );
    }

    let world_id = match worlds.entries().first() {
        Some(entry) => entry.id,
        None => {
            let _ = writeln!(output, "[s9vm-console] no world available");
            return EXIT_NO_WORLD;
        }
    };
    let _ = writeln!(output, "[s9vm-console] selected world {world_id}");

    // 3. Diagnostic snapshots. Files may not exist yet: keep going. Order is
    //    stable for humans: identity, counters, timing, vCPUs, exit queue and
    //    finally the guest network identity when the network mirror is mounted.
    dump_world_file(world_id, "info", "world");
    dump_world_file(world_id, "stats", "stats");
    dump_world_file(world_id, "timing", "timing");
    dump_world_file(world_id, "vcpus", "vcpus");
    dump_world_file(world_id, "exits", "exits");
    let mut net_path = TextBuf::new();
    if write!(&mut net_path, "/dev/vmm-net/{world_id}/info").is_ok() {
        dump_snapshot("net", net_path.as_str());
    }

    // 4. Console relay.
    let mut console = TextBuf::new();
    if !console_path(world_id, &mut console) {
        let _ = writeln!(output, "[s9vm-console] console path too long");
        return EXIT_CONSOLE_UNAVAILABLE;
    }
    let console_path = console.as_str();
    let console_fd = match call::open(console_path, flag::O_RDWR | flag::O_NONBLOCK) {
        Ok(fd) => fd,
        Err(Error::NotFound) => {
            let _ = writeln!(
                output,
                "[s9vm-console] {console_path} not available: cannot attach to world {world_id}"
            );
            return EXIT_CONSOLE_UNAVAILABLE;
        }
        Err(error) => {
            let _ = writeln!(
                output,
                "[s9vm-console] cannot open {console_path} ({})",
                error.name()
            );
            return EXIT_CONSOLE_UNAVAILABLE;
        }
    };
    let mut input = open_input();
    let _ = writeln!(
        output,
        "[s9vm-console] attached to world {world_id} ({console_path}); input: inputd"
    );
    let _ = writeln!(
        output,
        "[s9vm-console] press 'p' or Ctrl-P for a pause/resume pulse, Ctrl-D to detach"
    );

    let mut console_buf = [0u8; IO_CHUNK];
    loop {
        let mut activity = false;

        // Guest console output -> component stdout.
        match call::read(console_fd, &mut console_buf) {
            Ok(0) => {}
            Ok(count) => {
                activity = true;
                if let Err(error) = write_all(STDOUT_FD, &console_buf[..count]) {
                    let _ = writeln!(
                        output,
                        "[s9vm-console] stdout write failed ({})",
                        error.name()
                    );
                    return EXIT_IO_ERROR;
                }
            }
            Err(error) if error.is_retryable() => {}
            Err(Error::NotFound) => {
                let _ = writeln!(output, "[s9vm-console] world {world_id} disappeared");
                return EXIT_CONSOLE_UNAVAILABLE;
            }
            Err(error) => {
                let _ = writeln!(
                    output,
                    "[s9vm-console] console read failed ({})",
                    error.name()
                );
                return EXIT_IO_ERROR;
            }
        }

        // Keyboard input -> guest console. Only TEXT records carry bytes;
        // KEY/pointer records are ignored.
        loop {
            match input.poll() {
                Poll::Batch(batch) => {
                    activity = true;
                    for record in batch.records() {
                        if record.event.event_type != INPUT_EVENT_TEXT {
                            continue;
                        }
                        let len = (record.event.value.max(0) as usize).min(INPUT_TEXT_LEN);
                        // Management bytes are consumed locally; every other
                        // byte is forwarded to the guest.
                        let mut forwarded = [0u8; INPUT_TEXT_LEN];
                        let mut forwarded_len = 0usize;
                        for &byte in &record.text[..len] {
                            if byte == KEY_CONTROL_PULSE || byte == KEY_CONTROL_PULSE_CTRL {
                                control_pulse(port, world_id);
                            } else if byte == KEY_DETACH {
                                let _ = writeln!(output, "[s9vm-console] Ctrl-D; detaching");
                                return EXIT_OK;
                            } else if forwarded_len < INPUT_TEXT_LEN {
                                forwarded[forwarded_len] = byte;
                                forwarded_len += 1;
                            }
                        }
                        if forwarded_len == 0 {
                            continue;
                        }
                        if let Err(error) = write_all(console_fd, &forwarded[..forwarded_len]) {
                            if error == Error::Again {
                                // Guest input queue is full: drop this chunk,
                                // keep the console attached.
                                continue;
                            }
                            if error == Error::NotFound {
                                let _ =
                                    writeln!(output, "[s9vm-console] world {world_id} disappeared");
                                return EXIT_CONSOLE_UNAVAILABLE;
                            }
                            let _ = writeln!(
                                output,
                                "[s9vm-console] console write failed ({})",
                                error.name()
                            );
                            return EXIT_IO_ERROR;
                        }
                    }
                }
                Poll::Reset { .. } => break,
                Poll::Empty | Poll::Error => break,
            }
        }

        if activity {
            let _ = call::sched_yield();
        } else {
            sleep_ms(IDLE_SLEEP_MS);
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("s9vm-console", info);
}

#[no_mangle]
pub extern "C" fn _start() -> ! {
    call::exit(run());
}
