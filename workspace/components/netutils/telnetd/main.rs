#![no_std]
#![no_main]
#![feature(alloc_error_handler)]

//! telnetd : minimal telnet server for strat9-os.
//!
//! Security model
//! ---------------
//! * A shared secret is required before any command is accepted.  The token
//!   is read from `/initfs/telnetd.token`, falling back to the web-admin token
//!   (`/initfs/web-admin.token`) so operators only need one secret.  If neither
//!   file exists (or the token is empty) every login is refused.
//! * Tokens are compared in constant time.
//! * At most three attempts per connection, with a delay after each failure.
//! * Transport is plaintext TCP: run it only on a trusted network.  There is
//!   no TLS in this component (no TLS stack is available in the tree).
//! * Writes are bounded (about half a second) so a client that stops reading
//!   cannot stall the server; after that the client is disconnected.

extern crate alloc;

use core::{
    alloc::Layout,
    panic::PanicInfo,
    sync::atomic::{AtomicBool, Ordering},
};
use strat9_syscall::{call, data::TimeSpec, number};

alloc_freelist::define_freelist_allocator!(pub struct BumpAllocator; heap_size = 128 * 1024;);

#[global_allocator]
static GLOBAL_ALLOCATOR: BumpAllocator = BumpAllocator;

#[alloc_error_handler]
/// Implements alloc error.
fn alloc_error(_layout: Layout) -> ! {
    log("[telnetd] OOM\n");
    call::exit(12)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    call::handle_panic("telnetd", info)
}

const EAGAIN: usize = 11;
/// Longest a single response may spend retrying a blocked write:
/// 50 * 10 ms = 500 ms.  After that the peer is considered dead.
const WRITE_RETRY_LIMIT: u32 = 50;
const MAX_AUTH_ATTEMPTS: u32 = 3;
const AUTH_FAILURE_DELAY_MS: u64 = 500;
/// Idle limit for an authenticated client (roughly ten minutes).
const CLIENT_IDLE_LIMIT_TICKS: u64 = 60_000;

const TOKEN_PATHS: [&str; 2] = ["/initfs/telnetd.token", "/initfs/web-admin.token"];

/// Set when a bounded write gave up; the main loop then drops the client.
static WRITE_FAILED: AtomicBool = AtomicBool::new(false);

/// Implements log.
fn log(msg: &str) {
    let _ = call::debug_log(msg.as_bytes());
}

/// Implements sleep ms.
fn sleep_ms(ms: u64) {
    let req = TimeSpec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    let _ = unsafe {
        strat9_syscall::syscall2(number::SYS_NANOSLEEP, &req as *const TimeSpec as usize, 0)
    };
}

/// Writes all with a bounded retry budget. Returns false on broken pipe or
/// when the peer stays blocked for too long.
fn write_all(fd: usize, data: &[u8]) -> bool {
    // Once a peer has been declared dead, fail fast for the rest of the
    // response instead of spending a new budget on every write.
    if WRITE_FAILED.load(Ordering::Relaxed) {
        return false;
    }
    let mut off = 0usize;
    let mut retries = 0u32;
    while off < data.len() {
        match call::write(fd, &data[off..]) {
            Ok(0) => return false,
            Ok(n) => {
                off += n;
                retries = 0;
            }
            Err(e) => {
                if e.to_errno() == EAGAIN {
                    retries += 1;
                    if retries > WRITE_RETRY_LIMIT {
                        return false;
                    }
                    sleep_ms(10);
                    continue;
                }
                return false;
            }
        }
    }
    true
}

/// Writes a response and remembers a failure for the main loop.
fn send(fd: usize, data: &[u8]) {
    if !write_all(fd, data) {
        WRITE_FAILED.store(true, Ordering::Relaxed);
    }
}

/// Reads a whole text file (short reads are retried). Returns the trimmed
/// length, or 0 when the file is missing/empty.
fn read_text_file(path: &str, out: &mut [u8]) -> usize {
    let fd = match call::openat(0, path, 0x1, 0) {
        Ok(fd) => fd,
        Err(_) => return 0,
    };
    let mut total = 0usize;
    let mut retries = 0u32;
    while total < out.len() {
        match call::read(fd, &mut out[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                retries = 0;
            }
            Err(e) if e.to_errno() == EAGAIN => {
                retries += 1;
                if retries > 50 {
                    break;
                }
                let _ = call::sched_yield();
            }
            Err(_) => break,
        }
    }
    let _ = call::close(fd);
    while total > 0 && out[total - 1].is_ascii_whitespace() {
        total -= 1;
    }
    total
}

/// Constant-time byte comparison (length is not secret).
fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Loads the login token. Returns 0 when no token is configured.
fn load_token(out: &mut [u8; 128]) -> usize {
    for path in TOKEN_PATHS {
        let n = read_text_file(path, out);
        if n > 0 {
            return n;
        }
    }
    0
}

/// Opens listener. Returns 0 on failure after 100 retries.
fn open_listener() -> usize {
    let mut retries = 0u32;
    loop {
        // O_RDWR: the listener fd also carries the accepted connection,
        // which is read from and written to.
        match call::openat(0, "/net/tcp/listen/23", 0x3, 0) {
            Ok(fd) => return fd,
            Err(_) => {
                retries += 1;
                if retries > 100 {
                    log("[telnetd] FATAL: cannot open listener after 100 retries\n");
                    return 0;
                }
                sleep_ms(200);
            }
        }
    }
}

enum LineAction {
    Continue,
    Disconnect,
}

#[derive(Clone, Copy, PartialEq)]
enum IacState {
    Normal,
    Iac,
    Option(u8),
    SubNeg,
    SubNegIac,
}

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

struct TelnetSession {
    connected: bool,
    authenticated: bool,
    auth_attempts: u32,
    echo: bool,
    line: [u8; 256],
    line_len: usize,
    iac_state: IacState,
}

impl TelnetSession {
    const fn new() -> Self {
        Self {
            connected: false,
            authenticated: false,
            auth_attempts: 0,
            echo: true,
            line: [0u8; 256],
            line_len: 0,
            iac_state: IacState::Normal,
        }
    }

    fn reset(&mut self) {
        self.connected = false;
        self.authenticated = false;
        self.auth_attempts = 0;
        self.echo = true;
        self.line_len = 0;
        self.iac_state = IacState::Normal;
    }
}

/// Implements send prompt.
fn send_prompt(fd: usize, session: &TelnetSession) {
    if session.authenticated {
        send(fd, b"strat9> ");
    } else {
        send(fd, b"Token: ");
    }
}

/// Handles telnet option negotiation from the client.
fn negotiate(fd: usize, session: &mut TelnetSession, cmd: u8, option: u8) {
    match cmd {
        WILL | WONT | DO | DONT => {}
        _ => return,
    }
    match cmd {
        DO => {
            if option == OPT_ECHO || option == OPT_SGA {
                send(fd, &[IAC, WILL, option]);
                if option == OPT_ECHO {
                    session.echo = true;
                }
            } else {
                send(fd, &[IAC, WONT, option]);
            }
        }
        DONT => {
            if option == OPT_ECHO {
                session.echo = false;
            }
        }
        WILL => {
            // Client-side options: only suppress-go-ahead is useful, anything
            // else is refused so the client does not enable something we do
            // not implement (e.g. binary mode, linemode).
            if option == OPT_SGA {
                send(fd, &[IAC, DO, option]);
            } else {
                send(fd, &[IAC, DONT, option]);
            }
        }
        WONT => {}
        _ => {}
    }
}

/// Implements handle command.
fn handle_command(fd: usize, line: &str) -> LineAction {
    let cmd = line.trim();
    if cmd.is_empty() {
        send(fd, b"strat9> ");
        return LineAction::Continue;
    }

    if cmd == "help" {
        send(fd, b"Commands: help, ip, net, echo <text>, clear, quit\r\n");
        send(fd, b"strat9> ");
        return LineAction::Continue;
    }

    if cmd == "ip" {
        let mut buf = [0u8; 128];
        let n = read_text_file("/net/address", &mut buf);
        send(fd, b"IP: ");
        if n > 0 {
            send(fd, &buf[..n]);
            send(fd, b"\r\n");
        } else {
            send(fd, b"n/a\r\n");
        }
        send(fd, b"strat9> ");
        return LineAction::Continue;
    }

    if cmd == "net" {
        let mut ip = [0u8; 128];
        let mut gw = [0u8; 128];
        let mut dns = [0u8; 128];
        let mut route = [0u8; 128];
        let nip = read_text_file("/net/ip", &mut ip);
        let ngw = read_text_file("/net/gateway", &mut gw);
        let ndns = read_text_file("/net/dns", &mut dns);
        let nr = read_text_file("/net/route", &mut route);

        send(fd, b"IP: ");
        if nip > 0 {
            send(fd, &ip[..nip]);
            send(fd, b"\r\n");
        } else {
            send(fd, b"n/a\r\n");
        }
        send(fd, b"GW: ");
        if ngw > 0 {
            send(fd, &gw[..ngw]);
            send(fd, b"\r\n");
        } else {
            send(fd, b"n/a\r\n");
        }
        send(fd, b"DNS: ");
        if ndns > 0 {
            send(fd, &dns[..ndns]);
            send(fd, b"\r\n");
        } else {
            send(fd, b"n/a\r\n");
        }
        send(fd, b"ROUTE: ");
        if nr > 0 {
            send(fd, &route[..nr]);
            send(fd, b"\r\n");
        } else {
            send(fd, b"n/a\r\n");
        }
        send(fd, b"strat9> ");
        return LineAction::Continue;
    }

    if let Some(rest) = cmd.strip_prefix("echo ") {
        send(fd, rest.as_bytes());
        send(fd, b"\r\nstrat9> ");
        return LineAction::Continue;
    }

    if cmd == "clear" {
        send(fd, b"\x1b[2J\x1b[H");
        send(fd, b"strat9> ");
        return LineAction::Continue;
    }

    if cmd == "quit" || cmd == "exit" {
        send(fd, b"Bye.\r\n");
        return LineAction::Disconnect;
    }

    send(fd, b"Unknown command. Type 'help'.\r\n");
    send(fd, b"strat9> ");
    LineAction::Continue
}

/// Handles a completed input line: authentication first, then commands.
fn handle_line(fd: usize, session: &mut TelnetSession, line: &str) -> LineAction {
    if session.authenticated {
        return handle_command(fd, line);
    }

    let mut token = [0u8; 128];
    let token_len = load_token(&mut token);
    let provided = line.trim().as_bytes();
    let ok = token_len > 0 && secret_eq(provided, &token[..token_len]);

    if ok {
        session.authenticated = true;
        session.auth_attempts = 0;
        session.echo = true;
        log("[telnetd] client authenticated\n");
        send(
            fd,
            b"Authenticated.\r\nStrat9 Telnet\r\nType 'help' for commands.\r\n",
        );
        send(fd, b"strat9> ");
        LineAction::Continue
    } else {
        session.auth_attempts += 1;
        log("[telnetd] authentication failed\n");
        if session.auth_attempts >= MAX_AUTH_ATTEMPTS {
            send(fd, b"Too many failures.\r\n");
            return LineAction::Disconnect;
        }
        sleep_ms(AUTH_FAILURE_DELAY_MS);
        send(fd, b"Access denied.\r\nToken: ");
        LineAction::Continue
    }
}

/// Implements handle bytes.
fn handle_bytes(fd: usize, session: &mut TelnetSession, bytes: &[u8]) -> LineAction {
    for &b in bytes {
        match session.iac_state {
            IacState::Option(cmd) => {
                session.iac_state = IacState::Normal;
                if b == IAC {
                    session.iac_state = IacState::Iac;
                } else {
                    negotiate(fd, session, cmd, b);
                }
                continue;
            }
            IacState::SubNeg => {
                if b == IAC {
                    session.iac_state = IacState::SubNegIac;
                }
                continue;
            }
            IacState::SubNegIac => {
                session.iac_state = if b == IAC {
                    // Escaped 255 inside subnegotiation.
                    IacState::SubNeg
                } else if b == SE {
                    IacState::Normal
                } else {
                    IacState::SubNeg
                };
                continue;
            }
            IacState::Iac => {
                session.iac_state = match b {
                    IAC => {
                        // IAC IAC is a literal 255 data byte.
                        push_byte(fd, session, 255);
                        IacState::Normal
                    }
                    SB => IacState::SubNeg,
                    WILL | WONT | DO | DONT => IacState::Option(b),
                    _ => IacState::Normal,
                };
                continue;
            }
            IacState::Normal => {}
        }

        if b == IAC {
            session.iac_state = IacState::Iac;
            continue;
        }

        let line_action = match b {
            b'\r' => LineAction::Continue,
            b'\n' => {
                // Copy the line out before mutably borrowing the session.
                let mut line_buf = [0u8; 256];
                let line_len = session.line_len;
                line_buf[..line_len].copy_from_slice(&session.line[..line_len]);
                session.line_len = 0;
                send(fd, b"\r\n");
                let line = core::str::from_utf8(&line_buf[..line_len]).unwrap_or("");
                let action = handle_line(fd, session, line);
                if matches!(action, LineAction::Disconnect) {
                    return action;
                }
                LineAction::Continue
            }
            8 | 127 => {
                if session.line_len > 0 {
                    session.line_len -= 1;
                    if session.echo && session.authenticated {
                        send(fd, b"\x08 \x08");
                    }
                }
                LineAction::Continue
            }
            3 => {
                session.line_len = 0;
                send(fd, b"^C\r\n");
                send_prompt(fd, session);
                LineAction::Continue
            }
            21 => {
                // Ctrl-U: erase the line.
                while session.line_len > 0 {
                    session.line_len -= 1;
                    if session.echo && session.authenticated {
                        send(fd, b"\x08 \x08");
                    }
                }
                LineAction::Continue
            }
            0 => LineAction::Continue,
            _ => {
                push_byte(fd, session, b);
                LineAction::Continue
            }
        };
        if matches!(line_action, LineAction::Disconnect) {
            return line_action;
        }
    }
    LineAction::Continue
}

/// Appends a data byte to the current line, echoing it when enabled.
fn push_byte(fd: usize, session: &mut TelnetSession, b: u8) {
    if session.line_len < session.line.len() {
        session.line[session.line_len] = b;
        session.line_len += 1;
        let echo = session.echo && session.authenticated;
        if echo {
            if b.is_ascii_graphic() || b == b' ' || b == b'\t' {
                send(fd, &[b]);
            }
        }
    }
}

#[unsafe(no_mangle)]
/// Implements start.
pub extern "C" fn _start() -> ! {
    log("[telnetd] Starting telnet server on /net/tcp/listen/23\n");
    let mut fd = open_listener();
    if fd == 0 {
        log("[telnetd] Cannot open listener, exiting\n");
        call::exit(1);
    }
    let mut session = TelnetSession::new();
    let mut buf = [0u8; 512];
    let mut idle_ticks: u64 = 0;

    loop {
        match call::read(fd, &mut buf) {
            Ok(0) => {
                if session.connected {
                    log("[telnetd] client disconnected\n");
                    let _ = call::close(fd);
                    session.reset();
                    fd = open_listener();
                    if fd == 0 {
                        call::exit(1);
                    }
                    idle_ticks = 0;
                } else {
                    sleep_ms(20);
                    idle_ticks += 1;
                    if idle_ticks > 750 {
                        log("[telnetd] idle timeout on listener, reopening\n");
                        let _ = call::close(fd);
                        fd = open_listener();
                        if fd == 0 {
                            call::exit(1);
                        }
                        idle_ticks = 0;
                    }
                }
            }
            Ok(n) => {
                idle_ticks = 0;
                if !session.connected {
                    session.connected = true;
                    WRITE_FAILED.store(false, Ordering::Relaxed);
                    log("[telnetd] client connected\n");
                    // Ask the client to let us echo and to suppress go-ahead.
                    send(fd, &[IAC, WILL, OPT_ECHO]);
                    send(fd, &[IAC, WILL, OPT_SGA]);
                    send(fd, b"\r\nStrat9 Telnet\r\nToken: ");
                }
                if matches!(
                    handle_bytes(fd, &mut session, &buf[..n]),
                    LineAction::Disconnect
                ) || WRITE_FAILED.swap(false, Ordering::Relaxed)
                {
                    log("[telnetd] client quit\n");
                    let _ = call::close(fd);
                    session.reset();
                    fd = open_listener();
                    if fd == 0 {
                        call::exit(1);
                    }
                    idle_ticks = 0;
                }
            }
            Err(e) => {
                if e.to_errno() == EAGAIN {
                    sleep_ms(10);
                    idle_ticks += 1;
                    if session.connected && idle_ticks > CLIENT_IDLE_LIMIT_TICKS {
                        log("[telnetd] client idle timeout, disconnecting\n");
                        let _ = call::close(fd);
                        session.reset();
                        fd = open_listener();
                        if fd == 0 {
                            call::exit(1);
                        }
                        idle_ticks = 0;
                    }
                    continue;
                }
                log("[telnetd] read error, reconnecting\n");
                let _ = call::close(fd);
                session.reset();
                sleep_ms(100);
                fd = open_listener();
                if fd == 0 {
                    call::exit(1);
                }
                idle_ticks = 0;
            }
        }
    }
}
