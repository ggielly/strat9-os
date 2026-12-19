//! BSD socket compatibility over the Strat9 `/net` VFS scheme.
//!
//! # Design
//!
//! `/net` exposes *files*, not sockets: a TCP connection is a path such as
//! `/net/tcp/connect/1.2.3.4/80/40000`, a UDP endpoint is `/net/udp/bind/9999`
//! and a listener delivers its single accepted connection by reading the
//! *same* fid that was opened for `listen`.  `socket()` therefore cannot
//! return a /net fid: neither address nor port is known at that point.
//!
//! The shim keeps a per-process table (`MAX_SLOTS` entries) indexed by fd:
//!
//! * every socket fd is a real kernel fd (a `/dev/null` placeholder, or a
//!   pipe end for AF_UNIX pairs), so the fd stays meaningful for the
//!   syscalls the shim does not intercept;
//! * the table records the backing /net fid(s), the socket kind, state,
//!   local/peer addresses, socket options and a small read-ahead buffer
//!   used for readiness probing;
//! * `read`, `write`, `readv`, `writev`, `close`, `dup`, `dup2`, `fcntl`,
//!   `ioctl`, `fstat`, `poll`, `ppoll`, `pselect6` and the `epoll_*` calls
//!   are intercepted in the dispatcher and routed through the table when
//!   the fd is a socket.
//!
//! A slot never aliases another slot's backing object: `dup` duplicates the
//! kernel fds (the kernel shares the underlying scheme file through its
//! `Arc`, which is exactly POSIX dup semantics), while `dup2` first tears
//! down the slot installed at the target fd.
//!
//! # /net limitations that shape this layer
//!
//! * Listeners come in two flavours. `/net/tcp/accept/<port>` is a pool of
//!   listening sockets with a real backlog: a read returns the fid of one
//!   established connection, which is then adopted with
//!   `/net/tcp/adopt/<fid>`. When the running silo does not expose that
//!   path the shim falls back to `/net/tcp/listen/<port>`, where the
//!   listener fid *is* the connection: `accept` moves it to the new socket
//!   and reopens the listener, which only succeeds after the previous
//!   connection released the port (a backlog of one).
//! * There is no half-close: `shutdown(SHUT_WR)` is local-only, the peer
//!   sees the FIN when the fd is closed.
//! * `/net` has no `ctl` interface for bound UDP sockets, so a `sendto` to
//!   an address other than the last received peer goes through a separate
//!   `udp/send` flow (the shim tracks one such flow per socket).
//! * TCP writes are chunked by the kernel VFS (222-byte IPC payloads);
//!   datagram writes are capped at [`UDP_MAX_PAYLOAD`] and larger sends
//!   fail with `EMSGSIZE`.
//!
//! # Threads / fork
//!
//! The table is protected by a spinlock and is never held across a
//! blocking syscall.  After `fork` the child inherits a copy; the dispatcher
//! resets the lock in the child (`after_fork_child`) to avoid a deadlock if
//! another thread held it at fork time.  A concurrent `close`/`read` race is
//! inherently undefined under POSIX; the table can at worst report
//! `EBADF`, never route I/O to another object.
//!
//! # Known limitations (all dictated by the /net API or the shim scope)
//!
//! * `accept` uses the `/net/tcp/accept` pool when the silo has it (real
//!   backlog). On an older silo the single-connection fallback moves the
//!   listener fid to the accepted socket and reopens it later: while that
//!   connection is open the next accept blocks (backlog of one).
//! * `bind` on a TCP socket is deferred (no /net bind for streams): the
//!   port is used when `connect`/`listen` opens the real fid, so a
//!   conflicting port is reported at that point, not at bind.
//! * `getsockname` on an unbound UDP flow reports port 0: /net picks the
//!   ephemeral port internally and never exposes it.
//! * `shutdown(SHUT_WR)` is local-only on /net sockets (no half-close); the
//!   FIN is sent on close.  On AF_UNIX pairs the pipe end is really closed.
//! * `MSG_PEEK` is emulated with one read-ahead buffer per socket (at most
//!   [`PEEK_MAX`] bytes); ancillary data is still `EOPNOTSUPP`.
//! * `epoll` is emulated with a fixed watch limit (`MAX_WATCHES` per
//!   instance) and level-triggered semantics: `EPOLLET` and `EPOLLONESHOT`
//!   are accepted but ignored. `dup` copies the watch list instead of
//!   sharing it (the fd table has no shared-instance object) and nested
//!   epoll is refused. `epoll_pwait2` is not handled.
//! * The kernel's `poll` only validates fds (every open fd is reported
//!   ready, the timeout is ignored). The shim therefore emulates
//!   `poll`/`ppoll`/`pselect6` itself for socket fds: readiness comes from
//!   /net state, and a short read-ahead parks bytes in a small per-socket
//!   buffer so a readable socket is detected without losing data.
//!   `fstat` reports `S_IFSOCK` for socket fds.
//! * `FIONREAD` only reports the bytes parked by the shim's read-ahead;
//!   /net exposes no receive-queue occupancy.
//! * Socket options are stored and reported back but most are not enforced
//!   by /net (SO_REUSEADDR, buffers, keepalive, ...).  Timeouts are enforced
//!   by the shim's retry loops.
//! * Zero-length UDP datagrams are not sent: the kernel short-circuits
//!   zero-length writes before reaching the scheme.
//! * A bound UDP socket tracks one extra `udp/send` flow: `sendto` to a
//!   destination other than the last received peer uses that flow (and its
//!   ephemeral source port); replies are read from it until the next
//!   destination replaces it.
//! * AF_UNIX `socketpair` is a pair of pipes: SOCK_DGRAM is refused (no
//!   message boundaries), O_NONBLOCK cannot be propagated to the pipe (the
//!   kernel pipe never honours it from userspace), and shutdown/dup
//!   semantics are per-fd rather than per-socket. Poll on such a pair
//!   reports it as always ready, like the kernel's placeholder poll.
//! * The read-ahead buffer is per fd-table entry: `dup` copies it, so a
//!   byte parked before `dup` can be delivered by both descriptors.
//!   Concurrent poll/read on the same socket is racy like any concurrent
//!   read (the buffer append is capped, so a race can lose bytes, never
//!   reorder them).
//! * After `exec`, backing fds survive unless FD_CLOEXEC was requested; the
//!   new program sees only the placeholder fds.
//! * `EFAULT` is only returned for null pointers and length fields: a
//!   non-null bogus user pointer faults (the shim runs in the same address
//!   space and cannot probe user memory like the kernel does).
//! * The table uses a spinlock: the socket entry points are not
//!   async-signal-safe (a signal handler doing socket I/O could deadlock
//!   against the interrupted thread).

use core::{
    cell::UnsafeCell,
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use strat9_abi::{flag::OpenFlags, syscall::*};

use crate::{
    errno::*,
    netpath, raw0, raw1, raw2, raw3,
    sockaddr::{self, SockAddr, AF_INET, AF_INET6, AF_UNIX, AF_UNSPEC},
};

// ── tunables ───────────────────────────────────────────────────────────────

/// Maximum number of simultaneously open socket fds tracked per process.
pub const MAX_SLOTS: usize = 64;
/// Highest kernel fd number the shim can track.  Higher fds still work as
/// plain files; socket operations on them fail with `EMFILE` rather than
/// silently losing track of the backing object.
pub const MAX_TRACKED_FD: usize = 512;

/// Ephemeral port range used when the application did not pick a port.
const EPH_FIRST: u16 = 49152;
const EPH_LAST: u16 = 65535;
const EPH_COUNT: u32 = (EPH_LAST - EPH_FIRST) as u32 + 1;
/// Bound the port scan so a pathological network cannot stall `connect`.
const EPH_SCAN_MAX: u32 = 256;

const RETRY_SLICE_MS: u64 = 1;
const RETRY_SLICE_MAX_MS: u64 = 8;

/// Maximum UDP payload the /net datagram handles can carry
/// (`IpcMessage::WRITE_INLINE_CAPACITY`).
pub const UDP_MAX_PAYLOAD: usize = 222;
/// UDP read header: family u8 + 16 address bytes + port u16 BE.
const UDP_HEADER_LEN: usize = 19;
/// Largest single datagram read we issue (READ_INLINE_CAPACITY); avoids the
/// kernel read loop stitching two datagrams into one reply.
const DATAGRAM_READ_MAX: usize = 232;

/// Size of the per-socket read-ahead buffer (see [`PeekBuf`]).
pub const PEEK_MAX: usize = 240;

// ── poll event bits (shared with `poll.rs`) ───────────────────────────────

pub(crate) const POLLIN: i16 = 0x001;
pub(crate) const POLLPRI: i16 = 0x002;
pub(crate) const POLLOUT: i16 = 0x004;
pub(crate) const POLLERR: i16 = 0x008;
pub(crate) const POLLHUP: i16 = 0x010;
pub(crate) const POLLNVAL: i16 = 0x020;
pub(crate) const POLLRDHUP: i16 = 0x2000;

/// Bits `poll` may report even when they were not requested.
const POLL_ALWAYS: i16 = POLLERR | POLLHUP | POLLNVAL;

// ── Linux userspace constants (musl x86_64) ───────────────────────────────

const O_NONBLOCK: u32 = 0o4000;
const O_RDWR: u32 = 0o2;

const SOCK_STREAM: u32 = 1;
const SOCK_DGRAM: u32 = 2;
const SOCK_NONBLOCK: u32 = 0o4000;
const SOCK_CLOEXEC: u32 = 0o2000000;

const MSG_PEEK: u32 = 2;
const MSG_DONTWAIT: u32 = 64;
const MSG_WAITALL: u32 = 256;
const MSG_NOSIGNAL: u32 = 0x4000;

const SHUT_RD: u8 = 0;
const SHUT_WR: u8 = 1;
const SHUT_RDWR: u8 = 2;
const SHUT_RD_BIT: u8 = 1;
const SHUT_WR_BIT: u8 = 2;

const F_DUPFD: i32 = 0;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_DUPFD_CLOEXEC: i32 = 1030;
const FD_CLOEXEC: usize = 1;

const FIONBIO: usize = 0x5421;
const FIONREAD: usize = 0x541B;

const SOL_SOCKET: i32 = 1;
const SO_REUSEADDR: i32 = 2;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_DONTROUTE: i32 = 5;
const SO_BROADCAST: i32 = 6;
const SO_SNDBUF: i32 = 7;
const SO_RCVBUF: i32 = 8;
const SO_KEEPALIVE: i32 = 9;
const SO_LINGER: i32 = 13;
const SO_REUSEPORT: i32 = 15;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_ACCEPTCONN: i32 = 30;
const SO_DOMAIN: i32 = 39;
const SO_PROTOCOL: i32 = 38;

const IPPROTO_IP: i32 = 0;
const IPPROTO_TCP: i32 = 6;
const TCP_NODELAY: i32 = 1;

const SIGPIPE: usize = 13;

// ── read-ahead buffer ────────────────────────────────────────────────────

/// Bytes already read from the backing /net fid (or pipe) but not yet
/// handed to the application.
///
/// /net has no non-destructive readiness query, so `poll` (and `MSG_PEEK`)
/// issue one short non-blocking read and park the result here: a later
/// `read` returns it in order and no data is lost. For datagrams the whole
/// datagram is buffered and a short read truncates it (POSIX `recvfrom`
/// semantics) instead of leaving a fragment behind.
#[derive(Clone, Copy)]
struct PeekBuf {
    data: [u8; PEEK_MAX],
    len: u16,
    off: u16,
    /// A stream read observed end-of-file: report 0 once drained.
    eof: bool,
    /// A zero-length datagram is buffered (an empty buffer alone cannot
    /// represent it).
    zero_dgram: bool,
}

impl PeekBuf {
    const fn new() -> Self {
        Self {
            data: [0; PEEK_MAX],
            len: 0,
            off: 0,
            eof: false,
            zero_dgram: false,
        }
    }

    fn available(&self) -> usize {
        (self.len - self.off) as usize
    }

    fn is_empty(&self) -> bool {
        self.off >= self.len
    }

    /// Data bytes or a zero-length datagram are waiting.
    fn has_buffered(&self) -> bool {
        !self.is_empty() || self.zero_dgram
    }

    /// Append `src`, returning how many bytes fit.
    fn push(&mut self, src: &[u8]) -> usize {
        if self.off > 0 && PEEK_MAX - self.available() < src.len() {
            // Move the unconsumed tail to the front to make room.
            let avail = self.available();
            self.data
                .copy_within(self.off as usize..self.len as usize, 0);
            self.len = avail as u16;
            self.off = 0;
        }
        let free = PEEK_MAX - self.len as usize;
        let n = src.len().min(free);
        self.data[self.len as usize..self.len as usize + n].copy_from_slice(&src[..n]);
        self.len += n as u16;
        n
    }

    fn mark_eof(&mut self) {
        self.eof = true;
    }

    fn mark_zero_dgram(&mut self) {
        self.zero_dgram = true;
    }

    /// Copy up to `want` bytes out without consuming them.
    fn peek_into(&self, want: usize, out: &mut [u8]) -> usize {
        let n = want.min(self.available()).min(out.len());
        out[..n].copy_from_slice(&self.data[self.off as usize..self.off as usize + n]);
        n
    }

    /// Consume up to `want` bytes into `out`.
    ///
    /// Returns `Some(0)` for a drained stream at EOF or for a buffered
    /// zero-length datagram, `None` when empty and not at EOF. `truncate`
    /// drops the rest of a partially consumed datagram.
    fn take(&mut self, want: usize, truncate: bool, out: &mut [u8]) -> Option<usize> {
        if self.is_empty() {
            if self.zero_dgram {
                self.zero_dgram = false;
                return Some(0);
            }
            if self.eof {
                return Some(0);
            }
            return None;
        }
        let n = want.min(self.available()).min(out.len());
        out[..n].copy_from_slice(&self.data[self.off as usize..self.off as usize + n]);
        self.off += n as u16;
        if truncate || self.is_empty() {
            self.len = 0;
            self.off = 0;
        }
        Some(n)
    }
}

// ── table ─────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Stream,
    Dgram,
    Unix,
    /// An epoll instance: a container of [`Watch`] entries, not a socket.
    Epoll,
}

/// Maximum number of fds watched by one epoll instance.
const MAX_WATCHES: usize = 16;

/// One epoll registration.
#[derive(Clone, Copy)]
struct Watch {
    fd: i32,
    events: u32,
    data: u64,
}

impl Watch {
    const fn free() -> Self {
        Self {
            fd: -1,
            events: 0,
            data: 0,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Created,
    Bound,
    Listening,
    Connecting,
    Connected,
    Accepted,
}

#[derive(Clone, Copy)]
struct Opts {
    reuseaddr: bool,
    reuseport: bool,
    keepalive: bool,
    broadcast: bool,
    dontroute: bool,
    nodelay: bool,
    linger_on: bool,
    linger_secs: u16,
    rcvtimeo_ms: u32,
    sndtimeo_ms: u32,
    rcvbuf: u32,
    sndbuf: u32,
}

impl Opts {
    const fn new() -> Self {
        Self {
            reuseaddr: false,
            reuseport: false,
            keepalive: false,
            broadcast: false,
            dontroute: false,
            nodelay: false,
            linger_on: false,
            linger_secs: 0,
            rcvtimeo_ms: 0,
            sndtimeo_ms: 0,
            rcvbuf: 0,
            sndbuf: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    used: bool,
    kind: Kind,
    state: State,
    /// Address family given to `socket()` (AF_INET / AF_INET6 / AF_UNIX).
    domain: u16,
    /// `fcntl(F_GETFL)`-style status flags (O_RDWR | O_NONBLOCK).
    flags: u32,
    /// The kernel fd handed to the application (placeholder or pipe end).
    primary: i32,
    /// Secondary kernel fd: AF_UNIX write end, or UDP flow fd.
    aux: i32,
    /// Primary /net fid: TCP connection/listener, or UDP bound fd.
    net: i32,
    local: SockAddr,
    peer: SockAddr,
    listen_port: u16,
    backlog: u16,
    shut: u8,
    last_error: i32,
    cloexec: bool,
    opts: Opts,
    /// `net` is a `/net/tcp/accept/<port>` acceptor (real backlog) rather
    /// than a single `/net/tcp/listen/<port>` socket.
    accept_pool: bool,
    /// Bytes read from the backing object ahead of the application.
    peek: PeekBuf,
    /// Source endpoint of the datagram parked in `peek`.
    peek_peer: SockAddr,
    /// epoll registrations (`Kind::Epoll` only). `dup` copies them: the
    /// shim fd table has no shared-instance object.
    watches: [Watch; MAX_WATCHES],
}

impl Entry {
    const fn free() -> Self {
        Self {
            used: false,
            kind: Kind::Stream,
            state: State::Created,
            domain: AF_UNSPEC,
            flags: 0,
            primary: -1,
            aux: -1,
            net: -1,
            local: SockAddr::unspecified(),
            peer: SockAddr::unspecified(),
            listen_port: 0,
            backlog: 0,
            shut: 0,
            last_error: 0,
            cloexec: false,
            opts: Opts::new(),
            accept_pool: false,
            peek: PeekBuf::new(),
            peek_peer: SockAddr::unspecified(),
            watches: [Watch::free(); MAX_WATCHES],
        }
    }

    fn address_family(&self) -> u16 {
        if self.domain == AF_UNIX {
            AF_UNIX
        } else if self.domain == AF_INET6 {
            AF_INET6
        } else if self.domain == AF_INET {
            AF_INET
        } else if self.peer.family != AF_UNSPEC {
            self.peer.family
        } else {
            AF_INET
        }
    }

    fn sock_type(&self) -> i32 {
        match self.kind {
            Kind::Dgram => SOCK_DGRAM as i32,
            _ => SOCK_STREAM as i32,
        }
    }
}

struct Table {
    slots: [Entry; MAX_SLOTS],
    map: [i16; MAX_TRACKED_FD],
    next_eph: u16,
}

impl Table {
    const fn new() -> Self {
        Self {
            slots: [Entry::free(); MAX_SLOTS],
            map: [-1; MAX_TRACKED_FD],
            next_eph: EPH_FIRST,
        }
    }

    fn slot_of(&self, fd: i32) -> Option<usize> {
        if fd < 0 || fd as usize >= MAX_TRACKED_FD {
            return None;
        }
        let slot = self.map[fd as usize];
        if slot < 0 {
            None
        } else {
            Some(slot as usize)
        }
    }

    fn find_free_slot(&self) -> Option<usize> {
        self.slots.iter().position(|e| !e.used)
    }

    fn install(&mut self, e: Entry) -> Result<(), i64> {
        let fd = e.primary;
        if fd < 0 || fd as usize >= MAX_TRACKED_FD {
            return Err(-EMFILE);
        }
        if self.map[fd as usize] >= 0 {
            return Err(-EMFILE);
        }
        let slot = self.find_free_slot().ok_or(-EMFILE)?;
        self.slots[slot] = e;
        self.map[fd as usize] = slot as i16;
        ACTIVE.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn take(&mut self, fd: i32) -> Option<Entry> {
        let slot = self.slot_of(fd)?;
        let e = self.slots[slot];
        if !e.used {
            return None;
        }
        self.slots[slot] = Entry::free();
        self.map[fd as usize] = -1;
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
        Some(e)
    }
}

struct Global(UnsafeCell<Table>);
// SAFETY: all access goes through the spinlock below.
unsafe impl Sync for Global {}

static TABLE: Global = Global(UnsafeCell::new(Table::new()));
static LOCK: AtomicBool = AtomicBool::new(false);
/// Number of tracked sockets; lets the common (non-socket) read/write path
/// skip the lock entirely.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);

struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(false, Ordering::Release);
    }
}

fn lock() -> Guard {
    while LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

/// # Safety
/// The caller must hold [`LOCK`].
unsafe fn table_mut() -> &'static mut Table {
    // SAFETY: exclusive access guaranteed by the spinlock held by the caller.
    unsafe { &mut *TABLE.0.get() }
}

fn with_table<R>(f: impl FnOnce(&mut Table) -> R) -> R {
    let _g = lock();
    // SAFETY: LOCK is held.
    let t = unsafe { table_mut() };
    f(t)
}

/// Reset the table lock in a freshly forked child.
///
/// The child only has one thread, so a lock that another thread held at the
/// instant of `fork` would otherwise never be released.
pub fn after_fork_child() {
    LOCK.store(false, Ordering::Release);
    // Keep ACTIVE as inherited: the fd table was copied too.
}

fn get_entry(fd: i32) -> Option<Entry> {
    if fd < 0 || ACTIVE.load(Ordering::Relaxed) == 0 {
        return None;
    }
    with_table(|t| t.slot_of(fd).map(|s| t.slots[s]).filter(|e| e.used))
}

fn update_entry(fd: i32, f: impl FnOnce(&mut Entry)) {
    with_table(|t| {
        if let Some(slot) = t.slot_of(fd) {
            if t.slots[slot].used {
                f(&mut t.slots[slot]);
            }
        }
    });
}

fn take_entry(fd: i32) -> Option<Entry> {
    with_table(|t| t.take(fd))
}

fn install_entry(e: Entry) -> Result<(), i64> {
    with_table(|t| t.install(e))
}

// ── raw helpers ───────────────────────────────────────────────────────────

fn close_fd(fd: i32) {
    if fd >= 0 {
        let _ = raw1(SYS_CLOSE, fd as usize);
    }
}

fn dup_fd(fd: i32) -> Result<i32, i64> {
    let r = raw1(SYS_DUP, fd as usize);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

fn set_cloexec(fd: i32) {
    if fd >= 0 {
        let _ = raw3(SYS_FCNTL, fd as usize, F_SETFD as usize, FD_CLOEXEC);
    }
}

fn open_placeholder() -> Result<i32, i64> {
    let path = netpath::dev_null();
    let fd = raw3(
        SYS_OPEN,
        path.as_ptr() as usize,
        path.len(),
        (OpenFlags::READ | OpenFlags::WRITE).bits() as usize,
    );
    if fd >= 0 {
        return Ok(fd as i32);
    }
    // /dev may not be mounted in early userspace: a pipe read end with the
    // write end closed is an equally harmless placeholder (reads return 0).
    let mut pipe = [0i32; 2];
    let r = raw1(SYS_PIPE, pipe.as_mut_ptr() as usize);
    if r < 0 {
        return Err(r);
    }
    close_fd(pipe[1]);
    Ok(pipe[0])
}

fn open_net(path: &netpath::Path, flags: OpenFlags) -> i64 {
    raw3(
        SYS_OPEN,
        path.as_ptr() as usize,
        path.len(),
        flags.bits() as usize,
    )
}

#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

pub(crate) fn sleep_ms(ms: u64) -> i64 {
    let ts = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    raw2(SYS_NANOSLEEP, &ts as *const Timespec as usize, 0)
}

pub(crate) fn now_ms() -> u64 {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // CLOCK_MONOTONIC = 1
    let r = raw2(SYS_CLOCK_GETTIME, 1, &mut ts as *mut Timespec as usize);
    if r < 0 {
        return 0;
    }
    (ts.tv_sec as u64)
        .wrapping_mul(1000)
        .wrapping_add(ts.tv_nsec as u64 / 1_000_000)
}

pub(crate) fn timed_out(start: u64, timeout_ms: u32) -> bool {
    timeout_ms != 0 && now_ms().wrapping_sub(start) >= timeout_ms as u64
}

pub(crate) fn next_delay(delay: u64) -> u64 {
    if delay < RETRY_SLICE_MAX_MS {
        delay + 1
    } else {
        RETRY_SLICE_MAX_MS
    }
}

// ── creation ──────────────────────────────────────────────────────────────

fn install_new_socket(kind: Kind, domain: u16, ty: u32, primary: i32) -> i64 {
    let cloexec = ty & SOCK_CLOEXEC != 0;
    if cloexec {
        set_cloexec(primary);
    }
    let e = Entry {
        used: true,
        kind,
        state: State::Created,
        domain,
        flags: O_RDWR | (ty & SOCK_NONBLOCK),
        primary,
        aux: -1,
        net: -1,
        local: SockAddr::unspecified(),
        peer: SockAddr::unspecified(),
        listen_port: 0,
        backlog: 0,
        shut: 0,
        last_error: 0,
        cloexec,
        opts: Opts::new(),
        accept_pool: false,
        peek: PeekBuf::new(),
        peek_peer: SockAddr::unspecified(),
        watches: [Watch::free(); MAX_WATCHES],
    };
    match install_entry(e) {
        Ok(()) => primary as i64,
        Err(err) => {
            close_fd(primary);
            err
        }
    }
}

pub fn socket(domain: i32, ty: i32, protocol: i32) -> i64 {
    let domain = domain as u16;
    let ty = ty as u32;
    let base = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    let proto = protocol as u32;

    let kind = match domain {
        AF_INET | AF_INET6 => match base {
            SOCK_STREAM => {
                if proto != 0 && proto != IPPROTO_TCP as u32 {
                    return -EPROTONOSUPPORT;
                }
                Kind::Stream
            }
            SOCK_DGRAM => {
                if proto != 0 && proto != 17 {
                    return -EPROTONOSUPPORT;
                }
                Kind::Dgram
            }
            _ => return -EPROTONOSUPPORT,
        },
        AF_UNIX => {
            if base != SOCK_STREAM {
                return -EPROTONOSUPPORT;
            }
            Kind::Unix
        }
        _ => return -EAFNOSUPPORT,
    };

    let primary = match open_placeholder() {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    if primary as usize >= MAX_TRACKED_FD {
        close_fd(primary);
        return -EMFILE;
    }
    install_new_socket(kind, domain, ty, primary)
}

pub fn socketpair(domain: i32, ty: i32, protocol: i32, sv: usize) -> i64 {
    let ty = ty as u32;
    let base = ty & !(SOCK_NONBLOCK | SOCK_CLOEXEC);
    if domain as u16 != AF_UNIX {
        return -EAFNOSUPPORT;
    }
    // Pipes are byte streams: a SOCK_DGRAM pair would silently lose message
    // boundaries, so it is refused instead of pretending.
    if base != SOCK_STREAM || protocol != 0 {
        return -EPROTONOSUPPORT;
    }
    if sv == 0 {
        return -EFAULT;
    }
    let mut p1 = [0i32; 2];
    let r = raw1(SYS_PIPE, p1.as_mut_ptr() as usize);
    if r < 0 {
        return r;
    }
    let mut p2 = [0i32; 2];
    let r = raw1(SYS_PIPE, p2.as_mut_ptr() as usize);
    if r < 0 {
        close_fd(p1[0]);
        close_fd(p1[1]);
        return r;
    }
    if ty & SOCK_CLOEXEC != 0 {
        for fd in [p1[0], p1[1], p2[0], p2[1]] {
            set_cloexec(fd);
        }
    }
    let mk = |primary: i32, aux: i32, ty: u32| Entry {
        used: true,
        kind: Kind::Unix,
        state: State::Connected,
        domain: AF_UNIX,
        flags: O_RDWR | (ty & SOCK_NONBLOCK),
        primary,
        aux,
        net: -1,
        local: SockAddr::unix(),
        peer: SockAddr::unix(),
        listen_port: 0,
        backlog: 0,
        shut: 0,
        last_error: 0,
        cloexec: ty & SOCK_CLOEXEC != 0,
        opts: Opts::new(),
        accept_pool: false,
        peek: PeekBuf::new(),
        peek_peer: SockAddr::unspecified(),
        watches: [Watch::free(); MAX_WATCHES],
    };
    // end A: read p1[0], write p2[1] ; end B: read p2[0], write p1[1]
    if p1[0] as usize >= MAX_TRACKED_FD
        || p2[0] as usize >= MAX_TRACKED_FD
        || p1[1] as usize >= MAX_TRACKED_FD
        || p2[1] as usize >= MAX_TRACKED_FD
    {
        close_fd(p1[0]);
        close_fd(p1[1]);
        close_fd(p2[0]);
        close_fd(p2[1]);
        return -EMFILE;
    }
    if let Err(err) = install_entry(mk(p1[0], p2[1], ty)) {
        close_fd(p1[0]);
        close_fd(p1[1]);
        close_fd(p2[0]);
        close_fd(p2[1]);
        return err;
    }
    if let Err(err) = install_entry(mk(p2[0], p1[1], ty)) {
        if let Some(e) = take_entry(p1[0]) {
            close_fd(e.primary);
            close_fd(e.aux);
        }
        close_fd(p1[1]);
        close_fd(p2[0]);
        return err;
    }
    // Write the two fds to the caller's int[2].
    // SAFETY: `sv` is non-null; the caller owns the memory (as with any
    // syscall, a bogus pointer faults rather than returning EFAULT).
    unsafe {
        ptr::write_unaligned(sv as *mut i32, p1[0]);
        ptr::write_unaligned((sv as *mut i32).add(1), p2[0]);
    }
    0
}

// ── ephemeral port allocation ──────────────────────────────────────────────

/// Try ports in the ephemeral range until `open` succeeds.  `open` must
/// return `-EADDRINUSE` when the port is taken so the scan can continue.
fn open_ephemeral<F, T>(mut open: F) -> Result<(u16, T), i64>
where
    F: FnMut(u16) -> Result<T, i64>,
{
    let start = with_table(|t| t.next_eph);
    let mut attempts = 0u32;
    let mut i = 0u32;
    while i < EPH_COUNT && attempts < EPH_SCAN_MAX {
        let offset = (start as u32 - EPH_FIRST as u32 + i) % EPH_COUNT;
        let port = EPH_FIRST + offset as u16;
        i += 1;
        attempts += 1;
        match open(port) {
            Ok(fd) => {
                with_table(|t| {
                    t.next_eph = if port == EPH_LAST {
                        EPH_FIRST
                    } else {
                        port + 1
                    };
                });
                return Ok((port, fd));
            }
            Err(err) if err == -EADDRINUSE => continue,
            Err(err) => return Err(err),
        }
    }
    Err(-EADDRNOTAVAIL)
}

fn open_tcp_listen(port: u16) -> Result<i32, i64> {
    let path = netpath::tcp_listen(port, false).ok_or(-EINVAL)?;
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

fn open_tcp_accept(port: u16) -> Result<i32, i64> {
    let path = netpath::tcp_accept(port).ok_or(-EINVAL)?;
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

fn open_tcp_adopt(fid: u64) -> Result<i32, i64> {
    let path = netpath::tcp_adopt(fid).ok_or(-EINVAL)?;
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

/// Errors that mean the running /net silo predates `/net/tcp/accept` and
/// the single-connection listener should be tried instead.
fn listener_fallback(err: i64) -> bool {
    err == -ENOENT || err == -EINVAL || err == -EOPNOTSUPP || err == -ENOSYS
}

/// Open the best listener flavour available: the accept pool when the
/// silo supports it, the single-connection listener otherwise.
///
/// Returns `(fd, pooled)`.
fn open_listener(port: u16) -> Result<(i32, bool), i64> {
    match open_tcp_accept(port) {
        Ok(fd) => Ok((fd, true)),
        Err(err) if listener_fallback(err) => open_tcp_listen(port).map(|fd| (fd, false)),
        Err(err) => Err(err),
    }
}

fn open_tcp_connect(remote: &SockAddr, local: u16) -> Result<i32, i64> {
    let path = netpath::tcp_connect(remote, Some(local)).ok_or(-EINVAL)?;
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

fn open_udp_bind(port: u16) -> Result<i32, i64> {
    let path = netpath::udp_bind(port).ok_or(-EINVAL)?;
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as i32)
    }
}

// ── bind / connect / listen / accept ───────────────────────────────────────

pub fn bind(fd: i32, addr: usize, len: u32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    let sa = match unsafe { sockaddr::parse_user(addr as *const u8, len) } {
        Ok(sa) => sa,
        Err(err) => return err,
    };
    if e.domain != AF_UNIX && sa.family != e.domain {
        return -EAFNOSUPPORT;
    }
    match e.kind {
        Kind::Epoll => -ENOTSOCK,
        Kind::Unix => -EOPNOTSUPP,
        Kind::Stream => {
            if e.net >= 0 || matches!(e.state, State::Bound | State::Listening | State::Connecting)
            {
                return -EINVAL;
            }
            update_entry(fd, |x| {
                x.local = sa;
                if x.local.family == AF_UNSPEC {
                    x.local.family = x.address_family();
                }
                x.state = State::Bound;
            });
            0
        }
        Kind::Dgram => {
            if e.net >= 0 {
                return -EINVAL;
            }
            let (port, nfd) = if sa.port != 0 {
                match open_udp_bind(sa.port) {
                    Ok(nfd) => (sa.port, nfd),
                    Err(err) => return err,
                }
            } else {
                match open_ephemeral(open_udp_bind) {
                    Ok(v) => v,
                    Err(err) => return err,
                }
            };
            if e.cloexec {
                set_cloexec(nfd);
            }
            update_entry(fd, |x| {
                x.net = nfd;
                x.local = sa;
                x.local.port = port;
                if x.local.family == AF_UNSPEC {
                    x.local.family = x.address_family();
                }
                x.state = State::Bound;
            });
            0
        }
    }
}

fn check_connect_state(state: State) -> Result<(), i64> {
    match state {
        State::Connected | State::Accepted => Err(-EISCONN),
        State::Connecting => Err(-EALREADY),
        State::Listening => Err(-EINVAL),
        _ => Ok(()),
    }
}

fn wait_connect(fd: i32, local_port: u16, peer: &SockAddr, timeout_ms: u32) -> i64 {
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    // Mirror the kernel's TCP retransmission budget when the application
    // did not ask for a specific send timeout.
    let timeout = if timeout_ms == 0 { 120_000 } else { timeout_ms };
    loop {
        if get_entry(fd).is_none() {
            return -EBADF;
        }
        // /net has no connect status file for a single fid; the global
        // connection listing is the only observable.  The scheme inserts
        // the connection before open() returns, so SYN-SENT/ESTABLISHED/
        // CLOSED are always visible here.
        if let Some(info) = lookup_tcp(local_port, peer.port) {
            match info.state {
                TcpState::Established => return 0,
                TcpState::Closed => return -ECONNREFUSED,
                _ => {}
            }
        }
        if timed_out(start, timeout) {
            return -ETIMEDOUT;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

fn stream_connect(fd: i32, e: &Entry, sa: &SockAddr) -> i64 {
    if let Err(err) = check_connect_state(e.state) {
        return err;
    }
    let nonblock = e.flags & O_NONBLOCK != 0;
    let (local_port, net_fd) = if e.local.port != 0 {
        match open_tcp_connect(sa, e.local.port) {
            Ok(nfd) => (e.local.port, nfd),
            Err(err) => return err,
        }
    } else {
        match open_ephemeral(|port| open_tcp_connect(sa, port)) {
            Ok(v) => v,
            Err(err) => return err,
        }
    };
    if e.cloexec {
        set_cloexec(net_fd);
    }
    update_entry(fd, |x| {
        x.net = net_fd;
        x.local.port = local_port;
        if x.local.family == AF_UNSPEC {
            x.local.family = sa.family;
        }
        x.peer = *sa;
        x.state = State::Connecting;
    });
    if nonblock {
        return -EINPROGRESS;
    }
    let r = wait_connect(fd, local_port, sa, e.opts.sndtimeo_ms);
    if r < 0 {
        let net = get_entry(fd).map(|x| x.net).unwrap_or(-1);
        update_entry(fd, |x| {
            x.net = -1;
            x.state = State::Created;
            x.last_error = (-r) as i32;
        });
        close_fd(net);
    } else {
        update_entry(fd, |x| x.state = State::Connected);
    }
    r
}

fn dgram_connect(fd: i32, e: &Entry, sa: &SockAddr) -> i64 {
    let path = match netpath::udp_flow(sa, false) {
        Some(p) => p,
        None => return -EINVAL,
    };
    let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
    if r < 0 {
        return r;
    }
    let nfd = r as i32;
    if e.cloexec {
        set_cloexec(nfd);
    }
    let old = e.aux;
    update_entry(fd, |x| {
        x.aux = nfd;
        x.peer = *sa;
        if x.local.family == AF_UNSPEC {
            x.local.family = sa.family;
        }
        x.state = State::Connected;
    });
    if old >= 0 && old != e.net {
        close_fd(old);
    }
    0
}

pub fn connect(fd: i32, addr: usize, len: u32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    let sa = match unsafe { sockaddr::parse_user(addr as *const u8, len) } {
        Ok(sa) => sa,
        Err(err) => return err,
    };
    if !sa.is_ip() && !(e.kind == Kind::Unix) {
        return -EAFNOSUPPORT;
    }
    if e.domain != AF_UNIX && sa.family != e.domain {
        return -EAFNOSUPPORT;
    }
    match e.kind {
        Kind::Epoll => -ENOTSOCK,
        Kind::Unix => -EOPNOTSUPP,
        Kind::Dgram => dgram_connect(fd, &e, &sa),
        Kind::Stream => stream_connect(fd, &e, &sa),
    }
}

pub fn listen(fd: i32, backlog: i32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e.kind != Kind::Stream {
        return -EOPNOTSUPP;
    }
    if e.state == State::Listening {
        return 0;
    }
    if e.state == State::Connecting
        || e.state == State::Connected
        || e.state == State::Accepted
        || e.net >= 0
    {
        return -EINVAL;
    }
    let (port, (nfd, pooled)) = if e.local.port != 0 {
        match open_listener(e.local.port) {
            Ok(v) => (e.local.port, v),
            Err(err) => return err,
        }
    } else {
        match open_ephemeral(open_listener) {
            Ok(v) => v,
            Err(err) => return err,
        }
    };
    if e.cloexec {
        set_cloexec(nfd);
    }
    update_entry(fd, |x| {
        x.net = nfd;
        x.accept_pool = pooled;
        x.listen_port = port;
        x.local.port = port;
        if x.local.family == AF_UNSPEC {
            x.local.family = x.address_family();
        }
        x.backlog = if backlog < 0 { 0 } else { backlog as u16 };
        x.state = State::Listening;
    });
    0
}

pub fn accept(fd: i32, addr: usize, addrlen: usize, flags: u32) -> i64 {
    let e0 = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e0.kind != Kind::Stream {
        return -EOPNOTSUPP;
    }
    if e0.state != State::Listening {
        return -EINVAL;
    }
    let port = e0.listen_port;
    if port == 0 {
        return -EINVAL;
    }
    let nonblock = e0.flags & O_NONBLOCK != 0 || flags & SOCK_NONBLOCK != 0;
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let mut cur = match get_entry(fd) {
            Some(x) => x,
            None => return -EBADF,
        };
        if cur.state != State::Listening {
            return -EINVAL;
        }
        let mut net = cur.net;
        if net < 0 {
            // The fallback listener fid is moved to the accepted socket,
            // so it has to be reopened -- which only succeeds once the
            // previous connection released the port (empty backlog).
            match open_listener(port) {
                Ok((nfd, pooled)) => {
                    if cur.cloexec {
                        set_cloexec(nfd);
                    }
                    let mut installed = -1i32;
                    update_entry(fd, |x| {
                        if x.net < 0 {
                            x.net = nfd;
                            x.accept_pool = pooled;
                            installed = nfd;
                        }
                    });
                    if installed == nfd {
                        net = nfd;
                        cur.accept_pool = pooled;
                    } else {
                        close_fd(nfd);
                        net = get_entry(fd).map(|x| x.net).unwrap_or(-1);
                    }
                }
                Err(err) if err == -EADDRINUSE => {
                    // The previously accepted connection still owns the
                    // port: behave like a full backlog.
                    if nonblock {
                        return -EAGAIN;
                    }
                    if timed_out(start, cur.opts.rcvtimeo_ms) {
                        return -EAGAIN;
                    }
                    let s = sleep_ms(delay);
                    if s == -EINTR {
                        return -EINTR;
                    }
                    delay = next_delay(delay);
                    continue;
                }
                Err(err) => return err,
            }
        }
        if cur.accept_pool {
            // Real backlog: a read on the acceptor yields one established
            // connection fid (8 bytes little-endian); adopt it to obtain a
            // normal handle for that connection.
            let mut fidbuf = [0u8; 8];
            let r = raw3(
                SYS_READ,
                net as usize,
                fidbuf.as_mut_ptr() as usize,
                fidbuf.len(),
            );
            if r == fidbuf.len() as i64 {
                let fid = u64::from_le_bytes(fidbuf);
                let info = lookup_conn_by_fid(fid);
                match open_tcp_adopt(fid) {
                    Ok(afd) => {
                        if cur.cloexec {
                            set_cloexec(afd);
                        }
                        return finish_accept(port, afd, addr, addrlen, flags, cur, info);
                    }
                    Err(err) => return err,
                }
            }
            if r == 0 {
                // The acceptor was closed underneath us.
                return -EBADF;
            }
            if r != -EAGAIN && r != -EINPROGRESS {
                return r;
            }
        } else if let Some(r) = accept_single(port, fd, addr, addrlen, flags, &cur) {
            return r;
        }
        if nonblock {
            return -EAGAIN;
        }
        if timed_out(start, e0.opts.rcvtimeo_ms) {
            return -EAGAIN;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

/// One attempt at the single-listener fallback.
///
/// Returns `Some(reply)` when `accept` must return, `None` to retry.
fn accept_single(
    port: u16,
    fd: i32,
    addr: usize,
    addrlen: usize,
    flags: u32,
    cur: &Entry,
) -> Option<i64> {
    match lookup_listener(port) {
        Some(st) if st.peer_closed() || st == TcpState::Closed => {
            // Nobody accepted this dead connection: closing the fid
            // sends our FIN and frees the port for a fresh listener.
            let net = take_net(fd).unwrap_or(-1);
            close_fd(net);
            None
        }
        Some(st) if st != TcpState::Listen && st != TcpState::Unknown => {
            let net = take_net(fd)?;
            Some(finish_accept(port, net, addr, addrlen, flags, *cur, None))
        }
        _ => None,
    }
}

/// Remove the listener fid from `fd`'s slot (the connection is being
/// accepted) and return it.
fn take_net(fd: i32) -> Option<i32> {
    with_table(|t| {
        let slot = t.slot_of(fd)?;
        let e = &mut t.slots[slot];
        if e.net >= 0 {
            let n = e.net;
            e.net = -1;
            Some(n)
        } else {
            None
        }
    })
}

fn finish_accept(
    port: u16,
    net: i32,
    addr: usize,
    addrlen: usize,
    flags: u32,
    e0: Entry,
    info: Option<TcpInfo>,
) -> i64 {
    let ph = match open_placeholder() {
        Ok(p) => p,
        Err(err) => {
            close_fd(net);
            return err;
        }
    };
    if ph as usize >= MAX_TRACKED_FD {
        close_fd(net);
        close_fd(ph);
        return -EMFILE;
    }
    // The pool accept path knows the connection fid, hence its endpoints
    // from /net/tcp/connections. The single-listener fallback does not: the
    // accepted socket then carries the local listen port and an
    // unspecified peer.
    let local = match info {
        Some(info) if info.local.port != 0 => info.local,
        _ => SockAddr {
            family: e0.address_family(),
            addr: e0.local.addr,
            port,
        },
    };
    let peer = match info {
        Some(info) => {
            let mut p = info.remote;
            if p.family == AF_UNSPEC {
                p.family = local.family;
            }
            p
        }
        None => SockAddr {
            family: local.family,
            addr: [0u8; 16],
            port: 0,
        },
    };
    let mut ne = e0;
    ne.primary = ph;
    ne.net = net;
    ne.aux = -1;
    ne.state = State::Accepted;
    ne.local = local;
    ne.peer = peer;
    ne.shut = 0;
    ne.listen_port = 0;
    ne.accept_pool = false;
    ne.peek = PeekBuf::new();
    ne.peek_peer = SockAddr::unspecified();
    ne.watches = [Watch::free(); MAX_WATCHES];
    // Linux: the accepted fd is blocking and not close-on-exec unless
    // accept4 asks for it; it does not inherit either flag.
    ne.flags = O_RDWR | (flags & SOCK_NONBLOCK);
    ne.cloexec = flags & SOCK_CLOEXEC != 0;
    if ne.cloexec {
        set_cloexec(ph);
        set_cloexec(net);
    }
    if let Err(err) = install_entry(ne) {
        close_fd(net);
        close_fd(ph);
        return err;
    }
    if addr != 0 {
        let w = unsafe { sockaddr::format_user(&peer, addr as *mut u8, addrlen as *mut u32) };
        if w < 0 {
            if let Some(x) = take_entry(ph) {
                close_fd(x.net);
                close_fd(x.primary);
            }
            return w;
        }
    }
    ph as i64
}

// ── /net state probing ────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TcpState {
    Closed,
    Listen,
    SynSent,
    SynRecvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Unknown,
}

impl TcpState {
    fn from_name(s: &str) -> Self {
        match s {
            "CLOSED" => Self::Closed,
            "LISTEN" => Self::Listen,
            "SYN-SENT" => Self::SynSent,
            "SYN-RECEIVED" => Self::SynRecvd,
            "ESTABLISHED" => Self::Established,
            "FIN-WAIT-1" => Self::FinWait1,
            "FIN-WAIT-2" => Self::FinWait2,
            "CLOSE-WAIT" => Self::CloseWait,
            "CLOSING" => Self::Closing,
            "LAST-ACK" => Self::LastAck,
            "TIME-WAIT" => Self::TimeWait,
            _ => Self::Unknown,
        }
    }

    fn peer_closed(self) -> bool {
        matches!(
            self,
            Self::CloseWait | Self::LastAck | Self::Closing | Self::TimeWait
        )
    }
}

#[derive(Clone, Copy)]
struct TcpInfo {
    fid: u64,
    local: SockAddr,
    remote: SockAddr,
    state: TcpState,
}

fn read_file(path: &netpath::Path, buf: &mut [u8]) -> Option<usize> {
    let fd = open_net(path, OpenFlags::READ);
    if fd < 0 {
        return None;
    }
    let n = raw3(SYS_READ, fd as usize, buf.as_mut_ptr() as usize, buf.len());
    close_fd(fd as i32);
    if n < 0 {
        None
    } else {
        Some(n as usize)
    }
}

/// Read `/net/tcp/connections` and hand the text to `f`.
fn with_connections<R>(f: impl FnOnce(&str) -> R) -> Option<R> {
    let path = netpath::tcp_connections();
    let mut buf = [0u8; 2048];
    let n = read_file(&path, &mut buf)?;
    let text = core::str::from_utf8(&buf[..n]).ok()?;
    Some(f(text))
}

/// Read `/net/tcp/listeners` and hand the text to `f`.
fn with_listeners<R>(f: impl FnOnce(&str) -> R) -> Option<R> {
    let path = netpath::tcp_listeners();
    let mut buf = [0u8; 1024];
    let n = read_file(&path, &mut buf)?;
    let text = core::str::from_utf8(&buf[..n]).ok()?;
    Some(f(text))
}

/// Parse one `/net/tcp/connections` line:
///
/// `fid=<n> local=<ip:port> remote=<ip:port> state=<NAME>`
///
/// A socket without endpoints yet is listed as
/// `fid=<n> local_port=<n> remote=<ip:port> state=<NAME>` instead.
fn parse_conn_line(line: &str) -> Option<TcpInfo> {
    let mut fid = 0u64;
    let mut local = SockAddr::unspecified();
    let mut remote = SockAddr::unspecified();
    let mut state = TcpState::Unknown;
    let mut local_port = 0u16;
    let mut any = false;
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("fid=") {
            fid = v.parse::<u64>().unwrap_or(0);
            any = true;
        } else if let Some(v) = tok.strip_prefix("local=") {
            if let Some(sa) = sockaddr::parse_endpoint(v) {
                local_port = sa.port;
                local = sa;
            }
        } else if let Some(v) = tok.strip_prefix("local_port=") {
            local_port = v.parse::<u16>().unwrap_or(0);
        } else if let Some(v) = tok.strip_prefix("remote=") {
            if let Some(sa) = sockaddr::parse_endpoint(v) {
                remote = sa;
            }
        } else if let Some(v) = tok.strip_prefix("state=") {
            state = TcpState::from_name(v);
        }
    }
    if !any {
        return None;
    }
    if local.port == 0 {
        local.family = if remote.family != AF_UNSPEC {
            remote.family
        } else {
            AF_INET
        };
        local.port = local_port;
    }
    Some(TcpInfo {
        fid,
        local,
        remote,
        state,
    })
}

/// The connection with this /net fid, if the silo lists it (used between
/// an acceptor read and the matching `tcp/adopt` open).
fn lookup_conn_by_fid(fid: u64) -> Option<TcpInfo> {
    with_connections(|text| {
        text.split('\n')
            .filter_map(parse_conn_line)
            .find(|info| info.fid == fid)
    })
    .flatten()
}

/// Best-effort lookup of a TCP connection in `/net/tcp/connections`.
///
/// /net exposes no per-fid status file, so the shim reads the global listing
/// and matches on the local port (always known: the shim allocates it) and,
/// when known, the remote port.  Returns the first established match,
/// otherwise the first match.
fn lookup_tcp(local_port: u16, remote_port: u16) -> Option<TcpInfo> {
    if local_port == 0 {
        return None;
    }
    with_connections(|text| {
        let mut best: Option<TcpInfo> = None;
        for line in text.split('\n') {
            let Some(info) = parse_conn_line(line) else {
                continue;
            };
            if info.local.port != local_port {
                continue;
            }
            if remote_port != 0 && info.remote.port != remote_port {
                continue;
            }
            if info.state == TcpState::Established {
                return Some(info);
            }
            if best.is_none() {
                best = Some(info);
            }
        }
        best
    })
    .flatten()
}

/// One parsed `/net/tcp/listeners` line.
#[derive(Clone, Copy)]
struct ListenerInfo {
    fid: u64,
    port: u16,
    accept_pool: bool,
    /// A connection is waiting that `accept` can hand out.
    pending: bool,
}

/// True when `accept` can dequeue a socket in this state.
///
/// Mirrors the silo: LISTEN sockets are free for a new SYN, SYN-SENT /
/// SYN-RECEIVED are still handshaking, CLOSED slots are recycled; every
/// later state is a real connection (possibly with data and a FIN).
fn accept_ready_state(s: TcpState) -> bool {
    !matches!(
        s,
        TcpState::Closed
            | TcpState::Listen
            | TcpState::SynSent
            | TcpState::SynRecvd
            | TcpState::Unknown
    )
}

/// Parse a listener line. Single listener:
/// `fid=<n> port=<p> state=<NAME> mode=<auto|once>`; accept pool:
/// `fid=<n> port=<p> mode=accept backlog=<n> states=<NAME,NAME,...>`.
fn parse_listener_line(line: &str) -> Option<ListenerInfo> {
    let mut fid = 0u64;
    let mut port = 0u16;
    let mut accept_pool = false;
    let mut pending = false;
    let mut any = false;
    for tok in line.split_whitespace() {
        if let Some(v) = tok.strip_prefix("fid=") {
            fid = v.parse::<u64>().unwrap_or(0);
            any = true;
        } else if let Some(v) = tok.strip_prefix("port=") {
            port = v.parse::<u16>().unwrap_or(0);
            any = true;
        } else if tok == "mode=accept" {
            accept_pool = true;
        } else if let Some(v) = tok.strip_prefix("state=") {
            pending |= accept_ready_state(TcpState::from_name(v));
        } else if let Some(v) = tok.strip_prefix("states=") {
            for s in v.split(',') {
                pending |= accept_ready_state(TcpState::from_name(s));
            }
        }
    }
    if !any {
        return None;
    }
    Some(ListenerInfo {
        fid,
        port,
        accept_pool,
        pending,
    })
}

/// Whether a listener has a connection ready for `accept`.
fn listener_pending(e: &Entry) -> bool {
    if e.listen_port == 0 {
        return false;
    }
    with_listeners(|text| {
        let mut by_port = false;
        for line in text.split('\n') {
            let Some(info) = parse_listener_line(line) else {
                continue;
            };
            if e.net >= 0 && info.fid == e.net as u64 {
                return info.pending;
            }
            if info.port == e.listen_port && info.accept_pool == e.accept_pool && info.pending {
                by_port = true;
            }
        }
        by_port
    })
    .unwrap_or(false)
}

/// State of the listener bound to `port` in `/net/tcp/listeners`.
fn lookup_listener(port: u16) -> Option<TcpState> {
    if port == 0 {
        return None;
    }
    with_listeners(|text| {
        let mut best: Option<TcpState> = None;
        for line in text.split('\n') {
            let mut lp = 0u16;
            let mut state = TcpState::Unknown;
            for tok in line.split_whitespace() {
                if let Some(v) = tok.strip_prefix("port=") {
                    lp = v.parse::<u16>().unwrap_or(0);
                } else if let Some(v) = tok.strip_prefix("state=") {
                    state = TcpState::from_name(v);
                }
            }
            if lp != port {
                continue;
            }
            if state == TcpState::Established {
                return Some(state);
            }
            if best.is_none() {
                best = Some(state);
            }
        }
        best
    })
    .flatten()
}

fn stream_peer_closed(e: &Entry) -> bool {
    if e.local.port == 0 {
        return false;
    }
    if let Some(info) = lookup_tcp(e.local.port, e.peer.port) {
        return info.state.peer_closed();
    }
    // Accepted connections live in the listener table, not the connection
    // table: the same socket keeps its port entry until it is closed.
    match lookup_listener(e.local.port) {
        Some(state) => state.peer_closed(),
        None => false,
    }
}

pub(crate) fn is_socket(fd: i32) -> bool {
    get_entry(fd).is_some()
}

// ── readiness ─────────────────────────────────────────────────────────────

/// Result of a non-blocking read-ahead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Prefetch {
    /// Bytes (or a datagram) were parked in the entry's peek buffer.
    Data,
    /// The backing stream reported end-of-file.
    Eof,
    /// Nothing available right now.
    WouldBlock,
    /// The read failed with this errno.
    Error(i64),
}

/// Read ahead into `fd`'s peek buffer.
///
/// Never blocks and never consumes a pending accept: a listening socket is
/// not readable in the data sense.
fn prefetch(fd: i32, want: usize) -> Prefetch {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return Prefetch::Error(-EBADF),
    };
    if e.peek.has_buffered() {
        return Prefetch::Data;
    }
    let cap = (PEEK_MAX - e.peek.len as usize).min(want.max(1));
    let mut tmp = [0u8; DATAGRAM_READ_MAX];
    let (r, peer, is_dgram) = match e.kind {
        // A pipe read may block (the kernel pipe does not honour
        // O_NONBLOCK set from userspace), so it is never probed.
        Kind::Unix => return Prefetch::Error(-EOPNOTSUPP),
        Kind::Stream => {
            if e.state == State::Listening {
                return Prefetch::WouldBlock;
            }
            if e.shut & SHUT_RD_BIT != 0 {
                return Prefetch::Eof;
            }
            if e.net < 0 {
                return Prefetch::Error(-ENOTCONN);
            }
            (
                raw3(SYS_READ, e.net as usize, tmp.as_mut_ptr() as usize, cap),
                SockAddr::unspecified(),
                false,
            )
        }
        Kind::Dgram => {
            let mut datagram = [0u8; DATAGRAM_READ_MAX];
            let (r, peer) = dgram_fetch(&e, &mut datagram, DATAGRAM_READ_MAX);
            tmp = datagram;
            (r, peer, true)
        }
        Kind::Epoll => return Prefetch::Error(-EINVAL),
    };
    match r {
        r if r > 0 => {
            let n = r as usize;
            with_table(|t| {
                if let Some(slot) = t.slot_of(fd) {
                    let ent = &mut t.slots[slot];
                    if ent.used {
                        ent.peek.push(&tmp[..n]);
                        ent.peek_peer = peer;
                    }
                }
            });
            Prefetch::Data
        }
        0 => {
            with_table(|t| {
                if let Some(slot) = t.slot_of(fd) {
                    let ent = &mut t.slots[slot];
                    if ent.used {
                        if is_dgram {
                            ent.peek.mark_zero_dgram();
                            ent.peek_peer = peer;
                        } else {
                            ent.peek.mark_eof();
                        }
                    }
                }
            });
            if is_dgram {
                Prefetch::Data
            } else {
                Prefetch::Eof
            }
        }
        _ => {
            if r == -EAGAIN || r == -EINPROGRESS {
                Prefetch::WouldBlock
            } else {
                Prefetch::Error(r)
            }
        }
    }
}

/// Read-ahead based readability probe: `(readable, error)`.
///
/// `ENOTCONN` means "not connected yet" (not an error for poll), any other
/// failure is a socket error the caller reports as `POLLERR`.
fn probe_in(fd: i32) -> (bool, bool) {
    match prefetch(fd, 1) {
        Prefetch::Data | Prefetch::Eof => (true, false),
        Prefetch::Error(err) if err == -ENOTCONN => (false, false),
        Prefetch::Error(_) => (true, true),
        Prefetch::WouldBlock => (false, false),
    }
}

/// Compute `poll` revents for one tracked socket fd.
///
/// Returns `None` when `fd` is not a socket (the caller then uses the
/// kernel's poll, which only validates the fd).
pub(crate) fn socket_revents(fd: i32, events: i16) -> Option<i16> {
    let e = get_entry(fd)?;
    let mut rev = 0i16;
    match e.kind {
        Kind::Unix => {
            // A pipe read cannot be probed without risking a block (the
            // kernel pipe is always blocking), so report what the kernel's
            // poll on the placeholder reports: always ready.
            rev |= events & (POLLIN | POLLOUT);
        }
        Kind::Stream => {
            if e.state == State::Listening {
                if e.accept_pool {
                    if listener_pending(&e) {
                        rev |= POLLIN;
                    }
                } else {
                    // The single-listener fallback fid is consumed by
                    // accept and reopened later: readiness cannot be
                    // tracked reliably, so report readable (accept may
                    // still block), as the kernel placeholder did.
                    rev |= POLLIN;
                }
            } else {
                let mut st = e.state;
                if st == State::Connecting {
                    match lookup_tcp(e.local.port, e.peer.port).map(|i| i.state) {
                        Some(TcpState::Established) => {
                            update_entry(fd, |x| {
                                if x.state == State::Connecting {
                                    x.state = State::Connected;
                                }
                            });
                            rev |= POLLOUT;
                            st = State::Connected;
                        }
                        Some(TcpState::Closed) => rev |= POLLOUT | POLLERR | POLLHUP,
                        Some(s) if s.peer_closed() => rev |= POLLIN | POLLOUT,
                        _ => {}
                    }
                }
                if st != State::Connecting {
                    if events & POLLIN != 0 {
                        let (ready, err) = probe_in(fd);
                        if ready {
                            rev |= POLLIN;
                        }
                        if err {
                            rev |= POLLERR;
                        }
                        if !ready && stream_peer_closed(&e) {
                            rev |= POLLIN | POLLRDHUP;
                        }
                    }
                    if events & POLLOUT != 0 && e.net >= 0 && e.shut & SHUT_WR_BIT == 0 {
                        rev |= POLLOUT;
                    }
                }
            }
        }
        Kind::Dgram => {
            if events & POLLIN != 0 {
                let (ready, err) = probe_in(fd);
                if ready {
                    rev |= POLLIN;
                }
                if err {
                    rev |= POLLERR;
                }
            }
            if events & POLLOUT != 0 {
                rev |= POLLOUT;
            }
        }
        Kind::Epoll => {
            // An epoll fd is readable when one of its watched fds is ready.
            if events & POLLIN != 0 {
                let mut pending = false;
                for w in e.watches.iter() {
                    if w.fd >= 0 && eval_fd(w.fd, epoll_to_poll_events(w.events)) != 0 {
                        pending = true;
                        break;
                    }
                }
                if pending {
                    rev |= POLLIN;
                }
            }
        }
    }
    // POLLERR/POLLHUP are always reported; the other bits only when asked.
    Some((rev & events) | (rev & POLL_ALWAYS))
}

/// Readiness of one fd: the shim for sockets, the kernel otherwise.
///
/// The kernel's poll only validates fds, so non-socket fds are always
/// "ready" in the requested directions -- the same behaviour the direct
/// syscall has.
pub(crate) fn eval_fd(fd: i32, events: i16) -> i16 {
    if fd < 0 {
        return 0;
    }
    if let Some(rev) = socket_revents(fd, events) {
        return rev;
    }
    let mut p = crate::poll::PollFd {
        fd,
        events,
        revents: 0,
    };
    let r = raw3(SYS_POLL, &mut p as *mut crate::poll::PollFd as usize, 1, 0);
    if r < 0 {
        0
    } else {
        p.revents
    }
}

// ── read / write ──────────────────────────────────────────────────────────

fn is_blocking(e: &Entry, extra: u32) -> bool {
    e.flags & O_NONBLOCK == 0 && extra & MSG_DONTWAIT == 0
}

fn read_retry(e: &Entry, fd: i32, buf: usize, len: usize, blocking: bool) -> i64 {
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let r = raw3(SYS_READ, fd as usize, buf, len);
        if r >= 0 {
            if e.state == State::Connecting {
                update_entry(e.primary, |x| {
                    if x.state == State::Connecting {
                        x.state = State::Connected;
                    }
                });
            }
            return r;
        }
        if r == -EAGAIN || r == -EINPROGRESS {
            if !blocking {
                return -EAGAIN;
            }
            if timed_out(start, e.opts.rcvtimeo_ms) {
                return -EAGAIN;
            }
            if e.kind == Kind::Stream && stream_peer_closed(e) {
                return 0;
            }
            let s = sleep_ms(delay);
            if s == -EINTR {
                return -EINTR;
            }
            delay = next_delay(delay);
            continue;
        }
        if r == -ECONNRESET && e.state == State::Connecting {
            return -ECONNREFUSED;
        }
        return r;
    }
}

fn parse_udp_header(hdr: &[u8]) -> SockAddr {
    if hdr.len() < UDP_HEADER_LEN {
        return SockAddr::unspecified();
    }
    let port = u16::from_be_bytes([hdr[17], hdr[18]]);
    match hdr[0] {
        4 => SockAddr::inet4([hdr[1], hdr[2], hdr[3], hdr[4]], port),
        6 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&hdr[1..17]);
            SockAddr::inet6(a, port)
        }
        _ => SockAddr::unspecified(),
    }
}

/// Read one datagram from the socket's backing fds into `tmp`.
///
/// The payload is moved to `tmp[0..]` and the source endpoint returned.
/// `cap` bounds the scheme read (header included). A negative errno is
/// returned when nothing could be read.
fn dgram_fetch(e: &Entry, tmp: &mut [u8; DATAGRAM_READ_MAX], cap: usize) -> (i64, SockAddr) {
    if e.net >= 0 {
        let r = raw3(SYS_READ, e.net as usize, tmp.as_mut_ptr() as usize, cap);
        if r >= 0 {
            let n = r as usize;
            if n < UDP_HEADER_LEN {
                return (-EIO, SockAddr::unspecified());
            }
            let peer = parse_udp_header(&tmp[..UDP_HEADER_LEN]);
            tmp.copy_within(UDP_HEADER_LEN..n, 0);
            return ((n - UDP_HEADER_LEN) as i64, peer);
        }
        if r != -EAGAIN && r != -EINPROGRESS {
            return (r, SockAddr::unspecified());
        }
    }
    if e.aux >= 0 {
        let r = raw3(SYS_READ, e.aux as usize, tmp.as_mut_ptr() as usize, cap);
        if r >= 0 {
            return (r, e.peer);
        }
        if r != -EAGAIN && r != -EINPROGRESS {
            return (r, SockAddr::unspecified());
        }
    }
    (-EAGAIN, SockAddr::unspecified())
}

fn dgram_read(e: &Entry, buf: usize, len: usize, blocking: bool, peer_out: &mut SockAddr) -> i64 {
    if e.net < 0 && e.aux < 0 {
        return -ENOTCONN;
    }
    let cap = (UDP_HEADER_LEN + len).clamp(UDP_HEADER_LEN, DATAGRAM_READ_MAX);
    let mut tmp = [0u8; DATAGRAM_READ_MAX];
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let (r, peer) = dgram_fetch(e, &mut tmp, cap);
        if r >= 0 {
            let n = (r as usize).min(len);
            if n > 0 {
                // SAFETY: caller-provided buffer; null checked by sock_read.
                unsafe { ptr::copy_nonoverlapping(tmp.as_ptr(), buf as *mut u8, n) };
            }
            *peer_out = peer;
            update_entry(e.primary, |x| x.peer = peer);
            return n as i64;
        }
        if r != -EAGAIN && r != -EINPROGRESS {
            return r;
        }
        if !blocking {
            return -EAGAIN;
        }
        if timed_out(start, e.opts.rcvtimeo_ms) {
            return -EAGAIN;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

/// Consume parked bytes for `fd`.
///
/// Returns `Some(n)` when the buffer had data (or was at EOF / held a
/// zero-length datagram), `None` when nothing is parked.
fn peek_take(
    fd: i32,
    buf: usize,
    want: usize,
    truncate: bool,
    peer_out: &mut SockAddr,
) -> Option<usize> {
    let mut tmp = [0u8; PEEK_MAX];
    let (n, peer) = with_table(|t| {
        let slot = t.slot_of(fd)?;
        let e = &mut t.slots[slot];
        if !e.used {
            return None;
        }
        let n = e.peek.take(want, truncate, &mut tmp)?;
        Some((n, e.peek_peer))
    })?;
    if n > 0 {
        // SAFETY: caller-provided buffer, validated by sock_read.
        unsafe { ptr::copy_nonoverlapping(tmp.as_ptr(), buf as *mut u8, n) };
    }
    if !peer.is_unspecified() {
        *peer_out = peer;
    }
    Some(n)
}

/// Copy parked bytes for `fd` without consuming them.
///
/// Returns `(copied, at_eof, peer)`.
fn peek_copy(fd: i32, buf: usize, want: usize) -> Option<(usize, bool, SockAddr)> {
    let mut tmp = [0u8; PEEK_MAX];
    with_table(|t| {
        let slot = t.slot_of(fd)?;
        let e = &t.slots[slot];
        if !e.used {
            return None;
        }
        let n = e.peek.peek_into(want, &mut tmp);
        let eof = n == 0 && e.peek.eof && e.peek.is_empty();
        if n > 0 {
            // SAFETY: caller-provided buffer.
            unsafe { ptr::copy_nonoverlapping(tmp.as_ptr(), buf as *mut u8, n) };
        }
        Some((n, eof, e.peek_peer))
    })
}

/// `MSG_PEEK`: fill (and keep) the read-ahead buffer, then copy from it
/// without consuming. Limited to [`PEEK_MAX`] bytes and unsupported on the
/// AF_UNIX pipe pair (a pipe read cannot be undone without a buffer that a
/// blocking read might never fill).
fn sock_peek(
    fd: i32,
    e: &Entry,
    buf: usize,
    len: usize,
    blocking: bool,
    peer_out: &mut SockAddr,
) -> i64 {
    if e.kind == Kind::Unix {
        return -EOPNOTSUPP;
    }
    let want = len.min(PEEK_MAX);
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        match prefetch(fd, want) {
            Prefetch::Data | Prefetch::Eof => {
                let (n, _eof, peer) =
                    peek_copy(fd, buf, want).unwrap_or((0, false, SockAddr::unspecified()));
                if !peer.is_unspecified() {
                    *peer_out = peer;
                }
                if n > 0 {
                    return n as i64;
                }
                // EOF or a buffered zero-length datagram: peek returns 0.
                return 0;
            }
            Prefetch::WouldBlock => {
                if !blocking {
                    return -EAGAIN;
                }
                if timed_out(start, e.opts.rcvtimeo_ms) {
                    return -EAGAIN;
                }
                let s = sleep_ms(delay);
                if s == -EINTR {
                    return -EINTR;
                }
                delay = next_delay(delay);
            }
            Prefetch::Error(err) => return err,
        }
    }
}

fn sock_read(
    e: &Entry,
    fd: i32,
    buf: usize,
    len: usize,
    flags: u32,
    peer_out: &mut SockAddr,
) -> i64 {
    if len == 0 {
        return 0;
    }
    if buf == 0 {
        return -EFAULT;
    }
    let blocking = is_blocking(e, flags);
    // MSG_PEEK must not consume parked bytes; a plain read takes them first.
    if flags & MSG_PEEK != 0 {
        return sock_peek(fd, e, buf, len, blocking, peer_out);
    }
    if let Some(n) = peek_take(fd, buf, len, e.kind == Kind::Dgram, peer_out) {
        return n as i64;
    }
    match e.kind {
        Kind::Epoll => -EINVAL,
        Kind::Unix => {
            if e.shut & SHUT_RD_BIT != 0 {
                return 0;
            }
            if e.primary < 0 {
                return -ENOTCONN;
            }
            read_retry(e, e.primary, buf, len, blocking)
        }
        Kind::Stream => {
            if e.state == State::Listening {
                // Reading a listener fid would consume a pending accept.
                return -EINVAL;
            }
            if e.shut & SHUT_RD_BIT != 0 {
                return 0;
            }
            if e.net < 0 {
                return -ENOTCONN;
            }
            if flags & MSG_WAITALL == 0 {
                return read_retry(e, e.net, buf, len, blocking);
            }
            let mut total = 0usize;
            while total < len {
                if let Some(n) = peek_take(fd, buf + total, len - total, false, peer_out) {
                    if n == 0 {
                        return total as i64;
                    }
                    total += n;
                    continue;
                }
                let r = read_retry(e, e.net, buf + total, len - total, blocking);
                if r <= 0 {
                    return if total > 0 { total as i64 } else { r };
                }
                total += r as usize;
            }
            total as i64
        }
        Kind::Dgram => dgram_read(e, buf, len, blocking, peer_out),
    }
}

fn write_retry(e: &Entry, fd: i32, buf: usize, len: usize, blocking: bool, flags: u32) -> i64 {
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let r = raw3(SYS_WRITE, fd as usize, buf, len);
        if r >= 0 {
            if e.state == State::Connecting {
                update_entry(e.primary, |x| {
                    if x.state == State::Connecting {
                        x.state = State::Connected;
                    }
                });
            }
            return r;
        }
        if r == -EAGAIN || r == -EINPROGRESS {
            if !blocking {
                return -EAGAIN;
            }
            if timed_out(start, e.opts.sndtimeo_ms) {
                return -EAGAIN;
            }
            if e.state == State::Connecting {
                if let Some(info) = lookup_tcp(e.local.port, e.peer.port) {
                    if info.state == TcpState::Closed {
                        return -ECONNREFUSED;
                    }
                }
            }
            let s = sleep_ms(delay);
            if s == -EINTR {
                return -EINTR;
            }
            delay = next_delay(delay);
            continue;
        }
        if r == -EPIPE && flags & MSG_NOSIGNAL == 0 {
            // Linux raises SIGPIPE before returning EPIPE; emulate it so
            // applications relying on the default action still die.
            let pid = raw0(SYS_GETPID);
            if pid > 0 {
                let _ = raw2(SYS_KILL, pid as usize, SIGPIPE);
            }
        }
        if r == -ECONNRESET && e.state == State::Connecting {
            return -ECONNREFUSED;
        }
        return r;
    }
}

fn dgram_write(
    fd: i32,
    e: &Entry,
    buf: usize,
    len: usize,
    to: Option<&SockAddr>,
    blocking: bool,
) -> i64 {
    if len > UDP_MAX_PAYLOAD {
        return -EMSGSIZE;
    }
    let target = match to {
        Some(dest) => {
            if e.aux >= 0 && e.peer.same_endpoint(dest) {
                e.aux
            } else if e.net >= 0 && e.peer.same_endpoint(dest) {
                e.net
            } else {
                let path = match netpath::udp_flow(dest, true) {
                    Some(p) => p,
                    None => return -EINVAL,
                };
                let r = open_net(&path, OpenFlags::READ | OpenFlags::WRITE);
                if r < 0 {
                    return r;
                }
                let nfd = r as i32;
                if e.cloexec {
                    set_cloexec(nfd);
                }
                let old = e.aux;
                update_entry(fd, |x| {
                    x.aux = nfd;
                    x.peer = *dest;
                });
                if old >= 0 && old != e.net {
                    close_fd(old);
                }
                nfd
            }
        }
        None => {
            if e.aux >= 0 {
                e.aux
            } else if e.net >= 0 && !e.peer.is_unspecified() {
                e.net
            } else {
                return -EDESTADDRREQ;
            }
        }
    };
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let r = raw3(SYS_WRITE, target as usize, buf, len);
        if r >= 0 {
            return r;
        }
        if r != -EAGAIN && r != -EINPROGRESS {
            return r;
        }
        if !blocking {
            return -EAGAIN;
        }
        if timed_out(start, e.opts.sndtimeo_ms) {
            return -EAGAIN;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

fn sock_write(
    fd: i32,
    e: &Entry,
    buf: usize,
    len: usize,
    flags: u32,
    to: Option<&SockAddr>,
) -> i64 {
    if buf == 0 && len > 0 {
        return -EFAULT;
    }
    let blocking = is_blocking(e, flags);
    match e.kind {
        Kind::Epoll => -EINVAL,
        Kind::Unix => {
            if e.shut & SHUT_WR_BIT != 0 || e.aux < 0 {
                return -EPIPE;
            }
            write_retry(e, e.aux, buf, len, blocking, flags)
        }
        Kind::Stream => {
            if e.shut & SHUT_WR_BIT != 0 {
                return -EPIPE;
            }
            if to.is_some() {
                return if matches!(e.state, State::Connected | State::Accepted) {
                    -EISCONN
                } else {
                    -ENOTCONN
                };
            }
            if e.net < 0 {
                if e.state == State::Connecting {
                    return -EINPROGRESS;
                }
                return -ENOTCONN;
            }
            if len == 0 {
                return 0;
            }
            write_retry(e, e.net, buf, len, blocking, flags)
        }
        Kind::Dgram => dgram_write(fd, e, buf, len, to, blocking),
    }
}

pub fn read(fd: i32, buf: usize, len: usize) -> Option<i64> {
    let e = get_entry(fd)?;
    let mut peer = e.peer;
    Some(sock_read(&e, fd, buf, len, 0, &mut peer))
}

pub fn write(fd: i32, buf: usize, len: usize) -> Option<i64> {
    let e = get_entry(fd)?;
    Some(sock_write(fd, &e, buf, len, 0, None))
}

pub fn sendto(fd: i32, buf: usize, len: usize, flags: u32, addr: usize, addrlen: u32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    let dest = if addr != 0 && addrlen != 0 {
        match unsafe { sockaddr::parse_user(addr as *const u8, addrlen) } {
            Ok(sa) => Some(sa),
            Err(err) => return err,
        }
    } else {
        None
    };
    sock_write(fd, &e, buf, len, flags, dest.as_ref())
}

pub fn recvfrom(fd: i32, buf: usize, len: usize, flags: u32, addr: usize, addrlen: usize) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    let mut peer = e.peer;
    let r = sock_read(&e, fd, buf, len, flags, &mut peer);
    if r >= 0 && addr != 0 {
        let w = unsafe { sockaddr::format_user(&peer, addr as *mut u8, addrlen as *mut u32) };
        if w < 0 {
            return w;
        }
    }
    r
}

// ── iovec / msghdr ────────────────────────────────────────────────────────

#[repr(C)]
#[derive(Clone, Copy)]
struct Iovec {
    base: usize,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: usize,
    namelen: u32,
    _pad0: u32,
    iov: usize,
    iovlen: usize,
    control: usize,
    controllen: usize,
    flags: i32,
    _pad1: u32,
}

const IOV_MAX: usize = 1024;

fn read_iov(idx: usize, iov: usize) -> Option<Iovec> {
    if iov == 0 {
        return None;
    }
    // SAFETY: the iovec array is caller memory, as for any syscall.
    Some(unsafe { ptr::read_unaligned((iov as *const Iovec).add(idx)) })
}

fn iov_total(iov: usize, count: usize) -> Option<usize> {
    if count > IOV_MAX {
        return None;
    }
    let mut total = 0usize;
    for i in 0..count {
        let v = read_iov(i, iov)?;
        total = total.saturating_add(v.len);
    }
    Some(total)
}

fn gather(iov: usize, count: usize, out: &mut [u8]) -> Result<usize, i64> {
    if count > IOV_MAX {
        return Err(-EINVAL);
    }
    let mut off = 0usize;
    for i in 0..count {
        let v = read_iov(i, iov).ok_or(-EFAULT)?;
        if v.base == 0 && v.len > 0 {
            return Err(-EFAULT);
        }
        let take = v.len.min(out.len() - off);
        if take > 0 {
            // SAFETY: caller memory; same contract as a kernel copy_from_user.
            unsafe {
                ptr::copy_nonoverlapping(v.base as *const u8, out.as_mut_ptr().add(off), take)
            };
            off += take;
        }
        if off == out.len() {
            break;
        }
    }
    Ok(off)
}

fn scatter(src: &[u8], iov: usize, count: usize) {
    let mut off = 0usize;
    for i in 0..count {
        if off == src.len() {
            break;
        }
        let Some(v) = read_iov(i, iov) else { break };
        let take = v.len.min(src.len() - off);
        if take > 0 {
            // SAFETY: caller memory.
            unsafe { ptr::copy_nonoverlapping(src.as_ptr().add(off), v.base as *mut u8, take) };
            off += take;
        }
    }
}

pub fn readv(fd: i32, iov: usize, count: usize) -> Option<i64> {
    let e = get_entry(fd)?;
    Some(match e.kind {
        Kind::Dgram => {
            let total = iov_total(iov, count).unwrap_or(DATAGRAM_READ_MAX);
            let cap = total.min(DATAGRAM_READ_MAX);
            let mut tmp = [0u8; DATAGRAM_READ_MAX];
            let mut peer = e.peer;
            let r = sock_read(&e, fd, tmp.as_mut_ptr() as usize, cap, 0, &mut peer);
            if r > 0 {
                scatter(&tmp[..r as usize], iov, count);
            }
            r
        }
        _ => {
            let mut total = 0i64;
            for i in 0..count.min(IOV_MAX) {
                let Some(v) = read_iov(i, iov) else {
                    return Some(-EFAULT);
                };
                if v.len == 0 {
                    continue;
                }
                let mut peer = e.peer;
                let r = sock_read(&e, fd, v.base, v.len, 0, &mut peer);
                if r < 0 {
                    return Some(if total > 0 { total } else { r });
                }
                total += r;
                if (r as usize) < v.len {
                    break;
                }
            }
            total
        }
    })
}

pub fn writev(fd: i32, iov: usize, count: usize) -> Option<i64> {
    let e = get_entry(fd)?;
    Some(match e.kind {
        Kind::Dgram => {
            let mut tmp = [0u8; UDP_MAX_PAYLOAD];
            let n = match gather(iov, count, &mut tmp) {
                Ok(n) => n,
                Err(err) => return Some(err),
            };
            dgram_write(fd, &e, tmp.as_ptr() as usize, n, None, is_blocking(&e, 0))
        }
        _ => {
            let mut total = 0i64;
            for i in 0..count.min(IOV_MAX) {
                let Some(v) = read_iov(i, iov) else {
                    return Some(-EFAULT);
                };
                if v.len == 0 {
                    continue;
                }
                let r = sock_write(fd, &e, v.base, v.len, 0, None);
                if r < 0 {
                    return Some(if total > 0 { total } else { r });
                }
                total += r;
                if (r as usize) < v.len {
                    break;
                }
            }
            total
        }
    })
}

pub fn sendmsg(fd: i32, msg: usize, flags: u32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if msg == 0 {
        return -EFAULT;
    }
    // SAFETY: caller memory, as for the corresponding kernel syscall.
    let hdr = unsafe { ptr::read_unaligned(msg as *const MsgHdr) };
    if hdr.control != 0 && hdr.controllen > 0 {
        // No ancillary data (SCM_RIGHTS, timestamps, ...) can be carried
        // over /net; refuse instead of silently dropping it.
        return -EOPNOTSUPP;
    }
    let dest = if hdr.name != 0 && hdr.namelen != 0 {
        match unsafe { sockaddr::parse_user(hdr.name as *const u8, hdr.namelen) } {
            Ok(sa) => Some(sa),
            Err(err) => return err,
        }
    } else {
        None
    };
    if e.kind == Kind::Dgram {
        let mut tmp = [0u8; UDP_MAX_PAYLOAD];
        let n = match gather(hdr.iov, hdr.iovlen, &mut tmp) {
            Ok(n) => n,
            Err(err) => return err,
        };
        return dgram_write(
            fd,
            &e,
            tmp.as_ptr() as usize,
            n,
            dest.as_ref(),
            is_blocking(&e, flags),
        );
    }
    let mut total = 0i64;
    for i in 0..hdr.iovlen.min(IOV_MAX) {
        let Some(v) = read_iov(i, hdr.iov) else {
            return -EFAULT;
        };
        if v.len == 0 {
            continue;
        }
        let r = sock_write(fd, &e, v.base, v.len, flags, dest.as_ref());
        if r < 0 {
            return if total > 0 { total } else { r };
        }
        total += r;
        if (r as usize) < v.len {
            break;
        }
    }
    total
}

pub fn recvmsg(fd: i32, msg: usize, flags: u32) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if msg == 0 {
        return -EFAULT;
    }
    // SAFETY: caller memory, as for the corresponding kernel syscall.
    let mut hdr = unsafe { ptr::read_unaligned(msg as *const MsgHdr) };
    let total = match iov_total(hdr.iov, hdr.iovlen) {
        Some(t) => t,
        None => return -EINVAL,
    };
    let cap = if e.kind == Kind::Dgram {
        total.min(DATAGRAM_READ_MAX)
    } else {
        total.min(1024)
    };
    let mut tmp = [0u8; 1024];
    let mut peer = e.peer;
    let r = sock_read(&e, fd, tmp.as_mut_ptr() as usize, cap, flags, &mut peer);
    if r < 0 {
        return r;
    }
    let n = r as usize;
    scatter(&tmp[..n], hdr.iov, hdr.iovlen);
    if hdr.name != 0 {
        let mut namelen = hdr.namelen;
        let w =
            unsafe { sockaddr::format_user(&peer, hdr.name as *mut u8, &mut namelen as *mut u32) };
        if w < 0 {
            return w;
        }
        hdr.namelen = namelen;
        // SAFETY: writing back the (possibly updated) namelen.
        unsafe { ptr::write_unaligned((msg + 8) as *mut u32, hdr.namelen) };
    }
    if hdr.control != 0 {
        // No ancillary data is ever produced.
        hdr.controllen = 0;
        // SAFETY: caller-provided msghdr.
        unsafe { ptr::write_unaligned((msg + 40) as *mut usize, hdr.controllen) };
    }
    // SAFETY: caller-provided msghdr.
    unsafe { ptr::write_unaligned((msg + 48) as *mut i32, 0) };
    n as i64
}

// ── shutdown / names ─────────────────────────────────────────────────────

pub fn shutdown(fd: i32, how: usize) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e.kind == Kind::Epoll {
        return -ENOTSOCK;
    }
    let how = how as u8;
    if how > SHUT_RDWR {
        return -EINVAL;
    }
    if how == SHUT_RD || how == SHUT_RDWR {
        update_entry(fd, |x| x.shut |= SHUT_RD_BIT);
    }
    if how == SHUT_WR || how == SHUT_RDWR {
        update_entry(fd, |x| x.shut |= SHUT_WR_BIT);
    }
    if e.kind == Kind::Unix {
        // Pipes do have a real half-close: dropping the write end makes the
        // peer's read return 0.
        if how == SHUT_WR || how == SHUT_RDWR {
            let aux = e.aux;
            update_entry(fd, |x| x.aux = -1);
            close_fd(aux);
        }
    } else if how == SHUT_RDWR {
        // /net has no half-close; closing the fid sends the FIN and the
        // local shut flags keep read/write returning 0/EPIPE.
        let net = e.net;
        let aux = e.aux;
        update_entry(fd, |x| {
            x.net = -1;
            x.aux = -1;
        });
        close_fd(net);
        if aux >= 0 && aux != net {
            close_fd(aux);
        }
    }
    0
}

pub fn getsockname(fd: i32, addr: usize, addrlen: usize) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e.kind == Kind::Epoll {
        return -ENOTSOCK;
    }
    let mut sa = e.local;
    sa.family = e.address_family();
    if sa.port == 0 && e.listen_port != 0 {
        sa.port = e.listen_port;
    }
    if e.kind != Kind::Unix && sa.port != 0 {
        if let Some(info) = lookup_tcp(sa.port, 0) {
            if info.local.port != 0 {
                sa = info.local;
            }
        }
    }
    if e.kind == Kind::Unix {
        sa = SockAddr::unix();
    }
    unsafe { sockaddr::format_user(&sa, addr as *mut u8, addrlen as *mut u32) }
}

pub fn getpeername(fd: i32, addr: usize, addrlen: usize) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e.kind == Kind::Epoll {
        return -ENOTSOCK;
    }
    let mut sa = e.peer;
    sa.family = e.address_family();
    match e.kind {
        Kind::Unix => {
            if e.primary < 0 && e.aux < 0 {
                return -ENOTCONN;
            }
            sa = SockAddr::unix();
        }
        Kind::Stream => {
            if !matches!(e.state, State::Connected | State::Accepted) {
                return -ENOTCONN;
            }
            if sa.port == 0 && e.local.port != 0 {
                if let Some(info) = lookup_tcp(e.local.port, 0) {
                    sa = info.remote;
                    sa.family = e.address_family();
                }
            }
        }
        Kind::Dgram => {
            if sa.is_unspecified() {
                return -ENOTCONN;
            }
        }
        Kind::Epoll => return -ENOTSOCK,
    }
    unsafe { sockaddr::format_user(&sa, addr as *mut u8, addrlen as *mut u32) }
}

// ── sockopts ─────────────────────────────────────────────────────────────

unsafe fn read_opt_i32(val: usize, len: u32) -> Result<i32, i64> {
    if val == 0 || len < 4 {
        return Err(-EINVAL);
    }
    // SAFETY: caller-provided optval pointer.
    Ok(unsafe { ptr::read_unaligned(val as *const i32) })
}

unsafe fn read_opt_timeval(val: usize, len: u32) -> Result<u32, i64> {
    if val == 0 || len < 16 {
        return Err(-EINVAL);
    }
    // SAFETY: caller-provided optval pointer; struct timeval is two 64-bit
    // fields on x86_64.
    let sec = unsafe { ptr::read_unaligned(val as *const i64) };
    // SAFETY: second field of the same timeval.
    let usec = unsafe { ptr::read_unaligned((val as *const i64).add(1)) };
    if sec < 0 || usec < 0 {
        return Err(-EINVAL);
    }
    let ms = (sec as u64).saturating_mul(1000) + (usec as u64) / 1000;
    Ok(ms.min(u32::MAX as u64) as u32)
}

unsafe fn write_opt(val: usize, len: usize, data: &[u8]) -> i64 {
    if len == 0 {
        return -EFAULT;
    }
    // SAFETY: caller-provided optlen pointer.
    let cap = unsafe { ptr::read_unaligned(len as *const u32) } as usize;
    if val == 0 {
        return -EFAULT;
    }
    let n = cap.min(data.len());
    if n > 0 {
        // SAFETY: caller-provided optval buffer of at least *optlen bytes.
        unsafe { ptr::copy_nonoverlapping(data.as_ptr(), val as *mut u8, n) };
    }
    // SAFETY: caller-provided optlen pointer.
    unsafe { ptr::write_unaligned(len as *mut u32, data.len() as u32) };
    0
}

pub fn setsockopt(fd: i32, level: i32, name: i32, val: usize, len: u32) -> i64 {
    let _e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if _e.kind == Kind::Epoll {
        return -ENOTSOCK;
    }
    match level {
        SOL_SOCKET => match name {
            SO_REUSEADDR => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.reuseaddr = v != 0);
                    0
                }
                Err(err) => err,
            },
            SO_REUSEPORT => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.reuseport = v != 0);
                    0
                }
                Err(err) => err,
            },
            SO_KEEPALIVE => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.keepalive = v != 0);
                    0
                }
                Err(err) => err,
            },
            SO_BROADCAST => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.broadcast = v != 0);
                    0
                }
                Err(err) => err,
            },
            SO_DONTROUTE => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.dontroute = v != 0);
                    0
                }
                Err(err) => err,
            },
            SO_RCVTIMEO => match unsafe { read_opt_timeval(val, len) } {
                Ok(ms) => {
                    update_entry(fd, |x| x.opts.rcvtimeo_ms = ms);
                    0
                }
                Err(err) => err,
            },
            SO_SNDTIMEO => match unsafe { read_opt_timeval(val, len) } {
                Ok(ms) => {
                    update_entry(fd, |x| x.opts.sndtimeo_ms = ms);
                    0
                }
                Err(err) => err,
            },
            SO_RCVBUF => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.rcvbuf = v.max(0) as u32);
                    0
                }
                Err(err) => err,
            },
            SO_SNDBUF => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.sndbuf = v.max(0) as u32);
                    0
                }
                Err(err) => err,
            },
            SO_LINGER => {
                if val == 0 || len < 8 {
                    return -EINVAL;
                }
                // SAFETY: caller-provided linger { int, int }.
                let on = unsafe { ptr::read_unaligned(val as *const i32) };
                // SAFETY: second int of the same struct.
                let secs = unsafe { ptr::read_unaligned((val as *const i32).add(1)) };
                update_entry(fd, |x| {
                    x.opts.linger_on = on != 0;
                    x.opts.linger_secs = secs.clamp(0, u16::MAX as i32) as u16;
                });
                0
            }
            _ => -ENOPROTOOPT,
        },
        IPPROTO_TCP => match name {
            TCP_NODELAY => match unsafe { read_opt_i32(val, len) } {
                Ok(v) => {
                    update_entry(fd, |x| x.opts.nodelay = v != 0);
                    0
                }
                Err(err) => err,
            },
            _ => -ENOPROTOOPT,
        },
        // TOS/TTL and friends have no /net equivalent: accept and drop them.
        IPPROTO_IP => 0,
        _ => -ENOPROTOOPT,
    }
}

pub fn getsockopt(fd: i32, level: i32, name: i32, val: usize, len: usize) -> i64 {
    let e = match get_entry(fd) {
        Some(e) => e,
        None => return -ENOTSOCK,
    };
    if e.kind == Kind::Epoll {
        return -ENOTSOCK;
    }
    match level {
        SOL_SOCKET => match name {
            SO_TYPE => unsafe { write_opt(val, len, &e.sock_type().to_ne_bytes()) },
            SO_DOMAIN => unsafe { write_opt(val, len, &(e.address_family() as i32).to_ne_bytes()) },
            SO_PROTOCOL => {
                let proto = if e.kind == Kind::Dgram { 17i32 } else { 6i32 };
                unsafe { write_opt(val, len, &proto.to_ne_bytes()) }
            }
            SO_ERROR => {
                let mut err = e.last_error;
                // A non-blocking connect only becomes observable later; the
                // connection table is the only status source /net offers.
                if e.state == State::Connecting {
                    if let Some(info) = lookup_tcp(e.local.port, e.peer.port) {
                        match info.state {
                            TcpState::Established => {
                                err = 0;
                                update_entry(fd, |x| x.state = State::Connected);
                            }
                            TcpState::Closed => {
                                // The attempt failed: release the fid so the
                                // application can retry connect().
                                err = ECONNREFUSED as i32;
                                let net = e.net;
                                update_entry(fd, |x| {
                                    x.state = State::Created;
                                    x.net = -1;
                                });
                                close_fd(net);
                            }
                            _ => {}
                        }
                    }
                }
                update_entry(fd, |x| x.last_error = 0);
                unsafe { write_opt(val, len, &err.to_ne_bytes()) }
            }
            SO_ACCEPTCONN => {
                let v = (e.state == State::Listening) as i32;
                unsafe { write_opt(val, len, &v.to_ne_bytes()) }
            }
            SO_REUSEADDR => unsafe {
                write_opt(val, len, &(e.opts.reuseaddr as i32).to_ne_bytes())
            },
            SO_REUSEPORT => unsafe {
                write_opt(val, len, &(e.opts.reuseport as i32).to_ne_bytes())
            },
            SO_KEEPALIVE => unsafe {
                write_opt(val, len, &(e.opts.keepalive as i32).to_ne_bytes())
            },
            SO_BROADCAST => unsafe {
                write_opt(val, len, &(e.opts.broadcast as i32).to_ne_bytes())
            },
            SO_DONTROUTE => unsafe {
                write_opt(val, len, &(e.opts.dontroute as i32).to_ne_bytes())
            },
            SO_RCVBUF => unsafe { write_opt(val, len, &e.opts.rcvbuf.to_ne_bytes()) },
            SO_SNDBUF => unsafe { write_opt(val, len, &e.opts.sndbuf.to_ne_bytes()) },
            SO_RCVTIMEO => {
                let ms = e.opts.rcvtimeo_ms as i64;
                let tv = [ms / 1000, (ms % 1000) * 1000];
                let mut bytes = [0u8; 16];
                bytes[0..8].copy_from_slice(&tv[0].to_ne_bytes());
                bytes[8..16].copy_from_slice(&tv[1].to_ne_bytes());
                unsafe { write_opt(val, len, &bytes) }
            }
            SO_SNDTIMEO => {
                let ms = e.opts.sndtimeo_ms as i64;
                let tv = [ms / 1000, (ms % 1000) * 1000];
                let mut bytes = [0u8; 16];
                bytes[0..8].copy_from_slice(&tv[0].to_ne_bytes());
                bytes[8..16].copy_from_slice(&tv[1].to_ne_bytes());
                unsafe { write_opt(val, len, &bytes) }
            }
            _ => -ENOPROTOOPT,
        },
        IPPROTO_TCP => match name {
            TCP_NODELAY => unsafe { write_opt(val, len, &(e.opts.nodelay as i32).to_ne_bytes()) },
            _ => -ENOPROTOOPT,
        },
        _ => -ENOPROTOOPT,
    }
}

// ── fd operations ────────────────────────────────────────────────────────

pub fn close(fd: i32) -> Option<i64> {
    let e = take_entry(fd)?;
    if e.aux >= 0 && e.aux != e.primary && e.aux != e.net {
        close_fd(e.aux);
    }
    if e.net >= 0 && e.net != e.primary {
        close_fd(e.net);
    }
    close_fd(e.primary);
    Some(0)
}

fn dup_impl(e: &Entry, target: Option<i32>) -> Result<i32, i64> {
    let nfd = match target {
        Some(t) => {
            let r = raw2(SYS_DUP2, e.primary as usize, t as usize);
            if r < 0 {
                return Err(r);
            }
            t
        }
        None => {
            let r = raw1(SYS_DUP, e.primary as usize);
            if r < 0 {
                return Err(r);
            }
            r as i32
        }
    };
    if nfd < 0 || nfd as usize >= MAX_TRACKED_FD {
        if target.is_none() {
            close_fd(nfd);
        }
        return Err(-EMFILE);
    }
    let aux = if e.aux >= 0 {
        match dup_fd(e.aux) {
            Ok(f) => f,
            Err(err) => {
                close_fd(nfd);
                return Err(err);
            }
        }
    } else {
        -1
    };
    let net = if e.net >= 0 {
        match dup_fd(e.net) {
            Ok(f) => f,
            Err(err) => {
                close_fd(aux);
                close_fd(nfd);
                return Err(err);
            }
        }
    } else {
        -1
    };
    let mut ne = *e;
    ne.primary = nfd;
    ne.aux = aux;
    ne.net = net;
    if e.cloexec {
        set_cloexec(nfd);
        set_cloexec(aux);
        set_cloexec(net);
    }
    if let Err(err) = install_entry(ne) {
        close_fd(aux);
        close_fd(net);
        close_fd(nfd);
        return Err(err);
    }
    Ok(nfd)
}

pub fn dup(fd: i32) -> Option<i64> {
    let e = get_entry(fd)?;
    Some(match dup_impl(&e, None) {
        Ok(n) => n as i64,
        Err(err) => err,
    })
}

pub fn dup2(old: i32, new: i32) -> Option<i64> {
    if old == new {
        return get_entry(old).map(|_| old as i64);
    }
    let olde = get_entry(old);
    if olde.is_none() {
        // dup2 must leave `new` untouched when `old` is invalid, so probe
        // before tearing anything down.
        let r = raw3(SYS_FCNTL, old.max(0) as usize, F_GETFD as usize, 0);
        if r < 0 {
            return None; // let the kernel report EBADF
        }
    }
    if let Some(e) = take_entry(new) {
        if e.aux >= 0 && e.aux != e.primary && e.aux != e.net {
            close_fd(e.aux);
        }
        if e.net >= 0 && e.net != e.primary {
            close_fd(e.net);
        }
        close_fd(e.primary);
    }
    let e = olde?;
    Some(match dup_impl(&e, Some(new)) {
        Ok(n) => n as i64,
        Err(err) => err,
    })
}

fn dup_min(e: &Entry, min_fd: i32, cloexec: bool) -> i64 {
    let mut target = min_fd.max(0);
    loop {
        if target as usize >= MAX_TRACKED_FD {
            return -EMFILE;
        }
        if get_entry(target).is_none() {
            // The fd may still be open in the kernel but untracked; F_DUPFD
            // requires the lowest *unused* fd, so ask the kernel.
            let r = raw3(SYS_FCNTL, target as usize, F_GETFD as usize, 0);
            if r == -EBADF {
                break;
            }
        }
        target += 1;
    }
    match dup_impl(e, Some(target)) {
        Ok(n) => {
            if cloexec {
                let _ = raw3(SYS_FCNTL, n as usize, F_SETFD as usize, FD_CLOEXEC);
                update_entry(n, |x| x.cloexec = true);
            }
            n as i64
        }
        Err(err) => err,
    }
}

pub fn fcntl(fd: i32, cmd: usize, arg: usize) -> Option<i64> {
    let e = get_entry(fd)?;
    Some(match cmd as i32 {
        F_DUPFD => dup_min(&e, arg as i32, false),
        F_DUPFD_CLOEXEC => dup_min(&e, arg as i32, true),
        F_GETFD => raw3(SYS_FCNTL, e.primary as usize, cmd, arg),
        F_SETFD => {
            let r = raw3(SYS_FCNTL, e.primary as usize, cmd, arg);
            if r >= 0 {
                let ce = arg & FD_CLOEXEC != 0;
                update_entry(fd, |x| x.cloexec = ce);
            }
            r
        }
        F_GETFL => (O_RDWR | (e.flags & O_NONBLOCK)) as i64,
        F_SETFL => {
            let nb = (arg as u32) & O_NONBLOCK;
            update_entry(fd, |x| x.flags = (x.flags & !O_NONBLOCK) | nb);
            0
        }
        _ => -EINVAL,
    })
}

pub fn ioctl(fd: i32, req: usize, arg: usize) -> Option<i64> {
    let _e = get_entry(fd)?;
    Some(match req {
        FIONBIO => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            // SAFETY: caller-provided int pointer.
            let v = unsafe { ptr::read_unaligned(arg as *const i32) };
            update_entry(fd, |x| {
                if v != 0 {
                    x.flags |= O_NONBLOCK;
                } else {
                    x.flags &= !O_NONBLOCK;
                }
            });
            0
        }
        FIONREAD => {
            if arg == 0 {
                return Some(-EFAULT);
            }
            // /net exposes no receive-queue occupancy: report what the
            // read-ahead can see (a probe parks at least one byte when the
            // socket is readable).
            let _ = prefetch(fd, 1);
            let n = with_table(|t| {
                t.slot_of(fd)
                    .map(|s| {
                        let e = &t.slots[s];
                        if e.used {
                            e.peek.available()
                        } else {
                            0
                        }
                    })
                    .unwrap_or(0)
            });
            // SAFETY: caller-provided int pointer.
            unsafe { ptr::write_unaligned(arg as *mut i32, n.min(i32::MAX as usize) as i32) };
            0
        }
        _ => -ENOTTY,
    })
}

// ── epoll ────────────────────────────────────────────────────────────────

const EPOLL_CLOEXEC: u32 = 0o2000000;
const EPOLL_CTL_ADD: i32 = 1;
const EPOLL_CTL_DEL: i32 = 2;
const EPOLL_CTL_MOD: i32 = 3;
/// `struct epoll_event` is packed on x86_64: `u32 events` + `u64 data`.
const EPOLL_EVENT_SIZE: usize = 12;

fn epoll_to_poll_events(events: u32) -> i16 {
    (events as i16) & (POLLIN | POLLOUT | POLLPRI | POLLERR | POLLHUP | POLLRDHUP)
}

fn epoll_read_event(ptr: usize) -> (u32, u64) {
    // SAFETY: caller-provided epoll_event.
    unsafe {
        (
            ptr::read_unaligned(ptr as *const u32),
            ptr::read_unaligned((ptr as *const u8).add(4) as *const u64),
        )
    }
}

fn write_epoll_event(out: &mut [u8; EPOLL_EVENT_SIZE], events: u32, data: u64) {
    out[0..4].copy_from_slice(&events.to_ne_bytes());
    out[4..12].copy_from_slice(&data.to_ne_bytes());
}

/// Apply one `epoll_ctl` operation to a watch list.
fn watch_apply(
    watches: &mut [Watch; MAX_WATCHES],
    op: i32,
    fd: i32,
    events: u32,
    data: u64,
) -> i64 {
    match op {
        EPOLL_CTL_ADD | EPOLL_CTL_MOD => match watches.iter().position(|w| w.fd == fd) {
            Some(i) if op == EPOLL_CTL_MOD => {
                watches[i].events = events;
                watches[i].data = data;
                0
            }
            Some(_) => -EEXIST,
            None if op == EPOLL_CTL_MOD => -ENOENT,
            None => match watches.iter().position(|w| w.fd < 0) {
                Some(i) => {
                    watches[i] = Watch { fd, events, data };
                    0
                }
                None => -ENOSPC,
            },
        },
        EPOLL_CTL_DEL => match watches.iter().position(|w| w.fd == fd) {
            Some(i) => {
                watches[i] = Watch::free();
                0
            }
            None => -ENOENT,
        },
        _ => -EINVAL,
    }
}

pub fn epoll_create(size: i32) -> i64 {
    if size <= 0 {
        return -EINVAL;
    }
    epoll_create1(0)
}

pub fn epoll_create1(flags: u32) -> i64 {
    if flags & !EPOLL_CLOEXEC != 0 {
        return -EINVAL;
    }
    let primary = match open_placeholder() {
        Ok(fd) => fd,
        Err(err) => return err,
    };
    if primary as usize >= MAX_TRACKED_FD {
        close_fd(primary);
        return -EMFILE;
    }
    if flags & EPOLL_CLOEXEC != 0 {
        set_cloexec(primary);
    }
    let mut e = Entry::free();
    e.used = true;
    e.kind = Kind::Epoll;
    e.flags = O_RDWR;
    e.primary = primary;
    e.cloexec = flags & EPOLL_CLOEXEC != 0;
    match install_entry(e) {
        Ok(()) => primary as i64,
        Err(err) => {
            close_fd(primary);
            err
        }
    }
}

pub fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: usize) -> i64 {
    match get_entry(epfd) {
        Some(e) if e.kind == Kind::Epoll => {}
        Some(_) => return -EINVAL,
        None => return -EBADF,
    }
    if fd < 0 || fd == epfd {
        return -EINVAL;
    }
    match get_entry(fd) {
        // No nested epoll: the readiness probe is a single-level walk.
        Some(e) if e.kind == Kind::Epoll => return -EINVAL,
        Some(_) => {}
        None => {
            // Untracked kernel fd: only accept it when it is really open.
            let r = raw3(SYS_FCNTL, fd as usize, F_GETFD as usize, 0);
            if r < 0 {
                return -EBADF;
            }
        }
    }
    if op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD {
        if event == 0 {
            return -EFAULT;
        }
        let (events, data) = epoll_read_event(event);
        let mut err = 0i64;
        update_entry(epfd, |x| {
            err = watch_apply(&mut x.watches, op, fd, events, data);
        });
        return err;
    }
    let mut err = 0i64;
    update_entry(epfd, |x| {
        err = watch_apply(&mut x.watches, op, fd, 0, 0);
    });
    err
}

/// `epoll_wait` / `epoll_pwait` (the signal mask argument is ignored:
/// the shim cannot restore it atomically around the wait).
pub fn epoll_pwait(epfd: i32, events: usize, maxevents: usize, timeout_ms: i32) -> i64 {
    let ep = match get_entry(epfd) {
        Some(e) if e.kind == Kind::Epoll => e,
        Some(_) => return -EINVAL,
        None => return -EBADF,
    };
    if maxevents == 0 || events == 0 {
        return -EINVAL;
    }
    let start = now_ms();
    let mut delay = RETRY_SLICE_MS;
    loop {
        let mut out = 0usize;
        for w in ep.watches.iter() {
            if w.fd < 0 || out >= maxevents {
                continue;
            }
            let rev = eval_fd(w.fd, epoll_to_poll_events(w.events));
            if rev == 0 {
                continue;
            }
            let mut ev = [0u8; EPOLL_EVENT_SIZE];
            write_epoll_event(&mut ev, rev as u32, w.data);
            // SAFETY: caller-provided event array with maxevents slots.
            unsafe {
                ptr::copy_nonoverlapping(
                    ev.as_ptr(),
                    (events as *mut u8).add(out * EPOLL_EVENT_SIZE),
                    EPOLL_EVENT_SIZE,
                );
            }
            out += 1;
        }
        if out > 0 || timeout_ms == 0 {
            return out as i64;
        }
        if timeout_ms > 0 && timed_out(start, timeout_ms as u32) {
            return 0;
        }
        let s = sleep_ms(delay);
        if s == -EINTR {
            return -EINTR;
        }
        delay = next_delay(delay);
    }
}

// ── fstat / statx ────────────────────────────────────────────────────────

/// Size of the kernel's `FileStat` (the `SYS_FSTAT` ABI).
const FILESTAT_SIZE: usize = 112;
/// Size of Linux `struct statx`.
const STATX_SIZE: usize = 256;
/// `STATX_BASIC_STATS`: the fields musl converts out of statx.
const STATX_BASIC_STATS: u32 = 0x7ff;
/// `AT_EMPTY_PATH`: operate on the fd itself.
const AT_EMPTY_PATH: u32 = 0x1000;

/// Fill a `SYS_FSTAT` buffer for a socket.
///
/// The kernel's `FileStat` puts `st_mode` at offset 16, while musl's
/// x86_64 `struct stat` (the buffer `fstat` passes when its build has no
/// `fstatat`) expects it at offset 24. Both are written so `S_ISSOCK` is
/// true either way; the overlapping fields are harmless.
fn stat_socket(out: &mut [u8; FILESTAT_SIZE]) {
    *out = [0; FILESTAT_SIZE];
    out[8..16].copy_from_slice(&1u64.to_ne_bytes()); // FileStat st_ino
    out[16..20].copy_from_slice(&0o140777u32.to_ne_bytes()); // FileStat S_IFSOCK|0777
    out[20..24].copy_from_slice(&1u32.to_ne_bytes()); // FileStat st_nlink
    out[24..28].copy_from_slice(&0o140777u32.to_ne_bytes()); // musl st_mode
    out[48..56].copy_from_slice(&4096u64.to_ne_bytes()); // FileStat st_blksize
    out[56..64].copy_from_slice(&4096u64.to_ne_bytes()); // musl st_blksize
}

/// Fill a Linux `struct statx` for a socket.
///
/// musl's `fstat` converts statx into its `struct stat` when the target
/// has no `fstatat` kstat path, so this is where a C program's `fstat`
/// actually lands.
fn statx_socket(out: &mut [u8; STATX_SIZE]) {
    *out = [0; STATX_SIZE];
    out[0..4].copy_from_slice(&STATX_BASIC_STATS.to_ne_bytes()); // stx_mask
    out[4..8].copy_from_slice(&4096u32.to_ne_bytes()); // stx_blksize
    out[16..20].copy_from_slice(&1u32.to_ne_bytes()); // stx_nlink
    out[28..30].copy_from_slice(&0o140777u16.to_ne_bytes()); // stx_mode (S_IFSOCK)
    out[32..40].copy_from_slice(&1u64.to_ne_bytes()); // stx_ino
}

/// Intercepted `fstat`: report `S_IFSOCK` for socket fds.
///
/// Returns `None` for non-socket fds so the dispatcher forwards them to
/// the kernel unchanged.
pub fn fstat(fd: i32, stat_ptr: usize) -> Option<i64> {
    get_entry(fd)?;
    if stat_ptr == 0 {
        return Some(-EFAULT);
    }
    let mut buf = [0u8; FILESTAT_SIZE];
    stat_socket(&mut buf);
    // SAFETY: caller-provided stat buffer, as for the kernel syscall.
    unsafe { ptr::copy_nonoverlapping(buf.as_ptr(), stat_ptr as *mut u8, FILESTAT_SIZE) };
    Some(0)
}

/// Intercepted `statx`: report `S_IFSOCK` for socket fds.
///
/// Only `AT_EMPTY_PATH` on an empty path is handled; anything else goes to
/// the kernel unchanged (which has no statx implementation).
pub fn statx(fd: i32, path: usize, flags: u32, statx_ptr: usize) -> Option<i64> {
    get_entry(fd)?;
    if flags & AT_EMPTY_PATH == 0 || path == 0 || statx_ptr == 0 {
        return None;
    }
    // SAFETY: caller-provided C string; only the first byte matters.
    if unsafe { ptr::read(path as *const u8) } != 0 {
        return None;
    }
    let mut buf = [0u8; STATX_SIZE];
    statx_socket(&mut buf);
    // SAFETY: caller-provided statx buffer.
    unsafe { ptr::copy_nonoverlapping(buf.as_ptr(), statx_ptr as *mut u8, STATX_SIZE) };
    Some(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_state_transitions() {
        assert_eq!(check_connect_state(State::Created), Ok(()));
        assert_eq!(check_connect_state(State::Bound), Ok(()));
        assert_eq!(check_connect_state(State::Connected), Err(-EISCONN));
        assert_eq!(check_connect_state(State::Accepted), Err(-EISCONN));
        assert_eq!(check_connect_state(State::Connecting), Err(-EALREADY));
        assert_eq!(check_connect_state(State::Listening), Err(-EINVAL));
    }

    #[test]
    fn parses_udp_header_v4() {
        let mut hdr = [0u8; UDP_HEADER_LEN];
        hdr[0] = 4;
        hdr[1..5].copy_from_slice(&[192, 168, 0, 7]);
        hdr[17..19].copy_from_slice(&5353u16.to_be_bytes());
        let sa = parse_udp_header(&hdr);
        assert_eq!(sa.family, AF_INET);
        assert_eq!(sa.port, 5353);
        assert_eq!(&sa.addr[..4], &[192, 168, 0, 7]);
    }

    #[test]
    fn parses_udp_header_v6() {
        let mut hdr = [0u8; UDP_HEADER_LEN];
        hdr[0] = 6;
        hdr[1..17].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        hdr[17..19].copy_from_slice(&123u16.to_be_bytes());
        let sa = parse_udp_header(&hdr);
        assert_eq!(sa.family, AF_INET6);
        assert_eq!(sa.port, 123);
    }

    #[test]
    fn tcp_state_names() {
        assert_eq!(TcpState::from_name("ESTABLISHED"), TcpState::Established);
        assert_eq!(TcpState::from_name("CLOSE-WAIT"), TcpState::CloseWait);
        assert_eq!(TcpState::from_name("TIME-WAIT"), TcpState::TimeWait);
        assert_eq!(TcpState::from_name("bogus"), TcpState::Unknown);
        assert!(TcpState::CloseWait.peer_closed());
        assert!(TcpState::LastAck.peer_closed());
        assert!(!TcpState::Established.peer_closed());
        assert!(!TcpState::SynSent.peer_closed());
    }

    #[test]
    fn entry_free_is_not_trackable() {
        let e = Entry::free();
        assert!(!e.used);
        assert_eq!(e.primary, -1);
        assert_eq!(e.net, -1);
        assert_eq!(e.aux, -1);
    }

    #[test]
    fn endpoint_matching() {
        let a = SockAddr::inet4([1, 2, 3, 4], 80);
        let b = SockAddr::inet4([1, 2, 3, 4], 80);
        let c = SockAddr::inet4([1, 2, 3, 4], 81);
        assert!(a.same_endpoint(&b));
        assert!(!a.same_endpoint(&c));
    }

    #[test]
    fn blocks_only_without_nonblock_flag() {
        let mut e = Entry::free();
        e.flags = O_RDWR;
        assert!(is_blocking(&e, 0));
        assert!(!is_blocking(&e, MSG_DONTWAIT));
        e.flags |= O_NONBLOCK;
        assert!(!is_blocking(&e, 0));
    }

    #[test]
    fn peek_buffer_stream() {
        let mut p = PeekBuf::new();
        let mut out = [0u8; 8];
        assert!(!p.has_buffered());
        assert_eq!(p.take(4, false, &mut out), None);
        assert_eq!(p.push(b"hello"), 5);
        assert!(p.has_buffered());
        let mut small = [0u8; 3];
        assert_eq!(p.take(3, false, &mut small), Some(3));
        assert_eq!(&small, b"hel");
        assert_eq!(p.available(), 2);
        assert_eq!(p.take(8, false, &mut out), Some(2));
        assert_eq!(&out[..2], b"lo");
        // Drained but not at EOF: nothing more to report.
        assert_eq!(p.take(8, false, &mut out), None);
        p.mark_eof();
        assert_eq!(p.take(8, false, &mut out), Some(0));
    }

    #[test]
    fn peek_buffer_datagram_truncates() {
        let mut p = PeekBuf::new();
        p.push(b"abcdef");
        let mut out = [0u8; 2];
        assert_eq!(p.take(2, true, &mut out), Some(2));
        assert_eq!(&out, b"ab");
        // The rest of the datagram is discarded, not left behind.
        assert!(!p.has_buffered());
        assert_eq!(p.take(2, true, &mut out), None);
    }

    #[test]
    fn peek_buffer_zero_datagram() {
        let mut p = PeekBuf::new();
        p.mark_zero_dgram();
        assert!(p.has_buffered());
        let mut out = [0u8; 4];
        assert_eq!(p.take(4, true, &mut out), Some(0));
        assert_eq!(p.take(4, true, &mut out), None);
    }

    #[test]
    fn peek_buffer_peek_does_not_consume() {
        let mut p = PeekBuf::new();
        p.push(b"abc");
        let mut out = [0u8; 2];
        assert_eq!(p.peek_into(2, &mut out), 2);
        assert_eq!(&out, b"ab");
        assert_eq!(p.available(), 3);
    }

    #[test]
    fn peek_buffer_capacity() {
        let mut p = PeekBuf::new();
        let big = [7u8; PEEK_MAX + 10];
        assert_eq!(p.push(&big), PEEK_MAX);
        assert_eq!(p.available(), PEEK_MAX);
    }

    #[test]
    fn peek_buffer_compacts_after_partial_take() {
        let mut p = PeekBuf::new();
        let ones = [1u8; PEEK_MAX];
        assert_eq!(p.push(&ones), PEEK_MAX);
        let mut out = [0u8; PEEK_MAX - 10];
        assert_eq!(p.take(PEEK_MAX - 10, false, &mut out), Some(PEEK_MAX - 10));
        assert_eq!(p.available(), 10);
        let twos = [2u8; PEEK_MAX];
        assert_eq!(p.push(&twos), PEEK_MAX - 10);
        assert_eq!(p.available(), PEEK_MAX);
        let mut out = [0u8; PEEK_MAX];
        assert_eq!(p.take(PEEK_MAX, false, &mut out), Some(PEEK_MAX));
        assert!(out[..10].iter().all(|&b| b == 1));
        assert!(out[10..].iter().all(|&b| b == 2));
    }

    #[test]
    fn parses_connection_lines() {
        let info =
            parse_conn_line("fid=7 local=10.0.0.2:8080 remote=10.0.0.1:40000 state=ESTABLISHED")
                .unwrap();
        assert_eq!(info.fid, 7);
        assert_eq!(info.local.port, 8080);
        assert_eq!(info.remote.port, 40000);
        assert_eq!(info.state, TcpState::Established);

        let info =
            parse_conn_line("fid=9 local_port=1234 remote=0.0.0.0:0 state=SYN-SENT").unwrap();
        assert_eq!(info.local.port, 1234);
        assert_eq!(info.state, TcpState::SynSent);

        assert!(parse_conn_line("none").is_none());
        assert!(parse_conn_line("").is_none());
    }

    #[test]
    fn parses_listener_lines() {
        let l = parse_listener_line("fid=3 port=8080 state=LISTEN mode=auto").unwrap();
        assert_eq!(
            (l.fid, l.port, l.accept_pool, l.pending),
            (3, 8080, false, false)
        );
        let l = parse_listener_line("fid=4 port=8080 state=ESTABLISHED mode=auto").unwrap();
        assert!(l.pending);
        let l = parse_listener_line("fid=5 port=8080 mode=accept backlog=2 states=LISTEN,LISTEN")
            .unwrap();
        assert!(l.accept_pool);
        assert!(!l.pending);
        let l =
            parse_listener_line("fid=5 port=8080 mode=accept backlog=2 states=LISTEN,ESTABLISHED")
                .unwrap();
        assert!(l.pending);
        // SYN-RECEIVED is still handshaking: accept cannot dequeue it.
        let l =
            parse_listener_line("fid=5 port=8080 mode=accept backlog=2 states=SYN-RECEIVED,LISTEN")
                .unwrap();
        assert!(!l.pending);
        assert!(parse_listener_line("none").is_none());
    }

    #[test]
    fn accept_ready_states() {
        for s in [
            TcpState::Established,
            TcpState::FinWait1,
            TcpState::FinWait2,
            TcpState::CloseWait,
            TcpState::LastAck,
            TcpState::TimeWait,
        ] {
            assert!(accept_ready_state(s), "{s:?}");
        }
        for s in [
            TcpState::Closed,
            TcpState::Listen,
            TcpState::SynSent,
            TcpState::SynRecvd,
            TcpState::Unknown,
        ] {
            assert!(!accept_ready_state(s), "{s:?}");
        }
    }

    #[test]
    fn listener_fallback_errnos() {
        assert!(listener_fallback(-ENOENT));
        assert!(listener_fallback(-EINVAL));
        assert!(listener_fallback(-EOPNOTSUPP));
        assert!(listener_fallback(-ENOSYS));
        assert!(!listener_fallback(-EADDRINUSE));
        assert!(!listener_fallback(-EMFILE));
    }

    #[test]
    fn epoll_watch_lifecycle() {
        let mut w = [Watch::free(); MAX_WATCHES];
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_MOD, 3, 1, 0), -ENOENT);
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_ADD, 3, 1, 0xa), 0);
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_ADD, 3, 1, 0), -EEXIST);
        assert_eq!(w[0].fd, 3);
        assert_eq!(w[0].data, 0xa);
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_MOD, 3, 4, 0xb), 0);
        assert_eq!((w[0].events, w[0].data), (4, 0xb));
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_DEL, 3, 0, 0), 0);
        assert_eq!(w[0].fd, -1);
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_DEL, 3, 0, 0), -ENOENT);
        assert_eq!(watch_apply(&mut w, 99, 3, 0, 0), -EINVAL);
        for i in 0..MAX_WATCHES {
            assert_eq!(watch_apply(&mut w, EPOLL_CTL_ADD, 10 + i as i32, 1, 0), 0);
        }
        assert_eq!(watch_apply(&mut w, EPOLL_CTL_ADD, 99, 1, 0), -ENOSPC);
    }

    #[test]
    fn epoll_event_roundtrip() {
        let mut buf = [0u8; EPOLL_EVENT_SIZE];
        let events = POLLIN as u32 | POLLRDHUP as u32;
        write_epoll_event(&mut buf, events, 0x1234_5678_9abc_def0);
        assert_eq!(buf.len(), 12);
        let (got_events, data) = epoll_read_event(buf.as_ptr() as usize);
        assert_eq!(got_events, events);
        assert_eq!(data, 0x1234_5678_9abc_def0);
    }

    #[test]
    fn epoll_masks_ignore_flags() {
        // EPOLLET (bit 31) and EPOLLONESHOT do not reach the readiness probe.
        assert_eq!(epoll_to_poll_events(1u32 << 31 | POLLIN as u32), POLLIN);
        assert_eq!(
            epoll_to_poll_events(POLLIN as u32 | POLLOUT as u32 | 0x2000),
            POLLIN | POLLOUT | POLLRDHUP
        );
        assert_eq!(epoll_to_poll_events(0), 0);
    }

    #[test]
    fn fstat_reports_socket() {
        let mut buf = [0u8; FILESTAT_SIZE];
        stat_socket(&mut buf);
        // Kernel FileStat layout.
        let mode = u32::from_ne_bytes(buf[16..20].try_into().unwrap());
        assert_eq!(mode & 0o170000, 0o140000); // S_IFSOCK
        let nlink = u32::from_ne_bytes(buf[20..24].try_into().unwrap());
        assert_eq!(nlink, 1);
        let blksize = u64::from_ne_bytes(buf[48..56].try_into().unwrap());
        assert_eq!(blksize, 4096);
        // musl x86_64 struct stat layout.
        let mode = u32::from_ne_bytes(buf[24..28].try_into().unwrap());
        assert_eq!(mode & 0o170000, 0o140000);
        let blksize = u64::from_ne_bytes(buf[56..64].try_into().unwrap());
        assert_eq!(blksize, 4096);
    }

    #[test]
    fn statx_reports_socket() {
        let mut buf = [0u8; STATX_SIZE];
        statx_socket(&mut buf);
        let mask = u32::from_ne_bytes(buf[0..4].try_into().unwrap());
        assert_eq!(mask, STATX_BASIC_STATS);
        let nlink = u32::from_ne_bytes(buf[16..20].try_into().unwrap());
        assert_eq!(nlink, 1);
        let mode = u16::from_ne_bytes(buf[28..30].try_into().unwrap());
        assert_eq!(mode & 0o170000, 0o140000);
        let ino = u64::from_ne_bytes(buf[32..40].try_into().unwrap());
        assert_eq!(ino, 1);
    }
}
