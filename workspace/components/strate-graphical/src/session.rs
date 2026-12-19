//! Graphics-session accounting for the display server.
//!
//! # What a "session" is here
//!
//! A graphics session is one authenticated client connection to the display
//! server, identified by `(session_id, token)`. It belongs to exactly one
//! silo, owns the windows created through it, carries the graphics flags of
//! that silo (plus an optional per-connection read-only request), and expires
//! after the silo's `graphics_session_ttl_sec`.
//!
//! A session is *not* a window: one session may own many windows, and a
//! window is destroyed when its owning session is closed or expires. Windows
//! created by the server itself (the built-in demo) have owner `0` and are
//! not sessions.
//!
//! # Policy source
//!
//! The kernel validates `graphics_max_sessions` / `graphics_session_ttl_sec`
//! at `SYS_SILO_CREATE` time but does not enforce them. Userspace reads them
//! back from procfs:
//!
//! - `/proc/silos`: one tab-separated row per silo
//!   `id state tasks mem_used mem_min mem_max gfx_flags gfx_max gfx_ttl ...`
//! - `/proc/self/status`: `SiloId:` gives the silo of the calling task.
//!
//! All the logic below is pure: callers pass the monotonic clock value, so
//! counting and expiration are testable without a running kernel.

use alloc::{collections::BTreeMap, vec::Vec};

// Silo feature flags (mirrors `workspace/abi` / kernel `silo/mod.rs`).
pub const SILO_FLAG_GRAPHICS: u64 = 1 << 1;
pub const SILO_FLAG_WEBRTC_NATIVE: u64 = 1 << 2;
pub const SILO_FLAG_GRAPHICS_READ_ONLY: u64 = 1 << 3;
pub const SILO_FLAG_WEBRTC_TURN_FORCE: u64 = 1 << 4;

/// Per-silo graphics policy, as exposed by `/proc/silos`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GraphicsPolicy {
    /// Masked graphics flags (`SILO_FLAG_GRAPHICS*`, `SILO_FLAG_WEBRTC_*`).
    pub flags: u64,
    /// Maximum concurrent sessions for the silo (`0` = no capacity).
    pub max_sessions: u16,
    /// Session lifetime in seconds (`0` = expires immediately).
    pub ttl_sec: u32,
}

impl GraphicsPolicy {
    /// True when the silo is allowed to open graphics sessions.
    pub const fn graphics_enabled(&self) -> bool {
        self.flags & SILO_FLAG_GRAPHICS != 0
    }

    /// True when the silo forbids mutating graphics operations.
    pub const fn read_only(&self) -> bool {
        self.flags & SILO_FLAG_GRAPHICS_READ_ONLY != 0
    }
}

/// Parse the `SiloId:` field of `/proc/self/status` (or `/proc/<pid>/status`).
pub fn parse_silo_id(status: &str) -> Option<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("SiloId:") {
            return rest.trim().parse().ok();
        }
    }
    None
}

/// Parse `/proc/silos` into `silo_id -> GraphicsPolicy`.
///
/// Malformed rows are skipped; the first row is the column header.
pub fn parse_policies(proc_silos: &str) -> BTreeMap<u32, GraphicsPolicy> {
    let mut out = BTreeMap::new();
    for (idx, line) in proc_silos.lines().enumerate() {
        if idx == 0 || line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(sid) = cols.next().and_then(|v| v.parse::<u32>().ok()) else {
            continue;
        };
        // state, tasks, mem_used, mem_min, mem_max
        for _ in 0..5 {
            if cols.next().is_none() {
                break;
            }
        }
        let flags = cols.next().and_then(|v| v.parse::<u64>().ok());
        let max_sessions = cols.next().and_then(|v| v.parse::<u16>().ok());
        let ttl_sec = cols.next().and_then(|v| v.parse::<u32>().ok());
        let (Some(flags), Some(max_sessions), Some(ttl_sec)) = (flags, max_sessions, ttl_sec)
        else {
            continue;
        };
        out.insert(
            sid,
            GraphicsPolicy {
                flags,
                max_sessions,
                ttl_sec,
            },
        );
    }
    out
}

/// One active graphics session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: u64,
    /// Silo that opened the session.
    pub silo_id: u32,
    /// Secret required by every later operation on this session.
    pub token: u64,
    /// Effective flags: silo flags plus a possible read-only request.
    pub flags: u64,
    pub created_ns: u64,
    /// Monotonic deadline: the session is dead at or after this instant.
    pub expires_ns: u64,
}

impl SessionInfo {
    /// True when the session has reached its TTL.
    pub const fn is_expired(&self, now_ns: u64) -> bool {
        now_ns >= self.expires_ns
    }

    /// True when the client may perform mutating graphics operations.
    pub const fn may_mutate(&self) -> bool {
        self.flags & SILO_FLAG_GRAPHICS_READ_ONLY == 0
    }
}

/// Why a session could not be opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The silo does not have `SILO_FLAG_GRAPHICS`.
    NoGraphics,
    /// The silo already has `graphics_max_sessions` live sessions.
    LimitReached,
}

/// Why a session lookup/close failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    NotFound,
    BadToken,
    Expired,
}

/// Constant-time comparison of two session tokens.
fn ct_eq_u64(a: u64, b: u64) -> bool {
    let x = a ^ b;
    // Zero if and only if x == 0, without data-dependent branches.
    (x | x.wrapping_neg()) >> 63 == 0
}

/// Bounded table of live graphics sessions.
#[derive(Debug, Default)]
pub struct SessionTable {
    next_id: u64,
    sessions: BTreeMap<u64, SessionInfo>,
}

impl SessionTable {
    /// Create an empty table. Session ids start at 1 (`0` is the local owner).
    pub const fn new() -> Self {
        Self {
            next_id: 1,
            sessions: BTreeMap::new(),
        }
    }

    fn alloc_id(&mut self) -> u64 {
        loop {
            let id = self.next_id;
            // Wrap to 1, never to 0 (reserved for server-local windows).
            self.next_id = self.next_id.wrapping_add(1).max(1);
            if !self.sessions.contains_key(&id) {
                return id;
            }
        }
    }

    /// Number of live (non-expired at `now_ns`) sessions of a silo.
    pub fn active_for_silo(&self, silo_id: u32, now_ns: u64) -> usize {
        self.sessions
            .values()
            .filter(|s| s.silo_id == silo_id && !s.is_expired(now_ns))
            .count()
    }

    /// Open a session for `silo_id`.
    ///
    /// The silo policy is checked first (`GRAPHICS` flag, then capacity);
    /// `force_read_only` adds `SILO_FLAG_GRAPHICS_READ_ONLY` for this
    /// connection only. `token` is the secret later operations must present.
    pub fn open(
        &mut self,
        silo_id: u32,
        policy: &GraphicsPolicy,
        force_read_only: bool,
        token: u64,
        now_ns: u64,
    ) -> Result<SessionInfo, OpenError> {
        if !policy.graphics_enabled() {
            return Err(OpenError::NoGraphics);
        }
        let max = policy.max_sessions as usize;
        if max == 0 || self.active_for_silo(silo_id, now_ns) >= max {
            return Err(OpenError::LimitReached);
        }

        let mut flags = policy.flags;
        if force_read_only {
            flags |= SILO_FLAG_GRAPHICS_READ_ONLY;
        }
        let id = self.alloc_id();
        let info = SessionInfo {
            id,
            silo_id,
            token,
            flags,
            created_ns: now_ns,
            expires_ns: now_ns
                .saturating_add((policy.ttl_sec as u64).saturating_mul(1_000_000_000)),
        };
        self.sessions.insert(id, info);
        Ok(info)
    }

    /// Look up a session, rejecting a wrong token or an expired session.
    pub fn check(&self, id: u64, token: u64, now_ns: u64) -> Result<&SessionInfo, SessionError> {
        let s = self.sessions.get(&id).ok_or(SessionError::NotFound)?;
        if !ct_eq_u64(s.token, token) {
            return Err(SessionError::BadToken);
        }
        if s.is_expired(now_ns) {
            return Err(SessionError::Expired);
        }
        Ok(s)
    }

    /// Close a session and release its slot. The token must match.
    pub fn close(&mut self, id: u64, token: u64) -> Result<SessionInfo, SessionError> {
        match self.sessions.get(&id) {
            None => Err(SessionError::NotFound),
            Some(s) if !ct_eq_u64(s.token, token) => Err(SessionError::BadToken),
            Some(_) => Ok(self.sessions.remove(&id).expect("checked above")),
        }
    }

    /// Remove every expired session and return their ids so the caller can
    /// tear down the windows they own.
    pub fn expire(&mut self, now_ns: u64) -> Vec<u64> {
        let expired: Vec<u64> = self
            .sessions
            .values()
            .filter(|s| s.is_expired(now_ns))
            .map(|s| s.id)
            .collect();
        for id in &expired {
            self.sessions.remove(id);
        }
        expired
    }

    /// Total number of tracked sessions (including not-yet-reaped expired ones).
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// True when no session is tracked.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TTL: u32 = 60;
    const SEC: u64 = 1_000_000_000;

    fn policy(flags: u64, max: u16, ttl: u32) -> GraphicsPolicy {
        GraphicsPolicy {
            flags,
            max_sessions: max,
            ttl_sec: ttl,
        }
    }

    fn graphics(max: u16) -> GraphicsPolicy {
        policy(SILO_FLAG_GRAPHICS, max, TTL)
    }

    #[test]
    fn parses_proc_silos_rows() {
        let text = "id\tstate\ttasks\tmem_used\tmem_min\tmem_max\tgfx_flags\tgfx_sessions\tgfx_ttl\tlabel\tname\tstrates\n\
                    1\tRunning\t2\t4096\t0\tunlimited\t0\t0\t0\t-\tinit\t\n\
                    7\tRunning\t1\t2048\t0\tunlimited\t10\t2\t60\t-\tadmin\tweb-admin\n";
        let map = parse_policies(text);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map[&7],
            GraphicsPolicy {
                flags: 10,
                max_sessions: 2,
                ttl_sec: 60
            }
        );
        assert!(!map[&1].graphics_enabled());
        assert!(map[&7].graphics_enabled());
        assert!(map[&7].read_only());
    }

    #[test]
    fn parses_self_status_silo_id() {
        let text = "Name:\tdisplay-server\nState:\tR (running)\nTgid:\t4\nSiloId:\t12\nSiloLabel:\tdisplay\n";
        assert_eq!(parse_silo_id(text), Some(12));
        assert_eq!(parse_silo_id("Name:\tx\n"), None);
    }

    #[test]
    fn refuses_silo_without_graphics_flag() {
        let mut t = SessionTable::new();
        assert_eq!(
            t.open(3, &policy(0, 1, TTL), false, 1, 0),
            Err(OpenError::NoGraphics)
        );
        assert!(t.is_empty());
    }

    #[test]
    fn enforces_max_sessions_per_silo_independently() {
        let mut t = SessionTable::new();
        let a = graphics(2);
        let b = graphics(1);

        assert!(t.open(10, &a, false, 1, 0).is_ok());
        assert!(t.open(10, &a, false, 2, 0).is_ok());
        assert_eq!(t.open(10, &a, false, 3, 0), Err(OpenError::LimitReached));
        // Another silo has its own budget.
        assert!(t.open(20, &b, false, 4, 0).is_ok());
        assert_eq!(t.open(20, &b, false, 5, 0), Err(OpenError::LimitReached));
        assert_eq!(t.active_for_silo(10, 0), 2);
        assert_eq!(t.active_for_silo(20, 0), 1);
    }

    #[test]
    fn zero_max_sessions_has_no_capacity() {
        let mut t = SessionTable::new();
        assert_eq!(
            t.open(3, &policy(SILO_FLAG_GRAPHICS, 0, TTL), false, 1, 0),
            Err(OpenError::LimitReached)
        );
    }

    #[test]
    fn expires_after_ttl_and_frees_the_slot() {
        let mut t = SessionTable::new();
        let p = graphics(1);
        let s = t.open(1, &p, false, 0xABCD, 0).unwrap();
        assert_eq!(s.expires_ns, TTL as u64 * SEC);

        assert!(t.expire(TTL as u64 * SEC - 1).is_empty());
        assert_eq!(t.check(s.id, s.token, TTL as u64 * SEC - 1), Ok(&s));
        assert_eq!(
            t.check(s.id, s.token, TTL as u64 * SEC),
            Err(SessionError::Expired)
        );

        // The slot is logically free even before the reaper runs.
        assert!(t.open(1, &p, false, 2, TTL as u64 * SEC).is_ok());
        // First session, now expired, is reaped.
        assert_eq!(t.expire(TTL as u64 * SEC), alloc::vec![s.id]);
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn zero_ttl_expires_immediately() {
        let mut t = SessionTable::new();
        let s = t
            .open(1, &policy(SILO_FLAG_GRAPHICS, 1, 0), false, 7, 0)
            .unwrap();
        assert!(s.is_expired(0));
        assert_eq!(t.check(s.id, s.token, 0), Err(SessionError::Expired));
    }

    #[test]
    fn close_requires_token_and_frees_slot() {
        let mut t = SessionTable::new();
        let p = graphics(1);
        let s = t.open(1, &p, false, 0x1234, 0).unwrap();
        assert_eq!(t.close(s.id, 0x9999), Err(SessionError::BadToken));
        assert_eq!(t.active_for_silo(1, 0), 1);
        assert_eq!(t.close(s.id, 0x1234), Ok(s));
        assert_eq!(t.close(s.id, 0x1234), Err(SessionError::NotFound));
        // Slot is available again.
        assert!(t.open(1, &p, false, 9, 0).is_ok());
    }

    #[test]
    fn read_only_flag_comes_from_policy_or_request() {
        let mut t = SessionTable::new();
        let ro = policy(SILO_FLAG_GRAPHICS | SILO_FLAG_GRAPHICS_READ_ONLY, 4, TTL);
        let s = t.open(1, &ro, false, 1, 0).unwrap();
        assert!(!s.may_mutate());

        let rw = graphics(4);
        let forced = t.open(2, &rw, true, 2, 0).unwrap();
        assert!(!forced.may_mutate());
        let normal = t.open(3, &rw, false, 3, 0).unwrap();
        assert!(normal.may_mutate());
    }

    #[test]
    fn ids_are_unique_and_never_zero() {
        let mut t = SessionTable::new();
        let p = graphics(8);
        let mut seen = alloc::collections::BTreeSet::new();
        for tok in 0..8 {
            let s = t.open(1, &p, false, tok, 0).unwrap();
            assert_ne!(s.id, 0);
            assert!(seen.insert(s.id));
        }
    }
}
