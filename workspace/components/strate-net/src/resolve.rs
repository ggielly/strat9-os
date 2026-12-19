//! Asynchronous hostname resolution.
//!
//! The silo is single-threaded: a blocking DNS lookup would stall every
//! other socket (and any client could trigger it with one read of
//! `/net/resolve/<name>`, a trivial DoS). Resolution is therefore a state
//! machine: the first read starts a query on the smoltcp DNS socket and
//! returns `EAGAIN`; the serve loop keeps polling the interface, and the
//! next read collects the answer (or starts a fallback query).
//!
//! State is kept per fid. A bounded cache avoids repeating lookups, and
//! queries that outlive their deadline are cancelled even if the client
//! never reads again, so aborted reads cannot pin DNS query slots.

use alloc::vec::Vec;

use smoltcp::{
    socket::dns,
    wire::{DnsQueryType, IpAddress},
};

use crate::{
    ip::{parse_ipv4, parse_ipv6},
    state::NetworkStrate,
};

/// Maximum cached names (each family is cached separately).
pub(crate) const DNS_CACHE_CAPACITY: usize = 32;
/// smoltcp does not expose record TTLs: use a fixed, conservative one.
pub(crate) const DNS_CACHE_TTL_NS: u64 = 60_000_000_000;
/// Per-attempt deadline. smoltcp retransmits with exponential backoff and
/// rotates to the next configured server after its 10 s retransmit timeout,
/// so the deadline must exceed that to actually use a second server.
pub(crate) const DNS_QUERY_TIMEOUT_NS: u64 = 12_000_000_000;
/// Bound on in-flight queries (one smoltcp query slot each).
pub(crate) const MAX_PENDING_DNS: usize = 8;

pub(crate) struct DnsQueryState {
    pub(crate) handle: dns::QueryHandle,
    pub(crate) is_v6: bool,
    pub(crate) deadline_ns: u64,
    /// Deadline passed and the smoltcp query was cancelled: the next read
    /// reports `ETIMEDOUT` instead of silently restarting a query.
    pub(crate) expired: bool,
}

fn format_addr(addr: IpAddress) -> Vec<u8> {
    alloc::format!("{}\n", addr).into_bytes()
}

impl NetworkStrate {
    /// Produce the content of `/net/resolve/<name>`, or an errno:
    /// `-EAGAIN` while the query is in flight, `-ETIMEDOUT` after the
    /// deadline, `-ENOENT` when resolution failed.
    pub(crate) fn resolve_name(
        &mut self,
        file_id: u64,
        name: &str,
    ) -> core::result::Result<Vec<u8>, i32> {
        if name.is_empty() {
            return Err(-22);
        }
        if let Some(ip) = parse_ipv4(name) {
            return Ok(format_addr(IpAddress::Ipv4(ip)));
        }
        if let Some(ip) = parse_ipv6(name) {
            return Ok(format_addr(IpAddress::Ipv6(ip)));
        }

        let now_ns = crate::monotonic_ns();

        if self.dns_pending.contains_key(&file_id) {
            return self.poll_query(file_id, name, now_ns);
        }

        // Prefer the configured family, but fall back to the other one:
        // a previous AAAA failure would otherwise be retried on every read.
        let v6_first = self.ipv6_config.is_some();
        let mut cached = self.dns_cache.get(name, v6_first, now_ns);
        if cached.is_none() {
            cached = self.dns_cache.get(name, !v6_first, now_ns);
        }
        if let Some(addr) = cached {
            return Ok(format_addr(addr));
        }

        if self.ip_config.is_none() && self.ipv6_config.is_none() {
            return Err(-11);
        }
        self.make_room_for_query();
        match self.start_query(file_id, name, v6_first, now_ns) {
            Ok(()) => Err(-11),
            Err(err) => Err(err),
        }
    }

    /// Free an expired query slot if the pending table is full.
    ///
    /// Expired entries are only kept so that the next read reports
    /// `ETIMEDOUT` once; reclaiming them is always safe.
    fn make_room_for_query(&mut self) {
        if self.dns_pending.len() < MAX_PENDING_DNS {
            return;
        }
        let expired = self
            .dns_pending
            .iter()
            .find(|(_, pending)| pending.expired)
            .map(|(&file_id, _)| file_id);
        if let Some(file_id) = expired {
            self.dns_pending.remove(&file_id);
        }
    }

    /// Start one query on the smoltcp DNS socket (which handles
    /// retransmissions and rotating through the configured servers).
    fn start_query(
        &mut self,
        file_id: u64,
        name: &str,
        v6: bool,
        now_ns: u64,
    ) -> core::result::Result<(), i32> {
        let q_type = if v6 {
            DnsQueryType::Aaaa
        } else {
            DnsQueryType::A
        };
        let handle = {
            let cx = self.interface.context();
            let socket = self.sockets.get_mut::<dns::Socket>(self.dns_handle);
            match socket.start_query(cx, name, q_type) {
                Ok(handle) => handle,
                // No free query slot: the caller can retry later.
                Err(dns::StartQueryError::NoFreeSlot) => return Err(-11),
                Err(_) => return Err(-22),
            }
        };
        self.dns_pending.insert(
            file_id,
            DnsQueryState {
                handle,
                is_v6: v6,
                deadline_ns: now_ns.saturating_add(DNS_QUERY_TIMEOUT_NS),
                expired: false,
            },
        );
        self.counters.dns_queries += 1;
        Ok(())
    }

    /// Collect the result of the fid's in-flight query.
    fn poll_query(
        &mut self,
        file_id: u64,
        name: &str,
        now_ns: u64,
    ) -> core::result::Result<Vec<u8>, i32> {
        let (handle, is_v6, deadline_ns, expired) = {
            let pending = &self.dns_pending[&file_id];
            (
                pending.handle,
                pending.is_v6,
                pending.deadline_ns,
                pending.expired,
            )
        };
        if expired {
            self.dns_pending.remove(&file_id);
            return Err(-110);
        }

        match self
            .sockets
            .get_mut::<dns::Socket>(self.dns_handle)
            .get_query_result(handle)
        {
            Ok(addrs) => {
                self.dns_pending.remove(&file_id);
                if let Some(addr) = addrs.into_iter().next() {
                    self.dns_cache.put(
                        name,
                        is_v6,
                        addr,
                        now_ns.saturating_add(DNS_CACHE_TTL_NS),
                    );
                    return Ok(format_addr(addr));
                }
                self.counters.dns_failures += 1;
                self.try_fallback(file_id, name, is_v6, now_ns)
            }
            Err(dns::GetQueryResultError::Failed) => {
                self.dns_pending.remove(&file_id);
                self.counters.dns_failures += 1;
                self.try_fallback(file_id, name, is_v6, now_ns)
            }
            Err(dns::GetQueryResultError::Pending) => {
                if now_ns >= deadline_ns {
                    self.sockets
                        .get_mut::<dns::Socket>(self.dns_handle)
                        .cancel_query(handle);
                    self.dns_pending.remove(&file_id);
                    self.counters.dns_timeouts += 1;
                    return Err(-110);
                }
                Err(-11)
            }
        }
    }

    /// A failed AAAA query retries as A when IPv4 is configured.
    fn try_fallback(
        &mut self,
        file_id: u64,
        name: &str,
        failed_is_v6: bool,
        now_ns: u64,
    ) -> core::result::Result<Vec<u8>, i32> {
        if failed_is_v6 && self.ip_config.is_some() {
            return match self.start_query(file_id, name, false, now_ns) {
                Ok(()) => Err(-11),
                Err(err) => Err(err),
            };
        }
        Err(-2)
    }

    /// Cancel queries whose deadline passed so they stop occupying slots
    /// even when the client never reads the fid again. Called every serve
    /// loop iteration.
    pub(crate) fn poll_dns(&mut self, now_ns: u64) {
        let mut expired = Vec::new();
        for (&file_id, pending) in self.dns_pending.iter() {
            if !pending.expired && now_ns >= pending.deadline_ns {
                expired.push((file_id, pending.handle));
            }
        }
        for (file_id, handle) in expired {
            self.sockets
                .get_mut::<dns::Socket>(self.dns_handle)
                .cancel_query(handle);
            if let Some(pending) = self.dns_pending.get_mut(&file_id) {
                pending.expired = true;
            }
            self.counters.dns_timeouts += 1;
        }
    }

    /// Drop a fid's query state when the handle is closed.
    pub(crate) fn cancel_dns(&mut self, file_id: u64) {
        if let Some(pending) = self.dns_pending.remove(&file_id) {
            if !pending.expired {
                self.sockets
                    .get_mut::<dns::Socket>(self.dns_handle)
                    .cancel_query(pending.handle);
            }
        }
    }
}
