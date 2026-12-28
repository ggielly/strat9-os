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

use alloc::{collections::BTreeMap, string::String};

use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{dhcpv4, dns, icmp, tcp, udp},
    time::Instant,
    wire::{EthernetAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address},
};
use strate_net::{
    dns_cache::DnsCache,
    ports::{alloc_ephemeral_port, EPHEMERAL_COUNT},
    syscalls::{clock_gettime_ns, getrandom},
};

use crate::{
    device::NetDevice,
    ip::{link_local_from_mac, IpConfig, Ipv6Config},
    resolve::DnsQueryState,
};

pub(crate) const PING_TIMEOUT_NS: u64 = 5_000_000_000;
/// Bound on queued ping replies; oldest are dropped first.
pub(crate) const MAX_PING_REPLIES: usize = 128;
/// Bound on in-flight pings: a client may write pings faster than the
/// peer answers, so the queue must not grow without limit.
pub(crate) const MAX_PENDING_PINGS: usize = 64;
/// How long a closed TCP socket may linger before being aborted.
pub(crate) const LINGER_TIMEOUT_NS: u64 = 60_000_000_000;

/// Idle TCP timeout: aborts half-open handshakes and dead connections.
pub(crate) const TCP_TIMEOUT: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(60);
/// Keep-alive interval: probes idle connections so `TCP_TIMEOUT` can fire.
pub(crate) const TCP_KEEP_ALIVE: smoltcp::time::Duration =
    smoltcp::time::Duration::from_secs(30);
/// Hard cap on user-visible TCP connections (each one costs ~32 KiB).
pub(crate) const MAX_TCP_CONNECTIONS: usize = 32;
/// Hard cap on `/net/tcp/listen*` handles (each owns a 32 KiB socket).
pub(crate) const MAX_TCP_LISTENERS: usize = 16;
/// Hard cap on bound/connected UDP sockets (each costs 128 KiB of buffers).
pub(crate) const MAX_UDP_SOCKETS: usize = 16;
/// Hard cap on open handles (fids) to bound per-process/global bookkeeping.
pub(crate) const MAX_OPEN_HANDLES: usize = 512;
/// Listening sockets behind one `/net/tcp/accept/<port>` handle.
pub(crate) const TCP_ACCEPT_BACKLOG: usize = 8;
/// Bound on accept handles (backlog sockets are the expensive part).
pub(crate) const MAX_TCP_ACCEPTORS: usize = 4;
/// Buffer sizes for TCP sockets.
pub(crate) const TCP_BUFFER_SIZE: usize = 16 * 1024;

#[derive(Default)]
pub(crate) struct NetCounters {
    pub(crate) ipc_requests: u64,
    pub(crate) dns_queries: u64,
    pub(crate) dns_timeouts: u64,
    pub(crate) dns_failures: u64,
    pub(crate) pings_sent: u64,
    pub(crate) ping_timeouts: u64,
    pub(crate) tcp_accepted: u64,
    pub(crate) tcp_rejected: u64,
    pub(crate) accept_recycled: u64,
}

pub(crate) struct PendingPing {
    pub(crate) seq: u16,
    pub(crate) token: u64,
    pub(crate) send_ts_ns: u64,
    pub(crate) is_v6: bool,
    /// Handle that requested the ping: replies are delivered only to it.
    pub(crate) file_id: u64,
    /// Address that was pinged: replies from any other source are ignored.
    pub(crate) target: IpAddress,
}

/// Maximum number of accepted-but-not-yet-served connections kept per
/// listener.  smoltcp has no accept queue, so strate-net emulates one: the
/// listening socket is replaced as soon as the handshake starts, and the
/// accepted socket waits here until the previous session ends.
pub(crate) const LISTEN_BACKLOG: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct TcpListenerState {
    /// Socket that is always kept in `LISTEN` on `port` (except for the
    /// instant between handshake detection and replacement).
    pub(crate) socket: SocketHandle,
    pub(crate) port: u16,
    pub(crate) auto_relisten: bool,
    /// Accepted connection currently served by this fid, if any.
    pub(crate) session: Option<SocketHandle>,
    /// Accepted connections waiting for `session` to finish.
    pub(crate) backlog: [Option<SocketHandle>; LISTEN_BACKLOG],
    /// Set when a session ended and the next read should report EOF (0 bytes).
    pub(crate) eof: bool,
}

impl TcpListenerState {
    pub(crate) fn new(socket: SocketHandle, port: u16, auto_relisten: bool) -> Self {
        Self {
            socket,
            port,
            auto_relisten,
            session: None,
            backlog: [None; LISTEN_BACKLOG],
            eof: false,
        }
    }

    /// Number of queued connections (diagnostics only).
    pub(crate) fn backlog_len(&self) -> usize {
        self.backlog.iter().filter(|slot| slot.is_some()).count()
    }

    /// Queue an accepted connection.  Returns false when the backlog is full.
    pub(crate) fn push_backlog(&mut self, handle: SocketHandle) -> bool {
        for slot in self.backlog.iter_mut() {
            if slot.is_none() {
                *slot = Some(handle);
                return true;
            }
        }
        false
    }

    /// Take the oldest queued connection.
    pub(crate) fn pop_backlog(&mut self) -> Option<SocketHandle> {
        for slot in self.backlog.iter_mut() {
            if let Some(handle) = slot.take() {
                return Some(handle);
            }
        }
        None
    }
}

#[derive(Copy, Clone)]
pub(crate) struct TcpConnState {
    pub(crate) socket: SocketHandle,
    pub(crate) local_port: u16,
    pub(crate) remote: IpEndpoint,
    /// Set on connections handed out by an accept handle: the acceptor fid
    /// that owns them until they are adopted. Closing the acceptor closes
    /// connections that were never adopted.
    pub(crate) origin: Option<u64>,
}

#[derive(Copy, Clone)]
pub(crate) struct UdpBoundState {
    pub(crate) socket: SocketHandle,
    pub(crate) local_port: u16,
    pub(crate) last_peer: Option<IpEndpoint>,
}

#[derive(Copy, Clone)]
pub(crate) struct UdpConnState {
    pub(crate) socket: SocketHandle,
    pub(crate) local_port: u16,
    pub(crate) remote: IpEndpoint,
}

/// A `/net/tcp/accept/<port>` handle: a pool of listening sockets on the
/// same port. smoltcp dispatches a new SYN to the first socket still in
/// `Listen`, so a pool provides a real backlog (see `transport.rs`).
pub(crate) struct TcpAcceptorState {
    pub(crate) port: u16,
    pub(crate) sockets: alloc::vec::Vec<SocketHandle>,
}

pub(crate) struct OpenedFile {
    pub(crate) path: String,
    pub(crate) cached_content: Option<alloc::vec::Vec<u8>>,
    /// Server-side base of the optional bulk ring (0 = none).
    pub(crate) bulk_base: u64,
    pub(crate) bulk_len: usize,
    /// `(sec, nsec)` when the handle was opened (reported as ctime).
    pub(crate) opened_at: (i64, u32),
    /// `(sec, nsec)` of the last read / readdir (reported as atime).
    pub(crate) accessed_at: (i64, u32),
}

impl OpenedFile {
    pub(crate) fn new(path: &str) -> Self {
        let now = strate_net::syscalls::realtime();
        Self {
            opened_at: now,
            accessed_at: now,
            path: String::from(path),
            cached_content: None,
            bulk_base: 0,
            bulk_len: 0,
        }
    }
}

pub(crate) struct NetworkStrate {
    pub(crate) device: NetDevice,
    pub(crate) interface: Interface,
    pub(crate) sockets: SocketSet<'static>,
    pub(crate) dhcp_handle: SocketHandle,
    pub(crate) dns_handle: SocketHandle,
    pub(crate) icmp_handle: SocketHandle,
    pub(crate) ip_config: Option<IpConfig>,
    pub(crate) ipv6_config: Option<Ipv6Config>,
    pub(crate) dns_servers: [Option<IpAddress>; 3],
    pub(crate) dns_from_dhcp: bool,
    pub(crate) link_local_addr: Ipv6Address,
    pub(crate) open_handles: BTreeMap<u64, OpenedFile>,
    /// fid -> sender that opened it. See `new_fid` / `is_owner`:
    /// sequential fids are guessable, so every operation must be checked
    /// against the opener's identity.
    pub(crate) handle_owners: BTreeMap<u64, u64>,
    pub(crate) tcp_listeners: BTreeMap<u64, TcpListenerState>,
    pub(crate) tcp_acceptors: BTreeMap<u64, TcpAcceptorState>,
    pub(crate) tcp_connections: BTreeMap<u64, TcpConnState>,
    pub(crate) udp_bound: BTreeMap<u64, UdpBoundState>,
    pub(crate) udp_connections: BTreeMap<u64, UdpConnState>,
    /// Bounded name -> address cache with a fixed TTL.
    pub(crate) dns_cache: DnsCache<IpAddress>,
    /// In-flight DNS queries, keyed by the fid that started them.
    pub(crate) dns_pending: BTreeMap<u64, DnsQueryState>,
    /// Closed TCP sockets still flushing their FIN, with the close timestamp.
    pub(crate) lingering_sockets: alloc::vec::Vec<(SocketHandle, u64)>,
    pub(crate) counters: NetCounters,
    pub(crate) next_fid: u64,
    pub(crate) ping_ident: u16,
    pub(crate) next_ping_token: u64,
    pub(crate) pending_pings: alloc::vec::Vec<PendingPing>,
    /// (sequence, rtt in µs, owning file id)
    pub(crate) ping_replies: alloc::vec::Vec<(u16, u64, u64)>,
    pub(crate) dhcp_enabled: bool,
}

impl NetworkStrate {
    pub(crate) fn new(mac: [u8; 6], mut device: NetDevice) -> Self {
        let mut config = Config::new(EthernetAddress(mac).into());
        // smoltcp derives TCP ISNs, DNS transaction ids/source ports, DHCP
        // xids and IPv4 ids from this seed. The default is 0: fully
        // predictable, which makes off-path spoofing trivial.
        config.random_seed = random_u64(
            clock_gettime_ns().unwrap_or(0)
                ^ u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0x9e, 0x37]),
        );
        config.slaac = true;
        let ping_ident = (config.random_seed >> 32) as u16;
        let next_ping_token = config.random_seed | 1;
        let mut interface = Interface::new(config, &mut device, Instant::from_micros(0));
        let mut sockets = SocketSet::new(alloc::vec![]);

        let link_local = link_local_from_mac(mac);
        interface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(link_local), 64));
        });

        let dhcp_socket = dhcpv4::Socket::new();
        let dhcp_handle = sockets.add(dhcp_socket);

        let dns_socket = dns::Socket::new(&[], alloc::vec![]);
        let dns_handle = sockets.add(dns_socket);

        let icmp_rx_buf = icmp::PacketBuffer::new(
            alloc::vec![icmp::PacketMetadata::EMPTY; 16],
            alloc::vec![0u8; 4096],
        );
        let icmp_tx_buf = icmp::PacketBuffer::new(
            alloc::vec![icmp::PacketMetadata::EMPTY; 16],
            alloc::vec![0u8; 4096],
        );
        let mut icmp_socket = icmp::Socket::new(icmp_rx_buf, icmp_tx_buf);
        icmp_socket.bind(icmp::Endpoint::Ident(ping_ident)).ok();
        let icmp_handle = sockets.add(icmp_socket);

        Self {
            device,
            interface,
            sockets,
            dhcp_handle,
            dns_handle,
            icmp_handle,
            ip_config: None,
            ipv6_config: None,
            dns_servers: [None; 3],
            dns_from_dhcp: false,
            link_local_addr: link_local,
            open_handles: BTreeMap::new(),
            handle_owners: BTreeMap::new(),
            tcp_listeners: BTreeMap::new(),
            tcp_acceptors: BTreeMap::new(),
            tcp_connections: BTreeMap::new(),
            udp_bound: BTreeMap::new(),
            udp_connections: BTreeMap::new(),
            dns_cache: DnsCache::new(crate::resolve::DNS_CACHE_CAPACITY),
            dns_pending: BTreeMap::new(),
            lingering_sockets: alloc::vec::Vec::new(),
            counters: NetCounters::default(),
            next_fid: 1,
            ping_ident,
            next_ping_token,
            pending_pings: alloc::vec::Vec::new(),
            ping_replies: alloc::vec::Vec::new(),
            dhcp_enabled: true,
        }
    }

    pub(crate) fn clear_ipv4_runtime_config(&mut self) {
        self.ip_config = None;
        self.interface.update_ip_addrs(|addrs| {
            let mut kept = [IpCidr::new(IpAddress::Ipv4(Ipv4Address::UNSPECIFIED), 0); 8];
            let mut n = 0usize;
            for addr in addrs.iter() {
                if matches!(addr, IpCidr::Ipv6(_)) && n < kept.len() {
                    kept[n] = *addr;
                    n += 1;
                }
            }
            addrs.clear();
            for addr in kept.into_iter().take(n) {
                let _ = addrs.push(addr);
            }
        });
        let _ = self.interface.routes_mut().remove_default_ipv4_route();
        self.refresh_dns_servers();
    }

    /// True when a TCP socket already owns `port` locally.
    pub(crate) fn tcp_local_port_in_use(&self, port: u16) -> bool {
        self.tcp_listeners.values().any(|state| state.port == port)
            || self.tcp_acceptors.values().any(|state| state.port == port)
            || self
                .tcp_connections
                .values()
                .any(|state| state.local_port == port)
    }

    /// Allocate an ephemeral TCP local port that is not already in use.
    pub(crate) fn alloc_tcp_ephemeral_port(&self) -> Option<u16> {
        alloc_ephemeral_port((self.next_fid as usize) % EPHEMERAL_COUNT, |port| {
            self.tcp_local_port_in_use(port)
        })
    }

    pub(crate) fn reset_dhcp_socket(&mut self) {
        self.sockets
            .get_mut::<dhcpv4::Socket>(self.dhcp_handle)
            .reset();
    }

    pub(crate) fn enable_dhcp(&mut self) {
        self.dhcp_enabled = true;
        self.dns_servers = [None; 3];
        self.dns_from_dhcp = false;
        self.clear_ipv4_runtime_config();
        self.reset_dhcp_socket();
    }

    pub(crate) fn alloc_ping_token(&mut self) -> u64 {
        // Sequential tokens let an off-path attacker forge echo replies.
        let fallback = self.next_ping_token;
        self.next_ping_token = self.next_ping_token.wrapping_add(1);
        random_u64(fallback)
    }

    pub(crate) fn udp_port_in_use(&self, port: u16) -> bool {
        self.udp_bound
            .values()
            .any(|state| state.local_port == port)
            || self
                .udp_connections
                .values()
                .any(|state| state.local_port == port)
    }

    pub(crate) fn alloc_udp_ephemeral_port(&self) -> Option<u16> {
        alloc_ephemeral_port((self.next_fid as usize) % EPHEMERAL_COUNT, |port| {
            self.udp_port_in_use(port)
        })
    }

    pub(crate) fn create_udp_socket(
        &mut self,
        local_port: u16,
    ) -> core::result::Result<SocketHandle, i32> {
        let rx_buf = udp::PacketBuffer::new(
            alloc::vec![udp::PacketMetadata::EMPTY; 32],
            alloc::vec![0u8; 65536],
        );
        let tx_buf = udp::PacketBuffer::new(
            alloc::vec![udp::PacketMetadata::EMPTY; 32],
            alloc::vec![0u8; 65536],
        );
        let mut socket = udp::Socket::new(rx_buf, tx_buf);
        if socket.bind(local_port).is_err() {
            return Err(-98);
        }
        Ok(self.sockets.add(socket))
    }

    pub(crate) fn tcp_state_name(state: tcp::State) -> &'static str {
        match state {
            tcp::State::Closed => "CLOSED",
            tcp::State::Listen => "LISTEN",
            tcp::State::SynSent => "SYN-SENT",
            tcp::State::SynReceived => "SYN-RECEIVED",
            tcp::State::Established => "ESTABLISHED",
            tcp::State::FinWait1 => "FIN-WAIT-1",
            tcp::State::FinWait2 => "FIN-WAIT-2",
            tcp::State::CloseWait => "CLOSE-WAIT",
            tcp::State::Closing => "CLOSING",
            tcp::State::LastAck => "LAST-ACK",
            tcp::State::TimeWait => "TIME-WAIT",
        }
    }

    pub(crate) fn alloc_fid(&mut self) -> u64 {
        let id = self.next_fid;
        self.next_fid += 1;
        id
    }

    /// Allocate the next fid and record its owner (the sender that opened
    /// it).
    ///
    /// Fids are small sequential integers, trivially guessable: without
    /// this ownership record, any process could read another process's TCP
    /// connection, hijack its UDP socket or reconfigure the IP stack by
    /// issuing operations on a guessed fid.
    pub(crate) fn new_fid(&mut self, owner: u64) -> u64 {
        let id = self.alloc_fid();
        self.handle_owners.insert(id, owner);
        id
    }

    /// True when `sender` opened `fid`. Unknown fids belong to nobody:
    /// every sender gets EBADF for them.
    pub(crate) fn is_owner(&self, fid: u64, sender: u64) -> bool {
        self.handle_owners.get(&fid) == Some(&sender)
    }

    /// Drop the ownership record of a closed fid.
    pub(crate) fn forget_handle(&mut self, fid: u64) {
        self.handle_owners.remove(&fid);
    }
}

/// Kernel entropy as a `u64`, with an explicit deterministic fallback.
fn random_u64(fallback: u64) -> u64 {
    let mut bytes = [0u8; 8];
    match getrandom(&mut bytes) {
        Ok(8) => u64::from_le_bytes(bytes),
        _ => fallback,
    }
}
