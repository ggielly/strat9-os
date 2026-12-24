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


use smoltcp::{
    socket::icmp,
    wire::{IpAddress, Ipv4Address, Ipv6Address},
};

use strate_net::{bounded::push_bounded, syscalls::call};

use crate::{
    ip::{icmp_checksum, icmpv6_checksum},
    state::{
        NetworkStrate, PendingPing, MAX_PENDING_PINGS, MAX_PING_REPLIES, PING_TIMEOUT_NS,
    },
};

impl NetworkStrate {
    pub(crate) fn process_icmp(&mut self, now_ns: u64) {
        // Expire timed-out pending pings.
        let before = self.pending_pings.len();
        self.pending_pings
            .retain(|ping| now_ns.saturating_sub(ping.send_ts_ns) < PING_TIMEOUT_NS);
        self.counters.ping_timeouts += (before - self.pending_pings.len()) as u64;

        // One packet at a time: copy it out to release the socket borrow
        // before calling handlers that need &mut self. Full-size copies keep
        // large echo requests/replies intact.
        loop {
            let (data, addr) = {
                let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
                if !socket.can_recv() {
                    break;
                }
                match socket.recv() {
                    Ok((data, addr)) => (data.to_vec(), addr),
                    Err(_) => break,
                }
            };

            if data.len() < 8 {
                continue;
            }

            match data[0] {
                8 => self.handle_echo_request_v4(&data, addr),
                128 => self.handle_echo_request_v6(&data, addr),
                0 => self.handle_echo_reply_v4(&data, addr, now_ns),
                129 => self.handle_echo_reply_v6(&data, addr, now_ns),
                _ => {}
            }
        }
    }

    /// Queue a ping reply for the handle that owns it, bounded in memory.
    fn push_ping_reply(&mut self, seq: u16, rtt_us: u64, file_id: u64) {
        push_bounded(
            &mut self.ping_replies,
            (seq, rtt_us, file_id),
            MAX_PING_REPLIES,
        );
    }

    /// Queue an outstanding ping, bounded: a client can send pings faster
    /// than the network answers and each entry lives for PING_TIMEOUT_NS.
    fn push_pending_ping(&mut self, ping: PendingPing) {
        push_bounded(&mut self.pending_pings, ping, MAX_PENDING_PINGS);
        self.counters.pings_sent += 1;
    }

    fn handle_echo_request_v4(&mut self, data: &[u8], addr: IpAddress) {
        let IpAddress::Ipv4(src) = addr else {
            return;
        };

        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        if !socket.can_send() {
            let _ = call::debug_log(b"[ping] echo request v4: can_send false\n");
            return;
        }

        // Build echo reply: swap type 8->0, keep ident+seq, recompute checksum.
        let payload_len = data.len();
        let Ok(buf) = socket.send(payload_len, IpAddress::Ipv4(src)) else {
            let _ = call::debug_log(b"[ping] echo request v4: send failed\n");
            return;
        };
        buf.copy_from_slice(data);
        buf[0] = 0;
        buf[1] = 0;
        let checksum = icmp_checksum(buf);
        buf[2..4].copy_from_slice(&checksum.to_be_bytes());
    }

    fn handle_echo_request_v6(&mut self, data: &[u8], addr: IpAddress) {
        let IpAddress::Ipv6(src) = addr else {
            return;
        };
        // Resolve the reply source before borrowing the socket: the checksum
        // covers the source address actually used by the interface.
        let reply_src = self.ipv6_reply_source(src);

        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        if !socket.can_send() {
            let _ = call::debug_log(b"[ping] echo request v6: can_send false\n");
            return;
        }

        // Build echo reply: swap type 128->129, keep ident+seq, recompute checksum.
        let payload_len = data.len();
        let Ok(buf) = socket.send(payload_len, IpAddress::Ipv6(src)) else {
            let _ = call::debug_log(b"[ping] echo request v6: send failed\n");
            return;
        };
        buf.copy_from_slice(data);
        buf[0] = 129;
        buf[1] = 0;

        let checksum = icmpv6_checksum(&reply_src.octets(), &src.octets(), buf);
        buf[2..4].copy_from_slice(&checksum.to_be_bytes());
    }

    fn handle_echo_reply_v4(&mut self, data: &[u8], addr: IpAddress, now_ns: u64) {
        if data.len() < 16 {
            return;
        }
        let ident = u16::from_be_bytes([data[4], data[5]]);
        if ident != self.ping_ident {
            return;
        }
        let token = u64::from_le_bytes(data[8..16].try_into().unwrap_or([0u8; 8]));
        if let Some(idx) = self
            .pending_pings
            .iter()
            .position(|p| p.token == token && !p.is_v6 && p.target == addr)
        {
            let pending = self.pending_pings.remove(idx);
            let rtt_us = now_ns.saturating_sub(pending.send_ts_ns) / 1000;
            self.push_ping_reply(pending.seq, rtt_us, pending.file_id);
        }
    }

    fn handle_echo_reply_v6(&mut self, data: &[u8], addr: IpAddress, now_ns: u64) {
        if data.len() < 16 {
            return;
        }
        let ident = u16::from_be_bytes([data[4], data[5]]);
        if ident != self.ping_ident {
            return;
        }
        let token = u64::from_le_bytes(data[8..16].try_into().unwrap_or([0u8; 8]));
        if let Some(idx) = self
            .pending_pings
            .iter()
            .position(|p| p.token == token && p.is_v6 && p.target == addr)
        {
            let pending = self.pending_pings.remove(idx);
            let rtt_us = now_ns.saturating_sub(pending.send_ts_ns) / 1000;
            self.push_ping_reply(pending.seq, rtt_us, pending.file_id);
        }
    }

    /// Best-effort IPv6 source address to use when talking to `peer`.
    ///
    /// ICMPv6 checksums cover the source address, so it must match what the
    /// interface will actually put in the IPv6 header.
    fn ipv6_reply_source(&self, peer: Ipv6Address) -> Ipv6Address {
        if peer.is_unicast_link_local() {
            return self.link_local_addr;
        }
        self.ipv6_config
            .as_ref()
            .map(|cfg| cfg.address.address())
            .unwrap_or(self.link_local_addr)
    }

    pub(crate) fn is_local_ipv4(&self, target: Ipv4Address) -> bool {
        self.ip_config
            .as_ref()
            .is_some_and(|cfg| cfg.host == target)
    }

    pub(crate) fn is_local_ipv6(&self, target: Ipv6Address) -> bool {
        if target == self.link_local_addr {
            return true;
        }
        self.ipv6_config
            .as_ref()
            .is_some_and(|cfg| cfg.address.address() == target)
    }

    pub(crate) fn send_ping(&mut self, target: Ipv4Address, seq: u16, file_id: u64) -> bool {
        if self.is_local_ipv4(target) {
            self.push_ping_reply(seq, 1, file_id);
            return true;
        }

        let token = self.alloc_ping_token();

        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        if !socket.is_open() {
            socket.bind(icmp::Endpoint::Ident(self.ping_ident)).ok();
        }
        if !socket.can_send() {
            let _ = call::debug_log(b"[ping] send_ping v4: can_send false\n");
            return false;
        }

        let payload_len = 40;
        let icmp_len = 8 + payload_len;
        let Ok(buf) = socket.send(icmp_len, IpAddress::Ipv4(target)) else {
            return false;
        };
        buf[0] = 8;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        buf[4..6].copy_from_slice(&self.ping_ident.to_be_bytes());
        buf[6..8].copy_from_slice(&seq.to_be_bytes());
        buf[8..16].copy_from_slice(&token.to_le_bytes());
        for byte in buf[16..icmp_len].iter_mut() {
            *byte = 0xAA;
        }
        let checksum = icmp_checksum(buf);
        buf[2..4].copy_from_slice(&checksum.to_be_bytes());

        self.push_pending_ping(PendingPing {
            seq,
            token,
            send_ts_ns: 0, // stamped by main loop before interface.poll()
            is_v6: false,
            file_id,
            target: IpAddress::Ipv4(target),
        });
        true
    }

    pub(crate) fn send_ping6(&mut self, target: Ipv6Address, seq: u16, file_id: u64) -> bool {
        if self.is_local_ipv6(target) {
            self.push_ping_reply(seq, 1, file_id);
            return true;
        }

        let token = self.alloc_ping_token();
        // Resolve the IPv6 source before borrowing the socket: it is covered
        // by the ICMPv6 checksum.
        let src = self.ipv6_reply_source(target);

        let socket = self.sockets.get_mut::<icmp::Socket>(self.icmp_handle);
        if !socket.is_open() {
            socket.bind(icmp::Endpoint::Ident(self.ping_ident)).ok();
        }
        if !socket.can_send() {
            let _ = call::debug_log(b"[ping] send_ping6: can_send false\n");
            return false;
        }

        let payload_len = 40;
        let icmp_len = 8 + payload_len;
        let Ok(buf) = socket.send(icmp_len, IpAddress::Ipv6(target)) else {
            return false;
        };
        buf[0] = 128;
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
        buf[4..6].copy_from_slice(&self.ping_ident.to_be_bytes());
        buf[6..8].copy_from_slice(&seq.to_be_bytes());
        buf[8..16].copy_from_slice(&token.to_le_bytes());
        for byte in buf[16..icmp_len].iter_mut() {
            *byte = 0xAA;
        }

        let checksum = icmpv6_checksum(&src.octets(), &target.octets(), buf);
        buf[2..4].copy_from_slice(&checksum.to_be_bytes());

        self.push_pending_ping(PendingPing {
            seq,
            token,
            send_ts_ns: 0, // stamped by main loop before interface.poll()
            is_v6: true,
            file_id,
            target: IpAddress::Ipv6(target),
        });
        true
    }
}
