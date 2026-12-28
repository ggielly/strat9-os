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

use alloc::{string::String, vec, vec::Vec};
use core::fmt::Write;

use smoltcp::socket::tcp;
use strate_net::paths::ROOT_ENTRIES;

use crate::state::NetworkStrate;

impl NetworkStrate {
    pub(crate) fn generate_content(
        &mut self,
        file_id: u64,
        path: &str,
    ) -> core::result::Result<Vec<u8>, i32> {
        match path {
            "" => {
                let mut out = String::new();
                for name in ROOT_ENTRIES {
                    let _ = writeln!(out, "{}", name);
                }
                Ok(out.into_bytes())
            }
            "ip" => Ok(if let Some(ref cfg) = self.ip_config {
                alloc::format!("{}\n", cfg.address).into_bytes()
            } else {
                b"0.0.0.0/0\n".to_vec()
            }),
            "address" => Ok(if let Some(ref cfg) = self.ip_config {
                alloc::format!("{}\n", cfg.host).into_bytes()
            } else {
                b"0.0.0.0\n".to_vec()
            }),
            "prefix" => Ok(if let Some(ref cfg) = self.ip_config {
                alloc::format!("{}\n", cfg.prefix_len).into_bytes()
            } else {
                b"0\n".to_vec()
            }),
            "netmask" => Ok(if let Some(ref cfg) = self.ip_config {
                alloc::format!("{}\n", cfg.netmask).into_bytes()
            } else {
                b"0.0.0.0\n".to_vec()
            }),
            "broadcast" => Ok(if let Some(ref cfg) = self.ip_config {
                alloc::format!("{}\n", cfg.broadcast).into_bytes()
            } else {
                b"0.0.0.0\n".to_vec()
            }),
            "gateway" => Ok(if let Some(ref cfg) = self.ip_config {
                if let Some(gw) = cfg.gateway {
                    alloc::format!("{}\n", gw).into_bytes()
                } else {
                    b"0.0.0.0\n".to_vec()
                }
            } else {
                b"0.0.0.0\n".to_vec()
            }),
            "dns" => {
                let mut out = String::new();
                let mut wrote = false;
                for server in self.dns_servers.iter().flatten() {
                    let _ = writeln!(out, "{}", server);
                    wrote = true;
                }
                if !wrote {
                    out.push_str("0.0.0.0\n");
                }
                Ok(out.into_bytes())
            }
            "dhcp" => Ok(if self.dhcp_enabled {
                b"on\n".to_vec()
            } else {
                b"off\n".to_vec()
            }),
            "ip6" | "ip6/address" => {
                let addr = if let Some(ref cfg) = self.ipv6_config {
                    cfg.address.address()
                } else {
                    self.link_local_addr
                };
                Ok(alloc::format!("{}\n", addr).into_bytes())
            }
            "ip6/gateway" => Ok(if let Some(ref cfg) = self.ipv6_config {
                if let Some(gw) = cfg.gateway {
                    alloc::format!("{}\n", gw).into_bytes()
                } else {
                    b"::\n".to_vec()
                }
            } else {
                b"::\n".to_vec()
            }),
            "route" => Ok(if let Some(ref cfg) = self.ip_config {
                if let Some(gw) = cfg.gateway {
                    alloc::format!("default via {}\n", gw).into_bytes()
                } else if let Some(ref cfg6) = self.ipv6_config {
                    if let Some(gw) = cfg6.gateway {
                        alloc::format!("default via {}\n", gw).into_bytes()
                    } else {
                        b"none\n".to_vec()
                    }
                } else {
                    b"none\n".to_vec()
                }
            } else if let Some(ref cfg6) = self.ipv6_config {
                if let Some(gw) = cfg6.gateway {
                    alloc::format!("default via {}\n", gw).into_bytes()
                } else {
                    b"none\n".to_vec()
                }
            } else {
                b"none\n".to_vec()
            }),
            "routes" => {
                let mut content = Vec::new();
                self.interface.routes_mut().update(|table| {
                    for route in table.iter() {
                        let line = alloc::format!("{} via {}\n", route.cidr, route.via_router);
                        content.extend_from_slice(line.as_bytes());
                    }
                });
                if content.is_empty() {
                    content.extend_from_slice(b"none\n");
                }
                Ok(content)
            }
            "resolve" => Ok(b"use /net/resolve/<hostname>\n".to_vec()),
            "ping" => Ok(b"use /net/ping/<ipv4> or /net/ping6/<ipv6>\n".to_vec()),
            "tcp" => Ok(b"use /net/tcp/listen/<port>, /net/tcp/listen-once/<port>, /net/tcp/accept/<port>, /net/tcp/adopt/<fid>, /net/tcp/connect/<ip>/<port>[/<local_port>], /net/tcp/listeners, /net/tcp/connections, /net/tcp/stats\n".to_vec()),
            "tcp/listeners" => {
                let mut content = Vec::new();
                if self.tcp_listeners.is_empty() && self.tcp_acceptors.is_empty() {
                    content.extend_from_slice(b"none\n");
                } else {
                    for (fid, listener) in self.tcp_listeners.iter() {
                        let socket = self.sockets.get::<tcp::Socket>(listener.socket);
                        let mode = if listener.auto_relisten { "auto" } else { "once" };
                        let session = match listener.session {
                            Some(handle) => {
                                let s = self.sockets.get::<tcp::Socket>(handle);
                                Self::tcp_state_name(s.state())
                            }
                            None => "none",
                        };
                        let line = alloc::format!(
                            "fid={} port={} state={} mode={} session={} backlog={}\n",
                            fid,
                            listener.port,
                            Self::tcp_state_name(socket.state()),
                            mode,
                            session,
                            listener.backlog_len()
                        );
                        content.extend_from_slice(line.as_bytes());
                    }
                    for (fid, acceptor) in self.tcp_acceptors.iter() {
                        let states: Vec<&str> = acceptor
                            .sockets
                            .iter()
                            .map(|&handle| {
                                Self::tcp_state_name(
                                    self.sockets.get::<tcp::Socket>(handle).state(),
                                )
                            })
                            .collect();
                        let line = alloc::format!(
                            "fid={} port={} mode=accept backlog={} states={}\n",
                            fid,
                            acceptor.port,
                            acceptor.sockets.len(),
                            states.join(",")
                        );
                        content.extend_from_slice(line.as_bytes());
                    }
                }
                Ok(content)
            }
            "tcp/connections" => {
                let mut content = Vec::new();
                if self.tcp_connections.is_empty() {
                    content.extend_from_slice(b"none\n");
                } else {
                    for (fid, conn) in self.tcp_connections.iter() {
                        let socket = self.sockets.get::<tcp::Socket>(conn.socket);
                        let local = socket.local_endpoint();
                        let remote = socket.remote_endpoint();
                        let line = match (local, remote) {
                            (Some(local), Some(remote)) => alloc::format!(
                                "fid={} local={} remote={} state={}\n",
                                fid,
                                local,
                                remote,
                                Self::tcp_state_name(socket.state())
                            ),
                            _ => alloc::format!(
                                "fid={} local_port={} remote={} state={}\n",
                                fid,
                                conn.local_port,
                                conn.remote,
                                Self::tcp_state_name(socket.state())
                            ),
                        };
                        content.extend_from_slice(line.as_bytes());
                    }
                }
                Ok(content)
            }
            "tcp/stats" => {
                let listeners = self.tcp_listeners.len();
                let connections = self.tcp_connections.len();
                let mut established = 0usize;
                let mut connecting = 0usize;
                let mut closing = 0usize;
                for conn in self.tcp_connections.values() {
                    let socket = self.sockets.get::<tcp::Socket>(conn.socket);
                    match socket.state() {
                        tcp::State::Established => established += 1,
                        tcp::State::SynSent | tcp::State::SynReceived => connecting += 1,
                        tcp::State::Closed => {}
                        _ => closing += 1,
                    }
                }
                Ok(alloc::format!(
                    "listeners={}\nconnections={}\nestablished={}\nconnecting={}\nclosing={}\n",
                    listeners,
                    connections,
                    established,
                    connecting,
                    closing
                )
                .into_bytes())
            }
            "stats" => {
                let dev = self.device.stats();
                let mut established = 0usize;
                let mut connecting = 0usize;
                let mut closing = 0usize;
                for conn in self.tcp_connections.values() {
                    let socket = self.sockets.get::<tcp::Socket>(conn.socket);
                    match socket.state() {
                        tcp::State::Established => established += 1,
                        tcp::State::SynSent | tcp::State::SynReceived => connecting += 1,
                        tcp::State::Closed => {}
                        _ => closing += 1,
                    }
                }
                let cached_bytes: usize = self
                    .open_handles
                    .values()
                    .filter_map(|handle| handle.cached_content.as_ref())
                    .map(|content| content.len())
                    .sum();
                let mut out = String::new();
                let _ = writeln!(out, "rx_frames={}", dev.rx_frames);
                let _ = writeln!(out, "rx_errors={}", dev.rx_errors);
                let _ = writeln!(out, "tx_frames={}", dev.tx_frames);
                let _ = writeln!(out, "tx_drops={}", dev.tx_drops);
                let _ = writeln!(out, "nic_rx_frames={}", dev.nic_rx_frames);
                let _ = writeln!(out, "nic_tx_frames={}", dev.nic_tx_frames);
                let _ = writeln!(out, "nic_irqs={}", dev.nic_irqs);
                let _ = writeln!(out, "nic_rx_dropped={}", dev.nic_rx_dropped);
                let _ = writeln!(out, "nic_tx_dropped={}", dev.nic_tx_dropped);
                let _ = writeln!(out, "tcp_listeners={}", self.tcp_listeners.len());
                let _ = writeln!(out, "tcp_acceptors={}", self.tcp_acceptors.len());
                let _ = writeln!(out, "tcp_connections={}", self.tcp_connections.len());
                let _ = writeln!(
                    out,
                    "tcp_unadopted={}",
                    self.tcp_connections
                        .values()
                        .filter(|conn| conn.origin.is_some())
                        .count()
                );
                let _ = writeln!(out, "tcp_established={}", established);
                let _ = writeln!(out, "tcp_connecting={}", connecting);
                let _ = writeln!(out, "tcp_closing={}", closing);
                let _ = writeln!(out, "udp_bound={}", self.udp_bound.len());
                let _ = writeln!(out, "udp_connections={}", self.udp_connections.len());
                let _ = writeln!(out, "open_handles={}", self.open_handles.len());
                let _ = writeln!(out, "owned_handles={}", self.handle_owners.len());
                let _ = writeln!(out, "next_fid={}", self.next_fid);
                let _ = writeln!(out, "linger_sockets={}", self.lingering_sockets.len());
                let _ = writeln!(out, "sockets={}", self.sockets.iter().count());
                let tcp_sockets = self.tcp_listeners.len()
                    + self.tcp_connections.len()
                    + self
                        .tcp_acceptors
                        .values()
                        .map(|acceptor| acceptor.sockets.len())
                        .sum::<usize>();
                let _ = writeln!(out, "tcp_sockets={}", tcp_sockets);
                let _ = writeln!(
                    out,
                    "tcp_buffer_bytes~={}",
                    tcp_sockets * 2 * crate::state::TCP_BUFFER_SIZE
                );
                let _ = writeln!(out, "cached_content_bytes={}", cached_bytes);
                let _ = writeln!(out, "pending_pings={}", self.pending_pings.len());
                let _ = writeln!(out, "ping_replies={}", self.ping_replies.len());
                let _ = writeln!(out, "dns_pending={}", self.dns_pending.len());
                let _ = writeln!(out, "dns_cache_entries={}", self.dns_cache.len());
                let _ = writeln!(out, "dns_cache_hits={}", self.dns_cache.hits());
                let _ = writeln!(out, "dns_cache_misses={}", self.dns_cache.misses());
                let _ = writeln!(out, "dns_queries={}", self.counters.dns_queries);
                let _ = writeln!(out, "dns_timeouts={}", self.counters.dns_timeouts);
                let _ = writeln!(out, "dns_failures={}", self.counters.dns_failures);
                let _ = writeln!(out, "pings_sent={}", self.counters.pings_sent);
                let _ = writeln!(out, "ping_timeouts={}", self.counters.ping_timeouts);
                let _ = writeln!(out, "tcp_accepted={}", self.counters.tcp_accepted);
                let _ = writeln!(out, "tcp_rejected={}", self.counters.tcp_rejected);
                let _ = writeln!(out, "accept_recycled={}", self.counters.accept_recycled);
                let _ = writeln!(out, "ipc_requests={}", self.counters.ipc_requests);
                Ok(out.into_bytes())
            }
            "udp" => Ok(b"use /net/udp/bind/<port>, /net/udp/connect/<ip>/<port> or /net/udp/send/<ip>/<port>\n".to_vec()),
            path if path.starts_with("resolve/") => {
                let name = &path[8..];
                self.resolve_name(file_id, name)
            }
            path if path.starts_with("ping/") || path.starts_with("ping6/") => {
                // Replies are global in the ICMP socket: hand each one only
                // to the handle that requested that ping.
                if let Some(pos) = self
                    .ping_replies
                    .iter()
                    .position(|&(_, _, fid)| fid == file_id)
                {
                    let (seq, rtt_us, _) = self.ping_replies.remove(pos);
                    let mut buf = vec![0u8; 10];
                    buf[0..2].copy_from_slice(&seq.to_le_bytes());
                    buf[2..10].copy_from_slice(&rtt_us.to_le_bytes());
                    Ok(buf)
                } else {
                    Ok(Vec::new())
                }
            }
            _ => Err(-9),
        }
    }
}
