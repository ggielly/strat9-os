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

use super::*;
use crate::shell::pure::{valid_host_name, validate_ntp_response, NTP_HEADER_LEN};
use alloc::string::String;
use strat9_abi::ip::parse_ipv4_literal;

const NTP_PORT: u16 = 123;

/// Resolves ntp server.
fn resolve_ntp_server(server: &str) -> Result<[u8; 4], ShellError> {
    if let Some(ip) = parse_ipv4_literal(server) {
        return Ok(ip);
    }
    if !valid_host_name(server) {
        shell_println!("ntpdate: invalid server name '{}'", server);
        return Err(ShellError::InvalidArguments);
    }

    let path = alloc::format!("/net/resolve/{}", server);
    let fd = vfs::open(&path, vfs::OpenFlags::READ).map_err(|_| ShellError::ExecutionFailed)?;
    let mut buf = [0u8; 64];
    let n = vfs::read(fd, &mut buf).unwrap_or(0).min(buf.len());
    let _ = vfs::close(fd);
    if n == 0 {
        return Err(ShellError::ExecutionFailed);
    }
    let end = buf[..n].iter().position(|&b| b == b'\n').unwrap_or(n);
    let s = core::str::from_utf8(&buf[..end]).unwrap_or("").trim();
    parse_ipv4_literal(s).ok_or(ShellError::ExecutionFailed)
}

/// Formats ipv4.
fn format_ipv4(ip: &[u8; 4]) -> String {
    alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Sends an NTP request over UDP scheme and returns server transmit timestamp
/// as unix seconds + nanoseconds.
fn ntp_query(server_ip: &[u8; 4]) -> Result<(u64, u32), ShellError> {
    let path = alloc::format!(
        "/net/udp/connect/{}.{}.{}/{}/{}",
        server_ip[0],
        server_ip[1],
        server_ip[2],
        server_ip[3],
        NTP_PORT
    );
    let fd = vfs::open(&path, vfs::OpenFlags::RDWR).map_err(|_| ShellError::ExecutionFailed)?;

    // NTP packet: 48 bytes. LI=0, VN=4, Mode=3 (client).
    let mut req = [0u8; NTP_HEADER_LEN];
    req[0] = 0x23;
    req[2] = 6; // poll interval hint
    req[3] = 0xEC; // precision (~2^-20)

    // Use local monotonic clock as entropy for transmit fraction.
    let now_ns = crate::syscall::time::current_time_ns();
    let frac = (((now_ns % 1_000_000_000) as u128) << 32) / 1_000_000_000u128;
    req[44..48].copy_from_slice(&(frac as u32).to_be_bytes());

    let mut written = 0usize;
    while written < req.len() {
        match vfs::write(fd, &req[written..]) {
            Ok(0) | Err(_) => {
                let _ = vfs::close(fd);
                return Err(ShellError::ExecutionFailed);
            }
            Ok(n) => written += n.min(req.len() - written),
        }
    }

    let start_tick = crate::process::scheduler::ticks();
    let timeout_ticks = crate::arch::timer::TIMER_HZ.saturating_mul(3); // ~3s
    let mut resp = [0u8; 64];

    loop {
        if crate::shell::is_interrupted() {
            let _ = vfs::close(fd);
            return Err(ShellError::ExecutionFailed);
        }
        match vfs::read(fd, &mut resp) {
            Ok(0) | Err(crate::syscall::error::SyscallError::Again) => {}
            Ok(n) => {
                let _ = vfs::close(fd);
                let n = n.min(resp.len());
                if n < NTP_HEADER_LEN {
                    shell_println!("ntpdate: rejected: response is {} bytes", n);
                    return Err(ShellError::ExecutionFailed);
                }
                return validate_ntp_response(&resp[..n]).map_err(|e| {
                    shell_println!("ntpdate: rejected: {}", e.reason());
                    ShellError::ExecutionFailed
                });
            }
            Err(e) => {
                let _ = vfs::close(fd);
                shell_println!("ntpdate: query failed: {:?}", e);
                return Err(ShellError::ExecutionFailed);
            }
        }

        crate::process::yield_task();
        let elapsed = crate::process::scheduler::ticks().wrapping_sub(start_tick);
        if elapsed >= timeout_ticks {
            let _ = vfs::close(fd);
            shell_println!("ntpdate: timeout waiting for reply");
            return Err(ShellError::ExecutionFailed);
        }
    }
}

pub fn cmd_ntpdate(args: &[String]) -> Result<(), ShellError> {
    let server = args.first().map(|s| s.as_str()).unwrap_or("pool.ntp.org");
    shell_println!("ntpdate: querying {}...", server);

    let server_ip = match resolve_ntp_server(server) {
        Ok(ip) => ip,
        Err(_) => {
            shell_println!("  resolve failed for {}", server);
            return Err(ShellError::ExecutionFailed);
        }
    };

    match ntp_query(&server_ip) {
        Ok((unix_secs, unix_nanos)) => {
            shell_println!("  server: {}", format_ipv4(&server_ip));
            shell_println!("  unix:   {}.{:09} UTC", unix_secs, unix_nanos);
            let ns = unix_secs
                .saturating_mul(1_000_000_000)
                .saturating_add(unix_nanos as u64);
            crate::syscall::time::set_realtime_ns(ns);
            shell_println!("  kernel realtime clock set");
            Ok(())
        }
        Err(_) => {
            shell_println!(
                "  no valid NTP response from {} ({})",
                server,
                format_ipv4(&server_ip)
            );
            Err(ShellError::ExecutionFailed)
        }
    }
}
