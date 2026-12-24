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

//! Network commands (ping, ifconfig)
mod ifconfig;
mod netcmd;
mod nslookup;
mod ping_userspace;
mod telnet;

use crate::{
    shell::ShellError,
    shell_println,
    vfs::{self, OpenFlags},
};
use alloc::string::String;
pub use ifconfig::cmd_ifconfig;
pub use netcmd::cmd_net;
pub use nslookup::cmd_nslookup;
pub use ping_userspace::cmd_ping;
use strat9_abi::ip::{is_ipv4_literal_candidate, parse_ipv4_literal};
pub use telnet::cmd_telnet;

/// Read an ELF binary from a VFS path into a Vec<u8>.
/// Shared helper used by ping and other commands that spawn userspace binaries.
///
/// The image installs modules at `/initfs/<name>` (see
/// `tools/uefi-modules.manifest`), while some shell paths historically used
/// `/initfs/bin/<name>`. Both layouts are accepted so a path change cannot
/// make a userspace tool silently unlaunchable.
pub(super) fn read_elf(path: &str) -> Result<alloc::vec::Vec<u8>, ShellError> {
    let alternate = if let Some(name) = path.strip_prefix("/initfs/bin/") {
        Some(alloc::format!("/initfs/{}", name))
    } else if let Some(name) = path.strip_prefix("/initfs/") {
        Some(alloc::format!("/initfs/bin/{}", name))
    } else {
        None
    };
    let candidates = [Some(alloc::string::String::from(path)), alternate];

    for candidate in candidates.iter().flatten() {
        let Ok(fd) = vfs::open(candidate, OpenFlags::READ) else {
            continue;
        };
        let data = match vfs::read_all(fd) {
            Ok(data) => data,
            Err(_) => {
                let _ = vfs::close(fd);
                shell_println!("{}: read error", candidate);
                return Err(ShellError::ExecutionFailed);
            }
        };
        let _ = vfs::close(fd);
        return Ok(data);
    }

    shell_println!("{}: not found", path);
    Err(ShellError::ExecutionFailed)
}

/// Spawn a userspace ELF binary from `/initfs/<name>` (or the legacy
/// `/initfs/bin/<name>`) with the given shell arguments as `argv[1..]`.
/// Returns immediately after scheduling.
pub(super) fn spawn_elf_with_args(
    bin_path: &str,
    task_name: &'static str,
    args: &[String],
) -> Result<(), ShellError> {
    let data = read_elf(bin_path)?;
    let arg_strs: alloc::vec::Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match crate::process::elf::load_and_run_elf_with_args(&data, task_name, &arg_strs) {
        Ok(task_id) => {
            shell_println!("{}: started (task={})", task_name, task_id);
            Ok(())
        }
        Err(e) => {
            shell_println!("{}: failed to launch: {}", task_name, e);
            Err(ShellError::ExecutionFailed)
        }
    }
}

/// Performs the cmd ping spawn operation (launches /initfs/ping with args).
pub(super) fn cmd_ping_spawn_impl(args: &[String]) -> Result<(), ShellError> {
    // Early IPv4 validation : same behaviour as kping
    if let Some(target) = args.first() {
        if is_ipv4_literal_candidate(target) && parse_ipv4_literal(target).is_none() {
            shell_println!("ping: invalid IPv4 address: {}", target);
            return Ok(());
        }
    }
    spawn_elf_with_args("/initfs/ping", "ping", args)
}

/// Busy-wait for approximately `ms` milliseconds, yielding to other tasks.
pub(super) fn shell_sleep_ms(ms: u64) {
    let hz = crate::arch::timer::TIMER_HZ.max(1);
    let ticks_to_wait = ms.saturating_mul(hz).div_ceil(1000).max(1);
    let start = crate::process::scheduler::ticks();
    loop {
        crate::process::yield_task();
        if crate::process::scheduler::ticks().wrapping_sub(start) >= ticks_to_wait {
            break;
        }
    }
}

/// Validates an IPv4 literal before it is interpolated into a /net path.
fn require_ipv4(arg: &str, what: &str) -> Result<(), ShellError> {
    if parse_ipv4_literal(arg).is_none() {
        shell_println!("{}: invalid IPv4 address: {}", what, arg);
        return Err(ShellError::InvalidArguments);
    }
    Ok(())
}

/// Validates `a.b.c.d/prefix` before it is interpolated into a /net path.
fn require_cidr(arg: &str, what: &str) -> Result<(), ShellError> {
    let valid = match arg.split_once('/') {
        Some((addr, prefix)) => {
            parse_ipv4_literal(addr).is_some()
                && prefix
                    .parse::<u8>()
                    .map(|p| p <= 32)
                    .unwrap_or(false)
                && !prefix.is_empty()
        }
        None => false,
    };
    if !valid {
        shell_println!("{}: invalid IPv4 CIDR: {}", what, arg);
        return Err(ShellError::InvalidArguments);
    }
    Ok(())
}

/// Performs the cmd ifconfig operation.
pub(super) fn cmd_ifconfig_impl(args: &[String]) -> Result<(), ShellError> {
    if !args.is_empty() {
        match args[0].as_str() {
            "inet" => {
                if args.len() != 2 {
                    shell_println!("Usage: ifconfig inet <ipv4/prefix>");
                    return Err(ShellError::InvalidArguments);
                }
                require_cidr(&args[1], "ifconfig inet")?;
                let path = alloc::format!("/net/ip/set/{}", args[1]);
                write_path(&path, b"1")?;
                shell_println!("ifconfig: inet set to {}", args[1]);
                return Ok(());
            }
            "gateway" => {
                if args.len() == 2 && args[1].as_str() == "clear" {
                    write_path("/net/route/default/clear", b"1")?;
                    shell_println!("ifconfig: default gateway cleared");
                    return Ok(());
                }
                if args.len() != 2 {
                    shell_println!("Usage: ifconfig gateway <ipv4|clear>");
                    return Err(ShellError::InvalidArguments);
                }
                require_ipv4(&args[1], "ifconfig gateway")?;
                let path = alloc::format!("/net/route/default/set/{}", args[1]);
                write_path(&path, b"1")?;
                shell_println!("ifconfig: default gateway set to {}", args[1]);
                return Ok(());
            }
            "dns" => {
                if args.len() < 2 || args.len() > 4 {
                    shell_println!("Usage: ifconfig dns <ipv4> [ipv4] [ipv4]");
                    shell_println!("       ifconfig dns clear");
                    return Err(ShellError::InvalidArguments);
                }
                if args.len() == 2 && args[1].as_str() == "clear" {
                    write_path("/net/dns/set/0/0.0.0.0", b"1")?;
                    write_path("/net/dns/set/1/0.0.0.0", b"1")?;
                    write_path("/net/dns/set/2/0.0.0.0", b"1")?;
                    shell_println!("ifconfig: DNS cleared");
                    return Ok(());
                }
                for ip in &args[1..] {
                    require_ipv4(ip, "ifconfig dns")?;
                }
                write_path("/net/dns/set/0/0.0.0.0", b"1")?;
                write_path("/net/dns/set/1/0.0.0.0", b"1")?;
                write_path("/net/dns/set/2/0.0.0.0", b"1")?;
                for (idx, ip) in args[1..].iter().enumerate() {
                    let path = alloc::format!("/net/dns/set/{}/{}", idx, ip);
                    write_path(&path, b"1")?;
                }
                shell_println!("ifconfig: DNS updated");
                return Ok(());
            }
            "dhcp" => {
                if args.len() != 2 {
                    shell_println!("Usage: ifconfig dhcp <on|off>");
                    return Err(ShellError::InvalidArguments);
                }
                match args[1].as_str() {
                    "on" => {
                        write_path("/net/dhcp/enable", b"1")?;
                        shell_println!("ifconfig: DHCP enabled");
                        return Ok(());
                    }
                    "off" => {
                        write_path("/net/dhcp/disable", b"1")?;
                        shell_println!("ifconfig: DHCP disabled");
                        return Ok(());
                    }
                    _ => {
                        shell_println!("Usage: ifconfig dhcp <on|off>");
                        return Err(ShellError::InvalidArguments);
                    }
                }
            }
            _ => {
                shell_println!("Usage: ifconfig");
                shell_println!("       ifconfig inet <ipv4/prefix>");
                shell_println!("       ifconfig gateway <ipv4|clear>");
                shell_println!("       ifconfig dns <ipv4> [ipv4] [ipv4]");
                shell_println!("       ifconfig dns clear");
                shell_println!("       ifconfig dhcp <on|off>");
                return Err(ShellError::InvalidArguments);
            }
        }
    }

    let read_file = |path: &str| -> String {
        match vfs::open(path, OpenFlags::READ) {
            Ok(fd) => {
                // Read the whole file: a single fixed-size read truncated
                // multi-line scheme files such as /net/routes.
                let data = vfs::read_all(fd).unwrap_or_default();
                let _ = vfs::close(fd);
                let s = core::str::from_utf8(&data).unwrap_or("").trim();
                String::from(s)
            }
            Err(_) => String::from("(unavailable)"),
        }
    };

    let ip = read_file("/net/ip");
    let ip6 = read_file("/net/ip6");
    let gw = read_file("/net/gateway");
    let gw6 = read_file("/net/ip6/gateway");
    let route = read_file("/net/route");
    let routes = read_file("/net/routes");
    let dns = read_file("/net/dns");
    let dhcp = read_file("/net/dhcp");

    // Link state and media come from the kernel NIC registry, not /net: the
    // scheme is served by the strate-net silo and is absent until it binds.
    let ifaces = crate::hardware::nic::list_interfaces();
    if ifaces.is_empty() {
        shell_println!("(no network interface registered)");
    }

    for name in &ifaces {
        let (link, media, mac, driver) = match crate::hardware::nic::get_device(name) {
            Some(dev) => {
                let m = dev.mac_address();
                (
                    if dev.link_up() { "up" } else { "down" },
                    dev.media().as_str(),
                    alloc::format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        m[0],
                        m[1],
                        m[2],
                        m[3],
                        m[4],
                        m[5]
                    ),
                    String::from(dev.name()),
                )
            }
            None => (
                "unknown",
                "other",
                String::from("(unavailable)"),
                String::from("unknown"),
            ),
        };

        shell_println!("{}:", name);
        shell_println!("  driver   {}", driver);
        shell_println!("  media    {}", media);
        shell_println!("  link     {}", link);
        shell_println!("  hwaddr   {}", mac);
        shell_println!("  inet     {}", ip);
        shell_println!("  inet6    {}", ip6);
        shell_println!("  dhcp     {}", dhcp);
        shell_println!("  gateway  {}", gw);
        shell_println!("  gateway6 {}", gw6);
        shell_println!("  route    {}", route);
        shell_println!("  routes   {}", routes);
        shell_println!("  dns      {}", dns);
    }

    Ok(())
}

/// Writes path.
fn write_path(path: &str, data: &[u8]) -> Result<(), ShellError> {
    let fd = vfs::open(path, OpenFlags::WRITE).map_err(|_| ShellError::ExecutionFailed)?;
    let res = vfs::write(fd, data).map(|_| ());
    let _ = vfs::close(fd);
    res.map_err(|_| ShellError::ExecutionFailed)
}

/// Performs the cmd net operation.
pub(super) fn cmd_net_impl(args: &[String]) -> Result<(), ShellError> {
    if args.is_empty() {
        shell_println!("Usage: net route <show|add|del|default> ...");
        return Err(ShellError::InvalidArguments);
    }

    match args[0].as_str() {
        "route" => {
            if args.len() < 2 {
                shell_println!("Usage: net route <show|add|del|default> ...");
                return Err(ShellError::InvalidArguments);
            }

            match args[1].as_str() {
                "show" => {
                    let routes = match vfs::open("/net/routes", OpenFlags::READ) {
                        Ok(fd) => {
                            let data = vfs::read_all(fd).unwrap_or_default();
                            let _ = vfs::close(fd);
                            String::from(core::str::from_utf8(&data).unwrap_or("").trim())
                        }
                        Err(_) => String::from("(unavailable)"),
                    };
                    shell_println!("routes:");
                    shell_println!("{}", routes);
                    Ok(())
                }
                "add" => {
                    if args.len() != 4 {
                        shell_println!("Usage: net route add <cidr> <gateway>");
                        return Err(ShellError::InvalidArguments);
                    }
                    require_cidr(&args[2], "net route add")?;
                    require_ipv4(&args[3], "net route add")?;
                    let path = alloc::format!("/net/route/add/{}/{}", args[2], args[3]);
                    write_path(&path, b"1")?;
                    shell_println!("net route add: ok ({} via {})", args[2], args[3]);
                    Ok(())
                }
                "del" => {
                    if args.len() != 3 {
                        shell_println!("Usage: net route del <cidr>");
                        return Err(ShellError::InvalidArguments);
                    }
                    require_cidr(&args[2], "net route del")?;
                    let path = alloc::format!("/net/route/del/{}", args[2]);
                    write_path(&path, b"1")?;
                    shell_println!("net route del: ok ({})", args[2]);
                    Ok(())
                }
                "default" => {
                    if args.len() == 4 && args[2].as_str() == "set" {
                        require_ipv4(&args[3], "net route default")?;
                        let path = alloc::format!("/net/route/default/set/{}", args[3]);
                        write_path(&path, b"1")?;
                        shell_println!("net route default: ok (via {})", args[3]);
                        return Ok(());
                    }
                    if args.len() == 3 && args[2].as_str() == "clear" {
                        write_path("/net/route/default/clear", b"1")?;
                        shell_println!("net route default: cleared");
                        return Ok(());
                    }
                    shell_println!("Usage: net route default <set <gateway>|clear>");
                    Err(ShellError::InvalidArguments)
                }
                _ => {
                    shell_println!("Usage: net route <show|add|del|default> ...");
                    Err(ShellError::InvalidArguments)
                }
            }
        }
        _ => {
            shell_println!("Usage: net route <show|add|del|default> ...");
            Err(ShellError::InvalidArguments)
        }
    }
}
