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

/// Idle limit before leaving an interactive telnet session (about ten
/// minutes: one tick per 10 ms poll).  Ctrl+C always exits earlier.
const TELNET_IDLE_LIMIT_TICKS: u32 = 60_000;

/// Open a TCP connection and exchange data interactively.
///
/// Usage: `telnet <ip> <port> [--http]`
///
/// With `--http`, sends an HTTP GET and prints the response.
pub fn cmd_telnet(args: &[String]) -> Result<(), ShellError> {
    if args.len() < 2 {
        shell_println!("Usage: telnet <ip> <port> [--http]");
        return Err(ShellError::InvalidArguments);
    }
    let ip = &args[0];
    let port = &args[1];
    let http_mode = args.get(2).map(|s| s.as_str()) == Some("--http");

    if parse_ipv4_literal(ip).is_none() {
        shell_println!("telnet: invalid IPv4 address: {}", ip);
        return Err(ShellError::InvalidArguments);
    }
    if port.parse::<u16>().map_or(true, |p| p == 0) {
        shell_println!("telnet: invalid port: {}", port);
        return Err(ShellError::InvalidArguments);
    }

    let path = alloc::format!("/net/tcp/connect/{}/{}", ip, port);
    let fd = match vfs::open(&path, OpenFlags::RDWR) {
        Ok(fd) => fd,
        Err(e) => {
            shell_println!("telnet: connect failed: {:?}", e);
            return Err(ShellError::ExecutionFailed);
        }
    };

    shell_println!("Connected to {}:{}. Ctrl+C to quit.", ip, port);

    if http_mode {
        let req = alloc::format!("GET / HTTP/1.0\r\nHost: {}\r\n\r\n", ip);
        let _ = vfs::write(fd, req.as_bytes());
    }

    let mut buf = [0u8; 512];
    let mut total = 0usize;
    let mut idle_ticks: u32 = 0;

    loop {
        if crate::shell::is_interrupted() {
            shell_println!("^C");
            break;
        }

        // Keyboard -> socket, with a little local echo so the session is
        // usable against servers that do not echo.
        if let Some(ch) = crate::arch::keyboard::read_char() {
            idle_ticks = 0;
            match ch {
                0x03 | 0x1b => break,
                b'\r' | b'\n' => {
                    let _ = vfs::write(fd, b"\r\n");
                    crate::shell_print!("\n");
                }
                8 | 127 => {
                    let _ = vfs::write(fd, &[8]);
                    crate::shell_print!("\x08 \x08");
                }
                c if c.is_ascii_graphic() || c == b' ' => {
                    let _ = vfs::write(fd, &[c]);
                    crate::shell_print!("{}", c as char);
                }
                c => {
                    let _ = vfs::write(fd, &[c]);
                }
            }
        }

        // Socket -> screen. The scheme read is non-blocking: an error simply
        // means nothing is pending yet.
        match vfs::read(fd, &mut buf) {
            Ok(0) => {
                shell_println!("\nConnection closed ({} bytes received)", total);
                break;
            }
            Ok(n) => {
                idle_ticks = 0;
                total += n;
                if let Ok(s) = core::str::from_utf8(&buf[..n]) {
                    crate::shell_print!("{}", s);
                } else {
                    for &b in &buf[..n] {
                        crate::shell_print!("{}", b as char);
                    }
                }
            }
            Err(_) => {
                idle_ticks += 1;
                if idle_ticks > TELNET_IDLE_LIMIT_TICKS {
                    shell_println!("\ntelnet: idle timeout ({} bytes received)", total);
                    break;
                }
            }
        }

        shell_sleep_ms(10);
    }

    let _ = vfs::close(fd);
    Ok(())
}
