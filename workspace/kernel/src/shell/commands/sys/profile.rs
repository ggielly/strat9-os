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

const PROFILE_USAGE: &str = "Usage: profile start [interval]|stop|clear|stats|dump [n]";

/// Sampling profiler control.
pub fn cmd_profile(args: &[String]) -> Result<(), ShellError> {
    let sub = args.first().map(String::as_str).unwrap_or("stats");
    match sub {
        "start" => {
            let interval = match args.get(1) {
                Some(raw) => raw.parse::<u64>().map_err(|_| {
                    shell_println!("profile start: invalid interval '{}'", raw);
                    ShellError::InvalidArguments
                })?,
                None => 1,
            };
            crate::profiling::start(interval);
            shell_println!(
                "profile: started (interval={} ticks)",
                crate::profiling::interval()
            );
            Ok(())
        }
        "stop" => {
            crate::profiling::stop();
            shell_println!("profile: stopped");
            Ok(())
        }
        "clear" => {
            crate::profiling::clear();
            shell_println!("profile: buffers cleared");
            Ok(())
        }
        "stats" => {
            let stats = crate::profiling::stats();
            shell_println!(
                "profile: {} interval={} ticks stored={} dropped={}",
                if crate::profiling::enabled() {
                    "on"
                } else {
                    "off"
                },
                crate::profiling::interval(),
                stats.stored,
                stats.dropped
            );
            Ok(())
        }
        "dump" => {
            let limit = match args.get(1) {
                Some(raw) => raw.parse::<usize>().unwrap_or(64),
                None => 64,
            };
            for line in crate::profiling::folded_text(limit) {
                shell_println!("{}", line);
            }
            Ok(())
        }
        _ => {
            shell_println!("{}", PROFILE_USAGE);
            Err(ShellError::InvalidArguments)
        }
    }
}
