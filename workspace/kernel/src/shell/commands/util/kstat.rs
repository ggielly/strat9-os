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
use alloc::string::String;

/// Display kernel statistics.
///
/// Usage: `kstat [module]`
pub fn cmd_kstat(args: &[String]) -> Result<(), ShellError> {
    if args.len() > 1 {
        shell_println!("Usage: kstat [module]");
        return Err(ShellError::InvalidArguments);
    }
    let registry = crate::kstat::KERNEL_KSTATS.lock();
    let out = match args.first() {
        None => registry.format_all(),
        Some(module) => {
            let mut text = String::new();
            for key in registry.module_keys(module) {
                text.push_str(&registry.format_object(key));
            }
            text
        }
    };
    drop(registry);
    if out.is_empty() {
        shell_println!("(no kstat entries)");
        return Ok(());
    }
    for line in out.lines() {
        shell_println!("{}", line);
    }
    Ok(())
}
