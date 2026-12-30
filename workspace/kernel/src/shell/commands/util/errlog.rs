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

/// Display recent structured error log entries.
///
/// Usage: `errlog [count]`  (default: last 20 records)
pub fn cmd_errlog(args: &[String]) -> Result<(), ShellError> {
    if args.len() > 1 {
        shell_println!("Usage: errlog [count]");
        return Err(ShellError::InvalidArguments);
    }
    let count: usize = match args.first() {
        None => 20,
        Some(arg) => match crate::shell::pure::parse_positive_count(arg) {
            Some(count) => count,
            None => {
                shell_println!("errlog: invalid count '{}' (want a positive number)", arg);
                return Err(ShellError::InvalidArguments);
            }
        },
    };
    let records = crate::errlog::KERNEL_ERRORS.latest(count);
    if records.is_empty() {
        shell_println!("(no error records)");
        return Ok(());
    }
    let templates = crate::errlog::KERNEL_ERRORS.templates();
    for record in records {
        let mut line = String::new();
        let _ = crate::errlog::format_record(&record, templates, &mut line);
        shell_println!("{}", line);
    }
    Ok(())
}
