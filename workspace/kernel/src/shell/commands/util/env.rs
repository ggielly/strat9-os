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
use crate::shell::pure::{setenv_action, EnvOp, SetenvError};
use alloc::{collections::BTreeMap, string::String, vec::Vec};

static SHELL_ENV: crate::sync::SpinLock<BTreeMap<String, String>> =
    crate::sync::SpinLock::new(BTreeMap::new());

/// Initialize kernel shell environment with default values.
pub fn init_shell_env() {
    let mut map = BTreeMap::new();
    map.insert(String::from("KERNEL"), String::from("strat9"));
    map.insert(
        String::from("ARCH"),
        String::from(if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else if cfg!(target_arch = "riscv64") {
            "riscv64"
        } else {
            "unknown"
        }),
    );
    map.insert(String::from("SHELL"), String::from("chevron"));
    map.insert(String::from("HOME"), String::from("/"));
    map.insert(String::from("PATH"), String::from("/initfs/bin"));
    *SHELL_ENV.lock() = map;
}

/// Get a shell environment variable by key.
pub fn shell_getenv(key: &str) -> Option<String> {
    SHELL_ENV.lock().get(key).cloned()
}

/// Set a shell environment variable.
pub fn shell_setenv(key: &str, val: &str) {
    SHELL_ENV
        .lock()
        .insert(String::from(key), String::from(val));
}

/// Remove a shell environment variable; returns whether it was present.
pub fn shell_unsetenv(key: &str) -> bool {
    SHELL_ENV.lock().remove(key).is_some()
}

/// Display all shell environment variables.
pub fn cmd_env(_args: &[String]) -> Result<(), ShellError> {
    // Snapshot before printing: holding the environment lock across console
    // writes needlessly blocks every other shell user of the map.
    let entries: Vec<(String, String)> = SHELL_ENV
        .lock()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in entries {
        shell_println!("{}={}", k, v);
    }

    let ticks = crate::process::scheduler::ticks();
    let hz = crate::arch::timer::TIMER_HZ.max(1);
    shell_println!("UPTIME_SECS={}", ticks / hz);
    shell_println!("SILO_COUNT={}", crate::silo::list_silos_snapshot().len());
    shell_println!("MOUNT_COUNT={}", vfs::list_mounts().len());
    Ok(())
}

fn rejection_message(err: SetenvError, key: &str) -> String {
    match err {
        SetenvError::EmptyName => String::from("setenv: empty variable name"),
        SetenvError::ComputedName => alloc::format!(
            "setenv: '{}' is read-only (computed from kernel state)",
            key
        ),
    }
}

fn unset_variable(key: &str) {
    if key.is_empty() {
        shell_println!("unsetenv: empty variable name");
        return;
    }
    if crate::shell::pure::is_computed_key(key) {
        shell_println!(
            "unsetenv: '{}' is read-only (computed from kernel state)",
            key
        );
        return;
    }
    if !shell_unsetenv(key) {
        shell_println!("unsetenv: '{}' was not set", key);
    }
}

/// Set or clear a shell environment variable: `setenv KEY=VALUE` or `setenv KEY`.
pub fn cmd_setenv(args: &[String]) -> Result<(), ShellError> {
    if args.len() != 1 {
        shell_println!("Usage: setenv KEY=VALUE (or `setenv KEY` to unset)");
        return Err(ShellError::InvalidArguments);
    }
    match setenv_action(&args[0]) {
        EnvOp::Set { key, value } => shell_setenv(key, value),
        EnvOp::Unset { key } => unset_variable(key),
        EnvOp::Invalid(err) => {
            let key = args[0].split_once('=').map_or(args[0].as_str(), |(k, _)| k);
            shell_println!("{}", rejection_message(err, key));
            return Err(ShellError::InvalidArguments);
        }
    }
    Ok(())
}

/// Remove a shell environment variable: `unsetenv KEY`.
pub fn cmd_unsetenv(args: &[String]) -> Result<(), ShellError> {
    if args.len() != 1 {
        shell_println!("Usage: unsetenv KEY");
        return Err(ShellError::InvalidArguments);
    }
    unset_variable(&args[0]);
    Ok(())
}
