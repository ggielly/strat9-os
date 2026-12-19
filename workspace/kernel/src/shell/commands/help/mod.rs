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

//! Help command implementation
use crate::{shell::ShellError, shell_println};
use alloc::string::String;

pub fn cmd_help(_args: &[String]) -> Result<(), ShellError> {
    shell_println!("Strat9-OS shell (Chevron) - available commands:");
    shell_println!("");

    shell_println!("-- General --");
    shell_println!("  help              - Display this help message");
    shell_println!("  version           - Display kernel version");
    shell_println!("  clear             - Clear the screen");
    shell_println!("  uptime            - System uptime since boot");
    shell_println!("  echo <text ...>   - Print text to console");
    shell_println!("  reboot            - Reboot the system");

    shell_println!("");
    shell_println!("-- Process --");
    shell_println!("  ps                - List all tasks");
    shell_println!("  top               - System monitor (TUI, or serial without VGA)");
    shell_println!("  kill <pid>        - Terminate a task by PID");
    shell_println!("  whoami            - Show current silo identity");

    shell_println!("");
    shell_println!("-- Filesystem --");
    shell_println!("  cd [path]         - Change current directory");
    shell_println!("  ls [path]         - List directory contents");
    shell_println!("  cat <path>        - Display file contents");
    shell_println!("  stat <path>       - Display file metadata");
    shell_println!("  mkdir <path>      - Create a directory");
    shell_println!("  touch <path>      - Create an empty file");
    shell_println!("  rm <path>         - Remove a file or directory");
    shell_println!("  cp <src> <dst>    - Copy a file");
    shell_println!("  mv <src> <dst>    - Move/rename a file");
    shell_println!("  write <path> <t>  - Write text to a file");
    shell_println!("  grep <pat> <path> - Search text in a file");
    shell_println!("  df                - Show mounted filesystems usage");
    shell_println!("  scheme ls         - List registered schemes");
    shell_println!("  mount [src] [dst] - List or create mount points");
    shell_println!("  umount <path>     - Unmount a mount point");

    shell_println!("");
    shell_println!("-- Silo / Strate --");
    shell_println!("  silo list         - List all silos");
    shell_println!("  silo info <x>     - Detailed silo information");
    shell_println!("  silo spawn <p>    - Spawn strate (path/type, --label, --dev, --type)");
    shell_println!("  silo start|stop|kill|destroy <x> - Lifecycle");
    shell_println!("  silo suspend|resume <x> - Pause/resume a running silo");
    shell_println!("  silo rename <x> <new> - Rename silo label");
    shell_println!("  silo config show|add|remove ... - TOML configuration");
    shell_println!("  silo events [x]   - Show silo event history");
    shell_println!("  silo pledge <x> <mode> - Reduce silo permissions (octal)");
    shell_println!("  silo unveil <x> <path> <rwx> - Restrict path access");
    shell_println!("  silo sandbox <x>  - Enter sandbox mode");
    shell_println!("  silo limit <x> <key> <value> - Adjust memory/task/cpu limits");
    shell_println!("  silo attach <x>  - Stream a silo's debug output (q to detach)");
    shell_println!("  silo top [--sort mem|tasks] - Silo resource overview");
    shell_println!("  silo logs <x>     - Show silo event log");
    shell_println!("  silos             - Shortcut for 'silo list'");
    shell_println!("  strate <sub>      - Same subcommands as 'silo', listed by strate name");

    shell_println!("");
    shell_println!("-- Memory --");
    shell_println!("  mem               - Display memory status");
    shell_println!("  mem zones         - Display detailed zone information");
    shell_println!(
        "  mem diag          - Diagnostics: poison quarantine, slab health, alloc failures"
    );
    shell_println!("  frame-meta <phys> - Print MetaSlot snapshot for a physical frame");

    shell_println!("");
    shell_println!("-- Hardware / IPC --");
    shell_println!("  lspci             - List PCI devices");
    shell_println!("  lsns              - List IPC namespace bindings");
    shell_println!("  cpuinfo           - Display CPU information");
    shell_println!("  dmesg             - Show kernel log buffer");
    shell_println!("  env               - Show system environment info");
    shell_println!("  health            - System health diagnostic");

    shell_println!("");
    shell_println!("-- Network --");
    shell_println!("  ping [ip] [count] - ICMP echo request");
    shell_println!("  ifconfig          - Network configuration");
    shell_println!("  net route ...     - IPv4 routing table");

    shell_println!("");
    shell_println!("-- Scheduler --");
    shell_println!("  scheduler debug|class|metrics|dump|policy ... ");
    shell_println!("  profile start [interval]|stop|clear|stats|dump [n]");

    shell_println!("");
    shell_println!("-- Graphics --");
    shell_println!("  gfx help|info|mode|ui|test - Framebuffer commands");
    shell_println!("  gfx-demo          - Graphics demo");

    shell_println!("");
    shell_println!("-- Testing --");
    shell_println!("  test_pid | test_syscalls | test_mem | test_mem_stressed | test_mem_region | test_mem_region_proc | test_exec");
    shell_println!("  test_gui_mem | test_gui_authority | test_gui_display - GUI audits");
    shell_println!("  wasm-run <path>   - Run a WASM application");
    shell_println!("  trace mem ...     - Memory trace control");
    shell_println!("");
    Ok(())
}
