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

//! Shared library for the `strate-net` silo.
//!
//! Host-testable pure helpers live here: path routing (`paths`), readdir
//! reply encoding (`readdir`), ephemeral port allocation (`ports`), the
//! bounded DNS cache (`dns_cache`) and IPC payload parsing (`ipc`).
//!
//! Unit tests run on the host with:
//!
//! ```text
//! cargo test -p strate-net --lib
//! ```
//!
//! The silo binary (`no_main`, custom global allocator) cannot be host
//! tested; it is verified with `cargo check -p strate-net --bins`.
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bounded;
pub mod datagram;
pub mod dns_cache;
pub mod ipc;
pub mod limits;
pub mod paths;
pub mod ports;
pub mod readdir;
pub mod syscalls;

#[cfg(test)]
pub(crate) mod fuzz;

pub use strat9_syscall::data::IpcMessage;

pub const OPCODE_OPEN: u32 = 0x01;
pub const OPCODE_READ: u32 = 0x02;
pub const OPCODE_WRITE: u32 = 0x03;
pub const OPCODE_CLOSE: u32 = 0x04;
pub const OPCODE_READDIR: u32 = 0x08;
pub const OPCODE_BULK_SETUP: u32 = 0x09;
pub const OPCODE_BULK_TEARDOWN: u32 = 0x0A;
pub const OPCODE_STAT: u32 = 0x0B;
