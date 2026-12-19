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
//! tested; it is verified with `cargo check -p strate-net --offline`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bounded;
pub mod datagram;
pub mod dns_cache;
pub mod ipc;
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
