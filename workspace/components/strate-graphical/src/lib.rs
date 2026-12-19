//! Host-testable core of the strate-graphical display server.
//!
//! The binary in `main.rs` is a `no_std`/`no_main` userspace program that
//! cannot run its logic on a development host. Everything that is pure
//! policy/accounting logic lives here so it can be unit-tested with
//! `cargo test -p strate-graphical --lib`.

#![no_std]

extern crate alloc;

pub mod session;
