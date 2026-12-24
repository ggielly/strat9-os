// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2023-26 Guillaume Gielly
//
// This file is part of strat9-os.
//
// strat9-os is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

//! OCI bundle config parser and Linux silo spec compiler.
//!
//! This crate is the userspace half of the Strat9 Linux container path:
//!
//! 1. [`spec::parse_config`] reads an OCI runtime `config.json` (pure JSON
//!    subset, no external dependency, `no_std` + `alloc`).
//! 2. [`plan::compile`] validates the rootfs/entrypoint/cwd/mounts inside the
//!    bundle and emits a [`plan::SiloSpec`] ready for the Strat9 silo
//!    syscalls, with `LINUX_ABI_SILO_FLAG` set so the kernel gives its tasks
//!    the Linux x86_64 syscall personality.
//!
//! The kernel never parses `config.json`: policy and bundle handling stay in
//! userspace, preserving the microkernel boundary.
//!
//! ```
//! use oci_bundle::parse_and_compile;
//! let json = br#"{
//!   "ociVersion": "1.0.2",
//!   "root": {"path": "rootfs"},
//!   "process": {"args": ["/bin/sh"], "cwd": "/", "env": ["PATH=/bin"]}
//! }"#;
//! let plan = parse_and_compile(json, "demo", "/run/bundle").unwrap();
//! assert_eq!(plan.rootfs, "/run/bundle/rootfs");
//! assert_eq!(plan.entrypoint, "/run/bundle/rootfs/bin/sh");
//! assert_eq!(plan.flags, oci_bundle::plan::LINUX_ABI_SILO_FLAG);
//! ```

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod error;
pub mod json;
pub mod plan;
pub mod spec;

pub use error::OciError;
pub use plan::{compile, parse_and_compile, MountSpec, SiloSpec, LINUX_ABI_SILO_FLAG, MAX_PATH};
pub use spec::{parse_config, OciMount, OciProcess, OciRoot, OciSpec, MAX_LIST_ITEMS};

#[cfg(test)]
mod tests;
