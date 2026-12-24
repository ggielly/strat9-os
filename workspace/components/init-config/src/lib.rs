// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2023-26 Guillaume Gielly
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Pure, host-testable boot configuration for `strate-init`.
//!
//! This crate owns everything that used to live inline in `strate-init`'s
//! `main.rs` and does not need a running kernel: the TOML-subset parser, the
//! family/mode policy validation, SID assignment and the construction of the
//! ordered [`BootPlan`]. `strate-init` only maps the resulting plan onto the
//! kernel ABI types at the execution boundary.
//!
//! It is allocation based and builds both on the host (unit tests) and for
//! `x86_64-unknown-none` (`no_std` + `alloc`).

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod model;
pub mod parse;
pub mod plan;
pub mod policy;
pub mod sha256;
pub mod validate;

pub use model::{
    Diagnostic, Dma, Family, FaultPolicy, Grant, GrantKind, Graphics, Mode, PciAddress, Policy,
    Profile, Selection, ServicePath, Sha256Digest, Sid, SiloDef, StrateDef, StrateKind, StrateRef,
    DEFAULT_ADMIN_ALLOW, SID_AUTO_SENTINEL, SID_SYSTEM_FIRST, SID_USER_FIRST,
};
pub use parse::{parse_config, ParsedConfig};
pub use plan::{
    build_plan, build_plan_with_policy, build_plan_with_reserved, build_plan_with_reserved_live,
    ensure_required_silos, merge_overlay, BootPlan, PlannedKind, PlannedSilo, PlannedStrate,
};
pub use policy::{classify, Backoff, ExitKind, RestartBudget, RestartPolicy};
pub use sha256::{hex as sha256_hex, sha256};
pub use validate::{validate_silo, validate_silo_with_allowlist, Validated};

#[cfg(test)]
mod tests;
