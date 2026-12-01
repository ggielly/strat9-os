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

//! Canonical normalized input protocol of strat9-os (A.5).
//!
//! `inputd` publishes 32-byte [`NormalizedEvent`]s, groups them into 48-byte
//! [`InputRecord`]s and ships them in [`InputBatch`]es, along with the small
//! subscription payloads in [`inputd`].
//!
//! All fields are encoded and decoded explicitly, little-endian, one field at
//! a time. No pointer casts, no `transmute`, no `usize` in wire formats, no
//! allocation, no `unsafe`. `Debug` implementations never print text bytes.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod batch;
pub mod constants;
pub mod error;
pub mod event;
pub mod inputd;
pub mod record;

pub use batch::InputBatch;
pub use constants::*;
pub use error::InputError;
pub use event::NormalizedEvent;
pub use inputd::{Focus, Reset, Subscribe, SubscribeAck};
pub use record::InputRecord;

#[cfg(test)]
mod tests;
