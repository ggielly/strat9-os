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

#![no_std]

pub const ABI_VERSION_MAJOR: u16 = 0;
pub const ABI_VERSION_MINOR: u16 = 5;

/// Packed return format for `SYS_ABI_VERSION`: `(major << 16) | minor`.
pub const ABI_VERSION_PACKED: u32 = ((ABI_VERSION_MAJOR as u32) << 16) | (ABI_VERSION_MINOR as u32);

pub mod boot;
pub mod data;
pub mod errno;
pub mod flag;
pub mod iommu;
pub mod ip;
pub mod ipc;
pub mod ipc_codec;
pub mod linux;
pub mod ipc_payload;
pub mod ipc_v2;
pub mod net;
pub mod syscall;
pub mod vmm;
