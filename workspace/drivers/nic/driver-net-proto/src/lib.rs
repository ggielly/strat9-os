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

/// IPC opcodes for the network driver silo protocol.
///
/// A silo-hosted driver sends these to the kernel stub, which translates
/// them into `net_core::NetworkDevice` calls on the backing hardware.
pub mod opcodes {
    pub const NET_SEND: u32 = 0x40;
    pub const NET_RECV: u32 = 0x41;
    pub const NET_MAC_ADDR: u32 = 0x42;
    pub const NET_LINK_STATUS: u32 = 0x43;
    pub const NET_LIST_IFACES: u32 = 0x44;
}

/// Packet header prepended to IPC-transported frames.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetIpcHeader {
    pub opcode: u32,
    pub iface_id: u16,
    pub flags: u16,
    pub payload_len: u32,
}

/// Response header from kernel to silo.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetIpcReply {
    pub status: i32,
    pub payload_len: u32,
}
