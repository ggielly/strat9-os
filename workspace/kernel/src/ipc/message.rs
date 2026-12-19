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

pub use strat9_abi::data::IpcMessage;
use strat9_abi::data::{IPC_MESSAGE_ALIGN, IPC_MESSAGE_SIZE};

/// Structured IPC label, packed in a single u32.
///
/// Layout (endian-independent): bits 0..8 tier, 8..16 family,
/// 16..32 compartment (SID truncated to 16 bits).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcLabel(u32);

impl IpcLabel {
    /// Build a label from its parts. `tier` and `family` are ABI enum
    /// discriminants; `compartment` identifies the emitting silo.
    pub const fn new(tier: u8, family: u8, compartment: u16) -> Self {
        Self((tier as u32) | ((family as u32) << 8) | ((compartment as u32) << 16))
    }

    /// Trust tier (`SiloTier` discriminant).
    pub const fn tier(self) -> u8 {
        self.0 as u8
    }

    /// Family (`StrateFamily` discriminant).
    pub const fn family(self) -> u8 {
        (self.0 >> 8) as u8
    }

    /// Emitting silo, truncated to 16 bits.
    pub const fn compartment(self) -> u16 {
        (self.0 >> 16) as u16
    }

    /// Raw 32-bit value carried in `IpcMessage::flags`.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Performs the ipc message from raw operation.
pub fn ipc_message_from_raw(buf: &[u8; IPC_MESSAGE_SIZE]) -> IpcMessage {
    // SAFETY: `buf` has exactly `IPC_MESSAGE_SIZE` bytes, matching `IpcMessage` size.
    unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const IpcMessage) }
}

/// Performs the ipc message to raw operation.
pub fn ipc_message_to_raw(msg: &IpcMessage, out: &mut [u8; IPC_MESSAGE_SIZE]) {
    // SAFETY: `out` has exactly `IPC_MESSAGE_SIZE` bytes, matching `IpcMessage` size.
    unsafe {
        core::ptr::copy_nonoverlapping(
            msg as *const _ as *const u8,
            out.as_mut_ptr(),
            IPC_MESSAGE_SIZE,
        );
    }
}

static_assertions::assert_eq_size!(IpcMessage, [u8; IPC_MESSAGE_SIZE]);
static_assertions::const_assert_eq!(core::mem::align_of::<IpcMessage>(), IPC_MESSAGE_ALIGN);
