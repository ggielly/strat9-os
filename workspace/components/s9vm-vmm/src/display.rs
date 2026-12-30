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
//! Kernel display ABI mirror (`SYS_VMM_DISPLAY_INFO/READ/INPUT`, 605..=607).
//!
//! Scope v1: x86 16/32-bit BIOS guests (text then VBE); Windows/UEFI/OVMF are
//! out of scope for v1. Phase 0 (boot/HLT/VGA) lives on a separate branch.
//!
//! Calls 605-607 are not yet exported by `strat9_syscall`; the numbers are
//! kept as documented literals matching the kernel ABI contract. Structs are
//! `#[repr(C)]` copies of the `strat9_abi::vmm` display types.

use strat9_syscall::error::Error;

/// Display ABI version (`strat9_abi::vmm::VMM_DISPLAY_ABI_VERSION`).
pub const DISPLAY_ABI_VERSION: u32 = 1;

/// `SYS_VMM_DISPLAY_INFO`: fill [`VmmDisplayInfo`] (605).
pub const SYS_VMM_DISPLAY_INFO: usize = 605;
/// `SYS_VMM_DISPLAY_READ`: copy surface bytes for a read request (606).
pub const SYS_VMM_DISPLAY_READ: usize = 606;
/// `SYS_VMM_DISPLAY_INPUT`: queue display input events (607).
pub const SYS_VMM_DISPLAY_INPUT: usize = 607;

/// Maximum dirty rectangles reported by the kernel.
pub const MAX_RECTS: usize = 16;
/// Encoded size of one input event.
pub const INPUT_EVENT_LEN: usize = 16;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmmDisplayInfo {
    pub abi_version: u32,
    pub mode: u32,
    pub format: u32,
    pub flags: u32,
    pub seq: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
    pub rect_count: u32,
    pub rects: [VmmDisplayRect; MAX_RECTS],
}

impl VmmDisplayInfo {
    pub const ZERO: Self = Self {
        abi_version: DISPLAY_ABI_VERSION,
        mode: 0,
        format: 0,
        flags: 0,
        seq: 0,
        width: 0,
        height: 0,
        stride: 0,
        cursor_x: 0,
        cursor_y: 0,
        rect_count: 0,
        rects: [VmmDisplayRect {
            x: 0,
            y: 0,
            width: 0,
            height: 0,
        }; MAX_RECTS],
    };
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayReadRequest {
    pub abi_version: u32,
    pub seq: u32,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub offset: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmmDisplayInputEvent {
    pub kind: u8,
    pub flags: u8,
    pub code: u16,
    pub x: i32,
    pub y: i32,
    pub data: i32,
}

const _: () = assert!(core::mem::size_of::<VmmDisplayInputEvent>() == INPUT_EVENT_LEN);
const _: () = assert!(core::mem::size_of::<VmmDisplayReadRequest>() == 32);

/// Decodes one 16-byte wire input event. Returns `None` for an unknown kind.
pub fn decode_input_event(bytes: &[u8]) -> Option<VmmDisplayInputEvent> {
    if bytes.len() < INPUT_EVENT_LEN {
        return None;
    }
    let event = VmmDisplayInputEvent {
        kind: bytes[0],
        flags: bytes[1],
        code: u16::from_le_bytes([bytes[2], bytes[3]]),
        x: i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        y: i32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        data: i32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    };
    // kind 0 = key, 1 = pointer, 2 = release_all.
    if event.kind > 2 {
        None
    } else {
        Some(event)
    }
}

/// `SYS_VMM_DISPLAY_INFO`: snapshot the world display metadata and drain its
/// dirty rectangles.
pub fn vmm_display_info(world: u64, info: &mut VmmDisplayInfo) -> Result<(), Error> {
    *info = VmmDisplayInfo::ZERO;
    // SAFETY: `info` is a live userspace buffer written by the kernel.
    unsafe {
        strat9_syscall::syscall2(
            SYS_VMM_DISPLAY_INFO,
            world as usize,
            info as *mut VmmDisplayInfo as usize,
        )
    }
    .map(|_| ())
}

/// `SYS_VMM_DISPLAY_READ`: copy up to `out.len()` surface bytes into `out`.
/// Returns the number of bytes copied (`Error::Again`/`Error::Busy` when
/// `req.seq` is stale).
pub fn vmm_display_read(
    world: u64,
    req: &VmmDisplayReadRequest,
    out: &mut [u8],
) -> Result<u64, Error> {
    let mut request = *req;
    request.abi_version = DISPLAY_ABI_VERSION;
    request.reserved = 0;
    // SAFETY: `request` and `out` are live userspace buffers; the kernel reads
    // the request and writes at most `out.len()` bytes.
    unsafe {
        strat9_syscall::syscall4(
            SYS_VMM_DISPLAY_READ,
            world as usize,
            &request as *const VmmDisplayReadRequest as usize,
            out.as_mut_ptr() as usize,
            out.len(),
        )
    }
    .map(|value| value as u64)
}

/// `SYS_VMM_DISPLAY_INPUT`: queue input events, returning the accepted count.
/// Arguments follow `strat9_abi::syscall`: world, display ABI version, events,
/// event count.
pub fn vmm_display_input(world: u64, events: &[VmmDisplayInputEvent]) -> Result<u64, Error> {
    // SAFETY: `events` is a live userspace buffer read by the kernel.
    unsafe {
        strat9_syscall::syscall4(
            SYS_VMM_DISPLAY_INPUT,
            world as usize,
            DISPLAY_ABI_VERSION as usize,
            events.as_ptr() as usize,
            events.len(),
        )
    }
    .map(|value| value as u64)
}
