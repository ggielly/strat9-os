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

//! Input scheme : exposes keyboard and mouse events to userspace.
//!
//! Mounted at `/dev/input`. Provides three virtual files:
//!   `/dev/input/kbd`   : raw PS/2 set-1 scancodes (1 byte per event, `0xE0`
//!                        prefixes included, bit 7 = release)
//!   `/dev/input/text`  : kernel-decoded text (UTF-8 plus `strat9_keymap::KEY_*`)
//!   `/dev/input/mouse` : raw mouse events (7 bytes per event)
//!
//! The scheme reads from the kernel-internal ring buffers (keyboard.rs,
//! mouse.rs) which are filled by PS/2 and USB HID IRQ handlers.
//! Layout translation and modifier state are handled in userspace
//! by the Input Server.

use crate::sync::WaitQueue;
use crate::syscall::error::SyscallError;
use alloc::{string::String, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use super::scheme::{
    finalize_pseudo_stat, DirEntry, FileFlags, FileStat, OpenFlags, OpenResult, Scheme, DEV_INPUT,
};

/// Directory file IDs start past the three device IDs so that `close` on a
/// directory handle never maps onto a device claim (see `close` below).
static NEXT_ID: AtomicU64 = AtomicU64::new(4);

/// File IDs for the two virtual input devices.
const KBD_FILE_ID: u64 = 1;
const MOUSE_FILE_ID: u64 = 2;
const TEXT_FILE_ID: u64 = 3;

/// Exclusive-reader claims. `kbd` and `text` share the keyboard stream, so they
/// share one claim; `mouse` has its own.
static KBD_CLAIMED: AtomicBool = AtomicBool::new(false);
static MOUSE_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Readiness wait queues, one per exclusive input stream. At most one waiter
/// is registered on each (exclusive claim), so `wake_all_try` loses nothing
/// when its `try_lock` is contended: the waiter re-probes after registering
/// and keeps the fallback timeout.
static KBD_WAITQ: WaitQueue = WaitQueue::new();
static MOUSE_WAITQ: WaitQueue = WaitQueue::new();

/// Wake a waiter blocked on keyboard input readiness (IRQ-safe, no allocation).
pub fn notify_keyboard_event() {
    KBD_WAITQ.wake_all_try();
}

/// Wake a waiter blocked on mouse input readiness (IRQ-safe, no allocation).
pub fn notify_mouse_event() {
    MOUSE_WAITQ.wake_all_try();
}

fn claim(flag: &AtomicBool) -> Result<(), SyscallError> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .map(|_| ())
        .map_err(|_| SyscallError::Busy)
}

pub struct InputScheme;

impl InputScheme {
    pub fn new() -> Self {
        InputScheme
    }
}

impl Scheme for InputScheme {
    fn open(&self, path: &str, _flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let file_id = match path {
            "kbd" | "keyboard" => KBD_FILE_ID,
            "mouse" => MOUSE_FILE_ID,
            "text" => TEXT_FILE_ID,
            "" | "/" => {
                return Ok(OpenResult {
                    file_id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
                    size: None,
                    flags: FileFlags::DIRECTORY,
                });
            }
            _ => return Err(SyscallError::NotFound),
        };
        match file_id {
            KBD_FILE_ID | TEXT_FILE_ID => claim(&KBD_CLAIMED)?,
            MOUSE_FILE_ID => claim(&MOUSE_CLAIMED)?,
            _ => {}
        }
        if file_id == KBD_FILE_ID {
            // A new raw reader must not replay stale keystrokes.
            crate::arch::keyboard::flush_raw();
        }

        Ok(OpenResult {
            file_id,
            size: None,
            flags: FileFlags::DEVICE,
        })
    }

    /// Read raw keyboard scancodes (`kbd`) or decoded text (`text`).
    ///
    /// `kbd`: each byte is a PS/2 set-1 scancode, bit 7 set = key released;
    /// the Input Server in userspace handles layout translation.
    /// `text`: bytes already translated by the kernel layout.
    fn read(&self, file_id: u64, _offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        match file_id {
            KBD_FILE_ID | TEXT_FILE_ID => {
                let raw = file_id == KBD_FILE_ID;
                let mut count = 0;
                for slot in buf.iter_mut() {
                    let next = if raw {
                        crate::arch::keyboard::read_raw()
                    } else {
                        crate::arch::keyboard::read_char()
                    };
                    match next {
                        Some(ch) => {
                            *slot = ch;
                            count += 1;
                        }
                        None => break,
                    }
                }
                Ok(count)
            }
            MOUSE_FILE_ID => {
                // Each mouse event is 7 bytes: [dx_lo, dx_hi, dy_lo, dy_hi, dz, buttons, 0]
                let mut count = 0;
                while count + 7 <= buf.len() {
                    match crate::arch::mouse::read_event() {
                        Some(ev) => {
                            buf[count] = ev.dx as u8;
                            buf[count + 1] = (ev.dx >> 8) as u8;
                            buf[count + 2] = ev.dy as u8;
                            buf[count + 3] = (ev.dy >> 8) as u8;
                            buf[count + 4] = ev.dz as u8;
                            buf[count + 5] = (ev.left as u8)
                                | ((ev.right as u8) << 1)
                                | ((ev.middle as u8) << 2);
                            // bit0: dx/dy carry an absolute position (USB tablet)
                            buf[count + 6] = if ev.absolute { 1 } else { 0 };
                            count += 7;
                        }
                        None => break,
                    }
                }
                Ok(count)
            }
            _ => Err(SyscallError::BadHandle),
        }
    }

    fn write(&self, _file_id: u64, _offset: u64, _buf: &[u8]) -> Result<usize, SyscallError> {
        Err(SyscallError::PermissionDenied) // Input is read-only
    }

    /// Report read readiness without consuming any buffered event.
    fn poll(&self, file_id: u64, events: u32) -> Result<u64, SyscallError> {
        const WAIT_EVENT_READABLE: u32 = 1 << 0;
        if events & WAIT_EVENT_READABLE == 0 {
            return Ok(0);
        }
        let ready = match file_id {
            KBD_FILE_ID => crate::arch::keyboard::has_raw_input(),
            TEXT_FILE_ID => crate::arch::keyboard::has_input(),
            MOUSE_FILE_ID => crate::arch::mouse::has_event(),
            _ => false,
        };
        Ok(if ready { WAIT_EVENT_READABLE as u64 } else { 0 })
    }

    fn poll_waitq(&self, file_id: u64) -> Option<&'static WaitQueue> {
        match file_id {
            KBD_FILE_ID | TEXT_FILE_ID => Some(&KBD_WAITQ),
            MOUSE_FILE_ID => Some(&MOUSE_WAITQ),
            _ => None,
        }
    }

    fn close(&self, file_id: u64) -> Result<(), SyscallError> {
        match file_id {
            KBD_FILE_ID | TEXT_FILE_ID => KBD_CLAIMED.store(false, Ordering::Release),
            MOUSE_FILE_ID => MOUSE_CLAIMED.store(false, Ordering::Release),
            _ => {}
        }
        Ok(())
    }

    /// Metadata without claiming a reader: `stat`/`ls` must not steal or
    /// release the exclusive claim held by the actual reader.
    fn stat_by_path(&self, path: &str) -> Result<FileStat, SyscallError> {
        let file_id = match path {
            "kbd" | "keyboard" => KBD_FILE_ID,
            "mouse" => MOUSE_FILE_ID,
            "text" => TEXT_FILE_ID,
            "" | "/" => 0,
            _ => return Err(SyscallError::NotFound),
        };
        self.stat(file_id)
    }

    fn stat(&self, file_id: u64) -> Result<FileStat, SyscallError> {
        let (mode, size) = match file_id {
            KBD_FILE_ID | TEXT_FILE_ID => (0o020000 | 0o444, 0u64), // S_IFCHR | r--r--r--
            MOUSE_FILE_ID => (0o020000 | 0o444, 0u64),
            _ => (0o040555, 0u64), // directory
        };
        Ok(finalize_pseudo_stat(
            FileStat {
                st_ino: file_id,
                st_mode: mode,
                st_nlink: 1,
                st_size: size,
                st_blksize: 1,
                st_blocks: 0,
                ..FileStat::zeroed()
            },
            DEV_INPUT,
            0,
        ))
    }

    fn readdir(&self, _file_id: u64) -> Result<Vec<DirEntry>, SyscallError> {
        Ok(vec![
            DirEntry {
                ino: KBD_FILE_ID,
                file_type: super::scheme::DT_CHR,
                name: String::from("kbd"),
            },
            DirEntry {
                ino: TEXT_FILE_ID,
                file_type: super::scheme::DT_CHR,
                name: String::from("text"),
            },
            DirEntry {
                ino: MOUSE_FILE_ID,
                file_type: super::scheme::DT_CHR,
                name: String::from("mouse"),
            },
        ])
    }
}
