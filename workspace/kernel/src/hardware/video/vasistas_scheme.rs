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

//! Display VFS scheme : exposes framebuffer as `/dev/vasistas/`.
//!
//! Modeled after Redox OS `vesad` + `driver-graphics` but implemented
//! as a kernel scheme with `GraphicsAdapter` support for multi-display.
//!
//! # Files
//!
//! - `info`              : read-only: adapter info, display list
//! - `0.0`, `0.1`, ...   : read/write: per-display screen (display_id.screen_id)
//! - `damage`            : write-only: present dirty rect or full screen
//! - `clear`             : write-only: clear screen to black
//!
//! # Multi-display
//!
//! ```text
//! /dev/vasistas/
//! ├── info
//! ├── 0.0          ← display 0, screen 0 (primary)
//! ├── 0.1          ← display 0, screen 1 (secondary, if present)
//! ├── damage
//! └── clear
//! ```

use crate::{
    hardware::video::{
        graphics_adapter::{
            get_adapter_for_display, total_display_count, Damage, DisplayScreen, HeapScreen,
            SimpleDisplayAdapter,
        },
        Framebuffer,
    },
    sync::RwLock,
    syscall::error::SyscallError,
    vfs::scheme::{
        finalize_pseudo_stat, DirEntry, FileFlags, FileStat, MmapFrames, OpenFlags, OpenResult,
        Scheme, DEV_CHAR_FS, DT_CHR, DT_REG,
    },
};
use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, Ordering};

const MAX_HANDLES: usize = 64;

/// Maximum rectangles a single damage message may carry.
const DMG_MAX_RECTS: usize = 1024;

/// `DMG3` flag: present the rects, then flip the scanout buffer.
const DMG3_FLAG_FLIP_AFTER: u16 = 1 << 0;

/// Parse and validate a damage header (`DMG2` or `DMG3`).
///
/// Returns `(count, display_id, flags, rect_offset)`; `flags` is `0` for
/// `DMG2`. Allocation-free, shared by both wire versions. The rectangle
/// records follow at `rect_offset` and are not validated here.
fn damage_header(buf: &[u8]) -> Result<(u16, u16, u16, usize), SyscallError> {
    const DMG2_HEADER: usize = 8;
    const DMG3_HEADER: usize = 12;
    if buf.starts_with(b"DMG2") {
        if buf.len() < DMG2_HEADER {
            return Err(SyscallError::InvalidArgument);
        }
        let count = u16::from_le_bytes([buf[4], buf[5]]);
        let display_id = u16::from_le_bytes([buf[6], buf[7]]);
        if count as usize > DMG_MAX_RECTS || buf.len() < DMG2_HEADER + count as usize * 8 {
            return Err(SyscallError::InvalidArgument);
        }
        Ok((count, display_id, 0, DMG2_HEADER))
    } else if buf.starts_with(b"DMG3") {
        if buf.len() < DMG3_HEADER {
            return Err(SyscallError::InvalidArgument);
        }
        let count = u16::from_le_bytes([buf[4], buf[5]]);
        let display_id = u16::from_le_bytes([buf[6], buf[7]]);
        let flags = u16::from_le_bytes([buf[8], buf[9]]);
        if flags & !DMG3_FLAG_FLIP_AFTER != 0
            || count as usize > DMG_MAX_RECTS
            || buf.len() < DMG3_HEADER + count as usize * 8
        {
            return Err(SyscallError::InvalidArgument);
        }
        Ok((count, display_id, flags, DMG3_HEADER))
    } else {
        Err(SyscallError::InvalidArgument)
    }
}

/// SIMD pixel-ingest ops for the Screen write path (RGB888 wire format ->
/// screen format). Detected once on first use; falls back to scalar
/// implementations when no SIMD extension is available.
fn fb_ops() -> crate::framebuffer::FramebufferOps {
    // `core::sync::OnceLock` is std-only on the pinned nightly, so the
    // once-only detection is guarded by an IRQ-safe spinlock instead.
    static OPS: crate::sync::SpinLock<Option<crate::framebuffer::FramebufferOps>> =
        crate::sync::SpinLock::new(None);
    *OPS.lock()
        .get_or_insert_with(crate::framebuffer::FramebufferOps::detect)
}

#[derive(Clone, Debug)]
enum Handle {
    Root,
    Info,
    /// Per-display screen: (global_display_id, offscreen buffer, writable).
    ///
    /// `writable` records whether this handle participates in display
    /// ownership: a writable handle hands the framebuffer from the kernel to
    /// the display strate, and the matching close hands it back.
    Screen(u32, Arc<RwLock<HeapScreen>>, bool),
    /// Stable screenshot copy of a display's surface (raw native pixels),
    /// captured once at open time.
    Snapshot(Option<Arc<Vec<u8>>>),
    Damage,
    Clear,
}

pub struct DisplayScheme {
    handles: RwLock<BTreeMap<u64, Handle>>,
    next: AtomicU64,
    /// Offscreen buffers keyed by display_id.
    screens: RwLock<BTreeMap<u32, Arc<RwLock<HeapScreen>>>>,
}

impl DisplayScheme {
    fn new() -> Self {
        Self {
            handles: RwLock::new(BTreeMap::new()),
            next: AtomicU64::new(1),
            screens: RwLock::new(BTreeMap::new()),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    /// Get or create the offscreen buffer for a display.
    ///
    /// `None` for displays that do not exist, so an unknown `/dev/vasistas/N.M`
    /// cannot silently allocate a large surface.
    fn get_or_create_screen(&self, display_id: u32) -> Option<Arc<RwLock<HeapScreen>>> {
        if let Some(screen) = self.screens.read().get(&display_id) {
            return Some(screen.clone());
        }

        let (w, h) = get_adapter_for_display(display_id as usize)
            .map(|(a, local_id)| a.display_size(local_id))?;
        if w == 0 || h == 0 {
            return None;
        }

        // Keep the bootloader/GPU native layout (masks and shifts), not just
        // the depth: a GOP can expose RGB masks instead of the common XRGB
        // order, and copying raw bytes would swap red and blue.
        let format = Framebuffer::info().map(|i| i.format).unwrap_or_default();

        // Build the candidate outside the lock: allocating its frames may
        // block or preempt, and must not run under `screens.write()`.
        let candidate = Arc::new(RwLock::new(HeapScreen::new_with_format(
            w,
            h,
            format.bits_per_pixel,
            format,
        )));

        // Re-check under the write lock and keep the first screen published;
        // a losing candidate is simply dropped.
        let mut screens = self.screens.write();
        if let Some(screen) = screens.get(&display_id) {
            return Some(screen.clone());
        }
        screens.insert(display_id, candidate.clone());
        Some(candidate)
    }

    /// Copy a display's whole surface into a stable byte vector.
    fn snapshot_screen(screen: &Arc<RwLock<HeapScreen>>) -> Arc<Vec<u8>> {
        let scr = screen.read();
        let mut data = alloc::vec![0u8; scr.size()];
        let n = scr.read_into(0, &mut data);
        data.truncate(n);
        Arc::new(data)
    }

    /// True when the caller took framebuffer ownership (it may present/clear).
    fn caller_owns_display() -> bool {
        let owner = crate::vasistas_state::vasistas_owner_pid();
        owner != 0 && crate::process::current_task_clone().map(|t| t.pid) == Some(owner)
    }

    /// Parse "display_id.screen_id" path to global display_id.
    fn parse_display_path(path: &str) -> Option<u32> {
        let parts: Vec<&str> = path.split('.').collect();
        if parts.len() != 2 {
            return None;
        }
        let display_id: u32 = parts[0].parse().ok()?;
        let screen_id: u32 = parts[1].parse().ok()?;
        // For now, screen_id is always 0 (single screen per display).
        if screen_id != 0 {
            return None;
        }
        Some(display_id)
    }
}

impl Scheme for DisplayScheme {
    fn open(&self, path: &str, flags: OpenFlags) -> Result<OpenResult, SyscallError> {
        let path = path.trim_start_matches('/');
        let id = self.alloc_id();

        if self.handles.read().len() >= MAX_HANDLES {
            return Err(SyscallError::OutOfMemory);
        }

        let handle = if path.is_empty() {
            Handle::Root
        } else if path == "info" {
            Handle::Info
        } else if path == "damage" {
            Handle::Damage
        } else if path == "clear" {
            Handle::Clear
        } else if path == "snapshot" {
            if !Self::caller_owns_display() {
                return Err(SyscallError::PermissionDenied);
            }
            let screen = self.get_or_create_screen(0).ok_or(SyscallError::NotFound)?;
            Handle::Snapshot(Some(Self::snapshot_screen(&screen)))
        } else if let Some(prefix) = path.strip_suffix(".snapshot") {
            if !Self::caller_owns_display() {
                return Err(SyscallError::PermissionDenied);
            }
            let display_id: u32 = prefix
                .split('.')
                .next()
                .and_then(|id| id.parse().ok())
                .ok_or(SyscallError::NotFound)?;
            let screen = self
                .get_or_create_screen(display_id)
                .ok_or(SyscallError::NotFound)?;
            Handle::Snapshot(Some(Self::snapshot_screen(&screen)))
        } else if let Some(display_id) = Self::parse_display_path(path) {
            let screen = self
                .get_or_create_screen(display_id)
                .ok_or(SyscallError::NotFound)?;
            Handle::Screen(display_id, screen, flags.contains(OpenFlags::WRITE))
        } else {
            return Err(SyscallError::NotFound);
        };

        // A writable screen handle transfers framebuffer ownership from the
        // kernel boot console to the userspace display strate. Only one such
        // handle may exist at a time: refuse the open (and keep the handle out
        // of the table) while an owner is already present.
        if let Handle::Screen(_, _, true) = &handle {
            let pid = crate::process::current_task_clone()
                .map(|t| t.pid)
                .unwrap_or(0);
            if !crate::vasistas_state::try_acquire_vasistas(pid) {
                return Err(SyscallError::Busy);
            }
        }

        {
            let mut handles = self.handles.write();
            if handles.len() >= MAX_HANDLES {
                if let Handle::Screen(_, _, true) = &handle {
                    crate::vasistas_state::release_vasistas();
                }
                return Err(SyscallError::OutOfMemory);
            }
            handles.insert(id, handle.clone());
        }

        let flags = match &handle {
            Handle::Root => FileFlags::DIRECTORY,
            Handle::Info => FileFlags::DEVICE,
            Handle::Screen(..) => FileFlags::DEVICE | FileFlags::CHUNK_WRITE,
            Handle::Snapshot(..) => FileFlags::DEVICE | FileFlags::CHUNK_READ,
            Handle::Damage | Handle::Clear => FileFlags::DEVICE | FileFlags::CHUNK_WRITE,
        };

        Ok(OpenResult {
            file_id: id,
            size: None,
            flags,
        })
    }

    fn read(&self, fid: u64, offset: u64, buf: &mut [u8]) -> Result<usize, SyscallError> {
        let h = self.handles.read();
        let handle = h.get(&fid).ok_or(SyscallError::BadHandle)?;

        match handle {
            Handle::Root => {
                let total = total_display_count();
                let mut out = format!("displays={}\n", total);
                for i in 0..total {
                    if let Some((adapter, local_id)) = get_adapter_for_display(i) {
                        let (w, h) = adapter.display_size(local_id);
                        out.push_str(&format!("{}.0={}x{}\n", i, w, h));
                    }
                }
                out.push_str("damage\n");
                out.push_str("clear\n");
                let b = out.as_bytes();
                let start = offset as usize;
                if start >= b.len() {
                    return Ok(0);
                }
                let n = core::cmp::min(b.len() - start, buf.len());
                buf[..n].copy_from_slice(&b[start..start + n]);
                Ok(n)
            }
            Handle::Info => {
                let total = total_display_count();
                let mut s = format!("adapter_displays={}\n", total);
                for i in 0..total {
                    if let Some((adapter, local_id)) = get_adapter_for_display(i) {
                        let (w, h) = adapter.display_size(local_id);
                        s.push_str(&format!("display.{}.{}x{}\n", i, w, h));
                    }
                }
                s.push_str(&format!("owner={}\n", crate::vasistas_state::owner_name()));
                if let Some(info) = Framebuffer::info() {
                    let bpp = info.format.bits_per_pixel;
                    // Offscreen surfaces are tightly packed (`width * bpp/8`);
                    // the hardware stride may be larger and is irrelevant here.
                    let surface_stride = info.width.saturating_mul(bpp as u32 / 8);
                    s.push_str(&format!(
                        "width={}\nheight={}\nbpp={}\nstride={}\n\
                         red_shift={}\ngreen_shift={}\nblue_shift={}\n",
                        info.width,
                        info.height,
                        bpp,
                        surface_stride,
                        info.format.red_shift,
                        info.format.green_shift,
                        info.format.blue_shift,
                    ));
                }
                // Capability negotiation. `flip=0`: no adapter in this build
                // can flip the scanout (GOP single buffer); set to 1 only when
                // a VirtIO two-resource flip exists. `dmg3=1`: the damage
                // parser accepts DMG3 headers.
                s.push_str("flip=0\ndmg3=1\n");
                let b = s.as_bytes();
                let start = offset as usize;
                if start >= b.len() {
                    return Ok(0);
                }
                let n = core::cmp::min(b.len() - start, buf.len());
                buf[..n].copy_from_slice(&b[start..start + n]);
                Ok(n)
            }
            Handle::Screen(_display_id, screen, writable) => {
                // A display surface is a pixel device, not a byte stream.
                // `cat /dev/vasistas/0.0` would otherwise dump megabytes of
                // binary (including XOFF/escape bytes) into the console and
                // make the terminal appear frozen. Only a writable handle
                // (display server, console, screenshot tool) may read pixels.
                if !*writable {
                    return Err(SyscallError::PermissionDenied);
                }
                let scr = screen.read();
                Ok(scr.read_into(offset as usize, buf))
            }
            Handle::Snapshot(data) => {
                let data = data.as_deref().ok_or(SyscallError::NotFound)?;
                let start = offset as usize;
                if start >= data.len() {
                    return Ok(0);
                }
                let n = core::cmp::min(buf.len(), data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            Handle::Damage | Handle::Clear => Err(SyscallError::PermissionDenied),
        }
    }

    fn write(&self, fid: u64, _offset: u64, buf: &[u8]) -> Result<usize, SyscallError> {
        let h = self.handles.read();
        let handle = h.get(&fid).ok_or(SyscallError::BadHandle)?;

        match handle {
            Handle::Root | Handle::Info | Handle::Snapshot(..) => {
                Err(SyscallError::PermissionDenied)
            }
            Handle::Screen(_display_id, screen, writable) => {
                if !*writable {
                    return Err(SyscallError::PermissionDenied);
                }
                // Write pixel data to offscreen buffer.
                //
                // Wire format v2:
                //   [x u16le][y u16le][w u16le][b,g,r × w per row, ...]
                // - `w == 0` means "fill to the right edge" (screen_w - x).
                // - Rows advance by exactly w pixels per row while pixel
                //   data remains; a single write can carry h*w pixels.
                // - Pixels are BGR888 (byte order B,G,R) and are packed into
                //   the screen's native masks on ingest (SIMD-accelerated for
                //   the common XRGB layout).
                //
                // Note: the file offset is currently ignored; callers must
                // send complete rectangles starting at their (x, y).
                if buf.len() < 7 {
                    return Err(SyscallError::InvalidArgument);
                }
                let x = u16::from_le_bytes([buf[0], buf[1]]) as usize;
                let y = u16::from_le_bytes([buf[2], buf[3]]) as usize;
                let req_w = u16::from_le_bytes([buf[4], buf[5]]) as usize;
                let pixels = &buf[6..];

                let mut scr = screen.write();
                let bpp = scr.bpp() as usize;
                let bpx = bpp / 8;
                let screen_w = scr.width() as usize;
                let screen_h = scr.height() as usize;
                let stride = scr.stride() as usize;
                let format = scr.format();

                if bpp != 32 && bpp != 24 {
                    return Ok(buf.len());
                }
                if x >= screen_w || y >= screen_h {
                    return Err(SyscallError::InvalidArgument);
                }
                // Clip the requested width to the right edge (w == 0 => edge).
                let w = if req_w == 0 {
                    screen_w - x
                } else {
                    req_w.min(screen_w - x)
                };
                if w == 0 || pixels.is_empty() {
                    return Ok(buf.len());
                }

                // Per-row ingest. Each row consumes exactly w*3 source bytes;
                // the stream ends when exhausted or when the bottom of the
                // screen is reached. Wire bytes are B,G,R (as produced by the
                // display server); they are packed into the screen's native
                // masks, then written page-by-page into the frame-backed
                // surface.
                let src_row_bytes = w * 3;
                let dst_row_bytes = w * bpx;
                // 32bpp rows are staged as u32 so the SIMD convert and the
                // scalar pack both write naturally aligned words.
                let mut row32: Vec<u32> = Vec::new();
                let mut row24: Vec<u8> = Vec::new();
                if bpp == 32 {
                    row32 = alloc::vec![0u32; w];
                } else {
                    row24 = alloc::vec![0u8; dst_row_bytes];
                }

                // Resolve the SIMD ops once per frame instead of taking the
                // detection lock on every row.
                let ops = fb_ops();
                let mut off = 0usize;
                let mut py = y;
                while py < screen_h && off + src_row_bytes <= pixels.len() {
                    let dst_off = py * stride + x * bpx;
                    if bpp == 32 {
                        if format.is_xrgb8888() {
                            // SIMD BGR888 -> XRGB8888 (pshufb-based, handles
                            // unaligned edges with a scalar tail).
                            // SAFETY: `row32` holds exactly `w` aligned u32
                            // slots; the loop guard guarantees `w * 3` readable
                            // bytes at `pixels.as_ptr().add(off)`.
                            unsafe {
                                (ops.convert)(row32.as_mut_ptr(), pixels.as_ptr().add(off), w);
                            }
                        } else {
                            // Rare GOP layout (RGB masks, BGRX, ...): pack
                            // each pixel with the real shifts.
                            for i in 0..w {
                                let s = off + i * 3;
                                row32[i] = format.pack_rgb(pixels[s + 2], pixels[s + 1], pixels[s]);
                            }
                        }
                        // SAFETY: `row32` is `w` initialized u32 words, i.e.
                        // exactly `dst_row_bytes` valid bytes, and is aligned.
                        let bytes = unsafe {
                            core::slice::from_raw_parts(row32.as_ptr() as *const u8, dst_row_bytes)
                        };
                        if scr.write_from(dst_off, bytes) != dst_row_bytes {
                            break;
                        }
                    } else {
                        for i in 0..w {
                            let s = off + i * 3;
                            let packed = format.pack_rgb(pixels[s + 2], pixels[s + 1], pixels[s]);
                            row24[i * 3] = packed as u8;
                            row24[i * 3 + 1] = (packed >> 8) as u8;
                            row24[i * 3 + 2] = (packed >> 16) as u8;
                        }
                        if scr.write_from(dst_off, &row24) != dst_row_bytes {
                            break;
                        }
                    }

                    off += src_row_bytes;
                    py += 1;
                }
                Ok(buf.len())
            }
            Handle::Damage => {
                // Only the process that took framebuffer ownership may present.
                if !Self::caller_owns_display() {
                    return Err(SyscallError::PermissionDenied);
                }
                // Binary protocol (preferred):
                //   "DMG2" | count u16le | display u16le | (x,y,w,h) u16le * count
                //   "DMG3" | count u16le | display u16le | flags u16le | rsvd u16le
                //          | (x,y,w,h) u16le * count
                // One syscall can present several disjoint rectangles.
                if buf.len() >= 8 && (buf.starts_with(b"DMG2") || buf.starts_with(b"DMG3")) {
                    // Validate the header before touching any screen or adapter.
                    let (count, display_id, flags, rect_offset) = damage_header(buf)?;
                    // `FLIP_AFTER`: present the rects, then flip the scanout.
                    // This build runs on the UEFI GOP framebuffer (single
                    // buffer); `SET_SCANOUT`/page flip only exists on VirtIO
                    // GPU and is not in use, so no adapter can flip. Reject
                    // all-or-nothing so no rect is half-presented.
                    if flags & DMG3_FLAG_FLIP_AFTER != 0 {
                        return Err(SyscallError::NotSupported);
                    }
                    let display_id = display_id as u32;
                    let adapter = get_adapter_for_display(display_id as usize);
                    let screen = self.screens.read().get(&display_id).cloned();
                    if let (Some((adapter, local_id)), Some(screen)) = (adapter, screen) {
                        let scr = screen.read();
                        for i in 0..count as usize {
                            let off = rect_offset + i * 8;
                            let x = u16::from_le_bytes([buf[off], buf[off + 1]]) as u32;
                            let y = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) as u32;
                            let w = u16::from_le_bytes([buf[off + 4], buf[off + 5]]) as u32;
                            let h = u16::from_le_bytes([buf[off + 6], buf[off + 7]]) as u32;
                            if w == 0 || h == 0 {
                                continue;
                            }
                            // Bounded diagnostic: log the first three DMG2 sets
                            // that carry a small rect, so a cursor-sized damage
                            // is visible on the serial console.
                            if w <= 64 && h <= 64 {
                                use core::sync::atomic::{AtomicU8, Ordering};
                                static SMALL_DMG_LOGGED: AtomicU8 = AtomicU8::new(0);
                                let seen = SMALL_DMG_LOGGED.load(Ordering::Relaxed);
                                if seen < 3
                                    && SMALL_DMG_LOGGED
                                        .compare_exchange(
                                            seen,
                                            seen + 1,
                                            Ordering::Relaxed,
                                            Ordering::Relaxed,
                                        )
                                        .is_ok()
                                {
                                    crate::serial_println!(
                                        "[dmg2] n={} count={} first=({},{},{},{})",
                                        seen + 1,
                                        count,
                                        x,
                                        y,
                                        w,
                                        h
                                    );
                                }
                            }
                            adapter.update_plane(
                                local_id,
                                &*scr,
                                Damage {
                                    x,
                                    y,
                                    width: w,
                                    height: h,
                                },
                            );
                        }
                    } else {
                        // One-shot: the message parsed but the display is not
                        // resolvable, so nothing is presented at all.
                        use core::sync::atomic::{AtomicBool, Ordering};
                        static UNRESOLVED_LOGGED: AtomicBool = AtomicBool::new(true);
                        if UNRESOLVED_LOGGED.swap(false, Ordering::Relaxed) {
                            crate::serial_println!(
                                "[dmg2] display {} unresolved (no adapter or screen)",
                                display_id
                            );
                        }
                    }
                    return Ok(buf.len());
                }

                // Legacy text protocol: "present", "[display,]x,y,w,h".
                let s = core::str::from_utf8(buf).unwrap_or("").trim();
                if s == "present" || s.is_empty() {
                    // Present all displays.
                    let total = total_display_count();
                    for i in 0..total {
                        if let Some((adapter, local_id)) = get_adapter_for_display(i) {
                            if let Some(screen_arc) = self.screens.read().get(&(i as u32)) {
                                let scr = screen_arc.read();
                                let damage = Damage::full(scr.width(), scr.height());
                                adapter.update_plane(local_id, &*scr, damage);
                            }
                        }
                    }
                } else {
                    let parts: Vec<&str> = s.split(',').collect();
                    let (display_id, x, y, w, h) = if parts.len() == 5 {
                        let did: u32 = parts[0].parse().unwrap_or(0);
                        (
                            did,
                            parts[1].parse().unwrap_or(0),
                            parts[2].parse().unwrap_or(0),
                            parts[3].parse().unwrap_or(0),
                            parts[4].parse().unwrap_or(0),
                        )
                    } else if parts.len() == 4 {
                        (
                            0u32,
                            parts[0].parse().unwrap_or(0),
                            parts[1].parse().unwrap_or(0),
                            parts[2].parse().unwrap_or(0),
                            parts[3].parse().unwrap_or(0),
                        )
                    } else {
                        return Err(SyscallError::InvalidArgument);
                    };
                    if w > 0 && h > 0 {
                        if let Some((adapter, local_id)) =
                            get_adapter_for_display(display_id as usize)
                        {
                            if let Some(screen_arc) = self.screens.read().get(&display_id) {
                                let scr = screen_arc.read();
                                let damage = Damage {
                                    x,
                                    y,
                                    width: w,
                                    height: h,
                                };
                                adapter.update_plane(local_id, &*scr, damage);
                            }
                        }
                    }
                }
                Ok(buf.len())
            }
            Handle::Clear => {
                // Only the process that took framebuffer ownership may clear.
                if !Self::caller_owns_display() {
                    return Err(SyscallError::PermissionDenied);
                }
                // Zero each registered offscreen surface and present it.
                // Displays without a registered screen are skipped: never
                // allocate a throwaway surface just to clear it.
                let total = total_display_count();
                for i in 0..total {
                    let display_id = i as u32;
                    let Some(screen) = self.screens.read().get(&display_id).cloned() else {
                        continue;
                    };
                    let Some((adapter, local_id)) = get_adapter_for_display(i) else {
                        continue;
                    };
                    let mut scr = screen.write();
                    let size = scr.stride() as usize * scr.height() as usize;
                    scr.fill_bytes(0, size, 0);
                    let damage = Damage::full(scr.width(), scr.height());
                    adapter.update_plane(local_id, &*scr, damage);
                }
                Ok(buf.len())
            }
        }
    }

    fn close(&self, fid: u64) -> Result<(), SyscallError> {
        let removed = self.handles.write().remove(&fid);
        // A writable screen handle owned the framebuffer. Once the owner is
        // gone, drop its cached surface too: the next owner allocates a fresh,
        // zeroed `HeapScreen`, so stale mappings of the old frames cannot write
        // into the live screen.
        if let Some(Handle::Screen(display_id, _, true)) = removed {
            crate::vasistas_state::release_vasistas();
            if !crate::vasistas_state::vasistas_owned() {
                self.screens.write().remove(&display_id);
            }
        }
        Ok(())
    }

    /// Expose the frame-backed surface to `MAP_SHARED`.
    ///
    /// The screen itself stays in the display scheme's registry, so its
    /// frames outlive both the handle and the user mapping (the scheme is
    /// never torn down while the system runs).
    fn mmap_frames(&self, fid: u64) -> Option<MmapFrames> {
        let handles = self.handles.read();
        let Handle::Screen(_, screen, writable) = handles.get(&fid)? else {
            return None;
        };
        if !*writable {
            return None;
        }
        let scr = screen.read();
        Some(MmapFrames {
            frames: scr.frames(),
            len: scr.size(),
        })
    }

    fn stat(&self, fid: u64) -> Result<FileStat, SyscallError> {
        let h = self.handles.read();
        let handle = h.get(&fid).ok_or(SyscallError::BadHandle)?;

        Ok(match handle {
            Handle::Root => finalize_pseudo_stat(
                FileStat {
                    st_ino: 0,
                    st_mode: 0o040555,
                    st_nlink: 2,
                    st_size: 0,
                    ..FileStat::zeroed()
                },
                DEV_CHAR_FS,
                0,
            ),
            Handle::Info => finalize_pseudo_stat(
                FileStat {
                    st_ino: 1,
                    st_mode: 0o0100444,
                    st_nlink: 1,
                    st_size: 256,
                    ..FileStat::zeroed()
                },
                DEV_CHAR_FS,
                1,
            ),
            Handle::Screen(did, _, _) => finalize_pseudo_stat(
                FileStat {
                    st_ino: 2 + *did as u64,
                    st_mode: 0o0100666,
                    st_nlink: 1,
                    st_size: 0,
                    ..FileStat::zeroed()
                },
                DEV_CHAR_FS,
                2 + *did as u64,
            ),
            Handle::Snapshot(data) => {
                let size = data.as_ref().map(|d| d.len()).unwrap_or(0);
                finalize_pseudo_stat(
                    FileStat {
                        st_ino: 0x102,
                        st_mode: 0o0100444,
                        st_nlink: 1,
                        st_size: size as u64,
                        ..FileStat::zeroed()
                    },
                    DEV_CHAR_FS,
                    0x102,
                )
            }
            Handle::Damage => finalize_pseudo_stat(
                FileStat {
                    st_ino: 0x100,
                    st_mode: 0o0100222,
                    st_nlink: 1,
                    st_size: 0,
                    ..FileStat::zeroed()
                },
                DEV_CHAR_FS,
                0x100,
            ),
            Handle::Clear => finalize_pseudo_stat(
                FileStat {
                    st_ino: 0x101,
                    st_mode: 0o0100222,
                    st_nlink: 1,
                    st_size: 0,
                    ..FileStat::zeroed()
                },
                DEV_CHAR_FS,
                0x101,
            ),
        })
    }

    fn readdir(&self, fid: u64) -> Result<Vec<DirEntry>, SyscallError> {
        let h = self.handles.read();
        if !matches!(h.get(&fid), Some(Handle::Root)) {
            return Err(SyscallError::InvalidArgument);
        }

        let total = total_display_count();
        let mut entries = Vec::new();

        entries.push(DirEntry {
            ino: 1,
            file_type: DT_REG,
            name: String::from("info"),
        });

        for i in 0..total {
            entries.push(DirEntry {
                ino: 2 + i as u64,
                file_type: DT_CHR,
                name: format!("{}.0", i),
            });
        }

        entries.push(DirEntry {
            ino: 0x102,
            file_type: DT_CHR,
            name: String::from("snapshot"),
        });
        entries.push(DirEntry {
            ino: 0x100,
            file_type: DT_CHR,
            name: String::from("damage"),
        });
        entries.push(DirEntry {
            ino: 0x101,
            file_type: DT_CHR,
            name: String::from("clear"),
        });

        Ok(entries)
    }
}

/// Register the display scheme at `/dev/vasistas/`.
pub fn register_vasistas_scheme() -> Result<(), SyscallError> {
    // Validate the pixel layout once: a malformed mask set would silently
    // swap channels or drop pixels on every present.
    if let Some(info) = Framebuffer::info() {
        let f = info.format;
        if f.bits_per_pixel != 32 && f.bits_per_pixel != 24 {
            log::warn!(
                "[vasistas] unsupported {} bpp framebuffer; expecting 24 or 32",
                f.bits_per_pixel
            );
        }
        if f.red_mask == 0 || f.green_mask == 0 || f.blue_mask == 0 {
            log::warn!(
                "[vasistas] incomplete RGB masks (r={:#x} g={:#x} b={:#x}); colours may be wrong",
                f.red_mask,
                f.green_mask,
                f.blue_mask
            );
        }
    }

    // Create and register the default adapter from the global framebuffer.
    if let Some(adapter) = SimpleDisplayAdapter::from_framebuffer() {
        graphics_adapter::register_adapter(Arc::new(adapter));
    }

    let scheme = Arc::new(DisplayScheme::new());
    crate::vfs::scheme_router::register_scheme("vasistas", scheme)?;
    crate::vfs::scheme_router::mount_scheme("vasistas", "/dev/vasistas")?;
    log::info!(
        "[vasistas] Scheme at /dev/vasistas/ ({} display(s))",
        total_display_count()
    );
    Ok(())
}

use super::graphics_adapter;

#[cfg(test)]
mod tests {
    use super::damage_header;
    use crate::syscall::error::SyscallError;

    fn v3(flags: u16, count: u16, rects: usize) -> alloc::vec::Vec<u8> {
        let mut buf = alloc::vec![0u8; 12 + rects * 8];
        buf[0..4].copy_from_slice(b"DMG3");
        buf[4..6].copy_from_slice(&count.to_le_bytes());
        buf[6..8].copy_from_slice(&7u16.to_le_bytes());
        buf[8..10].copy_from_slice(&flags.to_le_bytes());
        buf
    }

    #[test]
    fn dmg2_header_parses_as_before() {
        let mut buf = alloc::vec![0u8; 8];
        buf[0..4].copy_from_slice(b"DMG2");
        buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        buf[6..8].copy_from_slice(&3u16.to_le_bytes());
        assert_eq!(damage_header(&buf), Ok((1, 3, 0, 8)));
    }

    #[test]
    fn dmg3_header_parses_flags_and_offset() {
        assert_eq!(damage_header(&v3(0, 1, 1)), Ok((1, 7, 0, 12)));
        assert_eq!(damage_header(&v3(1, 2, 2)), Ok((2, 7, 1, 12)));
    }

    #[test]
    fn dmg3_rejects_unknown_flag_before_any_rect() {
        assert_eq!(
            damage_header(&v3(0x0002, 1, 1)),
            Err(SyscallError::InvalidArgument)
        );
    }

    #[test]
    fn dmg3_rejects_short_and_overfull_buffers() {
        // Header declares two rects but only one record is present.
        assert_eq!(
            damage_header(&v3(0, 2, 1)),
            Err(SyscallError::InvalidArgument)
        );
        // Truncated header.
        assert_eq!(
            damage_header(&v3(0, 1, 1)[..11]),
            Err(SyscallError::InvalidArgument)
        );
        // Count cap.
        assert_eq!(
            damage_header(&v3(0, 1025, 1025)),
            Err(SyscallError::InvalidArgument)
        );
    }

    #[test]
    fn unknown_magic_rejected() {
        assert_eq!(
            damage_header(b"DMG1____"),
            Err(SyscallError::InvalidArgument)
        );
    }
}
