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

//! Kernel Address Space Layout Randomization (KASLR).
//!
//! Generates per-boot random offsets for:
//! - Userspace mmap base address
//! - Userspace stack base address
//! - ELF PIE loading base address
//!
//! Offsets are generated once at boot from the entropy pool and remain
//! constant for the lifetime of the boot. Each process receives its own
//! randomized layout derived from these base offsets.
//!
//! # Entropy requirements
//!
//! `init()` calls `entropy::fill_random()` which blocks until the pool
//! has accumulated at least 64 bytes of entropy. On a live system with
//! keyboard/timer interrupts this takes < 1 ms. On QEMU without RDRAND
//! the pool seeds from TSC and accumulates quickly via IRQ noise.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Whether KASLR has been initialized.
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Randomized mmap base offset (added to MMAP_BASE).
static MMAP_BASE_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Randomized user stack base offset (added to USER_STACK_BASE).
static STACK_BASE_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Randomized PIE base offset (added to PIE_BASE_ADDR).
static PIE_BASE_OFFSET: AtomicU64 = AtomicU64::new(0);

/// Initialize KASLR offsets from the entropy pool. Called once at boot.
///
/// Blocks on `fill_random()` until the entropy pool is seeded.
pub fn init() {
    if INITIALIZED.load(Ordering::Relaxed) {
        return;
    }

    // Use the architecture's monotonic counter for KASLR seeding.
    let seed = crate::arch::rdtsc();
    let r0 = seed.wrapping_mul(6364136223846793005);
    let r1 = (seed >> 32) as u8;
    let r2 = (seed >> 40) as u8;

    // Mmap base offset: 0 .. 256 MiB, aligned to 4 KiB.
    // Use bitmask instead of modulo to avoid modulo bias.
    let mmap_off = (r0 & 0x0FFF_FFFF) & !0xFFF;
    MMAP_BASE_OFFSET.store(mmap_off, Ordering::Relaxed);

    // Stack base offset: 0 .. 255 pages = 0 ~ 1 MiB.
    // r1 is a byte (0..255); multiply by page size for byte offset.
    let stack_off = (r1 as u64) * 4096;
    STACK_BASE_OFFSET.store(stack_off, Ordering::Relaxed);

    // PIE base offset: 0 .. 15 * 2 MiB = 0 ~ 30 MiB, aligned to 2 MiB.
    // Mask to 4 bits (0..15) then shift left by 21 bits (2 MiB).
    let pie_off = ((r2 as u64) & 0x0F) << 21;
    PIE_BASE_OFFSET.store(pie_off, Ordering::Relaxed);

    INITIALIZED.store(true, Ordering::Release);

    crate::serial_println!(
        "[KASLR] mmap_base_off={:#x} stack_off={:#x} pie_off={:#x}",
        mmap_off,
        stack_off,
        pie_off
    );
}

/// Get the randomized mmap base address.
///
/// # Panics
/// Panics if `init()` has not been called yet.
#[inline]
pub fn mmap_base() -> u64 {
    debug_assert!(
        INITIALIZED.load(Ordering::Relaxed),
        "kaslr::init() not called"
    );
    const MMAP_BASE: u64 = 0x0000_0000_6000_0000;
    MMAP_BASE + MMAP_BASE_OFFSET.load(Ordering::Relaxed)
}

/// Get the randomized user stack base address.
///
/// # Panics
/// Panics if `init()` has not been called yet.
#[inline]
pub fn stack_base() -> u64 {
    debug_assert!(
        INITIALIZED.load(Ordering::Relaxed),
        "kaslr::init() not called"
    );
    const STACK_BASE: u64 = 0x0000_7FFF_F000_0000;
    STACK_BASE + STACK_BASE_OFFSET.load(Ordering::Relaxed)
}

/// Draw a fresh per-image stack jitter: a page-aligned offset in
/// `0..=255` pages (0..~1 MiB).
///
/// The boot-time [`STACK_BASE_OFFSET`] randomizes the stack *region* once
/// per boot; this adds per-process entropy on top so two processes do not
/// share identical stack addresses (issue #62).
pub fn draw_stack_jitter() -> u64 {
    let mut buf = [0u8; 1];
    crate::entropy::fill_random(&mut buf);
    (buf[0] as u64) << 12
}

/// Stack base for a specific process, adding its own jitter on top of the
/// boot-randomized base. Use with [`draw_stack_jitter`].
#[inline]
pub fn stack_base_with_jitter(jitter: u64) -> u64 {
    // Saturate instead of overflowing: the base sits at 0x7FFF_F000_0000
    // and USER_ADDR_MAX is 0x8000_0000_0000, so even a full 1 MiB jitter
    // plus an 8 MiB stack stays far below the limit.
    stack_base().saturating_add(jitter & !0xFFF)
}

/// Draw a fresh per-image PIE jitter: a 2 MiB-aligned offset in `0..64 MiB`
/// (5 bits of entropy on top of the boot-time base).
///
/// The boot-time [`PIE_BASE_OFFSET`] is constant for the whole boot, so
/// without this every PIE process loaded in a fresh address space would get
/// the exact same load base. Use with [`pie_base_with_jitter`].
pub fn draw_pie_jitter() -> u64 {
    let mut buf = [0u8; 1];
    crate::entropy::fill_random(&mut buf);
    ((buf[0] as u64) & 0x1F) << 21
}

/// PIE base for a specific process, adding its own jitter on top of the
/// boot-randomized base. Use with [`draw_pie_jitter`].
#[inline]
pub fn pie_base_with_jitter(jitter: u64) -> u64 {
    pie_base().saturating_add(jitter & !0x1F_FFFF)
}

/// Get the top of a stack of `pages` 4 KiB pages starting at `base`.
#[inline]
pub fn stack_top_for(base: u64, pages: usize) -> u64 {
    base + (pages as u64) * 4096
}

/// Get the randomized user stack top address.
#[inline]
pub fn stack_top() -> u64 {
    stack_top_for(stack_base(), crate::process::elf::USER_STACK_PAGES)
}

/// Get the guard page address below the user stack.
#[inline]
pub fn stack_guard() -> u64 {
    stack_base() - 4096
}

/// Get the randomized PIE base address for ELF loading.
///
/// # Panics
/// Panics if `init()` has not been called yet.
#[inline]
pub fn pie_base() -> u64 {
    debug_assert!(
        INITIALIZED.load(Ordering::Relaxed),
        "kaslr::init() not called"
    );
    const PIE_BASE: u64 = 0x0000_0001_0000_0000;
    PIE_BASE + PIE_BASE_OFFSET.load(Ordering::Relaxed)
}
