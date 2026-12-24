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

/// Distinguishes successive per-process jitter draws even when the entropy
/// extractor returns the same block for consecutive calls.
static JITTER_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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

    let mut seed = [0u8; 16];
    crate::entropy::fill_random(&mut seed);
    let (mmap_off, stack_off, pie_off) = derive_offsets(&seed);

    // Mmap base offset: 0 .. 256 MiB, aligned to 4 KiB.
    MMAP_BASE_OFFSET.store(mmap_off, Ordering::Relaxed);

    // Stack base offset: 0 .. 255 pages = 0 ~ 1 MiB.
    STACK_BASE_OFFSET.store(stack_off, Ordering::Relaxed);

    // PIE base offset: 0 .. 15 * 2 MiB = 0 ~ 30 MiB, aligned to 2 MiB.
    PIE_BASE_OFFSET.store(pie_off, Ordering::Relaxed);

    INITIALIZED.store(true, Ordering::Release);

    // Never log the drawn offsets: serial output is readable on the console.
    crate::serial_println!("[KASLR] offsets initialized");
}

/// Derive page- and 2 MiB-aligned offsets from 16 entropy bytes.
fn derive_offsets(seed: &[u8; 16]) -> (u64, u64, u64) {
    let mmap_raw = u32::from_le_bytes([seed[0], seed[1], seed[2], seed[3]]);
    let mmap_off = (u64::from(mmap_raw) & 0x0FFF_FFFF) & !0xFFF;
    let stack_off = u64::from(seed[4]) << 12;
    let pie_off = (u64::from(seed[5]) & 0x0F) << 21;
    (mmap_off, stack_off, pie_off)
}

/// Mix entropy with the monotonic counter so consecutive per-process draws do
/// not collapse to one value when the pool extractor repeats its block.
fn next_jitter_byte() -> u8 {
    let mut buf = [0u8; 1];
    crate::entropy::fill_random(&mut buf);
    let sequence = JITTER_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut x = u64::from(buf[0])
        ^ crate::arch::rdtsc().rotate_left(17)
        ^ sequence.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) as u8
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
    (u64::from(next_jitter_byte())) << 12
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
    (u64::from(next_jitter_byte()) & 0x1F) << 21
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
