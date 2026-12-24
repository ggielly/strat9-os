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

// HPET (High Precision Event Timer) Driver
// Reference: HPET spec 1.0a
//
// Uses the kernel's ACPI subsystem (already initialized) to locate the HPET
// table, then maps and configures the HPET MMIO registers.

#![allow(dead_code)]

use crate::memory::{self, phys_to_virt};
use core::{
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};
use spin::Mutex;

const HPET_GENERAL_CAP_ID: usize = 0x000;
const HPET_GENERAL_CONFIG: usize = 0x010;
const HPET_MAIN_COUNTER: usize = 0x0F0;

const HPET_CAP_NUM_TIMERS_MASK: u64 = 0x0000_0000_0000_1F00;
const HPET_CAP_COUNTER_SIZE: u64 = 1 << 13;
const HPET_CAP_COUNTER_CLK_PERIOD_SHIFT: u32 = 32;

const HPET_CONFIG_ENABLE: u64 = 0x0000_0000_0000_0001;

const GAS_ADDR_SPACE_MEMORY: u8 = 0;

/// HPET MMIO register page size (minimum 1 KiB, map one full page).
const HPET_MMIO_MAP_SIZE: u64 = 0x1000;

pub struct HpetInfo {
    base_addr: u64,
    mmio_base: usize,
    num_timers: u8,
    tick_period_fs: u32,
    tick_period_ns: u32,
    is_64bit: bool,
}

unsafe impl Send for HpetInfo {}
unsafe impl Sync for HpetInfo {}

static HPET_INFO: Mutex<Option<HpetInfo>> = Mutex::new(None);
static HPET_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Performs the hpet read operation (respecting 32-bit main counter).
unsafe fn hpet_read(mmio_base: usize, offset: usize) -> u64 {
    core::ptr::read_volatile((mmio_base + offset) as *const u64)
}

/// Read the main counter using its real width.
unsafe fn read_counter_raw(mmio_base: usize, is_64bit: bool) -> u64 {
    if is_64bit {
        hpet_read(mmio_base, HPET_MAIN_COUNTER)
    } else {
        core::ptr::read_volatile((mmio_base + HPET_MAIN_COUNTER) as *const u32) as u64
    }
}

/// Performs the hpet write operation.
unsafe fn hpet_write(mmio_base: usize, offset: usize, value: u64) {
    core::ptr::write_volatile((mmio_base + offset) as *mut u64, value);
}

/// Initialize HPET using the already-discovered ACPI table.
pub fn init() -> Result<(), &'static str> {
    log::info!("[HPET] Searching for HPET...");

    let hpet_acpi = crate::acpi::hpet::HpetAcpiTable::get().ok_or("HPET ACPI table not found")?;

    // Read packed fields safely using unaligned loads.
    let gas = unsafe { ptr::read_unaligned(core::ptr::addr_of!(hpet_acpi.gen_addr_struct)) };
    let base_addr = gas.phys_addr;
    let address_space = gas.address_space;
    let comparator_desc =
        unsafe { ptr::read_unaligned(core::ptr::addr_of!(hpet_acpi.comparator_descriptor)) };
    let min_tick =
        unsafe { ptr::read_unaligned(core::ptr::addr_of!(hpet_acpi.min_periodic_clock_tick)) };

    log::info!(
        "[HPET] Found HPET: base=0x{:x}, comparators={}, min_tick={}",
        base_addr,
        (comparator_desc >> 3) & 0x1F,
        min_tick,
    );

    if address_space != GAS_ADDR_SPACE_MEMORY {
        return Err("HPET: address space is not memory-mapped");
    }
    if base_addr == 0 || (base_addr & 0x7) != 0 {
        return Err("HPET: base address invalid or misaligned");
    }

    // Map the HPET MMIO page(s) into the HHDM before any register access.
    memory::paging::ensure_identity_map_range(base_addr, HPET_MMIO_MAP_SIZE);

    let mmio_base = phys_to_virt(base_addr) as usize;

    unsafe {
        let cap_id = hpet_read(mmio_base, HPET_GENERAL_CAP_ID);
        let num_timers = ((cap_id & HPET_CAP_NUM_TIMERS_MASK) >> 8) as u8 + 1;
        let is_64bit = (cap_id & HPET_CAP_COUNTER_SIZE) != 0;
        let tick_period_fs = (cap_id >> HPET_CAP_COUNTER_CLK_PERIOD_SHIFT) as u32;
        if tick_period_fs == 0 {
            return Err("HPET counter period is zero");
        }
        if tick_period_fs > 1_000_000_000 {
            return Err("HPET counter period out of range");
        }
        let tick_period_ns = core::cmp::max(1, tick_period_fs / 1_000_000);

        let info = HpetInfo {
            base_addr,
            mmio_base,
            num_timers,
            tick_period_fs,
            tick_period_ns,
            is_64bit,
        };

        *HPET_INFO.lock() = Some(info);

        let mut config = hpet_read(mmio_base, HPET_GENERAL_CONFIG);
        config &= !0x02;
        config |= HPET_CONFIG_ENABLE;
        hpet_write(mmio_base, HPET_GENERAL_CONFIG, config);

        HPET_INITIALIZED.store(true, Ordering::SeqCst);

        log::info!(
            "[HPET] Initialized: {} timers, {}-bit, {} ns/tick",
            num_timers,
            if is_64bit { 64 } else { 32 },
            tick_period_ns,
        );
    }

    Ok(())
}

/// Read main counter value
pub fn read_counter() -> u64 {
    let info = HPET_INFO.lock();
    match *info {
        Some(ref hpet) => unsafe { read_counter_raw(hpet.mmio_base, hpet.is_64bit) },
        None => 0,
    }
}

/// Get tick period in nanoseconds
pub fn tick_period_ns() -> u32 {
    let info = HPET_INFO.lock();
    match *info {
        Some(ref hpet) => hpet.tick_period_ns,
        None => 0,
    }
}

/// Get HPET frequency in Hz
pub fn frequency_hz() -> u64 {
    let info = HPET_INFO.lock();
    match *info {
        Some(ref hpet) if hpet.tick_period_fs > 0 => {
            1_000_000_000_000_000u64 / hpet.tick_period_fs as u64
        }
        _ => 0,
    }
}

/// Check if HPET is initialized
pub fn is_available() -> bool {
    HPET_INITIALIZED.load(Ordering::Relaxed)
}

/// Get number of timers
pub fn num_timers() -> u8 {
    let info = HPET_INFO.lock();
    match *info {
        Some(ref hpet) => hpet.num_timers,
        None => 0,
    }
}

/// High-precision delay in microseconds.
///
/// Reads `mmio_base` and `period_ns` once (single lock acquisition), then
/// spins on the HPET main counter with direct volatile reads : no further
/// lock traffic in the hot loop.
pub fn delay_us(us: u64) {
    if !is_available() {
        // Fallback: no HPET, spin roughly (no accurate base).
        let iters = us.saturating_mul(100);
        for _ in 0..iters {
            core::hint::spin_loop();
        }
        return;
    }

    // Snapshot the values we need under a single lock acquisition.
    let (mmio_base, period_ns, is_64bit) = {
        let info = HPET_INFO.lock();
        match *info {
            Some(ref h) if h.tick_period_ns > 0 => {
                (h.mmio_base, h.tick_period_ns as u64, h.is_64bit)
            }
            _ => return,
        }
    };

    let ticks_needed = if us == 0 {
        0
    } else {
        core::cmp::max(1, (us.saturating_mul(1000)) / period_ns)
    };

    // Direct volatile read : no Mutex involved.
    let start = unsafe { read_counter_raw(mmio_base, is_64bit) };
    loop {
        let now = unsafe { read_counter_raw(mmio_base, is_64bit) };
        let elapsed = if is_64bit {
            now.wrapping_sub(start)
        } else {
            (now as u32).wrapping_sub(start as u32) as u64
        };
        if elapsed >= ticks_needed {
            break;
        }
        core::hint::spin_loop();
    }
}

/// High-precision delay in milliseconds
pub fn delay_ms(ms: u64) {
    delay_us(ms.saturating_mul(1000));
}

/// Get elapsed time since boot in milliseconds
pub fn uptime_ms() -> u64 {
    if !is_available() {
        return 0;
    }

    let counter = read_counter() as u128;
    let period_ns = tick_period_ns() as u128;
    ((counter.saturating_mul(period_ns)) / 1_000_000) as u64
}

/// Get elapsed time since boot in seconds
pub fn uptime_secs() -> u64 {
    uptime_ms() / 1000
}
