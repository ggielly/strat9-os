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

//! Support for the SLIT ACPI table (System Locality Information Table).
//! Provides information about NUMA node distances.
//!
//! Reference: ACPI spec 2.0+

use super::sdt::Sdt;
use zerocopy::FromBytes;

pub const SLIT_SIGNATURE: &[u8; 4] = b"SLIT";

/// SLIT ACPI table structure
#[derive(Clone, Copy, Debug, FromBytes)]
#[repr(C, packed)]
pub struct Slit {
    pub header: Sdt,
    pub locality_count: u64,
    // Followed by locality_count * locality_count bytes of distance data
}

impl Slit {
    /// Finds the SLIT and returns a reference to it.
    pub fn get() -> Option<&'static Slit> {
        let slit = super::get_table::<Slit>(SLIT_SIGNATURE)?;
        if slit.valid_layout() { Some(slit) } else { None }
    }

    /// Validate that the locality matrix fits in the declared table length.
    pub fn valid_layout(&self) -> bool {
        let count = self.locality_count;
        if count == 0 || count > 256 {
            return false;
        }
        let header_len = self.header.length as usize;
        if header_len < core::mem::size_of::<Slit>() || header_len > super::MAX_ACPI_TABLE_LEN {
            return false;
        }
        let needed = match (count as usize).checked_mul(count as usize) {
            Some(n) => n,
            None => return false,
        };
        match core::mem::size_of::<Slit>().checked_add(needed) {
            Some(total) => total <= header_len,
            None => false,
        }
    }

    /// Get number of system localities (NUMA nodes)
    pub fn num_localities(&self) -> u64 {
        if self.valid_layout() { self.locality_count } else { 0 }
    }

    /// Get distance between two localities
    /// Returns 255 if indices are out of bounds
    pub fn distance(&self, from: u64, to: u64) -> u8 {
        if !self.valid_layout() || from >= self.locality_count || to >= self.locality_count {
            return 255;
        }

        let offset = core::mem::size_of::<Slit>();
        let index = match (from as usize)
            .checked_mul(self.locality_count as usize)
            .and_then(|v| v.checked_add(to as usize))
        {
            Some(v) => v,
            None => return 255,
        };
        let Some(pos) = offset.checked_add(index) else {
            return 255;
        };
        let ptr = unsafe { (self as *const Slit as *const u8).add(pos) };

        unsafe { core::ptr::read_volatile(ptr) }
    }

    /// Get all distances for a locality
    pub fn locality_distances(&self, from: u64) -> Option<&[u8]> {
        if !self.valid_layout() || from >= self.locality_count {
            return None;
        }

        let offset = core::mem::size_of::<Slit>();
        let start = offset
            .checked_add((from as usize).checked_mul(self.locality_count as usize)?)?;
        let len = self.locality_count as usize;

        let ptr = unsafe { (self as *const Slit as *const u8).add(start) };

        Some(unsafe { core::slice::from_raw_parts(ptr, len) })
    }
}

/// Default distance value (same locality)
pub const DISTANCE_LOCAL: u8 = 10;

/// Default distance value (different locality)
pub const DISTANCE_REMOTE: u8 = 20;
