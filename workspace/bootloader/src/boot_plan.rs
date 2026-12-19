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

//! Pure planning of the initial direct map, before any page-table writes.
use crate::memory_map::PhysicalRange;

pub const GIB: u64 = 1 << 30;
pub const INITIAL_ALLOCATION_LIMIT: u64 = 8 * GIB;

/// First PML4 slot reserved for the HHDM.
///
/// The kernel image owns PML4[511]; the HHDM grows upward from slot 500 into
/// slots 500..=510 (11 slots, 5.5 TiB). Other kernel mappings live below
/// slot 500 (vmalloc at 384, environment at 381, framebuffer at 445), so they
/// never collide with the direct map.
pub const HHDM_PML4_START: u64 = 500;
/// Number of PML4 slots available to the HHDM before the kernel image slot.
pub const HHDM_SLOTS: u64 = 511 - HHDM_PML4_START;
/// One PML4 slot spans 512 GiB.
pub const MAX_DIRECT_MAP: u64 = HHDM_SLOTS * 512 * GIB;

#[derive(Clone, Copy, Debug)]
pub struct DirectMapPlan {
    end: u64,
    limit: u64,
}

impl DirectMapPlan {
    pub fn new(physical_limit: u64, loader_image: PhysicalRange) -> Result<Self, &'static str> {
        if physical_limit < GIB
            || !physical_limit.is_power_of_two()
            || loader_image.base == 0
            || loader_image.size == 0
        {
            return Err("invalid CPU limit or loaded EFI image");
        }
        let mut plan = Self {
            end: INITIAL_ALLOCATION_LIMIT.min(physical_limit),
            limit: MAX_DIRECT_MAP.min(physical_limit),
        };
        plan.include(loader_image)?;
        Ok(plan)
    }

    pub fn include(&mut self, range: PhysicalRange) -> Result<(), &'static str> {
        if range.size == 0 {
            return Ok(());
        }
        let end = range.end()?;
        if end > self.limit {
            return Err("required RAM or EFI image exceeds the initial HHDM window");
        }
        let rounded = end.checked_add(GIB - 1).ok_or("direct map size overflow")? & !(GIB - 1);
        self.end = self.end.max(rounded);
        Ok(())
    }

    pub fn end(self) -> u64 {
        self.end
    }

    /// Recheck the final firmware map so no newly advertised allocatable page
    /// can escape the mappings prepared before ExitBootServices.
    pub fn covers(self, range: PhysicalRange) -> bool {
        range.end().is_ok_and(|end| end <= self.end)
    }
}
