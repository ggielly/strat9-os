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

pub use strat9_abi::boot::{KernelArgs, MemoryKind, MemoryRegion};

#[cfg(target_arch = "riscv64")]
pub use crate::arch::riscv64::boot::{
    DtbError, RiscvBootInfo, RiscvMemoryRegion, RiscvMemoryRegionKind, MAX_DTB_MEMORY_REGIONS,
};

/// Validate the bootloader-supplied kernel ELF physical window and return its
/// canonical HHDM virtual start and length.
pub fn kernel_elf_window(base: u64, size: u64, hhdm: u64) -> Option<(u64, usize)> {
    if base == 0 || size == 0 || size > isize::MAX as u64 {
        return None;
    }
    let size = usize::try_from(size).ok()?;
    let virt_base = base.checked_add(hhdm)?;
    let virt_last = virt_base.checked_add(size as u64 - 1)?;
    if !canonical_virtual(virt_base)
        || !canonical_virtual(virt_last)
        || (virt_base >> 47) != (virt_last >> 47)
    {
        return None;
    }
    Some((virt_base, size))
}

/// Check the handoff layout version before interpreting pointer fields.
pub fn validate_abi_version(version: u32) -> Result<(), &'static str> {
    if version == strat9_abi::boot::STRAT9_BOOT_ABI_VERSION {
        Ok(())
    } else {
        Err("unsupported boot ABI version")
    }
}

fn canonical_virtual(address: u64) -> bool {
    address < (1 << 47) || address >= 0xFFFF_8000_0000_0000
}
