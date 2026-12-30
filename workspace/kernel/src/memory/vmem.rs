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
//! Hierarchical address-space arenas.
//!
//! An arena manages allocations inside one integer address range. It
//! supports a minimum quantum, arbitrary power-of-two alignment, an
//! alignment phase, an address window and a "no crossing" boundary. A child
//! arena can be carved out of a parent range for an isolated consumer
//! (kernel virtual memory, per-device DMA, per-silo memory...).

use alloc::{collections::BTreeMap, vec::Vec};

/// Errors returned by arena operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum VmemError {
    /// Base plus size overflows the address space.
    #[error("invalid arena range")]
    InvalidRange,
    /// Size or quantum is zero.
    #[error("size and quantum must be non-zero")]
    InvalidSize,
    /// Alignment is not a power of two.
    #[error("alignment must be a power of two")]
    InvalidAlign,
    /// The requested size is not a multiple of the quantum.
    #[error("size is not a multiple of the quantum")]
    UnalignedSize,
    /// No free range satisfies the constraints.
    #[error("out of address space")]
    Exhausted,
    /// Address was not returned by this arena.
    #[error("unknown allocation")]
    UnknownAllocation,
}

/// Single-level address arena.
#[derive(Debug, Clone)]
pub struct VmemArena {
    base: u64,
    size: u64,
    quantum: u64,
    free: BTreeMap<u64, u64>,
    allocations: BTreeMap<u64, u64>,
    in_use: u64,
}

impl VmemArena {
    /// Creates an arena covering `[base, base + size)` with `quantum`
    /// granularity.
    pub fn new(base: u64, size: u64, quantum: u64) -> Result<Self, VmemError> {
        if size == 0 || quantum == 0 {
            return Err(VmemError::InvalidSize);
        }
        if !quantum.is_power_of_two() {
            return Err(VmemError::InvalidAlign);
        }
        base.checked_add(size).ok_or(VmemError::InvalidRange)?;
        let mut free = BTreeMap::new();
        free.insert(base, size);
        Ok(Self {
            base,
            size,
            quantum,
            free,
            allocations: BTreeMap::new(),
            in_use: 0,
        })
    }

    /// First address of the arena.
    pub fn base(&self) -> u64 {
        self.base
    }

    /// Total size of the arena.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Allocation quantum.
    pub fn quantum(&self) -> u64 {
        self.quantum
    }

    /// Bytes currently allocated.
    pub fn in_use(&self) -> u64 {
        self.in_use
    }

    /// Bytes currently free.
    pub fn free_bytes(&self) -> u64 {
        self.size - self.in_use
    }

    /// Number of live allocations.
    pub fn allocation_count(&self) -> usize {
        self.allocations.len()
    }

    /// Allocates a range satisfying all constraints.
    ///
    /// `align` must be a power of two; an address satisfies alignment when
    /// `addr % align == phase % align`. `min`/`max` bound the result
    /// (`max == 0` means the end of the arena). `nocross` forbids crossing a
    /// boundary that is a multiple of `nocross` (`0` allows crossing).
    pub fn xalloc(
        &mut self,
        size: u64,
        align: u64,
        phase: u64,
        nocross: u64,
        min: u64,
        max: u64,
    ) -> Result<u64, VmemError> {
        if size == 0 {
            return Err(VmemError::InvalidSize);
        }
        let align = align.max(self.quantum);
        if !align.is_power_of_two() {
            return Err(VmemError::InvalidAlign);
        }
        if size % self.quantum != 0 {
            return Err(VmemError::UnalignedSize);
        }
        if nocross != 0 && !nocross.is_power_of_two() {
            return Err(VmemError::InvalidAlign);
        }
        let arena_end = self.base + self.size;
        let lower = min.max(self.base);
        let upper = if max == 0 {
            arena_end
        } else {
            max.min(arena_end)
        };
        if upper <= lower {
            return Err(VmemError::Exhausted);
        }

        let runs: Vec<(u64, u64)> = self
            .free
            .iter()
            .map(|(start, len)| (*start, *len))
            .collect();
        for (run_start, run_len) in runs {
            let run_end = run_start + run_len;
            let mut start = align_up(run_start.max(lower), align, phase);
            let limit = run_end.min(upper);
            loop {
                let Some(end) = start.checked_add(size) else {
                    break;
                };
                if end > limit {
                    break;
                }
                let crosses = nocross != 0 && start / nocross != (end - 1) / nocross;
                if !crosses {
                    self.take(start, size, run_start, run_len);
                    return Ok(start);
                }
                let next_boundary = (start / nocross + 1) * nocross;
                start = align_up(next_boundary, align, phase);
            }
        }
        Err(VmemError::Exhausted)
    }

    /// Allocates a range with default alignment and no extra constraints.
    pub fn alloc(&mut self, size: u64) -> Result<u64, VmemError> {
        let quantum = self.quantum;
        self.xalloc(size, quantum, 0, 0, 0, 0)
    }

    /// Releases a range previously returned by [`Self::xalloc`].
    pub fn free(&mut self, addr: u64) -> Result<(), VmemError> {
        let size = self
            .allocations
            .remove(&addr)
            .ok_or(VmemError::UnknownAllocation)?;
        self.in_use -= size;
        let mut start = addr;
        let mut len = size;
        if let Some((&prev_start, &prev_len)) = self.free.range(..addr).next_back() {
            if prev_start + prev_len == addr {
                self.free.remove(&prev_start);
                start = prev_start;
                len += prev_len;
            }
        }
        if let Some(next_len) = self.free.remove(&(addr + size)) {
            len += next_len;
        }
        self.free.insert(start, len);
        Ok(())
    }

    /// Carves a child arena from this arena's space.
    ///
    /// The child range is allocated in the parent (`in_use` increases) and
    /// becomes a new independent arena. Freeing the child memory does not
    /// release the range back to the parent.
    pub fn carve_child(&mut self, size: u64, quantum: u64) -> Result<VmemArena, VmemError> {
        let align = quantum.max(self.quantum);
        let addr = self.xalloc(size, align, 0, 0, 0, 0)?;
        match VmemArena::new(addr, size, quantum) {
            Ok(child) => Ok(child),
            Err(err) => {
                let _ = self.free(addr);
                Err(err)
            }
        }
    }

    fn take(&mut self, start: u64, size: u64, run_start: u64, run_len: u64) {
        self.free.remove(&run_start);
        let run_end = run_start + run_len;
        if start > run_start {
            self.free.insert(run_start, start - run_start);
        }
        let end = start + size;
        if end < run_end {
            self.free.insert(end, run_end - end);
        }
        self.allocations.insert(start, size);
        self.in_use += size;
    }
}

fn align_up(value: u64, align: u64, phase: u64) -> u64 {
    let mask = align - 1;
    let target = phase & mask;
    let current = value & mask;
    let delta = if current == target {
        0
    } else if current < target {
        target - current
    } else {
        align - (current - target)
    };
    value + delta
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arena() -> VmemArena {
        VmemArena::new(0x1000, 0x1000, 0x10).unwrap()
    }

    #[test]
    fn arena_construction_validates_range() {
        assert_eq!(
            VmemArena::new(0, 0, 16).unwrap_err(),
            VmemError::InvalidSize
        );
        assert_eq!(
            VmemArena::new(0, 16, 0).unwrap_err(),
            VmemError::InvalidSize
        );
        assert_eq!(
            VmemArena::new(0, 16, 12).unwrap_err(),
            VmemError::InvalidAlign
        );
        assert_eq!(
            VmemArena::new(u64::MAX, 2, 16).unwrap_err(),
            VmemError::InvalidRange
        );
        let a = arena();
        assert_eq!(a.base(), 0x1000);
        assert_eq!(a.size(), 0x1000);
        assert_eq!(a.quantum(), 0x10);
        assert_eq!(a.in_use(), 0);
        assert_eq!(a.free_bytes(), 0x1000);
        assert_eq!(a.allocation_count(), 0);
    }

    #[test]
    fn alloc_free_coalesces_and_checks_quantum() {
        let mut a = arena();
        assert_eq!(a.alloc(0).unwrap_err(), VmemError::InvalidSize);
        assert_eq!(a.alloc(0x18).unwrap_err(), VmemError::UnalignedSize);
        let p1 = a.alloc(0x10).unwrap();
        let p2 = a.alloc(0x20).unwrap();
        let p3 = a.alloc(0x10).unwrap();
        assert_eq!((p1, p2, p3), (0x1000, 0x1010, 0x1030));
        assert_eq!(a.in_use(), 0x40);
        assert_eq!(a.allocation_count(), 3);
        a.free(p2).unwrap();
        assert_eq!(a.in_use(), 0x20);
        // Freed hole is reused for the next same-size allocation.
        assert_eq!(a.alloc(0x20).unwrap(), 0x1010);
        a.free(p1).unwrap();
        a.free(p3).unwrap();
        assert_eq!(a.in_use(), 0x20);
        assert_eq!(a.free(0x1000).unwrap_err(), VmemError::UnknownAllocation);
        assert_eq!(a.free(0x9999).unwrap_err(), VmemError::UnknownAllocation);
        // Free the rest: the arena coalesces back into one run.
        a.free(0x1010).unwrap();
        assert_eq!(a.in_use(), 0);
        let big = a.alloc(0xFE0).unwrap();
        assert_eq!(big, 0x1000);
        assert_eq!(a.alloc(0x20).unwrap(), 0x1FE0);
        assert_eq!(a.alloc(0x10), Err(VmemError::Exhausted));
        a.free(big).unwrap();
        a.free(0x1FE0).unwrap();
        assert_eq!(a.alloc(0x1000).unwrap(), 0x1000);
    }

    #[test]
    fn alignment_phase_and_address_window() {
        let mut a = arena();
        let aligned = a.xalloc(0x20, 0x100, 0, 0, 0, 0).unwrap();
        assert_eq!(aligned, 0x1000);
        let phased = a.xalloc(0x10, 0x100, 0x40, 0, 0, 0).unwrap();
        assert_eq!(phased, 0x1040);
        let in_window = a.xalloc(0x10, 0x10, 0, 0, 0x1A00, 0x1A80).unwrap();
        assert_eq!(in_window, 0x1A00);
        assert_eq!(
            a.xalloc(0x100, 0x10, 0, 0, 0x1A00, 0x1A80),
            Err(VmemError::Exhausted)
        );
        assert_eq!(
            a.xalloc(0x10, 0x30, 0, 0, 0, 0).unwrap_err(),
            VmemError::InvalidAlign
        );
        let mut full = arena();
        assert_eq!(full.alloc(0x1000).unwrap(), 0x1000);
        assert_eq!(full.alloc(0x10), Err(VmemError::Exhausted));
    }

    #[test]
    fn nocross_keeps_allocation_inside_a_boundary() {
        let mut a = VmemArena::new(0, 0x400, 0x10).unwrap();
        let p1 = a.xalloc(0x30, 0x10, 0, 0x100, 0, 0).unwrap();
        let p2 = a.xalloc(0x30, 0x10, 0, 0x100, 0, 0).unwrap();
        let p3 = a.xalloc(0x90, 0x10, 0, 0x100, 0, 0).unwrap();
        let p4 = a.xalloc(0x20, 0x10, 0, 0x100, 0, 0).unwrap();
        assert_eq!((p1, p2, p3, p4), (0x00, 0x30, 0x60, 0x100));
        assert_eq!(
            a.xalloc(0x10, 0x10, 0, 0x30, 0, 0).unwrap_err(),
            VmemError::InvalidAlign
        );
    }

    #[test]
    fn child_arena_is_isolated_from_parent() {
        let mut parent = VmemArena::new(0x2000, 0x1000, 0x10).unwrap();
        let mut child = parent.carve_child(0x400, 0x10).unwrap();
        assert_eq!(child.base(), 0x2000);
        assert_eq!(child.size(), 0x400);
        assert_eq!(parent.in_use(), 0x400);
        let c1 = child.alloc(0x20).unwrap();
        let c2 = child.alloc(0x20).unwrap();
        assert_eq!(c2, c1 + 0x20);
        assert_eq!(parent.alloc(0x100).unwrap(), 0x2400);
        child.free(c1).unwrap();
        assert_eq!(child.in_use(), 0x20);
        assert_eq!(parent.in_use(), 0x500);
        // A child quantum smaller than the parent's still works inside the
        // carved range.
        let mut tiny = parent.carve_child(0x40, 0x10).unwrap();
        assert_eq!(tiny.base(), 0x2500);
        assert!(tiny.alloc(0x10).is_ok());
        assert_eq!(
            parent.carve_child(0x1000, 0x10).unwrap_err(),
            VmemError::Exhausted
        );
        // A non power-of-two child quantum is rejected before carving.
        assert_eq!(
            parent.carve_child(0x10, 0x30).unwrap_err(),
            VmemError::InvalidAlign
        );
        assert_eq!(parent.free_bytes() + parent.in_use(), 0x1000);
    }
}
