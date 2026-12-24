//! Host mirror of the bootloader's pure planning modules.
//!
//! Production files are compiled verbatim through `#[path]`. Host-only shims
//! expose the production test-only page cursor and the private cache decision to
//! integration tests; no UEFI types or runtime services are linked.
#![no_std]

#[path = "../../bootloader/src/memory_map.rs"]
pub mod memory_map;

#[path = "../../bootloader/src/boot_plan.rs"]
pub mod boot_plan;

#[path = "../../bootloader/src/module_name.rs"]
pub mod module_name;

#[path = "../../bootloader/src/env.rs"]
pub mod env;

#[path = "../../bootloader/src/elf.rs"]
pub mod elf;

#[path = "../../bootloader/src/page_tables.rs"]
pub mod page_tables;

#[path = "../../bootloader/src/graphics.rs"]
pub mod graphics;

#[path = "../../bootloader/src/cpu.rs"]
pub mod cpu;

mod host_page_frame_cursor {
    use super::memory_map::{PhysicalRange, PAGE_SIZE};

    /// Integration tests compile the library without `cfg(test)`, while this
    /// cursor is deliberately test-only in the production module.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct PageFrameCursor {
        next: u64,
        end: u64,
    }

    impl PageFrameCursor {
        pub fn new(range: PhysicalRange) -> Result<Self, &'static str> {
            if range.base == 0
                || range.base % PAGE_SIZE != 0
                || range.size == 0
                || range.size % PAGE_SIZE != 0
            {
                return Err("invalid page-table arena");
            }
            Ok(Self {
                next: range.base,
                end: range.end()?,
            })
        }

        pub fn next_frame(&mut self) -> Result<u64, &'static str> {
            let next = self
                .next
                .checked_add(PAGE_SIZE)
                .ok_or("page-table cursor overflow")?;
            if next > self.end {
                return Err("page-table arena exhausted");
            }
            let frame = self.next;
            self.next = next;
            Ok(frame)
        }
    }
}

pub use host_page_frame_cursor::PageFrameCursor;

fn host_contains(outer: memory_map::PhysicalRange, inner: memory_map::PhysicalRange) -> bool {
    inner.base >= outer.base
        && inner
            .end()
            .ok()
            .zip(outer.end().ok())
            .is_some_and(|(i, o)| i <= o)
}

/// Host-only mirror of `MappingPlan::cache_flags`, kept beside the production
/// validation/agreement tests so the private policy can be asserted directly.
#[doc(hidden)]
pub fn host_cache_flags(
    plan: &page_tables::MappingPlan<'_>,
    range: memory_map::PhysicalRange,
) -> Option<u64> {
    let framebuffer = page_tables::page_range(plan.framebuffer).ok()?;
    if page_tables::overlaps(framebuffer, range) {
        return host_contains(framebuffer, range).then_some((1 << 3) | (1 << 4));
    }
    let index = plan
        .write_back
        .partition_point(|wb| wb.base.saturating_add(wb.size) <= range.base);
    match plan.write_back.get(index).copied() {
        Some(wb) if host_contains(wb, range) => Some(0),
        Some(wb) if page_tables::overlaps(wb, range) => None,
        _ => Some((1 << 3) | (1 << 4)),
    }
}
