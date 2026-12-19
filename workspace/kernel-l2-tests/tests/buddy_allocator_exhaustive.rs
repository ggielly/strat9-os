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

//! Exhaustive host suite for the real buddy allocator.
//!
//! Each test boots the real metadata, zone and buddy modules over a real host
//! arena. The process-wide allocator is serialized by `SEQ`; tests that inspect
//! exact free-list topology use `BuddyAllocator` directly to avoid order-0 cache
//! timing, while the public cached entry points are exercised separately.

use std::{
    alloc::{alloc_zeroed, dealloc, Layout},
    collections::BTreeSet,
    panic::{catch_unwind, AssertUnwindSafe},
    sync::{Mutex, MutexGuard},
};

use kernel_l2_tests::{
    arch::xshim::PhysAddr,
    memory::{
        boot_alloc, buddy, frame, phys_to_virt, set_hhdm_offset,
        zone::{Migratetype, ZoneType, MAX_ORDER},
        AllocError, PhysFrame,
    },
    sync::IrqDisabledToken,
};
use strat9_abi::boot::{MemoryKind, MemoryRegion};

use frame::{
    frame_flags, meta_guard, FrameAllocator, FramePurpose, MetaSlot, FRAME_META_LINK_NONE,
    REFCOUNT_UNUSED,
};

static SEQ: Mutex<()> = Mutex::new(());

const PAGE_SIZE: u64 = 4096;
const PHYS_BASE: u64 = 0x1000_0000;
const LOW_BASE: u64 = 1 << 20;
const DEFAULT_BYTES: u64 = 16 << 20;
const DMA_END: u64 = 16 << 20;
const NORMAL_END: u64 = 896 << 20;
const MULTI_ZONE_END: u64 = 1 << 30;

fn align_up(value: u64, align: u64) -> u64 {
    value.wrapping_add(align - 1) & !(align - 1)
}

fn align_down(value: u64, align: u64) -> u64 {
    value & !(align - 1)
}

fn free_region(base: u64, size: u64) -> MemoryRegion {
    MemoryRegion {
        base,
        size,
        kind: MemoryKind::Free,
    }
}

struct BuddyEnv {
    token: IrqDisabledToken,
    arena_ptr: *mut u8,
    arena_size: usize,
    capacity: usize,
}

impl BuddyEnv {
    fn new(span: u64) -> Self {
        let regions = [MemoryRegion {
            base: PHYS_BASE,
            size: span,
            kind: MemoryKind::Free,
        }];
        Self::with_regions(PHYS_BASE, PHYS_BASE + span, &regions, 0)
    }

    fn with_regions(
        physical_base: u64,
        physical_end: u64,
        regions: &[MemoryRegion],
        head_reservation: usize,
    ) -> Self {
        assert!(physical_base < physical_end);
        assert!(regions.iter().all(|region| {
            region.base >= physical_base && region.base.saturating_add(region.size) <= physical_end
        }));
        let total_ram = physical_end;
        let arena_size = (physical_end - physical_base) as usize;
        let layout = Layout::from_size_align(arena_size, 2 << 20).unwrap();
        // SAFETY: `layout` has non-zero size and the returned allocation is
        // deallocated with the same layout in `Drop`.
        let arena_ptr = unsafe { alloc_zeroed(layout) };
        assert!(!arena_ptr.is_null(), "host arena allocation failed");
        set_hhdm_offset((arena_ptr as u64).wrapping_sub(physical_base));

        {
            let mut boot = boot_alloc::get_boot_allocator().lock();
            boot.init(regions);
            // Model a caller that reserves metadata at a region's head through
            // the real boot allocator. The frame metadata array itself uses the
            // top-down API, so its placement is tested separately below.
            if head_reservation != 0 {
                let reserved =
                    boot_alloc::alloc_bytes_accessible(head_reservation, PAGE_SIZE as usize)
                        .expect("head metadata reservation");
                let expected = align_up(regions[0].base, PAGE_SIZE);
                assert_eq!(reserved.as_u64(), expected);
                let bytes = align_up(head_reservation as u64, PAGE_SIZE) as usize;
                // SAFETY: this prefix was just reserved by the boot allocator,
                // is HHDM-mapped, and is not handed to the buddy allocator.
                unsafe {
                    core::ptr::write_bytes(phys_to_virt(expected) as *mut u8, 0xA5, bytes);
                }
            }
            frame::init_metadata_array(total_ram, &mut boot);
            assert_ne!(
                frame::metadata_snapshot().0,
                0,
                "test regions cannot back the frame metadata array"
            );
        }
        buddy::init_buddy_allocator(regions);

        let capacity = (buddy::meminfo_bytes().0 / PAGE_SIZE) as usize;
        assert!(capacity > 0, "buddy manages no pages");
        Self {
            token: IrqDisabledToken::for_test(),
            arena_ptr,
            arena_size,
            capacity,
        }
    }

    fn alloc(&self, order: u8) -> Result<PhysFrame, AllocError> {
        buddy::alloc(&self.token, order)
    }

    fn alloc_global(&self, order: u8) -> Result<PhysFrame, AllocError> {
        let mut guard = buddy::get_allocator().lock();
        guard
            .as_mut()
            .expect("buddy initialized")
            .alloc(order, &self.token)
    }

    fn alloc_zone(
        &self,
        order: u8,
        zone: ZoneType,
        migratetype: Migratetype,
    ) -> Result<PhysFrame, AllocError> {
        let mut guard = buddy::get_allocator().lock();
        guard
            .as_mut()
            .expect("buddy initialized")
            .alloc_zone_migratetype(order, zone, migratetype, &self.token)
    }

    fn free(&self, frame: PhysFrame, order: u8) {
        buddy::free(&self.token, frame, order);
    }

    fn free_global(&self, frame: PhysFrame, order: u8) {
        let mut guard = buddy::get_allocator().lock();
        FrameAllocator::free(
            guard.as_mut().expect("buddy initialized"),
            frame,
            order,
            &self.token,
        );
    }

    fn totals(&self) -> (usize, usize) {
        buddy::get_allocator()
            .lock()
            .as_ref()
            .expect("buddy initialized")
            .page_totals()
    }

    fn free_counts(&self) -> [usize; MAX_ORDER + 1] {
        let guard = buddy::get_allocator().lock();
        let allocator = guard.as_ref().expect("buddy initialized");
        let mut counts = [0; MAX_ORDER + 1];
        for zone_idx in 0..ZoneType::COUNT {
            for order in 0..=MAX_ORDER {
                counts[order] += allocator.get_zone(zone_idx).free_list_count(order as u8);
            }
        }
        counts
    }

    fn free_pages(&self) -> usize {
        self.free_counts()
            .iter()
            .enumerate()
            .map(|(order, count)| count << order)
            .sum()
    }

    fn assert_block(&self, frame: PhysFrame, order: u8) {
        let start = frame.start_address.as_u64();
        let bytes = PAGE_SIZE << order;
        assert_eq!(start % bytes, 0, "order-{order} block is misaligned");
        let guard = buddy::get_allocator().lock();
        let allocator = guard.as_ref().expect("buddy initialized");
        assert!(
            (0..ZoneType::COUNT).any(|zone_idx| {
                allocator.get_zone(zone_idx).segments()
                    [..allocator.get_zone(zone_idx).segment_count]
                    .iter()
                    .any(|segment| {
                        start >= segment.base.as_u64() && start + bytes <= segment.end_address()
                    })
            }),
            "block {start:#x} order {order} crosses every managed segment"
        );
    }

    fn assert_fresh(&self) {
        assert_eq!(self.totals(), (self.capacity, 0));
        assert_eq!(self.free_pages(), self.capacity);
        let (total, free) = buddy::meminfo_bytes();
        assert_eq!(total, self.capacity as u64 * PAGE_SIZE);
        assert_eq!(free, total);
        validate_free_lists();
    }
}

impl Drop for BuddyEnv {
    fn drop(&mut self) {
        // SAFETY: the pointer and layout are those returned by `alloc_zeroed`.
        unsafe {
            dealloc(
                self.arena_ptr,
                Layout::from_size_align(self.arena_size, 2 << 20).unwrap(),
            );
        }
    }
}

fn seq() -> MutexGuard<'static, ()> {
    SEQ.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn env() -> BuddyEnv {
    BuddyEnv::new(DEFAULT_BYTES)
}

fn multi_zone_regions() -> [MemoryRegion; 4] {
    [
        free_region(1 << 20, 2 << 20),
        free_region(17 << 20, 8 << 20),
        free_region(33 << 20, 16 << 20),
        free_region(NORMAL_END, 64 << 20),
    ]
}

fn multi_zone_env() -> BuddyEnv {
    BuddyEnv::with_regions(0, MULTI_ZONE_END, &multi_zone_regions(), 0)
}

fn zone_bounds(zone: ZoneType) -> (u64, u64) {
    match zone {
        ZoneType::DMA => (0, DMA_END),
        ZoneType::Normal => (DMA_END, NORMAL_END),
        ZoneType::HighMem => (NORMAL_END, u64::MAX),
    }
}

fn managed_segments(zone: ZoneType) -> Vec<(u64, u64)> {
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().expect("buddy initialized");
    let zone = allocator.get_zone(zone as usize);
    zone.segments()[..zone.segment_count]
        .iter()
        .map(|segment| (segment.base.as_u64(), segment.end_address()))
        .collect()
}

fn zone_page_counts(zone: ZoneType) -> (usize, usize, usize, usize) {
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().expect("buddy initialized");
    let zone = allocator.get_zone(zone as usize);
    (
        zone.page_count,
        zone.present_pages,
        zone.reserved_pages,
        zone.allocated,
    )
}

fn meta_at(phys: u64) -> &'static MetaSlot {
    frame::get_meta(PhysAddr::new(phys))
}

fn page_ptr(phys: u64) -> *mut u64 {
    phys_to_virt(phys) as *mut u64
}

fn write_page(phys: u64, value: u64) {
    // SAFETY: callers only pass the first page of an exclusively owned,
    // buddy-managed block mapped through the test HHDM.
    unsafe { page_ptr(phys).write_volatile(value) };
}

fn read_page(phys: u64) -> u64 {
    // SAFETY: as in `write_page`.
    unsafe { page_ptr(phys).read_volatile() }
}

fn dirty_page(frame: PhysFrame) {
    for index in 0..512 {
        // SAFETY: the whole 4 KiB frame is exclusively owned and HHDM-mapped.
        unsafe {
            page_ptr(frame.start_address.as_u64())
                .add(index)
                .write_volatile(0xDEAD_BEEF_0000_0000 | index as u64)
        };
    }
}

fn assert_zero_page(frame: PhysFrame) {
    for index in 0..512 {
        // SAFETY: the whole 4 KiB frame is live and HHDM-mapped.
        let value = unsafe {
            page_ptr(frame.start_address.as_u64())
                .add(index)
                .read_volatile()
        };
        assert_eq!(value, 0, "word {index} was not zeroed");
    }
}

fn assert_stale_page(frame: PhysFrame) {
    for index in 0..512 {
        // SAFETY: the whole 4 KiB frame is live and HHDM-mapped.
        let value = unsafe {
            page_ptr(frame.start_address.as_u64())
                .add(index)
                .read_volatile()
        };
        assert_eq!(
            value,
            0xDEAD_BEEF_0000_0000 | index as u64,
            "word {index} changed despite zeroed(false)"
        );
    }
}

fn block_range(frame: PhysFrame, order: u8) -> (u64, u64) {
    let start = frame.start_address.as_u64();
    (start, start + (PAGE_SIZE << order))
}

fn overlaps_live(live: &BTreeSet<(u64, u64)>, frame: PhysFrame, order: u8) -> bool {
    let (start, end) = block_range(frame, order);
    live.range(..(end, 0))
        .next_back()
        .is_some_and(|&(_, previous_end)| previous_end > start)
        || live
            .range((start, 0)..)
            .next()
            .is_some_and(|&(next_start, _)| next_start < end)
}

fn normalized_link(link: u64) -> u64 {
    if link == FRAME_META_LINK_NONE {
        0
    } else {
        link
    }
}

fn validate_free_lists() {
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().expect("buddy initialized");
    for zone_idx in 0..ZoneType::COUNT {
        let zone = allocator.get_zone(zone_idx);
        for segment in zone.segments().iter().take(zone.segment_count) {
            let mut seen = BTreeSet::new();
            for migratetype in Migratetype::ALL {
                for order in 0..=MAX_ORDER {
                    let mut phys = segment.free_lists[migratetype.index()][order];
                    let mut previous = 0;
                    let mut steps = 0;
                    while phys != 0 {
                        steps += 1;
                        assert!(steps <= segment.page_count, "free-list cycle");
                        assert!(
                            seen.insert(phys),
                            "frame {phys:#x} appears in two free lists"
                        );
                        assert!(segment.contains_address(PhysAddr::new(phys)));
                        assert_eq!(phys % (PAGE_SIZE << order), 0);
                        let meta = meta_at(phys);
                        assert_ne!(meta.get_flags() & frame_flags::FREE, 0);
                        assert_eq!(meta.get_order(), order as u8);
                        assert_eq!(meta.get_refcount(), REFCOUNT_UNUSED);
                        assert_eq!(
                            meta.get_flags() & frame_flags::MOVABLE != 0,
                            migratetype == Migratetype::Movable
                        );
                        assert_eq!(normalized_link(meta.prev()), previous);
                        let next = normalized_link(meta.next());
                        if next != 0 {
                            assert_eq!(normalized_link(meta_at(next).prev()), phys);
                        }
                        previous = phys;
                        phys = next;
                    }
                }
            }
        }
    }
}

fn allocate_all_global(env: &BuddyEnv, order: u8) -> Vec<PhysFrame> {
    let mut live = Vec::new();
    let mut ranges = BTreeSet::new();
    while let Ok(frame) = env.alloc_global(order) {
        env.assert_block(frame, order);
        assert!(!overlaps_live(&ranges, frame, order), "live blocks overlap");
        ranges.insert(block_range(frame, order));
        live.push(frame);
    }
    live
}

fn allocate_all_zone(
    env: &BuddyEnv,
    order: u8,
    zone: ZoneType,
    migratetype: Migratetype,
) -> Vec<PhysFrame> {
    let mut live = Vec::new();
    let mut ranges = BTreeSet::new();
    while let Ok(frame) = env.alloc_zone(order, zone, migratetype) {
        env.assert_block(frame, order);
        let (zone_start, zone_end) = zone_bounds(zone);
        assert!(frame.start_address.as_u64() >= zone_start);
        assert!(frame.start_address.as_u64() < zone_end);
        assert!(!overlaps_live(&ranges, frame, order), "live blocks overlap");
        ranges.insert(block_range(frame, order));
        live.push(frame);
    }
    live
}

fn free_all_global(env: &BuddyEnv, live: Vec<(PhysFrame, u8)>) {
    for (frame, order) in live {
        env.free_global(frame, order);
    }
}

fn seeded_stress(seed: u64, rounds: usize, max_order: u8) {
    let _serial = seq();
    let env = env();
    let mut state = seed;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut live: Vec<(PhysFrame, u8, u64, u64)> = Vec::new();
    let mut live_ranges = BTreeSet::new();
    let mut allocations = 0;
    let mut frees = 0;

    for round in 0..rounds {
        if next() % 3 != 0 || live.is_empty() {
            let order = (next() % (max_order as u64 + 1)) as u8;
            if let Ok(frame) = env.alloc(order) {
                env.assert_block(frame, order);
                assert!(
                    !overlaps_live(&live_ranges, frame, order),
                    "live blocks overlap at round {round}"
                );
                live_ranges.insert(block_range(frame, order));
                let start = frame.start_address.as_u64();
                let last = start + ((1u64 << order) - 1) * PAGE_SIZE;
                let first_tag = start ^ (round as u64).rotate_left(17);
                let last_tag = if order == 0 {
                    first_tag
                } else {
                    last ^ (round as u64).rotate_left(31)
                };
                write_page(start, first_tag);
                write_page(last, last_tag);
                live.push((frame, order, first_tag, last_tag));
                allocations += 1;
            }
        } else {
            let index = next() as usize % live.len();
            let (frame, order, first_tag, last_tag) = live.swap_remove(index);
            assert!(live_ranges.remove(&block_range(frame, order)));
            let start = frame.start_address.as_u64();
            let last = start + ((1u64 << order) - 1) * PAGE_SIZE;
            assert_eq!(read_page(start), first_tag, "first payload changed");
            assert_eq!(read_page(last), last_tag, "last payload changed");
            env.free(frame, order);
            frees += 1;
        }

        if round % 64 == 0 {
            let live_pages: usize = live.iter().map(|(_, order, _, _)| 1usize << order).sum();
            assert_eq!(env.totals(), (env.capacity, live_pages));
        }
    }

    for (frame, order, first_tag, last_tag) in live {
        assert!(live_ranges.remove(&block_range(frame, order)));
        let start = frame.start_address.as_u64();
        let last = start + ((1u64 << order) - 1) * PAGE_SIZE;
        assert_eq!(read_page(start), first_tag);
        assert_eq!(read_page(last), last_tag);
        env.free(frame, order);
    }
    assert!(allocations > 0 && frees > 0);
    assert_eq!(env.totals(), (env.capacity, 0));
    assert_eq!(
        buddy::meminfo_bytes(),
        (
            env.capacity as u64 * PAGE_SIZE,
            env.capacity as u64 * PAGE_SIZE
        )
    );
    assert!(
        env.alloc(max_order).is_ok(),
        "allocator did not recover after stress"
    );
}

macro_rules! alignment_test {
    ($name:ident, $order:expr) => {
        #[test]
        fn $name() {
            let _serial = seq();
            let env = env();
            let frame = env.alloc_global($order).expect("valid order allocation");
            env.assert_block(frame, $order);
            let meta = meta_at(frame.start_address.as_u64());
            assert_eq!(meta.get_order(), $order);
            assert_ne!(meta.get_flags() & frame_flags::ALLOCATED, 0);
            assert_eq!(meta.get_flags() & frame_flags::FREE, 0);
            env.free_global(frame, $order);
            assert_eq!(env.totals(), (env.capacity, 0));
        }
    };
}

alignment_test!(order_00_alignment_and_metadata, 0);
alignment_test!(order_01_alignment_and_metadata, 1);
alignment_test!(order_02_alignment_and_metadata, 2);
alignment_test!(order_03_alignment_and_metadata, 3);
alignment_test!(order_04_alignment_and_metadata, 4);
alignment_test!(order_05_alignment_and_metadata, 5);
alignment_test!(order_06_alignment_and_metadata, 6);
alignment_test!(order_07_alignment_and_metadata, 7);
alignment_test!(order_08_alignment_and_metadata, 8);
alignment_test!(order_09_alignment_and_metadata, 9);
alignment_test!(order_10_alignment_and_metadata, 10);
alignment_test!(order_11_alignment_and_metadata, 11);

macro_rules! capacity_test {
    ($name:ident, $order:expr) => {
        #[test]
        fn $name() {
            let _serial = seq();
            let env = env();
            let initial = env.free_counts();
            let expected_blocks: usize = ($order..=MAX_ORDER as u8)
                .map(|source_order| {
                    initial[source_order as usize] << (source_order as usize - $order as usize)
                })
                .sum();
            assert!(expected_blocks > 0, "no block can satisfy order {}", $order);

            let live = allocate_all_global(&env, $order);
            assert_eq!(
                live.len(),
                expected_blocks,
                "wrong order-{} capacity",
                $order
            );
            let allocated_pages = expected_blocks << $order;
            assert_eq!(env.totals(), (env.capacity, allocated_pages));
            assert_eq!(env.free_pages(), env.capacity - allocated_pages);
            assert_eq!(env.alloc_global($order), Err(AllocError::OutOfMemory));

            free_all_global(
                &env,
                live.into_iter().map(|frame| (frame, $order)).collect(),
            );
            assert_eq!(env.totals(), (env.capacity, 0));
            assert_eq!(env.free_pages(), env.capacity);
            assert_eq!(env.free_counts(), initial, "free topology was not restored");
        }
    };
}

capacity_test!(order_00_exact_capacity, 0);
capacity_test!(order_01_exact_capacity, 1);
capacity_test!(order_02_exact_capacity, 2);
capacity_test!(order_03_exact_capacity, 3);
capacity_test!(order_04_exact_capacity, 4);
capacity_test!(order_05_exact_capacity, 5);
capacity_test!(order_06_exact_capacity, 6);
capacity_test!(order_07_exact_capacity, 7);
capacity_test!(order_08_exact_capacity, 8);
capacity_test!(order_09_exact_capacity, 9);
capacity_test!(order_10_exact_capacity, 10);
capacity_test!(order_11_exact_capacity, 11);

macro_rules! split_coalesce_test {
    ($name:ident, $order:expr) => {
        #[test]
        fn $name() {
            let _serial = seq();
            let env = env();
            let parent = env.alloc_global($order + 1).expect("parent block");
            let parent_start = parent.start_address.as_u64();
            let parent_end = parent_start + (PAGE_SIZE << ($order + 1));
            env.free_global(parent, $order + 1);
            let mut outside = Vec::new();
            let child_bytes = PAGE_SIZE << $order;
            let mut child_in_parent = || loop {
                let frame = env.alloc_global($order).expect("parent has two children");
                let start = frame.start_address.as_u64();
                if start >= parent_start && start + child_bytes <= parent_end {
                    return frame;
                }
                outside.push(frame);
            };
            let first = child_in_parent();
            let second = child_in_parent();
            assert_eq!(
                first.start_address.as_u64() ^ second.start_address.as_u64(),
                child_bytes,
                "children are not buddies"
            );

            let baseline = env.free_counts()[$order as usize];
            env.free_global(first, $order);
            assert_eq!(env.free_counts()[$order as usize], baseline + 1);
            env.free_global(second, $order);
            assert_eq!(
                env.free_counts()[$order as usize],
                baseline,
                "buddy free did not coalesce"
            );

            for frame in outside {
                env.free_global(frame, $order);
            }
            assert_eq!(env.free_pages(), env.capacity);
            assert_eq!(env.totals(), (env.capacity, 0));
            validate_free_lists();
        }
    };
}

split_coalesce_test!(order_00_split_and_coalesce, 0);
split_coalesce_test!(order_01_split_and_coalesce, 1);
split_coalesce_test!(order_02_split_and_coalesce, 2);
split_coalesce_test!(order_03_split_and_coalesce, 3);
split_coalesce_test!(order_04_split_and_coalesce, 4);
split_coalesce_test!(order_05_split_and_coalesce, 5);
split_coalesce_test!(order_06_split_and_coalesce, 6);
split_coalesce_test!(order_07_split_and_coalesce, 7);
split_coalesce_test!(order_08_split_and_coalesce, 8);
split_coalesce_test!(order_09_split_and_coalesce, 9);
split_coalesce_test!(order_10_split_and_coalesce, 10);

macro_rules! payload_metadata_test {
    ($name:ident, $order:expr) => {
        #[test]
        fn $name() {
            let _serial = seq();
            let env = env();
            let frame = env.alloc_global($order).expect("block allocation");
            env.assert_block(frame, $order);
            let start = frame.start_address.as_u64();
            for page in 0..(1usize << $order) {
                let phys = start + page as u64 * PAGE_SIZE;
                let meta = meta_at(phys);
                assert_eq!(meta.get_order(), $order);
                assert_ne!(meta.get_flags() & frame_flags::ALLOCATED, 0);
                assert_eq!(meta.get_flags() & frame_flags::FREE, 0);
                assert_eq!(meta.get_refcount(), REFCOUNT_UNUSED);
                assert_eq!(meta.next(), FRAME_META_LINK_NONE);
                assert_eq!(meta.prev(), FRAME_META_LINK_NONE);
                write_page(phys, 0x5A17_0000_0000_0000 | page as u64);
            }
            for page in 0..(1usize << $order) {
                let phys = start + page as u64 * PAGE_SIZE;
                assert_eq!(read_page(phys), 0x5A17_0000_0000_0000 | page as u64);
            }

            env.free_global(frame, $order);
            for page in 0..(1usize << $order) {
                let phys = start + page as u64 * PAGE_SIZE;
                assert_eq!(
                    read_page(phys),
                    0x5A17_0000_0000_0000 | page as u64,
                    "buddy links leaked into payload page {page}"
                );
            }
            assert_eq!(env.totals(), (env.capacity, 0));
        }
    };
}

payload_metadata_test!(order_00_payload_and_metadata, 0);
payload_metadata_test!(order_01_payload_and_metadata, 1);
payload_metadata_test!(order_02_payload_and_metadata, 2);
payload_metadata_test!(order_03_payload_and_metadata, 3);
payload_metadata_test!(order_04_payload_and_metadata, 4);
payload_metadata_test!(order_05_payload_and_metadata, 5);
payload_metadata_test!(order_06_payload_and_metadata, 6);
payload_metadata_test!(order_07_payload_and_metadata, 7);
payload_metadata_test!(order_08_payload_and_metadata, 8);
payload_metadata_test!(order_09_payload_and_metadata, 9);
payload_metadata_test!(order_10_payload_and_metadata, 10);
payload_metadata_test!(order_11_payload_and_metadata, 11);

macro_rules! invalid_order_test {
    ($name:ident, $order:expr) => {
        #[test]
        fn $name() {
            let _serial = seq();
            let env = env();
            assert_eq!(env.alloc($order), Err(AllocError::InvalidOrder));
            assert_eq!(env.alloc_global($order), Err(AllocError::InvalidOrder));
            assert_eq!(
                env.alloc_zone($order, ZoneType::Normal, Migratetype::Unmovable),
                Err(AllocError::InvalidOrder)
            );
            env.assert_fresh();
        }
    };
}

invalid_order_test!(order_12_is_rejected_without_consuming_memory, 12);
invalid_order_test!(order_13_is_rejected_without_consuming_memory, 13);
invalid_order_test!(order_255_is_rejected_without_consuming_memory, 255);

#[test]
fn default_purpose_zeroes_reused_frame() {
    let _serial = seq();
    let env = env();
    let allocate = || frame::FrameAllocOptions::new().allocate(&env.token);
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first, "order-0 cache did not reuse the freed frame");
    assert_zero_page(second);
    let meta = meta_at(second.start_address.as_u64());
    assert_eq!(meta.get_refcount(), 1);
    assert_eq!(
        meta.get_flags(),
        frame_flags::KERNEL | frame_flags::ALLOCATED
    );
    env.free(second, 0);
}

#[test]
fn page_table_purpose_forces_zeroing() {
    let _serial = seq();
    let env = env();
    let allocate = || {
        frame::FrameAllocOptions::new()
            .zeroed(false)
            .purpose(FramePurpose::PageTable)
            .allocate(&env.token)
    };
    assert!(FramePurpose::PageTable.requires_zero());
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_zero_page(second);
    assert_eq!(
        meta_at(second.start_address.as_u64()).get_flags(),
        frame_flags::KERNEL | frame_flags::ALLOCATED
    );
    env.free(second, 0);
}

#[test]
fn kernel_data_nonzero_option_preserves_payload() {
    let _serial = seq();
    let env = env();
    let allocate = || {
        frame::FrameAllocOptions::new()
            .zeroed(false)
            .purpose(FramePurpose::KernelData)
            .allocate(&env.token)
    };
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_stale_page(second);
    env.free(second, 0);
}

#[test]
fn user_data_default_zeroes_and_marks_movable() {
    let _serial = seq();
    let env = env();
    let allocate = || {
        frame::FrameAllocOptions::new()
            .purpose(FramePurpose::UserData)
            .allocate(&env.token)
    };
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_zero_page(second);
    assert_eq!(
        meta_at(second.start_address.as_u64()).get_flags(),
        frame_flags::USER | frame_flags::ALLOCATED | frame_flags::MOVABLE
    );
    env.free(second, 0);
}

#[test]
fn user_data_nonzero_option_preserves_payload() {
    let _serial = seq();
    let env = env();
    let allocate = || {
        frame::FrameAllocOptions::new()
            .zeroed(false)
            .purpose(FramePurpose::UserData)
            .allocate(&env.token)
    };
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_stale_page(second);
    assert_ne!(
        meta_at(second.start_address.as_u64()).get_flags() & frame_flags::MOVABLE,
        0
    );
    env.free(second, 0);
}

#[test]
fn custom_purpose_zeroes_and_preserves_raw_flags() {
    let _serial = seq();
    let env = env();
    let raw = frame_flags::COW | frame_flags::ANONYMOUS | 0x40;
    let allocate = || {
        frame::FrameAllocOptions::new()
            .purpose(FramePurpose::Custom(raw))
            .allocate(&env.token)
    };
    let first = allocate().unwrap();
    dirty_page(first);
    env.free(first, 0);
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_zero_page(second);
    assert_eq!(
        meta_at(second.start_address.as_u64()).get_flags(),
        raw | frame_flags::ALLOCATED
    );
    env.free(second, 0);
}

#[test]
fn purpose_claim_sets_refcount_and_bumps_generation() {
    let _serial = seq();
    let env = env();
    let allocate = || frame::FrameAllocOptions::new().allocate(&env.token);
    let first = allocate().unwrap();
    let first_generation = meta_at(first.start_address.as_u64()).generation();
    assert_eq!(meta_at(first.start_address.as_u64()).get_refcount(), 1);
    env.free(first, 0);
    assert_eq!(
        meta_at(first.start_address.as_u64()).get_refcount(),
        REFCOUNT_UNUSED
    );
    let second = allocate().unwrap();
    assert_eq!(second, first);
    assert_eq!(
        meta_at(second.start_address.as_u64()).generation(),
        first_generation + 1
    );
    assert_eq!(meta_at(second.start_address.as_u64()).get_refcount(), 1);
    env.free(second, 0);
}

#[test]
fn raw_buddy_allocation_does_not_zero_payload() {
    let _serial = seq();
    let env = env();
    let first = env.alloc(0).unwrap();
    write_page(first.start_address.as_u64(), 0xC0FFEE_1234_5678);
    env.free(first, 0);
    let second = env.alloc(0).unwrap();
    assert_eq!(second, first);
    assert_eq!(read_page(second.start_address.as_u64()), 0xC0FFEE_1234_5678);
    env.free(second, 0);
}

#[test]
fn poisoned_order0_frame_is_quarantined() {
    let _serial = seq();
    let env = env();
    let before = buddy::poison_quarantine_pages_snapshot();
    let poisoned = env.alloc_global(0).unwrap();
    let phys = poisoned.start_address.as_u64();
    meta_at(phys).mark_poisoned();
    env.free(poisoned, 0);
    assert_eq!(buddy::poison_quarantine_pages_snapshot(), before + 1);
    assert!(meta_at(phys).is_guard_poisoned());
    assert_ne!(meta_at(phys).get_flags() & frame_flags::POISONED, 0);
    assert_eq!(meta_at(phys).get_flags() & frame_flags::FREE, 0);
    assert_eq!(env.totals().0, env.capacity);
    assert_eq!(env.free_pages(), env.capacity - 1);

    let live = allocate_all_global(&env, 0);
    assert_eq!(live.len(), env.capacity - 1);
    assert!(live
        .iter()
        .all(|frame| frame.start_address.as_u64() != phys));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    assert_eq!(env.totals().0, env.capacity);
    assert_eq!(env.free_pages(), env.capacity - 1);
}

#[test]
fn poisoned_tail_quarantines_entire_order3_block() {
    let _serial = seq();
    let env = env();
    let before = buddy::poison_quarantine_pages_snapshot();
    let block = env.alloc_global(3).unwrap();
    let start = block.start_address.as_u64();
    let tail = start + 7 * PAGE_SIZE;
    meta_at(tail).mark_poisoned();
    env.free(block, 3);
    assert_eq!(buddy::poison_quarantine_pages_snapshot(), before + 8);
    for page in 0..8 {
        let phys = start + page * PAGE_SIZE;
        assert_eq!(meta_at(phys).get_order(), 3);
        assert_eq!(meta_at(phys).get_flags() & frame_flags::FREE, 0);
    }
    assert_eq!(env.totals().0, env.capacity);
    assert_eq!(env.free_pages(), env.capacity - 8);
    let live = allocate_all_global(&env, 0);
    assert_eq!(live.len(), env.capacity - 8);
    assert!(live.iter().all(|frame| {
        let phys = frame.start_address.as_u64();
        phys < start || phys >= start + 8 * PAGE_SIZE
    }));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
}

#[test]
fn nonpoison_guard_is_cleared_on_free() {
    let _serial = seq();
    let env = env();
    let allocate = || frame::FrameAllocOptions::new().allocate(&env.token);
    let frame_value = allocate().unwrap();
    let meta = meta_at(frame_value.start_address.as_u64());
    meta.set_guard(meta_guard::KERNEL_ONLY);
    assert_eq!(meta.get_guard(), meta_guard::KERNEL_ONLY);
    env.free(frame_value, 0);
    assert_eq!(meta.get_guard(), meta_guard::NONE);
    let again = allocate().unwrap();
    assert_eq!(again, frame_value);
    assert_eq!(meta.get_guard(), meta_guard::NONE);
    env.free(again, 0);
}

#[test]
fn vtable_bits_are_reset_on_free() {
    let _serial = seq();
    let env = env();
    let allocate = || frame::FrameAllocOptions::new().allocate(&env.token);
    let frame_value = allocate().unwrap();
    let meta = meta_at(frame_value.start_address.as_u64());
    meta.set_vtable_bits(0x1000);
    assert_eq!(meta.vtable_bits(), 0x1000);
    env.free(frame_value, 0);
    assert_eq!(meta.vtable_bits(), 0);
    let again = allocate().unwrap();
    assert_eq!(again, frame_value);
    assert_eq!(meta.vtable_bits(), 0);
    env.free(again, 0);
}

#[test]
fn fresh_free_list_links_are_bidirectional_and_consistent() {
    let _serial = seq();
    let env = env();
    env.assert_fresh();
    validate_free_lists();
}

#[test]
fn double_free_panics_without_corrupting_allocator() {
    let _serial = seq();
    let env = env();
    let frame_value = env.alloc(0).unwrap();
    env.free(frame_value, 0);
    let before_totals = env.totals();
    let before_counts = env.free_counts();
    let before_free_pages = env.free_pages();
    validate_free_lists();

    let result = catch_unwind(AssertUnwindSafe(|| env.free(frame_value, 0)));
    assert!(result.is_err(), "double free was not rejected");
    assert_eq!(env.totals(), before_totals);
    assert_eq!(env.free_counts(), before_counts);
    assert_eq!(env.free_pages(), before_free_pages);
    validate_free_lists();

    // A rejected double free must leave the public free-list path usable. Probe
    // a bounded number of frames: a full drain would turn any residual cycle
    // into a pathological loop instead of a clear duplicate-frame assertion.
    let mut live = Vec::new();
    let mut unique = BTreeSet::new();
    for _ in 0..64 {
        let frame = env
            .alloc(0)
            .expect("allocator usable after rejected double free");
        assert!(
            unique.insert(frame.start_address.as_u64()),
            "subsequent allocations repeat a frame"
        );
        live.push(frame);
    }
    for frame in &live {
        assert!(
            unique.contains(&frame.start_address.as_u64()),
            "probe frame disappeared"
        );
    }
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
fn free_order_mismatch_panics_without_corrupting_allocator() {
    let _serial = seq();
    let env = env();
    let frame_value = env.alloc_global(1).unwrap();
    let before = env.totals();
    let result = catch_unwind(AssertUnwindSafe(|| env.free(frame_value, 2)));
    assert!(result.is_err(), "free order mismatch was not rejected");
    assert_eq!(env.totals(), before);
    assert_eq!(meta_at(frame_value.start_address.as_u64()).get_order(), 1);
    env.free_global(frame_value, 1);
    assert_eq!(env.totals(), (env.capacity, 0));
}

#[test]
fn alternating_pages_fragment_high_order_until_coalesced() {
    let _serial = seq();
    let env = env();
    let mut live = allocate_all_global(&env, 0);
    live.sort_by_key(|frame| frame.start_address.as_u64());
    for (index, frame) in live.iter().enumerate() {
        if index % 2 == 0 {
            env.free_global(*frame, 0);
        }
    }
    let fragmented_pages = (env.capacity + 1) / 2;
    assert_eq!(env.free_pages(), fragmented_pages);
    assert_eq!(env.alloc_global(5), Err(AllocError::OutOfMemory));
    let small = env
        .alloc_global(0)
        .expect("an isolated page remains usable");
    env.free_global(small, 0);
    for (index, frame) in live.into_iter().enumerate() {
        if index % 2 == 1 {
            env.free_global(frame, 0);
        }
    }
    assert_eq!(env.free_pages(), env.capacity);
    let large = env
        .alloc_global(11)
        .expect("coalescing restores an order-11 block");
    env.assert_block(large, 11);
    env.free_global(large, 11);
    assert_eq!(env.totals(), (env.capacity, 0));
}

#[test]
fn small_free_blocks_do_not_satisfy_large_requests() {
    let _serial = seq();
    let env = env();
    let mut live = allocate_all_global(&env, 0);
    live.sort_by_key(|frame| frame.start_address.as_u64());
    for frame in live.iter().take(16) {
        env.free_global(*frame, 0);
    }
    assert!(
        env.alloc_global(5).is_err(),
        "16 pages cannot satisfy order 5"
    );
    let block = env
        .alloc_global(4)
        .expect("16 contiguous pages satisfy order 4");
    env.free_global(block, 4);
    for frame in live.into_iter().skip(16) {
        env.free_global(frame, 0);
    }
    assert_eq!(env.free_pages(), env.capacity);
}

#[test]
fn fragmentation_score_reports_unusable_low_order_pages() {
    let _serial = seq();
    let env = env();
    let mut live = allocate_all_global(&env, 0);
    live.sort_by_key(|frame| frame.start_address.as_u64());
    for (index, frame) in live.iter().enumerate() {
        if index % 2 == 0 {
            env.free_global(*frame, 0);
        }
    }
    {
        let guard = buddy::get_allocator().lock();
        let allocator = guard.as_ref().unwrap();
        let zone = allocator.get_zone(ZoneType::Normal as usize);
        assert_eq!(zone.free_pages_at_or_above_order(4), 0);
        assert_eq!(zone.fragmentation_score(4, 0), 100);
        assert_eq!(zone.usable_pages_and_fragmentation(4, 0), (0, 100));
    }
    for (index, frame) in live.into_iter().enumerate() {
        if index % 2 == 1 {
            env.free_global(frame, 0);
        }
    }
    assert_eq!(env.free_pages(), env.capacity);
}

#[test]
fn largest_free_order_tracks_fragmentation_and_recovery() {
    let _serial = seq();
    let env = env();
    let mut live = allocate_all_global(&env, 0);
    live.sort_by_key(|frame| frame.start_address.as_u64());
    for (index, frame) in live.iter().enumerate() {
        if index % 2 == 0 {
            env.free_global(*frame, 0);
        }
    }
    {
        let guard = buddy::get_allocator().lock();
        let allocator = guard.as_ref().unwrap();
        assert_eq!(
            allocator
                .get_zone(ZoneType::Normal as usize)
                .largest_free_order(),
            Some(0)
        );
    }
    for (index, frame) in live.into_iter().enumerate() {
        if index % 2 == 1 {
            env.free_global(frame, 0);
        }
    }
    {
        let guard = buddy::get_allocator().lock();
        let allocator = guard.as_ref().unwrap();
        assert_eq!(
            allocator
                .get_zone(ZoneType::Normal as usize)
                .largest_free_order(),
            Some(11)
        );
    }
}

#[test]
fn same_pageblock_buddies_coalesce_under_migratetype_grouping() {
    let _serial = seq();
    let env = env();
    let parent = env.alloc(2).unwrap();
    let parent_start = parent.start_address.as_u64();
    let parent_end = parent_start + 4 * PAGE_SIZE;
    env.free_global(parent, 2);
    let mut outside = Vec::new();
    let mut find_child = |migratetype| loop {
        let value = env
            .alloc_migratetype_for_test(migratetype)
            .expect("parent has order-1 children");
        let start = value.start_address.as_u64();
        if start >= parent_start && start + 2 * PAGE_SIZE <= parent_end {
            return value;
        }
        outside.push(value);
    };
    let unmovable = find_child(Migratetype::Unmovable);
    let movable = find_child(Migratetype::Movable);
    assert_eq!(
        unmovable.start_address.as_u64() ^ movable.start_address.as_u64(),
        2 * PAGE_SIZE
    );
    let before_total = env.free_counts()[1];
    env.free_global(unmovable, 1);
    env.free_global(movable, 1);
    assert_eq!(
        env.free_counts()[1],
        before_total,
        "pageblock grouping kept same-pageblock buddies apart"
    );

    for value in outside {
        env.free_global(value, 1);
    }
    let remaining = allocate_all_global(&env, 1);
    free_all_global(
        &env,
        remaining.into_iter().map(|value| (value, 1)).collect(),
    );
    assert_eq!(env.free_pages(), env.capacity);
    assert_eq!(env.totals(), (env.capacity, 0));
}

#[test]
fn order11_coalescing_stops_at_max_order() {
    let _serial = seq();
    let env = BuddyEnv::new(32 << 20);
    let initial = env.free_counts()[11];
    assert!(initial >= 2, "need two order-11 blocks");
    let first = env.alloc_global(11).unwrap();
    let second = env.alloc_global(11).unwrap();
    let (first_start, first_end) = block_range(first, 11);
    let (second_start, second_end) = block_range(second, 11);
    assert!(first_end <= second_start || second_end <= first_start);
    env.free_global(first, 11);
    env.free_global(second, 11);
    assert_eq!(env.free_counts()[11], initial);
    assert_eq!(meta_at(first.start_address.as_u64()).get_order(), 11);
    assert_eq!(meta_at(second.start_address.as_u64()).get_order(), 11);
    assert_eq!(env.free_pages(), env.capacity);
}

#[test]
fn public_order0_cache_exhausts_exact_capacity_and_recovers() {
    let _serial = seq();
    let env = env();
    let mut live = Vec::new();
    let mut seen = BTreeSet::new();
    while let Ok(frame_value) = env.alloc(0) {
        assert!(
            seen.insert(frame_value.start_address.as_u64()),
            "duplicate live frame"
        );
        live.push(frame_value);
        assert!(live.len() <= env.capacity);
    }
    assert_eq!(live.len(), env.capacity);
    assert_eq!(env.totals(), (env.capacity, env.capacity));
    for frame_value in live {
        env.free(frame_value, 0);
    }
    assert_eq!(env.totals(), (env.capacity, 0));
    assert!(env.alloc(0).is_ok());
}

#[test]
fn direct_oom_increments_failure_counter_once() {
    let _serial = seq();
    let env = env();
    let live = allocate_all_global(&env, 0);
    let before = buddy::buddy_alloc_fail_counts_snapshot();
    assert_eq!(env.alloc_global(0), Err(AllocError::OutOfMemory));
    let after = buddy::buddy_alloc_fail_counts_snapshot();
    assert_eq!(after[0], before[0] + 1);
    free_all_global(&env, live.into_iter().map(|value| (value, 0)).collect());
    assert!(env.alloc_global(0).is_ok());
}

#[test]
fn repeated_oom_is_stable_and_recovers() {
    let _serial = seq();
    let env = env();
    let live = allocate_all_global(&env, 0);
    let before = buddy::buddy_alloc_fail_counts_snapshot();
    for _ in 0..5 {
        assert_eq!(env.alloc_global(0), Err(AllocError::OutOfMemory));
        assert_eq!(env.totals(), (env.capacity, env.capacity));
    }
    let after = buddy::buddy_alloc_fail_counts_snapshot();
    assert_eq!(after[0], before[0] + 5);
    free_all_global(&env, live.into_iter().map(|value| (value, 0)).collect());
    assert_eq!(env.totals(), (env.capacity, 0));
    assert!(env.alloc_global(0).is_ok());
}

#[test]
fn purpose_allocation_returns_oom_cleanly() {
    let _serial = seq();
    let env = env();
    let live = allocate_all_global(&env, 0);
    let allocate = || {
        frame::FrameAllocOptions::new()
            .purpose(FramePurpose::PageTable)
            .allocate(&env.token)
    };
    assert_eq!(allocate(), Err(AllocError::OutOfMemory));
    free_all_global(&env, live.into_iter().map(|value| (value, 0)).collect());
    assert!(allocate().is_ok());
}

#[test]
fn partial_free_allows_smaller_but_not_larger_request() {
    let _serial = seq();
    let env = env();
    let mut live = allocate_all_global(&env, 0);
    live.sort_by_key(|value| value.start_address.as_u64());
    for value in live.iter().take(8) {
        env.free_global(*value, 0);
    }
    assert!(env.alloc_global(4).is_err());
    let order2 = env
        .alloc_global(2)
        .expect("eight contiguous pages satisfy order 2");
    env.free_global(order2, 2);
    for value in live.into_iter().skip(8) {
        env.free_global(value, 0);
    }
    assert!(env.alloc_global(11).is_ok());
}

#[test]
fn mixed_allocation_full_free_restores_initial_topology() {
    let _serial = seq();
    let env = env();
    let initial = env.free_counts();
    let orders = [11, 0, 5, 2, 9, 1, 8, 3, 7, 4, 6, 10];
    let mut live = Vec::new();
    for pass in 0..4 {
        for &order in &orders {
            if let Ok(value) = env.alloc_global(order) {
                live.push((value, order));
            }
        }
        assert!(pass < 3 || !live.is_empty());
    }
    assert_eq!(
        env.totals().1,
        live.iter().map(|(_, order)| 1usize << order).sum::<usize>()
    );
    free_all_global(&env, live);
    assert_eq!(env.free_pages(), env.capacity);
    assert_eq!(env.free_counts(), initial);
    validate_free_lists();
}

#[test]
fn meminfo_accounting_matches_live_blocks_exactly() {
    let _serial = seq();
    let env = env();
    let a = env.alloc_global(3).unwrap();
    let b = env.alloc_global(1).unwrap();
    let c = env.alloc_global(0).unwrap();
    let allocated = 8 + 2 + 1;
    let free = env.capacity - allocated;
    assert_eq!(env.totals(), (env.capacity, allocated));
    assert_eq!(
        buddy::meminfo_bytes(),
        (env.capacity as u64 * PAGE_SIZE, free as u64 * PAGE_SIZE)
    );
    env.free_global(a, 3);
    env.free_global(b, 1);
    env.free_global(c, 0);
    assert_eq!(
        buddy::meminfo_bytes(),
        (
            env.capacity as u64 * PAGE_SIZE,
            env.capacity as u64 * PAGE_SIZE
        )
    );
}

#[test]
fn zone_page_and_reservation_accounting_is_exact() {
    let _serial = seq();
    let env = env();
    let a = env.alloc_global(2).unwrap();
    let b = env.alloc_global(0).unwrap();
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().unwrap();
    let mut managed = 0;
    let mut present = 0;
    let mut reserved = 0;
    let mut allocated = 0;
    for zone_idx in 0..ZoneType::COUNT {
        let zone = allocator.get_zone(zone_idx);
        managed += zone.page_count;
        present += zone.present_pages;
        reserved += zone.reserved_pages;
        allocated += zone.allocated;
        assert_eq!(zone.present_pages - zone.page_count, zone.reserved_pages);
        assert_eq!(zone.page_count - zone.allocated, zone.available_pages());
    }
    assert_eq!(managed, env.capacity);
    assert_eq!(present, (DEFAULT_BYTES / PAGE_SIZE) as usize);
    assert_eq!(reserved, present - managed);
    assert_eq!(allocated, 5);
    drop(guard);
    env.free_global(a, 2);
    env.free_global(b, 0);
    assert_eq!(env.totals(), (env.capacity, 0));
}

#[test]
fn stress_seed_0123456789abcdef() {
    seeded_stress(0x0123_4567_89AB_CDEF, 1_500, 5);
}

#[test]
fn stress_seed_fedcba9876543210() {
    seeded_stress(0xFEDC_BA98_7654_3210, 1_500, 5);
}

#[test]
fn stress_seed_9e3779b97f4a7c15() {
    seeded_stress(0x9E37_79B9_7F4A_7C15, 1_500, 6);
}

#[test]
fn stress_seed_d1b54a32d192ed03() {
    seeded_stress(0xD1B5_4A32_D192_ED03, 1_500, 6);
}

#[test]
fn stress_direct_interleaving_preserves_accounting() {
    let _serial = seq();
    let env = env();
    let mut seed: u64 = 0xA076_1D64_78BD_642F;
    let mut live: Vec<(PhysFrame, u8)> = Vec::new();
    let mut live_ranges = BTreeSet::new();
    for round in 0..1_000 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        if seed & 1 == 0 || live.is_empty() {
            let order = (seed >> 8) as u8 % 6;
            if let Ok(value) = env.alloc_global(order) {
                assert!(
                    !overlaps_live(&live_ranges, value, order),
                    "live blocks overlap at round {round}"
                );
                live_ranges.insert(block_range(value, order));
                live.push((value, order));
            }
        } else {
            let index = seed as usize % live.len();
            let (value, order) = live.swap_remove(index);
            assert!(live_ranges.remove(&block_range(value, order)));
            env.free_global(value, order);
        }
        if round % 50 == 0 {
            let pages: usize = live.iter().map(|(_, order)| 1usize << order).sum();
            assert_eq!(env.totals(), (env.capacity, pages));
            assert_eq!(env.free_pages(), env.capacity - pages);
        }
    }
    for (value, order) in &live {
        assert!(live_ranges.remove(&block_range(*value, *order)));
    }
    free_all_global(&env, live);
    assert!(live_ranges.is_empty());
    assert_eq!(env.free_pages(), env.capacity);
    validate_free_lists();
}

#[test]
fn segment_geometry_is_sorted_aligned_and_exact() {
    let _serial = seq();
    let _env = env();
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().unwrap();
    for zone_idx in 0..ZoneType::COUNT {
        let zone = allocator.get_zone(zone_idx);
        let mut previous_end = 0;
        let mut pages = 0;
        for segment in zone.segments().iter().take(zone.segment_count) {
            assert!(segment.is_populated());
            assert_eq!(segment.base.as_u64() % PAGE_SIZE, 0);
            assert!(
                segment.base.as_u64() >= previous_end,
                "segments overlap or are unsorted"
            );
            assert!(segment.contains_address(segment.base));
            assert_eq!(
                segment.end_address() - segment.base.as_u64(),
                segment.page_count as u64 * PAGE_SIZE
            );
            previous_end = segment.end_address();
            pages += segment.page_count;
        }
        assert_eq!(pages, zone.page_count);
    }
}

#[test]
fn metadata_array_covers_the_entire_fake_physical_window() {
    let _serial = seq();
    let env = env();
    let total_ram = PHYS_BASE + DEFAULT_BYTES;
    let expected_frames = total_ram / PAGE_SIZE;
    let expected_bytes = expected_frames * frame::FRAME_META_SIZE as u64;
    let (base, frames, init_base, planned_total, planned_bytes) = frame::metadata_snapshot();
    assert_ne!(base, 0);
    assert_eq!(base, init_base);
    assert_eq!(frames, expected_frames);
    assert_eq!(planned_total, total_ram);
    assert_eq!(planned_bytes, expected_bytes);
    assert_eq!(frame::metadata_size_for(total_ram), expected_bytes);
    assert!(env.capacity as u64 * PAGE_SIZE <= DEFAULT_BYTES);
}

#[test]
fn dma_zone_is_empty_for_high_physical_base() {
    let _serial = seq();
    let env = env();
    assert_eq!(
        env.alloc_zone(0, ZoneType::DMA, Migratetype::Unmovable),
        Err(AllocError::OutOfMemory)
    );
    env.assert_fresh();
}

#[test]
fn normal_zone_allocation_stays_in_normal_zone() {
    let _serial = seq();
    let env = env();
    let value = env
        .alloc_zone(2, ZoneType::Normal, Migratetype::Unmovable)
        .unwrap();
    env.assert_block(value, 2);
    assert!(value.start_address.as_u64() >= 16 << 20);
    assert!(value.start_address.as_u64() < 896 << 20);
    env.free_global(value, 2);
    env.assert_fresh();
}

#[test]
fn highmem_zone_is_empty_below_896mib() {
    let _serial = seq();
    let env = env();
    assert_eq!(
        env.alloc_zone(0, ZoneType::HighMem, Migratetype::Unmovable),
        Err(AllocError::OutOfMemory)
    );
    env.assert_fresh();
}

#[test]
fn zone_migratetype_allocation_sets_movable_metadata() {
    let _serial = seq();
    let env = env();
    let value = env
        .alloc_zone(2, ZoneType::Normal, Migratetype::Movable)
        .unwrap();
    let meta = meta_at(value.start_address.as_u64());
    assert_ne!(meta.get_flags() & frame_flags::MOVABLE, 0);
    assert_ne!(meta.get_flags() & frame_flags::ALLOCATED, 0);
    assert_eq!(meta.get_order(), 2);
    env.free_global(value, 2);
    env.assert_fresh();
}

#[test]
fn multiple_regions_create_distinct_normal_segments() {
    let _serial = seq();
    let env = multi_zone_env();
    assert_eq!(
        managed_segments(ZoneType::Normal),
        vec![(17 << 20, 25 << 20), (33 << 20, 49 << 20)]
    );
    assert_eq!(zone_page_counts(ZoneType::Normal), (24 << 8, 24 << 8, 0, 0));
    env.assert_fresh();
}

#[test]
fn allocations_cover_multiple_regions_without_entering_holes() {
    let _serial = seq();
    let env = multi_zone_env();
    let regions = multi_zone_regions();
    let live = allocate_all_global(&env, 0);
    assert_eq!(live.len(), env.capacity);
    for region in &regions {
        let end = region.base + region.size;
        assert!(
            live.iter().any(|frame| {
                let phys = frame.start_address.as_u64();
                phys >= region.base && phys < end
            }),
            "region {:#x}..{:#x} received no allocation",
            region.base,
            end
        );
    }
    assert!(live.iter().all(|frame| {
        let phys = frame.start_address.as_u64();
        regions
            .iter()
            .any(|region| phys >= region.base && phys < region.base + region.size)
    }));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
fn region_holes_are_excluded_from_present_but_included_in_zone_span() {
    let _serial = seq();
    let _env = multi_zone_env();
    let (managed, present, reserved, allocated) = zone_page_counts(ZoneType::Normal);
    assert_eq!(managed, 24 << 8);
    assert_eq!(present, managed);
    assert_eq!(reserved, 0);
    assert_eq!(allocated, 0);
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().unwrap();
    assert_eq!(
        allocator.get_zone(ZoneType::Normal as usize).span_pages,
        32 << 8
    );
}

#[test]
fn adjacent_free_regions_are_normalized_into_one_segment() {
    let _serial = seq();
    let end = LOW_BASE + (4 << 20);
    let regions = [
        free_region(LOW_BASE, 2 << 20),
        free_region(LOW_BASE + (2 << 20), 2 << 20),
    ];
    let env = BuddyEnv::with_regions(LOW_BASE, end, &regions, 0);
    let segments = managed_segments(ZoneType::DMA);
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].0, LOW_BASE);
    assert!(segments[0].1 < end, "tail metadata was not reserved");
    let (managed, present, reserved, _) = zone_page_counts(ZoneType::DMA);
    assert_eq!(present, 4 << 8);
    assert_eq!(managed + reserved, present);
    env.assert_fresh();
}

#[test]
fn unsorted_regions_are_sorted_into_nonoverlapping_segments() {
    let _serial = seq();
    let regions = [
        free_region(33 << 20, 16 << 20),
        free_region(17 << 20, 8 << 20),
    ];
    let env = BuddyEnv::with_regions(0, 49 << 20, &regions, 0);
    let segments = managed_segments(ZoneType::Normal);
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].0, 17 << 20);
    assert_eq!(segments[0].1, 25 << 20);
    assert_eq!(segments[1].0, 33 << 20);
    assert!(segments[1].1 <= 49 << 20);
    assert!(segments[0].1 < segments[1].0);
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 24 << 8);
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn reserved_region_between_free_regions_remains_unmanaged() {
    let _serial = seq();
    let end = PHYS_BASE + (4 << 20);
    let reserved_start = PHYS_BASE + (1 << 20);
    let reserved_end = PHYS_BASE + (2 << 20);
    let regions = [
        free_region(PHYS_BASE, 1 << 20),
        MemoryRegion {
            base: reserved_start,
            size: 1 << 20,
            kind: MemoryKind::Reserved,
        },
        free_region(reserved_end, 2 << 20),
    ];
    let env = BuddyEnv::with_regions(PHYS_BASE, end, &regions, 0);
    let segments = managed_segments(ZoneType::Normal);
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0], (PHYS_BASE, reserved_start));
    assert_eq!(segments[1].0, reserved_end);
    assert!(segments
        .iter()
        .all(|&(start, end)| end <= reserved_start || start >= reserved_end));
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 3 << 8);
    let live = allocate_all_global(&env, 0);
    assert!(live.iter().all(|frame| {
        let phys = frame.start_address.as_u64();
        phys < reserved_start || phys >= reserved_end
    }));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn unaligned_region_start_is_rounded_up() {
    let _serial = seq();
    let end = PHYS_BASE + (2 << 20);
    let region = free_region(PHYS_BASE + 1, (2 << 20) - 2);
    let env = BuddyEnv::with_regions(PHYS_BASE, end, &[region], 0);
    let segments = managed_segments(ZoneType::Normal);
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].0, PHYS_BASE + PAGE_SIZE);
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 510);
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn unaligned_region_end_is_rounded_down() {
    let _serial = seq();
    let end = PHYS_BASE + (2 << 20);
    let region = free_region(PHYS_BASE, (2 << 20) - 1);
    let rounded_end = align_down(region.base + region.size, PAGE_SIZE);
    let env = BuddyEnv::with_regions(PHYS_BASE, end, &[region], 0);
    let segments = managed_segments(ZoneType::Normal);
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0].0, PHYS_BASE);
    assert!(segments[0].1 <= rounded_end);
    assert_eq!(rounded_end, end - PAGE_SIZE);
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 511);
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn subpage_free_region_is_rejected() {
    let _serial = seq();
    let usable = PHYS_BASE + (1 << 20);
    let regions = [
        free_region(PHYS_BASE + 1, 100),
        free_region(usable, 1 << 20),
    ];
    let env = BuddyEnv::with_regions(PHYS_BASE, PHYS_BASE + (2 << 20), &regions, 0);
    assert_eq!(
        managed_segments(ZoneType::Normal),
        vec![(usable, usable + (1 << 20))]
    );
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 1 << 8);
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn single_page_region_with_unaligned_edges_is_rejected() {
    let _serial = seq();
    let usable = PHYS_BASE + (1 << 20);
    let regions = [
        free_region(PHYS_BASE + 1, PAGE_SIZE - 2),
        free_region(usable, 1 << 20),
    ];
    let env = BuddyEnv::with_regions(PHYS_BASE, PHYS_BASE + (2 << 20), &regions, 0);
    assert_eq!(
        managed_segments(ZoneType::Normal),
        vec![(usable, usable + (1 << 20))]
    );
    assert_eq!(zone_page_counts(ZoneType::Normal).1, 1 << 8);
    env.assert_fresh();
}

#[test]
#[ignore = "known harness limit: frame metadata footprint exceeds the tiny test region"]
fn unaligned_region_allocations_stay_inside_rounded_bounds() {
    let _serial = seq();
    let region = free_region(PHYS_BASE + 123, (2 << 20) - 456);
    let env = BuddyEnv::with_regions(PHYS_BASE, PHYS_BASE + (2 << 20), &[region], 0);
    let rounded_start = align_up(region.base, PAGE_SIZE);
    let rounded_end = align_down(region.base + region.size, PAGE_SIZE);
    let live = allocate_all_global(&env, 0);
    assert_eq!(live.len(), env.capacity);
    assert!(live.iter().all(|frame| {
        let phys = frame.start_address.as_u64();
        phys >= rounded_start && phys + PAGE_SIZE <= rounded_end
    }));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
#[ignore = "known production hang: allocator free-list corruption after head reservation"]
fn head_metadata_reservation_excludes_prefix() {
    let _serial = seq();
    let region = free_region(PHYS_BASE, 2 << 20);
    let env = BuddyEnv::with_regions(
        PHYS_BASE,
        PHYS_BASE + (2 << 20),
        &[region],
        PAGE_SIZE as usize,
    );
    assert_eq!(
        managed_segments(ZoneType::Normal)[0].0,
        PHYS_BASE + PAGE_SIZE
    );
    assert_eq!(read_page(PHYS_BASE), 0xA5A5_A5A5_A5A5_A5A5);
    let (managed, present, reserved, _) = zone_page_counts(ZoneType::Normal);
    assert_eq!(present, 2 << 8);
    assert!(reserved >= 1);
    assert_eq!(managed + reserved, present);
    let mut live = Vec::new();
    let mut unique = BTreeSet::new();
    for _ in 0..64 {
        let frame = env
            .alloc_global(0)
            .expect("allocator usable after head reservation");
        assert!(
            unique.insert(frame.start_address.as_u64()),
            "allocator repeated a frame after head reservation"
        );
        assert_ne!(frame.start_address.as_u64(), PHYS_BASE);
        live.push(frame);
    }
    assert_eq!(read_page(PHYS_BASE), 0xA5A5_A5A5_A5A5_A5A5);
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
#[ignore = "known production hang: allocator free-list corruption after head reservation"]
fn multi_page_head_reservation_shifts_segment_and_preserves_payload() {
    let _serial = seq();
    let region = free_region(PHYS_BASE, 2 << 20);
    let env = BuddyEnv::with_regions(
        PHYS_BASE,
        PHYS_BASE + (2 << 20),
        &[region],
        (3 * PAGE_SIZE) as usize,
    );
    assert_eq!(
        managed_segments(ZoneType::Normal)[0].0,
        PHYS_BASE + 3 * PAGE_SIZE
    );
    for page in 0..3 {
        assert_eq!(
            read_page(PHYS_BASE + page * PAGE_SIZE),
            0xA5A5_A5A5_A5A5_A5A5
        );
    }
    let live = allocate_all_global(&env, 0);
    assert!(live
        .iter()
        .all(|frame| { frame.start_address.as_u64() >= PHYS_BASE + 3 * PAGE_SIZE }));
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
#[ignore = "known production hang: allocator free-list corruption after head reservation"]
fn head_reservation_does_not_shrink_a_later_region() {
    let _serial = seq();
    let later = PHYS_BASE + (2 << 20);
    let regions = [free_region(PHYS_BASE, 1 << 20), free_region(later, 2 << 20)];
    let env = BuddyEnv::with_regions(
        PHYS_BASE,
        PHYS_BASE + (4 << 20),
        &regions,
        (2 * PAGE_SIZE) as usize,
    );
    let segments = managed_segments(ZoneType::Normal);
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].0, PHYS_BASE + 2 * PAGE_SIZE);
    assert_eq!(segments[0].1, PHYS_BASE + (1 << 20));
    assert_eq!(segments[1].0, later);
    env.assert_fresh();
}

#[test]
fn frame_metadata_array_reservation_is_disjoint_from_managed_segments() {
    let _serial = seq();
    let env = multi_zone_env();
    let (metadata_virt, _, _, _, planned_bytes) = frame::metadata_snapshot();
    let hhdm_offset = phys_to_virt(0) as u64;
    let metadata_start = metadata_virt - hhdm_offset;
    let metadata_end = align_up(metadata_start + planned_bytes, PAGE_SIZE);
    assert!(metadata_start >= NORMAL_END);
    assert!(metadata_end <= MULTI_ZONE_END);
    for zone in [ZoneType::DMA, ZoneType::Normal, ZoneType::HighMem] {
        for (start, end) in managed_segments(zone) {
            assert!(end <= metadata_start || start >= metadata_end);
        }
    }
    assert!(
        zone_page_counts(ZoneType::HighMem).2
            >= ((metadata_end - metadata_start) / PAGE_SIZE) as usize
    );
    env.assert_fresh();
}

#[test]
fn frame_metadata_array_uses_tail_and_keeps_region_head_available() {
    let _serial = seq();
    let env = env();
    let (metadata_virt, _, _, _, planned_bytes) = frame::metadata_snapshot();
    let hhdm_offset = phys_to_virt(PHYS_BASE) as u64 - PHYS_BASE;
    let metadata_start = metadata_virt - hhdm_offset;
    assert!(metadata_start > PHYS_BASE);
    assert!(metadata_start + planned_bytes <= PHYS_BASE + DEFAULT_BYTES);
    assert_eq!(managed_segments(ZoneType::Normal)[0].0, PHYS_BASE);
    let first = env.alloc_global(0).unwrap();
    let first_addr = first.start_address.as_u64();
    assert!(
        (PHYS_BASE..PHYS_BASE + DEFAULT_BYTES).contains(&first_addr),
        "first allocation {first_addr:#x} escaped the managed region"
    );
    env.free_global(first, 0);
    env.assert_fresh();
}

#[test]
fn dma_zone_allocation_stays_below_16mib() {
    let _serial = seq();
    let regions = [free_region(1 << 20, 4 << 20)];
    let env = BuddyEnv::with_regions(1 << 20, 5 << 20, &regions, 0);
    let value = env
        .alloc_zone(2, ZoneType::DMA, Migratetype::Unmovable)
        .unwrap();
    assert!(value.start_address.as_u64() >= 1 << 20);
    assert!(value.start_address.as_u64() < 5 << 20);
    assert!(value.start_address.as_u64() < DMA_END);
    assert_eq!(zone_page_counts(ZoneType::Normal).0, 0);
    assert_eq!(zone_page_counts(ZoneType::HighMem).0, 0);
    env.free_global(value, 2);
    env.assert_fresh();
}

#[test]
fn dma_zone_exhaustion_does_not_fall_back_to_normal() {
    let _serial = seq();
    let env = multi_zone_env();
    let live = allocate_all_zone(&env, 0, ZoneType::DMA, Migratetype::Unmovable);
    assert_eq!(live.len(), 2 << 8);
    assert_eq!(zone_page_counts(ZoneType::DMA).3, live.len());
    assert_eq!(zone_page_counts(ZoneType::Normal).3, 0);
    assert_eq!(zone_page_counts(ZoneType::HighMem).3, 0);
    assert_eq!(
        env.alloc_zone(0, ZoneType::DMA, Migratetype::Unmovable),
        Err(AllocError::OutOfMemory)
    );
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
fn normal_zone_exhaustion_does_not_fall_back_to_dma() {
    let _serial = seq();
    let env = multi_zone_env();
    let live = allocate_all_zone(&env, 0, ZoneType::Normal, Migratetype::Unmovable);
    assert_eq!(live.len(), 24 << 8);
    assert_eq!(zone_page_counts(ZoneType::Normal).3, live.len());
    assert_eq!(zone_page_counts(ZoneType::DMA).3, 0);
    assert_eq!(zone_page_counts(ZoneType::HighMem).3, 0);
    assert_eq!(
        env.alloc_zone(0, ZoneType::Normal, Migratetype::Unmovable),
        Err(AllocError::OutOfMemory)
    );
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
fn highmem_zone_allocation_stays_at_or_above_896mib() {
    let _serial = seq();
    let env = multi_zone_env();
    let value = env
        .alloc_zone(2, ZoneType::HighMem, Migratetype::Unmovable)
        .unwrap();
    assert!(value.start_address.as_u64() >= NORMAL_END);
    assert!(value.start_address.as_u64() < NORMAL_END + (64 << 20));
    assert_eq!(zone_page_counts(ZoneType::DMA).3, 0);
    assert_eq!(zone_page_counts(ZoneType::Normal).3, 0);
    assert_eq!(zone_page_counts(ZoneType::HighMem).3, 4);
    env.free_global(value, 2);
    env.assert_fresh();
}

#[test]
fn highmem_zone_exhaustion_does_not_fall_back_to_normal() {
    let _serial = seq();
    let env = multi_zone_env();
    let live = allocate_all_zone(&env, 0, ZoneType::HighMem, Migratetype::Unmovable);
    assert_eq!(live.len(), zone_page_counts(ZoneType::HighMem).0);
    assert_eq!(zone_page_counts(ZoneType::HighMem).3, live.len());
    assert_eq!(zone_page_counts(ZoneType::DMA).3, 0);
    assert_eq!(zone_page_counts(ZoneType::Normal).3, 0);
    assert_eq!(
        env.alloc_zone(0, ZoneType::HighMem, Migratetype::Unmovable),
        Err(AllocError::OutOfMemory)
    );
    free_all_global(&env, live.into_iter().map(|frame| (frame, 0)).collect());
    env.assert_fresh();
}

#[test]
fn zone_free_restores_only_the_owning_zone() {
    let _serial = seq();
    let env = multi_zone_env();
    let dma = env
        .alloc_zone(0, ZoneType::DMA, Migratetype::Unmovable)
        .unwrap();
    let normal = env
        .alloc_zone(0, ZoneType::Normal, Migratetype::Unmovable)
        .unwrap();
    let highmem = env
        .alloc_zone(0, ZoneType::HighMem, Migratetype::Unmovable)
        .unwrap();
    assert_eq!(env.totals().1, 3);
    env.free_global(dma, 0);
    assert_eq!(zone_page_counts(ZoneType::DMA).3, 0);
    assert_eq!(zone_page_counts(ZoneType::Normal).3, 1);
    assert_eq!(zone_page_counts(ZoneType::HighMem).3, 1);
    assert_eq!(env.free_pages(), env.capacity - 2);
    env.free_global(normal, 0);
    env.free_global(highmem, 0);
    env.assert_fresh();
}

#[test]
fn dma_zone_movable_allocation_sets_movable_metadata() {
    let _serial = seq();
    let regions = [free_region(1 << 20, 4 << 20)];
    let env = BuddyEnv::with_regions(1 << 20, 5 << 20, &regions, 0);
    let value = env
        .alloc_zone(1, ZoneType::DMA, Migratetype::Movable)
        .unwrap();
    assert!(value.start_address.as_u64() < DMA_END);
    let meta = meta_at(value.start_address.as_u64());
    assert_ne!(meta.get_flags() & frame_flags::MOVABLE, 0);
    assert_ne!(meta.get_flags() & frame_flags::ALLOCATED, 0);
    assert_eq!(meta.get_order(), 1);
    env.free_global(value, 1);
    env.assert_fresh();
}

#[test]
fn highmem_zone_has_no_lowmem_reserve() {
    let _serial = seq();
    let _env = multi_zone_env();
    let guard = buddy::get_allocator().lock();
    let allocator = guard.as_ref().unwrap();
    assert!(
        allocator
            .get_zone(ZoneType::DMA as usize)
            .lowmem_reserve_pages
            > 0
    );
    assert!(
        allocator
            .get_zone(ZoneType::Normal as usize)
            .lowmem_reserve_pages
            > 0
    );
    assert_eq!(
        allocator
            .get_zone(ZoneType::HighMem as usize)
            .lowmem_reserve_pages,
        0
    );
}

// Small helper kept next to the tests that need the public migratetype API
// without introducing another allocator lock layer.
impl BuddyEnv {
    fn alloc_migratetype_for_test(
        &self,
        migratetype: Migratetype,
    ) -> Result<PhysFrame, AllocError> {
        buddy::alloc_migratetype(&self.token, 1, migratetype)
    }
}
